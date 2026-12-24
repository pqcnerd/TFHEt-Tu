//! The server: frequency analysis on letters it cannot read.
//!
//! Two stages. [`blind_scores`](EvaluationKey::blind_scores) is linear and
//! costs next to nothing. [`blind_verdict`](EvaluationKey::blind_verdict) is
//! the only place a bootstrap happens: 37 blind rotations in three layers.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tfhe::core_crypto::algorithms::polynomial_algorithms::polynomial_wrapping_monic_monomial_div_assign;
use tfhe::core_crypto::fft_impl::fft64::math::fft::Fft;
use tfhe::core_crypto::prelude::*;

use super::layout::{Layout, BEAT, DUEL_OFFSET, PAIRS};
use super::{Error, Params, MAX_CIPHERTEXTS};
use crate::caesar::ALPHABET;
use crate::scoring::WEIGHTS;

/// The evaluation key as it travels: masks replaced by a CSPRNG seed.
#[derive(Serialize, Deserialize)]
pub struct SeededEvaluationKey {
    pub bsk: SeededLweBootstrapKeyOwned<u64>,
    pub ksk: SeededLweKeyswitchKeyOwned<u64>,
}

/// The evaluation key ready for use: masks expanded, bootstrapping key in the
/// Fourier domain.
pub struct EvaluationKey {
    params: Params,
    bsk: FourierLweBootstrapKeyOwned,
    ksk: LweKeyswitchKeyOwned<u64>,
}

/// A Caesar ciphertext: its letters one-hot encoded into the coefficients of
/// ring ciphertexts. See [`layout`](super::layout).
#[derive(Serialize, Deserialize)]
pub struct EncryptedLetters {
    pub list: SeededGlweCiphertextListOwned<u64>,
}

/// The 26 scores, one LWE ciphertext each under the big key, at half scale:
/// twice each phase is on the upper half-turn.
pub struct EncryptedScores {
    pub scores: Vec<LweCiphertextOwned<u64>>,
}

/// The answer: who won each of the 13 duels, and how the 13 winners rank.
/// See [`layout`](super::layout).
///
/// Everything is an LWE ciphertext under the big key, rounded to 16 bits a
/// coefficient for the trip home. What they encrypt is a quarter-turn one way
/// or the other, or a multiple of 1/64 of a turn, so nothing is lost.
#[derive(Serialize, Deserialize)]
pub struct EncryptedVerdict {
    /// One ciphertext per duel, mask then body, back to back.
    pub duels: Vec<u16>,
    /// One ciphertext per winner but the first: its tally against the winners
    /// of earlier duels.
    pub tallies: Vec<u16>,
}

impl EncryptedVerdict {
    /// Whether this has the shape `params` says an answer has.
    pub fn fits(&self, params: &Params) -> bool {
        let size = params.big_lwe_size().0;
        self.duels.len() == PAIRS * size && self.tallies.len() == (PAIRS - 1) * size
    }
}

impl SeededEvaluationKey {
    /// Check the key against `params`, regenerate its masks and move the
    /// bootstrapping key to the Fourier domain.
    pub fn expand(self, params: Params) -> Result<EvaluationKey, Error> {
        // These come off the wire. Check every dimension, and that the data
        // really has the length the dimensions imply, before touching it.
        let n = params.polynomial_size.0;
        let rows = params.glwe_dimension.to_glwe_size().0;
        let bsk = &self.bsk;
        if bsk.input_lwe_dimension() != params.lwe_dimension
            || bsk.glwe_size() != params.glwe_dimension.to_glwe_size()
            || bsk.polynomial_size() != params.polynomial_size
            || bsk.decomposition_base_log() != params.pbs_base_log
            || bsk.decomposition_level_count() != params.pbs_level
            || bsk.ciphertext_modulus() != params.modulus()
            || bsk.as_ref().len() != params.lwe_dimension.0 * params.pbs_level.0 * rows * n
        {
            return Err(Error::Malformed("bootstrapping key"));
        }
        let ksk = &self.ksk;
        if ksk.input_key_lwe_dimension() != params.big_lwe_dimension()
            || ksk.output_key_lwe_dimension() != params.lwe_dimension
            || ksk.decomposition_base_log() != params.ks_base_log
            || ksk.decomposition_level_count() != params.ks_level
            || ksk.ciphertext_modulus() != params.modulus()
            || ksk.as_ref().len() != params.big_lwe_dimension().0 * params.ks_level.0
        {
            return Err(Error::Malformed("key-switching key"));
        }

        let standard = self.bsk.par_decompress_into_lwe_bootstrap_key();
        let mut fourier = FourierLweBootstrapKey::new(
            standard.input_lwe_dimension(),
            standard.glwe_size(),
            standard.polynomial_size(),
            standard.decomposition_base_log(),
            standard.decomposition_level_count(),
        );
        par_convert_standard_lwe_bootstrap_key_to_fourier(&standard, &mut fourier);

        Ok(EvaluationKey {
            params,
            bsk: fourier,
            ksk: self.ksk.par_decompress_into_lwe_keyswitch_key(),
        })
    }
}

impl EvaluationKey {
    pub fn params(&self) -> &Params {
        &self.params
    }

    fn layout(&self) -> Layout {
        Layout::new(self.params.polynomial_size.0)
    }

    fn new_glwe(&self) -> GlweCiphertextOwned<u64> {
        let p = &self.params;
        GlweCiphertext::new(
            0u64,
            p.glwe_dimension.to_glwe_size(),
            p.polynomial_size,
            p.modulus(),
        )
    }

    fn new_big_lwe(&self) -> LweCiphertextOwned<u64> {
        LweCiphertext::new(0u64, self.params.big_lwe_size(), self.params.modulus())
    }

    /// Stage one: encrypted letters in, encrypted scores out. All linear.
    ///
    /// 1. Add the ciphertexts. Slot `j` now counts, per letter, how many of
    ///    them had that letter in slot `j`.
    /// 2. Fold the slots together: `H(c) = Σ_j coefficient(26·j + c)`, by
    ///    sample-extracting those coefficients and adding. That is the
    ///    histogram, as 26 LWE ciphertexts.
    /// 3. Correlate with the weight table: `S(s) = Σ_c w[(c − s) mod 26]·H(c)`.
    ///
    /// The result is each score scaled by the client's `δ` and lifted by half
    /// the guard band: half of where the argmax wants it.
    pub fn blind_scores(&self, letters: &EncryptedLetters) -> Result<EncryptedScores, Error> {
        let p = &self.params;
        let layout = self.layout();
        let list = &letters.list;
        if list.glwe_size() != p.glwe_dimension.to_glwe_size()
            || list.polynomial_size() != p.polynomial_size
            || list.ciphertext_modulus() != p.modulus()
            || list.as_ref().len() % p.polynomial_size.0 != 0
        {
            return Err(Error::Malformed("letter ciphertexts"));
        }
        match list.glwe_ciphertext_count().0 {
            0 => return Err(Error::Empty),
            n if n > MAX_CIPHERTEXTS => return Err(Error::TooLong { ciphertexts: n }),
            _ => {}
        }

        let expanded = list.clone().decompress_into_glwe_ciphertext_list();
        let mut total = self.new_glwe();
        for ct in expanded.as_ref().chunks_exact(total.as_ref().len()) {
            for (sum, x) in total.as_mut().iter_mut().zip(ct) {
                *sum = sum.wrapping_add(*x);
            }
        }

        let histogram: Vec<LweCiphertextOwned<u64>> = (0..ALPHABET)
            .into_par_iter()
            .map(|letter| {
                let mut count = self.new_big_lwe();
                let mut coefficient = self.new_big_lwe();
                for slot in 0..layout.letters_per_ciphertext() {
                    extract_lwe_sample_from_glwe_ciphertext(
                        &total,
                        &mut coefficient,
                        MonomialDegree(layout.coefficient(slot, letter)),
                    );
                    lwe_ciphertext_add_assign(&mut count, &coefficient);
                }
                count
            })
            .collect();

        let scores = (0..ALPHABET)
            .into_par_iter()
            .map(|shift| {
                let mut score = self.new_big_lwe();
                for (letter, count) in histogram.iter().enumerate() {
                    let weight = WEIGHTS[(letter + ALPHABET - shift) % ALPHABET] as u64;
                    if weight != 0 {
                        for (s, h) in score.as_mut().iter_mut().zip(count.as_ref()) {
                            *s = s.wrapping_add(h.wrapping_mul(weight));
                        }
                    }
                }
                lwe_ciphertext_plaintext_add_assign(&mut score, Plaintext(layout.score_offset()));
                score
            })
            .collect();

        Ok(EncryptedScores { scores })
    }

    /// Key-switch a ciphertext under the big key down to the small key and
    /// round it to one of 2N positions.
    fn rotation_of(&self, input: &LweCiphertextOwned<u64>) -> Rotation {
        let p = &self.params;
        let mut small = LweCiphertext::new(0u64, p.small_lwe_size(), p.modulus());
        keyswitch_lwe_ciphertext(&self.ksk, input, &mut small);
        Rotation::of(
            small.as_view(),
            p.polynomial_size.to_blind_rotation_input_modulus_log(),
        )
    }

    /// Carry `job` forward by up to `turn` bits of the small key.
    ///
    /// A blind rotation multiplies the accumulator by `X^(−φ̃)`, where
    /// `φ̃ = body − Σ mask_i·s_i` is the position the rotation encrypts: first
    /// by `X^(−body)` in the clear, then one CMUX per key bit, each against
    /// the GGSW encryption of that bit. This is where all the time goes.
    fn advance(&self, job: &mut Job<'_>, turn: usize, scratch: &mut Scratch) {
        let n = self.params.polynomial_size.0;
        let Scratch {
            fft,
            buffers,
            difference,
        } = scratch;
        if job.done == 0 {
            for poly in job.acc.as_mut().chunks_exact_mut(n) {
                polynomial_wrapping_monic_monomial_div_assign(
                    &mut Polynomial::from_container(poly),
                    MonomialDegree(job.by.body),
                );
            }
        }
        let bits = self.bsk.as_view().into_ggsw_iter().zip(&job.by.mask);
        for (ggsw, &a) in bits.skip(job.done).take(turn) {
            if a != 0 {
                // acc += bit ⊡ (X^a·acc − acc)
                for (d, p) in difference
                    .as_mut()
                    .chunks_exact_mut(n)
                    .zip(job.acc.as_ref().chunks_exact(n))
                {
                    rotate_and_subtract(d, p, a);
                }
                add_external_product_assign_mem_optimized(
                    &mut job.acc,
                    &ggsw,
                    difference,
                    fft.as_view(),
                    buffers.stack(),
                );
            }
        }
        job.done = job.done.saturating_add(turn).min(job.by.mask.len());
    }

    /// Run every blind rotation in `jobs` to completion, on all cores.
    ///
    /// One rotation is a chain of n steps and cannot be split, but it can be
    /// handed over. So the rotations are passed around: a thread takes one,
    /// carries it [`TURN`] steps, and swaps it for whichever has been waiting
    /// longest. All of them advance at the pace of the whole machine and
    /// finish together.
    ///
    /// With no more rotations than threads none is ever waiting, so a thread
    /// that has finished a turn puts its rotation down and holds out a moment
    /// for the next thread to do the same, and they trade.
    ///
    /// Giving each thread one rotation to itself instead makes the layer as
    /// slow as its slowest thread. On a laptop with four fast cores and eight
    /// slow ones the relay measured a fifth to a quarter faster.
    fn rotate_all<'a>(&self, jobs: Vec<Job<'a>>) -> Vec<GlweCiphertextOwned<u64>> {
        let relay = Mutex::new(Relay {
            abandoned: false,
            unfinished: jobs.len(),
            finished: jobs.iter().map(|_| None).collect(),
            waiting: jobs.into_iter().enumerate().collect(),
        });
        let changed = Condvar::new();
        let relay_mutex = &relay;
        rayon::broadcast(|_| {
            // If this thread dies with a rotation in hand, the others would
            // wait for it for ever.
            let _bail = Bail(relay_mutex, &changed);
            SCRATCH.with_borrow_mut(|scratch| {
                let scratch = scratch.get_or_insert_with(|| Scratch::new(&self.params));
                let mut held: Option<(usize, Job<'a>)> = None;
                let mut last_turn = Duration::ZERO;
                loop {
                    let mut relay = lock(relay_mutex);
                    // Hand back what was just worked on…
                    let mut mine = None;
                    if let Some((index, job)) = held.take() {
                        if job.done == job.by.mask.len() {
                            relay.finished[index] = Some(job.acc);
                            relay.unfinished -= 1;
                            if relay.unfinished == 0 {
                                changed.notify_all();
                            }
                        } else {
                            relay.waiting.push_back((index, job));
                            mine = Some(index);
                        }
                    }
                    // …and take the one that has waited longest.
                    let mut put_down: Option<Instant> = None;
                    held = loop {
                        if relay.abandoned || relay.unfinished == 0 {
                            return;
                        }
                        match relay.waiting.front() {
                            // Only the one just put down. Give another thread
                            // a quarter of a turn to come by and trade; it
                            // will take this one and leave its own.
                            Some(&(index, _))
                                if Some(index) == mine
                                    && relay.waiting.len() == 1
                                    && relay.unfinished > 1
                                    && put_down.get_or_insert_with(Instant::now).elapsed()
                                        < last_turn / 4 =>
                            {
                                drop(relay);
                                std::hint::spin_loop();
                                relay = lock(relay_mutex);
                            }
                            Some(_) => break relay.waiting.pop_front(),
                            None => {
                                relay = changed.wait(relay).unwrap_or_else(PoisonError::into_inner)
                            }
                        }
                    };
                    drop(relay);
                    let (_, job) = held.as_mut().unwrap();
                    let start = Instant::now();
                    self.advance(job, TURN, scratch);
                    last_turn = start.elapsed();
                }
            })
        });
        let relay = relay.into_inner().unwrap_or_else(PoisonError::into_inner);
        let finished: Option<Vec<_>> = relay.finished.into_iter().collect();
        finished.expect("a worker gave up without panicking")
    }

    /// A polynomial in the clear, as a ciphertext anyone could have made.
    fn trivial(&self, body: &[u64]) -> GlweCiphertextOwned<u64> {
        let mut acc = self.new_glwe();
        acc.get_mut_body().as_mut().copy_from_slice(body);
        acc
    }

    /// Coefficient 0 of each ciphertext, as LWE ciphertexts under the big key.
    fn constant_terms(&self, accs: &[GlweCiphertextOwned<u64>]) -> Vec<LweCiphertextOwned<u64>> {
        accs.iter()
            .map(|acc| {
                let mut out = self.new_big_lwe();
                extract_lwe_sample_from_glwe_ciphertext(acc, &mut out, MonomialDegree(0));
                out
            })
            .collect()
    }

    /// Stage two: encrypted scores in, encrypted verdict out.
    ///
    /// Comparing all 325 pairs of scores directly would take 325 bootstraps.
    /// This takes 37 blind rotations, in three layers of 13, 12 and 12.
    ///
    /// 1. **Duels.** Shifts `2p` and `2p + 1` are compared by one bootstrap of
    ///    the difference of their scores, with a table chosen so that the
    ///    output is at once the outcome and, doubled and added to the two
    ///    scores, the winner's score. See [`layout`](super::layout). Nothing
    ///    is selected and no index is carried along: the client reads the 13
    ///    outcomes, the server goes on with 13 scores without knowing whose.
    /// 2. **Thermometers.** Blind-rotate a constant by each winner's score.
    ///    `T_s` is `+BEAT` below `N − φ̃_s` and `−BEAT` above: the score
    ///    written out in unary, as a ciphertext.
    /// 3. **Tallies.** Coefficient `N − φ̃_t` of `T_s` says whether
    ///    `φ̃_s < φ̃_t`. So for each winner `t`, add up the thermometers of the
    ///    winners *before* it and blind-rotate the sum by `N − φ̃_t`.
    ///    Coefficient 0 is now `BEAT · (wins − losses)` against all of them
    ///    at once.
    ///
    /// In the final each pair is compared exactly once, by the later of the
    /// two. How many earlier winners beat each one is the inversion table of
    /// their ranking, which pins the ranking down; the client reads the best
    /// off it without comparing anything.
    ///
    /// Layers 2 and 3 use the very same rounded positions `φ̃`, so the final
    /// is made of exact integer comparisons, with a tie counted as a loss for
    /// the later winner: a strict total order, whatever the input. Likewise a
    /// duel's outcome and its winner's score come from one and the same
    /// rounded difference.
    ///
    /// What is approximate is the rounding itself. A score lands on one of
    /// about N positions give or take five or six, so gaps below a percent or
    /// two of the full score range are a toss-up.
    pub fn blind_verdict(&self, scores: &EncryptedScores) -> EncryptedVerdict {
        assert_eq!(scores.scores.len(), ALPHABET);
        let layout = self.layout();

        // Layer 1. Scores are held at half scale, so the full-scale
        // difference is twice the difference.
        let differences: Vec<Rotation> = scores
            .scores
            .par_chunks_exact(2)
            .map(|pair| {
                let mut difference = pair[0].clone();
                for (d, b) in difference.as_mut().iter_mut().zip(pair[1].as_ref()) {
                    *d = d.wrapping_sub(*b).wrapping_mul(2);
                }
                self.rotation_of(&difference)
            })
            .collect();
        let table = self.trivial(&layout.duel_table());
        let duels = self.rotate_all(
            differences
                .iter()
                .map(|by| Job::new(table.clone(), by))
                .collect(),
        );
        let outcomes = self.constant_terms(&duels);

        // The winner of each duel, at full scale: a/2 + b/2 + 2·f(d) − 3/8.
        let winners: Vec<Rotation> = outcomes
            .par_iter()
            .zip(scores.scores.par_chunks_exact(2))
            .map(|(outcome, pair)| {
                let mut winner = outcome.clone();
                for ((w, a), b) in winner
                    .as_mut()
                    .iter_mut()
                    .zip(pair[0].as_ref())
                    .zip(pair[1].as_ref())
                {
                    *w = w.wrapping_mul(2).wrapping_add(*a).wrapping_add(*b);
                }
                lwe_ciphertext_plaintext_add_assign(
                    &mut winner,
                    Plaintext(DUEL_OFFSET.wrapping_neg()),
                );
                self.rotation_of(&winner)
            })
            .collect();

        // Layer 2. The last winner has nobody after it to be compared with,
        // so it gets no thermometer.
        let constant = self.trivial(&vec![BEAT; self.params.polynomial_size.0]);
        let thermometers = self.rotate_all(
            winners[..PAIRS - 1]
                .iter()
                .map(|by| Job::new(constant.clone(), by))
                .collect(),
        );

        // Layer 3. Running sums: winner t faces every winner before it.
        let read_at: Vec<Rotation> = winners[1..].iter().map(Rotation::mirrored).collect();
        let mut sum = self.new_glwe();
        let contests = thermometers
            .iter()
            .zip(&read_at)
            .map(|(thermometer, by)| {
                add_assign(sum.as_mut(), thermometer.as_ref());
                Job::new(sum.clone(), by)
            })
            .collect();
        let tallies = self.constant_terms(&self.rotate_all(contests));

        EncryptedVerdict {
            duels: shorten(&outcomes),
            tallies: shorten(&tallies),
        }
    }

    /// The whole computation: encrypted Caesar ciphertext in, encrypted
    /// verdict on its key out.
    pub fn crack(&self, letters: &EncryptedLetters) -> Result<EncryptedVerdict, Error> {
        Ok(self.blind_verdict(&self.blind_scores(letters)?))
    }
}

/// Round ciphertexts to 16 bits a coefficient and lay them end to end.
fn shorten(ciphertexts: &[LweCiphertextOwned<u64>]) -> Vec<u16> {
    ciphertexts
        .iter()
        .flat_map(|ct| ct.as_ref())
        .map(|long| (long.wrapping_add(1 << 47) >> 48) as u16)
        .collect()
}

/// Lock the relay; a panic elsewhere is dealt with by [`Bail`], not here.
fn lock<'m, 'a>(relay: &'m Mutex<Relay<'a>>) -> std::sync::MutexGuard<'m, Relay<'a>> {
    relay.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `acc += term`, coefficient-wise on the torus.
fn add_assign(acc: &mut [u64], term: &[u64]) {
    for (a, t) in acc.iter_mut().zip(term) {
        *a = a.wrapping_add(*t);
    }
}

/// `out = X^a · input − input` in `Z[X]/(X^N + 1)`, for `a` in `0..2N`.
fn rotate_and_subtract(out: &mut [u64], input: &[u64], a: usize) {
    let n = input.len();
    // X^N = −1, so the upper half of the range is the lower half negated.
    let (negate, a) = (a >= n, a % n);
    let (wrapped, shifted) = out.split_at_mut(a);
    // Coefficients that came round the top pick up a sign…
    for ((o, &x), &same) in wrapped.iter_mut().zip(&input[n - a..]).zip(input) {
        let x = if negate { x } else { x.wrapping_neg() };
        *o = x.wrapping_sub(same);
    }
    // …the rest just move up `a` places.
    for ((o, &x), &same) in shifted.iter_mut().zip(input).zip(&input[a..]) {
        let x = if negate { x.wrapping_neg() } else { x };
        *o = x.wrapping_sub(same);
    }
}

/// Key bits a thread applies to a rotation before passing it on. Small enough
/// that every rotation gets its share of the fast cores, large enough that
/// moving an accumulator between caches does not show.
const TURN: usize = 16;

/// A blind rotation in progress.
struct Job<'a> {
    acc: GlweCiphertextOwned<u64>,
    by: &'a Rotation,
    /// Key bits applied so far.
    done: usize,
}

impl<'a> Job<'a> {
    fn new(acc: GlweCiphertextOwned<u64>, by: &'a Rotation) -> Self {
        Self { acc, by, done: 0 }
    }
}

/// The rotations of one layer, shared between the threads working on them.
struct Relay<'a> {
    waiting: VecDeque<(usize, Job<'a>)>,
    finished: Vec<Option<GlweCiphertextOwned<u64>>>,
    unfinished: usize,
    /// A worker panicked; nobody should wait for its rotation.
    abandoned: bool,
}

/// Tells the other workers to stop if this one unwinds.
struct Bail<'r, 'a>(&'r Mutex<Relay<'a>>, &'r Condvar);

impl Drop for Bail<'_, '_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            lock(self.0).abandoned = true;
            self.1.notify_all();
        }
    }
}

/// A ciphertext under the small key after rounding to `Z_2N`: an encrypted
/// position `φ̃ = body − ⟨mask, s⟩ mod 2N`, ready to drive a blind rotation.
///
/// tfhe-rs normally rounds on the fly inside the bootstrap. Keeping the
/// rounded ciphertext lets two blind rotations use exactly the same position.
struct Rotation {
    mask: Vec<usize>,
    body: usize,
    log_modulus: CiphertextModulusLog,
}

impl Rotation {
    /// Round `input` to `2^log_modulus` positions.
    ///
    /// For a binary key the expected rounding error is a known function of
    /// the mask, so it is subtracted up front; that halves the variance of
    /// what remains.
    fn of(input: LweCiphertextView<'_, u64>, log_modulus: CiphertextModulusLog) -> Self {
        let switched =
            lwe_ciphertext_centered_binary_modulus_switch::<u64, usize, _>(input, log_modulus);
        Self {
            mask: switched.mask().collect(),
            body: switched.body(),
            log_modulus,
        }
    }

    /// The position `N − φ̃`: rotating by it brings coefficient `N − φ̃` of
    /// the accumulator down to coefficient 0.
    fn mirrored(&self) -> Self {
        let turn = 1usize << self.log_modulus.0;
        let wrap = turn - 1;
        Self {
            mask: self
                .mask
                .iter()
                .map(|&a| turn.wrapping_sub(a) & wrap)
                .collect(),
            body: (turn / 2 + turn - (self.body & wrap)) & wrap,
            log_modulus: self.log_modulus,
        }
    }
}

thread_local! {
    /// Each worker thread keeps its blind-rotation working memory between calls.
    static SCRATCH: std::cell::RefCell<Option<Scratch>> = const { std::cell::RefCell::new(None) };
}

/// Working memory for blind rotation.
struct Scratch {
    fft: Fft,
    buffers: ComputationBuffers,
    /// `X^a · acc − acc`, the input to each external product.
    difference: GlweCiphertextOwned<u64>,
}

impl Scratch {
    fn new(params: &Params) -> Self {
        let fft = Fft::new(params.polynomial_size);
        let mut buffers = ComputationBuffers::new();
        buffers.resize(
            add_external_product_assign_mem_optimized_requirement::<u64>(
                params.glwe_dimension.to_glwe_size(),
                params.polynomial_size,
                fft.as_view(),
            )
            .unaligned_bytes_required(),
        );
        let difference = GlweCiphertext::new(
            0u64,
            params.glwe_dimension.to_glwe_size(),
            params.polynomial_size,
            params.modulus(),
        );
        Self {
            fft,
            buffers,
            difference,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tfhe::core_crypto::algorithms::polynomial_algorithms::polynomial_wrapping_monic_monomial_mul;

    #[test]
    fn rotate_and_subtract_matches_the_library() {
        let n = 64;
        let input: Vec<u64> = (0..n as u64)
            .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
            .collect();
        for a in [0, 1, 5, n - 1, n, n + 1, n + 17, 2 * n - 1] {
            let mut expected = Polynomial::new(0u64, PolynomialSize(n));
            polynomial_wrapping_monic_monomial_mul(
                &mut expected,
                &Polynomial::from_container(input.as_slice()),
                MonomialDegree(a),
            );
            for (e, x) in expected.as_mut().iter_mut().zip(&input) {
                *e = e.wrapping_sub(*x);
            }
            let mut got = vec![0u64; n];
            rotate_and_subtract(&mut got, &input, a);
            assert_eq!(got, expected.into_container(), "a = {a}");
        }
    }
}
