//! The server: frequency analysis on letters it cannot read.
//!
//! Two stages. [`blind_scores`](EvaluationKey::blind_scores) is linear and
//! costs next to nothing. [`blind_argmax`](EvaluationKey::blind_argmax) is the
//! only place a bootstrap happens: 77 blind rotations in three layers.

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tfhe::core_crypto::fft_impl::fft64::math::fft::Fft;
use tfhe::core_crypto::prelude::*;

use super::layout::{key_half_step, Layout, WIN};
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

/// The 26 scores, one LWE ciphertext each under the big key, as phases on the
/// upper half-turn.
pub struct EncryptedScores {
    pub scores: Vec<LweCiphertextOwned<u64>>,
}

/// The most likely shift, as an element of `Z_26` on the torus, encrypted
/// under the big LWE key.
#[derive(Serialize, Deserialize)]
pub struct EncryptedKey {
    pub ct: LweCiphertextOwned<u64>,
}

impl EncryptedKey {
    /// Whether this ciphertext has the shape `params` says an answer has.
    pub fn fits(&self, params: &Params) -> bool {
        self.ct.lwe_size() == params.big_lwe_size()
            && self.ct.ciphertext_modulus() == params.modulus()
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
    /// The result is each score scaled by the client's `δ` and lifted by the
    /// guard band, so it sits on the upper half-turn ready for the argmax.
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
                lwe_ciphertext_plaintext_add_assign(&mut score, Plaintext(layout.guard()));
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

    /// Multiply each accumulator by `X^(−φ̃)`, where `φ̃` is the position its
    /// rotation encrypts. One rotation is a chain of n CMUXes, each against the
    /// GGSW encryption of one bit of the small key; the rotations are
    /// independent of each other and run in parallel.
    ///
    /// This is where all the time goes. Measured alternatives that did not
    /// help: walking the 60 MB bootstrapping key in cache-sized blocks shared
    /// by all threads (the loop is bound by FFT throughput, not memory), and a
    /// work-stealing queue of partial rotations to keep fast cores from idling
    /// behind slow ones (within noise of this).
    fn blind_rotate_all(&self, accs: &mut [GlweCiphertextOwned<u64>], rotations: &[Rotation]) {
        assert_eq!(accs.len(), rotations.len());
        accs.par_iter_mut()
            .zip(rotations)
            .for_each(|(acc, rotation)| {
                SCRATCH.with_borrow_mut(|scratch| {
                    let Scratch { fft, buffers } =
                        scratch.get_or_insert_with(|| Scratch::new(&self.params));
                    blind_rotate_assign_mem_optimized(
                        rotation,
                        acc,
                        &self.bsk,
                        fft.as_view(),
                        buffers.stack(),
                    );
                })
            });
    }

    /// The constant polynomial `amplitude · (1 + X + … + X^(N−1))`, trivially
    /// encrypted.
    ///
    /// Blind-rotated by `φ̃`, coefficient `k` becomes `+amplitude` if
    /// `k + φ̃ < N` and `−amplitude` otherwise (for `φ̃` in the upper half-turn;
    /// the lower one negates everything). Read as a whole that is a
    /// thermometer of `φ̃`; read at coefficient 0 it is the sign of the phase.
    fn constant(&self, amplitude: u64) -> GlweCiphertextOwned<u64> {
        let mut acc = self.new_glwe();
        acc.get_mut_body().as_mut().fill(amplitude);
        acc
    }

    /// Coefficient 0 of `acc`, as an LWE ciphertext under the big key.
    fn constant_term(&self, acc: &GlweCiphertextOwned<u64>) -> LweCiphertextOwned<u64> {
        let mut out = self.new_big_lwe();
        extract_lwe_sample_from_glwe_ciphertext(acc, &mut out, MonomialDegree(0));
        out
    }

    /// Stage two: encrypted scores in, an encryption of the best shift out.
    ///
    /// Comparing all 325 pairs of scores directly would take 325 bootstraps.
    /// Blind rotation does it in 52, because a rotated polynomial can be read
    /// at a position that is itself encrypted:
    ///
    /// 1. **Thermometers.** Blind-rotate a constant by each score. `T_t` is
    ///    `+WIN` below `N − φ̃_t` and `−WIN` above: score `t` written out in
    ///    unary, as a ciphertext.
    /// 2. **Tallies.** Coefficient `N − 1 − φ̃_s` of `T_t` says whether
    ///    `φ̃_t ≤ φ̃_s`, and of `X^(−1)·T_t` whether `φ̃_t < φ̃_s`. So for each
    ///    shift `s`, add up the thermometers of all the others — shifted by
    ///    one position for those with a smaller index, which settles ties —
    ///    and blind-rotate the *sum* by `N − 1 − φ̃_s`. Coefficient 0 is now
    ///    `WIN · (wins − losses)` over all 25 opponents at once.
    /// 3. **Verdicts.** A shift is the maximum iff it won all 25, iff its
    ///    tally exceeds `24·WIN`. One sign bootstrap each, with the amplitude
    ///    chosen so the output is `s/26` for the winner and `0` otherwise.
    ///
    /// Summing the verdicts gives the key. Both layers of comparison use the
    /// very same rounded positions `φ̃`, so the comparisons are exact integer
    /// comparisons with ties going to the smaller shift: a strict total order,
    /// hence exactly one winner, whatever the input.
    ///
    /// What is approximate is the rounding itself. A score lands on one of
    /// about N positions give or take five, so gaps below a percent or two of
    /// the full score range are a toss-up.
    pub fn blind_argmax(&self, scores: &EncryptedScores) -> EncryptedKey {
        let n = self.params.polynomial_size.0;
        assert_eq!(scores.scores.len(), ALPHABET);

        // Layer 1.
        let positions: Vec<Rotation> = scores
            .scores
            .par_iter()
            .map(|score| self.rotation_of(score))
            .collect();
        let mut thermometers = vec![self.constant(WIN); ALPHABET];
        self.blind_rotate_all(&mut thermometers, &positions);

        // Layer 2.
        let mut sums: Vec<GlweCiphertextOwned<u64>> = (0..ALPHABET)
            .into_par_iter()
            .map(|shift| {
                let mut sum = self.new_glwe();
                for (other, thermometer) in thermometers.iter().enumerate() {
                    let polys = sum.as_mut().chunks_exact_mut(n);
                    let terms = thermometer.as_ref().chunks_exact(n);
                    match other.cmp(&shift) {
                        std::cmp::Ordering::Equal => {}
                        std::cmp::Ordering::Greater => {
                            polys.zip(terms).for_each(|(a, t)| add_assign(a, t))
                        }
                        std::cmp::Ordering::Less => polys
                            .zip(terms)
                            .for_each(|(a, t)| add_assign_divided_by_x(a, t)),
                    }
                }
                sum
            })
            .collect();
        let mirrored: Vec<Rotation> = positions.iter().map(Rotation::mirrored).collect();
        self.blind_rotate_all(&mut sums, &mirrored);

        // Layer 3. Shift 0 would contribute zero either way, so it is skipped.
        let threshold = (ALPHABET as u64 - 2) * WIN;
        let tallies: Vec<Rotation> = sums[1..]
            .par_iter()
            .map(|sum| {
                let mut tally = self.constant_term(sum);
                lwe_ciphertext_plaintext_sub_assign(&mut tally, Plaintext(threshold));
                self.rotation_of(&tally)
            })
            .collect();
        let mut verdicts: Vec<GlweCiphertextOwned<u64>> = (1..ALPHABET)
            .map(|shift| self.constant(key_half_step(shift)))
            .collect();
        self.blind_rotate_all(&mut verdicts, &tallies);

        let mut key = self.new_big_lwe();
        for (verdict, shift) in verdicts.iter().zip(1..) {
            lwe_ciphertext_add_assign(&mut key, &self.constant_term(verdict));
            lwe_ciphertext_plaintext_add_assign(&mut key, Plaintext(key_half_step(shift)));
        }
        EncryptedKey { ct: key }
    }

    /// The whole computation: encrypted Caesar ciphertext in, encrypted key out.
    pub fn crack(&self, letters: &EncryptedLetters) -> Result<EncryptedKey, Error> {
        Ok(self.blind_argmax(&self.blind_scores(letters)?))
    }
}

/// `acc += term`, coefficient-wise on the torus.
fn add_assign(acc: &mut [u64], term: &[u64]) {
    for (a, t) in acc.iter_mut().zip(term) {
        *a = a.wrapping_add(*t);
    }
}

/// `acc += term · X^(−1)` in `Z[X]/(X^N + 1)`: every coefficient moves down
/// one place and the constant term comes back at the top, negated.
fn add_assign_divided_by_x(acc: &mut [u64], term: &[u64]) {
    let last = acc.len() - 1;
    add_assign(&mut acc[..last], &term[1..]);
    acc[last] = acc[last].wrapping_sub(term[0]);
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

    /// The position `N − 1 − φ̃`.
    fn mirrored(&self) -> Self {
        let turn = 1usize << self.log_modulus.0;
        let wrap = turn - 1;
        Self {
            mask: self
                .mask
                .iter()
                .map(|&a| turn.wrapping_sub(a) & wrap)
                .collect(),
            body: (turn / 2 + turn - 1 - (self.body & wrap)) & wrap,
            log_modulus: self.log_modulus,
        }
    }
}

impl ModulusSwitchedLweCiphertext<usize> for Rotation {
    fn log_modulus(&self) -> CiphertextModulusLog {
        self.log_modulus
    }

    fn lwe_dimension(&self) -> LweDimension {
        LweDimension(self.mask.len())
    }

    fn body(&self) -> usize {
        self.body
    }

    fn mask(&self) -> impl ExactSizeIterator<Item = usize> + '_ {
        self.mask.iter().copied()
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
}

impl Scratch {
    fn new(params: &Params) -> Self {
        let fft = Fft::new(params.polynomial_size);
        let mut buffers = ComputationBuffers::new();
        buffers.resize(
            blind_rotate_assign_mem_optimized_requirement::<u64>(
                params.glwe_dimension.to_glwe_size(),
                params.polynomial_size,
                fft.as_view(),
            )
            .unaligned_bytes_required(),
        );
        Self { fft, buffers }
    }
}
