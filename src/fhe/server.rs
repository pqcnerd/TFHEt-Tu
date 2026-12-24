//! The server: frequency analysis on letters it cannot read.

use rayon::prelude::*;
use tfhe::core_crypto::fft_impl::fft64::math::fft::Fft;
use tfhe::core_crypto::prelude::*;

use super::layout::{key_half_step, score_delta, Layout, WIN};
use super::{Error, Params, MAX_SLOTS};
use crate::caesar::ALPHABET;

/// The evaluation key as it travels: masks replaced by a CSPRNG seed.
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

/// A Caesar ciphertext, encrypted letter by letter under the small LWE key.
pub struct EncryptedLetters {
    pub list: SeededLweCiphertextListOwned<u64>,
}

/// All 26 scores, as coefficients of a single GLWE ciphertext.
pub struct EncryptedScores {
    /// `Σ_i T · X^(−c_i)`; coefficient [`Layout::score_index`]`(s)` holds `S(s)`.
    pub sum: GlweCiphertextOwned<u64>,
    /// How many ciphertexts were summed, which fixes the score scale.
    pub slots: usize,
}

/// The most likely shift, as an element of `Z_26` on the torus, encrypted
/// under the big LWE key.
pub struct EncryptedKey {
    pub ct: LweCiphertextOwned<u64>,
}

impl SeededEvaluationKey {
    /// Check the key against `params`, regenerate its masks and move the
    /// bootstrapping key to the Fourier domain.
    pub fn expand(self, params: Params) -> Result<EvaluationKey, Error> {
        let bsk = &self.bsk;
        if bsk.input_lwe_dimension() != params.lwe_dimension
            || bsk.glwe_size() != params.glwe_dimension.to_glwe_size()
            || bsk.polynomial_size() != params.polynomial_size
            || bsk.decomposition_base_log() != params.pbs_base_log
            || bsk.decomposition_level_count() != params.pbs_level
            || bsk.ciphertext_modulus() != params.modulus()
        {
            return Err(Error::Malformed("bootstrapping key"));
        }
        let ksk = &self.ksk;
        if ksk.input_key_lwe_dimension() != params.big_lwe_dimension()
            || ksk.output_key_lwe_dimension() != params.lwe_dimension
            || ksk.decomposition_base_log() != params.ks_base_log
            || ksk.decomposition_level_count() != params.ks_level
            || ksk.ciphertext_modulus() != params.modulus()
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

    /// Blind-rotate `table` by the phase of `input` (a ciphertext under the
    /// small key), giving a GLWE encryption of `table · X^(−φ̃)`.
    fn blind_rotate(
        &self,
        input: LweCiphertextView<'_, u64>,
        table: &[u64],
        scratch: &mut Scratch,
    ) -> GlweCiphertextOwned<u64> {
        let p = &self.params;
        // A trivial GLWE encryption of the table: zero mask, table as body.
        let mut acc = GlweCiphertext::new(
            0u64,
            p.glwe_dimension.to_glwe_size(),
            p.polynomial_size,
            p.modulus(),
        );
        acc.get_mut_body().as_mut().copy_from_slice(table);

        // Round the phase to one of 2N positions. For a binary key the
        // expected rounding error is known to the server and can be removed
        // up front, which halves the variance of what is left.
        let switched = lwe_ciphertext_centered_binary_modulus_switch::<u64, usize, _>(
            input,
            p.polynomial_size.to_blind_rotation_input_modulus_log(),
        );
        blind_rotate_assign_mem_optimized(
            &switched,
            &mut acc,
            &self.bsk,
            scratch.fft.as_view(),
            scratch.buffers.stack(),
        );
        acc
    }

    /// Stage one: turn encrypted letters into encrypted scores.
    ///
    /// One blind rotation of the score table per letter, then a sum. No
    /// histogram is ever built; the rotated table *is* the letter's row of
    /// score contributions.
    pub fn blind_scores(&self, letters: &EncryptedLetters) -> Result<EncryptedScores, Error> {
        let p = &self.params;
        let list = &letters.list;
        if list.lwe_size() != p.small_lwe_size() || list.ciphertext_modulus() != p.modulus() {
            return Err(Error::Malformed("letter ciphertexts"));
        }
        let slots = list.lwe_ciphertext_count().0;
        match slots {
            0 => return Err(Error::Empty),
            s if s > MAX_SLOTS => return Err(Error::TooLong { slots }),
            _ => {}
        }

        let table = self.layout().score_table(score_delta(slots));
        let expanded = list.clone().par_decompress_into_lwe_ciphertext_list();
        let zero = || {
            GlweCiphertext::new(
                0u64,
                p.glwe_dimension.to_glwe_size(),
                p.polynomial_size,
                p.modulus(),
            )
        };

        let sum = expanded
            .as_ref()
            .par_chunks_exact(p.small_lwe_size().0)
            .map_init(
                || Scratch::new(p),
                |scratch, ct| {
                    let ct = LweCiphertext::from_container(ct, p.modulus());
                    self.blind_rotate(ct, &table, scratch)
                },
            )
            .reduce(zero, |mut a, b| {
                glwe_ciphertext_add_assign(&mut a, &b);
                a
            });

        Ok(EncryptedScores { sum, slots })
    }

    /// Bootstrap the sign of a ciphertext under the big key.
    ///
    /// The output has phase `+amplitude` if the input phase lies in the upper
    /// half-turn `[0, 1/2)` and `−amplitude` otherwise. The table is constant,
    /// and a constant is exactly what `X^N = −1` wants: no padding bit, no
    /// wasted half of the torus, and the low bits of the input simply fall
    /// away in the rounding.
    fn sign_bootstrap(
        &self,
        input: &LweCiphertextOwned<u64>,
        amplitude: u64,
        scratch: &mut Scratch,
    ) -> LweCiphertextOwned<u64> {
        let p = &self.params;
        let mut small = LweCiphertext::new(0u64, p.small_lwe_size(), p.modulus());
        keyswitch_lwe_ciphertext(&self.ksk, input, &mut small);

        scratch.table.fill(amplitude);
        let table = std::mem::take(&mut scratch.table);
        let rotated = self.blind_rotate(small.as_view(), &table, scratch);
        scratch.table = table;

        let mut out = LweCiphertext::new(0u64, p.big_lwe_size(), p.modulus());
        extract_lwe_sample_from_glwe_ciphertext(&rotated, &mut out, MonomialDegree(0));
        out
    }

    /// Stage two: turn encrypted scores into an encryption of the best shift.
    ///
    /// A round-robin tournament, two bootstraps deep:
    ///
    /// 1. For each of the 325 pairs `s < t`, bootstrap the sign of
    ///    `S(s) − S(t)`. The result `±WIN` says who won the duel.
    /// 2. For each shift, add up its 25 duels (negating those it fought as
    ///    `t`). It is the maximum iff it won them all, iff the tally exceeds
    ///    24 wins — one more sign bootstrap, whose amplitude is chosen so the
    ///    output is `s/26` for the winner and `0` for everyone else.
    ///
    /// Each duel is counted once and shared by both sides, so at most one
    /// shift can win all 25. Summing the 26 outputs gives the key.
    ///
    /// The comparison is approximate: rounding to 2N positions and the noise
    /// of the scores blur gaps below a percent or two of the score range.
    /// Scores that close are a toss-up anyway, and if no shift wins every
    /// duel the result is 0.
    pub fn blind_argmax(&self, scores: &EncryptedScores) -> EncryptedKey {
        let p = &self.params;
        let layout = self.layout();
        assert_eq!(scores.sum.polynomial_size(), p.polynomial_size);
        assert_eq!(scores.sum.glwe_size(), p.glwe_dimension.to_glwe_size());

        // Pull the 26 scores out of the GLWE ciphertext as LWE ciphertexts.
        let score: Vec<LweCiphertextOwned<u64>> = (0..ALPHABET)
            .map(|shift| {
                let mut out = LweCiphertext::new(0u64, p.big_lwe_size(), p.modulus());
                extract_lwe_sample_from_glwe_ciphertext(
                    &scores.sum,
                    &mut out,
                    MonomialDegree(layout.score_index(shift)),
                );
                out
            })
            .collect();

        // Round one: every pair duels once.
        let pairs: Vec<(usize, usize)> = (0..ALPHABET)
            .flat_map(|s| (s + 1..ALPHABET).map(move |t| (s, t)))
            .collect();
        let duels: Vec<LweCiphertextOwned<u64>> = pairs
            .par_iter()
            .map_init(
                || Scratch::new(p),
                |scratch, &(s, t)| {
                    let mut gap = score[s].clone();
                    lwe_ciphertext_sub_assign(&mut gap, &score[t]);
                    self.sign_bootstrap(&gap, WIN, scratch)
                },
            )
            .collect();

        // Round two: did this shift win all of its duels? Shift 0 would
        // contribute zero either way, so it needs no bootstrap.
        let verdicts: Vec<LweCiphertextOwned<u64>> = (1..ALPHABET)
            .into_par_iter()
            .map_init(
                || Scratch::new(p),
                |scratch, shift| {
                    let mut tally = LweCiphertext::new(0u64, p.big_lwe_size(), p.modulus());
                    for (duel, &(s, t)) in duels.iter().zip(&pairs) {
                        if s == shift {
                            lwe_ciphertext_add_assign(&mut tally, duel);
                        } else if t == shift {
                            lwe_ciphertext_sub_assign(&mut tally, duel);
                        }
                    }
                    let threshold = (ALPHABET as u64 - 2) * WIN;
                    lwe_ciphertext_plaintext_sub_assign(&mut tally, Plaintext(threshold));

                    let half = key_half_step(shift);
                    let mut verdict = self.sign_bootstrap(&tally, half, scratch);
                    lwe_ciphertext_plaintext_add_assign(&mut verdict, Plaintext(half));
                    verdict
                },
            )
            .collect();

        let mut key = LweCiphertext::new(0u64, p.big_lwe_size(), p.modulus());
        for verdict in &verdicts {
            lwe_ciphertext_add_assign(&mut key, verdict);
        }
        EncryptedKey { ct: key }
    }

    /// The whole computation: encrypted Caesar ciphertext in, encrypted key out.
    pub fn crack(&self, letters: &EncryptedLetters) -> Result<EncryptedKey, Error> {
        Ok(self.blind_argmax(&self.blind_scores(letters)?))
    }
}

/// Per-thread working memory for blind rotation.
struct Scratch {
    fft: Fft,
    buffers: ComputationBuffers,
    /// Reusable storage for a constant lookup table.
    table: Vec<u64>,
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
        Self {
            fft,
            buffers,
            table: vec![0; params.polynomial_size.0],
        }
    }
}
