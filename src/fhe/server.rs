//! The server: frequency analysis on letters it cannot read.

use rayon::prelude::*;
use tfhe::core_crypto::fft_impl::fft64::math::fft::Fft;
use tfhe::core_crypto::prelude::*;

use super::layout::{score_delta, Layout};
use super::{Error, Params, MAX_SLOTS};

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
    #[allow(dead_code)] // used from the next stage on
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
}

/// Per-thread working memory for blind rotation.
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
