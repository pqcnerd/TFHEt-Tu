//! Cryptographic parameters.
//!
//! Security rests on two (R)LWE instances: the GLWE key the client encrypts
//! letters under and blind rotation outputs under, and the "small" LWE key
//! that scores are switched to before each blind rotation. Both instances —
//! dimension, ring degree, noise distribution — and the decomposition bases
//! are one of tfhe-rs's own parameter sets, unchanged. It targets 128-bit
//! security.
//!
//! Which set is a question of speed only. What a blind rotation costs is
//! nearly the same for every set at this security level, but a ring of
//! degree 1024 at rank 2 is about a quarter cheaper than degree 2048 at
//! rank 1, for the same total dimension and the same noise. The price is
//! half as many positions to tell scores apart with.

use tfhe::core_crypto::prelude::*;
use tfhe::shortint::parameters::v1_4::V1_4_PARAM_MESSAGE_2_CARRY_1_KS_PBS_GAUSSIAN_2M128 as TFHE_RS_SET;

/// Everything both sides must agree on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Params {
    /// Dimension `n` of the small LWE key. One blind-rotation step per coefficient.
    pub lwe_dimension: LweDimension,
    /// GLWE dimension `k`.
    pub glwe_dimension: GlweDimension,
    /// Ring degree `N`; blind rotation works in `Z[X]/(X^N + 1)`.
    pub polynomial_size: PolynomialSize,
    /// Noise of ciphertexts under the small LWE key.
    pub lwe_noise: DynamicDistribution<u64>,
    /// Noise of ciphertexts under the GLWE key.
    pub glwe_noise: DynamicDistribution<u64>,
    /// Gadget decomposition of the bootstrapping key.
    pub pbs_base_log: DecompositionBaseLog,
    pub pbs_level: DecompositionLevelCount,
    /// Gadget decomposition of the key-switching key.
    pub ks_base_log: DecompositionBaseLog,
    pub ks_level: DecompositionLevelCount,
}

impl Params {
    /// tfhe-rs `PARAM_MESSAGE_2_CARRY_1_KS_PBS_GAUSSIAN_2M128`:
    /// `n = 884`, `k = 2`, `N = 1024`, q = 2^64.
    pub const DEFAULT: Params = Params {
        lwe_dimension: TFHE_RS_SET.lwe_dimension,
        glwe_dimension: TFHE_RS_SET.glwe_dimension,
        polynomial_size: TFHE_RS_SET.polynomial_size,
        lwe_noise: TFHE_RS_SET.lwe_noise_distribution,
        glwe_noise: TFHE_RS_SET.glwe_noise_distribution,
        pbs_base_log: TFHE_RS_SET.pbs_base_log,
        pbs_level: TFHE_RS_SET.pbs_level,
        ks_base_log: TFHE_RS_SET.ks_base_log,
        ks_level: TFHE_RS_SET.ks_level,
    };

    /// Ciphertexts live on the discretised torus `Z / 2^64 Z`.
    pub fn modulus(&self) -> CiphertextModulus<u64> {
        CiphertextModulus::new_native()
    }

    /// Size of a ciphertext under the small key.
    pub fn small_lwe_size(&self) -> LweSize {
        self.lwe_dimension.to_lwe_size()
    }

    /// Dimension of the "big" LWE key: the GLWE key read as a flat vector.
    pub fn big_lwe_dimension(&self) -> LweDimension {
        self.glwe_dimension
            .to_equivalent_lwe_dimension(self.polynomial_size)
    }

    /// Size of a ciphertext sample-extracted from a GLWE ciphertext.
    pub fn big_lwe_size(&self) -> LweSize {
        self.big_lwe_dimension().to_lwe_size()
    }
}

impl Default for Params {
    fn default() -> Self {
        Self::DEFAULT
    }
}
