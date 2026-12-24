//! The client: the only party that ever holds a secret key.

use serde::{Deserialize, Serialize};
use tfhe::core_crypto::prelude::*;

use super::layout::{decode_key, Layout};
use super::server::{EncryptedKey, EncryptedLetters, EncryptedScores, SeededEvaluationKey};
use super::{Params, MAX_CIPHERTEXTS};
use crate::caesar::ALPHABET;

/// The client's secret key material.
#[derive(Serialize, Deserialize)]
pub struct ClientKey {
    /// Not stored: there is one parameter set, named by [`crate::wire::PROTOCOL`].
    #[serde(skip)]
    params: Params,
    /// The ring key letters are encrypted under, and the answer comes back under.
    glwe_sk: GlweSecretKeyOwned<u64>,
    /// The small key bootstraps run over. The client never encrypts under it;
    /// it exists only inside the evaluation key.
    lwe_sk: LweSecretKeyOwned<u64>,
}

/// A fresh random 128-bit identifier, for naming an evaluation key.
pub fn random_id() -> u128 {
    new_seeder().seed().0
}

impl ClientKey {
    /// Sample fresh binary secret keys.
    pub fn generate(params: Params) -> Self {
        let mut seeder = new_seeder();
        let mut secret = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
        let lwe_sk =
            allocate_and_generate_new_binary_lwe_secret_key(params.lwe_dimension, &mut secret);
        let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
            params.glwe_dimension,
            params.polynomial_size,
            &mut secret,
        );
        Self {
            params,
            glwe_sk,
            lwe_sk,
        }
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    fn layout(&self) -> Layout {
        Layout::new(self.params.polynomial_size.0)
    }

    /// How many letters fit in the largest upload the server accepts.
    pub fn max_letters(&self) -> usize {
        MAX_CIPHERTEXTS * self.layout().letters_per_ciphertext()
    }

    /// The public material the server computes with.
    ///
    /// * a bootstrapping key: GGSW encryptions of each bit of the small LWE key
    ///   under the ring key, which is what lets the server blind-rotate;
    /// * a key-switching key from the ring key (read as a flat LWE key) down
    ///   to the small one, so a ciphertext can enter a bootstrap.
    ///
    /// Both are sent seeded: the uniformly random masks are replaced by the
    /// seed of the CSPRNG that produced them.
    pub fn evaluation_key(&self) -> SeededEvaluationKey {
        let p = &self.params;
        let mut seeder = new_seeder();
        let seeder = seeder.as_mut();
        let bsk = par_allocate_and_generate_new_seeded_lwe_bootstrap_key(
            &self.lwe_sk,
            &self.glwe_sk,
            p.pbs_base_log,
            p.pbs_level,
            p.glwe_noise,
            p.modulus(),
            seeder,
        );
        let ksk = allocate_and_generate_new_seeded_lwe_keyswitch_key(
            &self.glwe_sk.as_lwe_secret_key(),
            &self.lwe_sk,
            p.ks_base_log,
            p.ks_level,
            p.lwe_noise,
            p.modulus(),
            seeder,
        );
        SeededEvaluationKey { bsk, ksk }
    }

    /// Encrypt the letters of a Caesar ciphertext in as few ring ciphertexts
    /// as they fit in.
    ///
    /// Letters beyond [`max_letters`](Self::max_letters) are left out; the
    /// analysis has long since converged by then.
    pub fn encrypt_letters(&self, letters: &[u8]) -> EncryptedLetters {
        let per = self.layout().letters_per_ciphertext();
        self.encrypt_letters_padded(letters, letters.len().div_ceil(per).max(1))
    }

    /// Encrypt the letters into exactly `ciphertexts` ring ciphertexts.
    ///
    /// Unused slots are zero and indistinguishable from used ones, so the
    /// upload reveals only that the text has at most this many slots' worth of
    /// letters.
    pub fn encrypt_letters_padded(&self, letters: &[u8], ciphertexts: usize) -> EncryptedLetters {
        let p = &self.params;
        let layout = self.layout();
        let per = layout.letters_per_ciphertext();
        assert!((1..=MAX_CIPHERTEXTS).contains(&ciphertexts));
        let letters = &letters[..letters.len().min(ciphertexts * per)];

        // One score unit, sized so that this text's scores fill the range.
        let delta = layout.score_delta(letters.len());
        let mut plain = Vec::with_capacity(ciphertexts * p.polynomial_size.0);
        let mut chunks = letters.chunks(per);
        for _ in 0..ciphertexts {
            plain.extend(layout.one_hot(chunks.next().unwrap_or(&[]), delta));
        }

        let mut seeder = new_seeder();
        let seeder = seeder.as_mut();
        let mut list = SeededGlweCiphertextList::new(
            0u64,
            p.glwe_dimension.to_glwe_size(),
            p.polynomial_size,
            GlweCiphertextCount(ciphertexts),
            seeder.seed().into(),
            p.modulus(),
        );
        encrypt_seeded_glwe_ciphertext_list(
            &self.glwe_sk,
            &mut list,
            &PlaintextList::from_container(plain),
            p.glwe_noise,
            seeder,
        );
        EncryptedLetters { list }
    }

    /// Decrypt the server's answer: the shift it believes was used.
    ///
    /// Panics if the ciphertext has the wrong size for this key; check with
    /// [`EncryptedKey::fits`] first if it came from somewhere untrusted.
    pub fn decrypt_key(&self, key: &EncryptedKey) -> u8 {
        let phase = decrypt_lwe_ciphertext(&self.glwe_sk.as_lwe_secret_key(), &key.ct);
        decode_key(phase.0)
    }

    /// Decrypt the raw phases of the 26 scores.
    ///
    /// The protocol never does this — the scores stay on the server and only
    /// the key comes back. It exists so tests can check the blind computation
    /// against the plaintext one and measure its noise.
    pub fn decrypt_score_phases(&self, scores: &EncryptedScores) -> [u64; ALPHABET] {
        let big_sk = self.glwe_sk.as_lwe_secret_key();
        std::array::from_fn(|shift| decrypt_lwe_ciphertext(&big_sk, &scores.scores[shift]).0)
    }

    /// Decrypt the 26 scores of a text of `letters` letters, rounded to whole
    /// score units.
    pub fn decrypt_scores(&self, scores: &EncryptedScores, letters: usize) -> [u64; ALPHABET] {
        let layout = self.layout();
        let delta = layout.score_delta(letters);
        self.decrypt_score_phases(scores)
            .map(|phase| (phase.wrapping_sub(layout.guard()).wrapping_add(delta / 2)) / delta)
    }
}
