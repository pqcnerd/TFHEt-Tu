//! The client: the only party that ever holds a secret key.

use tfhe::core_crypto::prelude::*;

use super::layout::{decode_key, score_delta, Layout};
use super::server::{EncryptedKey, EncryptedLetters, EncryptedScores, SeededEvaluationKey};
use super::Params;
use crate::caesar::ALPHABET;

/// One ciphertext of an upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// A letter of the Caesar ciphertext.
    Letter(u8),
    /// The negation of a letter; see [`layout`](super::layout). Used as padding.
    Anti(u8),
}

/// The client's secret key material.
pub struct ClientKey {
    params: Params,
    /// The small LWE key letters are encrypted under.
    lwe_sk: LweSecretKeyOwned<u64>,
    /// The GLWE key that blind rotation outputs under.
    glwe_sk: GlweSecretKeyOwned<u64>,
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
            lwe_sk,
            glwe_sk,
        }
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The public material the server computes with.
    ///
    /// * a bootstrapping key: GGSW encryptions of each bit of the small LWE key
    ///   under the GLWE key, which is what lets the server blind-rotate;
    /// * a key-switching key from the big (flattened GLWE) key back to the
    ///   small one, so the output of one bootstrap can feed the next.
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

    /// Encrypt the letters of a Caesar ciphertext, one LWE ciphertext each.
    pub fn encrypt_letters(&self, letters: &[u8]) -> EncryptedLetters {
        let slots: Vec<Slot> = letters.iter().map(|&l| Slot::Letter(l)).collect();
        self.encrypt_slots(&slots)
    }

    /// Encrypt an arbitrary sequence of letters and anti-letters.
    pub fn encrypt_slots(&self, slots: &[Slot]) -> EncryptedLetters {
        let p = &self.params;
        let layout = Layout::new(p.polynomial_size.0);
        let phases: Vec<u64> = slots
            .iter()
            .map(|slot| match *slot {
                Slot::Letter(l) => layout.letter_phase(l),
                Slot::Anti(l) => layout.anti_letter_phase(l),
            })
            .collect();

        let mut seeder = new_seeder();
        let seeder = seeder.as_mut();
        let mut list = SeededLweCiphertextList::new(
            0u64,
            p.small_lwe_size(),
            LweCiphertextCount(slots.len()),
            seeder.seed().into(),
            p.modulus(),
        );
        // tfhe-rs refuses to fork its CSPRNG zero ways.
        if !slots.is_empty() {
            encrypt_seeded_lwe_ciphertext_list(
                &self.lwe_sk,
                &mut list,
                &PlaintextList::from_container(phases),
                p.lwe_noise,
                seeder,
            );
        }
        EncryptedLetters { list }
    }

    /// Decrypt the server's answer: the shift it believes was used.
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
        let layout = Layout::new(self.params.polynomial_size.0);
        let mut plain = PlaintextList::new(0u64, PlaintextCount(self.params.polynomial_size.0));
        decrypt_glwe_ciphertext(&self.glwe_sk, &scores.sum, &mut plain);
        std::array::from_fn(|shift| plain.as_ref()[layout.score_index(shift)])
    }

    /// Decrypt the 26 scores, rounded to whole score units.
    pub fn decrypt_scores(&self, scores: &EncryptedScores) -> [i64; ALPHABET] {
        let delta = score_delta(scores.slots) as i128;
        self.decrypt_score_phases(scores).map(|phase| {
            // Scores are small and non-negative, but noise can push a phase
            // just below zero, so decode as a signed torus element.
            let signed = phase as i64 as i128;
            ((signed + delta / 2).div_euclid(delta)) as i64
        })
    }
}
