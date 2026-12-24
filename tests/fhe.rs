//! The encrypted computation, checked against the plaintext reference.
//!
//! Key generation takes a second or two, so every test shares one key pair.

use std::sync::LazyLock;

use et_tu::caesar::{self, ALPHABET};
use et_tu::fhe::layout::score_delta;
use et_tu::fhe::{ClientKey, Error, EvaluationKey, Params, Slot, MAX_SLOTS};
use et_tu::{sample, scoring};

struct Keys {
    client: ClientKey,
    server: EvaluationKey,
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let client = ClientKey::generate(Params::DEFAULT);
    let server = client
        .evaluation_key()
        .expand(Params::DEFAULT)
        .expect("a freshly generated key matches its own parameters");
    Keys { client, server }
});

/// Signed distance between two torus elements, as a fraction of a turn.
fn torus_distance(a: u64, b: u64) -> f64 {
    a.wrapping_sub(b) as i64 as f64 / 2f64.powi(64)
}

#[test]
fn short_inputs_score_exactly() {
    // With a dozen letters one score unit is far above the noise, so the
    // decrypted scores must equal the reference exactly. Between them the
    // inputs use every letter of the alphabet.
    for text in [
        "abcdefghijklm",
        "nopqrstuvwxyz",
        "ettubrute",
        "zzzzzzzz",
        "e",
    ] {
        let letters = caesar::letters(text);
        let encrypted = KEYS.client.encrypt_letters(&letters);
        let scores = KEYS.server.blind_scores(&encrypted).unwrap();
        assert_eq!(scores.slots, letters.len());
        let expected = scoring::scores(&letters).map(|s| s as i64);
        assert_eq!(KEYS.client.decrypt_scores(&scores), expected, "{text}");
    }
}

#[test]
fn long_inputs_score_within_noise() {
    let ciphertext = caesar::encrypt(sample::ANTONY, 3);
    let letters = &caesar::letters(&ciphertext)[..500];
    let scores = KEYS
        .server
        .blind_scores(&KEYS.client.encrypt_letters(letters))
        .unwrap();

    let delta = score_delta(letters.len());
    let expected = scoring::scores(letters);
    let phases = KEYS.client.decrypt_score_phases(&scores);
    let errors: Vec<f64> = (0..ALPHABET)
        .map(|s| torus_distance(phases[s], expected[s].wrapping_mul(delta)))
        .collect();
    let rms = (errors.iter().map(|e| e * e).sum::<f64>() / ALPHABET as f64).sqrt();
    let per_rotation = rms / (letters.len() as f64).sqrt();
    println!(
        "score noise over {} letters: 2^{:.2} of a turn ({:.2} score units); \
         2^{:.2} per blind rotation",
        letters.len(),
        rms.log2(),
        rms * 2f64.powi(64) / delta as f64,
        per_rotation.log2(),
    );
    // The noise of one blind rotation is about 2^-14.5 of a turn for these
    // parameters. Leave a factor of two for the estimate being rough.
    assert!(
        per_rotation < 2f64.powf(-13.5),
        "2^{:.2}",
        per_rotation.log2()
    );

    // Noise or not, the right key is far ahead of every other.
    let decrypted = KEYS.client.decrypt_scores(&scores).map(|s| s.max(0) as u64);
    assert_eq!(scoring::best_shift(&decrypted), 3);
}

#[test]
fn anti_letters_cancel_letters() {
    let letters = caesar::letters("caesar");
    let mut slots: Vec<Slot> = letters.iter().map(|&l| Slot::Letter(l)).collect();
    for l in [0u8, 4, 25, 16] {
        slots.push(Slot::Letter(l));
        slots.push(Slot::Anti(l));
    }
    let scores = KEYS
        .server
        .blind_scores(&KEYS.client.encrypt_slots(&slots))
        .unwrap();
    assert_eq!(scores.slots, slots.len());
    let expected = scoring::scores(&letters).map(|s| s as i64);
    assert_eq!(KEYS.client.decrypt_scores(&scores), expected);
}

#[test]
fn refuses_empty_and_oversized_uploads() {
    let empty = KEYS.client.encrypt_letters(&[]);
    assert_eq!(KEYS.server.blind_scores(&empty).err(), Some(Error::Empty));

    let too_long = KEYS.client.encrypt_letters(&vec![0; MAX_SLOTS + 1]);
    assert_eq!(
        KEYS.server.blind_scores(&too_long).err(),
        Some(Error::TooLong {
            slots: MAX_SLOTS + 1
        })
    );
}
