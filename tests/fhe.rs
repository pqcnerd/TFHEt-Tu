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

#[test]
fn cracks_the_oration_blind() {
    for key in [0u8, 3, 13, 25] {
        let ciphertext = caesar::encrypt(sample::ANTONY, key);
        let letters = &caesar::letters(&ciphertext)[..300];
        let answer = KEYS
            .server
            .crack(&KEYS.client.encrypt_letters(letters))
            .unwrap();
        assert_eq!(KEYS.client.decrypt_key(&answer), key);
    }
}

#[test]
fn cracks_a_full_upload_blind() {
    let key = 17;
    let ciphertext = caesar::encrypt(sample::ANTONY, key);
    let letters = &caesar::letters(&ciphertext)[..MAX_SLOTS];
    let encrypted = KEYS.client.encrypt_letters(letters);
    let start = std::time::Instant::now();
    let answer = KEYS.server.crack(&encrypted).unwrap();
    println!(
        "cracked {MAX_SLOTS} encrypted letters in {:.2?}",
        start.elapsed()
    );
    assert_eq!(KEYS.client.decrypt_key(&answer), key);
}

#[test]
fn agrees_with_the_reference_on_single_lines() {
    // A line of verse is 25 to 40 letters: enough for frequency analysis to
    // work most of the time, and short enough for it to be a real contest.
    // Whenever the plaintext analysis has a clear winner, the blind one must
    // name the same shift — whether or not that shift is the true key.
    let mut clear = 0;
    let mut correct = 0;
    let lines: Vec<&str> = sample::ANTONY.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let key = (i * 7 % ALPHABET) as u8;
        let letters = caesar::letters(&caesar::encrypt(line, key));
        let reference = scoring::scores(&letters);
        let blind = KEYS.client.decrypt_key(
            &KEYS
                .server
                .crack(&KEYS.client.encrypt_letters(&letters))
                .unwrap(),
        );
        correct += (blind == key) as usize;

        // "Clear" means a gap of 5% of the worst-case score range, a few
        // times what the encrypted comparison can resolve.
        let range = letters.len() as u64 * scoring::MAX_WEIGHT as u64;
        if scoring::margin(&reference) * 20 >= range {
            clear += 1;
            assert_eq!(blind, scoring::best_shift(&reference), "line {i}: {line}");
        }
    }
    println!(
        "{} lines: {clear} with a clear winner, {correct} cracked blind",
        lines.len()
    );
    assert!(clear * 2 > lines.len());
    assert!(correct * 10 >= lines.len() * 8);
}

#[test]
fn extreme_inputs_do_not_wrap() {
    // A text of one repeated letter drives score gaps to the worst case the
    // scale was chosen for. 'e' is the best-scoring letter, so the analysis
    // must conclude the text was not shifted at all, and for 'z' that the
    // shift was z − e = 21.
    for (letter, expected) in [(4u8, 0u8), (25, 21), (0, 22)] {
        let letters = vec![letter; 200];
        let answer = KEYS
            .server
            .crack(&KEYS.client.encrypt_letters(&letters))
            .unwrap();
        assert_eq!(scoring::crack(&letters), expected);
        assert_eq!(KEYS.client.decrypt_key(&answer), expected);
    }
}

#[test]
fn a_dead_heat_still_decodes() {
    // A letter and its anti-letter leave every score at zero. There is no
    // winner to find; the answer just has to be a well-formed key.
    let slots = [Slot::Letter(7), Slot::Anti(7)];
    let answer = KEYS
        .server
        .crack(&KEYS.client.encrypt_slots(&slots))
        .unwrap();
    assert!((KEYS.client.decrypt_key(&answer) as usize) < ALPHABET);
}
