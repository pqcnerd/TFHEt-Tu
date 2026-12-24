//! The encrypted computation, checked against the plaintext reference.
//!
//! Key generation takes a second or two, so every test shares one key pair.

use std::sync::LazyLock;

use et_tu::caesar::{self, ALPHABET};
use et_tu::fhe::layout::Layout;
use et_tu::fhe::{ClientKey, Error, EvaluationKey, Params, MAX_CIPHERTEXTS};
use et_tu::{sample, scoring, vigenere};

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

fn layout() -> Layout {
    Layout::new(Params::DEFAULT.polynomial_size.0)
}

/// Encrypt, crack blind, decrypt.
fn crack_blind(letters: &[u8]) -> u8 {
    let answer = KEYS
        .server
        .crack(&KEYS.client.encrypt_letters(letters))
        .unwrap();
    KEYS.client.decrypt_verdict(&answer).unwrap().key()
}

#[test]
fn scores_match_the_reference_exactly() {
    // Scoring is linear, so its noise is a few bits above fresh encryption
    // noise and nowhere near one score unit, however long the text.
    let oration = caesar::letters(&caesar::encrypt(sample::ANTONY, 3));
    let inputs: Vec<Vec<u8>> = vec![
        caesar::letters("abcdefghijklmnopqrstuvwxyz"),
        caesar::letters("e"),
        vec![25; 39],
        vec![0; 40],
        oration[..500].to_vec(),
        oration.clone(),
    ];
    for letters in inputs {
        let scores = KEYS
            .server
            .blind_scores(&KEYS.client.encrypt_letters(&letters))
            .unwrap();
        assert_eq!(
            KEYS.client.decrypt_scores(&scores, letters.len()),
            scoring::scores(&letters),
            "{} letters",
            letters.len()
        );
    }
}

#[test]
fn score_noise_is_negligible() {
    let letters = caesar::letters(&caesar::encrypt(sample::ANTONY, 3));
    let encrypted = KEYS
        .client
        .encrypt_letters_padded(&letters, MAX_CIPHERTEXTS);
    let scores = KEYS.server.blind_scores(&encrypted).unwrap();

    let delta = layout().score_delta(letters.len());
    let expected = scoring::scores(&letters);
    let phases = KEYS.client.decrypt_score_phases(&scores);
    let worst = (0..ALPHABET)
        .map(|s| {
            let exact = layout().score_offset() + expected[s] * delta;
            (phases[s].wrapping_sub(exact) as i64).unsigned_abs()
        })
        .max()
        .unwrap();
    println!(
        "worst score error over {MAX_CIPHERTEXTS} ciphertexts: 2^{:.1} of a turn, \
         {:.1e} score units, 2^{:.1} positions",
        (worst as f64).log2() - 64.0,
        worst as f64 / delta as f64,
        (worst as f64 / layout().position() as f64).log2(),
    );
    // A thousandth of a position is invisible to the argmax.
    assert!(worst < layout().position() / 1000);
}

#[test]
fn padding_does_not_change_the_scores() {
    let letters = caesar::letters("caesar");
    for ciphertexts in [1, 2, 7, MAX_CIPHERTEXTS] {
        let encrypted = KEYS.client.encrypt_letters_padded(&letters, ciphertexts);
        assert_eq!(encrypted.list.glwe_ciphertext_count().0, ciphertexts);
        let scores = KEYS.server.blind_scores(&encrypted).unwrap();
        assert_eq!(
            KEYS.client.decrypt_scores(&scores, letters.len()),
            scoring::scores(&letters)
        );
    }
}

#[test]
fn refuses_oversized_uploads() {
    // The client API cannot build one, so stitch it together by hand.
    use tfhe::core_crypto::prelude::*;
    let p = Params::DEFAULT;
    let mut encrypted = KEYS.client.encrypt_letters(&[4]);
    encrypted.list = SeededGlweCiphertextList::new(
        0u64,
        p.glwe_dimension.to_glwe_size(),
        p.polynomial_size,
        GlweCiphertextCount(MAX_CIPHERTEXTS + 1),
        encrypted.list.compression_seed(),
        p.modulus(),
    );
    assert_eq!(
        KEYS.server.crack(&encrypted).err(),
        Some(Error::TooLong {
            ciphertexts: MAX_CIPHERTEXTS + 1
        })
    );

    encrypted.list = SeededGlweCiphertextList::new(
        0u64,
        p.glwe_dimension.to_glwe_size(),
        p.polynomial_size,
        GlweCiphertextCount(0),
        encrypted.list.compression_seed(),
        p.modulus(),
    );
    assert_eq!(KEYS.server.crack(&encrypted).err(), Some(Error::Empty));
}

#[test]
fn cracks_every_shift_of_the_oration_blind() {
    let plain = caesar::letters(sample::ANTONY);
    for key in 0..ALPHABET as u8 {
        let letters: Vec<u8> = plain[..300].iter().map(|l| (l + key) % 26).collect();
        assert_eq!(crack_blind(&letters), key);
    }
}

#[test]
fn cracks_a_vigenere_keyword_a_column_at_a_time() {
    let key = caesar::letters("brutus");
    let ciphertext = vigenere::encrypt(sample::ANTONY, &key);
    let columns = vigenere::columns(&caesar::letters(&ciphertext), key.len());
    let cracked: Vec<u8> = columns.iter().map(|column| crack_blind(column)).collect();
    assert_eq!(vigenere::keyword(&cracked), "BRUTUS");
    assert_eq!(vigenere::decrypt(&ciphertext, &cracked), sample::ANTONY);
}

#[test]
fn cracks_a_full_upload_blind() {
    let key = 17;
    let mut letters = caesar::letters(&caesar::encrypt(sample::ANTONY, key));
    while letters.len() < KEYS.client.max_letters() {
        letters.extend_from_within(..);
    }
    letters.truncate(KEYS.client.max_letters());
    assert_eq!(crack_blind(&letters), key);
}

#[test]
fn agrees_with_the_reference_on_single_lines() {
    // A line of verse is 25 to 40 letters: enough for frequency analysis to
    // work most of the time, and short enough for it to be a real contest.
    // Whenever the plaintext analysis has a clear winner, the blind one must
    // name the same shift — whether or not that shift is the true key.
    let mut clear = 0;
    let mut correct = 0;
    let mut agree = 0;
    let lines: Vec<&str> = sample::ANTONY.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let key = (i * 7 % ALPHABET) as u8;
        let letters = caesar::letters(&caesar::encrypt(line, key));
        let reference = scoring::scores(&letters);
        let blind = crack_blind(&letters);
        correct += (blind == key) as usize;
        agree += (blind == scoring::best_shift(&reference)) as usize;

        // "Clear" means a gap of 5% of the worst-case score range, a few
        // times what the encrypted comparison can resolve.
        let range = letters.len() as u64 * scoring::MAX_WEIGHT as u64;
        if scoring::margin(&reference) * 20 >= range {
            clear += 1;
            assert_eq!(blind, scoring::best_shift(&reference), "line {i}: {line}");
        }
    }
    println!(
        "{} lines: {clear} with a clear winner, {agree} agree with the reference, \
         {correct} cracked blind",
        lines.len()
    );
    assert!(clear * 2 > lines.len());
    assert!(correct * 10 >= lines.len() * 8);
}

#[test]
fn extreme_inputs_stay_in_range() {
    // A text of one repeated letter drives scores to both ends of the range
    // the scale was chosen for. 'e' is the best-scoring letter, so the
    // analysis must conclude the text was not shifted at all, and for 'z'
    // that the shift was z − e = 21.
    for (letter, expected) in [(4u8, 0u8), (25, 21), (0, 22)] {
        for len in [1, 200, 4992] {
            let letters = vec![letter; len];
            assert_eq!(scoring::crack(&letters), expected);
            assert_eq!(crack_blind(&letters), expected, "{len} × letter {letter}");
        }
    }
}

#[test]
fn a_dead_heat_still_names_one_shift() {
    // With nothing to go on every score is equal. Equal scores are still
    // different ciphertexts and round to slightly different positions, so
    // which shift comes out is a toss-up — but the tournament is a strict
    // total order on those positions, so exactly one does.
    for _ in 0..4 {
        assert!((crack_blind(&[]) as usize) < ALPHABET);
    }
}
