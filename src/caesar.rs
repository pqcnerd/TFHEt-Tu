//! The Caesar cipher over the 26 ASCII letters.
//!
//! Letters are represented as residues mod 26 (`a`/`A` = 0 … `z`/`Z` = 25).
//! Everything that is not an ASCII letter passes through unchanged and is
//! ignored by the analysis.

/// Size of the alphabet, and therefore of the key space.
pub const ALPHABET: usize = 26;

/// The residue of an ASCII letter, or `None` for anything else.
pub fn letter_index(c: char) -> Option<u8> {
    match c {
        'a'..='z' => Some(c as u8 - b'a'),
        'A'..='Z' => Some(c as u8 - b'A'),
        _ => None,
    }
}

/// The letters of `text` as residues mod 26, with everything else dropped.
pub fn letters(text: &str) -> Vec<u8> {
    text.chars().filter_map(letter_index).collect()
}

/// Rotate every letter of `text` forward by `shift`, keeping case and leaving
/// other characters alone.
fn rotate(text: &str, shift: u8) -> String {
    let shift = shift % ALPHABET as u8;
    text.chars()
        .map(|c| match letter_index(c) {
            Some(i) => {
                let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
                (base + (i + shift) % ALPHABET as u8) as char
            }
            None => c,
        })
        .collect()
}

/// Encrypt `plaintext` under `key`: each letter moves `key` places forward.
pub fn encrypt(plaintext: &str, key: u8) -> String {
    rotate(plaintext, key)
}

/// Decrypt `ciphertext` under `key`.
pub fn decrypt(ciphertext: &str, key: u8) -> String {
    let key = key % ALPHABET as u8;
    rotate(ciphertext, (ALPHABET as u8 - key) % ALPHABET as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_shift_of_three() {
        assert_eq!(encrypt("Veni, vidi, vici.", 3), "Yhql, ylgl, ylfl.");
        assert_eq!(decrypt("Yhql, ylgl, ylfl.", 3), "Veni, vidi, vici.");
    }

    #[test]
    fn every_key_round_trips() {
        let text = "The quick brown fox jumps over the lazy dog — 42 times!";
        for key in 0..=255u8 {
            assert_eq!(decrypt(&encrypt(text, key), key), text);
        }
    }

    #[test]
    fn keys_are_taken_mod_26() {
        assert_eq!(encrypt("xyz", 29), encrypt("xyz", 3));
        assert_eq!(encrypt("xyz", 26), "xyz");
    }

    #[test]
    fn letters_drops_everything_else() {
        assert_eq!(
            letters("Et tu, Brute?"),
            vec![4, 19, 19, 20, 1, 17, 20, 19, 4]
        );
        assert!(letters("1234 — ¿qué?").iter().all(|&l| l < 26));
        assert_eq!(letters("…").len(), 0);
    }
}
