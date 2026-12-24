//! The Vigenère cipher: a Caesar cipher per column.
//!
//! Letter `i` of the text (counting letters only) is shifted by letter
//! `i mod p` of a keyword of length `p`. Once `p` is known, the letters at
//! positions `j, j + p, j + 2p, …` are an ordinary Caesar ciphertext, so a
//! server that cracks Caesar ciphers blind cracks this one too, a column at
//! a time, and learns no more than before.

use crate::caesar::{letter_index, ALPHABET};

/// Shift each letter of `text` by the next letter of `key`, forwards or back.
fn apply(text: &str, key: &[u8], forwards: bool) -> String {
    assert!(!key.is_empty(), "the keyword needs at least one letter");
    let mut position = 0;
    text.chars()
        .map(|c| match letter_index(c) {
            Some(i) => {
                let k = key[position % key.len()] % ALPHABET as u8;
                position += 1;
                let shift = if forwards { k } else { ALPHABET as u8 - k };
                let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
                (base + (i + shift) % ALPHABET as u8) as char
            }
            None => c,
        })
        .collect()
}

/// Encrypt `plaintext` under `key`, a keyword as residues mod 26.
pub fn encrypt(plaintext: &str, key: &[u8]) -> String {
    apply(plaintext, key, true)
}

/// Decrypt `ciphertext` under `key`.
pub fn decrypt(ciphertext: &str, key: &[u8]) -> String {
    apply(ciphertext, key, false)
}

/// Deal `letters` into `period` columns: column `j` gets letters
/// `j, j + period, j + 2·period, …`. Each is a Caesar ciphertext.
pub fn columns(letters: &[u8], period: usize) -> Vec<Vec<u8>> {
    assert!(period > 0);
    let mut columns = vec![Vec::with_capacity(letters.len() / period + 1); period];
    for (i, &letter) in letters.iter().enumerate() {
        columns[i % period].push(letter);
    }
    columns
}

/// A key written out as a word: `[11, 4, 12, 14, 13]` is `LEMON`.
pub fn keyword(key: &[u8]) -> String {
    key.iter()
        .map(|&k| (b'A' + k % ALPHABET as u8) as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caesar::{self, letters};
    use crate::{sample, scoring};

    #[test]
    fn the_textbook_example() {
        let key = letters("LEMON");
        assert_eq!(encrypt("ATTACKATDAWN", &key), "LXFOPVEFRNHR");
        assert_eq!(decrypt("LXFOPVEFRNHR", &key), "ATTACKATDAWN");
        assert_eq!(keyword(&key), "LEMON");
    }

    #[test]
    fn only_letters_use_up_the_keyword() {
        let key = letters("ab");
        assert_eq!(encrypt("a a, a-a!", &key), "a b, a-b!");
        let text = "Attack at dawn — 42 of them.";
        assert_eq!(decrypt(&encrypt(text, &key), &key), text);
    }

    #[test]
    fn a_one_letter_keyword_is_caesar() {
        let text = "Veni, vidi, vici.";
        assert_eq!(encrypt(text, &[3]), caesar::encrypt(text, 3));
    }

    #[test]
    fn each_column_is_a_caesar_ciphertext() {
        let key = letters("brutus");
        let ciphertext = encrypt(sample::ANTONY, &key);
        let columns = columns(&letters(&ciphertext), key.len());
        assert_eq!(columns.len(), 6);
        assert_eq!(
            columns.iter().map(Vec::len).sum::<usize>(),
            letters(sample::ANTONY).len()
        );
        let cracked: Vec<u8> = columns.iter().map(|c| scoring::crack(c)).collect();
        assert_eq!(cracked, key);
    }
}
