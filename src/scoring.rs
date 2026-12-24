//! Frequency analysis in the clear.
//!
//! For a Caesar ciphertext `c_1 … c_n` and a candidate shift `s`, the score is
//!
//! ```text
//! S(s) = Σ_i  w[(c_i − s) mod 26]
//! ```
//!
//! where `w` is a small integer table approximating the log-probability of each
//! English letter. Undoing the right shift turns the text back into English,
//! which maximises the log-likelihood, so the key is `argmax_s S(s)`.
//!
//! This module is the specification for the encrypted circuit: whatever the
//! server computes blind must match [`scores`] and [`best_shift`] here.

use crate::caesar::ALPHABET;

/// Relative frequency of each letter in English text, in percent.
pub const ENGLISH_PERCENT: [f64; ALPHABET] = [
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025, 2.406,
    6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074,
];

/// Log-probabilities below this many bits are clamped. The rarest letters
/// (j, k, q, x, z) would otherwise stretch the range of the table for almost no
/// statistical gain, and range is what the encrypted comparison pays for.
pub const LOG2_FLOOR: f64 = -7.0;

/// Largest weight in the table; the smallest is zero.
pub const MAX_WEIGHT: u8 = 15;

/// `w[l]`: the clamped log-probability of letter `l`, scaled to `0..=15`.
///
/// Derived from [`ENGLISH_PERCENT`] by [`derive_weights`]; the test below keeps
/// the two in sync.
pub const WEIGHTS: [u8; ALPHABET] = [
    13, 3, 7, 9, 15, 6, 5, 11, 12, 0, 0, 9, 6, 12, 12, 5, 0, 11, 11, 13, 7, 1, 6, 0, 5, 0,
];

/// Recompute [`WEIGHTS`] from the frequency table.
pub fn derive_weights() -> [u8; ALPHABET] {
    let total: f64 = ENGLISH_PERCENT.iter().sum();
    let log_p = ENGLISH_PERCENT.map(|f| (f / total).log2().max(LOG2_FLOOR));
    let lo = log_p.iter().copied().fold(f64::INFINITY, f64::min);
    let hi = log_p.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    log_p.map(|x| ((x - lo) / (hi - lo) * MAX_WEIGHT as f64).round() as u8)
}

/// How often each letter occurs.
pub fn histogram(letters: &[u8]) -> [u32; ALPHABET] {
    let mut h = [0u32; ALPHABET];
    for &l in letters {
        h[l as usize % ALPHABET] += 1;
    }
    h
}

/// `S(s)` for every candidate shift `s`.
pub fn scores(letters: &[u8]) -> [u64; ALPHABET] {
    let h = histogram(letters);
    let mut out = [0u64; ALPHABET];
    for (s, score) in out.iter_mut().enumerate() {
        *score = (0..ALPHABET)
            .map(|c| h[c] as u64 * WEIGHTS[(c + ALPHABET - s) % ALPHABET] as u64)
            .sum();
    }
    out
}

/// The highest-scoring shift. Ties go to the smallest shift.
pub fn best_shift(scores: &[u64; ALPHABET]) -> u8 {
    let mut best = 0;
    for s in 1..ALPHABET {
        if scores[s] > scores[best] {
            best = s;
        }
    }
    best as u8
}

/// How far the best score is ahead of the runner-up. Zero means a tie.
pub fn margin(scores: &[u64; ALPHABET]) -> u64 {
    let best = best_shift(scores) as usize;
    let runner_up = (0..ALPHABET)
        .filter(|&s| s != best)
        .map(|s| scores[s])
        .max()
        .expect("alphabet has more than one letter");
    scores[best] - runner_up
}

/// Guess the key of a Caesar ciphertext given as letter residues.
pub fn crack(letters: &[u8]) -> u8 {
    best_shift(&scores(letters))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{caesar, sample};

    #[test]
    fn weight_table_matches_its_derivation() {
        assert_eq!(WEIGHTS, derive_weights());
        assert_eq!(*WEIGHTS.iter().max().unwrap(), MAX_WEIGHT);
        assert_eq!(*WEIGHTS.iter().min().unwrap(), 0);
    }

    #[test]
    fn scores_agree_with_the_definition() {
        let letters = caesar::letters(&caesar::encrypt(sample::ANTONY, 11));
        let fast = scores(&letters);
        for s in 0..ALPHABET {
            let slow: u64 = letters
                .iter()
                .map(|&c| WEIGHTS[(c as usize + ALPHABET - s) % ALPHABET] as u64)
                .sum();
            assert_eq!(fast[s], slow);
        }
    }

    #[test]
    fn cracks_every_shift_of_the_oration() {
        for key in 0..ALPHABET as u8 {
            let ciphertext = caesar::encrypt(sample::ANTONY, key);
            assert_eq!(crack(&caesar::letters(&ciphertext)), key);
        }
    }

    #[test]
    fn cracks_single_lines() {
        // Frequency analysis needs a few dozen letters; most lines are enough.
        let lines: Vec<&str> = sample::ANTONY.lines().collect();
        let mut solved = 0;
        for (i, line) in lines.iter().enumerate() {
            let key = (i * 7 % ALPHABET) as u8;
            if crack(&caesar::letters(&caesar::encrypt(line, key))) == key {
                solved += 1;
            }
        }
        assert!(solved * 10 >= lines.len() * 9, "{solved}/{}", lines.len());
    }

    #[test]
    fn right_key_wins_by_a_wide_margin() {
        // The encrypted comparison only resolves score gaps down to roughly 1-3%
        // of the worst-case range n * MAX_WEIGHT. English clears that easily.
        let letters = caesar::letters(&caesar::encrypt(sample::ANTONY, 3));
        let range = letters.len() as u64 * MAX_WEIGHT as u64;
        assert!(margin(&scores(&letters)) * 10 > range);
    }

    #[test]
    fn ties_go_to_the_smallest_shift() {
        assert_eq!(crack(&[]), 0);
        assert_eq!(margin(&scores(&[])), 0);
    }
}
