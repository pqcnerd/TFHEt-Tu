//! Where everything lives on the torus.
//!
//! Blind rotation takes an LWE ciphertext with phase `φ` and a polynomial `T`
//! of degree < N, and returns a GLWE encryption of `T · X^(−φ̃)` in
//! `Z[X]/(X^N + 1)`, where `φ̃ ≈ φ · 2N / q` is the phase rounded to one of 2N
//! positions. Coefficient `k` of the result is `T[k + φ̃]` — or `−T[k + φ̃ − N]`
//! once the index runs off the end, because `X^N = −1`.
//!
//! A bootstrap normally reads only coefficient 0. Here we read 26 of them.
//!
//! ## Letters
//!
//! Split the N positions into boxes of width `B`. A letter `c` is encrypted
//! with phase `c · B` positions, and box `u` of the test polynomial holds
//! `w[u mod 26]`. Reading coefficient `t · B + B/2` of the rotated polynomial
//! lands in the middle of box `t + c`, which holds `w[(c + t) mod 26]`. With
//! `t = −s mod 26` that is `w[(c − s) mod 26]`: this letter's contribution to
//! the score of shift `s`. So a single blind rotation yields the letter's
//! contribution to all 26 scores at once, and summing the rotated polynomials
//! over all letters gives the complete score vector.
//!
//! `t + c` ranges over `0..=50`, so 51 boxes must fit below N; the negacyclic
//! wrap would flip signs beyond that.
//!
//! ## Anti-letters
//!
//! Adding half a turn to a phase multiplies the rotated polynomial by
//! `X^(−N) = −1`. A letter encrypted half a turn away is therefore an
//! *anti-letter*: it subtracts exactly what the letter would add. A letter and
//! its anti-letter cancel, which gives the client padding that the server
//! cannot tell from text.

use crate::caesar::ALPHABET;
use crate::scoring::{MAX_WEIGHT, WEIGHTS};

/// Boxes needed by the score table: one per value of `t + c`.
pub const BOXES: usize = 2 * ALPHABET - 1;

/// Amplitude of a pairwise comparison bit: `±1/100` of a turn.
///
/// A shift is the winner iff it wins all 25 of its comparisons, i.e. iff
/// `(Σ ±1) − 24 > 0`. That quantity is odd and lies in `−49..=1`, so at this
/// amplitude it stays within `±0.49` turns and is always at least `1/100` of a
/// turn away from both places where the sign flips (0 and ±1/2).
pub const WIN: u64 = (1u128 << 64).div_ceil(100) as u64;

/// The key is returned as an element of `Z_26` embedded in the torus.
pub const KEY_MODULUS: u64 = ALPHABET as u64;

/// Positions of the score table for a given ring degree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Ring degree `N`.
    pub polynomial_size: usize,
    /// Positions per box, `B`. Always even.
    pub box_width: usize,
}

impl Layout {
    pub fn new(polynomial_size: usize) -> Self {
        assert!(polynomial_size.is_power_of_two());
        let box_width = (polynomial_size / BOXES) & !1;
        assert!(box_width >= 2, "ring too small for {BOXES} boxes");
        Self {
            polynomial_size,
            box_width,
        }
    }

    /// Torus distance between adjacent blind-rotation positions: `q / 2N`.
    pub fn position(&self) -> u64 {
        1u64 << (64 - (2 * self.polynomial_size).ilog2())
    }

    /// Phase encoding the letter `c`.
    pub fn letter_phase(&self, letter: u8) -> u64 {
        assert!((letter as usize) < ALPHABET);
        (letter as u64 * self.box_width as u64) * self.position()
    }

    /// Phase encoding the anti-letter of `c`: half a turn from the letter.
    pub fn anti_letter_phase(&self, letter: u8) -> u64 {
        self.letter_phase(letter).wrapping_add(1 << 63)
    }

    /// Coefficient of the summed rotated polynomial that holds `S(shift)`.
    pub fn score_index(&self, shift: usize) -> usize {
        assert!(shift < ALPHABET);
        (ALPHABET - shift) % ALPHABET * self.box_width + self.box_width / 2
    }

    /// The score table as a polynomial: box `u` holds `w[u mod 26] · delta`.
    /// Positions past the last box are zero.
    pub fn score_table(&self, delta: u64) -> Vec<u64> {
        (0..self.polynomial_size)
            .map(|j| match j / self.box_width {
                u if u < BOXES => WEIGHTS[u % ALPHABET] as u64 * delta,
                _ => 0,
            })
            .collect()
    }
}

/// Torus value of one score unit when `slots` ciphertexts are summed.
///
/// Scores are only ever compared through differences, and a difference of two
/// scores is at most `slots · MAX_WEIGHT` in absolute value. The scale is chosen
/// so that even this extreme stays `1/32` of a turn short of the half turn
/// where a difference would wrap around and change sign.
pub fn score_delta(slots: usize) -> u64 {
    assert!(slots > 0);
    ((1u64 << 63) - (1u64 << 59)) / (slots as u64 * MAX_WEIGHT as u64)
}

/// Half of the torus value encoding the key `shift`.
///
/// The final bootstrap for shift `s` outputs `±key_half_step(s)`; adding
/// `key_half_step(s)` in the clear turns that into `s/26` or `0`.
pub fn key_half_step(shift: usize) -> u64 {
    (((shift as u128) << 63) / KEY_MODULUS as u128) as u64
}

/// Round a decrypted phase to the nearest element of `Z_26`.
pub fn decode_key(phase: u64) -> u8 {
    let scaled = phase as u128 * KEY_MODULUS as u128 + (1u128 << 63);
    ((scaled >> 64) as u64 % KEY_MODULUS) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Coefficient `k` of `table · X^(−rotation)` in `Z[X]/(X^N + 1)`.
    fn rotated(table: &[u64], rotation: usize, k: usize) -> u64 {
        let n = table.len();
        let i = (k + rotation) % (2 * n);
        if i < n {
            table[i]
        } else {
            table[i - n].wrapping_neg()
        }
    }

    /// The position blind rotation ends up using for `phase`, given a rounding
    /// error of `noise` positions. The centred modulus switch of tfhe-rs takes
    /// off half a position before rounding to nearest, i.e. it floors.
    fn switched(layout: &Layout, phase: u64, noise: f64) -> usize {
        let exact = phase as f64 / layout.position() as f64;
        (exact + noise)
            .floor()
            .rem_euclid(2.0 * layout.polynomial_size as f64) as usize
    }

    #[test]
    fn default_ring_fits_the_table() {
        let layout = Layout::new(2048);
        assert_eq!(layout.box_width, 40);
        assert!(BOXES * layout.box_width <= layout.polynomial_size);
    }

    #[test]
    fn one_rotation_yields_all_26_contributions() {
        for n in [2048, 4096] {
            let layout = Layout::new(n);
            let delta = score_delta(100);
            let table = layout.score_table(delta);
            let half = layout.box_width as f64 / 2.0;
            for letter in 0..ALPHABET as u8 {
                // Any rounding error short of half a box must be harmless.
                for noise in [-half, -half / 2.0, 0.0, half / 2.0, half - 0.01] {
                    let rotation = switched(&layout, layout.letter_phase(letter), noise);
                    for shift in 0..ALPHABET {
                        let w = WEIGHTS[(letter as usize + ALPHABET - shift) % ALPHABET];
                        assert_eq!(
                            rotated(&table, rotation, layout.score_index(shift)),
                            w as u64 * delta,
                            "letter {letter}, shift {shift}, noise {noise}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn anti_letters_cancel_letters() {
        let layout = Layout::new(2048);
        let table = layout.score_table(score_delta(7));
        for letter in 0..ALPHABET as u8 {
            let plus = switched(&layout, layout.letter_phase(letter), 3.3);
            let minus = switched(&layout, layout.anti_letter_phase(letter), -7.1);
            for shift in 0..ALPHABET {
                let k = layout.score_index(shift);
                assert_eq!(
                    rotated(&table, plus, k).wrapping_add(rotated(&table, minus, k)),
                    0
                );
            }
        }
    }

    #[test]
    fn extreme_score_gaps_do_not_wrap() {
        for slots in [1, 2, 63, 64, 1000, 4096] {
            let extreme = (slots as u64 * MAX_WEIGHT as u64) * score_delta(slots);
            assert!(extreme <= (1 << 63) - (1 << 59));
            // …and the scale wastes less than one part in a thousand of that.
            assert!(extreme as f64 >= ((1u64 << 63) - (1u64 << 59)) as f64 * 0.999);
        }
    }

    #[test]
    fn win_tally_stays_clear_of_both_sign_flips() {
        // (wins − losses) − 24 for 25 comparisons.
        for wins in 0..=25i64 {
            let tally = (2 * wins - 25) - 24;
            let phase = (tally as i128 * WIN as i128).rem_euclid(1 << 64) as u64;
            let from_zero = phase.min(phase.wrapping_neg());
            let from_half = phase.abs_diff(1 << 63);
            assert!(from_zero >= WIN - 64, "wins {wins}");
            assert!(from_half >= WIN - 64, "wins {wins}");
            assert_eq!(phase < (1 << 63), wins == 25);
        }
    }

    #[test]
    fn key_encoding_round_trips() {
        for shift in 0..ALPHABET {
            let phase = key_half_step(shift).wrapping_mul(2);
            assert_eq!(decode_key(phase) as usize, shift);
            // Robust to noise of up to almost half a step either way.
            let wobble = (1u64 << 63) / KEY_MODULUS - (1 << 40);
            assert_eq!(decode_key(phase.wrapping_add(wobble)) as usize, shift);
            assert_eq!(decode_key(phase.wrapping_sub(wobble)) as usize, shift);
        }
    }
}
