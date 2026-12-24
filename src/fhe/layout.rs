//! Where everything lives on the torus.
//!
//! ## Letters: one-hot in the coefficients
//!
//! A ring ciphertext encrypts a polynomial of degree < N. Cut its
//! coefficients into slots of 26; slot `j` holds letter `j` of the text as a
//! one-hot vector, so letter `c` puts a single `δ` at coefficient `26·j + c`
//! and nothing anywhere else. One ciphertext carries `⌊N/26⌋` letters.
//!
//! Everything frequency analysis does up to the argmax is linear in that
//! encoding. Adding the 26-coefficient slots together gives the histogram;
//! correlating the histogram with the weight table gives the scores. The
//! server does both on ciphertexts with additions and small constant
//! multiplications — no bootstrap, almost no noise.
//!
//! Since an empty slot is all zeros, a short text and a long one look alike.
//! And since the scale `δ` is inside the ciphertext, the client picks it so
//! that its own text exactly fills the range the argmax can resolve, without
//! telling the server how long that text is.
//!
//! ## Scores: positions on the upper half-turn
//!
//! A score reaches the server's argmax as a phase in `[guard, 1/2 − guard]`.
//! Blind-rotating a constant polynomial by that phase gives a *thermometer*:
//! `+WIN` in the coefficients below `N − φ̃`, `−WIN` above, where `φ̃` is the
//! phase rounded to one of N positions. The argmax in [`server`](super::server)
//! is built from those.

use crate::caesar::ALPHABET;
use crate::scoring::MAX_WEIGHT;

/// Positions kept clear at either end of the half-turn that scores live on.
///
/// A score phase is rounded to a position with an error of about 5 positions
/// (standard deviation). If that pushed it across 0 or N, the thermometer
/// would come out negated, so the extremes stay ten standard deviations away.
pub const GUARD_POSITIONS: u64 = 48;

/// Amplitude of a thermometer: `±1/100` of a turn.
///
/// A shift is the winner iff it beats all 25 others, i.e. iff
/// `(Σ ±1) − 24 > 0`. That quantity is odd and lies in `−49..=1`, so at this
/// amplitude it stays within `±0.49` turns and is always at least `1/100` of a
/// turn away from both places where the sign flips (0 and ±1/2).
pub const WIN: u64 = (1u128 << 64).div_ceil(100) as u64;

/// The key is returned as an element of `Z_26` embedded in the torus.
pub const KEY_MODULUS: u64 = ALPHABET as u64;

/// Positions and scales for a given ring degree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Ring degree `N`.
    pub polynomial_size: usize,
}

impl Layout {
    pub fn new(polynomial_size: usize) -> Self {
        assert!(polynomial_size.is_power_of_two());
        assert!(polynomial_size >= 4 * GUARD_POSITIONS as usize);
        Self { polynomial_size }
    }

    /// Torus distance between adjacent blind-rotation positions: `q / 2N`.
    pub fn position(&self) -> u64 {
        1u64 << (64 - (2 * self.polynomial_size).ilog2())
    }

    /// Letters carried by one ciphertext.
    pub fn letters_per_ciphertext(&self) -> usize {
        self.polynomial_size / ALPHABET
    }

    /// The coefficient that is set when slot `slot` holds `letter`.
    pub fn coefficient(&self, slot: usize, letter: usize) -> usize {
        assert!(slot < self.letters_per_ciphertext() && letter < ALPHABET);
        slot * ALPHABET + letter
    }

    /// Torus width of the guard band.
    pub fn guard(&self) -> u64 {
        GUARD_POSITIONS * self.position()
    }

    /// Torus value of one score unit for a text of `letters` letters.
    ///
    /// No score exceeds `letters · MAX_WEIGHT`, so at this scale the scores
    /// span the half-turn between the two guard bands and no further.
    pub fn score_delta(&self, letters: usize) -> u64 {
        let usable = (1u64 << 63) - 2 * self.guard();
        usable / (letters.max(1) as u64 * MAX_WEIGHT as u64)
    }

    /// The plaintext polynomial of one ciphertext: `letters` one-hot encoded
    /// into consecutive slots at scale `delta`.
    pub fn one_hot(&self, letters: &[u8], delta: u64) -> Vec<u64> {
        assert!(letters.len() <= self.letters_per_ciphertext());
        let mut poly = vec![0u64; self.polynomial_size];
        for (slot, &letter) in letters.iter().enumerate() {
            poly[self.coefficient(slot, letter as usize)] = delta;
        }
        poly
    }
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

    #[test]
    fn default_ring_carries_78_letters() {
        let layout = Layout::new(2048);
        assert_eq!(layout.letters_per_ciphertext(), 78);
        assert!(layout.coefficient(77, 25) < 2048);
    }

    #[test]
    fn one_hot_sets_one_coefficient_per_letter() {
        let layout = Layout::new(2048);
        let poly = layout.one_hot(&[4, 19, 19, 20], 7);
        assert_eq!(poly.iter().filter(|&&x| x != 0).count(), 4);
        assert_eq!(poly.iter().sum::<u64>(), 28);
        for (slot, letter) in [(0, 4), (1, 19), (2, 19), (3, 20)] {
            assert_eq!(poly[slot * 26 + letter], 7);
        }
    }

    #[test]
    fn scores_stay_between_the_guards() {
        let layout = Layout::new(2048);
        for letters in [0, 1, 2, 77, 78, 1000, 4992] {
            let top = letters as u64 * MAX_WEIGHT as u64 * layout.score_delta(letters);
            let phase = layout.guard() + top;
            assert!(phase <= (1 << 63) - layout.guard());
            if letters > 0 {
                // …and the scale wastes less than a thousandth of the room.
                let usable = ((1u64 << 63) - 2 * layout.guard()) as f64;
                assert!(top as f64 >= usable * 0.999);
            }
        }
    }

    /// Coefficient `k` of `poly · X^(−rotation)` in `Z[X]/(X^N + 1)`.
    fn rotated(poly: &[i64], rotation: usize, k: usize) -> i64 {
        let n = poly.len();
        let i = (k + rotation) % (2 * n);
        if i < n {
            poly[i]
        } else {
            -poly[i - n]
        }
    }

    #[test]
    fn thermometers_rank_positions_with_ties_to_the_lower_index() {
        // The argmax, with integers standing in for ciphertexts: thermometer
        // of each position, shifted sums, one read per contestant.
        let n = 256;
        let ones = vec![1i64; n];
        let cases: [&[usize]; 4] = [
            &[10, 200, 37, 37, 199, 0, 255],
            &[5, 5, 5, 5],
            &[0, 1, 2, 3, 4, 5],
            &[250, 3, 250, 100, 250],
        ];
        for positions in cases {
            let thermometers: Vec<Vec<i64>> = positions
                .iter()
                .map(|&phi| (0..n).map(|k| rotated(&ones, phi, k)).collect())
                .collect();
            let mut winners = 0;
            for (s, &phi) in positions.iter().enumerate() {
                // Σ_{t>s} T_t + X^(−1) · Σ_{t<s} T_t, read at N − 1 − φ_s.
                let read = n - 1 - phi;
                let tally: i64 = (0..positions.len())
                    .filter(|&t| t != s)
                    .map(|t| rotated(&thermometers[t], (t < s) as usize, read))
                    .sum();
                let beaten = (0..positions.len())
                    .filter(|&t| t != s)
                    .filter(|&t| phi > positions[t] || (phi == positions[t] && s < t))
                    .count() as i64;
                let others = positions.len() as i64 - 1;
                assert_eq!(tally, 2 * beaten - others, "{positions:?}, contestant {s}");
                winners += (beaten == others) as usize;
            }
            assert_eq!(winners, 1, "{positions:?}");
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
