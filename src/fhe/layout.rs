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
//! ## Scores: at half scale
//!
//! The server holds each score as a phase `offset + δ·S`, scaled so that
//! *twice* that phase lies in `[guard, 1/2 − guard]`. Twice a ciphertext is
//! free; half a ciphertext does not exist. Keeping the halves around is what
//! lets a duel put the winner's score back together at full scale.
//!
//! ## Duels
//!
//! Shifts `2p` and `2p + 1` meet in duel `p`. With `d` the difference of
//! their full-scale phases, anywhere in `(−1/2, 1/2)`, one bootstrap computes
//!
//! ```text
//! f(d) = sign(d)/4 + |d|/4 − 1/16
//! ```
//!
//! which satisfies `f(d + 1/2) = −f(d)`, as anything a blind rotation
//! computes must. Its sign says who won, with 3/16 of a turn to spare. And
//! `2·f(d) = |d|/2 + 3/8` either way round, because the two signs differ by
//! half a turn, which doubling wipes out. So the winner's score is
//! `a/2 + b/2 + 2·f(d) − 3/8`: one bootstrap, both outputs.
//!
//! ## The final
//!
//! The 13 winners are ranked. Blind-rotating a constant by a full-scale
//! phase gives a *thermometer*: `+BEAT` in the coefficients below `N − φ̃`,
//! `−BEAT` above, where `φ̃` is the phase rounded to one of N positions. For
//! each winner the server returns how it fared against the winners of the
//! duels before its own, as `BEAT · (wins − losses)`. That list is the Lehmer
//! code of the ranking: it pins down the whole order, and the best is the
//! last one that nothing before it beat.

use crate::caesar::ALPHABET;
use crate::scoring::MAX_WEIGHT;

/// Duels in the first round: shifts `2p` and `2p + 1` for `p` in `0..PAIRS`.
pub const PAIRS: usize = ALPHABET / 2;

/// Positions kept clear at either end of the half-turn that full-scale
/// scores live on.
///
/// A score phase is rounded to a position with an error of about 5 positions
/// (standard deviation). If that pushed it across 0 or N, the thermometer
/// would come out negated, so the extremes stay seven standard deviations
/// away.
pub const GUARD_POSITIONS: u64 = 40;

/// Amplitude of a thermometer: `±1/64` of a turn.
///
/// A tally is the sum of at most 12 of these, so it never wraps. Neighbouring
/// tallies are `1/32` of a turn apart.
pub const BEAT: u64 = 1 << 58;

/// `3/8` of a turn: what is left over in twice a duel's output besides `|d|/2`.
pub const DUEL_OFFSET: u64 = 3 << 61;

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

    /// Torus width of the guard band, at full scale.
    pub fn guard(&self) -> u64 {
        GUARD_POSITIONS * self.position()
    }

    /// What the server adds to every half-scale score: half the guard band.
    pub fn score_offset(&self) -> u64 {
        self.guard() / 2
    }

    /// Torus value of one score unit, at half scale, for a text of `letters`
    /// letters.
    ///
    /// No score exceeds `letters · MAX_WEIGHT`, so at twice this scale the
    /// scores span the half-turn between the two guard bands and no further.
    pub fn score_delta(&self, letters: usize) -> u64 {
        let usable = (1u64 << 63) - 2 * self.guard();
        usable / (letters.max(1) as u64 * MAX_WEIGHT as u64) / 2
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

    /// The lookup table of a duel: coefficient `i` is `f` at position `i`,
    /// `3/16 + i/8N` of a turn. Positions `N..2N`, the negative differences,
    /// come out negated by the ring itself.
    pub fn duel_table(&self) -> Vec<u64> {
        (0..self.polynomial_size as u64)
            .map(|i| (3 << 60) + i * (self.position() / 4))
            .collect()
    }
}

/// Decode the outcome of a duel: did the first of the pair win?
///
/// `phase` is `f(d)` plus noise: within `1/16` of `+1/4` if the first shift
/// won or drew, of `−1/4` if the second won. `None` if it is more than
/// `3/32` from both.
pub fn first_won(phase: u64) -> Option<bool> {
    const QUARTER: u64 = 1 << 62;
    const SLACK: u64 = 3 << 59;
    let off = |centre: u64| (phase.wrapping_sub(centre) as i64).unsigned_abs();
    if off(QUARTER) <= SLACK {
        Some(true)
    } else if off(QUARTER.wrapping_neg()) <= SLACK {
        Some(false)
    } else {
        None
    }
}

/// Decode one tally: of the `earlier` finalists, how many beat this one?
///
/// `phase` is `BEAT · (wins − losses)` plus noise. Possible values are
/// `2·BEAT` apart; `None` if the phase is more than `BEAT/2` from all of them.
pub fn beaten_by(phase: u64, earlier: usize) -> Option<u8> {
    let margin = (phase.wrapping_add(BEAT / 2) as i64) >> BEAT.trailing_zeros();
    let earlier = earlier as i64;
    if margin.abs() > earlier || (margin - earlier) % 2 != 0 {
        return None;
    }
    Some(((earlier - margin) / 2) as u8)
}

/// What the client learns: the winner of each duel, in order of score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    finalists: [u8; PAIRS],
}

impl Verdict {
    /// Put the answer together.
    ///
    /// `first_won[p]` is the outcome of duel `p`. `beaten[p]` is how many
    /// winners of earlier duels outscored the winner of duel `p`: the
    /// inversion table of the ranking of the winners.
    ///
    /// `None` unless `beaten[p] <= p` for every `p`. Every table that passes
    /// is the table of exactly one order.
    pub fn new(first_won: &[bool; PAIRS], beaten: &[u8; PAIRS]) -> Option<Self> {
        let mut order = Vec::with_capacity(PAIRS);
        for (pair, &above) in beaten.iter().enumerate() {
            if above as usize > pair {
                return None;
            }
            let winner = 2 * pair + !first_won[pair] as usize;
            order.insert(above as usize, winner as u8);
        }
        Some(Self {
            finalists: order.try_into().expect("13 duels in, 13 winners out"),
        })
    }

    /// The shift the analysis favours: the key.
    pub fn key(&self) -> u8 {
        self.finalists[0]
    }

    /// The winners of the 13 duels, most likely first. The loser of a duel
    /// is not ranked, so the second entry need not be the second-best shift.
    pub fn finalists(&self) -> &[u8; PAIRS] {
        &self.finalists
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ring_carries_39_letters() {
        let layout = Layout::new(1024);
        assert_eq!(layout.letters_per_ciphertext(), 39);
        assert!(layout.coefficient(38, 25) < 1024);
    }

    #[test]
    fn one_hot_sets_one_coefficient_per_letter() {
        let layout = Layout::new(1024);
        let poly = layout.one_hot(&[4, 19, 19, 20], 7);
        assert_eq!(poly.iter().filter(|&&x| x != 0).count(), 4);
        assert_eq!(poly.iter().sum::<u64>(), 28);
        for (slot, letter) in [(0, 4), (1, 19), (2, 19), (3, 20)] {
            assert_eq!(poly[slot * 26 + letter], 7);
        }
    }

    #[test]
    fn doubled_scores_stay_between_the_guards() {
        let layout = Layout::new(1024);
        for letters in [0, 1, 2, 39, 40, 1000, 4992] {
            let top = letters as u64 * MAX_WEIGHT as u64 * layout.score_delta(letters);
            let phase = 2 * (layout.score_offset() + top);
            assert!(phase >= layout.guard());
            assert!(phase <= (1 << 63) - layout.guard());
            if letters > 0 {
                // …and the scale wastes less than a thousandth of the room.
                let usable = ((1u64 << 63) - 2 * layout.guard()) as f64;
                assert!(2.0 * top as f64 >= usable * 0.999);
            }
        }
    }

    /// Coefficient `k` of `poly · X^(−rotation)` in `Z[X]/(X^N + 1)`, for
    /// `rotation` in `0..2N`.
    fn rotated(poly: &[u64], rotation: usize, k: usize) -> u64 {
        let n = poly.len();
        let i = (k + rotation) % (2 * n);
        if i < n {
            poly[i]
        } else {
            poly[i - n].wrapping_neg()
        }
    }

    #[test]
    fn a_duel_yields_the_winner_and_the_winning_score() {
        let layout = Layout::new(256);
        let table = layout.duel_table();
        let position = layout.position();
        let n = layout.polynomial_size as u64;
        // Full-scale scores as whole positions; the server holds their halves.
        let duels = [
            (200u64, 60u64),
            (60, 200),
            (77, 77),
            (40, 41),
            (41, 40),
            (216, 40),
            (40, 216),
        ];
        for (a, b) in duels {
            let d = (2 * n + a - b) % (2 * n);
            let out = rotated(&table, d as usize, 0);
            assert_eq!(first_won(out), Some(a >= b), "{a} v {b}");
            // Robust to noise of a thirty-second of a turn either way.
            assert_eq!(first_won(out.wrapping_add(1 << 59)), Some(a >= b));
            assert_eq!(first_won(out.wrapping_sub(1 << 59)), Some(a >= b));

            let halves = (a + b) * (position / 2);
            let winner = halves
                .wrapping_add(out.wrapping_mul(2))
                .wrapping_sub(DUEL_OFFSET);
            assert_eq!(winner, a.max(b) * position, "{a} v {b}");
        }
        // Nothing near zero or the half-turn decodes as an outcome.
        assert_eq!(first_won(0), None);
        assert_eq!(first_won(1 << 63), None);
        assert_eq!(first_won(1 << 60), None);
    }

    /// The final with integers standing in for ciphertexts: a thermometer per
    /// position, running sums, one read per finalist.
    fn tallies_by_thermometer(positions: &[usize], n: usize) -> Vec<u64> {
        let ones = vec![BEAT; n];
        let thermometers: Vec<Vec<u64>> = positions
            .iter()
            .map(|&phi| (0..n).map(|k| rotated(&ones, phi, k)).collect())
            .collect();
        (0..positions.len())
            .map(|t| {
                // Σ_{s<t} T_s, read at coefficient N − φ_t.
                (0..t)
                    .map(|s| rotated(&thermometers[s], n - positions[t], 0))
                    .fold(0u64, u64::wrapping_add)
            })
            .collect()
    }

    #[test]
    fn thermometers_count_wins_over_earlier_ones_and_ties_are_losses() {
        let cases: [&[usize]; 5] = [
            &[10, 200, 37, 37, 199, 1, 255],
            &[5, 5, 5, 5],
            &[1, 2, 3, 4, 5, 6],
            &[250, 3, 250, 100, 250],
            &[9, 8, 7, 7, 8, 9, 9],
        ];
        for positions in cases {
            let tallies = tallies_by_thermometer(positions, 256);
            for (t, &phi) in positions.iter().enumerate() {
                let wins = (0..t).filter(|&s| phi > positions[s]).count();
                assert_eq!(
                    beaten_by(tallies[t], t),
                    Some((t - wins) as u8),
                    "{positions:?}, contestant {t}"
                );
            }
        }
    }

    #[test]
    fn the_verdict_names_the_best_shift_with_ties_to_the_smaller() {
        // Scores for all 26 shifts as positions, with plenty of ties.
        let scores: [usize; ALPHABET] =
            std::array::from_fn(|i| 1 + (i * 37 + (i / 3) * 11) % 9 * 25);
        let outcomes: [bool; PAIRS] = std::array::from_fn(|p| scores[2 * p] >= scores[2 * p + 1]);
        let winners: Vec<usize> = (0..PAIRS)
            .map(|p| scores[2 * p].max(scores[2 * p + 1]))
            .collect();
        let tallies = tallies_by_thermometer(&winners, 256);
        let beaten: [u8; PAIRS] = std::array::from_fn(|p| beaten_by(tallies[p], p).unwrap());
        let verdict = Verdict::new(&outcomes, &beaten).unwrap();

        let best = *scores.iter().max().unwrap();
        let expected = scores.iter().position(|&s| s == best).unwrap();
        assert_eq!(verdict.key() as usize, expected);
        // Finalists come out in order of score.
        let in_order: Vec<usize> = verdict
            .finalists()
            .iter()
            .map(|&s| scores[s as usize])
            .collect();
        assert!(in_order.windows(2).all(|w| w[0] >= w[1]));
        // The key is the winner of the last duel that no earlier winner beat.
        let last_unbeaten = beaten.iter().rposition(|&b| b == 0).unwrap();
        assert_eq!(verdict.key() as usize / 2, last_unbeaten);
    }

    #[test]
    fn tallies_decode_under_noise_and_reject_nonsense() {
        for earlier in 0..PAIRS {
            for wins in 0..=earlier {
                let margin = 2 * wins as i64 - earlier as i64;
                let phase = (margin as u64).wrapping_mul(BEAT);
                let expected = Some((earlier - wins) as u8);
                assert_eq!(beaten_by(phase, earlier), expected);
                let wobble = BEAT / 2 - 1;
                assert_eq!(beaten_by(phase.wrapping_add(wobble), earlier), expected);
                assert_eq!(beaten_by(phase.wrapping_sub(wobble), earlier), expected);
                // Halfway to the next possible tally is nobody's value.
                assert_eq!(beaten_by(phase.wrapping_add(BEAT), earlier), None);
            }
            // More wins than there were contests.
            let too_many = ((earlier + 2) as u64).wrapping_mul(BEAT);
            assert_eq!(beaten_by(too_many, earlier), None);
        }
        assert!(Verdict::new(&[true; PAIRS], &[1; PAIRS]).is_none());
        assert_eq!(Verdict::new(&[true; PAIRS], &[0; PAIRS]).unwrap().key(), 24);
        assert_eq!(
            Verdict::new(&[false; PAIRS], &[0; PAIRS]).unwrap().key(),
            25
        );
    }
}
