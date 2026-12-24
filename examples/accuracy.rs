//! How often does the blind crack get it right?
//!
//!     cargo run --release --example accuracy [trials per length]
//!
//! Takes windows of the sample text at pseudo-random offsets, enciphers each
//! with a pseudo-random shift, and cracks it twice: in the clear with
//! `scoring`, and blind. Short texts defeat frequency analysis whoever runs
//! it, so three things are counted: how often the plaintext analysis finds
//! the key, how often the blind one does, and how often the two agree.
//!
//! Where they disagree, the blind argmax has confused two scores. The size
//! of the largest such confusion, as a fraction of the score range, is the
//! resolution the README talks about.

use et_tu::caesar::ALPHABET;
use et_tu::fhe::{ClientKey, Params};
use et_tu::scoring::{self, MAX_WEIGHT};
use et_tu::{caesar, sample};

/// xorshift64: reproducible, and no dependency for the sake of an example.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

fn main() {
    let trials: usize = std::env::args()
        .nth(1)
        .and_then(|t| t.parse().ok())
        .unwrap_or(300);
    et_tu::fhe::set_threads(None);
    let text = caesar::letters(sample::ANTONY);
    let client = ClientKey::generate(Params::DEFAULT);
    let server = client.evaluation_key().expand(Params::DEFAULT).unwrap();
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);

    println!("{trials} windows of the sample text per length\n");
    println!("letters   clear finds key   blind finds key   blind = clear   worst confusion");
    for length in [10, 20, 40, 80, 160] {
        let (mut clear_right, mut blind_right, mut agree) = (0, 0, 0);
        let mut worst = 0.0f64;
        for _ in 0..trials {
            let start = rng.below(text.len() - length + 1);
            let shift = rng.below(ALPHABET) as u8;
            let letters: Vec<u8> = text[start..start + length]
                .iter()
                .map(|&l| (l + shift) % ALPHABET as u8)
                .collect();

            let scores = scoring::scores(&letters);
            let clear = scoring::crack(&letters);
            let answer = server.crack(&client.encrypt_letters(&letters)).unwrap();
            let blind = client.decrypt_verdict(&answer).unwrap().key();

            clear_right += (clear == shift) as usize;
            blind_right += (blind == shift) as usize;
            agree += (blind == clear) as usize;
            let gap = scores[clear as usize] - scores[blind as usize];
            worst = worst.max(gap as f64 / (length as f64 * MAX_WEIGHT as f64));
        }
        let percent = |count: usize| 100.0 * count as f64 / trials as f64;
        println!(
            "{length:>7}   {:>14.1}%   {:>14.1}%   {:>12.1}%   {:>13.2}% of range",
            percent(clear_right),
            percent(blind_right),
            percent(agree),
            100.0 * worst
        );
    }
}
