//! How long does the argmax take with tfhe-rs's integer API?
//!
//!     cargo run --release --features baseline --example baseline
//!
//! This is the obvious way to do the second half of the job: 26 encrypted
//! 16-bit scores in, the index of the largest out, as a knockout bracket of
//! `gt` and `select`, every round in parallel. Same library, same machine,
//! default parameters (128-bit security).
//!
//! It is exact on 16-bit integers, where this project's argmax resolves about
//! half a percent of the score range, and it returns one ciphertext where
//! this project returns 25 small ones. It does not include scoring at all.

use std::time::Instant;

use rayon::prelude::*;
use tfhe::prelude::*;
use tfhe::{generate_keys, set_server_key, ConfigBuilder, FheUint16, FheUint8};

use et_tu::{caesar, sample, scoring};

fn main() {
    let key = 3u8;
    let letters = caesar::letters(&caesar::encrypt(sample::ANTONY, key));
    let scores = scoring::scores(&letters[..300]);

    let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    rayon::broadcast(|_| set_server_key(server_key.clone()));
    set_server_key(server_key);

    let mut times = Vec::new();
    for _ in 0..5 {
        let mut field: Vec<(FheUint16, FheUint8)> = scores
            .iter()
            .enumerate()
            .map(|(shift, &score)| {
                (
                    FheUint16::encrypt(score as u16, &client_key),
                    FheUint8::encrypt(shift as u8, &client_key),
                )
            })
            .collect();

        let start = Instant::now();
        while field.len() > 1 {
            field = field
                .par_chunks(2)
                .map(|pair| match pair {
                    [(a, i), (b, j)] => {
                        // Ties go to the earlier shift.
                        let first = a.ge(b);
                        (first.select(a, b), first.select(i, j))
                    }
                    [bye] => bye.clone(),
                    _ => unreachable!(),
                })
                .collect();
        }
        times.push(start.elapsed());

        let winner: u8 = field[0].1.decrypt(&client_key);
        assert_eq!(winner, key);
    }
    times.sort();
    println!(
        "tfhe-rs integer API, argmax of 26 encrypted u16: median {:.2?} (best {:.2?}) on {} threads",
        times[times.len() / 2],
        times[0],
        rayon::current_num_threads()
    );
}
