//! Time each phase of a blind crack.
//!
//!     cargo run --release --example bench [threads]

use std::time::{Duration, Instant};

use et_tu::fhe::{ClientKey, Params};
use et_tu::{caesar, sample};

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

fn main() {
    let threads = std::env::args().nth(1).and_then(|t| t.parse().ok());
    println!("threads: {}", et_tu::fhe::set_threads(threads));
    let rounds = 40;
    let key = 3;
    let letters = caesar::letters(&caesar::encrypt(sample::ANTONY, key));

    let start = Instant::now();
    let client = ClientKey::generate(Params::DEFAULT);
    let seeded = client.evaluation_key();
    println!("client: generate keys          {:>10.2?}", start.elapsed());

    let start = Instant::now();
    let server = seeded.expand(Params::DEFAULT).unwrap();
    println!("server: expand evaluation key  {:>10.2?}", start.elapsed());

    for count in [40, 300, letters.len()] {
        let letters = &letters[..count];
        let mut encrypt = Vec::new();
        let mut score = Vec::new();
        let mut argmax = Vec::new();
        let mut decrypt = Vec::new();
        for _ in 0..rounds {
            let t = Instant::now();
            let encrypted = client.encrypt_letters(letters);
            encrypt.push(t.elapsed());

            let t = Instant::now();
            let scores = server.blind_scores(&encrypted).unwrap();
            score.push(t.elapsed());

            let t = Instant::now();
            let answer = server.blind_verdict(&scores);
            argmax.push(t.elapsed());

            let t = Instant::now();
            let guess = client.decrypt_verdict(&answer).unwrap().key();
            decrypt.push(t.elapsed());
            assert_eq!(guess, key);
        }
        let (encrypt, score, argmax, decrypt) = (
            median(encrypt),
            median(score),
            median(argmax),
            median(decrypt),
        );
        println!("\n{count} letters (median of {rounds})");
        println!("  client: encrypt              {encrypt:>10.2?}");
        println!("  server: blind scores         {score:>10.2?}");
        println!("  server: blind argmax         {argmax:>10.2?}");
        println!("  client: decrypt              {decrypt:>10.2?}");
        println!("  server total                 {:>10.2?}", score + argmax);
    }
}
