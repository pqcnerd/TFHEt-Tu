# Et tu, Server?

A server that cracks Caesar ciphers it cannot read.

You hand it a Caesar ciphertext that has been encrypted a second time under
fully homomorphic encryption. It runs frequency analysis on the encrypted
letters and hands back an encryption of the key. It never learns the message,
the shift, or whether its guess was right.

## Status

Built in stages:

- [x] **0 — the cipher and the analysis, in the clear.** `caesar` and `scoring`
      are the reference the encrypted circuit has to agree with.
- [x] **1 — blind scoring.** Encrypted letters in, encrypted scores out.
- [x] **2 — blind argmax.** Encrypted scores in, encrypted key out.
- [x] **3 — make it fast.** First version: one bootstrap per letter and a
      350-bootstrap tournament, 1.7 s for a thousand letters. Now: letters
      arrive one-hot in the coefficients of ring ciphertexts, so scoring is
      linear and takes a millisecond, and the argmax ranks the scores with 77
      blind rotations. About 0.12 s whatever the length, and the server no
      longer learns the length either.
- [ ] 4 — the actual server and a client CLI.

## The analysis

For ciphertext letters `c_1 … c_n` and a candidate shift `s`,

    S(s) = Σ_i w[(c_i − s) mod 26]

where `w` is the log-probability of each English letter, clamped at −7 bits and
quantised to `0..=15`. The key is `argmax_s S(s)`: the shift whose undoing makes
the text most likely to be English.

## Building

    cargo test
    cargo run --release --example bench

Needs the Rust toolchain pinned in `rust-toolchain.toml`.
