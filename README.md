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
- [x] **1 — blind scoring.** Encrypted letters in, encrypted scores out: one
      blind rotation per letter, read at 26 coefficients instead of one.
- [x] **2 — blind argmax.** Encrypted scores in, encrypted key out: a
      round-robin tournament of sign bootstraps, two deep.
- [ ] 3 — padding, so the server does not learn the message length either.
- [ ] 4 — the actual server and a client CLI.

## The analysis

For ciphertext letters `c_1 … c_n` and a candidate shift `s`,

    S(s) = Σ_i w[(c_i − s) mod 26]

where `w` is the log-probability of each English letter, clamped at −7 bits and
quantised to `0..=15`. The key is `argmax_s S(s)`: the shift whose undoing makes
the text most likely to be English.

## Building

    cargo test

Needs the Rust toolchain pinned in `rust-toolchain.toml`.
