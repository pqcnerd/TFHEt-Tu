# Et tu, Server?

A server that cracks Caesar ciphers it cannot read.

You hand it a Caesar ciphertext that has been encrypted a second time under
TFHE. It runs frequency analysis on the encrypted letters and hands back an
encryption of the key. It never learns the message, the shift, the length of
the text, or whether its guess was right.

    $ ettu-server &
    $ ettu caesar 3 "It was the best of times, it was the worst of times"
    Lw zdv wkh ehvw ri wlphv, lw zdv wkh zruvw ri wlphv
    $ ettu crack "Lw zdv wkh ehvw ri wlphv, lw zdv wkh zruvw ri wlphv"
    It was the best of times, it was the worst of times
    shift 3 · 1 ciphertext up, 1 down · server computed for 128ms · round trip 129ms

About an eighth of a second per crack on a laptop, whatever the length of the
text. One millisecond of that is the frequency analysis. The rest is finding
the largest of 26 numbers.

## Running it

Needs the Rust toolchain pinned in `rust-toolchain.toml`.

    cargo build --release
    ./target/release/ettu demo             # both parts in one process, with timings
    ./target/release/ettu-server           # listens on 127.0.0.1:4403
    ./target/release/ettu crack "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj"

The first `crack` generates a client key (`ettu.key`) and uploads a 29 MB
evaluation key; after that a request is a few hundred kilobytes up and 16 kB
down. `ettu crack --pad 8` always sends eight ciphertexts so the upload size
says nothing about the text.

    cargo test                             # everything, including real HTTP
    cargo run --release --example bench    # per-phase timings

## How it works

### The analysis

For ciphertext letters `c_1 … c_n` and a candidate shift `s`,

    S(s) = Σ_i w[(c_i − s) mod 26]

where `w` is the log-probability of each English letter, clamped at −7 bits and
quantised to `0..=15`. The key is `argmax_s S(s)`: the shift whose undoing makes
the text most likely to be English. `src/scoring.rs` does this in the clear and
is the specification the encrypted version is tested against.

### Letters: one-hot in the coefficients

A GLWE ciphertext encrypts a polynomial of degree < N = 2048. The client cuts
the coefficients into slots of 26 and writes letter `j` of the text into slot
`j` as a one-hot vector: a single `δ` at coefficient `26·j + c_j`. One
ciphertext holds 78 letters and travels as 16 kB (the mask is sent as a seed).

Two things fall out of this encoding:

- **An empty slot is all zeros.** Padding is free and invisible.
- **The scale `δ` is inside the ciphertext.** The client sets
  `δ ≈ 2^63 / (15·n)` so that its own scores exactly fill the half-turn the
  argmax can resolve. The server never needs to know `n`.

### Scores: linear, no bootstrap

Everything up to the argmax is linear in that encoding:

1. Add the ciphertexts together.
2. Fold the slots: `H(c) = Σ_j coefficient(26·j + c)`. Sample-extract and add.
   This is the histogram, as 26 LWE ciphertexts.
3. Correlate with the weights: `S(s) = Σ_c w[(c − s) mod 26] · H(c)`.

Additions and multiplications by constants below 16. Measured error on a score
after all of it, for a maximal upload of 64 ciphertexts: 2⁻³⁵ of a turn, a
millionth of a score unit. About a millisecond.

### Argmax: ranking by blind rotation

Blind rotation takes an LWE ciphertext with phase `φ` and a GLWE ciphertext of
a polynomial `P`, and returns a GLWE ciphertext of `P · X^(−φ̃)`, where `φ̃` is
`φ` rounded to one of 2N positions. A bootstrap reads one coefficient of the
result. Here whole polynomials get used, three layers deep.

**1. Thermometers (26 rotations).** Rotate the constant polynomial
`W·(1 + X + … + X^(N−1))` by each score. Because `X^N = −1`, the result `T_t`
is `+W` in coefficients below `N − φ̃_t` and `−W` above: the score written in
unary.

**2. Tallies (26 rotations).** Coefficient `N − 1 − φ̃_s` of `T_t` is `+W`
exactly when `φ̃_t ≤ φ̃_s`. So coefficient `N − 1 − φ̃_s` of the *sum* of the
other 25 thermometers is `W·(wins − losses)` for shift `s` against everyone at
once — and blind rotation can read a coefficient at an encrypted position: it
is the constant term after rotating by that position. The accumulator is no
longer a public lookup table but a ciphertext, which blind rotation does not
mind. Thermometers of lower-indexed shifts go in multiplied by `X^(−1)`, which
turns their `≤` into `<` and breaks ties.

All 325 pairwise comparisons, for 52 rotations.

**3. Verdicts (25 rotations).** A shift is the maximum iff it won all 25, iff
its tally exceeds `24·W`. One sign bootstrap each, with the output amplitude
chosen so that it yields `s/26` of a turn for the winner and `0` otherwise.
The sum of the verdicts is the key, as an element of `Z_26` on the torus, in
one LWE ciphertext.

With `W` at 1/100 of a turn the tally `(wins − losses) − 24` is odd and lies
in `−49..=1`, so it never comes within 1/100 of a turn of either point where
the sign flips. Sign is negacyclic, so no padding bit is spent anywhere.

Layers 1 and 2 use the *same* rounded positions `φ̃` (the rounded ciphertext
is kept and mirrored rather than rounded twice), so the comparisons are exact
integer comparisons with ties to the smaller index: a strict total order.
Exactly one shift wins, whatever the input.

### What is approximate

The rounding. A score lands on one of 1952 usable positions with an error of
about five positions: `√(n/48) ≈ 4.4` from rounding 918 mask coefficients (the
centred modulus switch, which removes the known mean of the error for a binary
key), plus the key switch. Two scores closer than about 2% of the full range
`15·n` are a toss-up.

For English that hardly matters. In simulation the true key leads the runner-up
by about 14% of the range at the median for 40-letter texts, and by 4% at the
first percentile. On
the 35 lines of the test text (25–40 letters each) the blind answer matches
the plaintext analysis 35 times out of 35. With nothing to go on — an empty
text — it still names exactly one shift, at random.

## What the server sees

- The **evaluation key**: a bootstrapping key and a key-switching key. Public
  material, secure under the usual TFHE assumption that publishing encryptions
  of one key under another is safe.
- The **number of ciphertexts**, which bounds the text at 78 letters each.
  `--pad` fixes it.
- Ciphertexts in, a ciphertext out. The computation is the same sequence of
  operations for every input, so its timing carries nothing either.

It does not see the letters, the histogram, the scores, the tallies, the key,
or any signal of whether the key is right.

The server is assumed honest-but-curious: nothing stops a malicious one from
returning nonsense, and nothing proves it ran this circuit. The transport is
plain HTTP. What travels is already encrypted, but put TLS in front if the
link needs integrity.

## Parameters

Both the LWE and the GLWE instance are taken unchanged from tfhe-rs's default
set, `PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, which targets 128 bits:

|                         |                                             |
|-------------------------|---------------------------------------------|
| small LWE key           | n = 918, binary, noise TUniform(2⁴⁵)        |
| GLWE key                | k = 1, N = 2048, binary, noise TUniform(2¹⁷) |
| modulus                 | q = 2⁶⁴                                     |
| bootstrapping key       | base 2²³, 1 level                           |
| key-switching key       | base 2⁴, 4 levels                           |

Noise, as fractions of a turn:

| where                                        | size        |                    |
|----------------------------------------------|-------------|--------------------|
| a score, after linear scoring                | 2⁻³⁵        | measured, worst    |
| output of one blind rotation                 | 2⁻¹⁴·⁵      | measured           |
| a tally (25 thermometers, rotated)           | ≈ 2⁻¹²      | estimated; tallies are 2⁻⁵·⁶ apart |
| rounding a score or tally to a position      | ≈ 5 / 4096  | estimated          |
| the key (25 verdicts summed)                 | ≈ 2⁻¹²      | estimated; 2⁻⁵·⁷ to spare |

A verdict's decision point is 41 positions from the nearest tally, about eight
standard deviations.

## Speed

Ryzen AI 9 HX 370 laptop, 24 threads, release build, other work running:

| phase                         | 40 letters | 300 letters | 1099 letters |
|-------------------------------|-----------:|------------:|-------------:|
| client: encrypt               |     0.5 ms |      2.3 ms |       7.5 ms |
| server: blind scores          |     0.7 ms |      1.0 ms |       1.6 ms |
| server: blind argmax          |     121 ms |      128 ms |       126 ms |
| client: decrypt               |       2 µs |        2 µs |         2 µs |

Once per key: 0.3 s to generate, 29 MB to upload, 0.3 s for the server to
expand.

The argmax is 77 blind rotations of about 10 ms each, 26 at a time. On this
machine 24 threads deliver roughly seven cores' worth of rotations, so each
layer takes about 40 ms; with 26 real cores the whole thing should be nearer
35 ms. Things tried that made no measurable difference: walking the 60 MB
bootstrapping key in cache-sized blocks shared by all threads, and a
work-stealing queue of partial rotations.

The first working version did it differently and is in the history: one LWE
ciphertext and one blind rotation per letter (reading 26 coefficients of each
rotated score table), then a 350-bootstrap round-robin. 1.7 s for a thousand
letters.

## Layout

    src/caesar.rs        the cipher
    src/scoring.rs       frequency analysis in the clear: the specification
    src/fhe/params.rs    the LWE and GLWE instances
    src/fhe/layout.rs    encodings: slots, scales, guard bands, the key in Z_26
    src/fhe/client.rs    keys, encryption of letters, decryption of the answer
    src/fhe/server.rs    blind scores, blind argmax
    src/wire.rs          message formats and limits
    src/service.rs       the HTTP server
    src/remote.rs        the HTTP client
    src/bin/             ettu-server and ettu
    tests/fhe.rs         the encrypted computation against the reference
    tests/http.rs        client and server over a real socket

## Protocol

| request               | body                           | response                 |
|-----------------------|--------------------------------|--------------------------|
| `GET /v1/protocol`    |                                | protocol and parameters  |
| `PUT /v1/keys/{id}`   | evaluation key, seeded, 29 MB  | `201`                    |
| `POST /v1/crack/{id}` | 1–64 seeded GLWE ciphertexts   | one LWE ciphertext       |

Bodies are bincode. `{id}` is 32 random hex digits chosen by the client; a
`404` on `crack` means the server has dropped the key and wants it again. The
server keeps the eight most recently used keys, at about 120 MB each.

## Built on

[tfhe-rs](https://github.com/zama-ai/tfhe-rs), `core_crypto` layer only. Its
licence (BSD-3-Clause-Clear) is worth reading before using any of this for
more than fun.
