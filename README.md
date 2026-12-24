# Et tu, Server?

[![CI](https://github.com/pqcnerd/Et-Tu-Server/actions/workflows/ci.yml/badge.svg)](https://github.com/pqcnerd/Et-Tu-Server/actions/workflows/ci.yml)

A server that cracks Caesar ciphers it cannot read.

You hand it a Caesar ciphertext that has been encrypted a second time under
TFHE. It runs frequency analysis on the encrypted letters and hands back an
encrypted verdict on the key. It never learns the message, the shift, the
length of the text, or whether its guess was right.

    $ ettu-server &
    $ ettu caesar 3 "It was the best of times, it was the worst of times"
    Lw zdv wkh ehvw ri wlphv, lw zdv wkh zruvw ri wlphv
    $ ettu crack "Lw zdv wkh ehvw ri wlphv, lw zdv wkh zruvw ri wlphv"
    It was the best of times, it was the worst of times
    shift 3 · 1 ciphertext up, 1 down · server computed for 46.3ms · round trip 47.1ms

About 45 ms per crack on a laptop at 128-bit security, whatever the length of
the text. One millisecond of that is the frequency analysis. The rest is
finding the largest of 26 encrypted numbers, which takes 37 bootstraps here;
doing only that step with tfhe-rs's integer API takes 2.1 s on the same
machine.

## Running it

Needs the Rust toolchain pinned in `rust-toolchain.toml`.

    cargo build --release
    ./target/release/ettu demo             # both parts in one process, with timings
    ./target/release/ettu-server           # listens on 127.0.0.1:4403
    ./target/release/ettu crack "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj"

The first `crack` generates a client key (`ettu.key`) and uploads a 21 MB
evaluation key; after that a request is 8 kB up per 39 letters and 100 kB
down. `ettu crack --pad 8` always sends eight ciphertexts so the upload size
says nothing about the text. `ettu crack --top 3` prints the three best
candidates the verdict names instead of one.

A Vigenère cipher is a Caesar cipher per column, so the same server cracks
those too, one request per letter of the keyword, and never sees the keyword:

    $ ettu vigenere lemon "It was the best of times, it was the worst of times, …"
    Tx iof elq prdx at gtqqg, ve amg gsi icedx at gtqqg, …
    $ ettu crack --period 5 "Tx iof elq prdx at gtqqg, ve amg gsi icedx at gtqqg, …"
    It was the best of times, it was the worst of times, …
    keyword LEMON · 5 requests, 10 ciphertexts up · server computed for 265.9ms · round trip 273.0ms

The client has to know the period. Each column needs enough letters of its
own to be cracked; see the table under "What is approximate".

    cargo test                             # everything, including real HTTP
    cargo run --release --example bench    # per-phase timings
    cargo run --release --example accuracy # blind against plaintext analysis
    cargo run --release --features baseline --example baseline
                                           # the argmax with tfhe-rs's integer API

## How it works

### The analysis

For ciphertext letters `c_1 … c_n` and a candidate shift `s`,

    S(s) = Σ_i w[(c_i − s) mod 26]

where `w` is the log-probability of each English letter, clamped at −7 bits and
quantised to `0..=15`. The key is `argmax_s S(s)`: the shift whose undoing makes
the text most likely to be English. `src/scoring.rs` does this in the clear and
is the specification the encrypted version is tested against.

### Letters: one-hot in the coefficients

A GLWE ciphertext encrypts a polynomial of degree < N = 1024. The client cuts
the coefficients into slots of 26 and writes letter `j` of the text into slot
`j` as a one-hot vector: a single `δ` at coefficient `26·j + c_j`. One
ciphertext holds 39 letters and travels as 8 kB (the mask is sent as a seed).

Two things fall out of this encoding:

- **An empty slot is all zeros.** Padding is free and invisible.
- **The scale `δ` is inside the ciphertext.** The client sets
  `δ ≈ 2^62 / (15·n)` so that its own scores exactly fill the range the argmax
  can resolve. The server never needs to know `n`.

### Scores: linear, no bootstrap

Everything up to the argmax is linear in that encoding:

1. Add the ciphertexts together.
2. Fold the slots: `H(c) = Σ_j coefficient(26·j + c)`. Sample-extract and add.
   This is the histogram, as 26 LWE ciphertexts.
3. Correlate with the weights: `S(s) = Σ_c w[(c − s) mod 26] · H(c)`.

Additions and multiplications by constants below 16. Measured error on a score
after all of it, for a maximal upload of 128 ciphertexts: 2⁻³⁵ of a turn, a
millionth of a score unit. About a millisecond.

### Argmax: 13 duels, then a ranking

Blind rotation takes an LWE ciphertext with phase `φ` and a GLWE ciphertext of
a polynomial `P`, and returns a GLWE ciphertext of `P · X^(−φ̃)`, where `φ̃` is
`φ` rounded to one of 2N positions. A bootstrap reads one coefficient of the
result. Everything a bootstrap computes is negacyclic: `f(φ + ½) = −f(φ)`.

The server holds each score at *half* scale: twice its phase lies on the upper
half-turn. Doubling a ciphertext is free; halving one is impossible.

**1. Duels (13 rotations).** Shifts `2p` and `2p + 1` meet. Let `d` be the
difference of their full-scale scores, anywhere in `(−½, ½)`. One bootstrap
computes

    f(d) = sign(d)/4 + |d|/4 − 1/16

which is negacyclic, so it costs no padding bit. Its sign says who won, with
3/16 of a turn to spare. And `2·f(d) = |d|/2 + 3/8` whichever way round,
because the two signs differ by half a turn and doubling wipes that out. So

    a/2 + b/2 + 2·f(d) − 3/8  =  (a + b + |a − b|) / 2  =  max(a, b)

One bootstrap gives both the outcome, which goes to the client, and the
winner's score, which the server keeps without knowing whose it is. No
multiplexer, no encrypted index carried along.

**2. Thermometers (12 rotations).** Rotate the constant polynomial
`B·(1 + X + … + X^(N−1))` by each winner's score. Because `X^N = −1`, the
result `T_s` is `+B` in coefficients below `N − φ̃_s` and `−B` above: the score
written in unary, as a ciphertext.

**3. Tallies (12 rotations).** Coefficient `N − φ̃_t` of `T_s` is `+B` exactly
when `φ̃_s < φ̃_t`. So coefficient `N − φ̃_t` of the *sum* of the thermometers
of the winners before `t` is `B·(wins − losses)` for `t` against all of them
at once — and blind rotation can read a coefficient at an encrypted position:
it is the constant term after rotating by that position. The accumulator is
no longer a public lookup table but a ciphertext, which blind rotation does
not mind.

Each pair of winners is compared once, by the later of the two. The 12 tallies
are the *inversion table* (Lehmer code) of the winners' ranking, which pins the
whole ranking down. The client decrypts 13 outcomes and 12 tallies, rebuilds
the order by insertion, and reads the key off the top. It compares nothing.

Layers 2 and 3 use the *same* rounded positions `φ̃` (the rounded ciphertext is
kept and mirrored rather than rounded twice), so the final is made of exact
integer comparisons with ties to the earlier winner: a strict total order,
whatever the input. Likewise a duel's outcome and its winner's score come from
one rounded difference and cannot disagree.

Outcomes must decode near ±¼ and tallies to a count of the right parity and
range, so an answer made under some other key is rejected, not misread.

### What is approximate

The rounding. A score lands on one of 944 usable positions with an error of
about five: `√(n/48) ≈ 4.3` from rounding 884 mask coefficients (the centred
modulus switch, which removes the known mean of the error for a binary key),
plus the key switch. A finalist has been through that twice. Two scores closer
than about 1–2% of the full range `15·n` are a toss-up.

For English that hardly matters, because a text long enough for frequency
analysis to work at all leaves a wide gap. `examples/accuracy.rs` enciphers
400 windows of the sample text per length with random shifts and cracks each
both ways:

| letters | plaintext analysis finds the key | blind analysis finds the key | the two agree | largest gap the blind one got wrong |
|--------:|---------:|---------:|---------:|------------------:|
|      10 |   78.5 % |   77.5 % |   95.2 % | 2.0 % of the range |
|      20 |   95.8 % |   95.5 % |   98.8 % | 0.7 % of the range |
|      40 |    100 % |    100 % |    100 % |                 — |
|      80 |    100 % |    100 % |    100 % |                 — |
|     160 |    100 % |    100 % |    100 % |                 — |

Short texts defeat frequency analysis whoever runs it. Doing it blind costs
about a point on top at 10 letters and nothing measurable from 40. The windows
all come from one speech, so read the first two columns as an illustration,
not as a property of English. With nothing to go on — an empty text — the
server still names exactly one shift, at random.

### What can go wrong

Apart from a close call between two scores, two things, both by noise:

- **The answer fails to decode.** A tally is off by more than 2⁻⁷ of a turn,
  or a duel's outcome by more than 2⁻⁵. Measured noise on a tally is 2⁻¹²·⁶
  rms, so that is a 48σ event. The client would report an error, not a wrong
  key. None of the 2000 cracks behind the table above did.
- **A score is rounded across the end of its range.** That would give a wrong
  answer silently. The guard bands are 40 positions wide against a rounding
  error of about 5.5, so even a score at the very end of the range, which
  takes a text of one repeated letter, is seven standard deviations from
  wrapping. `tests/fhe.rs` cracks exactly those texts.

## What the server sees

- The **evaluation key**: a bootstrapping key and a key-switching key. Public
  material, secure under the usual TFHE assumption that publishing encryptions
  of one key under another is safe.
- The **number of ciphertexts**, which bounds the text at 39 letters each.
  `--pad` fixes it.
- With `--period`, the **number of requests**: the length of the keyword.
- Ciphertexts in, ciphertexts out. The computation is the same sequence of
  operations for every input, so its timing carries nothing either.

It does not see the letters, the histogram, the scores, who won any duel, the
ranking, the key, or any signal of whether the key is right.

The client learns slightly more than the key: the winner of each duel and the
order of the 13 winners. That is information about its own text.

The server is assumed honest-but-curious: nothing stops a malicious one from
returning a well-formed wrong answer, and nothing proves it ran this circuit.
The transport is plain HTTP. What travels is already encrypted, but put TLS in
front if the link needs integrity.

## Parameters

Both the LWE and the GLWE instance are taken unchanged from a tfhe-rs
parameter set that targets 128 bits,
`V1_4_PARAM_MESSAGE_2_CARRY_1_KS_PBS_GAUSSIAN_2M128`:

|                         |                                             |
|-------------------------|---------------------------------------------|
| small LWE key           | n = 884, binary, Gaussian noise σ = 2⁻¹⁹·³   |
| GLWE key                | k = 2, N = 1024, binary, Gaussian noise σ = 2⁻⁴⁸·³ |
| modulus                 | q = 2⁶⁴                                     |
| bootstrapping key       | base 2²³, 1 level                           |
| key-switching key       | base 2⁵, 3 levels                           |

Rank 2 at degree 1024 has the same total dimension as the usual rank 1 at
degree 2048, and the same noise, but its blind rotation measured a quarter
cheaper here. No parameter was tuned by hand; there is no security estimate in
this repository beyond the library's.

Noise, as fractions of a turn:

| where                                        | size        |                    |
|----------------------------------------------|-------------|--------------------|
| a score, after linear scoring                | 2⁻³⁵        | measured, worst    |
| output of one blind rotation                 | 2⁻¹⁵        | measured           |
| a duel's outcome, rounded to 16 bits         | ≈ 2⁻¹²·⁸    | estimated; 2⁻⁵ of slack |
| a tally, rounded to 16 bits                  | 2⁻¹²·⁶      | measured, rms; 2⁻⁷ of slack |
| rounding a score to a position               | ≈ 5 / 2048  | estimated          |

## Speed

Ryzen AI 9 HX 370 laptop (4 fast cores, 8 slow ones), release build, one thread
per physical core, other work running:

| phase                         | 40 letters | 300 letters | 1099 letters |
|-------------------------------|-----------:|------------:|-------------:|
| client: encrypt               |     0.9 ms |      3.6 ms |      10.4 ms |
| server: blind scores          |     0.4 ms |      0.8 ms |       1.7 ms |
| server: blind argmax          |      41 ms |       42 ms |        43 ms |
| client: decrypt               |      11 µs |       11 µs |        10 µs |

Those are medians of 40 back-to-back runs, and they move with whatever else
the machine is doing: 41–47 ms across runs on the day of writing. A single
request to an idle server takes 46–61 ms, since the cores have to wake up.
Once per key: 0.25 s to generate, 21 MB to upload, 0.16 s for the server to
expand.

For scale, `examples/baseline.rs` does only the argmax — 26 encrypted 16-bit
scores in, encrypted index of the largest out — with tfhe-rs's integer API,
as a parallel knockout of `ge` and `select`: 2.1 s on the same machine, about
45 times slower. It is not the same computation. The baseline is exact on
16-bit integers and returns a single ciphertext; this one resolves a percent
or so of the score range and returns 25 small ones.

Where the 43 ms goes: two rounds of 13 key switches at 2.8 ms each, and three
layers of blind rotations at 11–13 ms each. A rotation is 884 sequential
steps and takes about 8 ms on a fast core, so three layers cannot take less
than 24 ms on any number of cores; this machine has about nine fast cores'
worth of capacity for thirteen rotations at a time.

What made it fast, in order:

1. **Linear scoring** on one-hot coefficients. No bootstrap until the argmax.
2. **Fewer rotations.** 325 pairwise comparisons would be 325 bootstraps. A
   thermometer ranking of all 26 is 50 rotations in two layers. Duels first
   halve the field for 13, leaving a ranking of 13 for 24.
3. **A smaller ring at higher rank.** Same security and noise, cheaper FFTs.
4. **Passing rotations between threads.** A rotation cannot be split but it
   can be handed over. Each thread carries one for 16 steps and trades it for
   another, so every rotation gets its share of the fast cores and a layer
   finishes at the pace of the whole machine, not of its slowest core. A
   fifth to a quarter faster on this laptop than one rotation per thread.
5. **One thread per physical core.** A thread parked mid-rotation stalls that
   rotation; with every hyperthread in use that happens constantly.

Ranking all 26 directly, 50 rotations in two layers, measured 50–58 ms here.
With 25 or more real cores it would likely be the better choice, since depth
matters more than count there; that is a guess from layer timings, not a
measurement.

Earlier versions are in the git history. The first: one LWE ciphertext and
one blind rotation per letter, then a 350-bootstrap round-robin, 1.7 s for a
thousand letters. The second: 77 rotations in three layers returning the key
in a single ciphertext, 125 ms.

## Layout

    src/caesar.rs        the cipher
    src/vigenere.rs      a Caesar cipher per column
    src/scoring.rs       frequency analysis in the clear: the specification
    src/fhe/params.rs    the LWE and GLWE instances
    src/fhe/layout.rs    encodings: slots, scales, the duel table, tallies
    src/fhe/client.rs    keys, encryption of letters, decryption of the answer
    src/fhe/server.rs    blind scores, blind argmax, the relay of rotations
    src/wire.rs          message formats and limits
    src/service.rs       the HTTP server
    src/remote.rs        the HTTP client
    src/bin/             ettu-server and ettu
    tests/fhe.rs         the encrypted computation against the reference
    tests/http.rs        client and server over a real socket
    examples/bench.rs    per-phase timings
    examples/accuracy.rs blind against plaintext analysis on short texts
    examples/baseline.rs the argmax with tfhe-rs's integer API

## Protocol

| request               | body                           | response                 |
|-----------------------|--------------------------------|--------------------------|
| `GET /v1/protocol`    |                                | protocol and parameters  |
| `PUT /v1/keys/{id}`   | evaluation key, seeded, 21 MB  | `201`                    |
| `POST /v1/crack/{id}` | 1–128 seeded GLWE ciphertexts  | 25 LWE ciphertexts at 16 bits a coefficient, 100 kB |

Bodies are bincode. `{id}` is 32 random hex digits chosen by the client; a
`404` on `crack` means the server has dropped the key and wants it again. The
server keeps the eight most recently used keys, at about 110 MB each.

## Licence

MIT; see `LICENSE`. This is a toy for the pleasure of it: nobody has audited
it, and a Caesar cipher was never keeping anything safe to begin with.

Built on [tfhe-rs](https://github.com/zama-ai/tfhe-rs), `core_crypto` layer
only, which has its own licence (BSD-3-Clause-Clear). That one is not MIT and
is worth reading before using any of this for more than fun.
