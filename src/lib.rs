//! Et tu, Server? — a server that cracks Caesar ciphers it cannot read.
//!
//! The client sends a Caesar ciphertext that has been encrypted a second time,
//! letter by letter, under TFHE. The server runs frequency analysis on data it
//! cannot see and returns an encryption of the most likely shift. It learns
//! neither the message, nor the shift, nor whether its guess was right.
//!
//! * [`caesar`] — the cipher itself.
//! * [`scoring`] — the frequency analysis, in the clear. This is the reference
//!   that the homomorphic circuit must agree with.
//! * [`fhe`] — the same analysis on encrypted letters.
//! * [`wire`], [`service`], [`remote`] — the protocol, the HTTP server and the
//!   HTTP client around it.

pub mod caesar;
pub mod fhe;
pub mod remote;
pub mod sample;
pub mod scoring;
pub mod service;
pub mod wire;
