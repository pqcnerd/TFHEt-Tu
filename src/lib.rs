//! Et tu, Server? — a server that cracks Caesar ciphers it cannot read.
//!
//! The client sends a Caesar ciphertext that has been encrypted a second time
//! under TFHE. The server runs frequency analysis on data it cannot see and
//! returns an encrypted verdict that only the client can read the most likely
//! shift from. It learns neither the message, nor its length, nor the shift,
//! nor whether its guess was right.
//!
//! * [`caesar`] — the cipher itself.
//! * [`vigenere`] — the same cipher with a different shift per column, which
//!   the same server cracks a column at a time.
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
pub mod vigenere;
pub mod wire;
