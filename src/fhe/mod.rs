//! The encrypted side: cracking a Caesar cipher without seeing it.
//!
//! * [`params`] — the LWE/GLWE instances everything rests on.
//! * [`layout`] — how letters, scores and keys are laid out on the torus.
//! * [`client`] — key generation, encryption of letters, decryption of the key.
//! * [`server`] — the blind computation.

pub mod client;
pub mod layout;
pub mod params;
pub mod server;

pub use client::ClientKey;
pub use params::Params;
pub use server::{
    EncryptedKey, EncryptedLetters, EncryptedScores, EvaluationKey, SeededEvaluationKey,
};

/// Most ciphertexts the server accepts in one request.
///
/// With the default parameters that is just under five thousand letters, far
/// more than frequency analysis needs. The cost to the server barely depends
/// on it; the limit only bounds the size of an upload.
pub const MAX_CIPHERTEXTS: usize = 64;

/// Why a request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The upload contained no ciphertexts.
    Empty,
    /// The upload contained more than [`MAX_CIPHERTEXTS`] ciphertexts.
    TooLong { ciphertexts: usize },
    /// Something has the wrong shape for the agreed parameters.
    Malformed(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Empty => write!(f, "no ciphertexts to analyse"),
            Error::TooLong { ciphertexts } => write!(
                f,
                "{ciphertexts} ciphertexts exceeds the limit of {MAX_CIPHERTEXTS}"
            ),
            Error::Malformed(what) => write!(f, "malformed input: {what}"),
        }
    }
}

impl std::error::Error for Error {}
