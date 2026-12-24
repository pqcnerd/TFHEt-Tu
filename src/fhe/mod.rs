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

pub use client::{ClientKey, Slot};
pub use params::Params;
pub use server::{
    EncryptedKey, EncryptedLetters, EncryptedScores, EvaluationKey, SeededEvaluationKey,
};

/// Most ciphertexts the server will sum in one request.
///
/// Every blind rotation adds independent noise to the score vector, so the
/// noise of a score grows like `√slots` while the torus value of one score
/// unit shrinks like `1/slots`. A thousand letters is already far more than
/// frequency analysis needs.
pub const MAX_SLOTS: usize = 1024;

/// Why a request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The upload contained no ciphertexts.
    Empty,
    /// The upload contained more than [`MAX_SLOTS`] ciphertexts.
    TooLong { slots: usize },
    /// Something has the wrong shape for the agreed parameters.
    Malformed(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Empty => write!(f, "no ciphertexts to analyse"),
            Error::TooLong { slots } => {
                write!(f, "{slots} ciphertexts exceeds the limit of {MAX_SLOTS}")
            }
            Error::Malformed(what) => write!(f, "malformed input: {what}"),
        }
    }
}

impl std::error::Error for Error {}
