//! What goes over the wire, and how.
//!
//! Three message bodies, each the bincode encoding of one type:
//!
//! | request                     | body                    | response         |
//! |-----------------------------|-------------------------|------------------|
//! | `PUT /v1/keys/{id}`         | [`SeededEvaluationKey`] | —                |
//! | `POST /v1/crack/{id}`       | [`EncryptedLetters`]    | [`EncryptedVerdict`] |
//! | `GET /v1/protocol`          | —                       | [`PROTOCOL`]     |
//!
//! `{id}` is 32 hex digits chosen at random by the client. It names the
//! evaluation key and nothing else; knowing it lets you spend the server's CPU
//! on that key but not decrypt anything.
//!
//! [`SeededEvaluationKey`]: crate::fhe::SeededEvaluationKey
//! [`EncryptedLetters`]: crate::fhe::EncryptedLetters
//! [`EncryptedVerdict`]: crate::fhe::EncryptedVerdict

use bincode::Options;
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Names the message formats and the parameter set. Client and server must
/// agree on it exactly.
pub const PROTOCOL: &str = "et-tu/2 tfhe-rs/1.9 PARAM_MESSAGE_2_CARRY_1_KS_PBS_GAUSSIAN_2M128";

/// Largest evaluation key the server reads. The real one is about 21 MB.
pub const MAX_KEY_BYTES: usize = 48 << 20;

/// Largest letter upload the server reads: 128 ciphertexts of 8 kB, with room.
pub const MAX_LETTERS_BYTES: usize = 2 << 20;

/// Largest answer the client reads. The real one is about 100 kB.
pub const MAX_ANSWER_BYTES: usize = 1 << 20;

/// Header carrying the time the server spent computing, in microseconds.
pub const COMPUTE_MICROS_HEADER: &str = "x-ettu-compute-micros";

fn options(limit: usize) -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit as u64)
}

/// Serialise a message.
pub fn encode<T: Serialize>(message: &T) -> Vec<u8> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .serialize(message)
        .expect("in-memory serialisation of plain data cannot fail")
}

/// Deserialise a message.
///
/// A length prefix inside `bytes` cannot make this allocate more than
/// `bytes.len()`. The result is structurally well-formed and nothing more;
/// its dimensions still have to be checked against the parameters.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, bincode::Error> {
    options(bytes.len()).deserialize(bytes)
}

/// Format a key id for a URL.
pub fn format_id(id: u128) -> String {
    format!("{id:032x}")
}

/// Parse a key id from a URL. Exactly 32 hex digits.
pub fn parse_id(text: &str) -> Option<u128> {
    if text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        u128::from_str_radix(text, 16).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip() {
        for id in [0, 1, u128::MAX, 0xdead_beef << 64] {
            assert_eq!(parse_id(&format_id(id)), Some(id));
        }
        assert_eq!(parse_id("abc"), None);
        assert_eq!(parse_id(&"g".repeat(32)), None);
        assert_eq!(parse_id(&format!("+{}", "1".repeat(31))), None);
    }

    #[test]
    fn decode_refuses_lying_length_prefixes() {
        // A Vec<u64> claiming a billion elements, backed by nothing.
        let mut bytes = encode(&vec![1u64, 2, 3]);
        bytes[..8].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        assert!(decode::<Vec<u64>>(&bytes).is_err());
        assert!(decode::<Vec<u64>>(&encode(&vec![1u64, 2, 3])).is_ok());
    }
}
