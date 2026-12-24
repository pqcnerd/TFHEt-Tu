//! The HTTP client: talks to a server running [`service`](crate::service).

use std::time::Duration;

use crate::fhe::{EncryptedLetters, EncryptedVerdict, SeededEvaluationKey};
use crate::wire;

/// Something went wrong talking to the server.
#[derive(Debug)]
pub enum Error {
    /// The request never got an HTTP response.
    Transport(String),
    /// The server answered with an error status.
    Refused { status: u16, message: String },
    /// The server speaks a different protocol or parameter set.
    Protocol { server: String },
    /// The response body would not decode.
    Garbled(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Transport(why) => write!(f, "cannot reach the server: {why}"),
            Error::Refused { status, message } => {
                write!(f, "server refused ({status}): {}", message.trim())
            }
            Error::Protocol { server } => write!(
                f,
                "protocol mismatch: server speaks {server:?}, this client {:?}",
                wire::PROTOCOL
            ),
            Error::Garbled(why) => write!(f, "could not decode the server's answer: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// The server's answer to a crack request.
pub struct Answer {
    pub verdict: EncryptedVerdict,
    /// Time the server reports having spent on the computation.
    pub compute: Option<Duration>,
}

/// A server, by base URL.
pub struct Remote {
    base: String,
    agent: ureq::Agent,
}

impl Remote {
    pub fn new(base: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build();
        Self {
            base: base.trim_end_matches('/').to_owned(),
            agent: ureq::Agent::new_with_config(config),
        }
    }

    fn read(
        mut response: ureq::http::Response<ureq::Body>,
        limit: usize,
    ) -> Result<(u16, Option<Duration>, Vec<u8>), Error> {
        let status = response.status().as_u16();
        let compute = response
            .headers()
            .get(wire::COMPUTE_MICROS_HEADER)
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .map(Duration::from_micros);
        let body = response
            .body_mut()
            .with_config()
            .limit(limit as u64)
            .read_to_vec()
            .map_err(|e| Error::Transport(e.to_string()))?;
        Ok((status, compute, body))
    }

    fn refused(status: u16, body: Vec<u8>) -> Error {
        Error::Refused {
            status,
            message: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    /// Check that the server speaks this client's protocol.
    pub fn check_protocol(&self) -> Result<(), Error> {
        let response = self
            .agent
            .get(format!("{}/v1/protocol", self.base))
            .call()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let (status, _, body) = Self::read(response, 1024)?;
        if status != 200 {
            return Err(Self::refused(status, body));
        }
        let server = String::from_utf8_lossy(&body).into_owned();
        if server == wire::PROTOCOL {
            Ok(())
        } else {
            Err(Error::Protocol { server })
        }
    }

    /// Upload an evaluation key under `id`. Returns the number of bytes sent.
    pub fn register(&self, id: u128, key: &SeededEvaluationKey) -> Result<usize, Error> {
        let bytes = wire::encode(key);
        let response = self
            .agent
            .put(format!("{}/v1/keys/{}", self.base, wire::format_id(id)))
            .header("content-type", "application/octet-stream")
            .send(&bytes[..])
            .map_err(|e| Error::Transport(e.to_string()))?;
        let (status, _, body) = Self::read(response, 4096)?;
        match status {
            200 | 201 => Ok(bytes.len()),
            _ => Err(Self::refused(status, body)),
        }
    }

    /// Ask the server to crack `letters` with the evaluation key under `id`.
    ///
    /// `Ok(None)` means the server has no key under that id (it was never
    /// registered, or has been evicted): register and ask again.
    pub fn crack(&self, id: u128, letters: &EncryptedLetters) -> Result<Option<Answer>, Error> {
        let response = self
            .agent
            .post(format!("{}/v1/crack/{}", self.base, wire::format_id(id)))
            .header("content-type", "application/octet-stream")
            .send(&wire::encode(letters)[..])
            .map_err(|e| Error::Transport(e.to_string()))?;
        let (status, compute, body) = Self::read(response, wire::MAX_ANSWER_BYTES)?;
        match status {
            200 => {
                let verdict = wire::decode(&body).map_err(|e| Error::Garbled(e.to_string()))?;
                Ok(Some(Answer { verdict, compute }))
            }
            404 => Ok(None),
            _ => Err(Self::refused(status, body)),
        }
    }
}
