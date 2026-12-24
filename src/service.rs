//! The HTTP server.
//!
//! It holds evaluation keys and answers crack requests. Everything it ever
//! sees is either public (an evaluation key) or encrypted (letters in, a
//! verdict on the key out). See [`crate::wire`] for the routes.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;

use crate::fhe::{EncryptedLetters, EvaluationKey, Params, SeededEvaluationKey};
use crate::wire;

/// The registered evaluation keys, most recently used last.
///
/// An expanded key is about 110 MB, so the store is small and evicts the key
/// that has gone unused the longest. An evicted client just registers again.
struct KeyStore {
    capacity: usize,
    keys: VecDeque<(u128, Arc<EvaluationKey>)>,
}

impl KeyStore {
    fn get(&mut self, id: u128) -> Option<Arc<EvaluationKey>> {
        let at = self.keys.iter().position(|(key_id, _)| *key_id == id)?;
        let entry = self.keys.remove(at)?;
        let key = entry.1.clone();
        self.keys.push_back(entry);
        Some(key)
    }

    fn insert(&mut self, id: u128, key: Arc<EvaluationKey>) {
        self.keys.retain(|(key_id, _)| *key_id != id);
        while self.keys.len() >= self.capacity {
            self.keys.pop_front();
        }
        self.keys.push_back((id, key));
    }
}

type Store = Arc<Mutex<KeyStore>>;

/// Build the service, keeping at most `max_keys` evaluation keys in memory.
pub fn router(max_keys: usize) -> Router {
    let store: Store = Arc::new(Mutex::new(KeyStore {
        capacity: max_keys.max(1),
        keys: VecDeque::new(),
    }));
    Router::new()
        .route("/", get(banner))
        .route("/v1/protocol", get(|| async { wire::PROTOCOL }))
        .route(
            "/v1/keys/{id}",
            put(register).layer(DefaultBodyLimit::max(wire::MAX_KEY_BYTES)),
        )
        .route(
            "/v1/crack/{id}",
            post(crack).layer(DefaultBodyLimit::max(wire::MAX_LETTERS_BYTES)),
        )
        .with_state(store)
}

async fn banner() -> &'static str {
    "Et tu, Server? Send me a Caesar ciphertext I cannot read.\n"
}

fn refuse(status: StatusCode, why: impl std::fmt::Display) -> Response {
    (status, format!("{why}\n")).into_response()
}

/// `PUT /v1/keys/{id}`: store an evaluation key under a client-chosen id.
async fn register(State(store): State<Store>, Path(id): Path<String>, body: Bytes) -> Response {
    let Some(id) = wire::parse_id(&id) else {
        return refuse(StatusCode::BAD_REQUEST, "key id must be 32 hex digits");
    };
    let start = Instant::now();
    let size = body.len();
    let expanded = tokio::task::spawn_blocking(move || {
        let seeded: SeededEvaluationKey = wire::decode(&body).map_err(|e| e.to_string())?;
        seeded.expand(Params::DEFAULT).map_err(|e| e.to_string())
    })
    .await;
    match expanded {
        Ok(Ok(key)) => {
            store.lock().unwrap().insert(id, Arc::new(key));
            eprintln!(
                "key {}: registered, {:.1} MB, expanded in {:.0?}",
                wire::format_id(id),
                size as f64 / (1 << 20) as f64,
                start.elapsed()
            );
            StatusCode::CREATED.into_response()
        }
        Ok(Err(why)) => refuse(StatusCode::BAD_REQUEST, why),
        Err(_) => refuse(StatusCode::BAD_REQUEST, "malformed evaluation key"),
    }
}

/// `POST /v1/crack/{id}`: encrypted letters in, encrypted verdict out.
async fn crack(State(store): State<Store>, Path(id): Path<String>, body: Bytes) -> Response {
    let Some(id) = wire::parse_id(&id) else {
        return refuse(StatusCode::BAD_REQUEST, "key id must be 32 hex digits");
    };
    let Some(key) = store.lock().unwrap().get(id) else {
        return refuse(StatusCode::NOT_FOUND, "no evaluation key under that id");
    };
    let answer = tokio::task::spawn_blocking(move || {
        let letters: EncryptedLetters = wire::decode(&body).map_err(|e| e.to_string())?;
        let start = Instant::now();
        let answer = key.crack(&letters).map_err(|e| e.to_string())?;
        Ok::<_, String>((wire::encode(&answer), start.elapsed()))
    })
    .await;
    match answer {
        Ok(Ok((bytes, took))) => {
            eprintln!(
                "key {}: cracked something in {took:.1?}",
                wire::format_id(id)
            );
            let micros = HeaderValue::from(took.as_micros() as u64);
            (
                [(HeaderName::from_static(wire::COMPUTE_MICROS_HEADER), micros)],
                bytes,
            )
                .into_response()
        }
        Ok(Err(why)) => refuse(StatusCode::BAD_REQUEST, why),
        // The blocking task panicked: tfhe-rs asserts on shapes we failed to
        // vet. Blame the request rather than take the server down.
        Err(_) => refuse(StatusCode::BAD_REQUEST, "malformed ciphertexts"),
    }
}
