//! Client and server over real HTTP on a loopback socket.

use et_tu::fhe::client::random_id;
use et_tu::fhe::{ClientKey, Params};
use et_tu::remote::{Error, Remote};
use et_tu::{caesar, sample};

/// Start a server on an ephemeral port and return its base URL.
fn spawn_server(max_keys: usize) -> String {
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            send.send(listener.local_addr().unwrap()).unwrap();
            axum::serve(listener, et_tu::service::router(max_keys))
                .await
                .unwrap();
        });
    });
    format!("http://{}", receive.recv().unwrap())
}

#[test]
fn cracks_over_http() {
    let remote = Remote::new(&spawn_server(1));
    remote.check_protocol().unwrap();

    let client = ClientKey::generate(Params::DEFAULT);
    let id = random_id();
    let shift = 19;
    let ciphertext = caesar::encrypt(sample::ANTONY, shift);
    let encrypted = client.encrypt_letters(&caesar::letters(&ciphertext));

    // The server has never heard of this key.
    assert!(remote.crack(id, &encrypted).unwrap().is_none());

    let sent = remote.register(id, &client.evaluation_key()).unwrap();
    assert!(sent > 16 << 20 && sent < et_tu::wire::MAX_KEY_BYTES);

    let answer = remote.crack(id, &encrypted).unwrap().expect("registered");
    assert!(answer.verdict.fits(client.params()));
    assert!(answer.compute.is_some());
    assert_eq!(
        client.decrypt_verdict(&answer.verdict).unwrap().key(),
        shift
    );
    assert_eq!(caesar::decrypt(&ciphertext, shift), sample::ANTONY);

    // A second client pushes the first out of a one-key store…
    let other = ClientKey::generate(Params::DEFAULT);
    let other_id = random_id();
    remote.register(other_id, &other.evaluation_key()).unwrap();
    assert!(remote.crack(id, &encrypted).unwrap().is_none());

    // …and the first client's ciphertexts mean nothing under the second's key.
    // The server computes all the same, and what comes back does not decrypt
    // to any verdict under the first client's key.
    let answer = remote.crack(other_id, &encrypted).unwrap().unwrap();
    assert!(client.decrypt_verdict(&answer.verdict).is_err());
}

#[test]
fn refuses_garbage_politely() {
    let base = spawn_server(1);
    let remote = Remote::new(&base);
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build(),
    );
    let status = |method: &str, path: &str, body: &[u8]| -> u16 {
        let url = format!("{base}{path}");
        let response = match method {
            "PUT" => agent.put(url).send(body),
            _ => agent.post(url).send(body),
        };
        response.unwrap().status().as_u16()
    };
    let id = et_tu::wire::format_id(7);

    assert_eq!(status("PUT", "/v1/keys/not-hex", b""), 400);
    assert_eq!(status("POST", "/v1/crack/not-hex", b""), 400);
    assert_eq!(status("PUT", &format!("/v1/keys/{id}"), b"not a key"), 400);
    assert_eq!(status("POST", &format!("/v1/crack/{id}"), b"anything"), 404);
    assert_eq!(
        status("PUT", &format!("/v1/keys/{id}"), &vec![0; 4096]),
        400
    );

    // A real key, then junk where ciphertexts should be.
    let client = ClientKey::generate(Params::DEFAULT);
    remote.register(7, &client.evaluation_key()).unwrap();
    assert_eq!(status("POST", &format!("/v1/crack/{id}"), b""), 400);
    assert_eq!(
        status("POST", &format!("/v1/crack/{id}"), &vec![0xff; 70_000]),
        400
    );
    match remote.crack(7, &client.encrypt_letters(&[4, 19])) {
        Ok(Some(_)) => {}
        other => panic!(
            "the server should still be serving: {:?}",
            other.err().map(|e: Error| e.to_string())
        ),
    }
}
