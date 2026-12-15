//! Studio clients trust the private CA in `MATRIX_TLS_CA_CERT`, and nothing
//! more (pick#683).
//!
//! A real TLS server stands in for a Studio behind a private CA or a
//! TLS-inspecting proxy. It reports whether each client finished the handshake,
//! which a client does only when it trusts the server certificate.
//!
//! Linux only: the test certificates are made with OpenSSL.
#![cfg(target_os = "linux")]

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use pentest_core::matrix::{
    pre_approve, studio_client, subscribe_conversation, ChatClient, MatrixChatClient,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

const CA_CERT_VAR: &str = "MATRIX_TLS_CA_CERT";

struct Issued {
    cert: X509,
    key: PKey<Private>,
}

impl Issued {
    fn pem(&self) -> String {
        String::from_utf8(self.cert.to_pem().unwrap()).unwrap()
    }
}

/// A self-signed CA, or a `localhost` server certificate when `ca` is given.
fn issue(common_name: &str, ca: Option<&Issued>) -> Issued {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .unwrap();
    let name = name.build();

    let mut serial = BigNum::new().unwrap();
    serial.rand(127, MsbOption::MAYBE_ZERO, false).unwrap();

    let mut cert = X509Builder::new().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();

    if let Some(ca) = ca {
        cert.set_issuer_name(ca.cert.subject_name()).unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&cert.x509v3_context(Some(&ca.cert), None))
            .unwrap();
        cert.append_extension(san).unwrap();
        cert.sign(&ca.key, MessageDigest::sha256()).unwrap();
    } else {
        cert.set_issuer_name(&name).unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
    }
    Issued {
        cert: cert.build(),
        key,
    }
}

/// Serves TLS forever. Sends one `bool` per connection: did the client trust us?
fn start_server(identity: &Issued) -> (String, UnboundedReceiver<bool>) {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&identity.key).unwrap();
    acceptor.set_certificate(&identity.cert).unwrap();
    let acceptor = acceptor.build();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let (trusted_tx, trusted_rx) = unbounded_channel();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let handshake = acceptor.accept(socket);
            if trusted_tx.send(handshake.is_ok()).is_err() {
                return;
            }
            if let Ok(mut tls) = handshake {
                let _ = tls.read(&mut [0; 4096]);
                let _ = tls.write_all(b"HTTP/1.1 503 Unavailable\r\ncontent-length: 0\r\n\r\n");
                let _ = tls.shutdown();
            }
        }
    });
    (url, trusted_rx)
}

/// Whether the client behind `request` trusted the server. `request` is dropped
/// as soon as the server has the answer, so a client that retries leaves no
/// connection behind for the next check.
async fn trusts(server: &mut UnboundedReceiver<bool>, request: impl Future) -> bool {
    let answer = async {
        tokio::select! {
            trusted = server.recv() => trusted,
            () = async { request.await; std::future::pending().await } => None,
        }
    };
    tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("the client did not connect")
        .expect("the server stopped")
}

/// Every kind of Studio client must give the same answer.
async fn assert_clients(
    url: &str,
    server: &mut UnboundedReceiver<bool>,
    expected: bool,
    case: &str,
) {
    let http = trusts(server, studio_client().get(url).send()).await;
    assert_eq!(http, expected, "shared HTTP client, {case}");

    // Without a token the client answers from memory and never connects.
    let graphql = MatrixChatClient::new(url).with_auth_token("jwt");
    let graphql = trusts(server, graphql.list_agents()).await;
    assert_eq!(graphql, expected, "GraphQL client, {case}");

    let approval = trusts(server, pre_approve(url, "jwt", "pentest-connector")).await;
    assert_eq!(approval, expected, "pre-approval, {case}");

    let websocket = trusts(server, async {
        let _subscription = subscribe_conversation(
            url.to_string(),
            None,
            "conversation".to_string(),
            false,
            Arc::new(String::new),
        );
        std::future::pending::<()>().await
    })
    .await;
    assert_eq!(websocket, expected, "WebSocket, {case}");
}

fn write(path: &Path, certs: &[&Issued]) {
    let bundle: String = certs.iter().map(|issued| issued.pem()).collect();
    std::fs::write(path, bundle).unwrap();
}

/// One test, because the setting is an environment variable of the process.
#[tokio::test]
async fn studio_clients_trust_the_configured_ca_and_nothing_else() {
    let studio_ca = issue("Studio CA", None);
    let other_ca = issue("Other CA", None);
    let (url, mut server) = start_server(&issue("localhost", Some(&studio_ca)));

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ca.pem");
    std::env::remove_var("MATRIX_TLS_INSECURE");
    std::env::remove_var("MATRIX_INSECURE");
    assert!(
        !pentest_core::matrix::insecure_tls(),
        "this build has MATRIX_TLS_INSECURE compiled in; unset it and rebuild"
    );

    std::env::remove_var(CA_CERT_VAR);
    assert_clients(&url, &mut server, false, "variable not set").await;

    std::env::set_var(CA_CERT_VAR, "");
    assert_clients(&url, &mut server, false, "variable empty").await;

    std::env::set_var(CA_CERT_VAR, &file);
    assert_clients(&url, &mut server, false, "file missing").await;

    std::fs::write(&file, "not a certificate").unwrap();
    assert_clients(&url, &mut server, false, "file without a certificate").await;

    write(&file, &[&other_ca]);
    assert_clients(&url, &mut server, false, "a different CA").await;

    write(&file, &[&studio_ca]);
    assert_clients(&url, &mut server, true, "the right CA").await;

    write(&file, &[&other_ca, &studio_ca]);
    assert_clients(&url, &mut server, true, "a bundle with the right CA last").await;

    // The file adds to the system store. It does not replace it.
    let system = dir.path().join("system.pem");
    write(&system, &[&studio_ca]);
    write(&file, &[&other_ca]);
    std::env::set_var("SSL_CERT_FILE", &system);
    assert_clients(&url, &mut server, true, "the right CA in the system store").await;
}
