//! The post-quantum hybrid key exchange groups against OpenSSL 3.5, a second implementation.
//!
//! * `X25519MLKEM768` (0x11EC) and `SecP384r1MLKEM1024` (0x11ED), each as the only group of an
//!   OpenSSL server and of an OpenSSL client.
//! * The provider with the hybrid groups first, against an OpenSSL server that knows only a
//!   classical group: the first key share is refused with a `HelloRetryRequest`, then the handshake
//!   completes with the classical group.
//! * The provider that must not fall back, against the same server: the handshake fails.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};
use rustls::{HandshakeKind, NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use rustls_rustcrypto::{provider_hybrid, provider_post_quantum_only};

use super::*;

const CA_CERT: &str = "ca.rsa4096.crt";
const CERT: &str = "rustcryp.to.rsa4096.ca_signed.crt";
const RSA_KEY: &str = "rustcryp.to.rsa4096.key";

const X25519_MLKEM768: u16 = 0x11EC;
const SECP384R1_MLKEM1024: u16 = 0x11ED;
const X25519: u16 = 0x001D;
const SECP384R1: u16 = 0x0018;

/// How long a handshake of the debug build may take: ML-KEM and P-384 are slow without
/// optimisation.
const TIMEOUT: Duration = Duration::from_secs(30);

fn groups(f: impl FnOnce(&mut OpenSslGroupsList)) -> OpenSslGroupsList {
    let mut list = OpenSslGroupsList::all_false();
    f(&mut list);
    list
}

/// What the rustls client saw: the group and how the handshake went.
struct Seen {
    group: u16,
    kind: HandshakeKind,
}

/// A rustls client on `provider` against an OpenSSL server restricted to `groups_list`.
fn client_vs_openssl_server(
    provider: rustls::crypto::CryptoProvider,
    groups_list: OpenSslGroupsList,
) -> Result<Seen, String> {
    let path_certs = Path::new("certs");
    let (listener, server_addr) = net_util::new_localhost_tcplistener();
    let server = thread::spawn(move || {
        let mut server = OpenSslServer::from_listener(listener);
        let mut tls = server.accept_next(
            groups_list,
            OpenSslCipherSuites::default(),
            path_certs.join(CA_CERT),
            path_certs.join(CERT),
            path_certs.join(RSA_KEY),
        );
        assert_eq!(tls.wait_ping(), "PING\n");
        tls.pong();
        tls.shutdown();
    });
    let client = thread::spawn(move || -> Result<Seen, String> {
        let mut client =
            RustCryptoTlsClient::with_provider(path_certs.join(CA_CERT), server_addr, provider);
        client.tls.write_all(b"PING\n").map_err(|e| e.to_string())?;
        let mut pong = Vec::new();
        client
            .tls
            .read_to_end(&mut pong)
            .map_err(|e| e.to_string())?;
        assert_eq!(pong, b"PONG\n");
        let conn = &client.tls.conn;
        Ok(Seen {
            group: conn
                .negotiated_key_exchange_group()
                .map_or(0, |g| u16::from(g.name())),
            kind: conn
                .handshake_kind()
                .expect("a finished handshake has a kind"),
        })
    });
    let seen = join(client, "the rustls client");
    // The server thread panics when the handshake fails: that is the answer the test reads from the
    // client, so its result is only read when the client succeeded.
    if seen.is_ok() {
        join(server, "the OpenSSL server");
    }
    seen
}

fn join<T>(handle: thread::JoinHandle<T>, what: &str) -> T {
    let start = std::time::Instant::now();
    while !handle.is_finished() {
        assert!(start.elapsed() < TIMEOUT, "{what} timed out");
        thread::sleep(Duration::from_millis(10));
    }
    handle.join().unwrap_or_else(|_| panic!("{what} panicked"))
}

fn private_key() -> PrivateKeyDer<'static> {
    let pem = std::fs::read(Path::new("certs").join(RSA_KEY)).unwrap();
    let (label, der) = pem_rfc7468::decode_vec(&pem).unwrap();
    match label {
        "PRIVATE KEY" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
        "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)),
        other => panic!("unexpected key label {other}"),
    }
}

fn certificate_chain() -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let pem = std::fs::read(Path::new("certs").join(CERT)).unwrap();
    let (label, der) = pem_rfc7468::decode_vec(&pem).unwrap();
    assert_eq!(label, "CERTIFICATE");
    vec![der.into()]
}

/// An OpenSSL client restricted to `groups_list` against a rustls server on the hybrid provider.
/// Returns the code point of the group the server ended with.
fn openssl_client_vs_server(groups_list: &str) -> Result<u16, String> {
    let config = ServerConfig::builder_with_provider(Arc::new(provider_hybrid()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificate_chain(), private_key())
        .unwrap();
    let config = Arc::new(config);
    let listener: TcpListener = net_util::new_localhost_tcplistener().0;
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = thread::spawn(move || -> Result<u16, String> {
        let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
        let conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
        let mut tls = StreamOwned::new(conn, sock);
        let mut ping = [0u8; 5];
        tls.read_exact(&mut ping).map_err(|e| e.to_string())?;
        assert_eq!(&ping, b"PING\n");
        tls.write_all(b"PONG\n").map_err(|e| e.to_string())?;
        tls.conn.send_close_notify();
        tls.flush().map_err(|e| e.to_string())?;
        Ok(tls
            .conn
            .negotiated_key_exchange_group()
            .map_or(0, |g| u16::from(g.name())))
    });
    let groups_list = groups_list.to_string();
    let client = thread::spawn(move || -> Result<(), String> {
        let mut builder =
            SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
        builder
            .set_ca_file(Path::new("certs").join(CA_CERT))
            .map_err(|e| e.to_string())?;
        builder.set_verify(SslVerifyMode::PEER);
        builder
            .set_groups_list(&groups_list)
            .map_err(|e| e.to_string())?;
        let connector = builder.build();
        let sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let mut tls = connector
            .connect("localhost", sock)
            .map_err(|e| e.to_string())?;
        tls.write_all(b"PING\n").map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        // OpenSSL reports the close notify of the server as an error on some versions: the bytes
        // read before it are what counts.
        let _ = tls.read_to_end(&mut out);
        if out == b"PONG\n" {
            Ok(())
        } else {
            Err(format!("unexpected answer {out:?}"))
        }
    });
    join(client, "the OpenSSL client")?;
    join(server, "the rustls server")
}

#[test]
fn the_hybrid_provider_completes_x25519_mlkem768_with_openssl() {
    let seen = client_vs_openssl_server(provider_hybrid(), groups(|g| g.X25519MLKEM768 = true))
        .expect("the handshake completes");
    assert_eq!(seen.group, X25519_MLKEM768);
    // The first key share is for 0x11ED, which this server does not know: one retry.
    assert!(matches!(
        seen.kind,
        HandshakeKind::FullWithHelloRetryRequest
    ));
}

#[test]
fn the_hybrid_provider_completes_secp384r1_mlkem1024_with_openssl() {
    let seen = client_vs_openssl_server(provider_hybrid(), groups(|g| g.SecP384r1MLKEM1024 = true))
        .expect("the handshake completes");
    assert_eq!(seen.group, SECP384R1_MLKEM1024);
    // The first key share is the one the server wants: no retry.
    assert!(matches!(seen.kind, HandshakeKind::Full));
}

#[test]
fn a_server_with_both_hybrid_groups_gets_the_strongest() {
    let seen = client_vs_openssl_server(
        provider_hybrid(),
        groups(|g| {
            g.X25519MLKEM768 = true;
            g.SecP384r1MLKEM1024 = true;
        }),
    )
    .expect("the handshake completes");
    assert_eq!(seen.group, SECP384R1_MLKEM1024);
    assert!(matches!(seen.kind, HandshakeKind::Full));
}

#[test]
fn a_classical_only_server_is_reached_with_one_retry() {
    let seen = client_vs_openssl_server(provider_hybrid(), groups(|g| g.X25519 = true))
        .expect("the handshake completes");
    assert_eq!(seen.group, X25519);
    assert!(matches!(
        seen.kind,
        HandshakeKind::FullWithHelloRetryRequest
    ));
    let seen = client_vs_openssl_server(provider_hybrid(), groups(|g| g.P384 = true))
        .expect("the handshake completes");
    assert_eq!(seen.group, SECP384R1);
    assert!(matches!(
        seen.kind,
        HandshakeKind::FullWithHelloRetryRequest
    ));
}

#[test]
fn the_provider_that_must_not_fall_back_fails_against_a_classical_server() {
    let result =
        client_vs_openssl_server(provider_post_quantum_only(), groups(|g| g.X25519 = true));
    assert!(
        result.is_err(),
        "a classical group must not be taken: {:?}",
        result.map(|s| s.group)
    );
}

#[test]
fn the_provider_that_must_not_fall_back_completes_with_a_hybrid_server() {
    let seen = client_vs_openssl_server(
        provider_post_quantum_only(),
        groups(|g| g.SecP384r1MLKEM1024 = true),
    )
    .expect("the handshake completes");
    assert_eq!(seen.group, SECP384R1_MLKEM1024);
}

#[test]
fn an_openssl_client_completes_each_hybrid_group_with_the_hybrid_provider_as_server() {
    assert_eq!(
        openssl_client_vs_server("X25519MLKEM768").expect("handshake"),
        X25519_MLKEM768
    );
    assert_eq!(
        openssl_client_vs_server("SecP384r1MLKEM1024").expect("handshake"),
        SECP384R1_MLKEM1024
    );
}

#[test]
fn an_openssl_client_with_a_classical_group_is_served_classically() {
    assert_eq!(
        openssl_client_vs_server("X25519").expect("handshake"),
        X25519
    );
}

#[test]
fn the_codepoints_are_the_ones_of_the_draft() {
    assert_eq!(u16::from(NamedGroup::from(X25519_MLKEM768)), 0x11EC);
    assert_eq!(u16::from(NamedGroup::from(SECP384R1_MLKEM1024)), 0x11ED);
}
