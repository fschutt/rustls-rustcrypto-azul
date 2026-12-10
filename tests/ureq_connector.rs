// The TLS connector for ureq: one configuration for the agent, and the key exchange group each
// host took, so a host that knows the second hybrid group only costs one `HelloRetryRequest`
// round trip, the first time. The request carries a timeout of its own, which is what makes ureq
// build a configuration per request and lose the memory without the connector.
//
// The stand-in server is the provider's own, narrowed to one key exchange group; it reports the
// group each handshake ended with and whether it needed a retry. All its connections are on the
// name `localhost`, the key of the memory.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use rustls::client::ClientSessionStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{HandshakeKind, NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use rustls_rustcrypto::kx_memory::KX_HINT_LIFETIME;
use rustls_rustcrypto::ureq_connector::MemoryTlsConnector;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{Connector, TcpConnector};
use ureq::Agent;

const X25519_MLKEM768: u16 = 0x11EC;
const SECP384R1_MLKEM1024: u16 = 0x11ED;
const X25519: u16 = 0x001D;

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A server on a loopback port that knows the groups with these code points only (`None`: all of
/// the hybrid provider's). It answers every request `200 ok` and closes the connection. It reports
/// the code point of the group of each handshake and whether it needed a `HelloRetryRequest`.
fn serve(only: Option<u16>) -> (u16, mpsc::Receiver<u16>, mpsc::Receiver<bool>) {
    let mut provider = rustls_rustcrypto::provider_hybrid();
    if let Some(code) = only {
        provider
            .kx_groups
            .retain(|group| u16::from(group.name()) == code);
        assert!(!provider.kx_groups.is_empty(), "no group {code:#06x}");
    }
    let chain = vec![CertificateDer::from_pem_slice(&data("p256.pem")).expect("the certificate")];
    let key = PrivateKeyDer::from_pem_slice(&data("p256.key")).expect("the key");
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("the protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("the certificate loads"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (groups, group_rx) = mpsc::channel();
    let (retries, retry_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let (config, groups, retries) = (config.clone(), groups.clone(), retries.clone());
            std::thread::spawn(move || answer(stream, config, &groups, &retries));
        }
    });
    (port, group_rx, retry_rx)
}

fn answer(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    groups: &mpsc::Sender<u16>,
    retries: &mpsc::Sender<bool>,
) {
    let Ok(connection) = ServerConnection::new(config) else {
        return;
    };
    let mut tls = StreamOwned::new(connection, stream);
    while tls.conn.is_handshaking() {
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            return;
        }
    }
    let code = tls
        .conn
        .negotiated_key_exchange_group()
        .map_or(0, |group| u16::from(group.name()));
    let _ = groups.send(code);
    let _ =
        retries.send(tls.conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest));
    // The request: its lines up to the empty one.
    let mut reader = BufReader::new(&mut tls);
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if line.trim_end().is_empty() {
            break;
        }
        line.clear();
    }
    drop(reader);
    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let _ = tls.flush();
    tls.conn.send_close_notify();
    let _ = tls.conn.complete_io(&mut tls.sock);
    let mut rest = Vec::new();
    let _ = tls.read_to_end(&mut rest);
}

fn roots_of(ca: &str) -> RootCerts {
    let ca = Certificate::from_pem(&data(ca)).expect("the CA");
    RootCerts::Specific(Arc::new(vec![ca]))
}

fn tls_trusting(ca: &str) -> TlsConfig {
    TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls_rustcrypto::provider_hybrid()))
        .root_certs(roots_of(ca))
        .build()
}

fn agent_with(connector: impl Connector) -> Agent {
    let config = Agent::config_builder()
        .tls_config(tls_trusting("p256-ca.pem"))
        .build();
    Agent::with_parts(config, connector, DefaultResolver::default())
}

fn remembering(hosts: usize) -> Agent {
    agent_with(
        ().chain(TcpConnector::default())
            .chain(MemoryTlsConnector::new(hosts)),
    )
}

/// A request with a timeout of its own (what makes ureq build a configuration for the request).
fn get(agent: &Agent, port: u16) -> u16 {
    let response = agent
        .get(format!("https://localhost:{port}/"))
        .config()
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .call()
        .expect("the request succeeds");
    response.status().as_u16()
}

#[test]
fn a_client_pays_one_retry_for_a_host_with_the_second_group_and_remembers_it() {
    let (port, group, retried) = serve(Some(X25519_MLKEM768));
    let agent = remembering(8);
    for round in 0..3 {
        assert_eq!(get(&agent, port), 200);
        assert_eq!(
            group.recv().expect("group"),
            X25519_MLKEM768,
            "round {round}"
        );
        // The first handshake needs the retry; the next ones start with the remembered group.
        assert_eq!(retried.recv().expect("retry"), round == 0, "round {round}");
    }
}

#[test]
fn a_classical_only_host_is_reached_and_remembered_too() {
    let (port, group, retried) = serve(Some(X25519));
    let agent = remembering(8);
    for round in 0..2 {
        assert_eq!(get(&agent, port), 200);
        assert_eq!(group.recv().expect("group"), X25519, "round {round}");
        assert_eq!(retried.recv().expect("retry"), round == 0, "round {round}");
    }
}

#[test]
fn a_host_that_knows_the_first_group_never_needs_a_retry() {
    let (port, group, retried) = serve(None);
    let agent = remembering(8);
    for _ in 0..2 {
        assert_eq!(get(&agent, port), 200);
        assert_eq!(group.recv().expect("group"), SECP384R1_MLKEM1024);
        assert!(!retried.recv().expect("retry"));
    }
}

#[test]
fn an_agent_that_remembers_no_host_pays_the_retry_every_time() {
    let (port, group, retried) = serve(Some(X25519_MLKEM768));
    let agent = remembering(0);
    for round in 0..3 {
        assert_eq!(get(&agent, port), 200);
        assert_eq!(
            group.recv().expect("group"),
            X25519_MLKEM768,
            "round {round}"
        );
        assert!(
            retried.recv().expect("retry"),
            "nothing is remembered, round {round}"
        );
    }
}

#[test]
fn the_memory_belongs_to_its_agent_and_another_agent_starts_without_it() {
    let (port, group, retried) = serve(Some(X25519_MLKEM768));
    for _ in 0..2 {
        let agent = remembering(8);
        assert_eq!(get(&agent, port), 200);
        assert_eq!(group.recv().expect("group"), X25519_MLKEM768);
        assert!(
            retried.recv().expect("retry"),
            "a new agent knows nothing of the host"
        );
        assert_eq!(get(&agent, port), 200);
        assert_eq!(group.recv().expect("group"), X25519_MLKEM768);
        assert!(!retried.recv().expect("retry"), "the agent remembers");
    }
}

#[test]
fn ureqs_own_connector_forgets_the_group_with_every_request() {
    // The case this connector is for: with ureq's connector and a timeout on the request, every
    // request pays the retry.
    let (port, group, retried) = serve(Some(X25519_MLKEM768));
    let agent = agent_with(ureq::unversioned::transport::DefaultConnector::default());
    for round in 0..2 {
        assert_eq!(get(&agent, port), 200);
        assert_eq!(
            group.recv().expect("group"),
            X25519_MLKEM768,
            "round {round}"
        );
        assert!(retried.recv().expect("retry"), "round {round}");
    }
}

#[test]
fn a_host_that_failed_the_handshake_is_not_remembered() {
    // The server presents a certificate the agent does not trust (its CA is another one).
    let (port, _group, _retried) = serve(Some(X25519_MLKEM768));
    let tls = tls_trusting("p384-ca.pem");
    let connector = MemoryTlsConnector::new(8);
    let sessions = connector.sessions().clone();
    let config = Agent::config_builder().tls_config(tls).build();
    let agent = Agent::with_parts(
        config,
        ().chain(TcpConnector::default()).chain(connector),
        DefaultResolver::default(),
    );
    let failed = agent
        .get(format!("https://localhost:{port}/"))
        .config()
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .call();
    assert!(failed.is_err(), "the certificate is not trusted");
    assert_eq!(
        sessions.memory().hosts(),
        0,
        "nothing was remembered after the failure"
    );
    let name = ServerName::try_from("localhost").expect("a name");
    assert_eq!(sessions.kx_hint(&name), None);
}

#[test]
fn the_connector_exposes_the_memory_of_its_agent() {
    let (port, _group, _retried) = serve(Some(X25519_MLKEM768));
    let connector = MemoryTlsConnector::with_lifetime(4, KX_HINT_LIFETIME);
    let sessions = connector.sessions().clone();
    let agent = agent_with(().chain(TcpConnector::default()).chain(connector));
    assert_eq!(
        sessions.memory().hosts(),
        0,
        "nothing before the first handshake"
    );
    assert_eq!(get(&agent, port), 200);
    assert_eq!(sessions.memory().hosts(), 1);
    let name = ServerName::try_from("localhost").expect("a name");
    assert_eq!(sessions.kx_hint(&name), Some(NamedGroup::X25519MLKEM768));
}
