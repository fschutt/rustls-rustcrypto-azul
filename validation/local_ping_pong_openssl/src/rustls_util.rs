use std::fs::File;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

use rustls_rustcrypto::provider as rustcrypto_provider;

use rustls::crypto::CryptoProvider;
use rustls::RootCertStore;
use rustls::StreamOwned as RustlsStreamOwned;
use rustls::{ClientConfig, ClientConnection};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;

/// Read rustls compatible CertificateDer from ca_path
fn load_ca_der(ca_path: PathBuf) -> CertificateDer<'static> {
    let mut ca_pkcs10_file = File::open(ca_path).unwrap();
    let mut ca_pkcs10_data: Vec<u8> = vec![];
    ca_pkcs10_file.read_to_end(&mut ca_pkcs10_data).unwrap();
    let (ca_type_label, ca_data) = pem_rfc7468::decode_vec(&ca_pkcs10_data).unwrap();
    assert_eq!(ca_type_label, "CERTIFICATE");
    ca_data.into()
}

/// provide rustls roots with pinned CA cert
fn roots(ca_pinned: CertificateDer) -> RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_pinned).unwrap();
    roots
}

/// Create new ClientConfig
fn rustcrypto_client_config(root_store: RootCertStore) -> ClientConfig {
    client_config_with(root_store, rustcrypto_provider())
}

/// Create new ClientConfig on `provider`
fn client_config_with(root_store: RootCertStore, provider: CryptoProvider) -> ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth()
}

#[derive(Debug)]
pub struct Client {
    pub tls: RustlsStreamOwned<ClientConnection, TcpStream>,
}

impl Client {
    pub fn new(ca_pinned: PathBuf, server_addr: SocketAddr) -> Self {
        let ca = load_ca_der(ca_pinned);
        let roots = roots(ca);
        let config = rustcrypto_client_config(roots);
        Self::connect(config, server_addr)
    }

    /// A client on `provider` (for example `provider_hybrid()`).
    pub fn with_provider(
        ca_pinned: PathBuf,
        server_addr: SocketAddr,
        provider: CryptoProvider,
    ) -> Self {
        let ca = load_ca_der(ca_pinned);
        let roots = roots(ca);
        Self::connect(client_config_with(roots, provider), server_addr)
    }

    fn connect(config: ClientConfig, server_addr: SocketAddr) -> Self {
        let conn = rustls::ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();

        let sock = TcpStream::connect(server_addr).unwrap();
        let tls = rustls::StreamOwned::new(conn, sock);

        Self { tls }
    }
    pub fn ping(&mut self) {
        self.tls.write_all(b"PING\n").unwrap()
    }
    pub fn wait_pong(&mut self) -> String {
        let mut plaintext = Vec::new();
        self.tls.read_to_end(&mut plaintext).unwrap();
        String::from_utf8_lossy(&plaintext).to_string()
    }
}
