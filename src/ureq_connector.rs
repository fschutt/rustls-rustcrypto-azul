//! A TLS connector for ureq 3 that keeps one client configuration and the key exchange memory of
//! [`RememberingSessions`](crate::kx_memory::RememberingSessions).
//!
//! ureq builds a new rustls configuration for every request that has settings of its own (a
//! timeout is one), so the group a host took in its last handshake is lost with each request, and
//! the root store is parsed again. With the hybrid provider that costs one `HelloRetryRequest`
//! round trip per request to a server that does not know the first group.
//!
//! [`MemoryTlsConnector`] builds the configuration once, on the first request, with
//! `Resumption::store(RememberingSessions)`. It goes after the TCP (and proxy) connectors of the
//! agent, in the place of ureq's own TLS connector:
//!
//! ```ignore
//! use ureq::unversioned::transport::{Connector, TcpConnector};
//! let connector = ().chain(TcpConnector::default()).chain(MemoryTlsConnector::new(64));
//! let agent = ureq::Agent::with_parts(config, connector, resolver);
//! ```
//!
//! It serves what an agent with pinned or listed root certificates uses: rustls, specific root
//! certificates, no client certificate, verification on. Everything else (verification switched
//! off, the Mozilla or platform roots, a client certificate, settings that differ from the first
//! request's) goes to ureq's own connector, so it works as it always did, without the memory.
//!
//! The memory belongs to the connector, so to the agent that owns it. There is no global state.
//! The connector uses ureq's `unversioned` module, which ureq may change in any release; the
//! `ureq` feature of this crate follows ureq 3.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::time::Duration;
use std::hash::DefaultHasher;
use std::io::{Read, Write};
use std::sync::{Mutex, PoisonError};

use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, RustlsConnector, Transport,
    TransportAdapter,
};
use ureq::Error;

use crate::kx_memory::{RememberingSessions, KX_HINT_LIFETIME};

/// The configuration built from the first request's TLS settings, and a hash of them.
#[derive(Debug)]
struct Built {
    settings: u64,
    config: Arc<ClientConfig>,
}

fn hash_of(tls: &TlsConfig) -> u64 {
    let mut hasher = DefaultHasher::new();
    tls.hash(&mut hasher);
    hasher.finish()
}

/// ureq's TLS connector with one long-lived configuration and the memory of
/// [`RememberingSessions`].
#[derive(Debug)]
pub struct MemoryTlsConnector {
    sessions: Arc<RememberingSessions>,
    built: Mutex<Option<Built>>,
    own: RustlsConnector,
}

impl MemoryTlsConnector {
    /// A connector remembering `hosts` hosts (0: none) for [`KX_HINT_LIFETIME`] each.
    #[must_use]
    pub fn new(hosts: usize) -> Self {
        Self::with_lifetime(hosts, KX_HINT_LIFETIME)
    }

    /// A connector remembering `hosts` hosts (0: none) for `lifetime` each.
    #[must_use]
    pub fn with_lifetime(hosts: usize, lifetime: Duration) -> Self {
        Self::with_sessions(Arc::new(RememberingSessions::new(hosts, lifetime)))
    }

    /// A connector over the given store (to attach a [`Notice`](crate::kx_memory::Notice), or to
    /// share the memory with other connections of the same program).
    #[must_use]
    pub fn with_sessions(sessions: Arc<RememberingSessions>) -> Self {
        Self {
            sessions,
            built: Mutex::new(None),
            own: RustlsConnector::default(),
        }
    }

    /// The memory behind the configuration.
    #[must_use]
    pub fn sessions(&self) -> &Arc<RememberingSessions> {
        &self.sessions
    }

    /// The configuration for `tls`, built on first use; `None` where this connector does not serve
    /// the settings.
    fn config_for(&self, tls: &TlsConfig) -> Result<Option<Arc<ClientConfig>>, Error> {
        let RootCerts::Specific(certs) = tls.root_certs() else {
            return Ok(None);
        };
        if tls.provider() != TlsProvider::Rustls
            || tls.client_cert().is_some()
            || tls.disable_verification()
        {
            return Ok(None);
        }
        let settings = hash_of(tls);
        let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(built) = built.as_ref() {
            return Ok((built.settings == settings).then(|| built.config.clone()));
        }
        let provider = tls
            .unversioned_rustls_crypto_provider()
            .clone()
            .unwrap_or_else(|| Arc::new(crate::provider_hybrid()));
        let mut roots = RootCertStore::empty();
        let _ = roots
            .add_parsable_certificates(certs.iter().map(|cert| CertificateDer::from(cert.der())));
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(rustls::ALL_VERSIONS)
            .map_err(Error::Rustls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.enable_sni = tls.use_sni();
        config.resumption = Resumption::store(self.sessions.clone());
        let config = Arc::new(config);
        *built = Some(Built {
            settings,
            config: config.clone(),
        });
        drop(built);
        Ok(Some(config))
    }
}

impl<In: Transport> Connector<In> for MemoryTlsConnector {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        let Some(transport) = chained else {
            // Nothing below made a connection: there is nothing to wrap.
            return Ok(None);
        };
        // Only HTTPS over a transport that is not TLS already is wrapped.
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Box::new(transport)));
        }
        let Some(config) = self.config_for(details.config.tls_config())? else {
            return Ok(self
                .own
                .connect(details, Some(transport))?
                .map(|out| -> Box<dyn Transport> { Box::new(out) }));
        };
        let host = details
            .uri
            .host()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let name = ServerName::try_from(host)
            .map_err(|_| Error::Tls("the host name is not a valid TLS server name"))?
            .to_owned();
        let connection = ClientConnection::new(config, name).map_err(Error::Rustls)?;
        let below: Box<dyn Transport> = Box::new(transport);
        let stream = StreamOwned {
            conn: connection,
            sock: TransportAdapter::new(below),
        };
        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Box::new(MemoryTlsTransport { buffers, stream })))
    }
}

/// A TLS transport over the transport below it (the same as ureq's, on [`MemoryTlsConnector`]'s
/// configuration).
struct MemoryTlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl Transport for MemoryTlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        self.stream.sock.set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        self.stream.sock.set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.sock.get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

impl fmt::Debug for MemoryTlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryTlsTransport")
            .field("chained", &self.stream.sock.inner())
            .finish_non_exhaustive()
    }
}
