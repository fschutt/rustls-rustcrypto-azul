//! The memory of the key exchange group each host took.
//!
//! The hybrid provider offers `SecP384r1MLKEM1024` first and sends the key share of that group
//! only. A server that knows another group (X25519MLKEM768, or a classical one) answers with a
//! `HelloRetryRequest`, which costs one round trip. rustls remembers the group the last handshake
//! of a server name ended with and starts the next one with it, but only in the session store of
//! the configuration it connects with. A program that builds a new configuration for every
//! connection (an HTTP agent per request, an IMAP session per sync) loses that memory each time.
//!
//! [`RememberingSessions`] is a session store for one long-lived configuration:
//! `config.resumption = Resumption::store(Arc::new(RememberingSessions::new(hosts, KX_HINT_LIFETIME)))`.
//!
//! - A host is remembered only after a handshake with it ended (rustls tells the store then).
//! - At most `hosts` are remembered. The one set longest ago is forgotten for a new one, and the
//!   first time that happens is said once through the [`Notice`] callback.
//! - A host is remembered for the lifetime, [`KX_HINT_LIFETIME`] (24 hours) by default. After that the
//!   first group of the provider (the strongest) is offered again, so a server that learned it is
//!   found again.
//!
//! The memory belongs to the store, so to the configuration, so to the client that owns the
//! connections. There is no global state.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use core::fmt;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::pki_types::ServerName;
use rustls::NamedGroup;

/// How long a host's group is trusted before the strongest group is offered again.
pub const KX_HINT_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The tickets rustls keeps per host (its own limit, see `ClientSessionMemoryCache::new`).
const TICKETS_PER_HOST: usize = 8;

/// Something the memory says about itself, once.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// The memory is full: `forgotten` (a host name) was dropped to make room, and is offered the
    /// strongest group first again. Said once per memory.
    Full {
        /// How many hosts the memory holds at most.
        capacity: usize,
        /// The host that was forgotten.
        forgotten: String,
    },
}

/// Where a [`Notice`] goes.
pub type NoticeFn = dyn Fn(&Notice) + Send + Sync;

/// A group a host took, when it was set, and its place in the order of setting.
#[derive(Debug, Clone, Copy)]
struct Hint {
    group: NamedGroup,
    set: Instant,
    order: u64,
}

/// What the memory holds, behind its lock.
#[derive(Debug, Default)]
struct Hints {
    by_host: HashMap<ServerName<'static>, Hint>,
    /// The order of the next hint set.
    counter: u64,
    /// Hosts forgotten to make room.
    evicted: u64,
    /// Whether the first eviction was said.
    said: bool,
}

/// The key exchange group each host took in its last handshake: bounded, and forgetting.
pub struct KxMemory {
    capacity: usize,
    lifetime: Duration,
    hints: Mutex<Hints>,
    notice: Option<Arc<NoticeFn>>,
}

impl fmt::Debug for KxMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KxMemory")
            .field("capacity", &self.capacity)
            .field("lifetime", &self.lifetime)
            .field("hints", &self.hints)
            .finish_non_exhaustive()
    }
}

impl KxMemory {
    /// A memory of at most `capacity` hosts (0 remembers none), each kept for `lifetime`.
    pub fn new(capacity: usize, lifetime: Duration) -> Self {
        Self {
            capacity,
            lifetime,
            hints: Mutex::new(Hints::default()),
            notice: None,
        }
    }

    /// The same memory, saying its [`Notice`] to `notice`.
    #[must_use]
    pub fn with_notice(mut self, notice: Arc<NoticeFn>) -> Self {
        self.notice = Some(notice);
        self
    }

    fn lock(&self) -> MutexGuard<'_, Hints> {
        // A hint is a hint: whatever a panicking thread left is as good as any.
        self.hints.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remember that `host` took `group`, at `now`.
    pub fn remember(&self, host: ServerName<'static>, group: NamedGroup, now: Instant) {
        if self.capacity == 0 {
            return;
        }
        let mut said_for = None;
        {
            let mut hints = self.lock();
            hints.counter += 1;
            let order = hints.counter;
            if !hints.by_host.contains_key(&host) && hints.by_host.len() >= self.capacity {
                // What is out of date goes first; if that frees nothing, the oldest hint goes.
                let lifetime = self.lifetime;
                hints
                    .by_host
                    .retain(|_, hint| now.saturating_duration_since(hint.set) < lifetime);
                if hints.by_host.len() >= self.capacity {
                    let oldest = hints
                        .by_host
                        .iter()
                        .min_by_key(|(_, hint)| hint.order)
                        .map(|(name, _)| name.clone());
                    if let Some(oldest) = oldest {
                        hints.by_host.remove(&oldest);
                        hints.evicted += 1;
                        if !hints.said {
                            hints.said = true;
                            said_for = Some(oldest);
                        }
                    }
                }
            }
            hints.by_host.insert(
                host,
                Hint {
                    group,
                    set: now,
                    order,
                },
            );
        }
        if let (Some(forgotten), Some(notice)) = (said_for, self.notice.as_ref()) {
            notice(&Notice::Full {
                capacity: self.capacity,
                forgotten: forgotten.to_str().to_string(),
            });
        }
    }

    /// The group `host` took, unless it was set `lifetime` or longer before `now`.
    pub fn recall(&self, host: &ServerName<'_>, now: Instant) -> Option<NamedGroup> {
        if self.capacity == 0 {
            return None;
        }
        let key = host.to_owned();
        let mut hints = self.lock();
        let hint = *hints.by_host.get(&key)?;
        let expired = now.saturating_duration_since(hint.set) >= self.lifetime;
        if expired {
            hints.by_host.remove(&key);
        }
        drop(hints);
        (!expired).then_some(hint.group)
    }

    /// How many hosts are remembered now.
    pub fn hosts(&self) -> usize {
        self.lock().by_host.len()
    }

    /// How many hosts were forgotten to make room.
    pub fn evicted(&self) -> u64 {
        self.lock().evicted
    }
}

/// The session store of the agent's configuration: rustls' own memory for tickets, and a
/// [`KxMemory`] for the groups.
pub struct RememberingSessions {
    memory: KxMemory,
    /// `None`: no ticket is kept, so no session is resumed ([`RememberingSessions::kx_only`]).
    tickets: Option<ClientSessionMemoryCache>,
}

impl RememberingSessions {
    /// A store for `hosts` hosts, groups kept for `lifetime`. The tickets rustls gets are kept too,
    /// so a connection resumes the session of the last one.
    ///
    /// A resumed session is not verified again. Use this store for ONE configuration, or for
    /// configurations that trust the same roots. For configurations that are built anew for each
    /// connection, and whose roots can change in between, use [`RememberingSessions::kx_only`].
    #[must_use]
    pub fn new(hosts: usize, lifetime: Duration) -> Self {
        Self {
            memory: KxMemory::new(hosts, lifetime),
            tickets: Some(ClientSessionMemoryCache::new(
                hosts.saturating_mul(TICKETS_PER_HOST),
            )),
        }
    }

    /// A store for `hosts` hosts that keeps the groups and no ticket: no session is resumed, every
    /// connection is verified in full. It is safe to share between configurations that are built
    /// for each connection, with roots that can change in between (a root the user distrusts).
    #[must_use]
    pub fn kx_only(hosts: usize, lifetime: Duration) -> Self {
        Self {
            memory: KxMemory::new(hosts, lifetime),
            tickets: None,
        }
    }

    /// The same store, saying its [`Notice`] to `notice`.
    #[must_use]
    pub fn with_notice(mut self, notice: Arc<NoticeFn>) -> Self {
        self.memory = self.memory.with_notice(notice);
        self
    }

    /// The memory of groups.
    #[must_use]
    pub fn memory(&self) -> &KxMemory {
        &self.memory
    }
}

impl fmt::Debug for RememberingSessions {
    // The tickets hold key material of sessions: they are not printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberingSessions")
            .field("memory", &self.memory)
            .finish_non_exhaustive()
    }
}

impl ClientSessionStore for RememberingSessions {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.memory.remember(server_name, group, Instant::now());
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.memory.recall(server_name, Instant::now())
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        if let Some(tickets) = &self.tickets {
            tickets.set_tls12_session(server_name, value);
        }
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.tickets.as_ref()?.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        if let Some(tickets) = &self.tickets {
            tickets.remove_tls12_session(server_name);
        }
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        if let Some(tickets) = &self.tickets {
            tickets.insert_tls13_ticket(server_name, value);
        }
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        self.tickets.as_ref()?.take_tls13_ticket(server_name)
    }
}
