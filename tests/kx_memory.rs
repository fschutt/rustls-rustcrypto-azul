// The memory of the key exchange group of each host, and the session store that holds it. The time
// is passed in, so the 24 hours of a hint take no time here.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::ClientSessionStore;
use rustls::pki_types::ServerName;
use rustls::NamedGroup;
use rustls_rustcrypto::kx_memory::{KxMemory, Notice, RememberingSessions, KX_HINT_LIFETIME};

fn host(name: &'static str) -> ServerName<'static> {
    ServerName::try_from(name).expect("a valid name")
}

/// A memory that writes what it says into a list.
fn listening(memory: KxMemory) -> (KxMemory, Arc<Mutex<Vec<Notice>>>) {
    let said = Arc::new(Mutex::new(Vec::new()));
    let into = said.clone();
    let memory = memory.with_notice(Arc::new(move |notice| {
        into.lock().expect("the list").push(notice.clone());
    }));
    (memory, said)
}

#[test]
fn a_group_is_given_back_for_the_host_that_took_it() {
    let memory = KxMemory::new(4, KX_HINT_LIFETIME);
    let now = Instant::now();
    memory.remember(host("a.kx-test.example"), NamedGroup::X25519MLKEM768, now);
    assert_eq!(
        memory.recall(&host("a.kx-test.example"), now),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(memory.recall(&host("b.kx-test.example"), now), None);
    // The last group set is the one given back.
    memory.remember(host("a.kx-test.example"), NamedGroup::X25519, now);
    assert_eq!(
        memory.recall(&host("a.kx-test.example"), now),
        Some(NamedGroup::X25519)
    );
    assert_eq!(memory.hosts(), 1);
}

#[test]
fn a_group_is_forgotten_after_the_lifetime_and_the_strongest_is_offered_again() {
    let memory = KxMemory::new(4, KX_HINT_LIFETIME);
    let set = Instant::now();
    memory.remember(host("a.kx-test.example"), NamedGroup::X25519, set);
    let just_before = set + KX_HINT_LIFETIME - Duration::from_secs(1);
    assert_eq!(
        memory.recall(&host("a.kx-test.example"), just_before),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        memory.recall(&host("a.kx-test.example"), set + KX_HINT_LIFETIME),
        None
    );
    assert_eq!(memory.hosts(), 0, "the entry is dropped, not kept");
    assert_eq!(KX_HINT_LIFETIME.as_secs(), 86_400, "24 hours");
}

#[test]
fn a_full_memory_forgets_the_host_set_longest_ago_and_says_so_once() {
    let (memory, said) = listening(KxMemory::new(3, KX_HINT_LIFETIME));
    let now = Instant::now();
    for name in [
        "h0.kx-full.example",
        "h1.kx-full.example",
        "h2.kx-full.example",
    ] {
        memory.remember(host(name), NamedGroup::X25519, now);
    }
    assert_eq!(memory.hosts(), 3);
    assert_eq!(memory.evicted(), 0);
    assert!(said.lock().expect("the list").is_empty());

    memory.remember(host("h3.kx-full.example"), NamedGroup::X25519, now);
    assert_eq!(memory.hosts(), 3, "the memory does not grow past its size");
    assert_eq!(memory.evicted(), 1);
    assert_eq!(
        memory.recall(&host("h0.kx-full.example"), now),
        None,
        "the oldest is the one forgotten"
    );
    assert_eq!(
        memory.recall(&host("h1.kx-full.example"), now),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        *said.lock().expect("the list"),
        vec![Notice::Full {
            capacity: 3,
            forgotten: "h0.kx-full.example".to_string()
        }]
    );

    // The next one is forgotten too, and not said again.
    memory.remember(host("h4.kx-full.example"), NamedGroup::X25519, now);
    assert_eq!(memory.evicted(), 2);
    assert_eq!(memory.recall(&host("h1.kx-full.example"), now), None);
    assert_eq!(said.lock().expect("the list").len(), 1);
}

#[test]
fn a_memory_without_a_listener_still_forgets() {
    let memory = KxMemory::new(1, KX_HINT_LIFETIME);
    let now = Instant::now();
    memory.remember(host("a.kx-quiet.example"), NamedGroup::X25519, now);
    memory.remember(host("b.kx-quiet.example"), NamedGroup::X25519, now);
    assert_eq!(memory.evicted(), 1);
    assert_eq!(memory.recall(&host("a.kx-quiet.example"), now), None);
}

#[test]
fn a_host_set_again_is_the_newest_and_does_not_push_another_out() {
    let memory = KxMemory::new(2, KX_HINT_LIFETIME);
    let now = Instant::now();
    memory.remember(host("a.kx-again.example"), NamedGroup::X25519, now);
    memory.remember(host("b.kx-again.example"), NamedGroup::X25519, now);
    memory.remember(host("a.kx-again.example"), NamedGroup::X25519MLKEM768, now);
    assert_eq!(memory.evicted(), 0, "a known host takes no new place");
    memory.remember(host("c.kx-again.example"), NamedGroup::X25519, now);
    assert_eq!(
        memory.recall(&host("b.kx-again.example"), now),
        None,
        "b was set longest ago"
    );
    assert_eq!(
        memory.recall(&host("a.kx-again.example"), now),
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[test]
fn a_full_memory_drops_what_is_out_of_date_before_it_forgets_a_live_host() {
    let memory = KxMemory::new(2, KX_HINT_LIFETIME);
    let begin = Instant::now();
    memory.remember(host("old.kx-stale.example"), NamedGroup::X25519, begin);
    memory.remember(
        host("new.kx-stale.example"),
        NamedGroup::X25519,
        begin + KX_HINT_LIFETIME / 2,
    );
    let later = begin + KX_HINT_LIFETIME;
    memory.remember(host("third.kx-stale.example"), NamedGroup::X25519, later);
    assert_eq!(memory.evicted(), 0, "the out-of-date one made the room");
    assert_eq!(
        memory.recall(&host("new.kx-stale.example"), later),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        memory.recall(&host("third.kx-stale.example"), later),
        Some(NamedGroup::X25519)
    );
    assert_eq!(memory.recall(&host("old.kx-stale.example"), later), None);
}

#[test]
fn a_memory_of_no_hosts_remembers_nothing() {
    let memory = KxMemory::new(0, KX_HINT_LIFETIME);
    let now = Instant::now();
    memory.remember(host("a.kx-none.example"), NamedGroup::X25519, now);
    assert_eq!(memory.recall(&host("a.kx-none.example"), now), None);
    assert_eq!(memory.hosts(), 0);
}

#[test]
fn the_session_store_keeps_what_rustls_tells_it_until_the_lifetime_is_over() {
    let store = RememberingSessions::new(4, KX_HINT_LIFETIME);
    assert_eq!(store.kx_hint(&host("a.kx-store.example")), None);
    store.set_kx_hint(host("a.kx-store.example"), NamedGroup::X25519MLKEM768);
    assert_eq!(
        store.kx_hint(&host("a.kx-store.example")),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(store.memory().hosts(), 1);

    let forgetting = RememberingSessions::new(4, Duration::ZERO);
    forgetting.set_kx_hint(host("a.kx-store.example"), NamedGroup::X25519MLKEM768);
    assert_eq!(
        forgetting.kx_hint(&host("a.kx-store.example")),
        None,
        "a lifetime that is over"
    );

    let none = RememberingSessions::new(0, KX_HINT_LIFETIME);
    none.set_kx_hint(host("a.kx-store.example"), NamedGroup::X25519MLKEM768);
    assert_eq!(none.kx_hint(&host("a.kx-store.example")), None);
}

#[test]
fn the_store_says_what_its_memory_says() {
    let said = Arc::new(Mutex::new(0_usize));
    let into = said.clone();
    let store = RememberingSessions::new(1, KX_HINT_LIFETIME).with_notice(Arc::new(move |_| {
        *into.lock().expect("the count") += 1;
    }));
    store.set_kx_hint(host("a.kx-store-notice.example"), NamedGroup::X25519);
    store.set_kx_hint(host("b.kx-store-notice.example"), NamedGroup::X25519);
    store.set_kx_hint(host("c.kx-store-notice.example"), NamedGroup::X25519);
    assert_eq!(*said.lock().expect("the count"), 1, "once, not for each");
}

#[test]
fn a_store_for_configurations_built_anew_keeps_the_groups_and_no_session() {
    let store = RememberingSessions::kx_only(4, KX_HINT_LIFETIME);
    store.set_kx_hint(host("a.kx-only.example"), NamedGroup::X25519MLKEM768);
    assert_eq!(
        store.kx_hint(&host("a.kx-only.example")),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert!(store
        .take_tls13_ticket(&host("a.kx-only.example"))
        .is_none());
    assert!(store.tls12_session(&host("a.kx-only.example")).is_none());
    assert_eq!(store.memory().hosts(), 1);
}

#[test]
fn the_store_does_not_print_its_tickets() {
    let text = format!("{:?}", RememberingSessions::new(4, KX_HINT_LIFETIME));
    assert!(text.starts_with("RememberingSessions"), "{text}");
    assert!(!text.contains("tickets"), "{text}");
}
