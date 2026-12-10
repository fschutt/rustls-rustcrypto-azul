// The post-quantum hybrid key exchange groups: X25519MLKEM768 (0x11EC) and SecP384r1MLKEM1024
// (0x11ED).
//
// * The sizes of the shares and of the secrets.
// * The layout, against a second peer written in this file from the crates directly (the order of
//   the halves in the share and in the shared secret is the draft's, not ours).
// * Shares that are not valid: every one is refused.
// * Full handshakes in memory.
// * The downgrade rule: a client that must not fall back fails against a server without a hybrid
//   group; a client that may fall back completes with a classical group and says so.

use std::sync::Arc;

use ml_kem::kem::Decapsulator;
use ml_kem::{Decapsulate, KeyExport, Seed};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Connection, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection,
};
use rustls_rustcrypto as provider;
use rustls_rustcrypto::kx_hybrid::{
    SecP384r1MlKem1024, X25519MlKem768, SECP384R1_MLKEM1024_CODEPOINT, X25519_MLKEM768_CODEPOINT,
};

/// The 64-byte seed `d || z` of the keys the tests build by hand.
fn seed_of(d: u8, z: u8) -> Seed {
    let mut bytes = [d; 64];
    bytes[32..].fill(z);
    Seed::from(bytes)
}

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn cert(name: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(&data(name)).unwrap()
}

fn key(name: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&data(name)).unwrap()
}

fn roots(ca: &str) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(cert(ca)).unwrap();
    Arc::new(roots)
}

fn try_pump(from: &mut Connection, to: &mut Connection) -> Result<usize, rustls::Error> {
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    let mut rest = &buf[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets()?;
    }
    Ok(buf.len())
}

/// A TLS 1.3 handshake in memory between a client on `client` and a server on `server`. The group
/// both sides negotiated, or the error one side raised.
fn handshake(
    client: CryptoProvider,
    server: CryptoProvider,
) -> Result<Option<NamedGroup>, rustls::Error> {
    let client = Arc::new(client);
    let server = Arc::new(server);
    let tls13 = &[&rustls::version::TLS13];
    let server_config = ServerConfig::builder_with_provider(server)
        .with_protocol_versions(tls13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert("p256.pem")], key("p256.key"))
        .unwrap();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(roots("p256-ca.pem"), client.clone())
            .build()
            .unwrap();
    let client_config = ClientConfig::builder_with_provider(client)
        .with_protocol_versions(tls13)
        .unwrap()
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    let mut client: Connection = ClientConnection::new(Arc::new(client_config), name)
        .unwrap()
        .into();
    let mut server: Connection = ServerConnection::new(Arc::new(server_config))
        .unwrap()
        .into();
    for _ in 0..16 {
        let moved = try_pump(&mut client, &mut server)? + try_pump(&mut server, &mut client)?;
        if moved == 0 {
            break;
        }
    }
    assert!(
        !client.is_handshaking() && !server.is_handshaking(),
        "the handshake stalled"
    );
    let from_client = client.negotiated_key_exchange_group().map(|g| g.name());
    let from_server = server.negotiated_key_exchange_group().map(|g| g.name());
    assert_eq!(from_client, from_server);
    Ok(from_client)
}

fn narrowed(group: &'static dyn SupportedKxGroup) -> CryptoProvider {
    let mut p = provider::provider();
    p.kx_groups = vec![group];
    p
}

static MLKEM768: X25519MlKem768 = X25519MlKem768;
static MLKEM1024: SecP384r1MlKem1024 = SecP384r1MlKem1024;

#[test]
fn the_names_are_the_iana_code_points() {
    assert_eq!(X25519_MLKEM768_CODEPOINT, 0x11EC);
    assert_eq!(SECP384R1_MLKEM1024_CODEPOINT, 0x11ED);
    assert_eq!(MLKEM768.name(), NamedGroup::X25519MLKEM768);
    assert_eq!(u16::from(MLKEM1024.name()), 0x11ED);
}

#[test]
fn a_hybrid_group_is_for_tls_13_only() {
    for group in [&MLKEM768 as &dyn SupportedKxGroup, &MLKEM1024] {
        assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
    }
}

#[test]
fn the_client_shares_have_the_sizes_of_the_draft() {
    let kx = MLKEM768.start().unwrap();
    assert_eq!(kx.pub_key().len(), 1184 + 32);
    assert_eq!(kx.group(), MLKEM768.name());
    assert!(
        kx.hybrid_component().is_none(),
        "no classical share next to the hybrid one"
    );
    let kx = MLKEM1024.start().unwrap();
    assert_eq!(kx.pub_key().len(), 97 + 1568);
    assert_eq!(kx.pub_key()[0], 4, "the P-384 point is uncompressed");
    assert!(kx.hybrid_component().is_none());
}

#[test]
fn both_sides_derive_the_same_secret_of_the_documented_length() {
    for (group, share_len, secret_len) in [
        (&MLKEM768 as &dyn SupportedKxGroup, 1088 + 32, 64),
        (&MLKEM1024, 97 + 1568, 48 + 32),
    ] {
        let client = group.start().unwrap();
        let done = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(done.group, group.name());
        assert_eq!(done.pub_key.len(), share_len);
        let client_secret = client.complete(&done.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), done.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), secret_len);
    }
}

#[test]
fn two_exchanges_never_share_a_secret() {
    let a = MLKEM1024.start().unwrap();
    let b = MLKEM1024.start().unwrap();
    assert_ne!(a.pub_key(), b.pub_key());
    let sa = MLKEM1024.start_and_complete(a.pub_key()).unwrap();
    let sb = MLKEM1024.start_and_complete(a.pub_key()).unwrap();
    assert_ne!(sa.secret.secret_bytes(), sb.secret.secret_bytes());
    assert_ne!(sa.pub_key, sb.pub_key);
}

/// The server side of X25519MLKEM768 against a client written here: the ML-KEM half comes first in
/// the shares and in the secret.
#[test]
fn x25519_mlkem768_has_the_layout_of_the_draft() {
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed_of(3, 4));
    let ek = dk.encapsulation_key().to_bytes();
    let x_secret = [7u8; 32];
    let x_public = x25519_dalek::x25519(x_secret, x25519_dalek::X25519_BASEPOINT_BYTES);
    let mut client_share = ek.as_slice().to_vec();
    client_share.extend_from_slice(&x_public);

    let done = MLKEM768.start_and_complete(&client_share).unwrap();
    let (ct, server_x) = done.pub_key.split_at(1088);
    let kem_secret = dk.decapsulate_slice(ct).unwrap();
    let server_x: [u8; 32] = server_x.try_into().unwrap();
    let x_shared = x25519_dalek::x25519(x_secret, server_x);
    let mut expected = kem_secret.as_slice().to_vec();
    expected.extend_from_slice(&x_shared);
    assert_eq!(done.secret.secret_bytes(), expected.as_slice());
}

/// The server side of SecP384r1MLKEM1024 against a client written here: the P-384 half comes first
/// in the shares and in the secret.
#[test]
fn secp384r1_mlkem1024_has_the_layout_of_the_draft() {
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(seed_of(5, 6));
    let ek = dk.encapsulation_key().to_bytes();
    let ec_secret = p384::SecretKey::from_slice(&[9u8; 48]).unwrap();
    let ec_public = ec_secret.public_key();
    let mut client_share = ec_public.to_sec1_bytes().to_vec();
    assert_eq!(client_share.len(), 97);
    client_share.extend_from_slice(ek.as_slice());

    let done = MLKEM1024.start_and_complete(&client_share).unwrap();
    let (point, ct) = done.pub_key.split_at(97);
    let server_point = p384::PublicKey::from_sec1_bytes(point).unwrap();
    let kem_secret = dk.decapsulate_slice(ct).unwrap();
    let ec_shared = ec_secret.diffie_hellman(&server_point);
    let mut expected = ec_shared.raw_secret_bytes().as_slice().to_vec();
    expected.extend_from_slice(kem_secret.as_slice());
    assert_eq!(done.secret.secret_bytes(), expected.as_slice());
}

#[test]
fn a_share_of_the_wrong_length_is_refused() {
    let share = MLKEM768.start().unwrap().pub_key().to_vec();
    assert!(MLKEM768.start_and_complete(&share[1..]).is_err());
    assert!(MLKEM768
        .start_and_complete(&[share.clone(), vec![0]].concat())
        .is_err());
    assert!(MLKEM768.start_and_complete(&[]).is_err());
    let share = MLKEM1024.start().unwrap().pub_key().to_vec();
    assert!(MLKEM1024.start_and_complete(&share[1..]).is_err());
    assert!(MLKEM1024
        .start_and_complete(&[share, vec![0]].concat())
        .is_err());
    let client = MLKEM1024.start().unwrap();
    assert!(client.complete(&[0u8; 10]).is_err());
}

#[test]
fn a_bad_classical_half_is_refused() {
    // X25519: the all-zero key gives an all-zero secret.
    let mut share = MLKEM768.start().unwrap().pub_key().to_vec();
    let at = share.len() - 32;
    share[at..].fill(0);
    assert!(MLKEM768.start_and_complete(&share).is_err());
    // P-384: a point that is not on the curve, a bad tag, and the identity encoding.
    let good = MLKEM1024.start().unwrap().pub_key().to_vec();
    let mut off_curve = good.clone();
    off_curve[96] ^= 1;
    assert!(MLKEM1024.start_and_complete(&off_curve).is_err());
    let mut bad_tag = good.clone();
    bad_tag[0] = 5;
    assert!(MLKEM1024.start_and_complete(&bad_tag).is_err());
    let mut identity = good;
    identity[..97].fill(0);
    assert!(MLKEM1024.start_and_complete(&identity).is_err());
}

#[test]
fn an_encapsulation_key_that_is_not_canonical_is_refused() {
    // The first 12-bit coefficient becomes 4095, which is not below q = 3329.
    let mut share = MLKEM768.start().unwrap().pub_key().to_vec();
    share[0] = 0xff;
    share[1] |= 0x0f;
    assert!(MLKEM768.start_and_complete(&share).is_err());
    let mut share = MLKEM1024.start().unwrap().pub_key().to_vec();
    share[97] = 0xff;
    share[98] |= 0x0f;
    assert!(MLKEM1024.start_and_complete(&share).is_err());
}

#[test]
fn a_server_share_with_a_bad_part_is_refused_by_the_client() {
    let client = MLKEM1024.start().unwrap();
    let mut done = MLKEM1024.start_and_complete(client.pub_key()).unwrap();
    done.pub_key[96] ^= 1; // the server's P-384 point leaves the curve
    assert!(client.complete(&done.pub_key).is_err());
    let client = MLKEM768.start().unwrap();
    let mut done = MLKEM768.start_and_complete(client.pub_key()).unwrap();
    let at = done.pub_key.len() - 32;
    done.pub_key[at..].fill(0); // the server's X25519 key is the all-zero point
    assert!(client.complete(&done.pub_key).is_err());
}

#[test]
fn a_changed_ciphertext_gives_another_secret_not_a_crash() {
    // ML-KEM rejects implicitly: the client derives a different secret, and the handshake fails at
    // the Finished message instead.
    let client = MLKEM768.start().unwrap();
    let mut done = MLKEM768.start_and_complete(client.pub_key()).unwrap();
    done.pub_key[0] ^= 1;
    let secret = client.complete(&done.pub_key).unwrap();
    assert_ne!(secret.secret_bytes(), done.secret.secret_bytes());
}

#[test]
fn full_handshakes_in_memory_use_each_hybrid_group() {
    for group in [&MLKEM768 as &'static dyn SupportedKxGroup, &MLKEM1024] {
        let negotiated = handshake(narrowed(group), narrowed(group)).unwrap();
        assert_eq!(negotiated, Some(group.name()));
    }
}

#[test]
fn the_hybrid_provider_picks_the_strongest_group_both_know() {
    let kinds: Vec<NamedGroup> = provider::provider_hybrid()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(&kinds[..2], &[MLKEM1024.name(), MLKEM768.name()]);
    assert!(kinds.contains(&NamedGroup::X25519));
    let both = handshake(provider::provider_hybrid(), provider::provider_hybrid()).unwrap();
    assert_eq!(both, Some(MLKEM1024.name()));
    // A server that knows only the 768 group gets it, after a retry.
    let only_768 = handshake(provider::provider_hybrid(), narrowed(&MLKEM768)).unwrap();
    assert_eq!(only_768, Some(MLKEM768.name()));
}

#[test]
fn a_client_that_may_fall_back_completes_classically_and_the_group_says_so() {
    // The server has no hybrid group: X25519 or another classical group is negotiated.
    let negotiated = handshake(provider::provider_hybrid(), provider::provider()).unwrap();
    let group = negotiated.expect("a group was negotiated");
    assert!(
        [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
        .contains(&group),
        "{group:?}"
    );
}

#[test]
fn a_client_that_must_not_fall_back_fails_against_a_server_without_a_hybrid_group() {
    let outcome = handshake(provider::provider_post_quantum_only(), provider::provider());
    assert!(outcome.is_err(), "{outcome:?}");
    // The other way round: a server that insists on a hybrid group refuses a classical client.
    let outcome = handshake(provider::provider(), provider::provider_post_quantum_only());
    assert!(outcome.is_err(), "{outcome:?}");
}

#[test]
fn the_post_quantum_only_provider_is_tls_13_and_hybrid_groups_only() {
    let p = provider::provider_post_quantum_only();
    assert!(p.kx_groups.iter().all(|g| u16::from(g.name()) >= 0x11EC));
    assert_eq!(p.kx_groups.len(), 2);
    assert!(p
        .cipher_suites
        .iter()
        .all(|s| s.version().version == ProtocolVersion::TLSv1_3));
    assert!(!p.cipher_suites.is_empty());
}
