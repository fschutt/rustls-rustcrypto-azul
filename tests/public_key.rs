// The Ed25519 signing key the provider loads: its public key as a `SubjectPublicKeyInfo`, and its
// signature, against test 1 of RFC 8032 (section 7.1: the empty message).

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{SignatureAlgorithm, SignatureScheme};
use rustls_rustcrypto as provider;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 8032, 7.1, test 1: the seed, the public key and the signature of the empty message.
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SIGNATURE: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

/// RFC 8410: the PKCS#8 of an Ed25519 key is this prefix and the seed.
const PKCS8_PREFIX: &str = "302e020100300506032b657004220420";
/// RFC 8410: the SubjectPublicKeyInfo of an Ed25519 key is this prefix and the public key.
const SPKI_PREFIX: &str = "302a300506032b6570032100";

fn loaded() -> std::sync::Arc<dyn rustls::sign::SigningKey> {
    let pkcs8 = [hex(PKCS8_PREFIX), hex(SEED)].concat();
    provider::provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
        .expect("the RFC 8032 key loads")
}

#[test]
fn ed25519_public_key_is_the_spki_of_the_key() {
    let key = loaded();
    assert_eq!(key.algorithm(), SignatureAlgorithm::ED25519);
    let spki = key
        .public_key()
        .expect("an Ed25519 key reports its public key");
    assert_eq!(
        spki.as_ref(),
        [hex(SPKI_PREFIX), hex(PUBLIC)].concat().as_slice()
    );
}

#[test]
fn ed25519_signature_is_the_rfc_8032_one() {
    let signer = loaded()
        .choose_scheme(&[SignatureScheme::ED25519])
        .expect("Ed25519 is offered");
    assert_eq!(signer.sign(b"").expect("signs"), hex(SIGNATURE));
}

#[test]
fn ed25519_key_offers_nothing_else() {
    assert!(loaded()
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .is_none());
}
