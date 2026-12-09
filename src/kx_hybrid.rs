//! Post-quantum hybrid key exchange groups for TLS 1.3.
//!
//! * `X25519MLKEM768` (0x11EC): X25519 and ML-KEM-768. The layout of the draft: the client share is
//!   the ML-KEM encapsulation key (1184) then the X25519 key (32); the server share is the ML-KEM
//!   ciphertext (1088) then the X25519 key (32); the shared secret is the ML-KEM secret (32) then
//!   the X25519 secret (32).
//! * `SecP384r1MLKEM1024` (0x11ED): P-384 and ML-KEM-1024, the strongest set. The client share is
//!   the P-384 point (97, uncompressed) then the encapsulation key (1568); the server share is the
//!   P-384 point (97) then the ciphertext (1568); the shared secret is the ECDH x coordinate (48)
//!   then the ML-KEM secret (32). The classical half comes first, as in `secp256r1MLKEM768`.
//!
//! The two secrets are concatenated and handed to the TLS key schedule. There is no extra
//! combiner, as the drafts say. Every input from the peer is checked: the lengths, the P-384 point
//! (on the curve, not the identity), the ML-KEM key (canonical), the X25519 secret (not all
//! zeros). A group is usable for TLS 1.3 only.
//!
//! `hybrid_component` is not implemented on purpose. A client then sends one key share, the hybrid
//! one. It never offers a classical share next to it, so a server that knows no hybrid group has to
//! answer with a retry or a failure, and the caller sees the downgrade.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crypto_common::Generate as _;
use getrandom::rand_core::UnwrapErr;
use ml_kem::Generate as _;
use ml_kem::{Decapsulate, Encapsulate as _, KeyExport};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

/// The IANA code point of `X25519MLKEM768`.
pub const X25519_MLKEM768_CODEPOINT: u16 = 0x11EC;
/// The IANA code point of `SecP384r1MLKEM1024`.
pub const SECP384R1_MLKEM1024_CODEPOINT: u16 = 0x11ED;

const MLKEM768_EK: usize = 1184;
const MLKEM768_CT: usize = 1088;
const MLKEM1024_EK: usize = 1568;
const MLKEM1024_CT: usize = 1568;
const X25519_LEN: usize = 32;
const P384_POINT: usize = 97;

fn invalid_share() -> Error {
    Error::from(PeerMisbehaved::InvalidKeyShare)
}

fn no_randomness() -> Error {
    Error::FailedToGetRandomBytes
}

/// `first || second` as one secret that is wiped when rustls drops it.
fn joined_secret(first: &[u8], second: &[u8]) -> SharedSecret {
    let mut joined = Vec::with_capacity(first.len() + second.len());
    joined.extend_from_slice(first);
    joined.extend_from_slice(second);
    SharedSecret::from(joined)
}

fn x25519_public(bytes: &[u8]) -> Result<x25519_dalek::PublicKey, Error> {
    let array: [u8; X25519_LEN] = bytes.try_into().map_err(|_| invalid_share())?;
    Ok(x25519_dalek::PublicKey::from(array))
}

// ---- X25519 + ML-KEM-768 (0x11EC) ----------------------------------------------------------------

/// The group `X25519MLKEM768`.
#[derive(Debug)]
pub struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut rng = UnwrapErr(getrandom::SysRng);
        let x_secret = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let x_public = x25519_dalek::PublicKey::from(&x_secret);
        let dk = ml_kem::DecapsulationKey768::try_generate_from_rng(&mut getrandom::SysRng)
            .map_err(|_| no_randomness())?;
        let ek = dk.encapsulation_key().to_bytes();
        let mut share = Vec::with_capacity(MLKEM768_EK + X25519_LEN);
        share.extend_from_slice(ek.as_slice());
        share.extend_from_slice(x_public.as_bytes());
        Ok(Box::new(X25519MlKem768Active {
            x_secret,
            dk,
            share,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_EK + X25519_LEN {
            return Err(invalid_share());
        }
        let (ek_bytes, x_bytes) = client_share.split_at(MLKEM768_EK);
        let key = ml_kem::Key::<ml_kem::EncapsulationKey768>::try_from(ek_bytes)
            .map_err(|_| invalid_share())?;
        let ek = ml_kem::EncapsulationKey768::new(&key).map_err(|_| invalid_share())?;
        let mut rng = UnwrapErr(getrandom::SysRng);
        let (ct, kem_secret) = ek.encapsulate_with_rng(&mut rng);
        let x_secret = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let x_public = x25519_dalek::PublicKey::from(&x_secret);
        let x_shared = x_secret.diffie_hellman(&x25519_public(x_bytes)?);
        if !x_shared.was_contributory() {
            return Err(invalid_share());
        }

        let mut pub_key = Vec::with_capacity(MLKEM768_CT + X25519_LEN);
        pub_key.extend_from_slice(ct.as_slice());
        pub_key.extend_from_slice(x_public.as_bytes());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: joined_secret(kem_secret.as_slice(), x_shared.as_bytes()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(X25519_MLKEM768_CODEPOINT)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct X25519MlKem768Active {
    x_secret: x25519_dalek::EphemeralSecret,
    dk: ml_kem::DecapsulationKey768,
    share: Vec<u8>,
}

impl ActiveKeyExchange for X25519MlKem768Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != MLKEM768_CT + X25519_LEN {
            return Err(invalid_share());
        }
        let this = *self;
        let (ct_bytes, x_bytes) = peer.split_at(MLKEM768_CT);
        let ct = ml_kem::ml_kem_768::Ciphertext::try_from(ct_bytes).map_err(|_| invalid_share())?;
        let kem_secret = this.dk.decapsulate(&ct);
        let x_shared = this.x_secret.diffie_hellman(&x25519_public(x_bytes)?);
        if !x_shared.was_contributory() {
            return Err(invalid_share());
        }
        Ok(joined_secret(kem_secret.as_slice(), x_shared.as_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(X25519_MLKEM768_CODEPOINT)
    }
}

// ---- P-384 + ML-KEM-1024 (0x11ED) ----------------------------------------------------------------

/// The group `SecP384r1MLKEM1024`.
#[derive(Debug)]
pub struct SecP384r1MlKem1024;

impl SupportedKxGroup for SecP384r1MlKem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut rng = UnwrapErr(getrandom::SysRng);
        let ec_secret = p384::ecdh::EphemeralSecret::try_generate_from_rng(&mut rng)
            .map_err(|_| no_randomness())?;
        let ec_public: p384::PublicKey = (&ec_secret).into();
        let dk = ml_kem::DecapsulationKey1024::try_generate_from_rng(&mut getrandom::SysRng)
            .map_err(|_| no_randomness())?;
        let ek = dk.encapsulation_key().to_bytes();
        let mut share = Vec::with_capacity(P384_POINT + MLKEM1024_EK);
        share.extend_from_slice(&ec_public.to_sec1_bytes());
        share.extend_from_slice(ek.as_slice());
        if share.len() != P384_POINT + MLKEM1024_EK {
            return Err(Error::General(
                "P-384 key share has an unexpected length".into(),
            ));
        }
        Ok(Box::new(SecP384r1MlKem1024Active {
            ec_secret,
            dk,
            share,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != P384_POINT + MLKEM1024_EK {
            return Err(invalid_share());
        }
        let (point_bytes, ek_bytes) = client_share.split_at(P384_POINT);
        let their_point =
            p384::PublicKey::from_sec1_bytes(point_bytes).map_err(|_| invalid_share())?;
        let key = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(ek_bytes)
            .map_err(|_| invalid_share())?;
        let ek = ml_kem::EncapsulationKey1024::new(&key).map_err(|_| invalid_share())?;
        let mut rng = UnwrapErr(getrandom::SysRng);
        let (ct, kem_secret) = ek.encapsulate_with_rng(&mut rng);
        let ec_secret = p384::ecdh::EphemeralSecret::try_generate_from_rng(&mut rng)
            .map_err(|_| no_randomness())?;
        let ec_public: p384::PublicKey = (&ec_secret).into();
        let ec_shared = ec_secret.diffie_hellman(&their_point);

        let mut pub_key = Vec::with_capacity(P384_POINT + MLKEM1024_CT);
        pub_key.extend_from_slice(&ec_public.to_sec1_bytes());
        pub_key.extend_from_slice(ct.as_slice());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: joined_secret(
                ec_shared.raw_secret_bytes().as_slice(),
                kem_secret.as_slice(),
            ),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(SECP384R1_MLKEM1024_CODEPOINT)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct SecP384r1MlKem1024Active {
    ec_secret: p384::ecdh::EphemeralSecret,
    dk: ml_kem::DecapsulationKey1024,
    share: Vec<u8>,
}

impl ActiveKeyExchange for SecP384r1MlKem1024Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != P384_POINT + MLKEM1024_CT {
            return Err(invalid_share());
        }
        let this = *self;
        let (point_bytes, ct_bytes) = peer.split_at(P384_POINT);
        let their_point =
            p384::PublicKey::from_sec1_bytes(point_bytes).map_err(|_| invalid_share())?;
        let ct =
            ml_kem::ml_kem_1024::Ciphertext::try_from(ct_bytes).map_err(|_| invalid_share())?;
        let kem_secret = this.dk.decapsulate(&ct);
        let ec_shared = this.ec_secret.diffie_hellman(&their_point);
        Ok(joined_secret(
            ec_shared.raw_secret_bytes().as_slice(),
            kem_secret.as_slice(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(SECP384R1_MLKEM1024_CODEPOINT)
    }
}

/// The hybrid groups, strongest first: `SecP384r1MLKEM1024`, then `X25519MLKEM768`.
pub static ALL_HYBRID_KX_GROUPS: &[&dyn SupportedKxGroup] = &[&SecP384r1MlKem1024, &X25519MlKem768];
