//! The ML-KEM calls of the hybrid groups, on the `ml-kem` 0.2 line.
//!
//! The key pair and the encapsulation draw their random bytes from the operating system through
//! `getrandom`, and hand them to the deterministic interface of the crate: a 64-byte seed `d || z`
//! for a key, a 32-byte message `m` for an encapsulation. Nothing else feeds either. The `ml-kem`
//! crate calls that interface unsafe because it is only secure when the bytes are uniformly
//! random, which they are here.
//!
//! The peer's encapsulation key is checked before it is used: its length, and the canonical
//! encoding (FIPS 203 section 7.2: decoding and encoding it again must give the same bytes),
//! because the crate reduces a non-canonical key silently.

use rustls::{Error, PeerMisbehaved};

fn invalid_share() -> Error {
    Error::from(PeerMisbehaved::InvalidKeyShare)
}

fn no_randomness() -> Error {
    Error::FailedToGetRandomBytes
}

macro_rules! mlkem_module {
    ($name:ident, $kem:ty) => {
        pub(crate) mod $name {
            use alloc::vec::Vec;

            use ml_kem::kem::Decapsulate;
            use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, B32};
            use rustls::Error;
            use zeroize_crate::{Zeroize, Zeroizing};

            use super::{invalid_share, no_randomness};

            pub(crate) type DecapsulationKey = <$kem as KemCore>::DecapsulationKey;
            type EncapsulationKey = <$kem as KemCore>::EncapsulationKey;

            /// A new key pair: the decapsulation key and the bytes of the encapsulation key.
            pub(crate) fn generate() -> Result<(DecapsulationKey, Vec<u8>), Error> {
                let mut d = B32::default();
                let mut z = B32::default();
                let drawn = getrandom::fill(d.as_mut_slice())
                    .and_then(|()| getrandom::fill(z.as_mut_slice()));
                let outcome = drawn.map(|()| <$kem as KemCore>::generate_deterministic(&d, &z));
                d.as_mut_slice().zeroize();
                z.as_mut_slice().zeroize();
                let (dk, ek) = outcome.map_err(|_| no_randomness())?;
                Ok((dk, ek.as_bytes().as_slice().to_vec()))
            }

            /// The key of these bytes, when they are exactly its canonical encoding.
            fn parse(public: &[u8]) -> Result<EncapsulationKey, Error> {
                let encoded = <&ml_kem::Encoded<EncapsulationKey>>::try_from(public)
                    .map_err(|_| invalid_share())?;
                let key = EncapsulationKey::from_bytes(encoded);
                if key.as_bytes().as_slice() == public {
                    Ok(key)
                } else {
                    Err(invalid_share())
                }
            }

            /// The ciphertext and the shared secret of encapsulating a fresh message to `public`.
            pub(crate) fn encapsulate(
                public: &[u8],
            ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
                let key = parse(public)?;
                let mut m = B32::default();
                let drawn = getrandom::fill(m.as_mut_slice());
                let outcome = drawn.map(|()| key.encapsulate_deterministic(&m));
                m.as_mut_slice().zeroize();
                let (ct, mut shared) = outcome
                    .map_err(|_| no_randomness())?
                    .map_err(|_| invalid_share())?;
                let out = Zeroizing::new(shared.as_slice().to_vec());
                shared.as_mut_slice().zeroize();
                Ok((ct.as_slice().to_vec(), out))
            }

            /// The shared secret of `ct` under `dk`. A damaged ciphertext of the right length gives
            /// another secret (implicit rejection); the handshake then fails at the Finished check.
            pub(crate) fn decapsulate(
                dk: &DecapsulationKey,
                ct: &[u8],
            ) -> Result<Zeroizing<Vec<u8>>, Error> {
                let ct = <&ml_kem::Ciphertext<$kem>>::try_from(ct).map_err(|_| invalid_share())?;
                let mut shared = dk.decapsulate(ct).map_err(|_| invalid_share())?;
                let out = Zeroizing::new(shared.as_slice().to_vec());
                shared.as_mut_slice().zeroize();
                Ok(out)
            }
        }
    };
}

mlkem_module!(mlkem768, ml_kem::MlKem768);
mlkem_module!(mlkem1024, ml_kem::MlKem1024);
