# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## rustls-rustcrypto-azul 0.1.5 - 2026-12-10

### Changed
- `ureq_connector` (feature `ureq`) follows ureq 3.5 and 3.6: the range of the dependency is now
  `>=3.5, <3.7`, it was `>=3.3, <3.5`. ureq 3.5 gave `TransportAdapter::new` a clock, and made its
  own TLS connector finish the handshake when the connection is made. `MemoryTlsConnector` does
  both. A refused certificate or a dead server is now an error of the connection, inside the time
  the connection may take. Nothing else of the connector changed. A program on ureq 3.3 or 3.4
  stays on 0.1.4.

### Added
- The CI of the crate runs the connector tests twice: on the newest ureq the range allows, and on
  ureq 3.5.2, the oldest release of the range that was tested.

## rustls-rustcrypto-azul 0.1.4 - 2026-12-10

### Added
- `kx_memory` (feature `std`): `RememberingSessions`, a rustls `ClientSessionStore` that keeps the
  key exchange group each host took in its last handshake, and the tickets rustls keeps itself.
  A client that builds a new configuration for each connection loses that memory with it. With
  the hybrid groups the loss costs one `HelloRetryRequest` round trip per connection to a server
  that does not know the first group. The store holds at most the number of hosts it is given,
  forgets the host set longest ago for a new one, and forgets a host after 24 hours. An optional
  `Notice` callback says once that the memory is full. `RememberingSessions::kx_only` keeps the
  groups and no ticket: no session is resumed, so it is safe to share between configurations that
  are built for each connection with roots that can change in between.
- `ureq_connector` (feature `ureq`): `MemoryTlsConnector`, a connector for ureq 3 that builds one
  rustls configuration for the agent, with `RememberingSessions` as its session store. ureq builds
  a configuration for every request that has settings of its own, such as a timeout. The connector
  takes the place of ureq's TLS connector in the chain of an agent. Settings it does not model
  (verification off, the platform verifier, a client certificate) go to ureq's own connector. Pinned,
  listed and Mozilla roots are served.
- `tests/kx_memory.rs` and `tests/ureq_connector.rs`: the memory with the time passed in, and the
  connector against a stand-in server that knows one group only (one retry for the first request,
  none for the next ones, one per request without the connector).

## rustls-rustcrypto-azul 0.1.3 - 2026-12-10

### Changed
- The ML-KEM half of the hybrid groups is `ml-kem` 0.3.4 on the stable `kem` 0.3.0. 0.1.2 used
  `ml-kem` 0.2.3, which pins `kem =0.3.0-pre.0`. A crate that uses `ml-kem` 0.3 cannot share a
  dependency graph with that. The groups, the code points and the bytes on the wire are the same.
  A key pair now comes from a 64-byte seed through `DecapsulationKey::from_seed`.

## rustls-rustcrypto-azul 0.1.2 - 2026-12-10

### Added
- The hybrid key exchange groups `SecP384r1MLKEM1024` (0x11ED) and `X25519MLKEM768` (0x11EC) for
  TLS 1.3, in `kx_hybrid`. The ML-KEM half is the `ml-kem` crate 0.2.3, which is not audited. It
  stays on the 0.2 line so that it shares a workspace with crates that pin that line. The random
  bytes come from `getrandom` (a 64-byte seed, a 32-byte message).
- `provider_hybrid()`: the hybrid groups first, then the classical ones. A server without a hybrid
  group still gets a classical exchange.
- `provider_post_quantum_only()`: TLS 1.3 and the hybrid groups only. A server without a hybrid
  group gets a failed handshake.
- `tests/hybrid.rs`: share sizes, the layout checked against a second peer written in the test,
  refused shares, handshakes in memory, and the downgrade rules.

- `validation/local_ping_pong_openssl/src/hybrid.rs`: both hybrid groups against OpenSSL 3.5 (built
  from source by the `vendored` feature), with OpenSSL as server and as client, the retry against a
  classical server, and the failed handshake of the provider that must not fall back.

`provider()` is unchanged.

### Changed
- The toolchain of the CI rows and `rust-version` are 1.89: `aes` 0.9.3 needs it, so 1.85 and 1.87
  never resolved.

## rustls-rustcrypto-azul 0.1.1 - 2026-11-20

### Changed
- rsa 0.10.0 (final) instead of the release candidates: `rsa = "0.10.0"` with the features
  `encoding` and `pkcs1v15`. 0.1.0 asked for `0.10.0-rc.18` with the feature `sha2`, which rsa 0.10.0
  no longer has (sha2 is a plain dependency of rsa now), so a crate that depends on rsa 0.10.0 could
  not share one dependency graph with 0.1.0: cargo keeps one rsa per 0.10 series, and the release
  candidate and 0.10.0 cannot both be it. The public API is unchanged; sha2 0.11 stays this crate's
  own dependency. The code only follows rsa 0.10.0's rename of `RsaPrivateKey` and `RsaPublicKey` to
  `PrivateKey` and `PublicKey` (the old names are deprecated aliases there).

## rustls-rustcrypto-azul 0.1.0 - 2026-10-24

The first release of the azul fork, built from upstream's master at `70f76c0`.

### Changed
- On the RustCrypto generation of elliptic-curve 0.14: p256/p384 0.14, ecdsa 0.17, rsa 0.10
  (release candidate), aead 0.6, aes-gcm 0.11, chacha20poly1305 0.11, digest/sha2 0.11, hmac 0.13,
  signature 3, ed25519-dalek/x25519-dalek 3, getrandom 0.4 (upstream's work).
- crypto-bigint 0.7.6 or newer (RUSTSEC-2026-0387).
- Signature algorithm identifiers come from rustls-pki-types; rustls-webpki 0.102 is no longer a
  dependency (upstream's work).
- A SEC1 EC key is checked against its curve and public key again, as in 0.0.2-alpha.
- Ed25519 keys in SEC1 form are refused (SEC1 encodes EC keys only; upstream's work).
- Minimum Rust version 1.87.

### Added
- `tests/handshake.rs`: in-memory handshakes for every suite, group and key type, client
  certificates, SEC1/PKCS#1 keys and a refused chain.
