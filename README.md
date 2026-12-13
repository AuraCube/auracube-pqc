# auracube-pqc

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18100/badge)](https://www.bestpractices.dev/projects/18100)
[![CI](https://github.com/AuraCube/auracube-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/AuraCube/auracube-pqc/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Pure-Rust Post-Quantum Cryptography hybrid envelope, dual-signature, and archival verification library and CLI developed by **AuraCube Information Technology Services L.L.C.** (Dubai, United Arab Emirates).

`auracube-pqc` implements standardized NIST post-quantum algorithms with `#![forbid(unsafe_code)]`, `ZeroizeOnDrop` memory hygiene, power-on Cryptographic Algorithm Self-Tests (CAST), Pairwise Consistency Tests (PCT), fail-closed classical downgrade rejection, and byte-for-byte wire compatibility with AuraCube's TypeScript `@noble/post-quantum` Web Worker pool.

## Supported Standards

| Primitive | Canonical Identifier | Standard | Role |
| :--- | :--- | :--- | :--- |
| Hybrid KEM + AEAD | `X25519+ML-KEM-768+HKDF-SHA384+AES-256-GCM` | NIST FIPS 203, RFC 7748, NIST SP 800-56Cr2 | Authenticated hybrid key encapsulation and envelope encryption |
| Hybrid Dual Signature | `Ed25519+ML-DSA-65` | NIST FIPS 204, RFC 8032 | Fail-closed dual signatures with domain separation context |
| Stateless Hash Archival Signature | `SLH-DSA-SHA2-128s` | NIST FIPS 205 | Long-horizon Merkle root and legal-hold anchoring |

### Optional Embedded FIPS 140-3 Boundary (`aws-lc-fips`)

When compiled with `--features aws-lc-fips` on supported Linux `x86_64` / `aarch64` targets, supported symmetric, KDF, and classical primitives execute inside the embedded NIST CMVP FIPS 140-3 Level 1 validated **AWS-LC FIPS 3.1.0** module (Certificates `#5298` / `#5314`). `auracube-pqc` itself does not claim a standalone FIPS 140-3 certificate separate from the underlying validated module.

## Quick Start

### Prerequisites

- Rust `1.85+` (MSRV enforced in `Cargo.toml`)
- Cargo

### Build & Test

```bash
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
```

### CLI Usage

```bash
# Inspect module health and power-on self-test status
./target/release/auracube-pqc --health

# Run deterministic ACVP-structured power-on self-tests and emit a signed transcript
./target/release/auracube-pqc --run-acvp-selftest

# Generate a hybrid X25519 + ML-KEM-768 keypair (runs PCT before returning)
./target/release/auracube-pqc keygen-kem

# Generate a dual Ed25519 + ML-DSA-65 signing keypair (runs PCT before returning)
./target/release/auracube-pqc keygen-sign
```

### Library Example

```rust
use auracube_pqc::{
    hybrid_keygen_kem, hybrid_open, hybrid_seal,
    hybrid_keygen_sign, hybrid_sign, hybrid_verify,
    DEFAULT_HYBRID_SIG_CONTEXT,
};

// 1. Transcript-bound hybrid KEM + AES-256-GCM envelope (FIPS 203)
let kem = hybrid_keygen_kem().expect("KEM keygen + PCT");
let aad = b"auracube:v5:org-demo:doc-1:v1";
let envelope = hybrid_seal(
    b"confidential payload",
    &kem.x25519_pk,
    &kem.ml_kem_768_ek,
    aad,
).expect("hybrid seal");

let plaintext = hybrid_open(
    &envelope,
    &kem.x25519_sk,
    &kem.ml_kem_768_dk,
    aad,
).expect("hybrid open");
assert_eq!(plaintext.as_slice(), b"confidential payload");

// 2. Fail-closed dual signature (FIPS 204)
let sig_keys = hybrid_keygen_sign().expect("sign keygen + PCT");
let sig = hybrid_sign(
    b"audit receipt",
    &sig_keys.ed25519_sk,
    &sig_keys.ml_dsa_65_sk,
    DEFAULT_HYBRID_SIG_CONTEXT,
).expect("hybrid sign");

assert!(hybrid_verify(
    b"audit receipt",
    &sig,
    &sig_keys.ed25519_pk,
    &sig_keys.ml_dsa_65_pk,
    DEFAULT_HYBRID_SIG_CONTEXT,
).is_ok());
```

## Wire Format & API Reference

- Canonical binary and JSON wire specifications: [docs/WIRE-FORMAT.md](docs/WIRE-FORMAT.md)
- Generate local Rustdoc API reference: `cargo doc --no-deps --open`
- Live developer documentation & verifier: <https://auracube.tech/developers>

## Security

- **Zero unsafe code**: `#![forbid(unsafe_code)]` crate-wide.
- **Memory hygiene**: `ZeroizeOnDrop` on all secret key wrappers and derived symmetric key buffers.
- **Fail-closed downgrade protection**: Classical-only `v1` payloads are rejected with `PQC_DOWNGRADE_REJECTED`.
- **Vulnerability reporting**: See [SECURITY.md](SECURITY.md) or <https://auracube.tech/.well-known/security.txt>.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, testing requirements, commit hygiene, and pull-request standards.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). All runtime dependencies are strictly permissive (`MIT` / `Apache-2.0` / `ISC` / `BSD`); copyleft dependencies are prohibited.
