# Changelog

All notable changes to `auracube-pqc` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project strictly adheres to [Semantic Versioning 2.0.0](https://semver.org/).

## [5.8.0] - 2026-12-15

### Changed
- Cut over crate release metadata, CLI banners (`--version`, `--help`, `--health`, `--run-acvp-selftest`), and downgrade-rejection diagnostics to **AuraCube Suite Version 5.8 (`5.8.0`)**.
- Added `PQC_RELEASE_LABEL` (`"Version 5.8"`) and `PQC_BUILD_PROVENANCE_STAMP` (`"NIST FIPS 204 ML-DSA-65 | AuraCube Suite Version 5.8 (5.8.0)"`) to health telemetry and ACVP conformance transcripts (`acvp-pqc-selftest-v5.8.0`).
- Preserved 100% byte-for-byte v5 cryptographic wire interoperability (`schema_version = "5.0"`), `#![forbid(unsafe_code)]`, and strictly permissive zero-copyleft dependencies.

## [5.5.0] - 2026-12-13

### Added
- Public Apache-2.0 release of `auracube-pqc` pure-Rust library and CLI (`#![forbid(unsafe_code)]`).
- NIST FIPS 203 transcript-bound hybrid KEM (`X25519+ML-KEM-768+HKDF-SHA384+AES-256-GCM`) with byte-for-byte TypeScript Web Worker interoperability.
- NIST FIPS 204 fail-closed dual hybrid signatures (`Ed25519+ML-DSA-65`) with explicit domain separation contexts.
- NIST FIPS 205 stateless hash-based archival signing and verification (`SLH-DSA-SHA2-128s`).
- Power-on Cryptographic Algorithm Self-Tests (`CAST`) and per-keygen Pairwise Consistency Tests (`PCT`) with `--health` and `--run-acvp-selftest` signed transcripts.
- Optional `aws-lc` and `aws-lc-fips` Cargo features to route supported primitives through the embedded NIST CMVP FIPS 140-3 Level 1 validated AWS-LC FIPS 3.1.0 module (Certs `#5298` / `#5314`).
- Persistent Unix domain socket worker mode (`serve-unix --socket <PATH>`) for low-latency backend bridging.

### Security
- Enforced fail-closed rejection of classical-only `v1` downgrade payloads (`PQC_DOWNGRADE_REJECTED`).
- Enforced strict fixed byte-length validation, degenerate all-zero shared-secret rejection, and `ZeroizeOnDrop` on all secret material.
- Zero known vulnerabilities at release; automated CI enforces `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, and RustSec vulnerability auditing.
