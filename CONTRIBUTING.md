# Contributing to `auracube-pqc`

Thank you for contributing to `auracube-pqc`. This library secures production post-quantum envelopes and signatures across AuraCube Suite, so every change must meet strict correctness, security, and licensing standards.

## Development Setup

1. Install Rust `1.85+` via [rustup](https://rustup.rs/).
2. Clone the repository and run the full test and lint suite:

```bash
git clone https://github.com/AuraCube/auracube-pqc.git
cd auracube-pqc
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Mandatory Requirements for Pull Requests

1. **Tests required:** Every new feature or bug fix MUST include deterministic unit tests (including negative tamper, truncation, or downgrade-rejection cases where applicable).
2. **Zero warnings:** Pull requests must pass `cargo clippy --all-targets -- -D warnings` and `cargo test --locked` with zero compiler or linter warnings.
3. **Zero unsafe code:** `#![forbid(unsafe_code)]` is enforced across the crate.
4. **Permissive licenses only:** Only `MIT`, `Apache-2.0`, `ISC`, or `BSD` dependencies are permitted. Copyleft dependencies (`GPL`, `LGPL`, `AGPL`, `SSPL`, `BUSL`) are rejected.
5. **Wire-format parity:** Changes affecting envelope fields, KDF domain separation, or signature transcripts must preserve byte-for-byte interoperability and update `docs/WIRE-FORMAT.md` alongside cross-language test vectors.
6. **Clean commits:** Keep commit messages clear and scoped to the technical change. Never commit keys, secrets, or credentials.

## Reporting Bugs

- For non-security bugs, open a GitHub Issue using the Bug Report template with Rust version (`rustc --version`), OS, and minimal reproduction steps.
- Maintainers target bug triage responses within 5 business days.
- For security issues, follow [SECURITY.md](SECURITY.md) privately.

## Code of Conduct

All contributors and maintainers are expected to communicate respectfully, constructively, and professionally in issues, pull requests, and security advisories.

## Licensing of Contributions

By submitting a pull request, you agree that your contributions are licensed under the [Apache License, Version 2.0](LICENSE).
