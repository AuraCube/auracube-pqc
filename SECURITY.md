# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `5.8.x` | Yes |
| `< 5.8.0` | No — upgrade to `5.8.x` |

## Reporting a Vulnerability

**Do not open a public GitHub issue for suspected security vulnerabilities.**

Please report vulnerabilities privately through either of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security -> Advisories -> Report a vulnerability** workflow on this repository.
2. **Direct Security Contact:** Email `security@auracube.tech` (canonical RFC 9116 policy at <https://auracube.tech/.well-known/security.txt>).

Please include:
- A concise description of the issue and affected function or wire format field.
- Minimal reproduction steps, test vector, or proof of concept.
- Potential security impact (e.g., signature forgery, downgrade bypass, memory exposure, denial of service).

## Response & Remediation SLAs

- **Initial acknowledgement:** Within **24 hours** (maximum 14 days per OpenSSF baseline).
- **Triage & severity assessment:** Within **5 business days**.
- **Target remediation timelines:**
  - Critical: <= 24 hours
  - High: <= 7 days
  - Medium: <= 30 days
  - Low: <= 60 days

## Security Guarantees & Design Boundaries

- Crate-wide `#![forbid(unsafe_code)]`.
- Power-on Cryptographic Algorithm Self-Tests (CAST) and per-keygen Pairwise Consistency Tests (PCT) fail closed before serving cryptographic calls.
- Secret keys and derived symmetric keys are wrapped with `ZeroizeOnDrop`.
- No proprietary cryptographic algorithms; all primitives follow NIST FIPS 203, FIPS 204, FIPS 205, RFC 7748, and RFC 8032.
- All security fixes are explicitly documented in `CHANGELOG.md` and GitHub Releases with advisory references.
