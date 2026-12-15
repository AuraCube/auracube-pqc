# `auracube-pqc` Canonical Wire Format Specification (`v5.8.0` / Version 5.8)

This document specifies the exact byte layouts, domain-separation labels, key derivation inputs, and fail-closed verification rules enforced identically by `auracube-pqc` (Rust) and AuraCube's TypeScript `@noble/post-quantum` Web Worker pool.

## 1. Canonical Algorithm Identifiers

| Constant | Value | Standards |
| :--- | :--- | :--- |
| `PQC_ALG_ID` | `X25519+ML-KEM-768+HKDF-SHA384+AES-256-GCM` | NIST FIPS 203, RFC 7748, NIST SP 800-56Cr2, NIST SP 800-38D |
| `PQC_SIG_ID` | `Ed25519+ML-DSA-65` | NIST FIPS 204, RFC 8032 |
| `PQC_ARCHIVE_ALG_ID` | `SLH-DSA-SHA2-128s` | NIST FIPS 205 |

Any envelope or signature payload requesting legacy classical-only `v1` algorithms is rejected fail-closed with `PQC_DOWNGRADE_REJECTED`.

## 2. Exact Wire Byte Lengths

| Artifact | Byte Length |
| :--- | :---: |
| `X25519` public key / secret key | `32` |
| `Ed25519` public key / secret key | `32` |
| `Ed25519` signature | `64` |
| `ML-KEM-768` encapsulation key (`ek`) | `1184` |
| `ML-KEM-768` decapsulation key (`dk`) | `2400` |
| `ML-KEM-768` ciphertext (`ct`) | `1088` |
| `ML-DSA-65` public key (`pk`) | `1952` |
| `ML-DSA-65` secret key (`sk`) | `4032` |
| `ML-DSA-65` signature (`sig`) | `3309` |
| `SLH-DSA-SHA2-128s` public key | `32` |
| `SLH-DSA-SHA2-128s` secret key | `64` |
| `SLH-DSA-SHA2-128s` signature | `7856` |
| `AES-256-GCM` IV / authentication tag | `12` / `16` |

## 3. Transcript-Bound Hybrid KEM Combiner (NIST FIPS 203)

1. Generate ephemeral `X25519` keypair `(eph_sk, eph_pk)` and compute `ss_x25519 = X25519(eph_sk, recipient_x25519_pk)`. Reject all-zero shared secrets.
2. Execute `ML-KEM-768.Encaps(recipient_mlkem_ek) -> (ss_mlkem768, ct_mlkem768)`. Reject all-zero shared secrets.
3. Concatenate transcript-bound IKM:
   `IKM = ss_x25519 (32B) || ss_mlkem768 (32B) || eph_x25519_pk (32B) || recipient_x25519_pk (32B) || ct_mlkem768 (1088B)` (total `1216` bytes).
4. Derive 32-byte `AES-256-GCM` CEK via `HKDF-SHA384`:
   - `salt`: 48 zero bytes (`[0u8; 48]`)
   - `info`: ASCII `"auracube-v5-hybrid-kem-hkdf-sha384"`
5. Encrypt plaintext using `AES-256-GCM` with fresh 96-bit CSPRNG IV and explicit AAD binding (`auracube:v5:<orgId>:<resourceId>:v<version>`).
6. Zeroize all intermediate secret buffers on drop.

## 4. Fail-Closed Dual Hybrid Signatures (NIST FIPS 204)

1. Default domain separation context: `"auracube-v5-pqc"` (overridable by caller context up to 255 bytes per FIPS 204).
2. `Ed25519` input is domain-prefixed with the context bytes before signing/verifying.
3. `ML-DSA-65` receives the exact same context bytes as its FIPS 204 `ctx` parameter.
4. Verification checks exact public-key and signature byte lengths first, then requires BOTH `Ed25519` AND `ML-DSA-65` to verify cleanly.

## 5. Archival Signatures (NIST FIPS 205)

- Algorithm: `SLH-DSA-SHA2-128s` (`DEFAULT_ARCHIVE_SLH_CONTEXT = "auracube-v5-archive"`).
- Used for long-horizon Merkle audit roots, legal holds, and ACVP power-on self-test transcripts.

## 6. Power-On Self-Tests (CAST) & Pairwise Consistency Tests (PCT)

- Every cryptographic operation verifies the module's one-time power-on `CAST` (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128s`, `X25519`, `Ed25519`, `HKDF-SHA384`, `AES-256-GCM`).
- Every key generation runs an immediate `PCT` before returning key material.
