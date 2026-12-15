#![forbid(unsafe_code)]

//! Pure-Rust AuraCube Suite v5.8.0 (Version 5.8) Post-Quantum Cryptography Core (`auracube-pqc`).
//!
//! Enforces 100% byte-for-byte wire interoperability with the TypeScript Web Worker
//! (`@noble/post-quantum` + WebCrypto `HKDF-SHA384` + `AES-256-GCM`):
//! - NIST FIPS 203 Transcript-Bound Hybrid KEM: `X25519+ML-KEM-768+HKDF-SHA384+AES-256-GCM`
//! - NIST FIPS 204 Fail-Closed Dual Hybrid Signatures: `Ed25519+ML-DSA-65`
//! - NIST FIPS 205 Stateless Hash-Based Archival Anchor: `SLH-DSA-SHA2-128s`
//!
//! Strictly permissive MIT/Apache-2.0 dependencies, `#![forbid(unsafe_code)]`,
//! and `ZeroizeOnDrop` on all secret key material and derived symmetric keys.

#[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
use aes_gcm::aead::{Aead, KeyInit, Payload};
#[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
use aes_gcm::{Aes256Gcm, Key as Aes256Key, Nonce as AesGcmNonce};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier,
};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{
    KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier,
};
#[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
#[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
use sha2::Sha384;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod selftest;

pub const CRATE_VERSION: &str = concat!("auracube-pqc/", env!("CARGO_PKG_VERSION"));
pub const PQC_RELEASE_VERSION: &str = "5.8.0";
pub const PQC_RELEASE_LABEL: &str = "Version 5.8";
pub const PQC_SCHEMA_VERSION_V5: &str = "5.0";
pub const PQC_BUILD_PROVENANCE_STAMP: &str =
    "NIST FIPS 204 ML-DSA-65 | AuraCube Suite Version 5.8 (5.8.0)";
pub const BINARY_COPYRIGHT: &str =
    "Copyright (c) 2026 AuraCube Information Technology Services L.L.C. Licensed under the Apache License, Version 2.0.";

/// Exact algorithm identifiers locked across Rust and TypeScript Web Workers.
pub const PQC_ALG_ID: &str = "X25519+ML-KEM-768+HKDF-SHA384+AES-256-GCM";
pub const PQC_SIG_ID: &str = "Ed25519+ML-DSA-65";
pub const PQC_ARCHIVE_ALG_ID: &str = "SLH-DSA-SHA2-128s";
pub const ERROR_PQC_DOWNGRADE_REJECTED: &str = "PQC_DOWNGRADE_REJECTED";

/// Exact wire byte lengths locked across Rust and TypeScript `pqc-protocol.ts`.
pub const X25519_PK_LEN: usize = 32;
pub const X25519_SK_LEN: usize = 32;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLKEM768_PK_LEN: usize = ml_kem_768::EK_LEN; // 1184
pub const MLKEM768_SK_LEN: usize = ml_kem_768::DK_LEN; // 2400
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1952
pub const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN; // 4032
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309
pub const SLHDSA128S_PK_LEN: usize = slh_dsa_sha2_128s::PK_LEN; // 32
pub const SLHDSA128S_SK_LEN: usize = slh_dsa_sha2_128s::SK_LEN; // 64
pub const SLHDSA128S_SIG_LEN: usize = slh_dsa_sha2_128s::SIG_LEN; // 7856
pub const AES_GCM_IV_LEN: usize = 12;
pub const AES_GCM_TAG_LEN: usize = 16;

/// Transcript-bound Hybrid KEM HKDF-SHA384 parameters (byte-for-byte parity with TS WebCrypto).
pub const HYBRID_KEM_HKDF_SALT: [u8; 48] = [0u8; 48];
pub const HYBRID_KEM_HKDF_INFO: &[u8] = b"auracube-v5-hybrid-kem-hkdf-sha384";

/// Default domain separation contexts for FIPS 204 and FIPS 205 signatures.
pub const DEFAULT_HYBRID_SIG_CONTEXT: &[u8] = b"auracube-v5-pqc";
pub const DEFAULT_ARCHIVE_SLH_CONTEXT: &[u8] = b"auracube-v5-archive";

#[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
type HmacSha384 = Hmac<Sha384>;

/// Secret key wrapper guaranteeing zeroization on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// Secret 32-byte key wrapper guaranteeing zeroization on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32([u8; 32]);

impl SecretKey32 {
    pub fn from_slice(slice: &[u8], label: &str) -> Result<Self, String> {
        let arr: [u8; 32] = slice
            .try_into()
            .map_err(|_| format!("{label} must be exactly 32 bytes (got {})", slice.len()))?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn sha384_hex(bytes: &[u8]) -> String {
    #[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
    {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes);
        hex::encode(digest.as_ref())
    }
    #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
    {
        let mut h = Sha384::new();
        h.update(bytes);
        hex::encode(h.finalize())
    }
}

pub fn fingerprint_short(bytes: &[u8]) -> String {
    sha256_hex(bytes)[..32].to_string()
}

/// Construct the canonical AuraCube v5 AAD string:
/// `auracube:v5:{org_id}:{resource_id}:v{version}`
pub fn format_hybrid_aad(org_id: &str, resource_id: &str, version: u64) -> String {
    format!("auracube:v5:{org_id}:{resource_id}:v{version}")
}

/// Exact RFC 5869 HKDF-SHA384 returning a `Zeroizing<Vec<u8>>` buffer.
pub fn hkdf_sha384(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if out_len == 0 || out_len > 255 * 48 {
        return Err("HKDF-SHA384 requested output length out of bounds".to_string());
    }
    let effective_salt = if salt.is_empty() {
        &HYBRID_KEM_HKDF_SALT[..]
    } else {
        salt
    };
    #[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
    {
        let hkdf_salt = aws_lc_rs::hkdf::Salt::new(aws_lc_rs::hkdf::HKDF_SHA384, effective_salt);
        let prk = hkdf_salt.extract(ikm);
        struct Len(usize);
        impl aws_lc_rs::hkdf::KeyType for Len {
            fn len(&self) -> usize {
                self.0
            }
        }
        let info_slices = [info];
        let okm_handle = prk
            .expand(&info_slices, Len(out_len))
            .map_err(|_| "aws-lc-rs HKDF-SHA384 expand failed".to_string())?;
        let mut okm = Zeroizing::new(vec![0u8; out_len]);
        okm_handle
            .fill(&mut okm)
            .map_err(|_| "aws-lc-rs HKDF-SHA384 fill failed".to_string())?;
        return Ok(okm);
    }
    #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
    {
        let mut extract_mac = <HmacSha384 as Mac>::new_from_slice(effective_salt)
            .map_err(|e| format!("HKDF-SHA384 extract init failed: {e}"))?;
        extract_mac.update(ikm);
        let mut prk_ga = extract_mac.finalize().into_bytes();
        let prk = Zeroizing::new(prk_ga.as_slice().to_vec());
        prk_ga.as_mut_slice().zeroize();

        let mut okm = Zeroizing::new(Vec::with_capacity(out_len));
        let mut prev = Zeroizing::new(Vec::<u8>::new());
        let mut counter: u8 = 1;
        while okm.len() < out_len {
            let mut expand_mac = <HmacSha384 as Mac>::new_from_slice(&prk)
                .map_err(|e| format!("HKDF-SHA384 expand init failed: {e}"))?;
            expand_mac.update(&prev);
            expand_mac.update(info);
            expand_mac.update(&[counter]);
            let mut block_ga = expand_mac.finalize().into_bytes();
            prev.clear();
            prev.extend_from_slice(block_ga.as_slice());
            block_ga.as_mut_slice().zeroize();
            let take = (out_len - okm.len()).min(prev.len());
            okm.extend_from_slice(&prev[..take]);
            counter = counter.wrapping_add(1);
        }
        Ok(okm)
    }
}

// ============================================================================
// 1. Transcript-Bound Hybrid KEM: X25519 + ML-KEM-768 + HKDF-SHA384 + AES-256-GCM
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKemKeypair {
    pub alg: String,
    pub schema_version: String,
    pub release_version: String,
    pub nist_standard: String,
    pub x25519_pk_b64: String,
    pub x25519_sk_b64: String,
    pub x25519_pk_hex: String,
    pub x25519_sk_hex: String,
    pub ml_kem_768_pk_b64: String,
    pub ml_kem_768_sk_b64: String,
    pub ml_kem_768_pk_hex: String,
    pub ml_kem_768_sk_hex: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSealedEnvelope {
    pub alg: String,
    pub schema_version: String,
    pub release_version: String,
    pub nist_standard: String,
    pub epk_x25519_b64: String,
    pub epk_x25519_hex: String,
    pub ct_mlkem768_b64: String,
    pub ct_mlkem768_hex: String,
    pub iv_b64: String,
    pub iv_hex: String,
    /// `ciphertext || 16-byte GCM tag` (identical to WebCrypto `AES-GCM` output).
    pub ciphertext_b64: String,
    pub ciphertext_hex: String,
    pub aad_b64: String,
}

/// Deterministically derive an `X25519 + ML-KEM-768` recipient keypair from a 32-byte seed:
/// - `x25519_sk = SHA-256("auracube-pqc-v5-x25519-seed:" || seed)`
/// - `d = SHA-256("auracube-pqc-v5-mlkem768-d:" || seed)`
/// - `z = SHA-256("auracube-pqc-v5-mlkem768-z:" || seed)`
/// - `(ek, dk) = ML-KEM-768::keygen_from_seed(d, z)`
pub fn hybrid_kem_keygen_from_seed(seed: &[u8; 32]) -> Result<HybridKemKeypair, String> {
    selftest::ensure_power_on_selftest()?;
    let mut hx = Sha256::new();
    hx.update(b"auracube-pqc-v5-x25519-seed:");
    hx.update(seed);
    let x_sk_raw: Zeroizing<[u8; X25519_SK_LEN]> = Zeroizing::new(hx.finalize().into());
    let x_sk = X25519StaticSecret::from(*x_sk_raw);
    let x_pk = X25519PublicKey::from(&x_sk);
    let x_pk_bytes = x_pk.to_bytes();
    let x_sk_bytes = Zeroizing::new(x_sk.to_bytes());

    let mut hd = Sha256::new();
    hd.update(b"auracube-pqc-v5-mlkem768-d:");
    hd.update(seed);
    let d: Zeroizing<[u8; 32]> = Zeroizing::new(hd.finalize().into());

    let mut hz = Sha256::new();
    hz.update(b"auracube-pqc-v5-mlkem768-z:");
    hz.update(seed);
    let z: Zeroizing<[u8; 32]> = Zeroizing::new(hz.finalize().into());

    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
    let ek_bytes = ek.into_bytes();
    let dk_bytes = Zeroizing::new(dk.into_bytes());
    selftest::pct_hybrid_kem(&x_pk_bytes, &x_sk_bytes, &ek_bytes, &dk_bytes)?;

    let mut fp_input = Vec::with_capacity(X25519_PK_LEN + MLKEM768_PK_LEN);
    fp_input.extend_from_slice(&x_pk_bytes);
    fp_input.extend_from_slice(&ek_bytes);

    Ok(HybridKemKeypair {
        alg: PQC_ALG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 203".to_string(),
        x25519_pk_b64: BASE64_STANDARD.encode(x_pk_bytes),
        x25519_sk_b64: BASE64_STANDARD.encode(x_sk_bytes.as_slice()),
        x25519_pk_hex: hex::encode(x_pk_bytes),
        x25519_sk_hex: hex::encode(x_sk_bytes.as_slice()),
        ml_kem_768_pk_b64: BASE64_STANDARD.encode(ek_bytes),
        ml_kem_768_sk_b64: BASE64_STANDARD.encode(dk_bytes.as_slice()),
        ml_kem_768_pk_hex: hex::encode(ek_bytes),
        ml_kem_768_sk_hex: hex::encode(dk_bytes.as_slice()),
        fingerprint: fingerprint_short(&fp_input),
    })
}

/// Generate a fresh `X25519 + ML-KEM-768` recipient keypair using OS CSPRNG.
pub fn hybrid_kem_keygen() -> Result<HybridKemKeypair, String> {
    selftest::ensure_power_on_selftest()?;
    let mut x_sk_raw = Zeroizing::new([0u8; X25519_SK_LEN]);
    getrandom::getrandom(&mut *x_sk_raw)
        .map_err(|e| format!("OS randomness failure generating X25519 secret: {e}"))?;
    let x_sk = X25519StaticSecret::from(*x_sk_raw);
    let x_pk = X25519PublicKey::from(&x_sk);
    let x_pk_bytes = x_pk.to_bytes();
    let x_sk_bytes = Zeroizing::new(x_sk.to_bytes());

    let (ek, dk) = ml_kem_768::KG::try_keygen()
        .map_err(|e| format!("ML-KEM-768 keygen failed: {e}"))?;
    let ek_bytes = ek.into_bytes();
    let dk_bytes = Zeroizing::new(dk.into_bytes());
    selftest::pct_hybrid_kem(&x_pk_bytes, &x_sk_bytes, &ek_bytes, &dk_bytes)?;

    let mut fp_input = Vec::with_capacity(X25519_PK_LEN + MLKEM768_PK_LEN);
    fp_input.extend_from_slice(&x_pk_bytes);
    fp_input.extend_from_slice(&ek_bytes);

    Ok(HybridKemKeypair {
        alg: PQC_ALG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 203".to_string(),
        x25519_pk_b64: BASE64_STANDARD.encode(x_pk_bytes),
        x25519_sk_b64: BASE64_STANDARD.encode(x_sk_bytes.as_slice()),
        x25519_pk_hex: hex::encode(x_pk_bytes),
        x25519_sk_hex: hex::encode(x_sk_bytes.as_slice()),
        ml_kem_768_pk_b64: BASE64_STANDARD.encode(ek_bytes),
        ml_kem_768_sk_b64: BASE64_STANDARD.encode(dk_bytes.as_slice()),
        ml_kem_768_pk_hex: hex::encode(ek_bytes),
        ml_kem_768_sk_hex: hex::encode(dk_bytes.as_slice()),
        fingerprint: fingerprint_short(&fp_input),
    })
}

/// Derive the transcript-bound 32-byte AES-256-GCM key matching `pqc-crypto.worker.ts` byte-for-byte:
/// `IKM = ss_x25519 (32B) || ss_mlkem768 (32B) || epk_x25519 (32B) || pk_x25519 (32B) || ct_mlkem768 (1088B)`
/// `HKDF-SHA384(salt = [0u8; 48], ikm = IKM, info = "auracube-v5-hybrid-kem-hkdf-sha384", len = 32)`
fn derive_transcript_bound_aes256_key(
    ss_x25519: &[u8; 32],
    ss_mlkem768: &[u8; 32],
    epk_x25519: &[u8; 32],
    pk_x25519: &[u8; 32],
    ct_mlkem768: &[u8; MLKEM768_CT_LEN],
) -> Result<Zeroizing<[u8; 32]>, String> {
    if ss_x25519.iter().all(|&b| b == 0) {
        return Err("X25519 yielded degenerate all-zero shared secret".to_string());
    }
    if ss_mlkem768.iter().all(|&b| b == 0) {
        return Err("ML-KEM-768 yielded degenerate all-zero shared secret".to_string());
    }

    let mut ikm = Zeroizing::new(Vec::with_capacity(
        32 + 32 + 32 + 32 + MLKEM768_CT_LEN,
    ));
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(ss_mlkem768);
    ikm.extend_from_slice(epk_x25519);
    ikm.extend_from_slice(pk_x25519);
    ikm.extend_from_slice(ct_mlkem768);

    let okm = hkdf_sha384(&HYBRID_KEM_HKDF_SALT, &ikm, HYBRID_KEM_HKDF_INFO, 32)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    Ok(key)
}

/// Seal `plaintext` using transcript-bound `X25519+ML-KEM-768+HKDF-SHA384+AES-256-GCM`.
pub fn hybrid_seal(
    recipient_x25519_pk: &[u8],
    recipient_mlkem768_pk: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HybridSealedEnvelope, String> {
    selftest::ensure_power_on_selftest()?;
    let peer_x_arr: [u8; X25519_PK_LEN] = recipient_x25519_pk.try_into().map_err(|_| {
        format!(
            "X25519 public key must be exactly {X25519_PK_LEN} bytes (got {})",
            recipient_x25519_pk.len()
        )
    })?;
    let peer_x_pk = X25519PublicKey::from(peer_x_arr);

    let ek_arr: [u8; MLKEM768_PK_LEN] = recipient_mlkem768_pk.try_into().map_err(|_| {
        format!(
            "ML-KEM-768 public key must be exactly {MLKEM768_PK_LEN} bytes (got {})",
            recipient_mlkem768_pk.len()
        )
    })?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| format!("invalid ML-KEM-768 public key: {e}"))?;

    // Ephemeral X25519 keypair + ECDH
    let mut eph_raw = Zeroizing::new([0u8; X25519_SK_LEN]);
    getrandom::getrandom(&mut *eph_raw)
        .map_err(|e| format!("OS randomness failure generating ephemeral X25519 key: {e}"))?;
    let eph_sk = X25519StaticSecret::from(*eph_raw);
    let eph_pk_bytes = X25519PublicKey::from(&eph_sk).to_bytes();
    let ss_x25519 = Zeroizing::new(eph_sk.diffie_hellman(&peer_x_pk).to_bytes());

    // FIPS 203 ML-KEM-768 encapsulation
    let (pq_ss, pq_ct) = ek
        .try_encaps()
        .map_err(|e| format!("ML-KEM-768 encapsulation failed: {e}"))?;
    let ss_mlkem = Zeroizing::new(pq_ss.into_bytes());
    let ct_mlkem = pq_ct.into_bytes();

    // Transcript-bound HKDF-SHA384 -> 256-bit AES-GCM key
    let aes_key_bytes = derive_transcript_bound_aes256_key(
        &ss_x25519,
        &ss_mlkem,
        &eph_pk_bytes,
        &peer_x_arr,
        &ct_mlkem,
    )?;

    let mut iv = [0u8; AES_GCM_IV_LEN];
    getrandom::getrandom(&mut iv)
        .map_err(|e| format!("OS randomness failure generating AES-GCM IV: {e}"))?;

    let ciphertext_and_tag = {
        #[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
        {
            let unbound = aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_256_GCM, &*aes_key_bytes)
                .map_err(|_| "aws-lc-rs AES-256-GCM key init failed".to_string())?;
            let key = aws_lc_rs::aead::LessSafeKey::new(unbound);
            let nonce = aws_lc_rs::aead::Nonce::assume_unique_for_key(iv);
            let mut in_out = plaintext.to_vec();
            key.seal_in_place_append_tag(nonce, aws_lc_rs::aead::Aad::from(aad), &mut in_out)
                .map_err(|_| "aws-lc-rs AES-256-GCM encryption failed".to_string())?;
            in_out
        }
        #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
        {
            let cipher = Aes256Gcm::new(Aes256Key::<Aes256Gcm>::from_slice(&*aes_key_bytes));
            let nonce = AesGcmNonce::from_slice(&iv);
            cipher
                .encrypt(nonce, Payload { msg: plaintext, aad })
                .map_err(|_| "AES-256-GCM encryption failed".to_string())?
        }
    };

    Ok(HybridSealedEnvelope {
        alg: PQC_ALG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 203".to_string(),
        epk_x25519_b64: BASE64_STANDARD.encode(eph_pk_bytes),
        epk_x25519_hex: hex::encode(eph_pk_bytes),
        ct_mlkem768_b64: BASE64_STANDARD.encode(ct_mlkem),
        ct_mlkem768_hex: hex::encode(ct_mlkem),
        iv_b64: BASE64_STANDARD.encode(iv),
        iv_hex: hex::encode(iv),
        ciphertext_b64: BASE64_STANDARD.encode(&ciphertext_and_tag),
        ciphertext_hex: hex::encode(&ciphertext_and_tag),
        aad_b64: BASE64_STANDARD.encode(aad),
    })
}

/// Open a transcript-bound `X25519+ML-KEM-768+HKDF-SHA384+AES-256-GCM` sealed envelope.
/// Fails closed on any length error, degenerate shared secret, AAD mismatch, or 1-bit tamper.
pub fn hybrid_open(
    recipient_x25519_sk: &[u8],
    recipient_mlkem768_sk: &[u8],
    epk_x25519: &[u8],
    ct_mlkem768: &[u8],
    iv: &[u8],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    selftest::ensure_power_on_selftest()?;
    let x_sk_wrapped = SecretKey32::from_slice(recipient_x25519_sk, "X25519 secret key")?;
    let x_sk = X25519StaticSecret::from(*x_sk_wrapped.as_bytes());
    let pk_x25519 = X25519PublicKey::from(&x_sk).to_bytes();

    let epk_arr: [u8; X25519_PK_LEN] = epk_x25519.try_into().map_err(|_| {
        format!(
            "epk_x25519 must be exactly {X25519_PK_LEN} bytes (got {})",
            epk_x25519.len()
        )
    })?;
    let epk_pub = X25519PublicKey::from(epk_arr);

    let dk_arr: [u8; MLKEM768_SK_LEN] = recipient_mlkem768_sk.try_into().map_err(|_| {
        format!(
            "ML-KEM-768 secret key must be exactly {MLKEM768_SK_LEN} bytes (got {})",
            recipient_mlkem768_sk.len()
        )
    })?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| format!("invalid ML-KEM-768 secret key: {e}"))?;

    let ct_arr: [u8; MLKEM768_CT_LEN] = ct_mlkem768.try_into().map_err(|_| {
        format!(
            "ML-KEM-768 ciphertext must be exactly {MLKEM768_CT_LEN} bytes (got {})",
            ct_mlkem768.len()
        )
    })?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| format!("invalid ML-KEM-768 ciphertext: {e}"))?;

    let iv_arr: [u8; AES_GCM_IV_LEN] = iv.try_into().map_err(|_| {
        format!(
            "AES-GCM IV must be exactly {AES_GCM_IV_LEN} bytes (got {})",
            iv.len()
        )
    })?;
    if ciphertext_and_tag.len() < AES_GCM_TAG_LEN {
        return Err("AES-GCM ciphertext shorter than 16-byte authentication tag".to_string());
    }

    let ss_x25519 = Zeroizing::new(x_sk.diffie_hellman(&epk_pub).to_bytes());
    let ss_mlkem = Zeroizing::new(
        dk.try_decaps(&ct)
            .map_err(|e| format!("ML-KEM-768 decapsulation failed: {e}"))?
            .into_bytes(),
    );

    let aes_key_bytes = derive_transcript_bound_aes256_key(
        &ss_x25519,
        &ss_mlkem,
        &epk_arr,
        &pk_x25519,
        &ct_arr,
    )?;

    let plaintext = {
        #[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
        {
            let unbound = aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_256_GCM, &*aes_key_bytes)
                .map_err(|_| "aws-lc-rs AES-256-GCM key init failed".to_string())?;
            let key = aws_lc_rs::aead::LessSafeKey::new(unbound);
            let nonce = aws_lc_rs::aead::Nonce::assume_unique_for_key(iv_arr);
            let mut in_out = ciphertext_and_tag.to_vec();
            let plain_slice = key
                .open_in_place(nonce, aws_lc_rs::aead::Aad::from(aad), &mut in_out)
                .map_err(|_| "AES-256-GCM authentication failed (tampered ciphertext, transcript, or AAD)".to_string())?;
            plain_slice.to_vec()
        }
        #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
        {
            let cipher = Aes256Gcm::new(Aes256Key::<Aes256Gcm>::from_slice(&*aes_key_bytes));
            let nonce = AesGcmNonce::from_slice(&iv_arr);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext_and_tag,
                        aad,
                    },
                )
                .map_err(|_| "AES-256-GCM authentication failed (tampered ciphertext, transcript, or AAD)".to_string())?
        }
    };

    Ok(Zeroizing::new(plaintext))
}

// ============================================================================
// 2. Fail-Closed Dual Hybrid Signatures: Ed25519 + NIST FIPS 204 ML-DSA-65
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSignKeypair {
    pub alg: String,
    pub schema_version: String,
    pub release_version: String,
    pub nist_standard: String,
    pub ed25519_pk_b64: String,
    pub ed25519_sk_b64: String,
    pub ed25519_pk_hex: String,
    pub ed25519_sk_hex: String,
    pub ml_dsa_65_pk_b64: String,
    pub ml_dsa_65_sk_b64: String,
    pub ml_dsa_65_pk_hex: String,
    pub ml_dsa_65_sk_hex: String,
    pub ed25519_fingerprint: String,
    pub ml_dsa_65_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridDualSignature {
    pub alg: String,
    pub schema_version: String,
    pub release_version: String,
    pub nist_standard: String,
    pub context_b64: String,
    pub ed25519_pk_b64: String,
    pub ed25519_pk_hex: String,
    pub ml_dsa_65_pk_b64: String,
    pub ml_dsa_65_pk_hex: String,
    pub ed25519_sig_b64: String,
    pub ed25519_sig_hex: String,
    pub ml_dsa_65_sig_b64: String,
    pub ml_dsa_65_sig_hex: String,
    pub payload_sha384: String,
    pub payload_sha256: String,
}

pub fn hybrid_sign_keygen() -> Result<HybridSignKeypair, String> {
    selftest::ensure_power_on_selftest()?;
    let mut ed_seed = Zeroizing::new([0u8; ED25519_SK_LEN]);
    getrandom::getrandom(&mut *ed_seed)
        .map_err(|e| format!("OS randomness failure generating Ed25519 seed: {e}"))?;
    let ed_sk = SigningKey::from_bytes(&ed_seed);
    let ed_pk_bytes = ed_sk.verifying_key().to_bytes();
    let ed_sk_bytes = Zeroizing::new(ed_sk.to_bytes());

    let (ml_pk, ml_sk) = ml_dsa_65::KG::try_keygen()
        .map_err(|e| format!("ML-DSA-65 keygen failed: {e}"))?;
    let ml_pk_bytes = ml_pk.into_bytes();
    let ml_sk_bytes = Zeroizing::new(ml_sk.into_bytes());
    selftest::pct_hybrid_sign(&ed_pk_bytes, &ed_sk_bytes, &ml_pk_bytes, &ml_sk_bytes)?;

    Ok(HybridSignKeypair {
        alg: PQC_SIG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 204".to_string(),
        ed25519_pk_b64: BASE64_STANDARD.encode(ed_pk_bytes),
        ed25519_sk_b64: BASE64_STANDARD.encode(ed_sk_bytes.as_slice()),
        ed25519_pk_hex: hex::encode(ed_pk_bytes),
        ed25519_sk_hex: hex::encode(ed_sk_bytes.as_slice()),
        ml_dsa_65_pk_b64: BASE64_STANDARD.encode(ml_pk_bytes),
        ml_dsa_65_sk_b64: BASE64_STANDARD.encode(ml_sk_bytes.as_slice()),
        ml_dsa_65_pk_hex: hex::encode(ml_pk_bytes),
        ml_dsa_65_sk_hex: hex::encode(ml_sk_bytes.as_slice()),
        ed25519_fingerprint: fingerprint_short(&ed_pk_bytes),
        ml_dsa_65_fingerprint: fingerprint_short(&ml_pk_bytes),
    })
}

pub fn hybrid_sign_keygen_from_seed(
    ed25519_seed: &[u8; 32],
    ml_dsa_seed: &[u8; 32],
) -> Result<HybridSignKeypair, String> {
    selftest::ensure_power_on_selftest()?;
    let ed_sk = SigningKey::from_bytes(ed25519_seed);
    let ed_pk_bytes = ed_sk.verifying_key().to_bytes();
    let ed_sk_bytes = Zeroizing::new(ed_sk.to_bytes());

    let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(ml_dsa_seed);
    let ml_pk_bytes = ml_pk.into_bytes();
    let ml_sk_bytes = Zeroizing::new(ml_sk.into_bytes());
    selftest::pct_hybrid_sign(&ed_pk_bytes, &ed_sk_bytes, &ml_pk_bytes, &ml_sk_bytes)?;

    Ok(HybridSignKeypair {
        alg: PQC_SIG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 204".to_string(),
        ed25519_pk_b64: BASE64_STANDARD.encode(ed_pk_bytes),
        ed25519_sk_b64: BASE64_STANDARD.encode(ed_sk_bytes.as_slice()),
        ed25519_pk_hex: hex::encode(ed_pk_bytes),
        ed25519_sk_hex: hex::encode(ed_sk_bytes.as_slice()),
        ml_dsa_65_pk_b64: BASE64_STANDARD.encode(ml_pk_bytes),
        ml_dsa_65_sk_b64: BASE64_STANDARD.encode(ml_sk_bytes.as_slice()),
        ml_dsa_65_pk_hex: hex::encode(ml_pk_bytes),
        ml_dsa_65_sk_hex: hex::encode(ml_sk_bytes.as_slice()),
        ed25519_fingerprint: fingerprint_short(&ed_pk_bytes),
        ml_dsa_65_fingerprint: fingerprint_short(&ml_pk_bytes),
    })
}

/// Dual-sign `message` with BOTH `Ed25519(domain_context || message)` AND FIPS 204
/// `ML-DSA-65(message, ctx = domain_context)` — 100% byte-for-byte parity with TS Worker.
pub fn hybrid_sign_v5(
    ed25519_sk: &[u8],
    ml_dsa_65_sk: &[u8],
    message: &[u8],
    domain_context: &[u8],
) -> Result<HybridDualSignature, String> {
    selftest::ensure_power_on_selftest()?;
    if domain_context.len() > 255 {
        return Err("FIPS 204 domain context must be <= 255 bytes".to_string());
    }
    let ed_wrapped = SecretKey32::from_slice(ed25519_sk, "Ed25519 secret key")?;
    let ed_sk = SigningKey::from_bytes(ed_wrapped.as_bytes());
    let ed_pk_bytes = ed_sk.verifying_key().to_bytes();

    // Ed25519 prefixes message with domain_context bytes verbatim.
    let mut ed_msg = Vec::with_capacity(domain_context.len() + message.len());
    ed_msg.extend_from_slice(domain_context);
    ed_msg.extend_from_slice(message);
    let ed_sig = ed_sk.sign(&ed_msg).to_bytes();

    let ml_arr: [u8; MLDSA65_SK_LEN] = ml_dsa_65_sk.try_into().map_err(|_| {
        format!(
            "ML-DSA-65 secret key must be exactly {MLDSA65_SK_LEN} bytes (got {})",
            ml_dsa_65_sk.len()
        )
    })?;
    let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(ml_arr)
        .map_err(|e| format!("invalid ML-DSA-65 secret key: {e}"))?;
    let ml_pk_bytes = ml_sk.get_public_key().into_bytes();
    let ml_sig = ml_sk
        .try_sign(message, domain_context)
        .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;

    Ok(HybridDualSignature {
        alg: PQC_SIG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 204".to_string(),
        context_b64: BASE64_STANDARD.encode(domain_context),
        ed25519_pk_b64: BASE64_STANDARD.encode(ed_pk_bytes),
        ed25519_pk_hex: hex::encode(ed_pk_bytes),
        ml_dsa_65_pk_b64: BASE64_STANDARD.encode(ml_pk_bytes),
        ml_dsa_65_pk_hex: hex::encode(ml_pk_bytes),
        ed25519_sig_b64: BASE64_STANDARD.encode(ed_sig),
        ed25519_sig_hex: hex::encode(ed_sig),
        ml_dsa_65_sig_b64: BASE64_STANDARD.encode(ml_sig),
        ml_dsa_65_sig_hex: hex::encode(ml_sig),
        payload_sha384: sha384_hex(message),
        payload_sha256: sha256_hex(message),
    })
}

/// Fail-closed dual verification: checks exact byte lengths FIRST and returns `Ok(true)`
/// ONLY when BOTH `Ed25519(domain_context || message)` AND `ML-DSA-65(message, ctx = domain_context)` verify.
pub fn hybrid_verify_v5(
    ed25519_pk: &[u8],
    ml_dsa_65_pk: &[u8],
    message: &[u8],
    ed25519_sig: &[u8],
    ml_dsa_65_sig: &[u8],
    domain_context: &[u8],
) -> Result<bool, String> {
    selftest::ensure_power_on_selftest()?;
    if domain_context.len() > 255 {
        return Err("FIPS 204 domain context must be <= 255 bytes".to_string());
    }
    let ed_pk_arr: [u8; ED25519_PK_LEN] = ed25519_pk.try_into().map_err(|_| {
        format!(
            "Ed25519 public key must be exactly {ED25519_PK_LEN} bytes (got {})",
            ed25519_pk.len()
        )
    })?;
    let ed_sig_arr: [u8; ED25519_SIG_LEN] = ed25519_sig.try_into().map_err(|_| {
        format!(
            "Ed25519 signature must be exactly {ED25519_SIG_LEN} bytes (got {})",
            ed25519_sig.len()
        )
    })?;
    let ml_pk_arr: [u8; MLDSA65_PK_LEN] = ml_dsa_65_pk.try_into().map_err(|_| {
        format!(
            "ML-DSA-65 public key must be exactly {MLDSA65_PK_LEN} bytes (got {})",
            ml_dsa_65_pk.len()
        )
    })?;
    let ml_sig_arr: [u8; MLDSA65_SIG_LEN] = ml_dsa_65_sig.try_into().map_err(|_| {
        format!(
            "ML-DSA-65 signature must be exactly {MLDSA65_SIG_LEN} bytes (got {})",
            ml_dsa_65_sig.len()
        )
    })?;

    let ed_vk = VerifyingKey::from_bytes(&ed_pk_arr)
        .map_err(|_| "invalid Ed25519 public key".to_string())?;
    let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(ml_pk_arr)
        .map_err(|e| format!("invalid ML-DSA-65 public key: {e}"))?;

    let mut ed_msg = Vec::with_capacity(domain_context.len() + message.len());
    ed_msg.extend_from_slice(domain_context);
    ed_msg.extend_from_slice(message);
    let ed_ok = ed_vk
        .verify_strict(&ed_msg, &Ed25519Signature::from_bytes(&ed_sig_arr))
        .is_ok();
    let ml_ok = ml_pk.verify(message, &ml_sig_arr, domain_context);

    Ok(ed_ok && ml_ok)
}

// ============================================================================
// 3. Stateless Hash-Based Archival Anchor: NIST FIPS 205 SLH-DSA-SHA2-128s
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlhDsa128sKeypair {
    pub alg: String,
    pub schema_version: String,
    pub release_version: String,
    pub nist_standard: String,
    pub public_key_hex: String,
    pub secret_key_hex: String,
    pub public_key_b64: String,
    pub secret_key_b64: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlhDsa128sSignature {
    pub alg: String,
    pub schema_version: String,
    pub release_version: String,
    pub nist_standard: String,
    pub context_b64: String,
    pub public_key_hex: String,
    pub public_key_b64: String,
    pub signature_hex: String,
    pub signature_b64: String,
    pub payload_sha384: String,
    pub payload_sha256: String,
    pub fingerprint: String,
}

pub fn slh_dsa_128s_keygen() -> Result<SlhDsa128sKeypair, String> {
    selftest::ensure_power_on_selftest()?;
    let (pk, sk) = slh_dsa_sha2_128s::KG::try_keygen()
        .map_err(|e| format!("SLH-DSA-SHA2-128s keygen failed: {e}"))?;
    let pk_bytes = pk.into_bytes();
    let sk_bytes = Zeroizing::new(sk.into_bytes());
    Ok(SlhDsa128sKeypair {
        alg: PQC_ARCHIVE_ALG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 205".to_string(),
        public_key_hex: hex::encode(pk_bytes),
        secret_key_hex: hex::encode(sk_bytes.as_slice()),
        public_key_b64: BASE64_STANDARD.encode(pk_bytes),
        secret_key_b64: BASE64_STANDARD.encode(sk_bytes.as_slice()),
        fingerprint: fingerprint_short(&pk_bytes),
    })
}

pub fn slh_dsa_128s_keygen_from_seed(seed_bytes: &[u8]) -> Result<SlhDsa128sKeypair, String> {
    selftest::ensure_power_on_selftest()?;
    if seed_bytes.len() < 16 {
        return Err(
            "SLH-DSA-SHA2-128s seed must be at least 16 bytes (32 bytes or 48 bytes recommended)"
                .to_string(),
        );
    }
    let expanded: Zeroizing<[u8; 48]> = if seed_bytes.len() == 48 {
        let arr: [u8; 48] = seed_bytes
            .try_into()
            .map_err(|_| "failed to read 48-byte SLH-DSA seed".to_string())?;
        Zeroizing::new(arr)
    } else {
        let mut h = Sha384::new();
        h.update(b"noctshear-pqc-v5-slh-dsa-sha2-128s-seed:");
        h.update(seed_bytes);
        Zeroizing::new(h.finalize().into())
    };

    let mut sk_seed = Zeroizing::new([0u8; 16]);
    let mut sk_prf = Zeroizing::new([0u8; 16]);
    let mut pk_seed = Zeroizing::new([0u8; 16]);
    sk_seed.copy_from_slice(&expanded[0..16]);
    sk_prf.copy_from_slice(&expanded[16..32]);
    pk_seed.copy_from_slice(&expanded[32..48]);

    let (pk, sk) = slh_dsa_sha2_128s::KG::keygen_from_seed::<16>(&sk_seed, &sk_prf, &pk_seed);
    let pk_bytes = pk.into_bytes();
    let sk_bytes = Zeroizing::new(sk.into_bytes());
    Ok(SlhDsa128sKeypair {
        alg: PQC_ARCHIVE_ALG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 205".to_string(),
        public_key_hex: hex::encode(pk_bytes),
        secret_key_hex: hex::encode(sk_bytes.as_slice()),
        public_key_b64: BASE64_STANDARD.encode(pk_bytes),
        secret_key_b64: BASE64_STANDARD.encode(sk_bytes.as_slice()),
        fingerprint: fingerprint_short(&pk_bytes),
    })
}

pub fn slh_dsa_128s_sign(
    secret_key_bytes: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<SlhDsa128sSignature, String> {
    selftest::ensure_power_on_selftest()?;
    if context.len() > 255 {
        return Err("FIPS 205 SLH-DSA context must be <= 255 bytes".to_string());
    }
    let sk_arr: [u8; SLHDSA128S_SK_LEN] = secret_key_bytes.try_into().map_err(|_| {
        format!(
            "SLH-DSA-SHA2-128s private key must be exactly {SLHDSA128S_SK_LEN} bytes (got {})",
            secret_key_bytes.len()
        )
    })?;
    let sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| format!("invalid SLH-DSA-SHA2-128s private key: {e}"))?;
    let pk_bytes = sk.get_public_key().into_bytes();
    let sig_bytes = sk
        .try_sign(message, context, true)
        .map_err(|e| format!("SLH-DSA-SHA2-128s signing failed: {e}"))?;
    Ok(SlhDsa128sSignature {
        alg: PQC_ARCHIVE_ALG_ID.to_string(),
        schema_version: PQC_SCHEMA_VERSION_V5.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        nist_standard: "FIPS 205".to_string(),
        context_b64: BASE64_STANDARD.encode(context),
        public_key_hex: hex::encode(pk_bytes),
        public_key_b64: BASE64_STANDARD.encode(pk_bytes),
        signature_hex: hex::encode(sig_bytes),
        signature_b64: BASE64_STANDARD.encode(sig_bytes),
        payload_sha384: sha384_hex(message),
        payload_sha256: sha256_hex(message),
        fingerprint: fingerprint_short(&pk_bytes),
    })
}

pub fn slh_dsa_128s_verify(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
    context: &[u8],
) -> Result<bool, String> {
    selftest::ensure_power_on_selftest()?;
    if context.len() > 255 {
        return Err("FIPS 205 SLH-DSA context must be <= 255 bytes".to_string());
    }
    let pk_arr: [u8; SLHDSA128S_PK_LEN] = public_key_bytes.try_into().map_err(|_| {
        format!(
            "SLH-DSA-SHA2-128s public key must be exactly {SLHDSA128S_PK_LEN} bytes (got {})",
            public_key_bytes.len()
        )
    })?;
    let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| format!("invalid SLH-DSA-SHA2-128s public key: {e}"))?;
    let sig_arr: [u8; SLHDSA128S_SIG_LEN] = signature_bytes.try_into().map_err(|_| {
        format!(
            "SLH-DSA-SHA2-128s signature must be exactly {SLHDSA128S_SIG_LEN} bytes (got {})",
            signature_bytes.len()
        )
    })?;
    Ok(pk.verify(message, &sig_arr, context))
}

// ============================================================================
// 4. Shared Stdin/Stdout JSON CLI Dispatcher
// ============================================================================

fn decode_b64_or_hex(
    b64: Option<&str>,
    hex_str: Option<&str>,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(b) = b64.map(str::trim).filter(|s| !s.is_empty()) {
        return BASE64_STANDARD
            .decode(b)
            .map(Some)
            .map_err(|e| format!("invalid {label} base64: {e}"));
    }
    if let Some(h) = hex_str.map(str::trim).filter(|s| !s.is_empty()) {
        return hex::decode(h)
            .map(Some)
            .map_err(|e| format!("invalid {label} hex: {e}"));
    }
    Ok(None)
}

fn resolve_aad(
    org_id: Option<&str>,
    resource_id: Option<&str>,
    version: Option<u64>,
    aad_b64: Option<&str>,
    aad: Option<&str>,
) -> Result<Vec<u8>, String> {
    if let (Some(o), Some(r), Some(v)) = (org_id, resource_id, version) {
        return Ok(format_hybrid_aad(o, r, v).into_bytes());
    }
    if let Some(b64) = aad_b64.map(str::trim).filter(|s| !s.is_empty()) {
        return BASE64_STANDARD
            .decode(b64)
            .map_err(|e| format!("invalid aad_b64: {e}"));
    }
    if let Some(raw) = aad {
        return Ok(raw.as_bytes().to_vec());
    }
    Ok(Vec::new())
}

fn resolve_context(
    context: Option<&str>,
    context_b64: Option<&str>,
    default_ctx: &[u8],
) -> Result<Vec<u8>, String> {
    if let Some(b64) = context_b64 {
        return BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("invalid context_b64: {e}"));
    }
    if let Some(c) = context {
        return Ok(c.as_bytes().to_vec());
    }
    Ok(default_ctx.to_vec())
}

#[derive(Deserialize)]
struct CliHybridSealRequest {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, alias = "x25519_public_key_b64")]
    x25519_pk_b64: Option<String>,
    #[serde(default, alias = "x25519_public_key_hex")]
    x25519_pk_hex: Option<String>,
    #[serde(default, alias = "ml_kem_768_ek_b64", alias = "ml_kem_768_public_key_b64")]
    ml_kem_768_pk_b64: Option<String>,
    #[serde(default, alias = "ml_kem_768_ek_hex", alias = "ml_kem_768_public_key_hex")]
    ml_kem_768_pk_hex: Option<String>,
    plaintext_b64: String,
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    resource_id: Option<String>,
    #[serde(default)]
    version: Option<u64>,
    #[serde(default)]
    aad_b64: Option<String>,
    #[serde(default)]
    aad: Option<String>,
}

#[derive(Deserialize)]
struct CliHybridOpenRequest {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, alias = "x25519_secret_key_b64")]
    x25519_sk_b64: Option<String>,
    #[serde(default, alias = "x25519_secret_key_hex")]
    x25519_sk_hex: Option<String>,
    #[serde(default, alias = "ml_kem_768_dk_b64", alias = "ml_kem_768_secret_key_b64")]
    ml_kem_768_sk_b64: Option<String>,
    #[serde(default, alias = "ml_kem_768_dk_hex", alias = "ml_kem_768_secret_key_hex")]
    ml_kem_768_sk_hex: Option<String>,
    #[serde(default)]
    epk_x25519_b64: Option<String>,
    #[serde(default)]
    epk_x25519_hex: Option<String>,
    #[serde(default, alias = "ml_kem_768_ct_b64")]
    ct_mlkem768_b64: Option<String>,
    #[serde(default, alias = "ml_kem_768_ct_hex")]
    ct_mlkem768_hex: Option<String>,
    #[serde(default)]
    iv_b64: Option<String>,
    #[serde(default)]
    iv_hex: Option<String>,
    #[serde(default)]
    ciphertext_b64: Option<String>,
    #[serde(default)]
    ciphertext_hex: Option<String>,
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    resource_id: Option<String>,
    #[serde(default)]
    version: Option<u64>,
    #[serde(default)]
    aad_b64: Option<String>,
    #[serde(default)]
    aad: Option<String>,
}

#[derive(Deserialize, Default)]
struct CliSeededKeygenRequest {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    seed_hex: Option<String>,
}

#[derive(Deserialize)]
struct CliHybridSignRequest {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, alias = "ed25519_secret_key_b64")]
    ed25519_sk_b64: Option<String>,
    #[serde(default, alias = "ed25519_secret_key_hex")]
    ed25519_sk_hex: Option<String>,
    #[serde(default, alias = "ml_dsa_65_secret_key_b64")]
    ml_dsa_65_sk_b64: Option<String>,
    #[serde(default, alias = "ml_dsa_65_secret_key_hex")]
    ml_dsa_65_sk_hex: Option<String>,
    #[serde(alias = "payload_b64")]
    message_b64: String,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    context_b64: Option<String>,
}

#[derive(Deserialize)]
struct CliHybridVerifyRequest {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, alias = "ed25519_public_key_b64")]
    ed25519_pk_b64: Option<String>,
    #[serde(default, alias = "ed25519_public_key_hex")]
    ed25519_pk_hex: Option<String>,
    #[serde(default, alias = "ml_dsa_65_public_key_b64")]
    ml_dsa_65_pk_b64: Option<String>,
    #[serde(default, alias = "ml_dsa_65_public_key_hex")]
    ml_dsa_65_pk_hex: Option<String>,
    #[serde(default, alias = "ed25519_signature_b64")]
    ed25519_sig_b64: Option<String>,
    #[serde(default, alias = "ed25519_signature_hex")]
    ed25519_sig_hex: Option<String>,
    #[serde(default, alias = "ml_dsa_65_signature_b64")]
    ml_dsa_65_sig_b64: Option<String>,
    #[serde(default, alias = "ml_dsa_65_signature_hex")]
    ml_dsa_65_sig_hex: Option<String>,
    #[serde(alias = "payload_b64")]
    message_b64: String,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    context_b64: Option<String>,
}

#[derive(Deserialize)]
struct CliSignSlhRequest {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    seed_hex: Option<String>,
    #[serde(default, alias = "slh_dsa_secret_key_hex", alias = "sk_hex")]
    secret_key_hex: Option<String>,
    #[serde(default, alias = "slh_dsa_secret_key_b64", alias = "sk_b64")]
    secret_key_b64: Option<String>,
    #[serde(alias = "payload_b64")]
    message_b64: String,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    context_b64: Option<String>,
}

#[derive(Deserialize)]
struct CliVerifySlhRequest {
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, alias = "slh_dsa_public_key_hex", alias = "pk_hex")]
    public_key_hex: Option<String>,
    #[serde(default, alias = "slh_dsa_public_key_b64", alias = "pk_b64")]
    public_key_b64: Option<String>,
    #[serde(default, alias = "slh_dsa_signature_hex", alias = "sig_hex")]
    signature_hex: Option<String>,
    #[serde(default, alias = "slh_dsa_signature_b64", alias = "sig_b64")]
    signature_b64: Option<String>,
    #[serde(alias = "payload_b64")]
    message_b64: String,
    #[serde(default)]
    payload_sha384: Option<String>,
    #[serde(default)]
    payload_sha256: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    context_b64: Option<String>,
}

fn reject_classical_downgrade(alg: Option<&str>, expected_alg: &str) -> Result<(), String> {
    if let Some(a) = alg {
        let trimmed = a.trim();
        if trimmed.is_empty() || !trimmed.eq_ignore_ascii_case(expected_alg) {
            return Err(format!(
                "{ERROR_PQC_DOWNGRADE_REJECTED}: algorithm '{a}' is forbidden in v5.8.0 (expected '{expected_alg}')"
            ));
        }
    }
    Ok(())
}

/// Dispatch v5.8.0 (Version 5.8) CLI subcommands:
/// `keygen-kem | hybrid-seal | hybrid-open | keygen-sign | hybrid-sign | hybrid-verify | keygen-slh | sign-slh | verify-slh`.
pub fn execute_v5_pqc_cli(subcommand: &str, stdin_json: &str) -> Result<String, String> {
    selftest::ensure_power_on_selftest()?;
    match subcommand {
        "health" => selftest::health_report_json(),
        "run-acvp-selftest" => selftest::run_acvp_selftest_transcript_json(),
        "keygen-kem" => {
            let req: CliSeededKeygenRequest = if stdin_json.trim().is_empty() {
                CliSeededKeygenRequest::default()
            } else {
                serde_json::from_str(stdin_json)
                    .map_err(|e| format!("invalid keygen-kem JSON input: {e}"))?
            };
            reject_classical_downgrade(req.alg.as_deref(), PQC_ALG_ID)?;
            let kp = if let Some(seed_hex) = req.seed_hex.as_deref().filter(|s| !s.trim().is_empty()) {
                let raw = Zeroizing::new(
                    hex::decode(seed_hex.trim())
                        .map_err(|e| format!("invalid seed_hex: {e}"))?,
                );
                let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
                    raw.as_slice()
                        .try_into()
                        .map_err(|_| "seed_hex must decode to exactly 32 bytes".to_string())?,
                );
                hybrid_kem_keygen_from_seed(&seed)?
            } else {
                hybrid_kem_keygen()?
            };
            serde_json::to_string(&kp).map_err(|e| format!("json serialize error: {e}"))
        }
        "hybrid-seal" => {
            let req: CliHybridSealRequest = serde_json::from_str(stdin_json)
                .map_err(|e| format!("invalid hybrid-seal JSON input: {e}"))?;
            reject_classical_downgrade(req.alg.as_deref(), PQC_ALG_ID)?;
            let x_pk = decode_b64_or_hex(
                req.x25519_pk_b64.as_deref(),
                req.x25519_pk_hex.as_deref(),
                "x25519_pk",
            )?
            .ok_or_else(|| "missing x25519_pk_b64 / x25519_pk_hex".to_string())?;
            let ml_pk = decode_b64_or_hex(
                req.ml_kem_768_pk_b64.as_deref(),
                req.ml_kem_768_pk_hex.as_deref(),
                "ml_kem_768_pk",
            )?
            .ok_or_else(|| "missing ml_kem_768_pk_b64 / ml_kem_768_pk_hex".to_string())?;
            let pt = Zeroizing::new(
                BASE64_STANDARD
                    .decode(req.plaintext_b64.trim())
                    .map_err(|e| format!("invalid plaintext_b64: {e}"))?,
            );
            let aad = resolve_aad(
                req.org_id.as_deref(),
                req.resource_id.as_deref(),
                req.version,
                req.aad_b64.as_deref(),
                req.aad.as_deref(),
            )?;
            let sealed = hybrid_seal(&x_pk, &ml_pk, &pt, &aad)?;
            serde_json::to_string(&sealed).map_err(|e| format!("json serialize error: {e}"))
        }
        "hybrid-open" => {
            let req: CliHybridOpenRequest = serde_json::from_str(stdin_json)
                .map_err(|e| format!("invalid hybrid-open JSON input: {e}"))?;
            reject_classical_downgrade(req.alg.as_deref(), PQC_ALG_ID)?;
            let x_sk = Zeroizing::new(
                decode_b64_or_hex(
                    req.x25519_sk_b64.as_deref(),
                    req.x25519_sk_hex.as_deref(),
                    "x25519_sk",
                )?
                .ok_or_else(|| "missing x25519_sk_b64 / x25519_sk_hex".to_string())?,
            );
            let ml_sk = Zeroizing::new(
                decode_b64_or_hex(
                    req.ml_kem_768_sk_b64.as_deref(),
                    req.ml_kem_768_sk_hex.as_deref(),
                    "ml_kem_768_sk",
                )?
                .ok_or_else(|| "missing ml_kem_768_sk_b64 / ml_kem_768_sk_hex".to_string())?,
            );
            let epk = decode_b64_or_hex(
                req.epk_x25519_b64.as_deref(),
                req.epk_x25519_hex.as_deref(),
                "epk_x25519",
            )?
            .ok_or_else(|| "missing epk_x25519_b64 / epk_x25519_hex".to_string())?;
            let ct = decode_b64_or_hex(
                req.ct_mlkem768_b64.as_deref(),
                req.ct_mlkem768_hex.as_deref(),
                "ct_mlkem768",
            )?
            .ok_or_else(|| "missing ct_mlkem768_b64 / ct_mlkem768_hex".to_string())?;
            let iv = decode_b64_or_hex(req.iv_b64.as_deref(), req.iv_hex.as_deref(), "iv")?
                .ok_or_else(|| "missing iv_b64 / iv_hex".to_string())?;
            let ciphertext = decode_b64_or_hex(
                req.ciphertext_b64.as_deref(),
                req.ciphertext_hex.as_deref(),
                "ciphertext",
            )?
            .ok_or_else(|| "missing ciphertext_b64 / ciphertext_hex".to_string())?;
            let aad = resolve_aad(
                req.org_id.as_deref(),
                req.resource_id.as_deref(),
                req.version,
                req.aad_b64.as_deref(),
                req.aad.as_deref(),
            )?;
            let pt = hybrid_open(&x_sk, &ml_sk, &epk, &ct, &iv, &ciphertext, &aad)?;
            Ok(serde_json::json!({
                "alg": PQC_ALG_ID,
                "schema_version": PQC_SCHEMA_VERSION_V5,
                "release_version": PQC_RELEASE_VERSION,
                "plaintext_b64": BASE64_STANDARD.encode(&*pt),
                "plaintext_sha384": sha384_hex(&pt),
            })
            .to_string())
        }
        "keygen-sign" => {
            let req: CliSeededKeygenRequest = if stdin_json.trim().is_empty() {
                CliSeededKeygenRequest::default()
            } else {
                serde_json::from_str(stdin_json)
                    .map_err(|e| format!("invalid keygen-sign JSON input: {e}"))?
            };
            reject_classical_downgrade(req.alg.as_deref(), PQC_SIG_ID)?;
            let kp = if let Some(seed_hex) = req.seed_hex.as_deref().filter(|s| !s.trim().is_empty()) {
                let raw = Zeroizing::new(
                    hex::decode(seed_hex.trim())
                        .map_err(|e| format!("invalid seed_hex: {e}"))?,
                );
                let ml_seed: Zeroizing<[u8; 32]> = Zeroizing::new(
                    raw.as_slice()
                        .try_into()
                        .map_err(|_| "seed_hex must decode to exactly 32 bytes".to_string())?,
                );
                let mut h = Sha256::new();
                h.update(b"auracube-pqc-v5-ed25519-seed:");
                h.update(ml_seed.as_slice());
                let ed_seed: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
                hybrid_sign_keygen_from_seed(&ed_seed, &ml_seed)?
            } else {
                hybrid_sign_keygen()?
            };
            serde_json::to_string(&kp).map_err(|e| format!("json serialize error: {e}"))
        }
        "hybrid-sign" => {
            let req: CliHybridSignRequest = serde_json::from_str(stdin_json)
                .map_err(|e| format!("invalid hybrid-sign JSON input: {e}"))?;
            reject_classical_downgrade(req.alg.as_deref(), PQC_SIG_ID)?;
            let ed_sk = Zeroizing::new(
                decode_b64_or_hex(
                    req.ed25519_sk_b64.as_deref(),
                    req.ed25519_sk_hex.as_deref(),
                    "ed25519_sk",
                )?
                .ok_or_else(|| "missing ed25519_sk_b64 / ed25519_sk_hex".to_string())?,
            );
            let ml_sk = Zeroizing::new(
                decode_b64_or_hex(
                    req.ml_dsa_65_sk_b64.as_deref(),
                    req.ml_dsa_65_sk_hex.as_deref(),
                    "ml_dsa_65_sk",
                )?
                .ok_or_else(|| "missing ml_dsa_65_sk_b64 / ml_dsa_65_sk_hex".to_string())?,
            );
            let msg = BASE64_STANDARD
                .decode(req.message_b64.trim())
                .map_err(|e| format!("invalid message_b64: {e}"))?;
            let ctx = resolve_context(
                req.context.as_deref(),
                req.context_b64.as_deref(),
                DEFAULT_HYBRID_SIG_CONTEXT,
            )?;
            let sig = hybrid_sign_v5(&ed_sk, &ml_sk, &msg, &ctx)?;
            serde_json::to_string(&sig).map_err(|e| format!("json serialize error: {e}"))
        }
        "hybrid-verify" => {
            let req: CliHybridVerifyRequest = serde_json::from_str(stdin_json)
                .map_err(|e| format!("invalid hybrid-verify JSON input: {e}"))?;
            reject_classical_downgrade(req.alg.as_deref(), PQC_SIG_ID)?;
            let ed_pk = decode_b64_or_hex(
                req.ed25519_pk_b64.as_deref(),
                req.ed25519_pk_hex.as_deref(),
                "ed25519_pk",
            )?
            .ok_or_else(|| "missing ed25519_pk_b64 / ed25519_pk_hex".to_string())?;
            let ml_pk = decode_b64_or_hex(
                req.ml_dsa_65_pk_b64.as_deref(),
                req.ml_dsa_65_pk_hex.as_deref(),
                "ml_dsa_65_pk",
            )?
            .ok_or_else(|| "missing ml_dsa_65_pk_b64 / ml_dsa_65_pk_hex".to_string())?;
            let ed_sig = decode_b64_or_hex(
                req.ed25519_sig_b64.as_deref(),
                req.ed25519_sig_hex.as_deref(),
                "ed25519_sig",
            )?
            .ok_or_else(|| "missing ed25519_sig_b64 / ed25519_sig_hex".to_string())?;
            let ml_sig = decode_b64_or_hex(
                req.ml_dsa_65_sig_b64.as_deref(),
                req.ml_dsa_65_sig_hex.as_deref(),
                "ml_dsa_65_sig",
            )?
            .ok_or_else(|| "missing ml_dsa_65_sig_b64 / ml_dsa_65_sig_hex".to_string())?;
            let msg = BASE64_STANDARD
                .decode(req.message_b64.trim())
                .map_err(|e| format!("invalid message_b64: {e}"))?;
            let ctx = resolve_context(
                req.context.as_deref(),
                req.context_b64.as_deref(),
                DEFAULT_HYBRID_SIG_CONTEXT,
            )?;
            let valid = hybrid_verify_v5(&ed_pk, &ml_pk, &msg, &ed_sig, &ml_sig, &ctx)?;
            if !valid {
                return Err("dual hybrid Ed25519+ML-DSA-65 verification failed".to_string());
            }
            Ok(serde_json::json!({
                "alg": PQC_SIG_ID,
                "nist_standard": "FIPS 204",
                "schema_version": PQC_SCHEMA_VERSION_V5,
                "release_version": PQC_RELEASE_VERSION,
                "valid": true,
                "payload_sha384": sha384_hex(&msg),
                "payload_sha256": sha256_hex(&msg),
            })
            .to_string())
        }
        "keygen-slh" => {
            let req: CliSeededKeygenRequest = if stdin_json.trim().is_empty() {
                CliSeededKeygenRequest::default()
            } else {
                serde_json::from_str(stdin_json)
                    .map_err(|e| format!("invalid keygen-slh JSON input: {e}"))?
            };
            reject_classical_downgrade(req.alg.as_deref(), PQC_ARCHIVE_ALG_ID)?;
            let kp = if let Some(seed_hex) = req.seed_hex.as_deref().filter(|s| !s.trim().is_empty()) {
                let raw = Zeroizing::new(
                    hex::decode(seed_hex.trim())
                        .map_err(|e| format!("invalid seed_hex: {e}"))?,
                );
                slh_dsa_128s_keygen_from_seed(&raw)?
            } else {
                slh_dsa_128s_keygen()?
            };
            serde_json::to_string(&kp).map_err(|e| format!("json serialize error: {e}"))
        }
        "sign-slh" => {
            let req: CliSignSlhRequest = serde_json::from_str(stdin_json)
                .map_err(|e| format!("invalid sign-slh JSON input: {e}"))?;
            reject_classical_downgrade(req.alg.as_deref(), PQC_ARCHIVE_ALG_ID)?;
            let msg = BASE64_STANDARD
                .decode(req.message_b64.trim())
                .map_err(|e| format!("invalid message_b64: {e}"))?;
            let ctx = resolve_context(
                req.context.as_deref(),
                req.context_b64.as_deref(),
                DEFAULT_ARCHIVE_SLH_CONTEXT,
            )?;

            let sk_bytes = Zeroizing::new(
                if let Some(raw_sk) = decode_b64_or_hex(
                    req.secret_key_b64.as_deref(),
                    req.secret_key_hex.as_deref(),
                    "slh_dsa_secret_key",
                )? {
                    if raw_sk.len() == SLHDSA128S_SK_LEN {
                        raw_sk
                    } else {
                        let derived = slh_dsa_128s_keygen_from_seed(&raw_sk)?;
                        hex::decode(&derived.secret_key_hex)
                            .map_err(|e| format!("derived SLH-DSA secret key decode error: {e}"))?
                    }
                } else if let Some(seed_hex) =
                    req.seed_hex.as_deref().filter(|s| !s.trim().is_empty())
                {
                    let seed_raw = hex::decode(seed_hex.trim())
                        .map_err(|e| format!("invalid seed_hex: {e}"))?;
                    if seed_raw.len() == SLHDSA128S_SK_LEN {
                        seed_raw
                    } else {
                        let derived = slh_dsa_128s_keygen_from_seed(&seed_raw)?;
                        hex::decode(&derived.secret_key_hex)
                            .map_err(|e| format!("derived SLH-DSA secret key decode error: {e}"))?
                    }
                } else {
                    return Err(
                        "missing secret_key_hex, secret_key_b64, or seed_hex for sign-slh"
                            .to_string(),
                    );
                },
            );

            let sig = slh_dsa_128s_sign(&sk_bytes, &msg, &ctx)?;
            serde_json::to_string(&sig).map_err(|e| format!("json serialize error: {e}"))
        }
        "verify-slh" => {
            let req: CliVerifySlhRequest = serde_json::from_str(stdin_json)
                .map_err(|e| format!("invalid verify-slh JSON input: {e}"))?;
            reject_classical_downgrade(req.alg.as_deref(), PQC_ARCHIVE_ALG_ID)?;
            let msg = BASE64_STANDARD
                .decode(req.message_b64.trim())
                .map_err(|e| format!("invalid message_b64: {e}"))?;
            let ctx = resolve_context(
                req.context.as_deref(),
                req.context_b64.as_deref(),
                DEFAULT_ARCHIVE_SLH_CONTEXT,
            )?;

            if let Some(exp256) = req
                .payload_sha256
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                if !exp256.trim().eq_ignore_ascii_case(&sha256_hex(&msg)) {
                    return Err("payload_sha256 digest mismatch".to_string());
                }
            }
            if let Some(exp384) = req
                .payload_sha384
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                if !exp384.trim().eq_ignore_ascii_case(&sha384_hex(&msg)) {
                    return Err("payload_sha384 digest mismatch".to_string());
                }
            }

            let pk_bytes = decode_b64_or_hex(
                req.public_key_b64.as_deref(),
                req.public_key_hex.as_deref(),
                "slh_dsa_public_key",
            )?
            .ok_or_else(|| "missing public_key_hex or public_key_b64".to_string())?;
            let sig_bytes = decode_b64_or_hex(
                req.signature_b64.as_deref(),
                req.signature_hex.as_deref(),
                "slh_dsa_signature",
            )?
            .ok_or_else(|| "missing signature_hex or signature_b64".to_string())?;

            let valid = slh_dsa_128s_verify(&pk_bytes, &msg, &sig_bytes, &ctx)?;
            if !valid {
                return Err(
                    "post-quantum SLH-DSA-SHA2-128s signature verification failed".to_string(),
                );
            }
            Ok(serde_json::json!({
                "alg": PQC_ARCHIVE_ALG_ID,
                "nist_standard": "FIPS 205",
                "schema_version": PQC_SCHEMA_VERSION_V5,
                "release_version": PQC_RELEASE_VERSION,
                "valid": true,
                "payload_sha384": sha384_hex(&msg),
                "payload_sha256": sha256_hex(&msg),
            })
            .to_string())
        }
        other => Err(format!(
            "unknown auracube-pqc subcommand '{other}' (expected: keygen-kem | hybrid-seal | hybrid-open | keygen-sign | hybrid-sign | hybrid-verify | keygen-slh | sign-slh | verify-slh)"
        )),
    }
}

/// Maximum line-delimited JSON request size accepted over persistent Unix-socket IPC (`4 MiB`).
pub const MAX_UNIX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Format a standardized single-line fail-closed CLI / Unix-socket JSON error envelope.
pub fn format_cli_error_json(subcmd: &str, err: &str) -> String {
    let alg = match subcmd {
        "verify-slh" | "sign-slh" | "keygen-slh" => Some(PQC_ARCHIVE_ALG_ID),
        "hybrid-verify" | "hybrid-sign" | "keygen-sign" => Some(PQC_SIG_ID),
        "hybrid-seal" | "hybrid-open" | "keygen-kem" => Some(PQC_ALG_ID),
        _ => None,
    };
    if let Some(a) = alg {
        serde_json::json!({ "alg": a, "valid": false, "error": err }).to_string()
    } else {
        serde_json::json!({ "valid": false, "error": err }).to_string()
    }
}

/// Zeroize-on-drop raw request buffer used by the persistent Unix-socket IPC loop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZeroizedIpcBuffer {
    bytes: Vec<u8>,
}

impl ZeroizedIpcBuffer {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(cap),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn clear_zeroized(&mut self) {
        self.bytes.zeroize();
        self.bytes.clear();
    }
}

#[derive(Deserialize)]
struct UnixIpcRequest {
    cmd: String,
    #[serde(default)]
    payload: Option<serde_json::Value>,
}

/// Dispatch one line-delimited JSON Unix-socket IPC request (`{ "cmd": "...", "payload": { ... } }`)
/// directly into `execute_v5_pqc_cli`, enforcing the `<= 4 MiB` bound and zeroizing buffers on drop.
pub fn dispatch_unix_json_line(raw_line: &[u8]) -> Zeroizing<String> {
    if raw_line.len() > MAX_UNIX_REQUEST_BYTES {
        return Zeroizing::new(format_cli_error_json(
            "",
            "UNIX_REQUEST_TOO_LARGE: IPC request exceeds 4 MiB ceiling",
        ));
    }
    let text = match std::str::from_utf8(raw_line) {
        Ok(s) => s.trim(),
        Err(_) => {
            return Zeroizing::new(format_cli_error_json(
                "",
                "invalid UTF-8 in Unix-socket IPC request",
            ));
        }
    };
    if text.is_empty() {
        return Zeroizing::new(format_cli_error_json(
            "",
            "empty Unix-socket IPC request",
        ));
    }

    let req: UnixIpcRequest = match serde_json::from_str(text) {
        Ok(parsed) => parsed,
        Err(e) => {
            return Zeroizing::new(format_cli_error_json(
                "",
                &format!("invalid Unix-socket IPC JSON envelope: {e}"),
            ));
        }
    };

    let cmd = req.cmd.trim();
    if cmd.is_empty() || cmd == "serve-unix" {
        return Zeroizing::new(format_cli_error_json(
            cmd,
            "unsupported Unix-socket IPC command",
        ));
    }

    let payload_json: Zeroizing<String> = match req.payload {
        None | Some(serde_json::Value::Null) => Zeroizing::new(String::new()),
        Some(serde_json::Value::String(s)) => Zeroizing::new(s),
        Some(other) => match serde_json::to_string(&other) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                return Zeroizing::new(format_cli_error_json(
                    cmd,
                    &format!("failed to serialize IPC payload: {e}"),
                ));
            }
        },
    };

    match execute_v5_pqc_cli(cmd, &payload_json) {
        Ok(out) => Zeroizing::new(out),
        Err(err) => Zeroizing::new(format_cli_error_json(cmd, &err)),
    }
}

#[cfg(unix)]
pub mod unix_ipc {
    use std::fs;
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use zeroize::Zeroize;

    use super::{
        dispatch_unix_json_line, format_cli_error_json, ZeroizedIpcBuffer, MAX_UNIX_REQUEST_BYTES,
    };

    const MAX_UNIX_CONCURRENT_WORKERS: usize = 32;
    const UNIX_WORKER_STACK_BYTES: usize = 256 * 1024;

    struct WorkerSlotGuard(Arc<AtomicUsize>);

    impl Drop for WorkerSlotGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn try_acquire_worker_slot(counter: &Arc<AtomicUsize>) -> Option<WorkerSlotGuard> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= MAX_UNIX_CONCURRENT_WORKERS {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(WorkerSlotGuard(Arc::clone(counter))),
                Err(next) => current = next,
            }
        }
    }

    enum BoundedRead {
        Line,
        Eof,
        TooLarge,
    }

    fn read_bounded_line<R: BufRead>(
        reader: &mut R,
        out: &mut ZeroizedIpcBuffer,
        max_bytes: usize,
    ) -> std::io::Result<BoundedRead> {
        out.clear_zeroized();
        let mut total = 0usize;
        let mut exceeded = false;
        loop {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                return if exceeded {
                    Ok(BoundedRead::TooLarge)
                } else if total == 0 {
                    Ok(BoundedRead::Eof)
                } else {
                    Ok(BoundedRead::Line)
                };
            }
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if !exceeded {
                    if total.saturating_add(pos) > max_bytes {
                        exceeded = true;
                        out.clear_zeroized();
                    } else {
                        out.bytes.extend_from_slice(&buf[..pos]);
                    }
                }
                reader.consume(take);
                return if exceeded {
                    Ok(BoundedRead::TooLarge)
                } else {
                    Ok(BoundedRead::Line)
                };
            }
            let chunk_len = buf.len();
            if !exceeded {
                if total.saturating_add(chunk_len) > max_bytes {
                    exceeded = true;
                    out.clear_zeroized();
                } else {
                    out.bytes.extend_from_slice(buf);
                }
            }
            total = total.saturating_add(chunk_len);
            reader.consume(chunk_len);
            // Stop draining an abusive frame once it exceeds 2x ceiling so connection closes cleanly.
            if exceeded && total > max_bytes.saturating_mul(2) {
                return Ok(BoundedRead::TooLarge);
            }
        }
    }

    fn handle_stream(
        stream: UnixStream,
        handled: &mut usize,
        max_requests: Option<usize>,
    ) -> Result<(), String> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
        let mut writer = stream
            .try_clone()
            .map_err(|e| format!("failed to clone Unix stream: {e}"))?;
        let mut reader = BufReader::with_capacity(8192, stream);
        let mut line_buf = ZeroizedIpcBuffer::with_capacity(4096);

        loop {
            if let Some(limit) = max_requests {
                if *handled >= limit {
                    break;
                }
            }

            match read_bounded_line(&mut reader, &mut line_buf, MAX_UNIX_REQUEST_BYTES) {
                Ok(BoundedRead::Eof) => break,
                Ok(BoundedRead::TooLarge) => {
                    let mut resp = format_cli_error_json(
                        "",
                        "UNIX_REQUEST_TOO_LARGE: IPC request exceeds 4 MiB ceiling",
                    );
                    let _ = writer.write_all(resp.as_bytes());
                    let _ = writer.write_all(b"\n");
                    let _ = writer.flush();
                    resp.zeroize();
                    *handled = handled.saturating_add(1);
                    break;
                }
                Ok(BoundedRead::Line) => {
                    let resp = dispatch_unix_json_line(line_buf.as_slice());
                    line_buf.clear_zeroized();
                    if writer.write_all(resp.as_bytes()).is_err()
                        || writer.write_all(b"\n").is_err()
                        || writer.flush().is_err()
                    {
                        break;
                    }
                    *handled = handled.saturating_add(1);
                }
                Err(_) => break,
            }
        }
        line_buf.clear_zeroized();
        Ok(())
    }

    /// Run persistent Unix-domain socket daemon listening for line-delimited JSON IPC requests.
    /// Restricts socket mode to `0600` and refuses to unlink non-socket files at `socket_path`.
    pub fn serve_unix_socket(socket_path: &Path) -> Result<(), String> {
        serve_unix_socket_with_limit(socket_path, None)
    }

    /// Persistent Unix-domain socket server with an optional request limit (used for deterministic tests).
    pub fn serve_unix_socket_with_limit(
        socket_path: &Path,
        max_requests: Option<usize>,
    ) -> Result<(), String> {
        crate::selftest::ensure_power_on_selftest()?;
        if socket_path.as_os_str().is_empty() {
            return Err("missing --socket <path> for serve-unix".to_string());
        }
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create socket parent directory: {e}"))?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    format!(
                        "failed to set 0700 permissions on socket parent {}: {e}",
                        parent.display()
                    )
                })?;
            }
        }
        if let Ok(meta) = fs::symlink_metadata(socket_path) {
            if meta.file_type().is_socket() {
                fs::remove_file(socket_path)
                    .map_err(|e| format!("failed to remove stale socket: {e}"))?;
            } else {
                return Err(format!(
                    "refusing to overwrite non-socket path: {}",
                    socket_path.display()
                ));
            }
        }

        let listener = UnixListener::bind(socket_path)
            .map_err(|e| format!("failed to bind Unix socket {}: {e}", socket_path.display()))?;
        if let Err(e) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(socket_path);
            return Err(format!(
                "failed to set 0600 permissions on Unix socket {}: {e}",
                socket_path.display()
            ));
        }

        let active_workers = Arc::new(AtomicUsize::new(0));
        let mut handled = 0usize;
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    if max_requests.is_none() {
                        if let Some(guard) = try_acquire_worker_slot(&active_workers) {
                            let spawned = thread::Builder::new()
                                .name("pqc-unix-ipc".to_string())
                                .stack_size(UNIX_WORKER_STACK_BYTES)
                                .spawn(move || {
                                    let _guard = guard;
                                    let mut worker_handled = 0usize;
                                    let _ = handle_stream(stream, &mut worker_handled, None);
                                });
                            if spawned.is_err() {
                                // Thread spawn failed transiently; drop cleanly without killing daemon.
                                continue;
                            }
                        } else {
                            let mut sync_handled = 0usize;
                            let _ = handle_stream(stream, &mut sync_handled, None);
                        }
                    } else {
                        let _ = handle_stream(stream, &mut handled, max_requests);
                    }
                }
                Err(e) => {
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::ConnectionAborted
                    ) {
                        continue;
                    }
                    let _ = fs::remove_file(socket_path);
                    return Err(format!("Unix socket accept failed: {e}"));
                }
            }
            if let Some(limit) = max_requests {
                if handled >= limit {
                    break;
                }
            }
        }

        let _ = fs::remove_file(socket_path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_bound_hybrid_kem_roundtrip_and_1bit_tamper_rejection() {
        let kp = hybrid_kem_keygen().unwrap();
        let x_pk = BASE64_STANDARD.decode(&kp.x25519_pk_b64).unwrap();
        let x_sk = BASE64_STANDARD.decode(&kp.x25519_sk_b64).unwrap();
        let ml_pk = BASE64_STANDARD.decode(&kp.ml_kem_768_pk_b64).unwrap();
        let ml_sk = BASE64_STANDARD.decode(&kp.ml_kem_768_sk_b64).unwrap();

        let aad = format_hybrid_aad("org-uae-01", "vault-secret-42", 5);
        let pt = b"Sovereign AuraCube v5.0.0 AES-256-GCM Transcript-Bound Payload";
        let sealed = hybrid_seal(&x_pk, &ml_pk, pt, aad.as_bytes()).unwrap();
        assert_eq!(sealed.alg, PQC_ALG_ID);

        let epk = BASE64_STANDARD.decode(&sealed.epk_x25519_b64).unwrap();
        let ct = BASE64_STANDARD.decode(&sealed.ct_mlkem768_b64).unwrap();
        let iv = BASE64_STANDARD.decode(&sealed.iv_b64).unwrap();
        let cipher = BASE64_STANDARD.decode(&sealed.ciphertext_b64).unwrap();

        let opened = hybrid_open(&x_sk, &ml_sk, &epk, &ct, &iv, &cipher, aad.as_bytes()).unwrap();
        assert_eq!(&*opened, pt);

        // 1-bit flip on epk_x25519 -> fail closed
        let mut bad_epk = epk.clone();
        bad_epk[0] ^= 0x01;
        assert!(hybrid_open(&x_sk, &ml_sk, &bad_epk, &ct, &iv, &cipher, aad.as_bytes()).is_err());

        // 1-bit flip on ct_mlkem768 -> fail closed
        let mut bad_ct = ct.clone();
        bad_ct[17] ^= 0x01;
        assert!(hybrid_open(&x_sk, &ml_sk, &epk, &bad_ct, &iv, &cipher, aad.as_bytes()).is_err());

        // 1-bit flip on ciphertext/tag -> fail closed
        let mut bad_cipher = cipher.clone();
        bad_cipher[0] ^= 0x01;
        assert!(hybrid_open(&x_sk, &ml_sk, &epk, &ct, &iv, &bad_cipher, aad.as_bytes()).is_err());

        // AAD org_id / version mismatch -> fail closed
        let wrong_aad = format_hybrid_aad("org-uae-01", "vault-secret-42", 6);
        assert!(hybrid_open(&x_sk, &ml_sk, &epk, &ct, &iv, &cipher, wrong_aad.as_bytes()).is_err());
    }

    #[test]
    fn fail_closed_dual_hybrid_sign_and_slh_dsa_archive_reject_every_1bit_tamper() {
        let kp = hybrid_sign_keygen().unwrap();
        let ed_sk = BASE64_STANDARD.decode(&kp.ed25519_sk_b64).unwrap();
        let ed_pk = BASE64_STANDARD.decode(&kp.ed25519_pk_b64).unwrap();
        let ml_sk = BASE64_STANDARD.decode(&kp.ml_dsa_65_sk_b64).unwrap();
        let ml_pk = BASE64_STANDARD.decode(&kp.ml_dsa_65_pk_b64).unwrap();

        let msg = b"AuraCube v5.0.0 Dual Hybrid Signed Manifest";
        let sig = hybrid_sign_v5(&ed_sk, &ml_sk, msg, DEFAULT_HYBRID_SIG_CONTEXT).unwrap();
        let ed_sig = BASE64_STANDARD.decode(&sig.ed25519_sig_b64).unwrap();
        let ml_sig = BASE64_STANDARD.decode(&sig.ml_dsa_65_sig_b64).unwrap();

        assert!(hybrid_verify_v5(&ed_pk, &ml_pk, msg, &ed_sig, &ml_sig, DEFAULT_HYBRID_SIG_CONTEXT).unwrap());
        // Context mismatch fails closed
        assert!(!hybrid_verify_v5(&ed_pk, &ml_pk, msg, &ed_sig, &ml_sig, b"wrong-ctx").unwrap());
        // 1-bit flip on Ed25519 fails closed
        let mut bad_ed = ed_sig.clone();
        bad_ed[0] ^= 0x01;
        assert!(!hybrid_verify_v5(&ed_pk, &ml_pk, msg, &bad_ed, &ml_sig, DEFAULT_HYBRID_SIG_CONTEXT).unwrap());
        // 1-bit flip on ML-DSA-65 fails closed
        let mut bad_ml = ml_sig.clone();
        bad_ml[100] ^= 0x01;
        assert!(!hybrid_verify_v5(&ed_pk, &ml_pk, msg, &ed_sig, &bad_ml, DEFAULT_HYBRID_SIG_CONTEXT).unwrap());

        // FIPS 205 SLH-DSA-SHA2-128s archival anchor
        let slh_kp = slh_dsa_128s_keygen_from_seed(&[0x55u8; 32]).unwrap();
        let slh_sk = hex::decode(&slh_kp.secret_key_hex).unwrap();
        let slh_pk = hex::decode(&slh_kp.public_key_hex).unwrap();
        let slh_sig = slh_dsa_128s_sign(&slh_sk, msg, DEFAULT_ARCHIVE_SLH_CONTEXT).unwrap();
        let slh_sig_bytes = hex::decode(&slh_sig.signature_hex).unwrap();
        assert!(slh_dsa_128s_verify(&slh_pk, msg, &slh_sig_bytes, DEFAULT_ARCHIVE_SLH_CONTEXT).unwrap());
        assert!(!slh_dsa_128s_verify(&slh_pk, msg, &slh_sig_bytes, b"").unwrap());
        let mut bad_slh = slh_sig_bytes.clone();
        bad_slh[12] ^= 0x01;
        assert!(!slh_dsa_128s_verify(&slh_pk, msg, &bad_slh, DEFAULT_ARCHIVE_SLH_CONTEXT).unwrap());
    }

    #[test]
    fn keygen_kem_seed_hex_is_deterministic_and_strict_allowlist_rejects_classical_algs() {
        let seed_hex = "ab".repeat(32);
        let in_json = serde_json::json!({ "seed_hex": seed_hex }).to_string();
        let a: HybridKemKeypair =
            serde_json::from_str(&execute_v5_pqc_cli("keygen-kem", &in_json).unwrap()).unwrap();
        let b: HybridKemKeypair =
            serde_json::from_str(&execute_v5_pqc_cli("keygen-kem", &in_json).unwrap()).unwrap();

        assert_eq!(a.alg, PQC_ALG_ID);
        assert_eq!(a.x25519_pk_b64, b.x25519_pk_b64);
        assert_eq!(a.x25519_sk_b64, b.x25519_sk_b64);
        assert_eq!(a.ml_kem_768_pk_b64, b.ml_kem_768_pk_b64);
        assert_eq!(a.ml_kem_768_sk_b64, b.ml_kem_768_sk_b64);
        assert_eq!(a.fingerprint, b.fingerprint);

        // Verify seeded keypair round-trips hybrid-seal / hybrid-open cleanly
        let x_pk = BASE64_STANDARD.decode(&a.x25519_pk_b64).unwrap();
        let x_sk = BASE64_STANDARD.decode(&a.x25519_sk_b64).unwrap();
        let ml_pk = BASE64_STANDARD.decode(&a.ml_kem_768_pk_b64).unwrap();
        let ml_sk = BASE64_STANDARD.decode(&a.ml_kem_768_sk_b64).unwrap();
        let aad = format_hybrid_aad("org-seed", "capsule-1", 5);
        let pt = b"Deterministic KEM seed roundtrip verification";
        let sealed = hybrid_seal(&x_pk, &ml_pk, pt, aad.as_bytes()).unwrap();
        let opened = hybrid_open(
            &x_sk,
            &ml_sk,
            &BASE64_STANDARD.decode(&sealed.epk_x25519_b64).unwrap(),
            &BASE64_STANDARD.decode(&sealed.ct_mlkem768_b64).unwrap(),
            &BASE64_STANDARD.decode(&sealed.iv_b64).unwrap(),
            &BASE64_STANDARD.decode(&sealed.ciphertext_b64).unwrap(),
            aad.as_bytes(),
        )
        .unwrap();
        assert_eq!(&*opened, pt);

        // Strict allowlist downgrade rejection across unlisted classical & cross-op strings
        for bad_alg in [
            "rsa-2048",
            "ecdsa-p256",
            "ed25519-only",
            "aes-128-gcm",
            "ed25519",
            "x25519",
            "v1",
            "",
        ] {
            let err_kem = execute_v5_pqc_cli(
                "keygen-kem",
                &serde_json::json!({ "alg": bad_alg }).to_string(),
            )
            .unwrap_err();
            assert!(
                err_kem.contains(ERROR_PQC_DOWNGRADE_REJECTED),
                "expected PQC_DOWNGRADE_REJECTED for keygen-kem alg='{bad_alg}', got: {err_kem}"
            );

            let err_sign = execute_v5_pqc_cli(
                "keygen-sign",
                &serde_json::json!({ "alg": bad_alg }).to_string(),
            )
            .unwrap_err();
            assert!(
                err_sign.contains(ERROR_PQC_DOWNGRADE_REJECTED),
                "expected PQC_DOWNGRADE_REJECTED for keygen-sign alg='{bad_alg}', got: {err_sign}"
            );

            let err_slh = execute_v5_pqc_cli(
                "keygen-slh",
                &serde_json::json!({ "alg": bad_alg }).to_string(),
            )
            .unwrap_err();
            assert!(
                err_slh.contains(ERROR_PQC_DOWNGRADE_REJECTED),
                "expected PQC_DOWNGRADE_REJECTED for keygen-slh alg='{bad_alg}', got: {err_slh}"
            );
        }

        // Cross-operation mismatch also rejected
        let cross_err = execute_v5_pqc_cli(
            "keygen-kem",
            &serde_json::json!({ "alg": PQC_SIG_ID }).to_string(),
        )
        .unwrap_err();
        assert!(cross_err.contains(ERROR_PQC_DOWNGRADE_REJECTED));
    }

    #[test]
    fn unix_json_line_dispatch_roundtrips_fips_ops_and_enforces_4mib_ceiling() {
        // 1. Keygen KEM over line-delimited JSON
        let kg_line = serde_json::json!({
            "cmd": "keygen-kem",
            "payload": { "seed_hex": "cd".repeat(32) }
        })
        .to_string();
        let kg_resp: HybridKemKeypair =
            serde_json::from_str(&dispatch_unix_json_line(kg_line.as_bytes())).unwrap();
        assert_eq!(kg_resp.alg, PQC_ALG_ID);

        // 2. Hybrid seal + hybrid open over line-delimited JSON
        let pt_b64 = BASE64_STANDARD.encode(b"Delta2 Unix-Socket Persistent PQC Payload");
        let seal_line = serde_json::json!({
            "cmd": "hybrid-seal",
            "payload": {
                "x25519_pk_b64": kg_resp.x25519_pk_b64,
                "ml_kem_768_pk_b64": kg_resp.ml_kem_768_pk_b64,
                "plaintext_b64": pt_b64,
                "org_id": "org-delta2",
                "resource_id": "sock-ipc-1",
                "version": 5
            }
        })
        .to_string();
        let sealed: HybridSealedEnvelope =
            serde_json::from_str(&dispatch_unix_json_line(seal_line.as_bytes())).unwrap();

        let open_line = serde_json::json!({
            "cmd": "hybrid-open",
            "payload": {
                "alg": PQC_ALG_ID,
                "x25519_sk_b64": kg_resp.x25519_sk_b64,
                "ml_kem_768_sk_b64": kg_resp.ml_kem_768_sk_b64,
                "epk_x25519_b64": sealed.epk_x25519_b64,
                "ct_mlkem768_b64": sealed.ct_mlkem768_b64,
                "iv_b64": sealed.iv_b64,
                "ciphertext_b64": sealed.ciphertext_b64,
                "org_id": "org-delta2",
                "resource_id": "sock-ipc-1",
                "version": 5
            }
        })
        .to_string();
        let opened: serde_json::Value =
            serde_json::from_str(&dispatch_unix_json_line(open_line.as_bytes())).unwrap();
        assert_eq!(opened["plaintext_b64"].as_str(), Some(pt_b64.as_str()));

        // 3. Reject > 4 MiB line fail-closed
        let oversized = vec![b' '; MAX_UNIX_REQUEST_BYTES + 1];
        let err_val: serde_json::Value =
            serde_json::from_str(&dispatch_unix_json_line(&oversized)).unwrap();
        assert_eq!(err_val["valid"], serde_json::json!(false));
        assert!(err_val["error"]
            .as_str()
            .unwrap_or("")
            .contains("UNIX_REQUEST_TOO_LARGE"));

        // 4. Reject recursive serve-unix command
        let rec_val: serde_json::Value = serde_json::from_str(&dispatch_unix_json_line(
            br#"{"cmd":"serve-unix","payload":{}}"#,
        ))
        .unwrap();
        assert_eq!(rec_val["valid"], serde_json::json!(false));
    }

    #[cfg(unix)]
    #[test]
    fn serve_unix_socket_persistent_ipc_roundtrip_and_oversize_guard() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::thread;
        use std::time::Duration;

        let pid = std::process::id();
        let sock_path = std::env::temp_dir().join(format!("auracube-pqc-test-{pid}.sock"));
        let _ = std::fs::remove_file(&sock_path);
        let server_path = sock_path.clone();

        // Ensure one-time Power-On CAST (incl. debug SLH-DSA) finishes before starting bind timer
        selftest::ensure_power_on_selftest().expect("Power-On CAST must pass before Unix IPC bind");

        // Expect 4 requests across one persistent connection + one oversized rejection
        let server_handle = thread::spawn(move || {
            unix_ipc::serve_unix_socket_with_limit(&server_path, Some(4))
        });

        // Wait up to 6s for Power-On CAST + listener to bind
        let mut stream = None;
        for _ in 0..120 {
            if let Ok(s) = UnixStream::connect(&sock_path) {
                stream = Some(s);
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let stream = stream.expect("connected to auracube-pqc unix socket");
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);

        let mut send_and_recv = |req: serde_json::Value| -> serde_json::Value {
            let mut line = req.to_string();
            line.push('\n');
            writer.write_all(line.as_bytes()).unwrap();
            writer.flush().unwrap();
            let mut resp = String::new();
            reader.read_line(&mut resp).unwrap();
            serde_json::from_str(resp.trim()).unwrap()
        };

        // Req 1: keygen-sign
        let kp = send_and_recv(serde_json::json!({
            "cmd": "keygen-sign",
            "payload": { "seed_hex": "ef".repeat(32) }
        }));
        assert_eq!(kp["alg"], serde_json::json!(PQC_SIG_ID));

        // Req 2: hybrid-sign
        let msg_b64 = BASE64_STANDARD.encode(b"persistent-unix-socket-message");
        let sig = send_and_recv(serde_json::json!({
            "cmd": "hybrid-sign",
            "payload": {
                "alg": PQC_SIG_ID,
                "ed25519_sk_b64": kp["ed25519_sk_b64"],
                "ml_dsa_65_sk_b64": kp["ml_dsa_65_sk_b64"],
                "message_b64": msg_b64,
                "context": "auracube-v5-pqc"
            }
        }));
        assert!(sig["ml_dsa_65_sig_b64"].as_str().unwrap().len() > 4000);

        // Req 3: hybrid-verify
        let ver = send_and_recv(serde_json::json!({
            "cmd": "hybrid-verify",
            "payload": {
                "alg": PQC_SIG_ID,
                "ed25519_pk_b64": kp["ed25519_pk_b64"],
                "ml_dsa_65_pk_b64": kp["ml_dsa_65_pk_b64"],
                "ed25519_sig_b64": sig["ed25519_sig_b64"],
                "ml_dsa_65_sig_b64": sig["ml_dsa_65_sig_b64"],
                "message_b64": msg_b64,
                "context": "auracube-v5-pqc"
            }
        }));
        assert_eq!(ver["valid"], serde_json::json!(true));

        // Req 4: downgrade attempt rejected fail-closed over persistent socket
        let bad = send_and_recv(serde_json::json!({
            "cmd": "keygen-kem",
            "payload": { "alg": "rsa-2048" }
        }));
        assert_eq!(bad["valid"], serde_json::json!(false));
        assert!(bad["error"]
            .as_str()
            .unwrap_or("")
            .contains(ERROR_PQC_DOWNGRADE_REJECTED));

        drop(writer);
        drop(reader);
        server_handle.join().unwrap().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn serve_unix_enforces_0600_and_avoids_head_of_line_blocking_across_concurrent_clients() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;
        use std::thread;
        use std::time::{Duration, Instant};

        let sock_dir = std::env::temp_dir().join(format!(
            "auracube-pqc-conc-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&sock_dir);
        let sock_path = sock_dir.join("pqc.sock");
        let server_path = sock_path.clone();

        // Ensure one-time Power-On CAST finishes before starting bind timer
        selftest::ensure_power_on_selftest().expect("Power-On CAST must pass before Unix IPC bind");

        let _server = thread::spawn(move || {
            let _ = unix_ipc::serve_unix_socket(&server_path);
        });

        let mut ready = false;
        for _ in 0..400 {
            if sock_path.exists() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(ready, "serve_unix_socket did not create socket in time");

        let dir_mode = std::fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "newly created socket parent dir must be 0700");
        assert_eq!(sock_mode, 0o600, "Unix socket file must be 0600");

        // Client A opens a persistent stream and holds it IDLE without sending EOF.
        let idle_client = UnixStream::connect(&sock_path).unwrap();

        // Client B connects concurrently and MUST complete immediately (< 5s, zero 20s HoL stall!).
        let started = Instant::now();
        let mut active_client = UnixStream::connect(&sock_path).unwrap();
        active_client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(active_client.try_clone().unwrap());
        let req = serde_json::json!({
            "cmd": "keygen-kem",
            "payload": { "seed_hex": "ab".repeat(32) }
        });
        active_client
            .write_all(format!("{req}\n").as_bytes())
            .unwrap();
        active_client.flush().unwrap();

        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "concurrent client stalled behind idle client ({elapsed:?})"
        );
        let parsed: serde_json::Value = serde_json::from_str(resp_line.trim()).unwrap();
        assert_eq!(parsed["alg"], serde_json::json!(PQC_ALG_ID));

        drop(idle_client);
        drop(active_client);
        let _ = std::fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn power_on_cast_covers_all_eight_algorithms_and_health_json_passes() {
        let casts = selftest::ensure_power_on_selftest().expect("Power-On CAST must pass");
        assert_eq!(casts.len(), 8);
        for expected in selftest::CAST_ALGORITHMS {
            assert!(
                casts
                    .iter()
                    .any(|c| c.algorithm == expected && c.status == "PASS"),
                "missing passing CAST for {expected}"
            );
        }

        let health_str = selftest::health_report_json().expect("health report JSON");
        let health: serde_json::Value = serde_json::from_str(&health_str).unwrap();
        assert_eq!(health["status"], serde_json::json!("ok"));
        assert_eq!(health["version"], serde_json::json!("5.8.0"));
        assert_eq!(health["crate_version"], serde_json::json!("auracube-pqc/5.8.0"));
        assert_eq!(health["release_version"], serde_json::json!("5.8.0"));
        assert_eq!(health["release_label"], serde_json::json!("Version 5.8"));
        assert_eq!(
            health["build_provenance"],
            serde_json::json!(PQC_BUILD_PROVENANCE_STAMP)
        );
        assert_eq!(health["power_on_selftest"], serde_json::json!("PASS"));
        assert_eq!(health["pct_enforced"], serde_json::json!(true));
        assert_eq!(health["cast_count"], serde_json::json!(8));
        assert_eq!(health["cast_passed"], serde_json::json!(8));
        assert_eq!(
            health["crypto_module"],
            serde_json::json!("AWS-LC FIPS 3.1.0 (NIST CMVP #5298 / #5314)")
        );
        assert!(health["fips_mode_active"].is_boolean());
    }

    #[test]
    fn pct_fails_closed_on_tampered_hybrid_kem_and_sign_keypairs() {
        // KEM PCT tamper rejection
        let kem = hybrid_kem_keygen().unwrap();
        let x_pk: [u8; X25519_PK_LEN] = hex::decode(&kem.x25519_pk_hex).unwrap().try_into().unwrap();
        let x_sk: [u8; X25519_SK_LEN] = hex::decode(&kem.x25519_sk_hex).unwrap().try_into().unwrap();
        let ml_pk: [u8; MLKEM768_PK_LEN] = hex::decode(&kem.ml_kem_768_pk_hex).unwrap().try_into().unwrap();
        let ml_sk: [u8; MLKEM768_SK_LEN] = hex::decode(&kem.ml_kem_768_sk_hex).unwrap().try_into().unwrap();
        assert!(selftest::pct_hybrid_kem(&x_pk, &x_sk, &ml_pk, &ml_sk).is_ok());

        let mut bad_x_pk = x_pk;
        bad_x_pk[0] ^= 0x01;
        assert!(selftest::pct_hybrid_kem(&bad_x_pk, &x_sk, &ml_pk, &ml_sk).is_err());

        let mut bad_ml_pk = ml_pk;
        bad_ml_pk[0] ^= 0x01;
        assert!(selftest::pct_hybrid_kem(&x_pk, &x_sk, &bad_ml_pk, &ml_sk).is_err());

        // Sign PCT tamper rejection
        let sig_kp = hybrid_sign_keygen().unwrap();
        let ed_pk: [u8; ED25519_PK_LEN] = hex::decode(&sig_kp.ed25519_pk_hex).unwrap().try_into().unwrap();
        let ed_sk: [u8; ED25519_SK_LEN] = hex::decode(&sig_kp.ed25519_sk_hex).unwrap().try_into().unwrap();
        let dsa_pk: [u8; MLDSA65_PK_LEN] = hex::decode(&sig_kp.ml_dsa_65_pk_hex).unwrap().try_into().unwrap();
        let dsa_sk: [u8; MLDSA65_SK_LEN] = hex::decode(&sig_kp.ml_dsa_65_sk_hex).unwrap().try_into().unwrap();
        assert!(selftest::pct_hybrid_sign(&ed_pk, &ed_sk, &dsa_pk, &dsa_sk).is_ok());

        let mut bad_ed_pk = ed_pk;
        bad_ed_pk[0] ^= 0x01;
        assert!(selftest::pct_hybrid_sign(&bad_ed_pk, &ed_sk, &dsa_pk, &dsa_sk).is_err());

        let mut bad_dsa_pk = dsa_pk;
        bad_dsa_pk[0] ^= 0x01;
        assert!(selftest::pct_hybrid_sign(&ed_pk, &ed_sk, &bad_dsa_pk, &dsa_sk).is_err());
    }

    #[test]
    fn acvp_selftest_transcript_is_dual_signed_and_verifies_independently() {
        let json_str = selftest::run_acvp_selftest_transcript_json().expect("ACVP transcript");
        let doc: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(doc["transcript"]["artifact"], serde_json::json!("acvp-pqc-selftest-v5.8.0"));
        assert_eq!(doc["transcript"]["version"], serde_json::json!("5.8.0"));
        assert_eq!(doc["transcript"]["release_version"], serde_json::json!("5.8.0"));
        assert_eq!(doc["transcript"]["release_label"], serde_json::json!("Version 5.8"));
        assert_eq!(doc["transcript"]["crate_version"], serde_json::json!("auracube-pqc/5.8.0"));
        assert_eq!(
            doc["transcript"]["build_provenance"],
            serde_json::json!(PQC_BUILD_PROVENANCE_STAMP)
        );
        assert_eq!(doc["transcript"]["power_on_selftest"], serde_json::json!("PASS"));
        assert_eq!(doc["transcript"]["pct_status"], serde_json::json!("PASS"));
        assert_eq!(doc["transcript"]["cast_vectors"].as_array().unwrap().len(), 8);

        let canonical_payload = serde_json::to_vec(&doc["transcript"]).unwrap();
        assert_eq!(doc["payload_sha256"].as_str().unwrap(), sha256_hex(&canonical_payload));
        assert_eq!(doc["payload_sha384"].as_str().unwrap(), sha384_hex(&canonical_payload));

        // Verify FIPS 204 dual signature
        let f204 = &doc["attestations"]["fips204_dual_signature"];
        let ed_pk = hex::decode(f204["ed25519_pk_hex"].as_str().unwrap()).unwrap();
        let dsa_pk = hex::decode(f204["ml_dsa_65_pk_hex"].as_str().unwrap()).unwrap();
        let ed_sig = hex::decode(f204["ed25519_sig_hex"].as_str().unwrap()).unwrap();
        let dsa_sig = hex::decode(f204["ml_dsa_65_sig_hex"].as_str().unwrap()).unwrap();
        assert!(
            hybrid_verify_v5(
                &ed_pk,
                &dsa_pk,
                &canonical_payload,
                &ed_sig,
                &dsa_sig,
                b"auracube-v5-acvp-selftest",
            )
            .unwrap()
        );

        // Verify FIPS 205 SLH-DSA archival anchor
        let f205 = &doc["attestations"]["fips205_slh_dsa_anchor"];
        let slh_pk = hex::decode(f205["public_key_hex"].as_str().unwrap()).unwrap();
        let slh_sig = hex::decode(f205["signature_hex"].as_str().unwrap()).unwrap();
        assert!(
            slh_dsa_128s_verify(
                &slh_pk,
                &canonical_payload,
                &slh_sig,
                b"auracube-v5-acvp-archive",
            )
            .unwrap()
        );
    }
}
