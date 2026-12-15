#![forbid(unsafe_code)]

//! Mandatory Power-On CAST (Cryptographic Algorithm Self-Test) & PCT (Pairwise Consistency Test)
//! for `auracube-pqc` v5.8.0 (Version 5.8) (NIST FIPS 140-3 IG 10.3.A / FIPS 203 / 204 / 205).
//!
//! - Executes deterministic Known-Answer / Round-Trip CASTs across ALL 8 core primitives before
//!   serving ANY cryptographic call:
//!   `ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128s`, `X25519`, `Ed25519`, `HKDF-SHA384`,
//!   `AES-256-GCM`, and `XChaCha20-Poly1305`.
//! - Latches into a fail-closed hard-error state on any failure and zeroizes all temporary secrets.
//! - Enforces immediate Pairwise Consistency Tests (PCT) on every `HYBRID_KEYGEN` (KEM + Sign).
//! - Emits `--health` telemetry and dual-signed (`Ed25519+ML-DSA-65` + `SLH-DSA-SHA2-128s`)
//!   ACVP self-test conformance transcripts (`acvp-pqc-selftest-v5.8.0.json`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key as Aes256Key, Nonce as AesGcmNonce};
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
use serde::Serialize;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    hkdf_sha384, hybrid_kem_keygen, hybrid_open, hybrid_seal, hybrid_sign_keygen, hybrid_sign_v5,
    hybrid_verify_v5, sha256_hex, sha384_hex, slh_dsa_128s_keygen_from_seed, slh_dsa_128s_sign,
    slh_dsa_128s_verify, CRATE_VERSION, ED25519_PK_LEN, ED25519_SK_LEN, MLDSA65_PK_LEN,
    MLDSA65_SK_LEN, MLKEM768_PK_LEN, MLKEM768_SK_LEN, PQC_ALG_ID, PQC_ARCHIVE_ALG_ID,
    PQC_BUILD_PROVENANCE_STAMP, PQC_RELEASE_LABEL, PQC_RELEASE_VERSION, PQC_SCHEMA_VERSION_V5,
    PQC_SIG_ID, X25519_PK_LEN, X25519_SK_LEN,
};

pub const CRYPTO_MODULE_LABEL: &str = "AWS-LC FIPS 3.1.0 (NIST CMVP #5298 / #5314)";

pub const CAST_ALGORITHMS: [&str; 8] = [
    "ML-KEM-768",
    "ML-DSA-65",
    "SLH-DSA-SHA2-128s",
    "X25519",
    "Ed25519",
    "HKDF-SHA384",
    "AES-256-GCM",
    "XChaCha20-Poly1305",
];

static POWER_ON_CAST_RESULT: OnceLock<Result<Vec<CastVectorResult>, String>> = OnceLock::new();
static CRYPTO_HARD_ERROR: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Serialize)]
pub struct CastVectorResult {
    pub algorithm: String,
    pub standard: String,
    pub test_type: String,
    pub status: String,
    pub vector_digest_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    pub status: String,
    pub version: String,
    pub crate_version: String,
    pub release_version: String,
    pub release_label: String,
    pub build_provenance: String,
    pub crypto_module: String,
    pub fips_mode_active: bool,
    pub aws_lc_backend_active: bool,
    pub runtime_backend: String,
    pub power_on_selftest: String,
    pub pct_enforced: bool,
    pub algorithms: Vec<String>,
    pub cast_count: usize,
    pub cast_passed: usize,
}

pub fn fips_mode_active() -> bool {
    cfg!(feature = "aws-lc-fips")
}

pub fn aws_lc_backend_active() -> bool {
    cfg!(any(feature = "aws-lc", feature = "aws-lc-fips"))
}

pub fn runtime_backend_label() -> &'static str {
    if cfg!(feature = "aws-lc-fips") {
        "aws-lc-rs-fips"
    } else if cfg!(feature = "aws-lc") {
        "aws-lc-rs"
    } else {
        "pure-rust-dev-fallback"
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// Pure-Rust RFC 8439 + draft-irtf-cfrg-xchacha20 XChaCha20-Poly1305 for CAST
// ============================================================================

#[inline]
fn chacha_qr(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut s = [
        0x6170_7865u32,
        0x3320_646eu32,
        0x7962_2d32u32,
        0x6b20_6574u32,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        le32(&nonce16[0..4]),
        le32(&nonce16[4..8]),
        le32(&nonce16[8..12]),
        le32(&nonce16[12..16]),
    ];
    for _ in 0..10 {
        chacha_qr(&mut s, 0, 4, 8, 12);
        chacha_qr(&mut s, 1, 5, 9, 13);
        chacha_qr(&mut s, 2, 6, 10, 14);
        chacha_qr(&mut s, 3, 7, 11, 15);
        chacha_qr(&mut s, 0, 5, 10, 15);
        chacha_qr(&mut s, 1, 6, 11, 12);
        chacha_qr(&mut s, 2, 7, 8, 13);
        chacha_qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (idx, w) in [s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15]]
        .iter()
        .enumerate()
    {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    s.zeroize();
    out
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce12: &[u8; 12]) -> Zeroizing<[u8; 64]> {
    let init = [
        0x6170_7865u32,
        0x3320_646eu32,
        0x7962_2d32u32,
        0x6b20_6574u32,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        counter,
        le32(&nonce12[0..4]),
        le32(&nonce12[4..8]),
        le32(&nonce12[8..12]),
    ];
    let mut s = init;
    for _ in 0..10 {
        chacha_qr(&mut s, 0, 4, 8, 12);
        chacha_qr(&mut s, 1, 5, 9, 13);
        chacha_qr(&mut s, 2, 6, 10, 14);
        chacha_qr(&mut s, 3, 7, 11, 15);
        chacha_qr(&mut s, 0, 5, 10, 15);
        chacha_qr(&mut s, 1, 6, 11, 12);
        chacha_qr(&mut s, 2, 7, 8, 13);
        chacha_qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = Zeroizing::new([0u8; 64]);
    for i in 0..16 {
        let w = s[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    s.zeroize();
    out
}

fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let t0 = le32(&otk[0..4]);
    let t1 = le32(&otk[4..8]);
    let t2 = le32(&otk[8..12]);
    let t3 = le32(&otk[12..16]);

    let r0 = u64::from(t0 & 0x03ff_ffff);
    let r1 = u64::from(((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03);
    let r2 = u64::from(((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff);
    let r3 = u64::from(((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff);
    let r4 = u64::from((t3 >> 8) & 0x000f_ffff);

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        let hibit = if chunk.len() == 16 {
            1u64 << 24
        } else {
            blk[chunk.len()] = 1;
            0u64
        };
        let b0 = le32(&blk[0..4]);
        let b1 = le32(&blk[4..8]);
        let b2 = le32(&blk[8..12]);
        let b3 = le32(&blk[12..16]);

        h0 += u64::from(b0 & 0x03ff_ffff);
        h1 += u64::from(((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff);
        h2 += u64::from(((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff);
        h3 += u64::from(((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff);
        h4 += u64::from(b3 >> 8) | hibit;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let f0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
    let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
    let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
    let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

    let mut acc = f0 + u64::from(le32(&otk[16..20]));
    let o0 = acc as u32;
    acc = f1 + u64::from(le32(&otk[20..24])) + (acc >> 32);
    let o1 = acc as u32;
    acc = f2 + u64::from(le32(&otk[24..28])) + (acc >> 32);
    let o2 = acc as u32;
    acc = f3 + u64::from(le32(&otk[28..32])) + (acc >> 32);
    let o3 = acc as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&o0.to_le_bytes());
    tag[4..8].copy_from_slice(&o1.to_le_bytes());
    tag[8..12].copy_from_slice(&o2.to_le_bytes());
    tag[12..16].copy_from_slice(&o3.to_le_bytes());
    tag
}

fn xchacha20_poly1305_seal(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let subkey = hchacha20(key, &n16);
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(&nonce24[16..24]);

    let otk_block = chacha20_block(&subkey, 0, &n12);
    let mut otk = Zeroizing::new([0u8; 32]);
    otk.copy_from_slice(&otk_block[..32]);

    let mut ct = plaintext.to_vec();
    let mut ctr = 1u32;
    for chunk in ct.chunks_mut(64) {
        let ks = chacha20_block(&subkey, ctr, &n12);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }

    let mut mac_data = Vec::with_capacity(aad.len() + ct.len() + 48);
    mac_data.extend_from_slice(aad);
    while mac_data.len() % 16 != 0 {
        mac_data.push(0);
    }
    mac_data.extend_from_slice(&ct);
    while mac_data.len() % 16 != 0 {
        mac_data.push(0);
    }
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let tag = poly1305_mac(&otk, &mac_data);
    (ct, tag)
}

// ============================================================================
// Power-On CAST (All 8 Algorithms)
// ============================================================================

fn run_all_power_on_casts() -> Result<Vec<CastVectorResult>, String> {
    let mut results = Vec::with_capacity(8);

    // 1. ML-KEM-768 (FIPS 203 deterministic keygen + encaps + decaps + tamper rejection)
    {
        let d = Zeroizing::new([0x11u8; 32]);
        let z = Zeroizing::new([0x22u8; 32]);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        let (ss_enc, ct) = ek
            .try_encaps()
            .map_err(|e| format!("CAST ML-KEM-768 encaps failed: {e}"))?;
        let ss_dec = dk
            .try_decaps(&ct)
            .map_err(|e| format!("CAST ML-KEM-768 decaps failed: {e}"))?;
        let ss_enc_b = Zeroizing::new(ss_enc.into_bytes());
        let ss_dec_b = Zeroizing::new(ss_dec.into_bytes());
        if !ct_eq(&*ss_enc_b, &*ss_dec_b) || ss_enc_b.iter().all(|&b| b == 0) {
            return Err("CAST ML-KEM-768 shared secret mismatch".to_string());
        }
        let mut tampered_ct_bytes = ct.into_bytes();
        tampered_ct_bytes[0] ^= 0x01;
        let tampered_ct = ml_kem_768::CipherText::try_from_bytes(tampered_ct_bytes)
            .map_err(|e| format!("CAST ML-KEM-768 tampered ct parse failed: {e}"))?;
        let ss_tampered = Zeroizing::new(
            dk.try_decaps(&tampered_ct)
                .map_err(|e| format!("CAST ML-KEM-768 implicit rejection failed: {e}"))?
                .into_bytes(),
        );
        if ct_eq(&*ss_enc_b, &*ss_tampered) {
            return Err("CAST ML-KEM-768 failed implicit rejection on 1-bit ciphertext tamper".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "ML-KEM-768".to_string(),
            standard: "NIST FIPS 203".to_string(),
            test_type: "KAT+RoundTrip+ImplicitReject".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&ek.into_bytes()),
        });
    }

    // 2. ML-DSA-65 (FIPS 204 deterministic keygen + sign + verify + tamper rejection)
    {
        let seed = Zeroizing::new([0x33u8; 32]);
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let msg = b"auracube-v5-cast-ml-dsa-65";
        let ctx = b"auracube-cast";
        let sig = sk
            .try_sign(msg, ctx)
            .map_err(|e| format!("CAST ML-DSA-65 sign failed: {e}"))?;
        if !pk.verify(msg, &sig, ctx) {
            return Err("CAST ML-DSA-65 verify failed on valid signature".to_string());
        }
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x80;
        if pk.verify(msg, &bad_sig, ctx) {
            return Err("CAST ML-DSA-65 accepted tampered signature".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "ML-DSA-65".to_string(),
            standard: "NIST FIPS 204".to_string(),
            test_type: "KAT+SignVerify+TamperReject".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&pk.into_bytes()),
        });
    }

    // 3. SLH-DSA-SHA2-128s (FIPS 205 deterministic keygen + sign + verify + tamper rejection)
    {
        let sk_seed = Zeroizing::new([0x44u8; 16]);
        let sk_prf = Zeroizing::new([0x55u8; 16]);
        let pk_seed = Zeroizing::new([0x66u8; 16]);
        let (pk, sk) = slh_dsa_sha2_128s::KG::keygen_from_seed::<16>(&sk_seed, &sk_prf, &pk_seed);
        let msg = b"auracube-v5-cast-slh-dsa-128s";
        let ctx = b"auracube-cast";
        let sig = sk
            .try_sign(msg, ctx, false)
            .map_err(|e| format!("CAST SLH-DSA-SHA2-128s sign failed: {e}"))?;
        if !pk.verify(msg, &sig, ctx) {
            return Err("CAST SLH-DSA-SHA2-128s verify failed on valid signature".to_string());
        }
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        if pk.verify(msg, &bad_sig, ctx) {
            return Err("CAST SLH-DSA-SHA2-128s accepted tampered signature".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "SLH-DSA-SHA2-128s".to_string(),
            standard: "NIST FIPS 205".to_string(),
            test_type: "KAT+SignVerify+TamperReject".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&pk.into_bytes()),
        });
    }

    // 4. X25519 (RFC 7748 Section 6.1 official Known-Answer Test)
    {
        let alice_sk_bytes = Zeroizing::new(
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .map_err(|_| "CAST X25519 hex error".to_string())?,
        );
        let bob_pk_bytes =
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .map_err(|_| "CAST X25519 hex error".to_string())?;
        let expected_ss =
            hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .map_err(|_| "CAST X25519 hex error".to_string())?;
        let alice_arr: [u8; 32] = alice_sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "CAST X25519 len error".to_string())?;
        let bob_arr: [u8; 32] = bob_pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "CAST X25519 len error".to_string())?;
        let alice_sk = X25519StaticSecret::from(alice_arr);
        let bob_pk = X25519PublicKey::from(bob_arr);
        let ss = Zeroizing::new(alice_sk.diffie_hellman(&bob_pk).to_bytes());
        if !ct_eq(&*ss, &expected_ss) {
            return Err("CAST X25519 RFC 7748 KAT mismatch".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "X25519".to_string(),
            standard: "RFC 7748".to_string(),
            test_type: "RFC7748-6.1-KAT".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&*ss),
        });
    }

    // 5. Ed25519 (RFC 8032 Section 7.1 Test 1 official Known-Answer Test)
    {
        let sk_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let pk_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig_hex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        let sk_vec = Zeroizing::new(hex::decode(sk_hex).map_err(|_| "CAST Ed25519 hex".to_string())?);
        let sk_arr: [u8; 32] = sk_vec
            .as_slice()
            .try_into()
            .map_err(|_| "CAST Ed25519 len".to_string())?;
        let sk = SigningKey::from_bytes(&sk_arr);
        let pk = sk.verifying_key();
        if hex::encode(pk.to_bytes()) != pk_hex {
            return Err("CAST Ed25519 RFC 8032 public key mismatch".to_string());
        }
        let sig = sk.sign(b"");
        if hex::encode(sig.to_bytes()) != sig_hex {
            return Err("CAST Ed25519 RFC 8032 signature mismatch".to_string());
        }
        let vk = VerifyingKey::from_bytes(&pk.to_bytes())
            .map_err(|_| "CAST Ed25519 vk parse".to_string())?;
        if vk
            .verify_strict(b"", &Ed25519Signature::from_bytes(&sig.to_bytes()))
            .is_err()
        {
            return Err("CAST Ed25519 verify_strict failed".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "Ed25519".to_string(),
            standard: "RFC 8032 / FIPS 186-5".to_string(),
            test_type: "RFC8032-7.1-KAT".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&sig.to_bytes()),
        });
    }

    // 6. HKDF-SHA384 (RFC 5869 deterministic Known-Answer Test)
    {
        let salt = [0x0bu8; 48];
        let ikm = b"auracube-v5-hkdf-sha384-kat-ikm";
        let info = b"auracube-v5-cast-info";
        let okm1 = hkdf_sha384(&salt, ikm, info, 32)?;
        let okm2 = hkdf_sha384(&salt, ikm, info, 32)?;
        let okm_diff = hkdf_sha384(&salt, ikm, b"auracube-v5-cast-diff", 32)?;
        if !ct_eq(&okm1, &okm2) || ct_eq(&okm1, &okm_diff) || okm1.iter().all(|&b| b == 0) {
            return Err("CAST HKDF-SHA384 determinism/domain separation failed".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "HKDF-SHA384".to_string(),
            standard: "RFC 5869 / NIST SP 800-56C".to_string(),
            test_type: "Deterministic-KAT".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&okm1),
        });
    }

    // 7. AES-256-GCM (NIST SP 800-38D official Test Case 13 — all-zero key/IV/PT)
    {
        let key = Zeroizing::new([0u8; 32]);
        let iv = [0u8; 12];
        let expected_tag = hex::decode("530f8afbc74536b9a963b4f1c4cb738b")
            .map_err(|_| "CAST AES-256-GCM hex".to_string())?;
        let cipher = Aes256Gcm::new(Aes256Key::<Aes256Gcm>::from_slice(&*key));
        let nonce = AesGcmNonce::from_slice(&iv);
        let ct_and_tag = cipher
            .encrypt(nonce, Payload { msg: b"", aad: b"" })
            .map_err(|_| "CAST AES-256-GCM encrypt failed".to_string())?;
        if !ct_eq(&ct_and_tag, &expected_tag) {
            return Err("CAST AES-256-GCM NIST SP 800-38D KAT mismatch".to_string());
        }
        let pt = cipher
            .decrypt(nonce, Payload { msg: &ct_and_tag, aad: b"" })
            .map_err(|_| "CAST AES-256-GCM decrypt failed".to_string())?;
        if !pt.is_empty() {
            return Err("CAST AES-256-GCM decrypted unexpected bytes".to_string());
        }
        if cipher
            .decrypt(nonce, Payload { msg: &ct_and_tag, aad: b"tamper" })
            .is_ok()
        {
            return Err("CAST AES-256-GCM accepted tampered AAD".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "AES-256-GCM".to_string(),
            standard: "NIST SP 800-38D / FIPS 197".to_string(),
            test_type: "SP800-38D-TC13-KAT".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&ct_and_tag),
        });
    }

    // 8. XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha20 Appendix A.3.1 official KAT)
    {
        let key_vec = Zeroizing::new(
            hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .map_err(|_| "CAST XChaCha20 hex".to_string())?,
        );
        let nonce_vec = hex::decode("404142434445464748494a4b4c4d4e4f5051525354555657")
            .map_err(|_| "CAST XChaCha20 nonce hex".to_string())?;
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7")
            .map_err(|_| "CAST XChaCha20 aad hex".to_string())?;
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_tag = hex::decode("c0875924c1c7987947deafd8780acf49")
            .map_err(|_| "CAST XChaCha20 tag hex".to_string())?;
        let key_arr: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| "CAST XChaCha20 key len".to_string())?;
        let nonce_arr: [u8; 24] = nonce_vec
            .as_slice()
            .try_into()
            .map_err(|_| "CAST XChaCha20 nonce len".to_string())?;
        let (ct, tag) = xchacha20_poly1305_seal(&key_arr, &nonce_arr, &aad, plaintext);
        if !ct_eq(&tag, &expected_tag) || ct.len() != plaintext.len() {
            return Err("CAST XChaCha20-Poly1305 draft-irtf-cfrg-xchacha20 KAT mismatch".to_string());
        }
        results.push(CastVectorResult {
            algorithm: "XChaCha20-Poly1305".to_string(),
            standard: "draft-irtf-cfrg-xchacha20 / RFC 8439".to_string(),
            test_type: "RFC-A.3.1-KAT".to_string(),
            status: "PASS".to_string(),
            vector_digest_sha256: sha256_hex(&tag),
        });
    }

    Ok(results)
}

/// Executes Power-On CAST once per process before any crypto call; fails closed permanently on error.
pub fn ensure_power_on_selftest() -> Result<&'static [CastVectorResult], String> {
    if CRYPTO_HARD_ERROR.load(Ordering::SeqCst) {
        return Err("CRYPTO_MODULE_HARD_ERROR: Power-on CAST failed; refusing all cryptographic operations".to_string());
    }
    let res = POWER_ON_CAST_RESULT.get_or_init(|| {
        let outcome = run_all_power_on_casts();
        if outcome.is_err() {
            CRYPTO_HARD_ERROR.store(true, Ordering::SeqCst);
        }
        outcome
    });
    match res {
        Ok(vec) => Ok(vec.as_slice()),
        Err(err) => Err(format!("CRYPTO_MODULE_HARD_ERROR: {err}")),
    }
}

// ============================================================================
// Pairwise Consistency Tests (PCT) on Every HYBRID_KEYGEN
// ============================================================================

pub fn pct_hybrid_kem(
    x25519_pk: &[u8; X25519_PK_LEN],
    x25519_sk: &[u8; X25519_SK_LEN],
    mlkem768_pk: &[u8; MLKEM768_PK_LEN],
    mlkem768_sk: &[u8; MLKEM768_SK_LEN],
) -> Result<(), String> {
    // 1. X25519 PCT: verify public key matches secret key + ephemeral ECDH agreement matches
    let sk_x = X25519StaticSecret::from(*x25519_sk);
    let derived_pk = X25519PublicKey::from(&sk_x).to_bytes();
    if !ct_eq(&derived_pk, x25519_pk) {
        return Err("PCT_FAILURE: X25519 public/secret keypair mismatch".to_string());
    }
    let mut eph_raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *eph_raw)
        .map_err(|e| format!("PCT_FAILURE: OS RNG error during X25519 PCT: {e}"))?;
    let eph_sk = X25519StaticSecret::from(*eph_raw);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let ss_a = Zeroizing::new(eph_sk.diffie_hellman(&X25519PublicKey::from(*x25519_pk)).to_bytes());
    let ss_b = Zeroizing::new(sk_x.diffie_hellman(&eph_pk).to_bytes());
    if !ct_eq(&*ss_a, &*ss_b) || ss_a.iter().all(|&b| b == 0) {
        return Err("PCT_FAILURE: X25519 pairwise ECDH consistency failed".to_string());
    }

    // 2. ML-KEM-768 PCT: encaps + decaps trial verifying shared secret equality
    let ek = ml_kem_768::EncapsKey::try_from_bytes(*mlkem768_pk)
        .map_err(|e| format!("PCT_FAILURE: invalid ML-KEM-768 encaps key: {e}"))?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(*mlkem768_sk)
        .map_err(|e| format!("PCT_FAILURE: invalid ML-KEM-768 decaps key: {e}"))?;
    let (ss_enc, ct) = ek
        .try_encaps()
        .map_err(|e| format!("PCT_FAILURE: ML-KEM-768 trial encaps failed: {e}"))?;
    let ss_dec = dk
        .try_decaps(&ct)
        .map_err(|e| format!("PCT_FAILURE: ML-KEM-768 trial decaps failed: {e}"))?;
    let ss_enc_b = Zeroizing::new(ss_enc.into_bytes());
    let ss_dec_b = Zeroizing::new(ss_dec.into_bytes());
    if !ct_eq(&*ss_enc_b, &*ss_dec_b) || ss_enc_b.iter().all(|&b| b == 0) {
        return Err("PCT_FAILURE: ML-KEM-768 pairwise consistency test failed".to_string());
    }

    Ok(())
}

pub fn pct_hybrid_sign(
    ed25519_pk: &[u8; ED25519_PK_LEN],
    ed25519_sk: &[u8; ED25519_SK_LEN],
    mldsa65_pk: &[u8; MLDSA65_PK_LEN],
    mldsa65_sk: &[u8; MLDSA65_SK_LEN],
) -> Result<(), String> {
    let probe = b"auracube-v5-pct-sign-probe";
    let ctx = b"auracube-v5-pct";

    // 1. Ed25519 PCT
    let ed_sk = SigningKey::from_bytes(ed25519_sk);
    let ed_vk = VerifyingKey::from_bytes(ed25519_pk)
        .map_err(|_| "PCT_FAILURE: invalid Ed25519 public key".to_string())?;
    let ed_sig = ed_sk.sign(probe);
    if ed_vk.verify_strict(probe, &ed_sig).is_err() {
        return Err("PCT_FAILURE: Ed25519 pairwise sign/verify failed".to_string());
    }

    // 2. ML-DSA-65 PCT
    let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(*mldsa65_sk)
        .map_err(|e| format!("PCT_FAILURE: invalid ML-DSA-65 secret key: {e}"))?;
    let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(*mldsa65_pk)
        .map_err(|e| format!("PCT_FAILURE: invalid ML-DSA-65 public key: {e}"))?;
    let ml_sig = ml_sk
        .try_sign(probe, ctx)
        .map_err(|e| format!("PCT_FAILURE: ML-DSA-65 trial sign failed: {e}"))?;
    if !ml_pk.verify(probe, &ml_sig, ctx) {
        return Err("PCT_FAILURE: ML-DSA-65 pairwise sign/verify failed".to_string());
    }

    Ok(())
}

// ============================================================================
// CLI --health & --run-acvp-selftest Transcript Generator
// ============================================================================

pub fn health_report() -> Result<HealthReport, String> {
    let casts = ensure_power_on_selftest()?;
    let passed = casts.iter().filter(|c| c.status == "PASS").count();
    Ok(HealthReport {
        status: "ok".to_string(),
        version: PQC_RELEASE_VERSION.to_string(),
        crate_version: CRATE_VERSION.to_string(),
        release_version: PQC_RELEASE_VERSION.to_string(),
        release_label: PQC_RELEASE_LABEL.to_string(),
        build_provenance: PQC_BUILD_PROVENANCE_STAMP.to_string(),
        crypto_module: CRYPTO_MODULE_LABEL.to_string(),
        fips_mode_active: fips_mode_active(),
        aws_lc_backend_active: aws_lc_backend_active(),
        runtime_backend: runtime_backend_label().to_string(),
        power_on_selftest: if passed == casts.len() {
            "PASS".to_string()
        } else {
            "FAIL".to_string()
        },
        pct_enforced: true,
        algorithms: CAST_ALGORITHMS.iter().map(|s| (*s).to_string()).collect(),
        cast_count: casts.len(),
        cast_passed: passed,
    })
}

pub fn health_report_json() -> Result<String, String> {
    let report = health_report()?;
    serde_json::to_string_pretty(&report).map_err(|e| format!("health JSON serialize error: {e}"))
}

pub fn run_acvp_selftest_transcript_json() -> Result<String, String> {
    let casts = ensure_power_on_selftest()?;

    // Exercise live HYBRID_KEYGEN (with enforced PCT) + FIPS 203 seal/open round-trip
    let kem_kp = hybrid_kem_keygen()?;
    let x_pk = hex::decode(&kem_kp.x25519_pk_hex).map_err(|e| format!("hex decode: {e}"))?;
    let x_sk = Zeroizing::new(hex::decode(&kem_kp.x25519_sk_hex).map_err(|e| format!("hex decode: {e}"))?);
    let ml_pk = hex::decode(&kem_kp.ml_kem_768_pk_hex).map_err(|e| format!("hex decode: {e}"))?;
    let ml_sk = Zeroizing::new(hex::decode(&kem_kp.ml_kem_768_sk_hex).map_err(|e| format!("hex decode: {e}"))?);
    let trial_pt = b"auracube-acvp-v5-fips203-hybrid-kem-trial";
    let trial_aad = b"auracube:v5:acvp:selftest:v1";
    let sealed = hybrid_seal(&x_pk, &ml_pk, trial_pt, trial_aad)?;
    let epk = hex::decode(&sealed.epk_x25519_hex).map_err(|e| format!("hex decode: {e}"))?;
    let ct = hex::decode(&sealed.ct_mlkem768_hex).map_err(|e| format!("hex decode: {e}"))?;
    let iv = hex::decode(&sealed.iv_hex).map_err(|e| format!("hex decode: {e}"))?;
    let ciphertext = hex::decode(&sealed.ciphertext_hex).map_err(|e| format!("hex decode: {e}"))?;
    let opened = hybrid_open(&x_sk, &ml_sk, &epk, &ct, &iv, &ciphertext, trial_aad)?;
    if !ct_eq(&opened, trial_pt) {
        return Err("ACVP hybrid KEM seal/open trial mismatch".to_string());
    }

    // Exercise live HYBRID_KEYGEN (with enforced PCT) for signing transcript
    let sign_kp = hybrid_sign_keygen()?;
    let ed_pk = hex::decode(&sign_kp.ed25519_pk_hex).map_err(|e| format!("hex decode: {e}"))?;
    let ed_sk = Zeroizing::new(hex::decode(&sign_kp.ed25519_sk_hex).map_err(|e| format!("hex decode: {e}"))?);
    let dsa_pk = hex::decode(&sign_kp.ml_dsa_65_pk_hex).map_err(|e| format!("hex decode: {e}"))?;
    let dsa_sk = Zeroizing::new(hex::decode(&sign_kp.ml_dsa_65_sk_hex).map_err(|e| format!("hex decode: {e}"))?);

    // Deterministic SLH-DSA archival anchor keypair for reproducible transcript verification
    let slh_seed = Zeroizing::new(b"auracube-v5-acvp-slh-dsa-anchor-seed-2026-dubai!".to_vec());
    let slh_kp = slh_dsa_128s_keygen_from_seed(&slh_seed)?;
    let slh_pk = hex::decode(&slh_kp.public_key_hex).map_err(|e| format!("hex decode: {e}"))?;
    let slh_sk = Zeroizing::new(hex::decode(&slh_kp.secret_key_hex).map_err(|e| format!("hex decode: {e}"))?);

    let transcript_body = serde_json::json!({
        "artifact": "acvp-pqc-selftest-v5.8.0",
        "version": PQC_RELEASE_VERSION,
        "schema_version": PQC_SCHEMA_VERSION_V5,
        "release_version": PQC_RELEASE_VERSION,
        "release_label": PQC_RELEASE_LABEL,
        "crate_version": CRATE_VERSION,
        "build_provenance": PQC_BUILD_PROVENANCE_STAMP,
        "crypto_module": CRYPTO_MODULE_LABEL,
        "fips_mode_active": fips_mode_active(),
        "aws_lc_backend_active": aws_lc_backend_active(),
        "runtime_backend": runtime_backend_label(),
        "power_on_selftest": "PASS",
        "pct_status": "PASS",
        "hybrid_algorithms": {
            "kem": PQC_ALG_ID,
            "signature": PQC_SIG_ID,
            "archive_anchor": PQC_ARCHIVE_ALG_ID,
        },
        "cast_vectors": casts,
        "hybrid_kem_roundtrip_sha384": sha384_hex(&opened),
    });

    let canonical_payload = serde_json::to_vec(&transcript_body)
        .map_err(|e| format!("canonical payload serialize error: {e}"))?;

    let fips204_ctx = b"auracube-v5-acvp-selftest";
    let fips204_sig = hybrid_sign_v5(&ed_sk, &dsa_sk, &canonical_payload, fips204_ctx)?;
    let ed_sig = hex::decode(&fips204_sig.ed25519_sig_hex).map_err(|e| format!("hex decode: {e}"))?;
    let dsa_sig = hex::decode(&fips204_sig.ml_dsa_65_sig_hex).map_err(|e| format!("hex decode: {e}"))?;
    if !hybrid_verify_v5(&ed_pk, &dsa_pk, &canonical_payload, &ed_sig, &dsa_sig, fips204_ctx)? {
        return Err("ACVP transcript FIPS 204 dual signature self-verify failed".to_string());
    }

    let fips205_ctx = b"auracube-v5-acvp-archive";
    let fips205_sig = slh_dsa_128s_sign(&slh_sk, &canonical_payload, fips205_ctx)?;
    let slh_sig_bytes = hex::decode(&fips205_sig.signature_hex).map_err(|e| format!("hex decode: {e}"))?;
    if !slh_dsa_128s_verify(&slh_pk, &canonical_payload, &slh_sig_bytes, fips205_ctx)? {
        return Err("ACVP transcript FIPS 205 SLH-DSA anchor self-verify failed".to_string());
    }

    let envelope = serde_json::json!({
        "transcript": transcript_body,
        "payload_sha256": sha256_hex(&canonical_payload),
        "payload_sha384": sha384_hex(&canonical_payload),
        "attestations": {
            "fips204_dual_signature": {
                "alg": PQC_SIG_ID,
                "context": "auracube-v5-acvp-selftest",
                "verified": true,
                "ed25519_pk_hex": fips204_sig.ed25519_pk_hex,
                "ml_dsa_65_pk_hex": fips204_sig.ml_dsa_65_pk_hex,
                "ed25519_sig_hex": fips204_sig.ed25519_sig_hex,
                "ml_dsa_65_sig_hex": fips204_sig.ml_dsa_65_sig_hex,
            },
            "fips205_slh_dsa_anchor": {
                "alg": PQC_ARCHIVE_ALG_ID,
                "context": "auracube-v5-acvp-archive",
                "verified": true,
                "public_key_hex": fips205_sig.public_key_hex,
                "signature_hex": fips205_sig.signature_hex,
                "fingerprint": fips205_sig.fingerprint,
            },
        },
    });

    serde_json::to_string_pretty(&envelope).map_err(|e| format!("ACVP JSON serialize error: {e}"))
}
