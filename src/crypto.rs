//! Centralized cryptographic primitives for AegisWOL v1:
//! IETF ChaCha20-Poly1305 (RFC 8439), domain-separated AAD, strict outer envelope codec,
//! and zeroizing PSK container.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde_json::{json, Value};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::validators::{
    as_strict_i64, b64_decode_strict, b64_encode, parse_strict_json_object, validate_client_id,
    MAX_INNER_PLAINTEXT_BYTES,
};

pub const PROTOCOL_VERSION: i64 = 1;
pub const PSK_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const REQ_NONCE_BYTES: usize = 16;

pub const MAX_CIPHERTEXT_BYTES: usize = MAX_INNER_PLAINTEXT_BYTES + TAG_BYTES;
pub const MAX_CIPHERTEXT_B64_LEN: usize = MAX_CIPHERTEXT_BYTES.div_ceil(3) * 4;

pub const AAD_POLL_REQUEST: &str = "client-poll-request";
pub const AAD_POLL_RESPONSE: &str = "client-poll-response";
pub const AAD_REPORT_REQUEST: &str = "client-report-request";
pub const AAD_REPORT_RESPONSE: &str = "client-report-response";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidPsk(String),
    InvalidEnvelope(String),
    AuthenticationFailed,
    RngFailed(String),
    InvalidPlaintext(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPsk(m) => write!(f, "invalid PSK: {m}"),
            Self::InvalidEnvelope(m) => write!(f, "invalid envelope: {m}"),
            Self::AuthenticationFailed => write!(f, "AEAD authentication failed"),
            Self::RngFailed(m) => write!(f, "CSPRNG error: {m}"),
            Self::InvalidPlaintext(m) => write!(f, "invalid plaintext: {m}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// 32-byte Pre-Shared Key that wipes itself from memory on Drop and never prints in Debug.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Psk([u8; PSK_BYTES]);

impl Psk {
    pub fn from_base64(b64: &str) -> Result<Self, CryptoError> {
        let trimmed = b64.trim();
        // `decoded` holds the raw 32-byte key on the heap. Wrap it so it is wiped on
        // every path (including early returns), not just when `Psk` itself is dropped.
        let decoded = Zeroizing::new(
            b64_decode_strict(trimmed, Some(64), Some(PSK_BYTES), None, None)
                .map_err(|e| CryptoError::InvalidPsk(e.message))?,
        );
        let mut arr = [0u8; PSK_BYTES];
        arr.copy_from_slice(&decoded[..]);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; PSK_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Psk([REDACTED])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuterEnvelope {
    pub version: i64,
    pub client_id: String,
    pub nonce: [u8; NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

/// Fill a buffer using the OS CSPRNG (`getrandom(2)` on Linux >= 3.17 with `/dev/urandom` fallback).
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(dest).map_err(|e| CryptoError::RngFailed(e.to_string()))
}

/// Generate a fresh 12-byte ChaCha20-Poly1305 nonce.
pub fn random_envelope_nonce() -> Result<[u8; NONCE_BYTES], CryptoError> {
    let mut nonce = [0u8; NONCE_BYTES];
    fill_random(&mut nonce)?;
    Ok(nonce)
}

/// Generate a fresh >=16-byte `req_nonce` encoded with RFC 4648 standard Base64.
pub fn random_req_nonce_b64() -> Result<String, CryptoError> {
    let mut raw = [0u8; REQ_NONCE_BYTES];
    fill_random(&mut raw)?;
    Ok(b64_encode(&raw))
}

/// Build domain-separated AAD: `b"AEGISWOL1\x00<direction_domain>\x00<client_id>"`.
pub fn build_aad(direction_domain: &str, client_id: &str) -> Result<Vec<u8>, CryptoError> {
    if !matches!(
        direction_domain,
        AAD_POLL_REQUEST | AAD_POLL_RESPONSE | AAD_REPORT_REQUEST | AAD_REPORT_RESPONSE
    ) {
        return Err(CryptoError::InvalidEnvelope(format!(
            "unknown AAD domain: {direction_domain}"
        )));
    }
    validate_client_id(client_id).map_err(|e| CryptoError::InvalidEnvelope(e.message))?;

    let mut aad = Vec::with_capacity(10 + direction_domain.len() + 1 + client_id.len());
    aad.extend_from_slice(b"AEGISWOL1\x00");
    aad.extend_from_slice(direction_domain.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(client_id.as_bytes());
    Ok(aad)
}

/// Encrypt plaintext with ChaCha20-Poly1305 and serialize outer JSON envelope bytes.
pub fn seal_envelope_with_nonce(
    psk: &Psk,
    client_id: &str,
    direction_domain: &str,
    plaintext: &[u8],
    nonce: [u8; NONCE_BYTES],
) -> Result<Value, CryptoError> {
    if plaintext.is_empty() || plaintext.len() > MAX_INNER_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidPlaintext(
            "plaintext length must be between 1 and 16384 bytes".into(),
        ));
    }
    let aad = build_aad(direction_domain, client_id)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(psk.as_bytes()));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(json!({
        "v": PROTOCOL_VERSION,
        "client_id": client_id,
        "nonce": b64_encode(&nonce),
        "ciphertext": b64_encode(&ct),
    }))
}

pub fn seal_envelope(
    psk: &Psk,
    client_id: &str,
    direction_domain: &str,
    plaintext: &[u8],
) -> Result<Value, CryptoError> {
    let nonce = random_envelope_nonce()?;
    seal_envelope_with_nonce(psk, client_id, direction_domain, plaintext, nonce)
}

/// Strictly parse outer JSON envelope enforcing exact key set, version, client_id, and canonical Base64.
pub fn parse_outer_envelope(raw_json: &[u8]) -> Result<OuterEnvelope, CryptoError> {
    let obj =
        parse_strict_json_object(raw_json).map_err(|e| CryptoError::InvalidEnvelope(e.message))?;

    if obj.len() != 4
        || !obj.contains_key("v")
        || !obj.contains_key("client_id")
        || !obj.contains_key("nonce")
        || !obj.contains_key("ciphertext")
    {
        return Err(CryptoError::InvalidEnvelope(
            "envelope keys must be exactly v, client_id, nonce, ciphertext".into(),
        ));
    }

    let version = as_strict_i64(&obj["v"])
        .ok_or_else(|| CryptoError::InvalidEnvelope("v must be an integer".into()))?;
    if version != PROTOCOL_VERSION {
        return Err(CryptoError::InvalidEnvelope(
            "unsupported protocol version".into(),
        ));
    }

    let client_id = obj["client_id"]
        .as_str()
        .ok_or_else(|| CryptoError::InvalidEnvelope("client_id must be a string".into()))?;
    validate_client_id(client_id).map_err(|e| CryptoError::InvalidEnvelope(e.message))?;

    let nonce_str = obj["nonce"]
        .as_str()
        .ok_or_else(|| CryptoError::InvalidEnvelope("nonce must be a string".into()))?;
    let nonce_vec = b64_decode_strict(nonce_str, Some(32), Some(NONCE_BYTES), None, None)
        .map_err(|e| CryptoError::InvalidEnvelope(format!("invalid nonce: {e}")))?;
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&nonce_vec);

    let ct_str = obj["ciphertext"]
        .as_str()
        .ok_or_else(|| CryptoError::InvalidEnvelope("ciphertext must be a string".into()))?;
    let ciphertext = b64_decode_strict(
        ct_str,
        Some(MAX_CIPHERTEXT_B64_LEN),
        None,
        Some(TAG_BYTES + 1),
        Some(MAX_CIPHERTEXT_BYTES),
    )
    .map_err(|e| CryptoError::InvalidEnvelope(format!("invalid ciphertext: {e}")))?;

    Ok(OuterEnvelope {
        version,
        client_id: client_id.to_owned(),
        nonce,
        ciphertext,
    })
}

/// Authenticate and decrypt an outer envelope with ChaCha20-Poly1305.
pub fn open_envelope(
    psk: &Psk,
    envelope: &OuterEnvelope,
    direction_domain: &str,
) -> Result<Vec<u8>, CryptoError> {
    let aad = build_aad(direction_domain, &envelope.client_id)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(psk.as_bytes()));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    if plaintext.len() > MAX_INNER_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidPlaintext(
            "decrypted plaintext exceeds maximum size".into(),
        ));
    }
    Ok(plaintext)
}

/// Constant-time equality comparison for strings/nonces.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
