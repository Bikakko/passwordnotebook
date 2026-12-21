//! Versioned protocol primitives shared by the online client and server.
//!
//! This crate contains no password or vault secrets and performs no storage or
//! transport. It defines the canonical AAD encoding, record envelope, key slot
//! wrapping and the fixed OPAQUE suite/KSF parameters used by the 0.0.0
//! validation slice.

pub mod api;
mod base64_serde;
pub mod envelope;
pub mod keyslot;
pub mod opaque;

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Nonce as AeadNonce, Payload};
use aes_gcm::{Aes256Gcm, Key};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keyslot::{HkdfParams, KsfParams};

pub const PROTOCOL_VERSION: u16 = 1;
pub const SCHEMA_VERSION: u16 = 1;
pub const SUITE_ID: u16 = 1;
pub const OPRF_KEY_ID: u16 = 1;

pub const ID_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const SALT_LEN: usize = 16;

pub const MAX_RECORD_PLAINTEXT_BYTES: usize = 192 * 1024;
pub const MAX_RECORD_CIPHERTEXT_BYTES: usize = 256 * 1024;

pub const AAD_DOMAIN: &[u8] = b"PNBS/1";

/// Argon2id parameters used by OPAQUE's key stretching function.
///
/// These match the portable `.pkk` defaults so the 0.0.0 slice uses one fixed,
/// explicitly pinned KSF baseline.
pub const KSF_M_COST_KIB: u32 = 65_536;
pub const KSF_T_COST: u32 = 3;
pub const KSF_P_COST: u32 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    InvalidVersion,
    InvalidSuite,
    InvalidParams,
    InvalidKeySlot,
    InvalidRecord,
    RecordTooLarge,
    Authentication,
    Random,
    InvalidInput(String),
    Opaque(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion => f.write_str("unsupported protocol or schema version"),
            Self::InvalidSuite => f.write_str("unsupported suite or OPRF key id"),
            Self::InvalidParams => f.write_str("invalid KSF/HKDF parameters"),
            Self::InvalidKeySlot => f.write_str("invalid key slot"),
            Self::InvalidRecord => f.write_str("invalid record envelope"),
            Self::RecordTooLarge => f.write_str("record exceeds size limit"),
            Self::Authentication => f.write_str("authenticated encryption failed"),
            Self::Random => f.write_str("random number generation failed"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Opaque(_) => f.write_str("OPAQUE protocol error"),
        }
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolParams {
    pub protocol_version: u16,
    pub schema_version: u16,
    pub suite_id: u16,
    pub oprf_key_id: u16,
    pub ksf_params: KsfParams,
    pub hkdf_params: HkdfParams,
    pub max_record_plaintext_bytes: u32,
    pub max_record_ciphertext_bytes: u32,
}

impl ProtocolParams {
    #[must_use]
    pub fn v0_0_0() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            schema_version: SCHEMA_VERSION,
            suite_id: SUITE_ID,
            oprf_key_id: OPRF_KEY_ID,
            ksf_params: KsfParams::default(),
            hkdf_params: HkdfParams::default(),
            max_record_plaintext_bytes: MAX_RECORD_PLAINTEXT_BYTES as u32,
            max_record_ciphertext_bytes: MAX_RECORD_CIPHERTEXT_BYTES as u32,
        }
    }
}

pub fn random_array<const N: usize>() -> Result<[u8; N], ProtocolError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| ProtocolError::Random)?;
    Ok(bytes)
}

/// Canonical length-prefixed binary encoding. Every field is length-prefixed
/// with a u32 little-endian length to avoid ambiguous concatenation.
pub(crate) struct CanonicalEncoder {
    bytes: Vec<u8>,
}

impl CanonicalEncoder {
    pub(crate) fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub(crate) fn push_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub(crate) fn push_u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn push_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn push_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn push_bytes(&mut self, value: &[u8]) {
        let len = u32::try_from(value.len()).expect("canonical field exceeds u32 length");
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(value);
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

fn cipher(key: &[u8; KEY_LEN]) -> Result<Aes256Gcm, ProtocolError> {
    let key = Key::<Aes256Gcm>::try_from(&key[..]).map_err(|_| ProtocolError::InvalidParams)?;
    Ok(Aes256Gcm::new(&key))
}

fn nonce(bytes: &[u8; NONCE_LEN]) -> Result<AeadNonce<Aes256Gcm>, ProtocolError> {
    AeadNonce::<Aes256Gcm>::try_from(&bytes[..]).map_err(|_| ProtocolError::InvalidParams)
}

pub(crate) fn aes_seal(
    key: &[u8; KEY_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    cipher(key)?
        .encrypt(&nonce(nonce_bytes)?, Payload { msg: plaintext, aad })
        .map_err(|_| ProtocolError::Authentication)
}

pub(crate) fn aes_open(
    key: &[u8; KEY_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let plaintext = cipher(key)?
        .decrypt(&nonce(nonce_bytes)?, Payload { msg: ciphertext, aad })
        .map_err(|_| ProtocolError::Authentication)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_params_are_fixed() {
        let params = ProtocolParams::v0_0_0();
        assert_eq!(params.protocol_version, PROTOCOL_VERSION);
        assert_eq!(params.suite_id, SUITE_ID);
        assert_eq!(params.oprf_key_id, OPRF_KEY_ID);
        assert_eq!(params.ksf_params, KsfParams::default());
        assert_eq!(params.hkdf_params, HkdfParams::default());
        assert_eq!(
            (KSF_M_COST_KIB, KSF_T_COST, KSF_P_COST),
            (65_536, 3, 4)
        );
        assert_eq!(MAX_RECORD_PLAINTEXT_BYTES, 192 * 1024);
        assert_eq!(MAX_RECORD_CIPHERTEXT_BYTES, 256 * 1024);
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(SCHEMA_VERSION, 1);
        assert_eq!(SUITE_ID, 1);
        assert_eq!(OPRF_KEY_ID, 1);
    }

    #[test]
    fn canonical_encoder_length_prefixes_fields() {
        let mut encoder = CanonicalEncoder::new();
        encoder.push_bytes(b"ab");
        encoder.push_bytes(b"c");
        assert_eq!(encoder.finish(), vec![2, 0, 0, 0, b'a', b'b', 1, 0, 0, 0, b'c']);
    }
}
