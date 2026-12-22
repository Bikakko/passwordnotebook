//! HTTP v1 request/response DTOs shared by the remote client and server.
//!
//! All binary fields in JSON bodies use padded RFC 4648 Base64 (via the
//! protocol Base64 serde helpers). URL path identifiers use strict 32-character
//! lowercase hex; `Idempotency-Key` accepts either the same 32-character hex
//! encoding or the 22-character unpadded Base64url encoding of the 16-byte
//! mutation id.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::envelope::EncryptedRecord;
use crate::keyslot::{KeySlot, SlotType};
use crate::{ID_LEN, ProtocolError, ProtocolParams};

pub const MAX_BATCH_RECORDS: usize = 1_000;
pub const MAX_BATCH_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PAGE_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PAGE_LIMIT: usize = 1_000;
pub const DEFAULT_PAGE_LIMIT: usize = 500;
pub const IDEMPOTENCY_KEY_HEX_LEN: usize = ID_LEN * 2;
pub const IDEMPOTENCY_KEY_BASE64URL_LEN: usize = 22;

#[must_use]
pub fn encode_id_hex(id: &[u8; ID_LEN]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(IDEMPOTENCY_KEY_HEX_LEN);
    for byte in id {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

pub fn decode_id_hex(encoded: &str) -> Result<[u8; ID_LEN], ProtocolError> {
    if encoded.len() != IDEMPOTENCY_KEY_HEX_LEN
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ProtocolError::InvalidInput(
            "identifiers must be 32 lowercase hex characters".into(),
        ));
    }
    let mut id = [0u8; ID_LEN];
    for (index, byte) in id.iter_mut().enumerate() {
        let offset = index * 2;
        let high = hex_nibble(encoded.as_bytes()[offset]);
        let low = hex_nibble(encoded.as_bytes()[offset + 1]);
        *byte = (high << 4) | low;
    }
    Ok(id)
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => unreachable!("validated hex character"),
    }
}

pub fn parse_idempotency_key(encoded: &str) -> Result<[u8; ID_LEN], ProtocolError> {
    if encoded.len() == IDEMPOTENCY_KEY_HEX_LEN {
        return decode_id_hex(encoded);
    }
    if encoded.len() != IDEMPOTENCY_KEY_BASE64URL_LEN {
        return Err(ProtocolError::InvalidInput(
            "invalid idempotency key length".into(),
        ));
    }
    if !encoded
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(ProtocolError::InvalidInput(
            "invalid idempotency key characters".into(),
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| ProtocolError::InvalidInput("invalid idempotency key encoding".into()))?;
    let id: [u8; ID_LEN] = decoded.try_into().map_err(|_| {
        ProtocolError::InvalidInput("invalid idempotency key decoded length".into())
    })?;
    if URL_SAFE_NO_PAD.encode(id) != encoded {
        return Err(ProtocolError::InvalidInput(
            "non-canonical idempotency key encoding".into(),
        ));
    }
    Ok(id)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicProtocolParams {
    #[serde(flatten)]
    pub params: ProtocolParams,
    pub min_client_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartRequest {
    pub username: String,
    pub slot_type: SlotType,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub request: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartResponse {
    pub setup_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_token: Option<String>,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishRequest {
    pub setup_id: String,
    pub slot_type: SlotType,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub upload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyResponse {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupMode {
    Empty,
    Migration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupState {
    Provisioning,
    Completed,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    Provisioning,
    Migrating,
    Active,
    Restoring,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupFinishRequest {
    pub mode: SetupMode,
    #[serde(with = "crate::base64_serde::array16")]
    pub vault_id: [u8; ID_LEN],
    pub slots: Vec<KeySlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_manifest: Option<EncryptedRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSummary {
    #[serde(with = "crate::base64_serde::array16")]
    pub vault_id: [u8; ID_LEN],
    pub state: VaultState,
    pub current_revision: u64,
    pub min_retained_revision: u64,
    #[serde(with = "crate::base64_serde::array16")]
    pub restore_epoch: [u8; ID_LEN],
    pub key_version: u64,
    pub password_generation: u64,
    pub recovery_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupFinishResponse {
    pub vault: VaultSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_expires_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupStatusResponse {
    pub setup_id: String,
    pub state: SetupState,
    pub expires_at: u64,
    pub has_master_credential: bool,
    pub has_recovery_credential: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::base64_serde::option_array16"
    )]
    pub vault_id: Option<[u8; ID_LEN]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartRequest {
    pub username: String,
    pub slot_type: SlotType,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub request: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartResponse {
    pub login_id: String,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishRequest {
    pub login_id: String,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub finalization: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub account_id: [u8; ID_LEN],
    #[serde(with = "crate::base64_serde::array16")]
    pub session_id: [u8; ID_LEN],
    pub device_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub access_expires_at: u64,
    pub refresh_expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub access_expires_at: u64,
    pub refresh_expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenancePurpose {
    Migration,
    Import,
    CredentialRotation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthStartRequest {
    pub slot_type: SlotType,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub request: Vec<u8>,
    pub purpose: MaintenancePurpose,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthStartResponse {
    pub login_id: String,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthFinishRequest {
    pub login_id: String,
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub finalization: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthFinishResponse {
    pub maintenance_token: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateStartRequest {
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub request: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateStartResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub rotation_id: [u8; ID_LEN],
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateFinishRequest {
    #[serde(with = "crate::base64_serde::array16")]
    pub rotation_id: [u8; ID_LEN],
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub upload: Vec<u8>,
    pub slot: KeySlot,
    pub expected_credential_generation: u64,
    pub expected_slot_generation: u64,
    pub expected_key_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateFinishResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub rotation_id: [u8; ID_LEN],
    pub slot_type: SlotType,
    pub vault: VaultSummary,
    pub slot: KeySlot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSummary {
    #[serde(with = "crate::base64_serde::array16")]
    pub session_id: [u8; ID_LEN],
    pub device_id: String,
    pub device_name: String,
    pub slot_type: SlotType,
    pub current: bool,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refreshed_at: Option<u64>,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicesResponse {
    pub devices: Vec<DeviceSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAccountRequest {
    pub confirm: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySlotsResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub vault_id: [u8; ID_LEN],
    pub key_version: u64,
    pub slots: Vec<KeySlot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutRecordRequest {
    pub base_manifest_version: u64,
    pub base_version: u64,
    pub record: EncryptedRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutRecordResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub mutation_id: [u8; ID_LEN],
    pub vault_revision: u64,
    #[serde(with = "crate::base64_serde::array16")]
    pub record_id: [u8; ID_LEN],
    pub record_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchChange {
    #[serde(with = "crate::base64_serde::array16")]
    pub record_id: [u8; ID_LEN],
    pub base_version: u64,
    pub record: EncryptedRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchWriteRequest {
    #[serde(with = "crate::base64_serde::array16")]
    pub mutation_id: [u8; ID_LEN],
    pub base_manifest_version: u64,
    pub changes: Vec<BatchChange>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchChangeResult {
    #[serde(with = "crate::base64_serde::array16")]
    pub record_id: [u8; ID_LEN],
    pub record_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchWriteResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub mutation_id: [u8; ID_LEN],
    pub vault_revision: u64,
    pub results: Vec<BatchChangeResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotResponse {
    pub snapshot_revision: u64,
    #[serde(with = "crate::base64_serde::array16")]
    pub restore_epoch: [u8; ID_LEN],
    pub min_retained_revision: u64,
    pub records: Vec<EncryptedRecord>,
    pub has_more: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::base64_serde::option_array16"
    )]
    pub next_after_record_id: Option<[u8; ID_LEN]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionRecord {
    pub change_revision: u64,
    pub record: EncryptedRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub restore_epoch: [u8; ID_LEN],
    pub records: Vec<RevisionRecord>,
    pub next_cursor: u64,
    pub latest_revision: u64,
    pub has_more: bool,
    pub snapshot_required: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceOperationState {
    Staged,
    Uploading,
    Activating,
    Completed,
    Aborted,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationStartRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<MaintenancePurpose>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationStartResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub operation_id: [u8; ID_LEN],
    #[serde(with = "crate::base64_serde::array16")]
    pub vault_id: [u8; ID_LEN],
    pub state: MaintenanceOperationState,
    pub lease_expires_at: u64,
    pub expected_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedChunk {
    pub sequence: u64,
    #[serde(with = "crate::base64_serde::array32")]
    pub chunk_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationStatusResponse {
    #[serde(with = "crate::base64_serde::array16")]
    pub operation_id: [u8; ID_LEN],
    #[serde(with = "crate::base64_serde::array16")]
    pub vault_id: [u8; ID_LEN],
    pub state: MaintenanceOperationState,
    pub lease_expires_at: u64,
    pub expected_revision: u64,
    pub received_chunks: Vec<AcceptedChunk>,
    pub missing_sequences: Vec<u64>,
    pub next_sequence: u64,
    pub staged_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_revision: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationHeartbeatResponse {
    pub lease_expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationChunkRequest {
    pub records: Vec<EncryptedRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationChunkResponse {
    pub sequence: u64,
    #[serde(with = "crate::base64_serde::array32")]
    pub chunk_hash: [u8; 32],
    pub received_chunks: usize,
    pub staged_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationActivateResponse {
    pub vault: VaultSummary,
    pub final_revision: u64,
    pub revisions_written: u64,
    pub records_written: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictDetail {
    #[serde(with = "crate::base64_serde::array16")]
    pub record_id: [u8; ID_LEN],
    pub current_version: u64,
    pub current_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<ConflictDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflicts: Option<Vec<ConflictDetail>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsTicketRequest {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsTicketResponse {
    pub ticket: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum VaultNotification {
    VaultChanged {
        #[serde(with = "crate::base64_serde::array16")]
        vault_id: [u8; ID_LEN],
        latest_revision: u64,
        #[serde(with = "crate::base64_serde::array16")]
        restore_epoch: [u8; ID_LEN],
    },
    VaultStateChanged {
        #[serde(with = "crate::base64_serde::array16")]
        vault_id: [u8; ID_LEN],
        state: VaultState,
        latest_revision: u64,
        #[serde(with = "crate::base64_serde::array16")]
        restore_epoch: [u8; ID_LEN],
    },
}

impl ErrorResponse {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retry_after_seconds: None,
            conflict: None,
            conflicts: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_id_roundtrip_and_strict_lowercase() {
        let id = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let encoded = encode_id_hex(&id);
        assert_eq!(encoded, "00112233445566778899aabbccddeeff");
        assert_eq!(decode_id_hex(&encoded).unwrap(), id);
        assert!(decode_id_hex(&encoded.to_ascii_uppercase()).is_err());
        assert!(decode_id_hex("short").is_err());
    }

    #[test]
    fn idempotency_key_accepts_hex_and_base64url_only() {
        let id = [0xAB; ID_LEN];
        let hex_encoded = encode_id_hex(&id);
        assert_eq!(parse_idempotency_key(&hex_encoded).unwrap(), id);
        let base64_encoded = URL_SAFE_NO_PAD.encode(id);
        assert_eq!(base64_encoded.len(), IDEMPOTENCY_KEY_BASE64URL_LEN);
        assert_eq!(parse_idempotency_key(&base64_encoded).unwrap(), id);
        assert!(parse_idempotency_key("not-a-key").is_err());
        assert!(parse_idempotency_key(&hex_encoded.to_ascii_uppercase()).is_err());
        assert!(parse_idempotency_key(&format!("{base64_encoded}=")).is_err());
    }

    #[test]
    fn non_canonical_or_invalid_base64_is_rejected() {
        let slot = KeySlot::seal_dek(
            &[0x55; 64],
            [7; ID_LEN],
            SlotType::Master,
            1,
            1,
            1,
            &[0x66; 32],
        )
        .unwrap();
        let mut value = serde_json::to_value(&slot).unwrap();
        let canonical = value["salt"].as_str().unwrap().to_owned();
        assert!(canonical.ends_with("=="));
        let mut non_canonical = canonical.clone();
        non_canonical.replace_range(canonical.len() - 3..canonical.len() - 2, "B");
        value["salt"] = serde_json::Value::String(non_canonical);
        assert!(serde_json::from_value::<KeySlot>(value.clone()).is_err());
        value["salt"] = serde_json::Value::String("not base64!".into());
        assert!(serde_json::from_value::<KeySlot>(value.clone()).is_err());
        value["salt"] = serde_json::Value::String(format!("{canonical}\n"));
        assert!(serde_json::from_value::<KeySlot>(value).is_err());
    }

    #[test]
    fn dto_binary_fields_are_base64() {
        let record = EncryptedRecord {
            schema_version: crate::SCHEMA_VERSION,
            vault_id: [1; ID_LEN],
            record_id: [2; ID_LEN],
            record_kind: crate::envelope::RecordKind::Entry,
            operation: crate::envelope::Operation::Upsert,
            mutation_id: [3; ID_LEN],
            key_version: 1,
            record_version: 1,
            nonce: [4; 12],
            ciphertext: vec![5; 16],
        };
        let request = PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record,
        };
        let value = serde_json::to_value(&request).unwrap();
        assert!(value["record"]["vault_id"].is_string());
        assert_eq!(
            serde_json::from_value::<PutRecordRequest>(value).unwrap(),
            request
        );
    }

    #[test]
    fn nested_dtos_reject_unknown_fields() {
        let record = EncryptedRecord {
            schema_version: crate::SCHEMA_VERSION,
            vault_id: [1; ID_LEN],
            record_id: [2; ID_LEN],
            record_kind: crate::envelope::RecordKind::Entry,
            operation: crate::envelope::Operation::Upsert,
            mutation_id: [3; ID_LEN],
            key_version: 1,
            record_version: 1,
            nonce: [4; 12],
            ciphertext: vec![5; 16],
        };
        let mut record_value = serde_json::to_value(&record).unwrap();
        record_value["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<EncryptedRecord>(record_value).is_err());

        let slot = KeySlot::seal_dek(
            &[0x55; 64],
            [7; ID_LEN],
            SlotType::Master,
            1,
            1,
            1,
            &[0x66; 32],
        )
        .unwrap();
        let mut slot_value = serde_json::to_value(&slot).unwrap();
        slot_value["extra_slot"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<KeySlot>(slot_value).is_err());
        let mut slot_value = serde_json::to_value(&slot).unwrap();
        slot_value["ksf_params"]["extra_ksf"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<KeySlot>(slot_value).is_err());
        let mut slot_value = serde_json::to_value(&slot).unwrap();
        slot_value["hkdf_params"]["extra_hkdf"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<KeySlot>(slot_value).is_err());

        let params = crate::ProtocolParams::v0_0_0();
        let mut params_value = serde_json::to_value(&params).unwrap();
        params_value["extra_param"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<crate::ProtocolParams>(params_value).is_err());

        let public = PublicProtocolParams {
            params,
            min_client_version: "0.0.0".into(),
        };
        let mut public_value = serde_json::to_value(&public).unwrap();
        assert_eq!(
            serde_json::from_value::<PublicProtocolParams>(public_value.clone()).unwrap(),
            public
        );
        public_value["extra_public"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<PublicProtocolParams>(public_value).is_err());
    }

    #[test]
    fn rotation_and_device_dtos_are_strict_and_base64() {
        assert_eq!(
            serde_json::to_string(&MaintenancePurpose::CredentialRotation).unwrap(),
            "\"credential_rotation\""
        );
        let slot = KeySlot::seal_dek(
            &[0x55; 64],
            [7; ID_LEN],
            SlotType::Master,
            2,
            1,
            2,
            &[0x66; 32],
        )
        .unwrap();
        let finish = RotateFinishRequest {
            rotation_id: [3; ID_LEN],
            upload: vec![1, 2, 3],
            slot: slot.clone(),
            expected_credential_generation: 1,
            expected_slot_generation: 1,
            expected_key_version: 1,
        };
        let mut value = serde_json::to_value(&finish).unwrap();
        assert!(value["rotation_id"].is_string());
        assert!(value["upload"].is_string());
        assert_eq!(
            serde_json::from_value::<RotateFinishRequest>(value.clone()).unwrap(),
            finish
        );
        value["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<RotateFinishRequest>(value).is_err());

        let response = RotateFinishResponse {
            rotation_id: [3; ID_LEN],
            slot_type: SlotType::Master,
            vault: VaultSummary {
                vault_id: [7; ID_LEN],
                state: VaultState::Active,
                current_revision: 1,
                min_retained_revision: 0,
                restore_epoch: [8; ID_LEN],
                key_version: 1,
                password_generation: 2,
                recovery_generation: 1,
            },
            slot,
        };
        let mut value = serde_json::to_value(&response).unwrap();
        assert!(value["rotation_id"].is_string());
        assert_eq!(
            serde_json::from_value::<RotateFinishResponse>(value.clone()).unwrap(),
            response
        );
        value["slot"]["extra_slot"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<RotateFinishResponse>(value).is_err());

        let device = DeviceSummary {
            session_id: [4; ID_LEN],
            device_id: "device-1".into(),
            device_name: "Device One".into(),
            slot_type: SlotType::Master,
            current: true,
            created_at: 10,
            last_refreshed_at: None,
            expires_at: 20,
        };
        let devices = DevicesResponse {
            devices: vec![device],
        };
        let mut value = serde_json::to_value(&devices).unwrap();
        assert!(value["devices"][0]["session_id"].is_string());
        assert_eq!(
            serde_json::from_value::<DevicesResponse>(value.clone()).unwrap(),
            devices
        );
        value["devices"][0]["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<DevicesResponse>(value).is_err());
    }

    #[test]
    fn ws_ticket_dtos_are_strict() {
        let request: WsTicketRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(request, WsTicketRequest::default());
        assert!(serde_json::from_str::<WsTicketRequest>(r#"{"extra":true}"#).is_err());

        let response = WsTicketResponse {
            ticket: "0123456789abcdef".into(),
            expires_at: 1_700_000_060,
        };
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 2);
        assert!(value["ticket"].is_string());
        assert!(value["expires_at"].is_u64());
        assert_eq!(
            serde_json::from_value::<WsTicketResponse>(value.clone()).unwrap(),
            response
        );
        let mut extra = value;
        extra["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<WsTicketResponse>(extra).is_err());
    }

    #[test]
    fn vault_notifications_roundtrip_and_reject_unknown_fields() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;

        let vault_id = [0x11; ID_LEN];
        let restore_epoch = [0x22; ID_LEN];
        let changed = VaultNotification::VaultChanged {
            vault_id,
            latest_revision: 7,
            restore_epoch,
        };
        let value = serde_json::to_value(&changed).unwrap();
        assert_eq!(value["type"], "vault_changed");
        assert_eq!(
            value["vault_id"],
            serde_json::Value::String(STANDARD.encode(vault_id))
        );
        assert_eq!(
            value["restore_epoch"],
            serde_json::Value::String(STANDARD.encode(restore_epoch))
        );
        assert_eq!(value["latest_revision"], 7);
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert_eq!(
            serde_json::from_value::<VaultNotification>(value.clone()).unwrap(),
            changed
        );
        let mut extra = value.clone();
        extra["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<VaultNotification>(extra).is_err());
        let mut wrong = value;
        wrong["state"] = serde_json::Value::String("active".into());
        assert!(serde_json::from_value::<VaultNotification>(wrong).is_err());

        let state_changed = VaultNotification::VaultStateChanged {
            vault_id,
            state: VaultState::Migrating,
            latest_revision: 0,
            restore_epoch,
        };
        let value = serde_json::to_value(&state_changed).unwrap();
        assert_eq!(value["type"], "vault_state_changed");
        assert_eq!(value["state"], "migrating");
        assert_eq!(value.as_object().unwrap().len(), 5);
        assert_eq!(
            serde_json::from_value::<VaultNotification>(value.clone()).unwrap(),
            state_changed
        );
        let mut extra = value.clone();
        extra["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<VaultNotification>(extra).is_err());
        let mut bad_state = value.clone();
        bad_state["state"] = serde_json::Value::String("paused".into());
        assert!(serde_json::from_value::<VaultNotification>(bad_state).is_err());
        let mut bad_b64 = value;
        bad_b64["vault_id"] = serde_json::Value::String("not-base64".into());
        assert!(serde_json::from_value::<VaultNotification>(bad_b64).is_err());
        let mut unknown_type = serde_json::to_value(&state_changed).unwrap();
        unknown_type["type"] = serde_json::Value::String("vault_deleted".into());
        assert!(serde_json::from_value::<VaultNotification>(unknown_type).is_err());
    }
}
