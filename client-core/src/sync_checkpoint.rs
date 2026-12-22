//! Strict versioned sync checkpoint and synchronous local state store.
//!
//! The checkpoint contains only sync high-water metadata: the normalized
//! server origin, account/vault identifiers, credential/key generations, the
//! restore epoch, the applied revision cursor and the highest known record
//! version per record identifier. It never stores the DEK, tokens, record
//! plaintext, ciphertext or payloads. Encoding/decoding buffers are zeroized,
//! malformed payloads are rejected strictly, and the store boundary mirrors
//! the protected secret store contract with fixed safe error text.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use pnb_protocol::ID_LEN;
use pnb_protocol::envelope::MANIFEST_RECORD_ID;
use zeroize::Zeroizing;

use crate::secret_store::validate_origin;

/// Current version of the binary sync checkpoint payload.
pub const SYNC_CHECKPOINT_VERSION: u16 = 1;
/// Hard upper bound for one encoded checkpoint payload.
pub const MAX_SYNC_CHECKPOINT_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound for the number of record version entries in a checkpoint.
pub const MAX_SYNC_CHECKPOINT_RECORDS: usize = 100_000;

const SYNC_CHECKPOINT_MAGIC: [u8; 4] = *b"PNBS";
const MAX_ORIGIN_BYTES: usize = 256;

/// Safe, fixed-reason checkpoint codec errors. No payload bytes or backend
/// text are included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncCheckpointError {
    /// The encoded payload is malformed or violates a checkpoint invariant.
    InvalidFormat(&'static str),
    /// The encoded payload exceeds MAX_SYNC_CHECKPOINT_BYTES.
    TooLarge,
    /// The record version map exceeds MAX_SYNC_CHECKPOINT_RECORDS.
    TooManyRecords,
}

impl fmt::Display for SyncCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(reason) => write!(f, "invalid sync checkpoint: {reason}"),
            Self::TooLarge => f.write_str("sync checkpoint exceeds the size limit"),
            Self::TooManyRecords => f.write_str("sync checkpoint has too many records"),
        }
    }
}

impl std::error::Error for SyncCheckpointError {}

/// Errors returned by a SyncStateStore backend.
///
/// Variants carry no payload or backend error text: implementations must not
/// leak checkpoint bytes through diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncStateStoreError {
    /// The protected sync state store is not available on this device.
    Unavailable,
    /// The OS denied access to the protected sync state store.
    AccessDenied,
    /// The protected sync state store could not be read or written.
    Io,
    /// The stored sync checkpoint failed authentication or is malformed.
    Corrupt,
    /// A fixed, caller-provided safe reason.
    Other(&'static str),
}

impl fmt::Display for SyncStateStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("protected sync state store is unavailable"),
            Self::AccessDenied => f.write_str("protected sync state store access denied"),
            Self::Io => f.write_str("protected sync state store I/O failure"),
            Self::Corrupt => f.write_str("protected sync state store payload is invalid"),
            Self::Other(reason) => write!(f, "protected sync state store error: {reason}"),
        }
    }
}

impl std::error::Error for SyncStateStoreError {}

/// Synchronous, object-safe boundary for the protected high-water checkpoint.
///
/// # Contract
///
/// The production implementation injected by the Windows layer (for example
/// DPAPI CurrentUser or an equivalent OS-protected store) must:
///
/// - authenticate and encrypt the checkpoint at rest, so callers can treat
///   the returned bytes as confidential even though they are the plaintext
///   checkpoint encoding;
/// - replace the stored value atomically so a crash cannot leave a partial
///   payload and a failed store cannot overwrite the previous checkpoint;
/// - remove the stored value on clear;
/// - return errors that never contain checkpoint bytes or backend error text.
///
/// Like SecretStore, all load/store/clear calls are synchronous and are made
/// while holding the session or sync engine state mutex; no network await is
/// performed inside them. Future Win32/DPAPI integration must not call
/// operations that touch the checkpoint store directly on the Win32 UI thread.
pub trait SyncStateStore: Send + Sync {
    /// Loads the protected checkpoint payload, or None when nothing is stored.
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SyncStateStoreError>;

    /// Atomically replaces the protected checkpoint payload.
    fn store(&self, payload: &[u8]) -> Result<(), SyncStateStoreError>;

    /// Removes the protected checkpoint payload.
    fn clear(&self) -> Result<(), SyncStateStoreError>;
}

/// In-memory SyncStateStore for tests and wiring checks.
///
/// Stored bytes are replaced/cleared under a mutex and the previous buffer is
/// dropped as Zeroizing, so stale copies are wiped. Debug only reports
/// whether a payload is present.
pub struct MemorySyncStateStore {
    payload: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl MemorySyncStateStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            payload: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Zeroizing<Vec<u8>>>> {
        self.payload
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Default for MemorySyncStateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncStateStore for MemorySyncStateStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SyncStateStoreError> {
        let guard = self.lock();
        Ok(guard
            .as_ref()
            .map(|payload| Zeroizing::new(payload.to_vec())))
    }

    fn store(&self, payload: &[u8]) -> Result<(), SyncStateStoreError> {
        let mut guard = self.lock();
        *guard = Some(Zeroizing::new(payload.to_vec()));
        Ok(())
    }

    fn clear(&self) -> Result<(), SyncStateStoreError> {
        let mut guard = self.lock();
        *guard = None;
        Ok(())
    }
}

impl fmt::Debug for MemorySyncStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let loaded = self.lock().is_some();
        f.debug_struct("MemorySyncStateStore")
            .field("stored", &loaded)
            .finish()
    }
}

/// Strict versioned high-water checkpoint for one vault binding.
///
/// The checkpoint contains no secret material: no DEK, tokens, entry
/// plaintext or ciphertext. Debug reports metadata and the record count,
/// never the full version map.
#[derive(Clone, PartialEq, Eq)]
pub struct SyncCheckpoint {
    origin: String,
    account_id: [u8; ID_LEN],
    vault_id: [u8; ID_LEN],
    key_version: u64,
    password_generation: u64,
    recovery_generation: u64,
    restore_epoch: [u8; ID_LEN],
    applied_revision: u64,
    record_versions: BTreeMap<[u8; ID_LEN], u64>,
}

impl SyncCheckpoint {
    /// Builds a checkpoint and validates all invariants.
    ///
    /// The version map must contain the fixed manifest identifier
    /// (MANIFEST_RECORD_ID) with a non-zero version and must not exceed
    /// MAX_SYNC_CHECKPOINT_RECORDS.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        origin: String,
        account_id: [u8; ID_LEN],
        vault_id: [u8; ID_LEN],
        key_version: u64,
        password_generation: u64,
        recovery_generation: u64,
        restore_epoch: [u8; ID_LEN],
        applied_revision: u64,
        record_versions: BTreeMap<[u8; ID_LEN], u64>,
    ) -> Result<Self, SyncCheckpointError> {
        let checkpoint = Self {
            origin,
            account_id,
            vault_id,
            key_version,
            password_generation,
            recovery_generation,
            restore_epoch,
            applied_revision,
            record_versions,
        };
        checkpoint.validate_invariants()?;
        Ok(checkpoint)
    }

    fn validate_invariants(&self) -> Result<(), SyncCheckpointError> {
        validate_origin(&self.origin).map_err(SyncCheckpointError::InvalidFormat)?;
        if self.key_version == 0 {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint key version must be non-zero",
            ));
        }
        if self.password_generation == 0 || self.recovery_generation == 0 {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint credential generations must be non-zero",
            ));
        }
        if self.applied_revision == 0 {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint applied revision must be non-zero",
            ));
        }
        if self.record_versions.is_empty() {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint record version map is empty",
            ));
        }
        if self.record_versions.len() > MAX_SYNC_CHECKPOINT_RECORDS {
            return Err(SyncCheckpointError::TooManyRecords);
        }
        if self.record_versions.values().any(|version| *version == 0) {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint record version must be non-zero",
            ));
        }
        if !self.record_versions.contains_key(&MANIFEST_RECORD_ID) {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint record version map must include the manifest",
            ));
        }
        Ok(())
    }

    /// Strictly encodes the checkpoint into a fresh zeroizing buffer.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, SyncCheckpointError> {
        self.validate_invariants()?;
        let origin = self.origin.as_bytes();
        if origin.is_empty() || origin.len() > MAX_ORIGIN_BYTES {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint origin is empty or too long",
            ));
        }
        let origin_len = u16::try_from(origin.len()).map_err(|_| {
            SyncCheckpointError::InvalidFormat("checkpoint origin length does not fit")
        })?;
        let record_count = u32::try_from(self.record_versions.len())
            .map_err(|_| SyncCheckpointError::TooManyRecords)?;
        let capacity = 4 + 2 + 2 + origin.len() + ID_LEN * 2 + 8 * 5 + ID_LEN + 4
            + self.record_versions.len().saturating_mul(ID_LEN + 8);
        let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
        bytes.extend_from_slice(&SYNC_CHECKPOINT_MAGIC);
        bytes.extend_from_slice(&SYNC_CHECKPOINT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&origin_len.to_le_bytes());
        bytes.extend_from_slice(origin);
        bytes.extend_from_slice(&self.account_id);
        bytes.extend_from_slice(&self.vault_id);
        bytes.extend_from_slice(&self.key_version.to_le_bytes());
        bytes.extend_from_slice(&self.password_generation.to_le_bytes());
        bytes.extend_from_slice(&self.recovery_generation.to_le_bytes());
        bytes.extend_from_slice(&self.restore_epoch);
        bytes.extend_from_slice(&self.applied_revision.to_le_bytes());
        bytes.extend_from_slice(&record_count.to_le_bytes());
        for (record_id, version) in &self.record_versions {
            bytes.extend_from_slice(record_id);
            bytes.extend_from_slice(&version.to_le_bytes());
        }
        if bytes.len() > MAX_SYNC_CHECKPOINT_BYTES {
            return Err(SyncCheckpointError::TooLarge);
        }
        Ok(bytes)
    }

    /// Strictly decodes and validates a checkpoint payload.
    ///
    /// Rejects wrong magic/version, truncation, trailing bytes, oversized
    /// payloads or counts, zero required fields, unsorted/duplicate record IDs
    /// and invalid origins.
    pub fn decode(payload: &[u8]) -> Result<Self, SyncCheckpointError> {
        if payload.len() > MAX_SYNC_CHECKPOINT_BYTES {
            return Err(SyncCheckpointError::TooLarge);
        }
        let mut cursor = CheckpointCursor::new(payload);
        if cursor.read_array::<4>()? != SYNC_CHECKPOINT_MAGIC {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint magic mismatch",
            ));
        }
        if cursor.read_u16()? != SYNC_CHECKPOINT_VERSION {
            return Err(SyncCheckpointError::InvalidFormat(
                "unsupported checkpoint version",
            ));
        }
        let origin_len = usize::from(cursor.read_u16()?);
        if origin_len == 0 || origin_len > MAX_ORIGIN_BYTES {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint origin is empty or too long",
            ));
        }
        let origin_bytes = cursor.read_exact(origin_len)?;
        let origin = std::str::from_utf8(origin_bytes)
            .map_err(|_| SyncCheckpointError::InvalidFormat("checkpoint origin is not UTF-8"))?
            .to_owned();
        validate_origin(&origin).map_err(SyncCheckpointError::InvalidFormat)?;
        let account_id = cursor.read_array::<ID_LEN>()?;
        let vault_id = cursor.read_array::<ID_LEN>()?;
        let key_version = cursor.read_u64()?;
        let password_generation = cursor.read_u64()?;
        let recovery_generation = cursor.read_u64()?;
        let restore_epoch = cursor.read_array::<ID_LEN>()?;
        let applied_revision = cursor.read_u64()?;
        let record_count = cursor.read_u32()?;
        if record_count == 0 {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint record version map is empty",
            ));
        }
        let record_count = usize::try_from(record_count)
            .map_err(|_| SyncCheckpointError::TooManyRecords)?;
        if record_count > MAX_SYNC_CHECKPOINT_RECORDS {
            return Err(SyncCheckpointError::TooManyRecords);
        }
        let mut record_versions = BTreeMap::new();
        let mut previous: Option<[u8; ID_LEN]> = None;
        for _ in 0..record_count {
            let record_id = cursor.read_array::<ID_LEN>()?;
            let version = cursor.read_u64()?;
            if version == 0 {
                return Err(SyncCheckpointError::InvalidFormat(
                    "checkpoint record version must be non-zero",
                ));
            }
            if let Some(previous) = previous
                && record_id <= previous
            {
                return Err(SyncCheckpointError::InvalidFormat(
                    "checkpoint record identifiers are not strictly ascending",
                ));
            }
            previous = Some(record_id);
            record_versions.insert(record_id, version);
        }
        if cursor.remaining() != 0 {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint has trailing bytes",
            ));
        }
        Self::new(
            origin,
            account_id,
            vault_id,
            key_version,
            password_generation,
            recovery_generation,
            restore_epoch,
            applied_revision,
            record_versions,
        )
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    #[must_use]
    pub fn account_id(&self) -> [u8; ID_LEN] {
        self.account_id
    }

    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.vault_id
    }

    #[must_use]
    pub fn key_version(&self) -> u64 {
        self.key_version
    }

    #[must_use]
    pub fn password_generation(&self) -> u64 {
        self.password_generation
    }

    #[must_use]
    pub fn recovery_generation(&self) -> u64 {
        self.recovery_generation
    }

    #[must_use]
    pub fn restore_epoch(&self) -> [u8; ID_LEN] {
        self.restore_epoch
    }

    #[must_use]
    pub fn applied_revision(&self) -> u64 {
        self.applied_revision
    }

    #[must_use]
    pub fn record_versions(&self) -> &BTreeMap<[u8; ID_LEN], u64> {
        &self.record_versions
    }

    #[must_use]
    pub fn record_version(&self, record_id: [u8; ID_LEN]) -> Option<u64> {
        self.record_versions.get(&record_id).copied()
    }

    #[must_use]
    pub fn record_count(&self) -> usize {
        self.record_versions.len()
    }

    /// True when the checkpoint belongs to the same origin/account/vault
    /// binding. A valid checkpoint with a different binding is treated as a
    /// new-vault baseline, not as high-water state for the current vault.
    #[must_use]
    pub fn matches_binding(
        &self,
        origin: &str,
        account_id: [u8; ID_LEN],
        vault_id: [u8; ID_LEN],
    ) -> bool {
        self.origin == origin && self.account_id == account_id && self.vault_id == vault_id
    }

    #[must_use]
    pub fn matches_origin(&self, origin: &str) -> bool {
        self.origin == origin
    }

    #[must_use]
    pub fn matches_account(&self, account_id: [u8; ID_LEN]) -> bool {
        self.account_id == account_id
    }

    #[must_use]
    pub fn matches_vault(&self, vault_id: [u8; ID_LEN]) -> bool {
        self.vault_id == vault_id
    }

    #[must_use]
    pub fn matches_key_version(&self, key_version: u64) -> bool {
        self.key_version == key_version
    }

    /// True when the stored password/recovery generation is higher than the
    /// current unlocked session metadata, which indicates a server rollback.
    #[must_use]
    pub fn generations_regressed(
        &self,
        current_password_generation: u64,
        current_recovery_generation: u64,
    ) -> bool {
        self.password_generation > current_password_generation
            || self.recovery_generation > current_recovery_generation
    }

    /// True when the stored password/recovery generation is lower than the
    /// current metadata (a legal forward generation advance).
    #[must_use]
    pub fn generations_are_behind(
        &self,
        current_password_generation: u64,
        current_recovery_generation: u64,
    ) -> bool {
        self.password_generation < current_password_generation
            || self.recovery_generation < current_recovery_generation
    }
}

impl fmt::Debug for SyncCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncCheckpoint")
            .field("origin", &self.origin)
            .field("account_id", &self.account_id)
            .field("vault_id", &self.vault_id)
            .field("key_version", &self.key_version)
            .field("password_generation", &self.password_generation)
            .field("recovery_generation", &self.recovery_generation)
            .field("restore_epoch", &self.restore_epoch)
            .field("applied_revision", &self.applied_revision)
            .field("record_count", &self.record_versions.len())
            .finish()
    }
}

struct CheckpointCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> CheckpointCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], SyncCheckpointError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(SyncCheckpointError::InvalidFormat(
                "checkpoint length overflow",
            ))?;
        if end > self.bytes.len() {
            return Err(SyncCheckpointError::InvalidFormat(
                "checkpoint payload is truncated",
            ));
        }
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], SyncCheckpointError> {
        let slice = self.read_exact(N)?;
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(slice);
        Ok(bytes)
    }

    fn read_u16(&mut self) -> Result<u16, SyncCheckpointError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, SyncCheckpointError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, SyncCheckpointError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_protocol::envelope::{EncryptedRecord, Operation, RecordKind, RecordMeta};
    use pnb_protocol::{KEY_LEN, SCHEMA_VERSION};
    use zeroize::Zeroize;

    const ORIGIN: &str = "https://example.com:8443";

    fn sample_checkpoint() -> SyncCheckpoint {
        let mut record_versions = BTreeMap::new();
        record_versions.insert(MANIFEST_RECORD_ID, 3);
        record_versions.insert([1; ID_LEN], 2);
        record_versions.insert([2; ID_LEN], 1);
        SyncCheckpoint::new(
            ORIGIN.to_owned(),
            [7; ID_LEN],
            [9; ID_LEN],
            1,
            2,
            3,
            [4; ID_LEN],
            42,
            record_versions,
        )
        .expect("sample checkpoint")
    }

    fn encoded_len_before_records(origin_len: usize) -> usize {
        4 + 2 + 2 + origin_len + ID_LEN * 2 + 8 * 3 + ID_LEN + 8 + 4
    }

    #[test]
    fn roundtrip_and_zeroizing_buffer_types() {
        let checkpoint = sample_checkpoint();
        let encoded: Zeroizing<Vec<u8>> = checkpoint.encode().expect("encode");
        let decoded = SyncCheckpoint::decode(encoded.as_slice()).expect("decode");
        assert_eq!(decoded, checkpoint);
        assert_eq!(decoded.origin(), ORIGIN);
        assert_eq!(decoded.account_id(), [7; ID_LEN]);
        assert_eq!(decoded.vault_id(), [9; ID_LEN]);
        assert_eq!(decoded.key_version(), 1);
        assert_eq!(decoded.password_generation(), 2);
        assert_eq!(decoded.recovery_generation(), 3);
        assert_eq!(decoded.restore_epoch(), [4; ID_LEN]);
        assert_eq!(decoded.applied_revision(), 42);
        assert_eq!(decoded.record_count(), 3);
        assert_eq!(decoded.record_version(MANIFEST_RECORD_ID), Some(3));
        assert_eq!(decoded.record_version([1; ID_LEN]), Some(2));
        assert_eq!(decoded.record_version([3; ID_LEN]), None);
        let debug = format!("{decoded:?}");
        assert!(debug.contains("record_count"));
        assert!(!debug.contains("origin_bytes"));
    }

    #[test]
    fn rejects_bad_header_version_truncation_trailing_and_size() {
        let checkpoint = sample_checkpoint();
        let encoded = checkpoint.encode().expect("encode");

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xff;
        assert!(matches!(
            SyncCheckpoint::decode(bad_magic.as_slice()),
            Err(SyncCheckpointError::InvalidFormat(_))
        ));

        let mut bad_version = encoded.clone();
        bad_version[4] = 2;
        assert!(matches!(
            SyncCheckpoint::decode(bad_version.as_slice()),
            Err(SyncCheckpointError::InvalidFormat(_))
        ));

        for len in 0..encoded.len() {
            assert!(
                SyncCheckpoint::decode(&encoded[..len]).is_err(),
                "truncation at {len} must be rejected"
            );
        }

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            SyncCheckpoint::decode(trailing.as_slice()),
            Err(SyncCheckpointError::InvalidFormat(_))
        ));

        let oversized = vec![0u8; MAX_SYNC_CHECKPOINT_BYTES + 1];
        assert_eq!(
            SyncCheckpoint::decode(&oversized),
            Err(SyncCheckpointError::TooLarge)
        );
    }

    #[test]
    fn rejects_record_order_duplicates_count_and_zero_fields() {
        let checkpoint = sample_checkpoint();
        let encoded = checkpoint.encode().expect("encode");
        let record_start = encoded_len_before_records(ORIGIN.len());
        assert_eq!(encoded.len(), record_start + 3 * (ID_LEN + 8));

        let mut duplicate = encoded.clone();
        let first_entry = encoded[record_start..record_start + ID_LEN + 8].to_vec();
        duplicate[record_start + ID_LEN + 8..record_start + (ID_LEN + 8) * 2]
            .copy_from_slice(&first_entry);
        assert!(matches!(
            SyncCheckpoint::decode(duplicate.as_slice()),
            Err(SyncCheckpointError::InvalidFormat(_))
        ));

        let mut unsorted = encoded.clone();
        let first = encoded[record_start..record_start + ID_LEN + 8].to_vec();
        let second =
            encoded[record_start + ID_LEN + 8..record_start + (ID_LEN + 8) * 2].to_vec();
        unsorted[record_start..record_start + ID_LEN + 8].copy_from_slice(&second);
        unsorted[record_start + ID_LEN + 8..record_start + (ID_LEN + 8) * 2]
            .copy_from_slice(&first);
        assert!(matches!(
            SyncCheckpoint::decode(unsorted.as_slice()),
            Err(SyncCheckpointError::InvalidFormat(_))
        ));

        let mut zero_version = encoded.clone();
        let first_version_offset = record_start + ID_LEN;
        zero_version[first_version_offset..first_version_offset + 8].fill(0);
        assert!(matches!(
            SyncCheckpoint::decode(zero_version.as_slice()),
            Err(SyncCheckpointError::InvalidFormat(_))
        ));

        let mut too_many = encoded.clone();
        let count_offset = record_start - 4;
        too_many[count_offset..count_offset + 4]
            .copy_from_slice(&((MAX_SYNC_CHECKPOINT_RECORDS as u32) + 1).to_le_bytes());
        assert_eq!(
            SyncCheckpoint::decode(too_many.as_slice()),
            Err(SyncCheckpointError::TooManyRecords)
        );

        let mut zero_applied = encoded.clone();
        let applied_offset = 4 + 2 + 2 + ORIGIN.len() + ID_LEN * 2 + 8 * 3 + ID_LEN;
        zero_applied[applied_offset..applied_offset + 8].fill(0);
        assert!(matches!(
            SyncCheckpoint::decode(zero_applied.as_slice()),
            Err(SyncCheckpointError::InvalidFormat(_))
        ));
    }

    #[test]
    fn constructor_rejects_zero_fields_missing_manifest_and_oversized_map() {
        let mut versions = BTreeMap::new();
        versions.insert(MANIFEST_RECORD_ID, 1);
        let base = |origin: &str,
                    key: u64,
                    pw: u64,
                    rec: u64,
                    applied: u64,
                    versions: BTreeMap<[u8; ID_LEN], u64>| {
            SyncCheckpoint::new(
                origin.to_owned(),
                [1; ID_LEN],
                [2; ID_LEN],
                key,
                pw,
                rec,
                [3; ID_LEN],
                applied,
                versions,
            )
        };
        assert!(base(ORIGIN, 0, 1, 1, 1, versions.clone()).is_err());
        assert!(base(ORIGIN, 1, 0, 1, 1, versions.clone()).is_err());
        assert!(base(ORIGIN, 1, 1, 0, 1, versions.clone()).is_err());
        assert!(base(ORIGIN, 1, 1, 1, 0, versions.clone()).is_err());
        assert!(base(ORIGIN, 1, 1, 1, 1, BTreeMap::new()).is_err());
        let mut zero_entry = versions.clone();
        zero_entry.insert([1; ID_LEN], 0);
        assert!(base(ORIGIN, 1, 1, 1, 1, zero_entry).is_err());
        let mut no_manifest = BTreeMap::new();
        no_manifest.insert([1; ID_LEN], 1);
        assert!(base(ORIGIN, 1, 1, 1, 1, no_manifest).is_err());

        let mut large = BTreeMap::new();
        large.insert(MANIFEST_RECORD_ID, 1);
        for index in 1..=MAX_SYNC_CHECKPOINT_RECORDS {
            let mut id = [0u8; ID_LEN];
            id[8..].copy_from_slice(&(index as u64).to_be_bytes());
            large.insert(id, 1);
        }
        assert_eq!(
            base(ORIGIN, 1, 1, 1, 1, large).unwrap_err(),
            SyncCheckpointError::TooManyRecords
        );

        for origin in [
            "",
            "http://example.com",
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com?x=1",
            "https://example.com#frag",
            "ftp://example.com",
        ] {
            assert!(
                base(origin, 1, 1, 1, 1, versions.clone()).is_err(),
                "origin {origin:?} must be rejected"
            );
        }
        assert!(base("http://127.0.0.1:8080", 1, 1, 1, 1, versions.clone()).is_ok());
        let long_origin = format!("https://{}.example", "a".repeat(MAX_ORIGIN_BYTES));
        assert!(base(&long_origin, 1, 1, 1, 1, versions).is_err());
    }

    #[test]
    fn binding_and_generation_helpers_compare_metadata() {
        let checkpoint = sample_checkpoint();
        assert!(checkpoint.matches_binding(ORIGIN, [7; ID_LEN], [9; ID_LEN]));
        assert!(!checkpoint.matches_binding("https://other.example", [7; ID_LEN], [9; ID_LEN]));
        assert!(!checkpoint.matches_binding(ORIGIN, [8; ID_LEN], [9; ID_LEN]));
        assert!(!checkpoint.matches_binding(ORIGIN, [7; ID_LEN], [8; ID_LEN]));
        assert!(checkpoint.matches_origin(ORIGIN));
        assert!(checkpoint.matches_account([7; ID_LEN]));
        assert!(checkpoint.matches_vault([9; ID_LEN]));
        assert!(checkpoint.matches_key_version(1));
        assert!(!checkpoint.matches_key_version(2));
        assert!(!checkpoint.generations_regressed(2, 3));
        assert!(checkpoint.generations_regressed(1, 3));
        assert!(checkpoint.generations_regressed(2, 2));
        assert!(checkpoint.generations_are_behind(3, 3));
        assert!(!checkpoint.generations_are_behind(2, 3));
    }

    #[test]
    fn memory_store_replaces_clears_and_redacts() {
        let store = MemorySyncStateStore::new();
        assert!(store.load().expect("load").is_none());
        let first = sample_checkpoint().encode().expect("encode");
        let mut second_checkpoint = sample_checkpoint();
        second_checkpoint.applied_revision = 99;
        let second = second_checkpoint.encode().expect("encode");
        store.store(first.as_slice()).expect("store first");
        let loaded = store.load().expect("load first").expect("present");
        assert_eq!(loaded.as_slice(), first.as_slice());
        store.store(second.as_slice()).expect("store second");
        let loaded = store.load().expect("load second").expect("present");
        assert_eq!(loaded.as_slice(), second.as_slice());
        let debug = format!("{store:?}");
        assert!(debug.contains("stored: true"));
        assert!(!debug.contains("PNBS"));
        store.clear().expect("clear");
        assert!(store.load().expect("load after clear").is_none());
        assert!(format!("{store:?}").contains("stored: false"));

        let mut buffer = first.clone();
        buffer.zeroize();
        assert!(buffer.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn store_error_text_is_fixed_and_safe() {
        for error in [
            SyncStateStoreError::Unavailable,
            SyncStateStoreError::AccessDenied,
            SyncStateStoreError::Io,
            SyncStateStoreError::Corrupt,
            SyncStateStoreError::Other("backend unavailable"),
        ] {
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("PNBS"));
            assert!(!rendered.contains("ciphertext"));
        }
    }

    #[test]
    fn encrypted_record_is_zeroizable_for_drop_paths() {
        let mut record = EncryptedRecord::seal(
            &[0x44; KEY_LEN],
            RecordMeta {
                vault_id: [1; ID_LEN],
                record_id: [2; ID_LEN],
                record_kind: RecordKind::Entry,
                operation: Operation::Upsert,
                mutation_id: [3; ID_LEN],
                key_version: 1,
                record_version: 1,
            },
            br#"{"schema_version":1}"#,
        )
        .expect("seal");
        assert_eq!(record.schema_version, SCHEMA_VERSION);
        record.ciphertext.zeroize();
        assert!(record.ciphertext.iter().all(|byte| *byte == 0));
    }
}
