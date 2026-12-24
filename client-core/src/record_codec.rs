//! Versioned record plaintext payloads and authenticated record codec.
//!
//! v1 payloads are strict JSON (`deny_unknown_fields`, every field required
//! except that `deleted` may be explicitly `null`). The plaintext
//! `schema_version`, `record_kind` and `id` are checked against the encrypted
//! record envelope after AEAD authentication. Secrets (`password`/`api_key`)
//! are zeroized, `EntryPayload` is not `Clone`, and all `Debug` output is
//! redacted. Encryption/decryption only uses `&VaultKeys` and never exposes or
//! clones the vault key object itself.

use std::collections::HashSet;
use std::fmt;
use std::io::{self, Write};

use pnb_protocol::api::{decode_id_hex, encode_id_hex};
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::{ID_LEN, MAX_RECORD_PLAINTEXT_BYTES, ProtocolError, SCHEMA_VERSION};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::api::RemoteClient;
use crate::error::ClientError;
use crate::vault_keys::VaultKeys;

const REDACTED: &str = "<redacted>";

/// Library-shared settings stored inside the encrypted Manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedSettings {
    pub bin_retention_days: i64,
}

impl Default for SharedSettings {
    fn default() -> Self {
        Self {
            bin_retention_days: 30,
        }
    }
}

/// v1 plaintext payload for an encrypted entry record.
///
/// Field names and types mirror the local `.pkk` `Entry` JSON, with explicit
/// schema metadata and no legacy missing-field defaults. The type is
/// deliberately not `Clone`; `Debug` never prints `password` or `api_key`.
#[derive(PartialEq, Serialize)]
pub struct EntryPayload {
    pub schema_version: u16,
    pub record_kind: RecordKind,
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub url: String,
    pub api_key: Zeroizing<String>,
    pub api_endpoint: String,
    pub notes: String,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created: i64,
    pub updated: i64,
    pub deleted: Option<i64>,
}

impl EntryPayload {
    /// Validates schema version, record kind and the 32-character lowercase
    /// hex identifier format. Envelope binding is checked by the codec.
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ClientError::Protocol(ProtocolError::InvalidVersion));
        }
        if self.record_kind != RecordKind::Entry {
            return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
        }
        if self.record_id()? == MANIFEST_RECORD_ID {
            return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
        }
        Ok(())
    }

    /// Decodes the plaintext `id` field into its 16-byte record identifier.
    pub fn record_id(&self) -> Result<[u8; ID_LEN], ClientError> {
        decode_id_hex(&self.id).map_err(|_| ClientError::Protocol(ProtocolError::InvalidRecord))
    }

    /// Copies only the fields a local edit may change onto this payload.
    ///
    /// Identity, creation time, revision timestamp and recycle-bin state are
    /// server-owned and stay untouched; callers set `updated` explicitly.
    pub fn apply_editable_fields_from(&mut self, source: &EntryPayload) {
        self.title = source.title.clone();
        self.username = source.username.clone();
        self.password = Zeroizing::new(source.password.as_str().to_owned());
        self.url = source.url.clone();
        self.api_key = Zeroizing::new(source.api_key.as_str().to_owned());
        self.api_endpoint = source.api_endpoint.clone();
        self.notes = source.notes.clone();
        self.category = source.category.clone();
        self.tags = source.tags.clone();
        self.favorite = source.favorite;
    }

    /// Refreshes server-owned fields from the record read back on a conflict.
    ///
    /// A retry must not resurrect a record another client moved to the recycle
    /// bin, nor rewrite its creation time.
    pub fn refresh_retained_fields_from(&mut self, current: &EntryPayload) {
        self.created = current.created;
        self.deleted = current.deleted;
    }
}

impl fmt::Debug for EntryPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryPayload")
            .field("schema_version", &self.schema_version)
            .field("record_kind", &self.record_kind)
            .field("id", &self.id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("url", &self.url)
            .field("api_key", &REDACTED)
            .field("api_endpoint", &self.api_endpoint)
            .field("notes", &self.notes)
            .field("category", &self.category)
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .field("created", &self.created)
            .field("updated", &self.updated)
            .field("deleted", &self.deleted)
            .finish()
    }
}

/// Wrapper used only while deserializing `deleted` so that a missing field is
/// rejected while an explicit `null` maps to `None`. Calling `deserialize_any`
/// ensures a missing field reaches `MissingFieldDeserializer` and errors
/// instead of being silently defaulted like a plain `Option<T>`.
struct RequiredNullableI64(Option<i64>);

impl<'de> Deserialize<'de> for RequiredNullableI64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NullableI64Visitor;

        impl<'de> Visitor<'de> for NullableI64Visitor {
            type Value = RequiredNullableI64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer or null")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(RequiredNullableI64(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(RequiredNullableI64(None))
            }

            fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                Option::<i64>::deserialize(deserializer).map(RequiredNullableI64)
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(RequiredNullableI64(Some(value)))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let signed = i64::try_from(value).map_err(|_| {
                    E::invalid_value(de::Unexpected::Unsigned(value), &"a signed 64-bit integer")
                })?;
                Ok(RequiredNullableI64(Some(signed)))
            }
        }

        deserializer.deserialize_any(NullableI64Visitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntryPayload {
    schema_version: u16,
    record_kind: RecordKind,
    id: String,
    title: String,
    username: String,
    password: Zeroizing<String>,
    url: String,
    api_key: Zeroizing<String>,
    api_endpoint: String,
    notes: String,
    category: String,
    tags: Vec<String>,
    favorite: bool,
    created: i64,
    updated: i64,
    deleted: RequiredNullableI64,
}

impl<'de> Deserialize<'de> for EntryPayload {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawEntryPayload::deserialize(deserializer)?;
        Ok(Self {
            schema_version: raw.schema_version,
            record_kind: raw.record_kind,
            id: raw.id,
            title: raw.title,
            username: raw.username,
            password: raw.password,
            url: raw.url,
            api_key: raw.api_key,
            api_endpoint: raw.api_endpoint,
            notes: raw.notes,
            category: raw.category,
            tags: raw.tags,
            favorite: raw.favorite,
            created: raw.created,
            updated: raw.updated,
            deleted: raw.deleted.0,
        })
    }
}

/// v1 plaintext payload for the versioned encrypted Manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPayload {
    pub schema_version: u16,
    pub record_kind: RecordKind,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub settings: SharedSettings,
}

impl ManifestPayload {
    /// Builds a new Manifest payload with normalized category/tag lists.
    ///
    /// Names are trimmed, empty names are rejected, and ASCII case-insensitive
    /// duplicates are removed while keeping the first spelling. Legacy tag
    /// names containing `;`/`|`/newline are preserved by the storage codec;
    /// new tag-name input validation belongs to the management/UI layer.
    pub fn new(
        categories: Vec<String>,
        tags: Vec<String>,
        settings: SharedSettings,
    ) -> Result<Self, ClientError> {
        let mut payload = Self {
            schema_version: SCHEMA_VERSION,
            record_kind: RecordKind::Manifest,
            categories,
            tags,
            settings,
        };
        payload.normalize()?;
        Ok(payload)
    }

    /// Normalizes category and tag names in place. The payload is left
    /// unchanged when either list fails validation.
    pub fn normalize(&mut self) -> Result<(), ClientError> {
        let categories =
            normalize_names(&self.categories, false).map_err(ClientError::InvalidInput)?;
        let tags = normalize_names(&self.tags, true).map_err(ClientError::InvalidInput)?;
        self.categories = categories;
        self.tags = tags;
        Ok(())
    }

    /// Strictly validates schema metadata and already-normalized names without
    /// rewriting them. Decoding uses this validation.
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ClientError::Protocol(ProtocolError::InvalidVersion));
        }
        if self.record_kind != RecordKind::Manifest {
            return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
        }
        validate_names(&self.categories, false)
            .map_err(|_| ClientError::Protocol(ProtocolError::InvalidRecord))?;
        validate_names(&self.tags, true)
            .map_err(|_| ClientError::Protocol(ProtocolError::InvalidRecord))?;
        Ok(())
    }
}

/// Minimal v1 plaintext payload for a permanently deleted entry.
///
/// Only `schema_version`, `record_kind` and `id` are allowed; any extra field
/// (including legacy entry fields) is rejected by `deny_unknown_fields`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeTombstonePayload {
    pub schema_version: u16,
    pub record_kind: RecordKind,
    pub id: String,
}

impl PurgeTombstonePayload {
    #[must_use]
    pub fn new(record_id: [u8; ID_LEN]) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            record_kind: RecordKind::PurgeTombstone,
            id: encode_id_hex(&record_id),
        }
    }

    pub fn validate(&self) -> Result<(), ClientError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ClientError::Protocol(ProtocolError::InvalidVersion));
        }
        if self.record_kind != RecordKind::PurgeTombstone {
            return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
        }
        if self.record_id()? == MANIFEST_RECORD_ID {
            return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
        }
        Ok(())
    }

    pub fn record_id(&self) -> Result<[u8; ID_LEN], ClientError> {
        decode_id_hex(&self.id).map_err(|_| ClientError::Protocol(ProtocolError::InvalidRecord))
    }
}

/// Decrypted, authenticated record payload.
// The Entry variant is intentionally inline to keep pattern matching and
// field access direct; the enum is short-lived and not stored in bulk.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum DecodedRecord {
    Entry(EntryPayload),
    Manifest(ManifestPayload),
    PurgeTombstone(PurgeTombstonePayload),
}

impl DecodedRecord {
    #[must_use]
    pub fn kind(&self) -> RecordKind {
        match self {
            Self::Entry(_) => RecordKind::Entry,
            Self::Manifest(_) => RecordKind::Manifest,
            Self::PurgeTombstone(_) => RecordKind::PurgeTombstone,
        }
    }
}

/// Portable record codec facade. Module-level functions are also exported.
pub struct RecordCodec;

impl RecordCodec {
    pub fn seal_entry(
        keys: &VaultKeys,
        payload: &EntryPayload,
        record_version: u64,
        mutation_id: [u8; ID_LEN],
    ) -> Result<EncryptedRecord, ClientError> {
        seal_entry(keys, payload, record_version, mutation_id)
    }

    pub fn seal_manifest(
        keys: &VaultKeys,
        payload: &ManifestPayload,
        record_version: u64,
        mutation_id: [u8; ID_LEN],
    ) -> Result<EncryptedRecord, ClientError> {
        seal_manifest(keys, payload, record_version, mutation_id)
    }

    pub fn seal_purge_tombstone(
        keys: &VaultKeys,
        record_id: [u8; ID_LEN],
        record_version: u64,
        mutation_id: [u8; ID_LEN],
    ) -> Result<EncryptedRecord, ClientError> {
        seal_purge_tombstone(keys, record_id, record_version, mutation_id)
    }

    pub fn open_record(
        keys: &VaultKeys,
        record: &EncryptedRecord,
    ) -> Result<DecodedRecord, ClientError> {
        open_record(keys, record)
    }

    /// Fetches the current encrypted record with `RemoteClient::get_record`
    /// and decrypts/validates it. Intended for re-reading the authoritative
    /// version after a `WriteConflict` before creating a new mutation.
    pub async fn read_current_record(
        client: &RemoteClient,
        access_token: &str,
        keys: &VaultKeys,
        record_id: [u8; ID_LEN],
    ) -> Result<(EncryptedRecord, DecodedRecord), ClientError> {
        read_current_record(client, access_token, keys, record_id).await
    }
}

/// Seals a v1 entry payload into a fresh `Entry/Upsert` envelope.
pub fn seal_entry(
    keys: &VaultKeys,
    payload: &EntryPayload,
    record_version: u64,
    mutation_id: [u8; ID_LEN],
) -> Result<EncryptedRecord, ClientError> {
    payload.validate()?;
    if record_version == 0 {
        return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
    }
    let record_id = payload.record_id()?;
    let meta = RecordMeta {
        vault_id: keys.vault_id(),
        record_id,
        record_kind: RecordKind::Entry,
        operation: Operation::Upsert,
        mutation_id,
        key_version: keys.key_version(),
        record_version,
    };
    seal_payload(keys, meta, payload)
}

/// Seals a v1 manifest payload with the fixed `MANIFEST_RECORD_ID` and
/// `Manifest/ManifestUpdate` pairing.
pub fn seal_manifest(
    keys: &VaultKeys,
    payload: &ManifestPayload,
    record_version: u64,
    mutation_id: [u8; ID_LEN],
) -> Result<EncryptedRecord, ClientError> {
    payload.validate()?;
    if record_version == 0 {
        return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
    }
    let meta = RecordMeta {
        vault_id: keys.vault_id(),
        record_id: MANIFEST_RECORD_ID,
        record_kind: RecordKind::Manifest,
        operation: Operation::ManifestUpdate,
        mutation_id,
        key_version: keys.key_version(),
        record_version,
    };
    seal_payload(keys, meta, payload)
}

/// Seals the minimal v1 purge tombstone for `record_id`.
pub fn seal_purge_tombstone(
    keys: &VaultKeys,
    record_id: [u8; ID_LEN],
    record_version: u64,
    mutation_id: [u8; ID_LEN],
) -> Result<EncryptedRecord, ClientError> {
    if record_version == 0 || record_id == MANIFEST_RECORD_ID {
        return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
    }
    let payload = PurgeTombstonePayload::new(record_id);
    let meta = RecordMeta {
        vault_id: keys.vault_id(),
        record_id,
        record_kind: RecordKind::PurgeTombstone,
        operation: Operation::Purge,
        mutation_id,
        key_version: keys.key_version(),
        record_version,
    };
    seal_payload(keys, meta, &payload)
}

/// Validates the envelope/key binding, decrypts the record and strictly
/// validates the v1 plaintext payload against the envelope metadata.
pub fn open_record(
    keys: &VaultKeys,
    record: &EncryptedRecord,
) -> Result<DecodedRecord, ClientError> {
    record.validate_envelope().map_err(ClientError::Protocol)?;
    if record.vault_id != keys.vault_id() || record.key_version != keys.key_version() {
        return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
    }
    let dek = keys.copy_dek();
    let plaintext = record.open(&dek).map_err(ClientError::Protocol)?;
    match record.record_kind {
        RecordKind::Entry => {
            let payload: EntryPayload = serde_json::from_slice(&plaintext).map_err(|_| {
                ClientError::InvalidResponse("record plaintext is not a valid entry payload")
            })?;
            payload.validate()?;
            verify_payload_binding(
                payload.schema_version,
                payload.record_kind,
                record,
                Some(&payload.id),
            )?;
            Ok(DecodedRecord::Entry(payload))
        }
        RecordKind::Manifest => {
            if record.record_id != MANIFEST_RECORD_ID
                || record.operation != Operation::ManifestUpdate
            {
                return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
            }
            let payload: ManifestPayload = serde_json::from_slice(&plaintext).map_err(|_| {
                ClientError::InvalidResponse("record plaintext is not a valid manifest payload")
            })?;
            payload.validate()?;
            verify_payload_binding(payload.schema_version, payload.record_kind, record, None)?;
            Ok(DecodedRecord::Manifest(payload))
        }
        RecordKind::PurgeTombstone => {
            if record.operation != Operation::Purge || record.record_id == MANIFEST_RECORD_ID {
                return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
            }
            let payload: PurgeTombstonePayload =
                serde_json::from_slice(&plaintext).map_err(|_| {
                    ClientError::InvalidResponse(
                        "record plaintext is not a valid purge tombstone payload",
                    )
                })?;
            payload.validate()?;
            verify_payload_binding(
                payload.schema_version,
                payload.record_kind,
                record,
                Some(&payload.id),
            )?;
            Ok(DecodedRecord::PurgeTombstone(payload))
        }
    }
}

/// Fetches and opens the current record. See
/// [`RecordCodec::read_current_record`].
pub async fn read_current_record(
    client: &RemoteClient,
    access_token: &str,
    keys: &VaultKeys,
    record_id: [u8; ID_LEN],
) -> Result<(EncryptedRecord, DecodedRecord), ClientError> {
    let record = client
        .get_record(access_token, keys.vault_id(), record_id)
        .await?;
    if record.vault_id != keys.vault_id() || record.record_id != record_id {
        return Err(ClientError::InvalidResponse(
            "record response does not match request",
        ));
    }
    let decoded = open_record(keys, &record)?;
    Ok((record, decoded))
}

fn verify_payload_binding(
    payload_schema_version: u16,
    payload_kind: RecordKind,
    record: &EncryptedRecord,
    payload_id: Option<&str>,
) -> Result<(), ClientError> {
    if payload_schema_version != SCHEMA_VERSION || payload_schema_version != record.schema_version
    {
        return Err(ClientError::Protocol(ProtocolError::InvalidVersion));
    }
    if payload_kind != record.record_kind {
        return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
    }
    if let Some(payload_id) = payload_id {
        let decoded =
            decode_id_hex(payload_id).map_err(|_| ClientError::Protocol(ProtocolError::InvalidRecord))?;
        if decoded != record.record_id {
            return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
        }
    }
    Ok(())
}

fn normalize_names(names: &[String], tags: bool) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::with_capacity(names.len());
    let mut seen = HashSet::with_capacity(names.len());
    for raw in names {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(if tags {
                "manifest tag names must not be empty"
            } else {
                "manifest category names must not be empty"
            });
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_owned());
        }
    }
    Ok(out)
}

fn validate_names(names: &[String], tags: bool) -> Result<(), &'static str> {
    let mut seen = HashSet::with_capacity(names.len());
    for raw in names {
        if raw.trim() != raw.as_str() {
            return Err(if tags {
                "manifest tag names must be trimmed"
            } else {
                "manifest category names must be trimmed"
            });
        }
        if raw.is_empty() {
            return Err(if tags {
                "manifest tag names must not be empty"
            } else {
                "manifest category names must not be empty"
            });
        }
        if !seen.insert(raw.to_ascii_lowercase()) {
            return Err(if tags {
                "manifest tag names must be unique ignoring ASCII case"
            } else {
                "manifest category names must be unique ignoring ASCII case"
            });
        }
    }
    Ok(())
}

struct LimitedPlaintextBuffer {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
    exceeded: bool,
}

impl LimitedPlaintextBuffer {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            limit,
            exceeded: false,
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl Write for LimitedPlaintextBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(new_len) = self.bytes.len().checked_add(data.len()) else {
            self.exceeded = true;
            return Err(io::Error::other("record plaintext limit exceeded"));
        };
        if new_len > self.limit {
            self.exceeded = true;
            return Err(io::Error::other("record plaintext limit exceeded"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn seal_payload<T: Serialize>(
    keys: &VaultKeys,
    meta: RecordMeta,
    payload: &T,
) -> Result<EncryptedRecord, ClientError> {
    meta.validate().map_err(ClientError::Protocol)?;
    let mut buffer = LimitedPlaintextBuffer::new(MAX_RECORD_PLAINTEXT_BYTES);
    if serde_json::to_writer(&mut buffer, payload).is_err() {
        return Err(if buffer.exceeded {
            ClientError::Protocol(ProtocolError::RecordTooLarge)
        } else {
            ClientError::InvalidInput("failed to serialize record payload")
        });
    }
    let dek = keys.copy_dek();
    EncryptedRecord::seal(&dek, meta, buffer.as_slice()).map_err(ClientError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_protocol::api::{KeySlotsResponse, VaultState, VaultSummary};
    use pnb_protocol::{KEY_LEN, MAX_RECORD_CIPHERTEXT_BYTES};
    use pnb_protocol::keyslot::{KeySlot, SlotType};

    const EXPORT: [u8; 64] = [0x51; 64];
    const DEK: [u8; 32] = [0x42; 32];

    fn keys_for(vault_id: [u8; ID_LEN], dek: [u8; KEY_LEN]) -> VaultKeys {
        let summary = VaultSummary {
            vault_id,
            state: VaultState::Active,
            current_revision: 1,
            min_retained_revision: 0,
            restore_epoch: [8; ID_LEN],
            key_version: 1,
            password_generation: 1,
            recovery_generation: 1,
        };
        let slots = KeySlotsResponse {
            vault_id,
            key_version: 1,
            slots: vec![
                KeySlot::seal_dek(&EXPORT, vault_id, SlotType::Master, 1, 1, 1, &dek)
                    .expect("master slot"),
                KeySlot::seal_dek(&[0x52; 64], vault_id, SlotType::Recovery, 1, 1, 1, &dek)
                    .expect("recovery slot"),
            ],
        };
        VaultKeys::unlock(&summary, &slots, SlotType::Master, &EXPORT).expect("vault keys")
    }

    fn test_keys() -> VaultKeys {
        keys_for([7; ID_LEN], DEK)
    }

    fn raw_seal(keys: &VaultKeys, meta: RecordMeta, plaintext: &[u8]) -> EncryptedRecord {
        let dek = keys.copy_dek();
        EncryptedRecord::seal(&dek, meta, plaintext).expect("seal raw record")
    }

    fn entry_meta(
        keys: &VaultKeys,
        record_id: [u8; ID_LEN],
        record_version: u64,
        mutation_id: [u8; ID_LEN],
    ) -> RecordMeta {
        RecordMeta {
            vault_id: keys.vault_id(),
            record_id,
            record_kind: RecordKind::Entry,
            operation: Operation::Upsert,
            mutation_id,
            key_version: keys.key_version(),
            record_version,
        }
    }

    fn manifest_meta(keys: &VaultKeys, record_version: u64, mutation_id: [u8; ID_LEN]) -> RecordMeta {
        RecordMeta {
            vault_id: keys.vault_id(),
            record_id: MANIFEST_RECORD_ID,
            record_kind: RecordKind::Manifest,
            operation: Operation::ManifestUpdate,
            mutation_id,
            key_version: keys.key_version(),
            record_version,
        }
    }

    fn purge_meta(
        keys: &VaultKeys,
        record_id: [u8; ID_LEN],
        record_version: u64,
        mutation_id: [u8; ID_LEN],
    ) -> RecordMeta {
        RecordMeta {
            vault_id: keys.vault_id(),
            record_id,
            record_kind: RecordKind::PurgeTombstone,
            operation: Operation::Purge,
            mutation_id,
            key_version: keys.key_version(),
            record_version,
        }
    }

    fn manifest_payload() -> ManifestPayload {
        ManifestPayload::new(
            vec!["Work".into()],
            vec!["Tag".into()],
            SharedSettings { bin_retention_days: 14 },
        )
        .expect("manifest payload")
    }

    fn entry_payload(id: [u8; ID_LEN]) -> EntryPayload {
        EntryPayload {
            schema_version: SCHEMA_VERSION,
            record_kind: RecordKind::Entry,
            id: encode_id_hex(&id),
            title: "Example".into(),
            username: "alice".into(),
            password: Zeroizing::new("secret-password".into()),
            url: "https://example.test".into(),
            api_key: Zeroizing::new("secret-api-key".into()),
            api_endpoint: "https://api.example.test".into(),
            notes: "notes".into(),
            category: "Work".into(),
            tags: vec!["tag".into()],
            favorite: false,
            created: 1,
            updated: 2,
            deleted: None,
        }
    }

    #[test]
    fn entry_payload_debug_redacts_secrets() {
        let payload = entry_payload([9; ID_LEN]);
        let rendered = format!("{payload:?}");
        assert!(rendered.contains(REDACTED));
        assert!(!rendered.contains("secret-password"));
        assert!(!rendered.contains("secret-api-key"));
    }

    #[test]
    fn entry_payload_field_merge_preserves_server_owned_fields() {
        let mut base = entry_payload([9; ID_LEN]);
        base.created = 10;
        base.updated = 20;
        base.deleted = Some(30);
        let mut edit = entry_payload([8; ID_LEN]);
        edit.title = "edited".into();
        edit.username = "bob".into();
        edit.password = Zeroizing::new("new-password".into());
        edit.url = "https://new.example.test".into();
        edit.api_key = Zeroizing::new("new-api-key".into());
        edit.api_endpoint = "https://api.new.example.test".into();
        edit.notes = "new-notes".into();
        edit.category = "Personal".into();
        edit.tags = vec!["new-tag".into()];
        edit.favorite = true;
        edit.created = 99;
        edit.updated = 99;
        edit.deleted = None;

        base.apply_editable_fields_from(&edit);
        assert_eq!(base.title, "edited");
        assert_eq!(base.username, "bob");
        assert_eq!(base.password.as_str(), "new-password");
        assert_eq!(base.url, "https://new.example.test");
        assert_eq!(base.api_key.as_str(), "new-api-key");
        assert_eq!(base.api_endpoint, "https://api.new.example.test");
        assert_eq!(base.notes, "new-notes");
        assert_eq!(base.category, "Personal");
        assert_eq!(base.tags, vec!["new-tag".to_owned()]);
        assert!(base.favorite);
        assert_eq!(base.id, encode_id_hex(&[9; ID_LEN]), "identity is kept");
        assert_eq!(base.created, 10, "created is server-owned");
        assert_eq!(base.updated, 20, "caller sets updated explicitly");
        assert_eq!(base.deleted, Some(30), "bin state is server-owned");

        let mut retry = entry_payload([9; ID_LEN]);
        retry.created = 1;
        retry.deleted = None;
        retry.refresh_retained_fields_from(&base);
        assert_eq!(retry.created, 10);
        assert_eq!(retry.deleted, Some(30));
        assert_eq!(retry.title, "Example", "only retained fields change");
    }

    #[test]
    fn entry_payload_requires_all_fields_but_accepts_json_null_deleted() {
        let payload = entry_payload([9; ID_LEN]);
        let value = serde_json::to_value(&payload).expect("serialize");
        assert_eq!(value["deleted"], serde_json::Value::Null);
        assert_eq!(
            serde_json::from_value::<EntryPayload>(value.clone()).expect("roundtrip").id,
            payload.id
        );
        let mut missing_deleted = value.clone();
        missing_deleted
            .as_object_mut()
            .expect("object")
            .remove("deleted");
        assert!(
            serde_json::from_value::<EntryPayload>(missing_deleted).is_err(),
            "missing deleted must be rejected"
        );
        let mut missing_title = value.clone();
        missing_title
            .as_object_mut()
            .expect("object")
            .remove("title");
        assert!(serde_json::from_value::<EntryPayload>(missing_title).is_err());
        let mut extra = value;
        extra["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<EntryPayload>(extra).is_err());

        let mut with_deleted = value_from(&entry_payload([9; ID_LEN]));
        with_deleted["deleted"] = serde_json::json!(123);
        let parsed: EntryPayload = serde_json::from_value(with_deleted).expect("deleted int");
        assert_eq!(parsed.deleted, Some(123));
    }

    fn value_from(payload: &EntryPayload) -> serde_json::Value {
        serde_json::to_value(payload).expect("serialize")
    }

    #[test]
    fn manifest_normalization_and_strict_validation() {
        let payload = ManifestPayload::new(
            vec![" Work ".into(), "work".into(), "Personal".into()],
            vec![" Tag ".into(), "TAG".into(), "Other".into()],
            SharedSettings::default(),
        )
        .expect("normalized manifest");
        assert_eq!(payload.categories, vec!["Work", "Personal"]);
        assert_eq!(payload.tags, vec!["Tag", "Other"]);
        assert_eq!(payload.settings.bin_retention_days, 30);
        assert!(payload.validate().is_ok());

        let mut untrimmed = payload.clone();
        untrimmed.categories = vec![" Work".into()];
        assert!(matches!(
            untrimmed.validate(),
            Err(ClientError::Protocol(ProtocolError::InvalidRecord))
        ));

        let mut duplicate_case = payload.clone();
        duplicate_case.tags = vec!["Tag".into(), "tag".into()];
        assert!(duplicate_case.validate().is_err());

        let mut empty = payload.clone();
        empty.categories = vec!["".into()];
        assert!(empty.validate().is_err());

        let mut legacy_separators = payload;
        legacy_separators.tags = vec!["a;b".into(), "c|d".into(), "line\nbreak".into()];
        assert!(legacy_separators.validate().is_ok());
        let legacy = ManifestPayload::new(
            vec![],
            vec!["a|b".into(), "a;b".into(), "line\nbreak".into()],
            SharedSettings::default(),
        )
        .expect("legacy separator tags are preserved by the storage codec");
        assert_eq!(legacy.tags, vec!["a|b", "a;b", "line\nbreak"]);
        assert!(ManifestPayload::new(vec![" ".into()], vec![], SharedSettings::default()).is_err());
    }

    #[test]
    fn roundtrip_three_payload_kinds_and_secret_debug() {
        let keys = test_keys();
        let record_id = [3; ID_LEN];
        let mutation_id = [4; ID_LEN];
        let entry = entry_payload(record_id);
        let entry_record =
            seal_entry(&keys, &entry, 1, mutation_id).expect("seal entry");
        assert_eq!(entry_record.record_id, record_id);
        assert_eq!(entry_record.operation, Operation::Upsert);
        let decoded = open_record(&keys, &entry_record).expect("open entry");
        let DecodedRecord::Entry(decoded_entry) = decoded else {
            panic!("expected entry");
        };
        assert_eq!(decoded_entry.title, "Example");
        assert_eq!(decoded_entry.password.as_str(), "secret-password");
        assert_eq!(decoded_entry.api_key.as_str(), "secret-api-key");
        let rendered = format!("{decoded_entry:?}");
        assert!(!rendered.contains("secret-password"));
        assert!(!rendered.contains("secret-api-key"));

        let manifest = ManifestPayload::new(
            vec!["Work".into()],
            vec!["Tag".into()],
            SharedSettings { bin_retention_days: 14 },
        )
        .expect("manifest");
        let manifest_record =
            seal_manifest(&keys, &manifest, 2, mutation_id).expect("seal manifest");
        assert_eq!(manifest_record.record_id, MANIFEST_RECORD_ID);
        assert_eq!(manifest_record.record_kind, RecordKind::Manifest);
        let DecodedRecord::Manifest(opened_manifest) =
            open_record(&keys, &manifest_record).expect("open manifest")
        else {
            panic!("expected manifest");
        };
        assert_eq!(opened_manifest, manifest);

        let tombstone =
            seal_purge_tombstone(&keys, record_id, 3, mutation_id).expect("seal tombstone");
        assert_eq!(tombstone.record_kind, RecordKind::PurgeTombstone);
        assert_eq!(tombstone.operation, Operation::Purge);
        let DecodedRecord::PurgeTombstone(opened_tombstone) =
            open_record(&keys, &tombstone).expect("open tombstone")
        else {
            panic!("expected purge tombstone");
        };
        assert_eq!(opened_tombstone.id, encode_id_hex(&record_id));
    }

    #[test]
    fn purge_tombstone_rejects_extra_fields() {
        let keys = test_keys();
        let record_id = [3; ID_LEN];
        let legacy = format!(
            "{{\"schema_version\":1,\"record_kind\":\"purge_tombstone\",\"id\":\"{}\",\"title\":\"secret-title\",\"password\":\"secret-password\"}}",
            encode_id_hex(&record_id)
        );
        let record = EncryptedRecord::seal(
            &keys.copy_dek(),
            RecordMeta {
                vault_id: keys.vault_id(),
                record_id,
                record_kind: RecordKind::PurgeTombstone,
                operation: Operation::Purge,
                mutation_id: [0x44; ID_LEN],
                key_version: keys.key_version(),
                record_version: 2,
            },
            legacy.as_bytes(),
        )
        .expect("seal legacy tombstone");
        let error = open_record(&keys, &record).expect_err("extra fields rejected");
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("secret-title"));
        assert!(!rendered.contains("secret-password"));
    }

    #[test]
    fn limits_fail_safely() {
        let keys = test_keys();
        let mut payload = entry_payload([3; ID_LEN]);
        payload.notes = "x".repeat(MAX_RECORD_PLAINTEXT_BYTES);
        assert!(matches!(
            seal_entry(&keys, &payload, 1, [4; ID_LEN]),
            Err(ClientError::Protocol(ProtocolError::RecordTooLarge))
        ));
        let record = seal_entry(&keys, &entry_payload([3; ID_LEN]), 1, [4; ID_LEN]).expect("seal");
        let mut truncated = record.clone();
        truncated.ciphertext.truncate(15);
        assert!(matches!(
            open_record(&keys, &truncated),
            Err(ClientError::Protocol(ProtocolError::InvalidRecord))
        ));
        let mut truncated_mid = record;
        truncated_mid.ciphertext.pop();
        assert!(matches!(
            open_record(&keys, &truncated_mid),
            Err(ClientError::Protocol(ProtocolError::Authentication))
        ));
    }

    #[test]
    fn entry_payload_rejects_missing_every_field_or_unknown_type() {
        let payload = entry_payload([9; ID_LEN]);
        let value = serde_json::to_value(&payload).expect("serialize entry");
        for field in [
            "schema_version",
            "record_kind",
            "id",
            "title",
            "username",
            "password",
            "url",
            "api_key",
            "api_endpoint",
            "notes",
            "category",
            "tags",
            "favorite",
            "created",
            "updated",
            "deleted",
        ] {
            let mut missing = value.clone();
            assert!(
                missing
                    .as_object_mut()
                    .expect("entry object")
                    .remove(field)
                    .is_some(),
                "field {field} must exist in serialized payload"
            );
            assert!(
                serde_json::from_value::<EntryPayload>(missing).is_err(),
                "missing field {field} must be rejected"
            );
        }
        let mut wrong_types = value.clone();
        wrong_types["favorite"] = serde_json::json!("yes");
        assert!(serde_json::from_value::<EntryPayload>(wrong_types).is_err());
        let mut wrong_types = value.clone();
        wrong_types["tags"] = serde_json::json!("not-an-array");
        assert!(serde_json::from_value::<EntryPayload>(wrong_types).is_err());
        let mut wrong_types = value.clone();
        wrong_types["deleted"] = serde_json::json!(1.5);
        assert!(serde_json::from_value::<EntryPayload>(wrong_types).is_err());
        let mut wrong_types = value;
        wrong_types["created"] = serde_json::json!(true);
        assert!(serde_json::from_value::<EntryPayload>(wrong_types).is_err());
    }

    #[test]
    fn manifest_payload_strict_validation_and_atomic_normalization() {
        assert_eq!(SharedSettings::default().bin_retention_days, 30);
        assert!(serde_json::from_str::<SharedSettings>("{}").is_err());
        assert!(
            serde_json::from_str::<SharedSettings>(
                r#"{"bin_retention_days":7,"extra":true}"#
            )
            .is_err()
        );
        let settings: SharedSettings =
            serde_json::from_str(r#"{"bin_retention_days":7}"#).expect("settings");
        assert_eq!(settings.bin_retention_days, 7);

        let payload = manifest_payload();
        let value = serde_json::to_value(&payload).expect("manifest json");
        for field in ["schema_version", "record_kind", "categories", "tags", "settings"] {
            let mut missing = value.clone();
            assert!(
                missing
                    .as_object_mut()
                    .expect("manifest object")
                    .remove(field)
                    .is_some()
            );
            assert!(
                serde_json::from_value::<ManifestPayload>(missing).is_err(),
                "missing manifest field {field} must be rejected"
            );
        }
        let mut extra = value.clone();
        extra["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ManifestPayload>(extra).is_err());

        let mut wrong_schema = payload.clone();
        wrong_schema.schema_version = SCHEMA_VERSION + 1;
        assert!(matches!(
            wrong_schema.validate(),
            Err(ClientError::Protocol(ProtocolError::InvalidVersion))
        ));
        let mut wrong_kind = payload.clone();
        wrong_kind.record_kind = RecordKind::Entry;
        assert!(matches!(
            wrong_kind.validate(),
            Err(ClientError::Protocol(ProtocolError::InvalidRecord))
        ));
        for invalid in [
            vec!["".to_string()],
            vec![" ".to_string()],
            vec![" Work".to_string()],
            vec!["Work ".to_string()],
            vec!["Work".to_string(), "work".to_string()],
        ] {
            let mut candidate = payload.clone();
            candidate.categories = invalid;
            assert!(candidate.validate().is_err());
        }
        for invalid in [
            vec!["".to_string()],
            vec![" Tag".to_string()],
            vec!["Tag".to_string(), "tag".to_string()],
            vec!["tag\t".to_string()],
            vec![" tag".to_string()],
        ] {
            let mut candidate = payload.clone();
            candidate.tags = invalid;
            assert!(candidate.validate().is_err());
        }
        // Categories and legacy tags may contain separator characters; the
        // management layer rejects new tag separators at input time.
        let mut category_with_separator = payload.clone();
        category_with_separator.categories = vec!["a;b".into()];
        assert!(category_with_separator.validate().is_ok());
        let mut tag_with_separator = payload.clone();
        tag_with_separator.tags = vec!["a;b".into(), "c|d".into(), "line\nbreak".into()];
        assert!(tag_with_separator.validate().is_ok());

        let mut source = ManifestPayload::new(
            vec![" Work ".into(), "work".into(), "Personal".into()],
            vec![" Tag ".into(), "TAG".into(), "Other".into()],
            SharedSettings::default(),
        )
        .expect("normalized");
        assert_eq!(source.categories, vec!["Work", "Personal"]);
        assert_eq!(source.tags, vec!["Tag", "Other"]);
        source.categories = vec![" Work ".into(), "Personal".into()];
        source.tags = vec![" ".into()];
        assert!(source.normalize().is_err());
        assert_eq!(source.categories, vec![" Work ", "Personal"]);
        assert_eq!(source.tags, vec![" "]);
        assert!(ManifestPayload::new(vec!["".into()], vec![], SharedSettings::default()).is_err());
        assert!(ManifestPayload::new(vec![], vec![" \t".into()], SharedSettings::default()).is_err());
        let mut legacy_roundtrip = manifest_payload();
        legacy_roundtrip.tags = vec!["a;b".into(), "c|d".into(), "line\nbreak".into()];
        legacy_roundtrip.validate().expect("legacy tags validate");
        let value = serde_json::to_value(&legacy_roundtrip).expect("legacy manifest json");
        let decoded: ManifestPayload =
            serde_json::from_value(value).expect("legacy manifest decode");
        assert_eq!(decoded.tags, legacy_roundtrip.tags);
    }

    #[test]
    fn purge_payload_is_strict_minimal_three_fields() {
        let keys = test_keys();
        let record_id = [3; ID_LEN];
        let payload = PurgeTombstonePayload::new(record_id);
        payload.validate().expect("valid tombstone");
        let value = serde_json::to_value(&payload).expect("serialize tombstone");
        assert_eq!(value.as_object().expect("object").len(), 3);
        assert_eq!(
            serde_json::from_value::<PurgeTombstonePayload>(value.clone()).expect("roundtrip"),
            payload
        );
        for field in ["schema_version", "record_kind", "id"] {
            let mut missing = value.clone();
            missing
                .as_object_mut()
                .expect("object")
                .remove(field)
                .expect("field exists");
            assert!(serde_json::from_value::<PurgeTombstonePayload>(missing).is_err());
        }
        for field in ["title", "username", "password", "uri", "notes"] {
            let mut extra = value.clone();
            extra[field] = serde_json::json!("legacy-secret-marker");
            assert!(serde_json::from_value::<PurgeTombstonePayload>(extra).is_err());
        }
        let mut wrong_schema = payload.clone();
        wrong_schema.schema_version = SCHEMA_VERSION + 1;
        assert!(matches!(
            wrong_schema.validate(),
            Err(ClientError::Protocol(ProtocolError::InvalidVersion))
        ));
        let mut wrong_kind = payload.clone();
        wrong_kind.record_kind = RecordKind::Entry;
        assert!(matches!(
            wrong_kind.validate(),
            Err(ClientError::Protocol(ProtocolError::InvalidRecord))
        ));
        let mut manifest_id = payload.clone();
        manifest_id.id = encode_id_hex(&MANIFEST_RECORD_ID);
        assert!(manifest_id.validate().is_err());
        assert!(seal_purge_tombstone(&keys, record_id, 0, [4; ID_LEN]).is_err());
        assert!(seal_purge_tombstone(&keys, MANIFEST_RECORD_ID, 1, [4; ID_LEN]).is_err());
    }

    #[test]
    fn seal_rejects_invalid_payload_metadata_and_parameters() {
        let keys = test_keys();
        let id = [3; ID_LEN];
        let mut entry = entry_payload(id);
        entry.schema_version = SCHEMA_VERSION + 1;
        assert!(seal_entry(&keys, &entry, 1, [4; ID_LEN]).is_err());
        let mut entry = entry_payload(id);
        entry.record_kind = RecordKind::Manifest;
        assert!(seal_entry(&keys, &entry, 1, [4; ID_LEN]).is_err());
        let mut entry = entry_payload(id);
        entry.id = encode_id_hex(&MANIFEST_RECORD_ID);
        assert!(seal_entry(&keys, &entry, 1, [4; ID_LEN]).is_err());
        let mut entry = entry_payload(id);
        entry.id = encode_id_hex(&[0xab; ID_LEN]).to_ascii_uppercase();
        assert!(seal_entry(&keys, &entry, 1, [4; ID_LEN]).is_err());
        assert!(seal_entry(&keys, &entry_payload(id), 0, [4; ID_LEN]).is_err());

        let manifest = manifest_payload();
        assert!(seal_manifest(&keys, &manifest, 0, [4; ID_LEN]).is_err());
        let mut wrong_schema = manifest.clone();
        wrong_schema.schema_version = SCHEMA_VERSION + 1;
        assert!(seal_manifest(&keys, &wrong_schema, 1, [4; ID_LEN]).is_err());
        let mut wrong_kind = manifest.clone();
        wrong_kind.record_kind = RecordKind::Entry;
        assert!(seal_manifest(&keys, &wrong_kind, 1, [4; ID_LEN]).is_err());
        let mut untrimmed = manifest;
        untrimmed.categories = vec![" Work".into()];
        assert!(seal_manifest(&keys, &untrimmed, 1, [4; ID_LEN]).is_err());
    }

    #[test]
    fn open_rejects_tampered_aad_truncation_and_wrong_keys() {
        let keys = test_keys();
        let record_id = [3; ID_LEN];
        let mutation_id = [4; ID_LEN];
        let record = seal_entry(&keys, &entry_payload(record_id), 2, mutation_id)
            .expect("seal entry");

        let mut tampered = record.clone();
        tampered.schema_version = SCHEMA_VERSION + 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.vault_id[0] ^= 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.record_id[0] ^= 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.mutation_id[0] ^= 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.operation = Operation::Purge;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.key_version += 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.record_version += 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.nonce[0] ^= 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.record_kind = RecordKind::PurgeTombstone;
        tampered.operation = Operation::Purge;
        assert!(open_record(&keys, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.record_kind = RecordKind::Manifest;
        tampered.operation = Operation::ManifestUpdate;
        tampered.record_id = MANIFEST_RECORD_ID;
        assert!(open_record(&keys, &tampered).is_err());

        let mut truncated = record.clone();
        truncated.ciphertext.truncate(15);
        assert!(matches!(
            open_record(&keys, &truncated),
            Err(ClientError::Protocol(ProtocolError::InvalidRecord))
        ));
        let mut truncated_mid = record.clone();
        truncated_mid.ciphertext.pop();
        assert!(matches!(
            open_record(&keys, &truncated_mid),
            Err(ClientError::Protocol(ProtocolError::Authentication))
        ));
        let mut oversized = record.clone();
        oversized.ciphertext = vec![0; MAX_RECORD_CIPHERTEXT_BYTES + 1];
        assert!(matches!(
            open_record(&keys, &oversized),
            Err(ClientError::Protocol(ProtocolError::RecordTooLarge))
        ));

        let other_keys = keys_for([9; ID_LEN], DEK);
        assert!(open_record(&other_keys, &record).is_err());
        let other_vault_record = raw_seal(&other_keys, entry_meta(&other_keys, record_id, 1, mutation_id), b"{}");
        assert!(open_record(&keys, &other_vault_record).is_err());
        let wrong_dek_record = {
            let other_dek = [0x99; KEY_LEN];
            EncryptedRecord::seal(
                &other_dek,
                entry_meta(&keys, record_id, 1, mutation_id),
                b"{}",
            )
            .expect("seal wrong dek")
        };
        assert!(matches!(
            open_record(&keys, &wrong_dek_record),
            Err(ClientError::Protocol(ProtocolError::Authentication))
        ));
    }

    #[test]
    fn open_rejects_authenticated_payload_metadata_mismatches() {
        let keys = test_keys();
        let record_id = [3; ID_LEN];
        let mutation_id = [4; ID_LEN];
        let other_id = encode_id_hex(&[5; ID_LEN]);

        let base_entry = serde_json::to_value(entry_payload(record_id)).expect("entry value");
        let mut wrong_schema = base_entry.clone();
        wrong_schema["schema_version"] = serde_json::json!(SCHEMA_VERSION + 1);
        let mut wrong_kind = base_entry.clone();
        wrong_kind["record_kind"] = serde_json::json!("manifest");
        let mut wrong_id = base_entry.clone();
        wrong_id["id"] = serde_json::json!(other_id);
        let mut manifest_payload_id = base_entry;
        manifest_payload_id["id"] = serde_json::json!(encode_id_hex(&MANIFEST_RECORD_ID));
        for value in [wrong_schema, wrong_kind, wrong_id, manifest_payload_id] {
            let plaintext = serde_json::to_vec(&value).expect("serialize raw entry");
            let record = raw_seal(&keys, entry_meta(&keys, record_id, 1, mutation_id), &plaintext);
            assert!(
                open_record(&keys, &record).is_err(),
                "entry payload mismatch must be rejected"
            );
        }

        let base_manifest = serde_json::to_value(manifest_payload()).expect("manifest value");
        let mut wrong_schema = base_manifest.clone();
        wrong_schema["schema_version"] = serde_json::json!(SCHEMA_VERSION + 1);
        let mut wrong_kind = base_manifest.clone();
        wrong_kind["record_kind"] = serde_json::json!("entry");
        let mut extra_field = base_manifest;
        extra_field["extra_secret"] = serde_json::json!("secret-plaintext-marker");
        for value in [wrong_schema, wrong_kind, extra_field] {
            let plaintext = serde_json::to_vec(&value).expect("serialize raw manifest");
            let record = raw_seal(
                &keys,
                manifest_meta(&keys, 1, mutation_id),
                &plaintext,
            );
            let error = open_record(&keys, &record).expect_err("manifest mismatch must fail");
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("secret-plaintext-marker"));
        }

        let base_purge = serde_json::to_value(PurgeTombstonePayload::new(record_id))
            .expect("purge value");
        let mut wrong_schema = base_purge.clone();
        wrong_schema["schema_version"] = serde_json::json!(SCHEMA_VERSION + 1);
        let mut wrong_kind = base_purge.clone();
        wrong_kind["record_kind"] = serde_json::json!("entry");
        let mut wrong_id = base_purge.clone();
        wrong_id["id"] = serde_json::json!(other_id);
        let mut extra_field = base_purge;
        extra_field["password"] = serde_json::json!("secret-plaintext-marker");
        for value in [wrong_schema, wrong_kind, wrong_id, extra_field] {
            let plaintext = serde_json::to_vec(&value).expect("serialize raw purge");
            let record = raw_seal(&keys, purge_meta(&keys, record_id, 1, mutation_id), &plaintext);
            let error = open_record(&keys, &record).expect_err("purge mismatch must fail");
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("secret-plaintext-marker"));
        }

        // Malformed JSON and wrong-key decryption errors stay free of payload data.
        let malformed = b"not-json secret-plaintext-marker";
        let record = raw_seal(&keys, entry_meta(&keys, record_id, 1, mutation_id), malformed);
        let error = open_record(&keys, &record).expect_err("malformed payload");
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("secret-plaintext-marker"));
    }

    #[test]
    fn secrets_remain_zeroizing_and_redacted_across_codec() {
        fn assert_zeroizing_string(_: &Zeroizing<String>) {}

        let keys = test_keys();
        let record_id = [3; ID_LEN];
        let mut payload = entry_payload(record_id);
        assert_zeroizing_string(&payload.password);
        assert_zeroizing_string(&payload.api_key);
        payload.password = Zeroizing::new("secret-password-marker".into());
        payload.api_key = Zeroizing::new("secret-api-key-marker".into());
        let payload_debug = format!("{payload:?}");
        assert!(!payload_debug.contains("secret-password-marker"));
        assert!(!payload_debug.contains("secret-api-key-marker"));
        assert!(payload_debug.contains(REDACTED));

        let record = seal_entry(&keys, &payload, 1, [4; ID_LEN]).expect("seal");
        let decoded = open_record(&keys, &record).expect("open");
        let decoded_debug = format!("{decoded:?}");
        assert!(!decoded_debug.contains("secret-password-marker"));
        assert!(!decoded_debug.contains("secret-api-key-marker"));
        let DecodedRecord::Entry(opened) = decoded else {
            panic!("expected entry");
        };
        assert_zeroizing_string(&opened.password);
        assert_zeroizing_string(&opened.api_key);

        let mut buffer = LimitedPlaintextBuffer::new(4);
        let _: &Zeroizing<Vec<u8>> = &buffer.bytes;
        assert_eq!(buffer.write(b"abcd").expect("write within limit"), 4);
        assert!(buffer.write(b"e").is_err());
        assert!(buffer.exceeded);
        assert_eq!(buffer.as_slice(), b"abcd");
        let mut large = LimitedPlaintextBuffer::new(16);
        assert_eq!(large.write(b"secret-marker").expect("write"), 13);
        assert_eq!(large.as_slice(), b"secret-marker");
    }

}
