//! Typed write outcomes, conflict classification and immutable prepared
//! mutations.
//!
//! A [`PreparedMutation`] validates its request locally, serializes the JSON
//! body exactly once into a zeroizing buffer and keeps the matching
//! `Idempotency-Key`. Calling [`PreparedMutation::submit`] again (for example
//! after a network error, timeout, HTTP 408/429 or 5xx) replays the exact same
//! bytes and key. After a 409 conflict the caller must read the current record
//! and construct a fresh mutation with a new random `mutation_id`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Write};

use pnb_protocol::api::{
    BatchChange, BatchWriteRequest, BatchWriteResponse, ConflictDetail, MAX_BATCH_BODY_BYTES,
    MAX_BATCH_RECORDS, PutRecordRequest, PutRecordResponse, encode_id_hex,
};
use pnb_protocol::envelope::{MANIFEST_RECORD_ID, RecordKind};
use pnb_protocol::{ID_LEN, ProtocolError, random_array};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::api::RemoteClient;
use crate::error::{ApiError, ClientError, codes};
use crate::record_codec::{self, EntryPayload, ManifestPayload};
use crate::transport::{Method, RequestOptions, RetryMode};
use crate::vault_keys::VaultKeys;

/// Kind of a typed 409 write conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictKind {
    Version,
    Manifest,
    /// The record was permanently deleted by another client. The server
    /// reports this as a 409 `record_purged` before it compares versions, so
    /// it is a terminal conflict: retrying the same edit can never succeed.
    Purged,
}

/// Safe, normalized representation of a `version_conflict`,
/// `manifest_conflict` or `record_purged` response. It never contains
/// ciphertext, tokens or the raw response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteConflict {
    kind: ConflictKind,
    status: u16,
    code: &'static str,
    message: String,
    request_id: Option<String>,
    conflicts: Vec<ConflictDetail>,
}

impl WriteConflict {
    pub(crate) fn from_api_error(error: &ApiError) -> Option<Self> {
        if error.status != 409 {
            return None;
        }
        let kind = match error.code.as_str() {
            codes::VERSION_CONFLICT => ConflictKind::Version,
            codes::MANIFEST_CONFLICT => ConflictKind::Manifest,
            codes::RECORD_PURGED => ConflictKind::Purged,
            _ => return None,
        };
        let mut conflicts = Vec::new();
        if let Some(detail) = &error.conflict {
            conflicts.push(detail.clone());
        }
        if let Some(details) = &error.conflicts {
            for detail in details {
                if !conflicts.contains(detail) {
                    conflicts.push(detail.clone());
                }
            }
        }
        Some(Self {
            kind,
            status: error.status,
            code: match kind {
                ConflictKind::Version => codes::VERSION_CONFLICT,
                ConflictKind::Manifest => codes::MANIFEST_CONFLICT,
                ConflictKind::Purged => codes::RECORD_PURGED,
            },
            message: error.message.clone(),
            request_id: error.request_id.clone(),
            conflicts,
        })
    }

    #[must_use]
    pub fn kind(&self) -> ConflictKind {
        self.kind
    }

    /// Normalized conflict details (the single `conflict` field and/or the
    /// `conflicts` array, deduplicated in response order).
    #[must_use]
    pub fn conflicts(&self) -> &[ConflictDetail] {
        &self.conflicts
    }

    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    #[must_use]
    pub fn code(&self) -> &'static str {
        self.code
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
}

impl fmt::Display for WriteConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "write conflict ({}): {}", self.code, self.message)?;
        if let Some(request_id) = &self.request_id {
            write!(f, " [request {request_id}]")?;
        }
        Ok(())
    }
}

/// Result of an idempotent write: a 2xx applied/replayed response or a typed
/// 409 version/manifest conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOutcome<T> {
    Applied(T),
    Conflict(WriteConflict),
}

/// Typed response returned by [`PreparedMutation::submit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MutationResult {
    Single(PutRecordResponse),
    Batch(BatchWriteResponse),
}

/// Input item used to build an atomic [`PreparedMutation`] batch.
///
/// The caller supplies the base version from its synchronized local state;
/// each item's record version is computed as `base_version + 1` with checked
/// arithmetic. `EntryPayload` keeps its redacted `Debug` and is not `Clone`.
// Entry is intentionally inline for direct pattern matching when building
// a small bounded batch.
#[allow(clippy::large_enum_variant)]
pub enum BatchChangeInput {
    Entry {
        payload: EntryPayload,
        base_version: u64,
    },
    PurgeTombstone {
        record_id: [u8; ID_LEN],
        base_version: u64,
    },
    Manifest {
        payload: ManifestPayload,
        base_version: u64,
    },
}

impl fmt::Debug for BatchChangeInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entry {
                payload,
                base_version,
            } => f
                .debug_struct("Entry")
                .field("payload", payload)
                .field("base_version", base_version)
                .finish(),
            Self::PurgeTombstone {
                record_id,
                base_version,
            } => f
                .debug_struct("PurgeTombstone")
                .field("record_id", record_id)
                .field("base_version", base_version)
                .finish(),
            Self::Manifest {
                payload,
                base_version,
            } => f
                .debug_struct("Manifest")
                .field("payload", payload)
                .field("base_version", base_version)
                .finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpectedRecord {
    pub(crate) record_id: [u8; ID_LEN],
    pub(crate) record_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MutationTarget {
    Put { record: ExpectedRecord },
    Batch { expected: Vec<ExpectedRecord> },
}

/// Locally validated, immutable request body for one idempotent write.
///
/// The JSON body is serialized exactly once into a zeroizing buffer and is
/// never re-serialized or modified by later `submit` calls. The type is not
/// `Clone`, and `Debug` exposes only identifiers and body length.
pub struct PreparedMutation {
    vault_id: [u8; ID_LEN],
    mutation_id: [u8; ID_LEN],
    idempotency_key: String,
    target: MutationTarget,
    body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for PreparedMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedMutation")
            .field("vault_id", &self.vault_id)
            .field("mutation_id", &self.mutation_id)
            .field("target", &self.target)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl PreparedMutation {
    fn new(
        vault_id: [u8; ID_LEN],
        mutation_id: [u8; ID_LEN],
        target: MutationTarget,
        body: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            vault_id,
            mutation_id,
            idempotency_key: encode_id_hex(&mutation_id),
            target,
            body,
        }
    }

    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.vault_id
    }

    #[must_use]
    pub fn mutation_id(&self) -> [u8; ID_LEN] {
        self.mutation_id
    }

    #[must_use]
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    #[must_use]
    pub fn is_batch(&self) -> bool {
        matches!(self.target, MutationTarget::Batch { .. })
    }

    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.body.len()
    }

    /// Wraps an already-built single-record request after local validation
    /// and a single serialization. The mutation id is
    /// `request.record.mutation_id`.
    pub(crate) fn from_put_request(
        vault_id: [u8; ID_LEN],
        request: PutRecordRequest,
    ) -> Result<Self, ClientError> {
        let record = ExpectedRecord {
            record_id: request.record.record_id,
            record_version: request.record.record_version,
        };
        let (mutation_id, body) = encode_put_request(vault_id, &request)?;
        Ok(Self::new(
            vault_id,
            mutation_id,
            MutationTarget::Put { record },
            body,
        ))
    }

    /// Wraps an already-built batch request after local validation and a
    /// single serialization. The mutation id is `request.mutation_id`.
    pub(crate) fn from_batch_request(
        vault_id: [u8; ID_LEN],
        request: BatchWriteRequest,
    ) -> Result<Self, ClientError> {
        let (mutation_id, body) = encode_batch_request(vault_id, &request)?;
        let expected = request
            .changes
            .iter()
            .map(|change| ExpectedRecord {
                record_id: change.record_id,
                record_version: change.record.record_version,
            })
            .collect();
        Ok(Self::new(
            vault_id,
            mutation_id,
            MutationTarget::Batch { expected },
            body,
        ))
    }

    /// Prepares an Entry create/update with a fresh random mutation id.
    ///
    /// The caller must provide `base_version` from its synchronized state:
    /// `0` for a new entry, or the current record version for an update.
    /// `record_version` is `base_version + 1` using checked arithmetic;
    /// `base_manifest_version` is the current Manifest version.
    pub fn prepare_entry(
        keys: &VaultKeys,
        payload: &EntryPayload,
        base_version: u64,
        base_manifest_version: u64,
    ) -> Result<Self, ClientError> {
        payload.validate()?;
        let record_version = next_record_version(base_version)?;
        let mutation_id = fresh_mutation_id()?;
        let record = record_codec::seal_entry(keys, payload, record_version, mutation_id)?;
        let request = PutRecordRequest {
            base_manifest_version,
            base_version,
            record,
        };
        Self::from_put_request(keys.vault_id(), request)
    }

    /// Prepares a PurgeTombstone at `base_version + 1` with a fresh mutation
    /// id. The caller supplies the current record version from its
    /// synchronized state.
    pub fn prepare_purge(
        keys: &VaultKeys,
        record_id: [u8; ID_LEN],
        base_version: u64,
        base_manifest_version: u64,
    ) -> Result<Self, ClientError> {
        if record_id == MANIFEST_RECORD_ID {
            return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
        }
        let record_version = next_record_version(base_version)?;
        let mutation_id = fresh_mutation_id()?;
        let record =
            record_codec::seal_purge_tombstone(keys, record_id, record_version, mutation_id)?;
        let request = PutRecordRequest {
            base_manifest_version,
            base_version,
            record,
        };
        Self::from_put_request(keys.vault_id(), request)
    }

    /// Prepares a Manifest update whose `base_version` equals
    /// `base_manifest_version` (the current Manifest version), with
    /// `record_version = base_manifest_version + 1` and free random mutation
    /// id. The caller must supply the current Manifest version from its
    /// synchronized state.
    pub fn prepare_manifest(
        keys: &VaultKeys,
        payload: &ManifestPayload,
        base_manifest_version: u64,
    ) -> Result<Self, ClientError> {
        payload.validate()?;
        let record_version = next_record_version(base_manifest_version)?;
        let mutation_id = fresh_mutation_id()?;
        let record = record_codec::seal_manifest(keys, payload, record_version, mutation_id)?;
        let request = PutRecordRequest {
            base_manifest_version,
            base_version: base_manifest_version,
            record,
        };
        Self::from_put_request(keys.vault_id(), request)
    }

    /// Prepares an atomic batch sharing one fresh mutation id. Every item
    /// carries its own `base_version` from synchronized state and is sealed
    /// with `record_version = base_version + 1`; the request is validated
    /// locally (including manifest base version and unique record ids).
    pub fn prepare_batch(
        keys: &VaultKeys,
        base_manifest_version: u64,
        changes: Vec<BatchChangeInput>,
    ) -> Result<Self, ClientError> {
        if changes.is_empty() {
            return Err(ClientError::InvalidInput(
                "batch must contain at least one change",
            ));
        }
        if changes.len() > MAX_BATCH_RECORDS {
            return Err(ClientError::InvalidInput(
                "batch exceeds maximum record count",
            ));
        }
        let mut record_ids = HashSet::with_capacity(changes.len());
        for change in &changes {
            let record_id = match change {
                BatchChangeInput::Entry {
                    payload,
                    base_version,
                } => {
                    payload.validate()?;
                    next_record_version(*base_version)?;
                    payload.record_id()?
                }
                BatchChangeInput::PurgeTombstone {
                    record_id,
                    base_version,
                } => {
                    if *record_id == MANIFEST_RECORD_ID {
                        return Err(ClientError::Protocol(ProtocolError::InvalidRecord));
                    }
                    next_record_version(*base_version)?;
                    *record_id
                }
                BatchChangeInput::Manifest {
                    payload,
                    base_version,
                } => {
                    payload.validate()?;
                    if base_version != &base_manifest_version {
                        return Err(ClientError::InvalidInput(
                            "manifest base version must equal base manifest version",
                        ));
                    }
                    next_record_version(*base_version)?;
                    MANIFEST_RECORD_ID
                }
            };
            if !record_ids.insert(record_id) {
                return Err(ClientError::InvalidInput(
                    "batch must not contain duplicate record ids",
                ));
            }
        }
        let mutation_id = fresh_mutation_id()?;
        let mut sealed = Vec::with_capacity(changes.len());
        let mut sealed_ciphertext_bytes: usize = 0;
        for change in changes {
            let (record_id, base_version, record) = match change {
                BatchChangeInput::Entry {
                    payload,
                    base_version,
                } => {
                    let record_version = next_record_version(base_version)?;
                    let record =
                        record_codec::seal_entry(keys, &payload, record_version, mutation_id)?;
                    (record.record_id, base_version, record)
                }
                BatchChangeInput::PurgeTombstone {
                    record_id,
                    base_version,
                } => {
                    let record_version = next_record_version(base_version)?;
                    let record = record_codec::seal_purge_tombstone(
                        keys,
                        record_id,
                        record_version,
                        mutation_id,
                    )?;
                    (record_id, base_version, record)
                }
                BatchChangeInput::Manifest {
                    payload,
                    base_version,
                } => {
                    let record_version = next_record_version(base_version)?;
                    let record =
                        record_codec::seal_manifest(keys, &payload, record_version, mutation_id)?;
                    (MANIFEST_RECORD_ID, base_version, record)
                }
            };
            sealed_ciphertext_bytes = sealed_ciphertext_bytes
                .checked_add(record.ciphertext.len())
                .ok_or(ClientError::InvalidInput(
                    "write request exceeds maximum body size",
                ))?;
            if sealed_ciphertext_bytes > MAX_BATCH_BODY_BYTES {
                return Err(ClientError::InvalidInput(
                    "write request exceeds maximum body size",
                ));
            }
            sealed.push(BatchChange {
                record_id,
                base_version,
                record,
            });
        }
        let request = BatchWriteRequest {
            mutation_id,
            base_manifest_version,
            changes: sealed,
        };
        Self::from_batch_request(keys.vault_id(), request)
    }

    /// Submits the immutable request body with `RetryMode::Idempotent`.
    ///
    /// The transport retries retryable failures within one call using the
    /// exact same bytes and `Idempotency-Key`; callers may also call `submit`
    /// again on the same object after network/timeout/408/429/5xx failures.
    /// A 409 `version_conflict`/`manifest_conflict` is returned as
    /// `Ok(WriteOutcome::Conflict(_))` and is never retried automatically.
    pub async fn submit(
        &self,
        client: &RemoteClient,
        access_token: &str,
    ) -> Result<WriteOutcome<MutationResult>, ClientError> {
        let options = RequestOptions::new()
            .bearer(access_token)
            .idempotency_key(&self.idempotency_key)
            .retry_mode(RetryMode::Idempotent);
        match &self.target {
            MutationTarget::Put { record } => {
                let path = format!(
                    "/v1/vault/{}/records/{}",
                    encode_id_hex(&self.vault_id),
                    encode_id_hex(&record.record_id)
                );
                let result = client
                    .transport()
                    .send_encoded_json::<PutRecordResponse>(
                        Method::PUT,
                        &path,
                        options,
                        self.body.as_slice(),
                    )
                    .await;
                let outcome = classify_put_response(result, self.mutation_id, *record)?;
                Ok(match outcome {
                    WriteOutcome::Applied(response) => {
                        WriteOutcome::Applied(MutationResult::Single(response))
                    }
                    WriteOutcome::Conflict(conflict) => WriteOutcome::Conflict(conflict),
                })
            }
            MutationTarget::Batch { expected } => {
                let path = format!("/v1/vault/{}/batches", encode_id_hex(&self.vault_id));
                let result = client
                    .transport()
                    .send_encoded_json::<BatchWriteResponse>(
                        Method::POST,
                        &path,
                        options,
                        self.body.as_slice(),
                    )
                    .await;
                let outcome = classify_batch_response(result, self.mutation_id, expected)?;
                Ok(match outcome {
                    WriteOutcome::Applied(response) => {
                        WriteOutcome::Applied(MutationResult::Batch(response))
                    }
                    WriteOutcome::Conflict(conflict) => WriteOutcome::Conflict(conflict),
                })
            }
        }
    }
}

/// Maps an HTTP result into a typed write outcome; only the typed 409 codes
/// (`version_conflict` / `manifest_conflict` / `record_purged`) become
/// `WriteOutcome::Conflict`.
pub(crate) fn classify_write_result<T>(
    result: Result<T, ClientError>,
) -> Result<WriteOutcome<T>, ClientError> {
    match result {
        Ok(value) => Ok(WriteOutcome::Applied(value)),
        Err(ClientError::Api(error)) => {
            if let Some(conflict) = WriteConflict::from_api_error(&error) {
                Ok(WriteOutcome::Conflict(conflict))
            } else {
                Err(ClientError::Api(error))
            }
        }
        Err(error) => Err(error),
    }
}

const WRITE_RESPONSE_MISMATCH: &str = "write response does not match request";

/// Verifies that an applied single-record write response echoes the request
/// identifiers without leaking response contents into the error.
pub(crate) fn validate_put_response(
    mutation_id: [u8; ID_LEN],
    expected: ExpectedRecord,
    response: &PutRecordResponse,
) -> Result<(), ClientError> {
    if response.mutation_id != mutation_id
        || response.record_id != expected.record_id
        || response.record_version != expected.record_version
    {
        return Err(ClientError::InvalidResponse(WRITE_RESPONSE_MISMATCH));
    }
    Ok(())
}

/// Verifies that an applied batch response echoes the request mutation id and
/// maps one-to-one onto the requested changes by `record_id`, independent of
/// result order. Missing, extra, duplicate, unknown or mismatched-version
/// results are rejected with a fixed safe error.
pub(crate) fn validate_batch_response(
    mutation_id: [u8; ID_LEN],
    expected: &[ExpectedRecord],
    response: &BatchWriteResponse,
) -> Result<(), ClientError> {
    if response.mutation_id != mutation_id || response.results.len() != expected.len() {
        return Err(ClientError::InvalidResponse(WRITE_RESPONSE_MISMATCH));
    }
    let mut expected_versions = HashMap::with_capacity(expected.len());
    for record in expected {
        expected_versions.insert(record.record_id, record.record_version);
    }
    if expected_versions.len() != expected.len() {
        return Err(ClientError::InvalidResponse(WRITE_RESPONSE_MISMATCH));
    }
    let mut seen = HashSet::with_capacity(response.results.len());
    for result in &response.results {
        let Some(expected_version) = expected_versions.get(&result.record_id) else {
            return Err(ClientError::InvalidResponse(WRITE_RESPONSE_MISMATCH));
        };
        if result.record_version != *expected_version || !seen.insert(result.record_id) {
            return Err(ClientError::InvalidResponse(WRITE_RESPONSE_MISMATCH));
        }
    }
    if seen.len() != expected.len() {
        return Err(ClientError::InvalidResponse(WRITE_RESPONSE_MISMATCH));
    }
    Ok(())
}

/// Classifies a single-record write result and validates any 2xx applied
/// response against the request expected metadata before returning it.
pub(crate) fn classify_put_response(
    result: Result<PutRecordResponse, ClientError>,
    mutation_id: [u8; ID_LEN],
    expected: ExpectedRecord,
) -> Result<WriteOutcome<PutRecordResponse>, ClientError> {
    match classify_write_result(result)? {
        WriteOutcome::Applied(response) => {
            validate_put_response(mutation_id, expected, &response)?;
            Ok(WriteOutcome::Applied(response))
        }
        WriteOutcome::Conflict(conflict) => Ok(WriteOutcome::Conflict(conflict)),
    }
}

/// Classifies a batch write result and validates any 2xx applied response
/// against the request expected metadata before returning it.
pub(crate) fn classify_batch_response(
    result: Result<BatchWriteResponse, ClientError>,
    mutation_id: [u8; ID_LEN],
    expected: &[ExpectedRecord],
) -> Result<WriteOutcome<BatchWriteResponse>, ClientError> {
    match classify_write_result(result)? {
        WriteOutcome::Applied(response) => {
            validate_batch_response(mutation_id, expected, &response)?;
            Ok(WriteOutcome::Applied(response))
        }
        WriteOutcome::Conflict(conflict) => Ok(WriteOutcome::Conflict(conflict)),
    }
}

pub(crate) fn encode_put_request(
    vault_id: [u8; ID_LEN],
    request: &PutRecordRequest,
) -> Result<([u8; ID_LEN], Zeroizing<Vec<u8>>), ClientError> {
    validate_put_request(vault_id, request)?;
    let body = serialize_request(request)?;
    ensure_body_size(body.len())?;
    Ok((request.record.mutation_id, body))
}

pub(crate) fn encode_batch_request(
    vault_id: [u8; ID_LEN],
    request: &BatchWriteRequest,
) -> Result<([u8; ID_LEN], Zeroizing<Vec<u8>>), ClientError> {
    validate_batch_request(vault_id, request)?;
    let body = serialize_request(request)?;
    ensure_body_size(body.len())?;
    Ok((request.mutation_id, body))
}

fn validate_put_request(
    vault_id: [u8; ID_LEN],
    request: &PutRecordRequest,
) -> Result<(), ClientError> {
    let record = &request.record;
    record
        .validate_envelope()
        .map_err(ClientError::Protocol)?;
    if record.vault_id != vault_id {
        return Err(ClientError::InvalidInput(
            "record vault id does not match vault id",
        ));
    }
    if request.base_version.checked_add(1) != Some(record.record_version) {
        return Err(ClientError::InvalidInput(
            "record version must equal base version plus one",
        ));
    }
    if record.record_kind == RecordKind::Manifest
        && request.base_version != request.base_manifest_version
    {
        return Err(ClientError::InvalidInput(
            "manifest base version must equal base manifest version",
        ));
    }
    Ok(())
}

fn validate_batch_request(
    vault_id: [u8; ID_LEN],
    request: &BatchWriteRequest,
) -> Result<(), ClientError> {
    if request.changes.is_empty() {
        return Err(ClientError::InvalidInput(
            "batch must contain at least one change",
        ));
    }
    if request.changes.len() > MAX_BATCH_RECORDS {
        return Err(ClientError::InvalidInput(
            "batch exceeds maximum record count",
        ));
    }
    let mut seen = HashSet::with_capacity(request.changes.len());
    for change in &request.changes {
        change
            .record
            .validate_envelope()
            .map_err(ClientError::Protocol)?;
        if change.record_id != change.record.record_id {
            return Err(ClientError::InvalidInput(
                "change record id does not match record envelope",
            ));
        }
        if change.record.vault_id != vault_id {
            return Err(ClientError::InvalidInput(
                "record vault id does not match vault id",
            ));
        }
        if change.record.mutation_id != request.mutation_id {
            return Err(ClientError::InvalidInput(
                "record mutation id must match batch mutation id",
            ));
        }
        if change.base_version.checked_add(1) != Some(change.record.record_version) {
            return Err(ClientError::InvalidInput(
                "record version must equal base version plus one",
            ));
        }
        if change.record.record_kind == RecordKind::Manifest
            && change.base_version != request.base_manifest_version
        {
            return Err(ClientError::InvalidInput(
                "manifest base version must equal base manifest version",
            ));
        }
        if !seen.insert(change.record_id) {
            return Err(ClientError::InvalidInput(
                "batch must not contain duplicate record ids",
            ));
        }
    }
    Ok(())
}

struct LimitedRequestBuffer {
    bytes: Zeroizing<Vec<u8>>,
    exceeded: bool,
}

impl LimitedRequestBuffer {
    fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            exceeded: false,
        }
    }
}

impl Write for LimitedRequestBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(new_len) = self.bytes.len().checked_add(data.len()) else {
            self.exceeded = true;
            return Err(io::Error::other("write request exceeds maximum body size"));
        };
        if new_len > MAX_BATCH_BODY_BYTES {
            self.exceeded = true;
            return Err(io::Error::other("write request exceeds maximum body size"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_request<T: Serialize>(request: &T) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut buffer = LimitedRequestBuffer::new();
    if serde_json::to_writer(&mut buffer, request).is_err() {
        return Err(ClientError::InvalidInput(if buffer.exceeded {
            "write request exceeds maximum body size"
        } else {
            "failed to serialize write request"
        }));
    }
    ensure_body_size(buffer.bytes.len())?;
    Ok(buffer.bytes)
}

fn ensure_body_size(len: usize) -> Result<(), ClientError> {
    if len > MAX_BATCH_BODY_BYTES {
        return Err(ClientError::InvalidInput(
            "write request exceeds maximum body size",
        ));
    }
    Ok(())
}

fn fresh_mutation_id() -> Result<[u8; ID_LEN], ClientError> {
    random_array::<ID_LEN>().map_err(|_| ClientError::Protocol(ProtocolError::Random))
}

fn next_record_version(base_version: u64) -> Result<u64, ClientError> {
    base_version
        .checked_add(1)
        .ok_or(ClientError::InvalidInput("record version overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_protocol::api::{BatchChange, BatchChangeResult};
    use pnb_protocol::envelope::{EncryptedRecord, Operation, RecordMeta};

    const VAULT: [u8; ID_LEN] = [7; ID_LEN];
    const RECORD: [u8; ID_LEN] = [8; ID_LEN];
    const MUTATION: [u8; ID_LEN] = [9; ID_LEN];
    const DEK: [u8; 32] = [0x55; 32];

    fn sealed_record(
        vault_id: [u8; ID_LEN],
        record_id: [u8; ID_LEN],
        kind: RecordKind,
        operation: Operation,
        mutation_id: [u8; ID_LEN],
        record_version: u64,
    ) -> EncryptedRecord {
        EncryptedRecord::seal(
            &DEK,
            RecordMeta {
                vault_id,
                record_id,
                record_kind: kind,
                operation,
                mutation_id,
                key_version: 1,
                record_version,
            },
            b"sealed-payload",
        )
        .expect("seal test record")
    }

    fn entry_request() -> PutRecordRequest {
        PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: sealed_record(
                VAULT,
                RECORD,
                RecordKind::Entry,
                Operation::Upsert,
                MUTATION,
                1,
            ),
        }
    }

    fn manifest_request() -> PutRecordRequest {
        PutRecordRequest {
            base_manifest_version: 1,
            base_version: 1,
            record: sealed_record(
                VAULT,
                MANIFEST_RECORD_ID,
                RecordKind::Manifest,
                Operation::ManifestUpdate,
                MUTATION,
                2,
            ),
        }
    }

    fn batch_request() -> BatchWriteRequest {
        BatchWriteRequest {
            mutation_id: MUTATION,
            base_manifest_version: 1,
            changes: vec![BatchChange {
                record_id: RECORD,
                base_version: 0,
                record: sealed_record(
                    VAULT,
                    RECORD,
                    RecordKind::Entry,
                    Operation::Upsert,
                    MUTATION,
                    1,
                ),
            }],
        }
    }

    fn api_error(status: u16, code: &str, message: &str) -> ClientError {
        ClientError::Api(Box::new(ApiError {
            status,
            code: code.to_owned(),
            message: message.to_owned(),
            retry_after_seconds: None,
            retry_after_header: None,
            conflict: None,
            conflicts: None,
            request_id: None,
        }))
    }

    #[test]
    fn body_size_boundary_is_inclusive_at_protocol_limit() {
        assert!(ensure_body_size(0).is_ok());
        assert!(ensure_body_size(MAX_BATCH_BODY_BYTES).is_ok());
        assert!(matches!(
            ensure_body_size(MAX_BATCH_BODY_BYTES + 1),
            Err(ClientError::InvalidInput(_))
        ));
    }

    #[test]
    fn record_version_overflow_is_rejected() {
        assert_eq!(next_record_version(0).expect("create"), 1);
        assert_eq!(next_record_version(41).expect("update"), 42);
        assert!(matches!(
            next_record_version(u64::MAX),
            Err(ClientError::InvalidInput(_))
        ));
    }

    #[test]
    fn local_put_validation_rejects_mismatches_before_serialization() {
        let valid = entry_request();
        assert!(encode_put_request(VAULT, &valid).is_ok());
        let (mutation_id, body) = encode_put_request(VAULT, &valid).expect("valid put");
        assert_eq!(mutation_id, MUTATION);
        assert_eq!(
            body.as_slice(),
            serde_json::to_vec(&valid).expect("serialize expected").as_slice()
        );

        let wrong_vault = sealed_record(
            [0x44; ID_LEN],
            RECORD,
            RecordKind::Entry,
            Operation::Upsert,
            MUTATION,
            1,
        );
        assert!(encode_put_request(
            VAULT,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: wrong_vault,
            }
        )
        .is_err());

        let mut invalid_envelope = valid.record.clone();
        invalid_envelope.record_version = 0;
        assert!(encode_put_request(
            VAULT,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: invalid_envelope,
            }
        )
        .is_err());

        let mut bad_base = valid.clone();
        bad_base.base_version = 5;
        assert!(encode_put_request(VAULT, &bad_base).is_err());
        let mut overflow = valid.clone();
        overflow.base_version = u64::MAX;
        assert!(encode_put_request(VAULT, &overflow).is_err());

        let manifest = manifest_request();
        assert!(encode_put_request(VAULT, &manifest).is_ok());
        let mut manifest_base = manifest_request();
        manifest_base.base_manifest_version = 2;
        assert!(encode_put_request(VAULT, &manifest_base).is_err());
        let mut manifest_base = manifest_request();
        manifest_base.base_version = 2;
        assert!(encode_put_request(VAULT, &manifest_base).is_err());

        let mut wrong_pair = manifest_request();
        wrong_pair.record.operation = Operation::Upsert;
        assert!(encode_put_request(VAULT, &wrong_pair).is_err());
    }

    #[test]
    fn local_batch_validation_rejects_invalid_combinations() {
        let valid = batch_request();
        assert!(encode_batch_request(VAULT, &valid).is_ok());
        let (mutation_id, body) = encode_batch_request(VAULT, &valid).expect("valid batch");
        assert_eq!(mutation_id, MUTATION);
        assert_eq!(
            body.as_slice(),
            serde_json::to_vec(&valid).expect("serialize expected").as_slice()
        );

        let mut empty = batch_request();
        empty.changes.clear();
        assert!(encode_batch_request(VAULT, &empty).is_err());

        let mut too_many = batch_request();
        too_many.changes = vec![batch_request().changes[0].clone(); MAX_BATCH_RECORDS + 1];
        assert!(encode_batch_request(VAULT, &too_many).is_err());

        let mut duplicate = batch_request();
        duplicate
            .changes
            .push(batch_request().changes[0].clone());
        assert!(encode_batch_request(VAULT, &duplicate).is_err());

        let mut wrong_mutation = batch_request();
        wrong_mutation.changes[0].record.mutation_id = [0x42; ID_LEN];
        assert!(encode_batch_request(VAULT, &wrong_mutation).is_err());

        let mut wrong_record_id = batch_request();
        wrong_record_id.changes[0].record_id = [0x43; ID_LEN];
        assert!(encode_batch_request(VAULT, &wrong_record_id).is_err());

        let mut wrong_vault = batch_request();
        wrong_vault.changes[0].record.vault_id = [0x44; ID_LEN];
        assert!(encode_batch_request(VAULT, &wrong_vault).is_err());

        let mut invalid_envelope = batch_request();
        invalid_envelope.changes[0].record.key_version = 0;
        assert!(encode_batch_request(VAULT, &invalid_envelope).is_err());

        let mut overflow = batch_request();
        overflow.changes[0].base_version = u64::MAX;
        assert!(encode_batch_request(VAULT, &overflow).is_err());

        let mut wrong_base = batch_request();
        wrong_base.changes[0].base_version = 1;
        assert!(encode_batch_request(VAULT, &wrong_base).is_err());

        let manifest_id = sealed_record(
            VAULT,
            MANIFEST_RECORD_ID,
            RecordKind::Manifest,
            Operation::ManifestUpdate,
            MUTATION,
            2,
        );
        let mut wrong_manifest_base = batch_request();
        wrong_manifest_base.base_manifest_version = 2;
        wrong_manifest_base.changes = vec![BatchChange {
            record_id: MANIFEST_RECORD_ID,
            base_version: 1,
            record: manifest_id,
        }];
        assert!(encode_batch_request(VAULT, &wrong_manifest_base).is_err());

        // Manifest version mismatch is only a relation error, not an envelope
        // error: the same batch passes once the top-level base matches.
        let mut fixed_manifest_base = wrong_manifest_base;
        fixed_manifest_base.base_manifest_version = 1;
        assert!(encode_batch_request(VAULT, &fixed_manifest_base).is_ok());
    }

    #[test]
    fn prepared_mutation_wraps_request_without_clone_or_body_debug() {
        let request = entry_request();
        let expected_body = serde_json::to_vec(&request).expect("serialize request");
        let prepared = PreparedMutation::from_put_request(VAULT, request).expect("prepared put");
        assert_eq!(prepared.vault_id(), VAULT);
        assert_eq!(prepared.mutation_id(), MUTATION);
        assert_eq!(prepared.idempotency_key(), encode_id_hex(&MUTATION));
        assert_eq!(prepared.encoded_len(), expected_body.len());
        assert!(!prepared.is_batch());
        let _: &Zeroizing<Vec<u8>> = &prepared.body;
        let rendered = format!("{prepared:?}");
        assert!(rendered.contains("body_bytes"));
        assert!(!rendered.contains("\"ciphertext\""));
        assert!(!rendered.contains("sealed-payload"));

        let prepared_batch =
            PreparedMutation::from_batch_request(VAULT, batch_request()).expect("prepared batch");
        assert!(prepared_batch.is_batch());
        assert_eq!(prepared_batch.mutation_id(), MUTATION);
        assert_eq!(prepared_batch.idempotency_key(), encode_id_hex(&MUTATION));
        assert!(!format!("{prepared_batch:?}").contains("\"ciphertext\""));

        let mut invalid = entry_request();
        invalid.base_version = 3;
        assert!(PreparedMutation::from_put_request(VAULT, invalid).is_err());
        let mut invalid_batch = batch_request();
        invalid_batch.changes.clear();
        assert!(PreparedMutation::from_batch_request(VAULT, invalid_batch).is_err());
    }

    #[test]
    fn classify_write_result_maps_only_typed_409_conflicts() {
        let detail_a = ConflictDetail {
            record_id: [1; ID_LEN],
            current_version: 2,
            current_revision: 3,
        };
        let detail_b = ConflictDetail {
            record_id: [2; ID_LEN],
            current_version: 4,
            current_revision: 5,
        };
        let version_error = ClientError::Api(Box::new(ApiError {
            status: 409,
            code: codes::VERSION_CONFLICT.to_owned(),
            message: "record version conflict".to_owned(),
            retry_after_seconds: None,
            retry_after_header: None,
            conflict: Some(detail_a.clone()),
            conflicts: Some(vec![detail_a.clone(), detail_b.clone()]),
            request_id: Some("req-conflict".to_owned()),
        }));
        let outcome = classify_write_result::<PutRecordResponse>(Err(version_error))
            .expect("typed version conflict");
        let WriteOutcome::Conflict(conflict) = outcome else {
            panic!("expected conflict outcome");
        };
        assert_eq!(conflict.kind(), ConflictKind::Version);
        assert_eq!(conflict.status(), 409);
        assert_eq!(conflict.code(), codes::VERSION_CONFLICT);
        assert_eq!(conflict.message(), "record version conflict");
        assert_eq!(conflict.request_id(), Some("req-conflict"));
        assert_eq!(conflict.conflicts(), &[detail_a.clone(), detail_b]);

        let manifest_error = ClientError::Api(Box::new(ApiError {
            status: 409,
            code: codes::MANIFEST_CONFLICT.to_owned(),
            message: "manifest conflict".to_owned(),
            retry_after_seconds: None,
            retry_after_header: None,
            conflict: None,
            conflicts: Some(vec![detail_a.clone()]),
            request_id: None,
        }));
        let outcome = classify_write_result::<BatchWriteResponse>(Err(manifest_error))
            .expect("typed manifest conflict");
        let WriteOutcome::Conflict(conflict) = outcome else {
            panic!("expected manifest conflict");
        };
        assert_eq!(conflict.kind(), ConflictKind::Manifest);
        assert_eq!(conflict.conflicts(), &[detail_a]);

        // record_purged is a distinct terminal conflict class, not a version
        // conflict: the server checks the permanent tombstone before versions.
        let purged_error = ClientError::Api(Box::new(ApiError {
            status: 409,
            code: codes::RECORD_PURGED.to_owned(),
            message: "purged record is terminal".to_owned(),
            retry_after_seconds: None,
            retry_after_header: None,
            conflict: None,
            conflicts: None,
            request_id: None,
        }));
        let outcome = classify_write_result::<PutRecordResponse>(Err(purged_error))
            .expect("typed purged conflict");
        let WriteOutcome::Conflict(conflict) = outcome else {
            panic!("expected purged conflict");
        };
        assert_eq!(conflict.kind(), ConflictKind::Purged);
        assert_eq!(conflict.status(), 409);
        assert_eq!(conflict.code(), codes::RECORD_PURGED);
        assert!(conflict.conflicts().is_empty());

        for error in [
            api_error(409, codes::IDEMPOTENCY_KEY_REUSED, "key reused"),
            api_error(409, codes::INVALID_RECORD_STATE, "bad state"),
            api_error(400, codes::INVALID_INPUT, "bad input"),
            api_error(500, codes::INTERNAL_ERROR, "server error"),
        ] {
            let error = classify_write_result::<PutRecordResponse>(Err(error))
                .expect_err("non-typed conflict remains an API error");
            assert!(matches!(error, ClientError::Api(_)));
        }
        assert!(matches!(
            classify_write_result::<PutRecordResponse>(Ok(PutRecordResponse {
                mutation_id: MUTATION,
                vault_revision: 2,
                record_id: RECORD,
                record_version: 1,
            }))
            .expect("applied"),
            WriteOutcome::Applied(_)
        ));
    }

    #[test]
    fn write_response_validation_rejects_mismatched_echoes() {
        let expected = ExpectedRecord {
            record_id: RECORD,
            record_version: 1,
        };
        let valid_put = PutRecordResponse {
            mutation_id: MUTATION,
            vault_revision: 2,
            record_id: RECORD,
            record_version: 1,
        };
        assert!(validate_put_response(MUTATION, expected, &valid_put).is_ok());
        for bad in [
            PutRecordResponse {
                mutation_id: [0x11; ID_LEN],
                ..valid_put.clone()
            },
            PutRecordResponse {
                record_id: [0x12; ID_LEN],
                ..valid_put.clone()
            },
            PutRecordResponse {
                record_version: 2,
                ..valid_put.clone()
            },
        ] {
            let error = validate_put_response(MUTATION, expected, &bad)
                .expect_err("put response mismatch");
            assert!(matches!(
                error,
                ClientError::InvalidResponse("write response does not match request")
            ));
        }
        let error = classify_put_response(
            Ok(PutRecordResponse {
                record_id: [0x13; ID_LEN],
                ..valid_put
            }),
            MUTATION,
            expected,
        )
        .expect_err("put classify mismatch");
        assert!(matches!(error, ClientError::InvalidResponse(_)));

        let second_id = [0x14; ID_LEN];
        let batch_expected = [
            ExpectedRecord {
                record_id: RECORD,
                record_version: 1,
            },
            ExpectedRecord {
                record_id: second_id,
                record_version: 2,
            },
        ];
        let result = |record_id, record_version| BatchChangeResult {
            record_id,
            record_version,
        };
        let valid_batch = BatchWriteResponse {
            mutation_id: MUTATION,
            vault_revision: 3,
            results: vec![result(second_id, 2), result(RECORD, 1)],
        };
        assert!(validate_batch_response(MUTATION, &batch_expected, &valid_batch).is_ok());
        let invalid_batches = [
            BatchWriteResponse {
                mutation_id: [0x15; ID_LEN],
                ..valid_batch.clone()
            },
            BatchWriteResponse {
                results: vec![result(RECORD, 1)],
                ..valid_batch.clone()
            },
            BatchWriteResponse {
                results: vec![result(RECORD, 1), result(second_id, 2), result([0x16; ID_LEN], 1)],
                ..valid_batch.clone()
            },
            BatchWriteResponse {
                results: vec![result(RECORD, 1), result(RECORD, 1)],
                ..valid_batch.clone()
            },
            BatchWriteResponse {
                results: vec![result(RECORD, 1), result([0x16; ID_LEN], 2)],
                ..valid_batch.clone()
            },
            BatchWriteResponse {
                results: vec![result(RECORD, 2), result(second_id, 2)],
                ..valid_batch.clone()
            },
        ];
        for bad in invalid_batches {
            let error = validate_batch_response(MUTATION, &batch_expected, &bad)
                .expect_err("batch response mismatch");
            assert!(matches!(
                error,
                ClientError::InvalidResponse("write response does not match request")
            ));
        }
        let error = classify_batch_response(
            Ok(BatchWriteResponse {
                results: vec![result(RECORD, 1)],
                ..valid_batch
            }),
            MUTATION,
            &batch_expected,
        )
        .expect_err("batch classify mismatch");
        assert!(matches!(error, ClientError::InvalidResponse(_)));
    }

}
