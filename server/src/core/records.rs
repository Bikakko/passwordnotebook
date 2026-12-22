use super::*;
use pnb_protocol::envelope::*;

impl ServerCore {
    pub fn get_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "record_id": hex(&record_id),
            }),
        );
        let result = self.get_record_inner(access_token, vault_id, record_id);
        self.log_result("record_get", fields, result)
    }

    fn get_record_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_vault_active(vault)?;
        vault
            .records
            .get(&record_id)
            .map(|current| current.record.clone())
            .ok_or(ServerError::RecordNotFound)
    }

    pub fn put_record(
        &mut self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        let mut fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self.put_record_inner(
            access_token,
            vault_id,
            record_id,
            idempotency_key,
            raw_body,
            &mut fields,
        );
        self.log_write_reply("record_put", fields, result)
    }

    fn put_record_inner(
        &mut self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
        fields: &mut Value,
    ) -> Result<StoredHttpResponse, ServerError> {
        if raw_body.len() > self.config.max_batch_body_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let key = parse_idempotency_key(idempotency_key)
            .map_err(|_| ServerError::InvalidInput("invalid idempotency key".into()))?;
        let request: PutRecordRequest = serde_json::from_slice(raw_body)
            .map_err(|_| ServerError::InvalidInput("invalid request json".into()))?;
        request.record.validate_envelope()?;
        let existing = std::mem::take(fields);
        *fields = merge_objects(
            existing,
            json!({
                "record_id": hex(&request.record.record_id),
                "record_kind": record_kind_name(request.record.record_kind),
                "operation": operation_name(request.record.operation),
                "key_version": request.record.key_version,
                "base_version": request.base_version,
                "record_version": request.record.record_version,
            }),
        );
        if request.record.vault_id != vault_id {
            return Err(ServerError::InvalidInput("record vault id mismatch".into()));
        }
        if request.record.record_id != record_id {
            return Err(ServerError::InvalidInput("record id mismatch".into()));
        }
        if request.record.mutation_id != key {
            return Err(ServerError::InvalidInput(
                "idempotency key must equal mutation id".into(),
            ));
        }
        if request.base_version.checked_add(1) != Some(request.record.record_version) {
            return Err(ServerError::InvalidRecordVersion);
        }
        if request.record.record_kind == RecordKind::Manifest
            && request.base_version != request.base_manifest_version
        {
            return Err(ServerError::InvalidInput(
                "manifest base_version must equal base_manifest_version".into(),
            ));
        }
        let request_hash = sha256(raw_body);
        let now = unix_now();
        let retention_seconds = self.config.idempotency_retention_seconds;
        let (reply, event) = {
            let vault = self
                .vaults
                .get_mut(&vault_id)
                .ok_or(ServerError::VaultNotFound)?;
            if vault.account_id != auth.account_id {
                return Err(ServerError::VaultNotFound);
            }
            ensure_vault_active(vault)?;
            if let Some(entry) = vault.idempotency.get(&key) {
                if entry.expires_at > now {
                    if entry.request_hash != request_hash {
                        return Err(ServerError::IdempotencyKeyReused);
                    }
                    return Ok(StoredHttpResponse {
                        status: entry.status,
                        body: entry.body.clone(),
                    });
                }
                vault.idempotency.remove(&key);
            }
            let outcome = apply_single_record(vault, &request);
            let event = match &outcome {
                Ok(response) => Some(NotificationEvent::vault_changed(
                    auth.account_id,
                    vault_id,
                    response.vault_revision,
                    vault.restore_epoch,
                )),
                Err(_) => None,
            };
            let reply =
                store_idempotent_write(retention_seconds, vault, key, request_hash, now, outcome)?;
            (reply, event)
        };
        if let Some(event) = event {
            self.pending_events.push(event);
        }
        Ok(reply)
    }

    pub fn write_batch(
        &mut self,
        access_token: &str,
        vault_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        let mut fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self.write_batch_inner(
            access_token,
            vault_id,
            idempotency_key,
            raw_body,
            &mut fields,
        );
        self.log_write_reply("record_batch", fields, result)
    }

    fn write_batch_inner(
        &mut self,
        access_token: &str,
        vault_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
        fields: &mut Value,
    ) -> Result<StoredHttpResponse, ServerError> {
        if raw_body.len() > self.config.max_batch_body_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let key = parse_idempotency_key(idempotency_key)
            .map_err(|_| ServerError::InvalidInput("invalid idempotency key".into()))?;
        let request: BatchWriteRequest = serde_json::from_slice(raw_body)
            .map_err(|_| ServerError::InvalidInput("invalid request json".into()))?;
        if request.changes.is_empty() {
            return Err(ServerError::InvalidInput(
                "batch must contain at least one change".into(),
            ));
        }
        if request.changes.len() > self.config.max_batch_records {
            return Err(ServerError::BatchTooLarge);
        }
        if request.mutation_id != key {
            return Err(ServerError::InvalidInput(
                "idempotency key must equal batch mutation id".into(),
            ));
        }
        let mut seen = HashSet::new();
        for change in &request.changes {
            change.record.validate_envelope()?;
            if change.record_id != change.record.record_id {
                return Err(ServerError::InvalidInput(
                    "change record id does not match record envelope".into(),
                ));
            }
            if change.record.vault_id != vault_id {
                return Err(ServerError::InvalidInput("record vault id mismatch".into()));
            }
            if change.record.mutation_id != request.mutation_id {
                return Err(ServerError::InvalidInput(
                    "record mutation id must match batch mutation id".into(),
                ));
            }
            if change.base_version.checked_add(1) != Some(change.record.record_version) {
                return Err(ServerError::InvalidRecordVersion);
            }
            if change.record.record_kind == RecordKind::Manifest
                && change.base_version != request.base_manifest_version
            {
                return Err(ServerError::InvalidInput(
                    "manifest base_version must equal base_manifest_version".into(),
                ));
            }
            if !seen.insert(change.record_id) {
                return Err(ServerError::InvalidInput(
                    "batch must not contain duplicate record ids".into(),
                ));
            }
        }
        let existing = std::mem::take(fields);
        *fields = merge_objects(
            existing,
            json!({
                "mutation_id": hex(&request.mutation_id),
                "base_manifest_version": request.base_manifest_version,
                "change_count": request.changes.len(),
            }),
        );
        let request_hash = sha256(raw_body);
        let now = unix_now();
        let retention_seconds = self.config.idempotency_retention_seconds;
        let (reply, event) = {
            let vault = self
                .vaults
                .get_mut(&vault_id)
                .ok_or(ServerError::VaultNotFound)?;
            if vault.account_id != auth.account_id {
                return Err(ServerError::VaultNotFound);
            }
            ensure_vault_active(vault)?;
            if let Some(entry) = vault.idempotency.get(&key) {
                if entry.expires_at > now {
                    if entry.request_hash != request_hash {
                        return Err(ServerError::IdempotencyKeyReused);
                    }
                    return Ok(StoredHttpResponse {
                        status: entry.status,
                        body: entry.body.clone(),
                    });
                }
                vault.idempotency.remove(&key);
            }
            let outcome = apply_batch(vault, &request);
            let event = match &outcome {
                Ok(response) => Some(NotificationEvent::vault_changed(
                    auth.account_id,
                    vault_id,
                    response.vault_revision,
                    vault.restore_epoch,
                )),
                Err(_) => None,
            };
            let reply =
                store_idempotent_write(retention_seconds, vault, key, request_hash, now, outcome)?;
            (reply, event)
        };
        if let Some(event) = event {
            self.pending_events.push(event);
        }
        Ok(reply)
    }

    fn log_write_reply(
        &self,
        event: &str,
        mut fields: Value,
        result: Result<StoredHttpResponse, ServerError>,
    ) -> Result<StoredHttpResponse, ServerError> {
        match &result {
            Ok(reply) if reply.status < 400 => {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&reply.body)
                    && let Some(revision) =
                        parsed.get("vault_revision").and_then(Value::as_u64)
                    && let Value::Object(map) = &mut fields
                {
                    map.insert("vault_revision".into(), Value::from(revision));
                }
                if let Value::Object(map) = &mut fields {
                    map.insert("outcome".into(), Value::String("ok".into()));
                }
                self.log(LogLevel::Info, event, fields);
            }
            Ok(reply) => {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&reply.body)
                    && let Value::Object(map) = &mut fields
                {
                    map.insert("outcome".into(), Value::String("error".into()));
                    if let Some(code) = parsed.get("code").and_then(Value::as_str) {
                        map.insert("error".into(), Value::String(code.into()));
                    }
                    if let Some(current_version) = parsed
                        .get("conflict")
                        .and_then(|conflict| conflict.get("current_version"))
                        .and_then(Value::as_u64)
                    {
                        map.insert("current_version".into(), Value::from(current_version));
                    }
                }
                self.log(LogLevel::Warn, event, fields);
            }
            Err(err) => {
                if let Value::Object(map) = &mut fields {
                    map.insert("outcome".into(), Value::String("error".into()));
                    map.insert("error".into(), Value::String(err.code().into()));
                    if let ServerError::VersionConflict {
                        current_version, ..
                    } = err
                    {
                        map.insert("current_version".into(), Value::from(*current_version));
                    }
                }
                self.log(LogLevel::Warn, event, fields);
            }
        }
        result
    }

    pub fn snapshot(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        snapshot_revision: u64,
        after_record_id: Option<[u8; 16]>,
        limit: Option<usize>,
    ) -> Result<SnapshotResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "snapshot_revision": snapshot_revision,
                "after_record_id": after_record_id.map(|id| hex(&id)),
                "limit": limit,
            }),
        );
        let result = self.snapshot_inner(
            access_token,
            vault_id,
            snapshot_revision,
            after_record_id,
            limit,
        );
        self.log_result("snapshot_get", fields, result)
    }

    fn snapshot_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        snapshot_revision: u64,
        after_record_id: Option<[u8; 16]>,
        limit: Option<usize>,
    ) -> Result<SnapshotResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_vault_active(vault)?;
        if snapshot_revision < vault.min_retained_revision
            || snapshot_revision > vault.current_revision
        {
            return Err(ServerError::SnapshotRequired);
        }
        let limit = resolve_page_limit(limit, &self.config)?;
        let page_budget = self.config.max_page_bytes.saturating_sub(1024);
        let mut candidates: Vec<[u8; 16]> = vault
            .records
            .keys()
            .copied()
            .filter(|id| after_record_id.is_none_or(|after| *id > after))
            .collect();
        candidates.sort();
        let mut records = Vec::new();
        let mut total_bytes = 0usize;
        let mut has_more = false;
        for record_id in candidates {
            let Some(history) = vault.record_history.get(&record_id) else {
                continue;
            };
            let Some(entry) = history
                .iter()
                .rev()
                .find(|entry| entry.change_revision <= snapshot_revision)
            else {
                continue;
            };
            let record_size = serde_json::to_vec(&entry.record)
                .map_err(|_| ServerError::Io("snapshot serialization failed".into()))?
                .len()
                .saturating_add(64);
            if !records.is_empty()
                && (records.len() >= limit
                    || total_bytes.saturating_add(record_size) > page_budget)
            {
                has_more = true;
                break;
            }
            records.push(entry.record.clone());
            total_bytes = total_bytes.saturating_add(record_size);
        }
        let next_after_record_id = if has_more {
            records.last().map(|record| record.record_id)
        } else {
            None
        };
        Ok(SnapshotResponse {
            snapshot_revision,
            restore_epoch: vault.restore_epoch,
            min_retained_revision: vault.min_retained_revision,
            records,
            has_more,
            next_after_record_id,
        })
    }

    pub fn delta(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        since: u64,
        limit: Option<usize>,
    ) -> Result<DeltaResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "since": since,
                "limit": limit,
            }),
        );
        let result = self.delta_inner(access_token, vault_id, since, limit);
        self.log_result("delta_get", fields, result)
    }

    fn delta_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        since: u64,
        limit: Option<usize>,
    ) -> Result<DeltaResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_vault_active(vault)?;
        let limit = resolve_page_limit(limit, &self.config)?;
        let snapshot_required = since > vault.current_revision
            || since < vault.min_retained_revision
            || has_revision_gap(vault, since);
        if snapshot_required {
            return Ok(DeltaResponse {
                restore_epoch: vault.restore_epoch,
                records: Vec::new(),
                next_cursor: since,
                latest_revision: vault.current_revision,
                has_more: false,
                snapshot_required: true,
            });
        }
        if since == vault.current_revision {
            return Ok(DeltaResponse {
                restore_epoch: vault.restore_epoch,
                records: Vec::new(),
                next_cursor: since,
                latest_revision: vault.current_revision,
                has_more: false,
                snapshot_required: false,
            });
        }
        let mut page_records = Vec::new();
        let mut next_cursor = since;
        let mut total_bytes = 0usize;
        let page_budget = self.config.max_page_bytes.saturating_sub(1024);
        for (revision, records) in vault
            .revisions
            .range((since.saturating_add(1))..=vault.current_revision)
        {
            let mut sorted: Vec<&EncryptedRecord> = records.iter().collect();
            sorted.sort_by_key(|record| record.record_id);
            let revision_bytes = sorted.iter().try_fold(0usize, |acc, record| {
                let size = serde_json::to_vec(record)
                    .map_err(|_| ServerError::Io("delta serialization failed".into()))?
                    .len()
                    .saturating_add(96);
                Ok::<usize, ServerError>(acc.saturating_add(size))
            })?;
            if !page_records.is_empty()
                && (page_records.len() >= limit
                    || total_bytes.saturating_add(revision_bytes) > page_budget)
            {
                break;
            }
            for record in sorted {
                page_records.push(RevisionRecord {
                    change_revision: *revision,
                    record: record.clone(),
                });
            }
            total_bytes = total_bytes.saturating_add(revision_bytes);
            next_cursor = *revision;
        }
        Ok(DeltaResponse {
            restore_epoch: vault.restore_epoch,
            records: page_records,
            next_cursor,
            latest_revision: vault.current_revision,
            has_more: next_cursor < vault.current_revision,
            snapshot_required: false,
        })
    }
}

fn resolve_page_limit(limit: Option<usize>, config: &ServerConfig) -> Result<usize, ServerError> {
    match limit {
        Some(0) => Err(ServerError::InvalidInput(
            "limit must be a positive integer".into(),
        )),
        Some(value) => Ok(value.min(config.max_page_limit)),
        None => Ok(config.default_page_limit),
    }
}

fn has_revision_gap(vault: &Vault, since: u64) -> bool {
    let expected_count = vault.current_revision.saturating_sub(since);
    if expected_count == 0 {
        return false;
    }
    let first = since.saturating_add(1);
    let actual_count = vault
        .revisions
        .range(first..=vault.current_revision)
        .count() as u64;
    actual_count != expected_count
}

fn current_manifest_version(vault: &Vault) -> Option<u64> {
    vault
        .records
        .get(&MANIFEST_RECORD_ID)
        .filter(|current| current.record.record_kind == RecordKind::Manifest)
        .map(|current| current.record.record_version)
}

fn valid_transition(
    existing: Option<RecordKind>,
    incoming: RecordKind,
    record_id: [u8; 16],
) -> bool {
    match (existing, incoming) {
        (None, RecordKind::Entry) if record_id != MANIFEST_RECORD_ID => true,
        (Some(RecordKind::Entry), RecordKind::Entry) if record_id != MANIFEST_RECORD_ID => true,
        (Some(RecordKind::Entry), RecordKind::PurgeTombstone)
            if record_id != MANIFEST_RECORD_ID =>
        {
            true
        }
        (Some(RecordKind::Manifest), RecordKind::Manifest) if record_id == MANIFEST_RECORD_ID => {
            true
        }
        _ => false,
    }
}

fn validate_change_preconditions(
    vault: &Vault,
    record: &EncryptedRecord,
    base_version: u64,
    manifest_version: u64,
) -> Result<(), ServerError> {
    if vault.tombstones.contains(&record.record_id) {
        return Err(ServerError::RecordPurged);
    }
    if record.key_version != vault.key_version {
        return Err(ServerError::KeyVersionMismatch);
    }
    let existing = vault
        .records
        .get(&record.record_id)
        .map(|current| &current.record);
    let current_version = existing.map_or(0, |existing| existing.record_version);
    if current_version != base_version {
        return Err(ServerError::VersionConflict {
            record_id: record.record_id,
            current_version,
            current_revision: vault.current_revision,
        });
    }
    if !valid_transition(
        existing.map(|existing| existing.record_kind),
        record.record_kind,
        record.record_id,
    ) {
        return Err(ServerError::InvalidRecordState);
    }
    if record.record_kind == RecordKind::Manifest && manifest_version != base_version {
        return Err(ServerError::ManifestConflict {
            current_manifest_version: manifest_version,
            current_revision: vault.current_revision,
        });
    }
    Ok(())
}

fn apply_single_record(
    vault: &mut Vault,
    request: &PutRecordRequest,
) -> Result<PutRecordResponse, ServerError> {
    let manifest_version =
        current_manifest_version(vault).ok_or(ServerError::InvalidRecordState)?;
    if request.base_manifest_version != manifest_version {
        return Err(ServerError::ManifestConflict {
            current_manifest_version: manifest_version,
            current_revision: vault.current_revision,
        });
    }
    validate_change_preconditions(
        vault,
        &request.record,
        request.base_version,
        manifest_version,
    )?;
    let next_revision = vault
        .current_revision
        .checked_add(1)
        .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
    append_history_record(vault, &request.record, next_revision);
    finish_revision(vault, next_revision);
    Ok(PutRecordResponse {
        mutation_id: request.record.mutation_id,
        vault_revision: next_revision,
        record_id: request.record.record_id,
        record_version: request.record.record_version,
    })
}

fn apply_batch(
    vault: &mut Vault,
    request: &BatchWriteRequest,
) -> Result<BatchWriteResponse, ServerError> {
    let manifest_version =
        current_manifest_version(vault).ok_or(ServerError::InvalidRecordState)?;
    if request.base_manifest_version != manifest_version {
        return Err(ServerError::ManifestConflict {
            current_manifest_version: manifest_version,
            current_revision: vault.current_revision,
        });
    }
    for change in &request.changes {
        validate_change_preconditions(
            vault,
            &change.record,
            change.base_version,
            manifest_version,
        )?;
    }
    let next_revision = vault
        .current_revision
        .checked_add(1)
        .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
    for change in &request.changes {
        append_history_record(vault, &change.record, next_revision);
    }
    finish_revision(vault, next_revision);
    let results = request
        .changes
        .iter()
        .map(|change| BatchChangeResult {
            record_id: change.record_id,
            record_version: change.record.record_version,
        })
        .collect();
    Ok(BatchWriteResponse {
        mutation_id: request.mutation_id,
        vault_revision: next_revision,
        results,
    })
}

pub(super) fn append_history_record(
    vault: &mut Vault,
    record: &EncryptedRecord,
    revision: u64,
) {
    let record_id = record.record_id;
    let is_purge = record.record_kind == RecordKind::PurgeTombstone;
    vault.records.insert(
        record_id,
        CurrentRecord {
            record: record.clone(),
        },
    );
    vault
        .record_history
        .entry(record_id)
        .or_default()
        .push(HistoryEntry {
            change_revision: revision,
            record: record.clone(),
        });
    vault
        .revisions
        .entry(revision)
        .or_default()
        .push(record.clone());
    if is_purge {
        vault.tombstones.insert(record_id);
    }
}

pub(super) fn finish_revision(vault: &mut Vault, revision: u64) {
    vault.current_revision = revision;
    vault.outbox.push(revision);
}

fn store_idempotent_write<T: serde::Serialize>(
    retention_seconds: u64,
    vault: &mut Vault,
    key: [u8; 16],
    request_hash: [u8; 32],
    now: u64,
    outcome: Result<T, ServerError>,
) -> Result<StoredHttpResponse, ServerError> {
    let (status, body) = match outcome {
        Ok(response) => {
            let body = serde_json::to_vec(&response)
                .map_err(|_| ServerError::Io("response serialization failed".into()))?;
            (200, body)
        }
        Err(err) if err.is_cacheable_conflict() => {
            let body = serde_json::to_vec(&err.to_response())
                .map_err(|_| ServerError::Io("error serialization failed".into()))?;
            (err.status_code(), body)
        }
        Err(err) => return Err(err),
    };
    vault.idempotency.insert(
        key,
        IdempotencyEntry {
            request_hash,
            status,
            body: body.clone(),
            expires_at: now.saturating_add(retention_seconds),
        },
    );
    Ok(StoredHttpResponse { status, body })
}

pub(super) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn record_kind_name(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Entry => "entry",
        RecordKind::Manifest => "manifest",
        RecordKind::PurgeTombstone => "purge_tombstone",
    }
}

fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Upsert => "upsert",
        Operation::Purge => "purge",
        Operation::ManifestUpdate => "manifest_update",
    }
}
