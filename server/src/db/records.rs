use std::collections::{HashMap, HashSet};

use futures_util::TryStreamExt;
use pnb_protocol::api::*;
use pnb_protocol::envelope::{EncryptedRecord, MANIFEST_RECORD_ID, RecordKind};
use serde::Serialize;
use sqlx::postgres::PgConnection;
use sqlx::{Postgres, Transaction};

use super::{
    PostgresBackend, array16, authenticate_access_on, col, db_err, encrypted_record_from_row,
    insert_record_tx, insert_records_tx, sha256, vault_summary_on, vault_state_from_str,
};
use crate::core::{ServerConfig, StoredHttpResponse};
use crate::error::ServerError;

pub(super) struct LockedVault {
    pub(super) id: [u8; 16],
    pub(super) account_id: [u8; 16],
    pub(super) state: VaultState,
    pub(super) current_revision: u64,
    pub(super) restore_epoch: [u8; 16],
    pub(super) key_version: u64,
}

fn ensure_active(state: VaultState) -> Result<(), ServerError> {
    match state {
        VaultState::Active => Ok(()),
        VaultState::Provisioning => Err(ServerError::VaultNotActive),
        VaultState::Migrating | VaultState::Restoring => {
            Err(ServerError::MaintenanceInProgress)
        }
    }
}

pub(super) async fn lock_vault(
    conn: &mut PgConnection,
    vault_id: [u8; 16],
) -> Result<LockedVault, ServerError> {
    let row = sqlx::query(
        "SELECT id, account_id, state, current_revision, restore_epoch, key_version FROM vaults WHERE id = $1 FOR UPDATE",
    )
    .bind(vault_id.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or(ServerError::VaultNotFound)?;
    Ok(LockedVault {
        id: array16(&col::<Vec<u8>>(&row, "id")?)?,
        account_id: array16(&col::<Vec<u8>>(&row, "account_id")?)?,
        state: vault_state_from_str(&col::<String>(&row, "state")?)?,
        current_revision: col::<i64>(&row, "current_revision")?.max(0) as u64,
        restore_epoch: array16(&col::<Vec<u8>>(&row, "restore_epoch")?)?,
        key_version: col::<i64>(&row, "key_version")?.max(0) as u64,
    })
}

async fn manifest_version(
    conn: &mut PgConnection,
    vault_id: [u8; 16],
) -> Result<u64, ServerError> {
    let row = sqlx::query(
        "SELECT record_version FROM records WHERE vault_id = $1 AND record_id = $2 AND record_kind = 2",
    )
    .bind(vault_id.as_slice())
    .bind(MANIFEST_RECORD_ID.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or(ServerError::InvalidRecordState)?;
    Ok(col::<i64>(&row, "record_version")?.max(0) as u64)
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

async fn validate_change_preconditions(
    conn: &mut PgConnection,
    vault: &LockedVault,
    record: &EncryptedRecord,
    base_version: u64,
    manifest_version: u64,
) -> Result<(), ServerError> {
    let tombstone = sqlx::query(
        "SELECT 1 FROM record_tombstones WHERE vault_id = $1 AND record_id = $2",
    )
    .bind(vault.id.as_slice())
    .bind(record.record_id.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?;
    if tombstone.is_some() {
        return Err(ServerError::RecordPurged);
    }
    if record.key_version != vault.key_version {
        return Err(ServerError::KeyVersionMismatch);
    }
    let existing = sqlx::query(
        "SELECT record_version, record_kind FROM records WHERE vault_id = $1 AND record_id = $2",
    )
    .bind(vault.id.as_slice())
    .bind(record.record_id.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?;
    let (current_version, existing_kind) = match existing {
        Some(row) => {
            let version = col::<i64>(&row, "record_version")?.max(0) as u64;
            let kind = RecordKind::from_u8(col::<i16>(&row, "record_kind")?.max(0) as u8)
                .map_err(ServerError::Protocol)?;
            (version, Some(kind))
        }
        None => (0, None),
    };
    if current_version != base_version {
        return Err(ServerError::VersionConflict {
            record_id: record.record_id,
            current_version,
            current_revision: vault.current_revision,
        });
    }
    if !valid_transition(existing_kind, record.record_kind, record.record_id) {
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

async fn validate_batch_preconditions(
    conn: &mut PgConnection,
    vault: &LockedVault,
    changes: &[BatchChange],
    manifest_version: u64,
) -> Result<(), ServerError> {
    let record_ids: Vec<Vec<u8>> = changes
        .iter()
        .map(|change| change.record_id.to_vec())
        .collect();
    let mut tombstones = HashSet::new();
    let rows = sqlx::query(
        "SELECT record_id FROM record_tombstones WHERE vault_id = $1 AND record_id = ANY($2)",
    )
    .bind(vault.id.as_slice())
    .bind(&record_ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    for row in rows {
        tombstones.insert(array16(&col::<Vec<u8>>(&row, "record_id")?)?);
    }
    let mut existing_states: HashMap<[u8; 16], (u64, RecordKind)> = HashMap::new();
    let rows = sqlx::query(
        "SELECT record_id, record_version, record_kind FROM records
         WHERE vault_id = $1 AND record_id = ANY($2)",
    )
    .bind(vault.id.as_slice())
    .bind(&record_ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    for row in rows {
        let record_id = array16(&col::<Vec<u8>>(&row, "record_id")?)?;
        let version = col::<i64>(&row, "record_version")?.max(0) as u64;
        let kind = RecordKind::from_u8(col::<i16>(&row, "record_kind")?.max(0) as u8)
            .map_err(ServerError::Protocol)?;
        existing_states.insert(record_id, (version, kind));
    }
    for change in changes {
        let record = &change.record;
        if tombstones.contains(&record.record_id) {
            return Err(ServerError::RecordPurged);
        }
        if record.key_version != vault.key_version {
            return Err(ServerError::KeyVersionMismatch);
        }
        let (current_version, existing_kind) = existing_states
            .get(&record.record_id)
            .map_or((0, None), |&(version, kind)| (version, Some(kind)));
        if current_version != change.base_version {
            return Err(ServerError::VersionConflict {
                record_id: record.record_id,
                current_version,
                current_revision: vault.current_revision,
            });
        }
        if !valid_transition(existing_kind, record.record_kind, record.record_id) {
            return Err(ServerError::InvalidRecordState);
        }
        if record.record_kind == RecordKind::Manifest && manifest_version != change.base_version {
            return Err(ServerError::ManifestConflict {
                current_manifest_version: manifest_version,
                current_revision: vault.current_revision,
            });
        }
    }
    Ok(())
}

const BULK_TOMBSTONE_ROWS: usize = 500;

async fn insert_batch_tombstones(
    conn: &mut PgConnection,
    vault_id: [u8; 16],
    changes: &[BatchChange],
    revision: u64,
    now: u64,
) -> Result<(), ServerError> {
    let revision = super::u64_to_i64(revision, "revision")?;
    let created_at = super::u64_to_i64(now, "timestamp")?;
    let tombstones: Vec<([u8; 16], i64)> = changes
        .iter()
        .filter(|change| change.record.record_kind == RecordKind::PurgeTombstone)
        .map(|change| {
            Ok((
                change.record.record_id,
                super::u64_to_i64(change.record.record_version, "record_version")?,
            ))
        })
        .collect::<Result<_, ServerError>>()?;
    for chunk in tombstones.chunks(BULK_TOMBSTONE_ROWS) {
        let mut builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO record_tombstones (vault_id, record_id, last_record_version, purged_revision, created_at) ",
        );
        builder.push_values(chunk, |mut binds, (record_id, last_record_version)| {
            binds
                .push_bind(vault_id.as_slice())
                .push_bind(record_id.as_slice())
                .push_bind(*last_record_version)
                .push_bind(revision)
                .push_bind(created_at);
        });
        builder
            .build()
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

async fn check_idempotency(
    tx: &mut Transaction<'_, Postgres>,
    account_id: [u8; 16],
    vault_id: [u8; 16],
    key: [u8; 16],
    request_hash: [u8; 32],
    now: u64,
) -> Result<Option<StoredHttpResponse>, ServerError> {
    sqlx::query(
        "DELETE FROM idempotency_keys WHERE account_id = $1 AND vault_id = $2 AND key = $3 AND expires_at <= $4",
    )
    .bind(account_id.as_slice())
    .bind(vault_id.as_slice())
    .bind(key.as_slice())
    .bind(now as i64)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let row = sqlx::query(
        "SELECT request_hash, status_code, response_body FROM idempotency_keys
         WHERE account_id = $1 AND vault_id = $2 AND key = $3",
    )
    .bind(account_id.as_slice())
    .bind(vault_id.as_slice())
    .bind(key.as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let stored_hash: Vec<u8> = col(&row, "request_hash")?;
    if stored_hash.as_slice() != request_hash.as_slice() {
        return Err(ServerError::IdempotencyKeyReused);
    }
    let status: i16 = col(&row, "status_code")?;
    let body: Vec<u8> = col(&row, "response_body")?;
    Ok(Some(StoredHttpResponse {
        status: status.max(0) as u16,
        body,
    }))
}

struct IdempotencyRecord<'a> {
    key: [u8; 16],
    request_hash: [u8; 32],
    status: u16,
    body: &'a [u8],
    now: u64,
    retention_seconds: u64,
}

async fn save_idempotency(
    tx: &mut Transaction<'_, Postgres>,
    account_id: [u8; 16],
    vault_id: [u8; 16],
    record: IdempotencyRecord<'_>,
) -> Result<(), ServerError> {
    sqlx::query(
        "INSERT INTO idempotency_keys (account_id, vault_id, key, request_hash, status_code, response_body, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (account_id, vault_id, key) DO UPDATE SET
             request_hash = EXCLUDED.request_hash,
             status_code = EXCLUDED.status_code,
             response_body = EXCLUDED.response_body,
             created_at = EXCLUDED.created_at,
             expires_at = EXCLUDED.expires_at",
    )
    .bind(account_id.as_slice())
    .bind(vault_id.as_slice())
    .bind(record.key.as_slice())
    .bind(record.request_hash.as_slice())
    .bind(i16::try_from(record.status).unwrap_or(500))
    .bind(record.body)
    .bind(super::u64_to_i64(record.now, "timestamp")?)
    .bind(super::u64_to_i64(
        record.now.saturating_add(record.retention_seconds),
        "idempotency expiry",
    )?)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

impl PostgresBackend {
    pub(super) async fn get_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "record_id": super::hex(&record_id),
            }),
        );
        let result = self
            .get_record_inner(access_token, vault_id, record_id)
            .await;
        self.log_result("record_get", fields, result)
    }

    async fn get_record_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let auth = authenticate_access_on(&mut conn, access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let summary = vault_summary_on(&mut conn, vault_id).await?;
        ensure_active(summary.state)?;
        let row = sqlx::query(
            "SELECT vault_id, record_id, record_kind, operation, mutation_id, key_version, record_version, nonce, ciphertext
             FROM records WHERE vault_id = $1 AND record_id = $2",
        )
        .bind(vault_id.as_slice())
        .bind(record_id.as_slice())
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::RecordNotFound)?;
        encrypted_record_from_row(&row)
    }

    pub(super) async fn put_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        let mut fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({ "request_vault_id": super::hex(&vault_id) }),
        );
        let result = self
            .put_record_inner(
                access_token,
                vault_id,
                record_id,
                idempotency_key,
                raw_body,
                &mut fields,
            )
            .await;
        self.log_write_reply("record_put", fields, result)
    }

    async fn put_record_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
        fields: &mut serde_json::Value,
    ) -> Result<StoredHttpResponse, ServerError> {
        if raw_body.len() > self.config.max_batch_body_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let key = parse_idempotency_key(idempotency_key)
            .map_err(|_| ServerError::InvalidInput("invalid idempotency key".into()))?;
        let request: PutRecordRequest = serde_json::from_slice(raw_body)
            .map_err(|_| ServerError::InvalidInput("invalid request json".into()))?;
        request.record.validate_envelope()?;
        let existing = std::mem::take(fields);
        *fields = super::merge_objects(
            existing,
            serde_json::json!({
                "record_id": super::hex(&request.record.record_id),
                "record_kind": super::record_kind_str(request.record.record_kind),
                "operation": super::op_name(request.record.operation),
                "key_version": request.record.key_version,
                "base_version": request.base_version,
                "record_version": request.record.record_version,
            }),
        );
        let request_hash = sha256(raw_body);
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
        let vault = lock_vault(&mut tx, vault_id).await?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_active(vault.state)?;
        let now = super::unix_now();
        if let Some(reply) = check_idempotency(
            &mut tx,
            auth.account_id,
            vault_id,
            key,
            request_hash,
            now,
        )
        .await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(reply);
        }
        let outcome: Result<PutRecordResponse, ServerError> = async {
            let manifest_version = manifest_version(&mut tx, vault_id).await?;
            if request.base_manifest_version != manifest_version {
                return Err(ServerError::ManifestConflict {
                    current_manifest_version: manifest_version,
                    current_revision: vault.current_revision,
                });
            }
            validate_change_preconditions(
                &mut tx,
                &vault,
                &request.record,
                request.base_version,
                manifest_version,
            )
            .await?;
            let next_revision = vault
                .current_revision
                .checked_add(1)
                .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
            let next_revision_i64 = super::u64_to_i64(next_revision, "revision")?;
            let now_i64 = super::u64_to_i64(now, "timestamp")?;
            insert_record_tx(&mut tx, vault_id, &request.record, next_revision, now).await?;
            if request.record.record_kind == RecordKind::PurgeTombstone {
                sqlx::query(
                    "INSERT INTO record_tombstones (vault_id, record_id, last_record_version, purged_revision, created_at)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(vault_id.as_slice())
                .bind(request.record.record_id.as_slice())
                .bind(super::u64_to_i64(
                    request.record.record_version,
                    "record_version",
                )?)
                .bind(next_revision_i64)
                .bind(now_i64)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
            sqlx::query("UPDATE vaults SET current_revision = $1 WHERE id = $2")
                .bind(next_revision_i64)
                .bind(vault_id.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            sqlx::query(
                "INSERT INTO outbox (vault_id, revision, published_at, created_at) VALUES ($1, $2, NULL, $3)",
            )
            .bind(vault_id.as_slice())
            .bind(next_revision_i64)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            Ok(PutRecordResponse {
                mutation_id: request.record.mutation_id,
                vault_revision: next_revision,
                record_id: request.record.record_id,
                record_version: request.record.record_version,
            })
        }
        .await;
        let wrote_outbox = outcome.is_ok();
        let (status, body) = encode_write_outcome(outcome)?;
        save_idempotency(
            &mut tx,
            auth.account_id,
            vault_id,
            IdempotencyRecord {
                key,
                request_hash,
                status,
                body: &body,
                now,
                retention_seconds: self.config.idempotency_retention_seconds,
            },
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        if wrote_outbox {
            self.wake_outbox_publisher();
        }
        Ok(StoredHttpResponse { status, body })
    }

    pub(super) async fn write_batch(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        let mut fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({ "request_vault_id": super::hex(&vault_id) }),
        );
        let result = self
            .write_batch_inner(access_token, vault_id, idempotency_key, raw_body, &mut fields)
            .await;
        self.log_write_reply("record_batch", fields, result)
    }

    async fn write_batch_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
        fields: &mut serde_json::Value,
    ) -> Result<StoredHttpResponse, ServerError> {
        if raw_body.len() > self.config.max_batch_body_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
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
        *fields = super::merge_objects(
            existing,
            serde_json::json!({
                "mutation_id": super::hex(&request.mutation_id),
                "base_manifest_version": request.base_manifest_version,
                "change_count": request.changes.len(),
            }),
        );
        let request_hash = sha256(raw_body);
        let vault = lock_vault(&mut tx, vault_id).await?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_active(vault.state)?;
        let now = super::unix_now();
        if let Some(reply) = check_idempotency(
            &mut tx,
            auth.account_id,
            vault_id,
            key,
            request_hash,
            now,
        )
        .await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(reply);
        }
        let outcome: Result<BatchWriteResponse, ServerError> = async {
            let manifest_version = manifest_version(&mut tx, vault_id).await?;
            if request.base_manifest_version != manifest_version {
                return Err(ServerError::ManifestConflict {
                    current_manifest_version: manifest_version,
                    current_revision: vault.current_revision,
                });
            }
            validate_batch_preconditions(&mut tx, &vault, &request.changes, manifest_version)
                .await?;
            let next_revision = vault
                .current_revision
                .checked_add(1)
                .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
            let next_revision_i64 = super::u64_to_i64(next_revision, "revision")?;
            let now_i64 = super::u64_to_i64(now, "timestamp")?;
            let records: Vec<(&EncryptedRecord, u64)> = request
                .changes
                .iter()
                .map(|change| (&change.record, next_revision))
                .collect();
            insert_records_tx(&mut tx, vault_id, &records, now).await?;
            insert_batch_tombstones(&mut tx, vault_id, &request.changes, next_revision, now)
                .await?;
            sqlx::query("UPDATE vaults SET current_revision = $1 WHERE id = $2")
                .bind(next_revision_i64)
                .bind(vault_id.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            sqlx::query(
                "INSERT INTO outbox (vault_id, revision, published_at, created_at) VALUES ($1, $2, NULL, $3)",
            )
            .bind(vault_id.as_slice())
            .bind(next_revision_i64)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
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
        .await;
        let wrote_outbox = outcome.is_ok();
        let (status, body) = encode_write_outcome(outcome)?;
        save_idempotency(
            &mut tx,
            auth.account_id,
            vault_id,
            IdempotencyRecord {
                key,
                request_hash,
                status,
                body: &body,
                now,
                retention_seconds: self.config.idempotency_retention_seconds,
            },
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        if wrote_outbox {
            self.wake_outbox_publisher();
        }
        Ok(StoredHttpResponse { status, body })
    }

    pub(super) async fn snapshot(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        snapshot_revision: u64,
        after_record_id: Option<[u8; 16]>,
        limit: Option<usize>,
    ) -> Result<SnapshotResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "snapshot_revision": snapshot_revision,
                "after_record_id": after_record_id.map(|id| super::hex(&id)),
                "limit": limit,
            }),
        );
        let result = self
            .snapshot_inner(
                access_token,
                vault_id,
                snapshot_revision,
                after_record_id,
                limit,
            )
            .await;
        self.log_result("snapshot_get", fields, result)
    }

    async fn snapshot_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        snapshot_revision: u64,
        after_record_id: Option<[u8; 16]>,
        limit: Option<usize>,
    ) -> Result<SnapshotResponse, ServerError> {
        let snapshot_revision_i64 = i64::try_from(snapshot_revision)
            .map_err(|_| ServerError::InvalidInput("snapshot_revision is too large".into()))?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let summary = vault_summary_on(&mut tx, vault_id).await?;
        ensure_active(summary.state)?;
        if snapshot_revision < summary.min_retained_revision
            || snapshot_revision > summary.current_revision
        {
            return Err(ServerError::SnapshotRequired);
        }
        let limit = resolve_page_limit(limit, &self.config)?;
        let limit_plus_one = i64::try_from(limit.saturating_add(1))
            .map_err(|_| ServerError::InvalidInput("limit is too large".into()))?;
        let page_budget = self.config.max_page_bytes.saturating_sub(1024);
        let after_bytes = after_record_id.map(|id| id.to_vec());
        let mut records = Vec::new();
        let mut total_bytes = 0usize;
        let mut has_more = false;
        {
            let mut stream = sqlx::query(
                "SELECT r.vault_id, rr.record_id, rr.record_kind, rr.operation, rr.mutation_id,
                        rr.key_version, rr.record_version, rr.change_revision, rr.nonce, rr.ciphertext
                 FROM records r
                 JOIN LATERAL (
                     SELECT * FROM record_revisions rr
                     WHERE rr.vault_id = r.vault_id AND rr.record_id = r.record_id AND rr.change_revision <= $2
                     ORDER BY rr.change_revision DESC LIMIT 1
                 ) rr ON TRUE
                 WHERE r.vault_id = $1
                   AND ($3::bytea IS NULL OR r.record_id > $3)
                 ORDER BY r.record_id
                 LIMIT $4",
            )
            .bind(vault_id.as_slice())
            .bind(snapshot_revision_i64)
            .bind(after_bytes)
            .bind(limit_plus_one)
            .fetch(&mut *tx);
            while let Some(row) = stream.try_next().await.map_err(db_err)? {
                let record = encrypted_record_from_row(&row)?;
                let record_size = serde_json::to_vec(&record)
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
                total_bytes = total_bytes.saturating_add(record_size);
                records.push(record);
            }
        }
        tx.commit().await.map_err(db_err)?;
        let next_after_record_id = if has_more {
            records.last().map(|record| record.record_id)
        } else {
            None
        };
        Ok(SnapshotResponse {
            snapshot_revision,
            restore_epoch: summary.restore_epoch,
            min_retained_revision: summary.min_retained_revision,
            records,
            has_more,
            next_after_record_id,
        })
    }

    pub(super) async fn delta(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        since: u64,
        limit: Option<usize>,
    ) -> Result<DeltaResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "since": since,
                "limit": limit,
            }),
        );
        let result = self.delta_inner(access_token, vault_id, since, limit).await;
        self.log_result("delta_get", fields, result)
    }

    async fn delta_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        since: u64,
        limit: Option<usize>,
    ) -> Result<DeltaResponse, ServerError> {
        let since_i64 = i64::try_from(since)
            .map_err(|_| ServerError::InvalidInput("since is too large".into()))?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let summary = vault_summary_on(&mut tx, vault_id).await?;
        ensure_active(summary.state)?;
        let limit = resolve_page_limit(limit, &self.config)?;
        let head = summary.current_revision;
        if since == head {
            tx.commit().await.map_err(db_err)?;
            return Ok(DeltaResponse {
                restore_epoch: summary.restore_epoch,
                records: Vec::new(),
                next_cursor: since,
                latest_revision: head,
                has_more: false,
                snapshot_required: false,
            });
        }
        let head_i64 = i64::try_from(head)
            .map_err(|_| ServerError::Io("vault revision out of range".into()))?;
        if since > head || since < summary.min_retained_revision {
            tx.commit().await.map_err(db_err)?;
            return Ok(DeltaResponse {
                restore_epoch: summary.restore_epoch,
                records: Vec::new(),
                next_cursor: since,
                latest_revision: head,
                has_more: false,
                snapshot_required: true,
            });
        }
        let gap_row = sqlx::query(
            "SELECT COUNT(DISTINCT change_revision) AS count
             FROM record_revisions
             WHERE vault_id = $1 AND change_revision > $2 AND change_revision <= $3",
        )
        .bind(vault_id.as_slice())
        .bind(since_i64)
        .bind(head_i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let gap_count = col::<i64>(&gap_row, "count")?.max(0) as u64;
        if gap_count != head.saturating_sub(since) {
            tx.commit().await.map_err(db_err)?;
            return Ok(DeltaResponse {
                restore_epoch: summary.restore_epoch,
                records: Vec::new(),
                next_cursor: since,
                latest_revision: head,
                has_more: false,
                snapshot_required: true,
            });
        }
        let page_budget = self.config.max_page_bytes.saturating_sub(1024);
        let mut page_records: Vec<RevisionRecord> = Vec::new();
        let mut next_cursor = since;
        let mut total_bytes = 0usize;
        let mut current_revision: Option<u64> = None;
        let mut current_records: Vec<RevisionRecord> = Vec::new();
        let mut current_bytes = 0usize;
        let mut stopped = false;
        {
            let mut stream = sqlx::query(
                "SELECT vault_id, record_id, record_kind, operation, mutation_id, key_version,
                        record_version, change_revision, nonce, ciphertext
                 FROM record_revisions
                 WHERE vault_id = $1 AND change_revision > $2 AND change_revision <= $3
                 ORDER BY change_revision ASC, record_id ASC",
            )
            .bind(vault_id.as_slice())
            .bind(since_i64)
            .bind(head_i64)
            .fetch(&mut *tx);
            while let Some(row) = stream.try_next().await.map_err(db_err)? {
                let revision = col::<i64>(&row, "change_revision")?.max(0) as u64;
                let record = encrypted_record_from_row(&row)?;
                if current_revision.is_some_and(|value| value != revision) {
                    let revision = current_revision.expect("checked");
                    let group = std::mem::take(&mut current_records);
                    let group_bytes = current_bytes;
                    current_bytes = 0;
                    if !page_records.is_empty()
                        && (page_records.len() >= limit
                            || total_bytes.saturating_add(group_bytes) > page_budget)
                    {
                        stopped = true;
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(group_bytes);
                    page_records.extend(group);
                    next_cursor = revision;
                }
                let size = serde_json::to_vec(&record)
                    .map_err(|_| ServerError::Io("delta serialization failed".into()))?
                    .len()
                    .saturating_add(96);
                current_revision = Some(revision);
                current_bytes = current_bytes.saturating_add(size);
                current_records.push(RevisionRecord {
                    change_revision: revision,
                    record,
                });
            }
        }
        if !stopped
            && let Some(revision) = current_revision
            && !current_records.is_empty()
        {
            if page_records.is_empty()
                || (page_records.len() < limit
                    && total_bytes.saturating_add(current_bytes) <= page_budget)
            {
                page_records.extend(current_records);
                next_cursor = revision;
            } else {
                stopped = true;
            }
        }
        tx.commit().await.map_err(db_err)?;
        let has_more = stopped || next_cursor < head;
        Ok(DeltaResponse {
            restore_epoch: summary.restore_epoch,
            records: page_records,
            next_cursor,
            latest_revision: head,
            has_more,
            snapshot_required: false,
        })
    }
}

fn encode_write_outcome<T: Serialize>(
    outcome: Result<T, ServerError>,
) -> Result<(u16, Vec<u8>), ServerError> {
    match outcome {
        Ok(response) => {
            let body = serde_json::to_vec(&response)
                .map_err(|_| ServerError::Io("response serialization failed".into()))?;
            Ok((200, body))
        }
        Err(err) if err.is_cacheable_conflict() => {
            let body = serde_json::to_vec(&err.to_response())
                .map_err(|_| ServerError::Io("error serialization failed".into()))?;
            Ok((err.status_code(), body))
        }
        Err(err) => Err(err),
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
