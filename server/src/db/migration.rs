use std::collections::HashSet;

use pnb_protocol::api::*;
use pnb_protocol::envelope::{EncryptedRecord, Operation, RecordKind};
use sqlx::postgres::PgConnection;

use super::records::lock_vault;
use super::{
    PostgresBackend, array16, array32, authenticate_maintenance_on, col, db_err,
    insert_outbox_tx, insert_records_tx, insert_vault_state_event_tx, sha256, vault_summary_on,
    vault_state_str,
};
use crate::error::ServerError;

struct MigrationOp {
    id: [u8; 16],
    account_id: [u8; 16],
    vault_id: [u8; 16],
    state: String,
    owner_session_id: [u8; 16],
    lease_expires_at: u64,
    expected_revision: u64,
    final_revision: Option<u64>,
    revisions_written: u64,
    records_written: usize,
    has_manifest: bool,
}

impl PostgresBackend {
    pub(super) async fn migration_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        request: MigrationStartRequest,
    ) -> Result<MigrationStartResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "kind": request.kind.map(super::purpose_name),
            }),
        );
        let result = self
            .migration_start_inner(access_token, maintenance_token, vault_id, request)
            .await;
        let fields = match &result {
            Ok(response) => super::merge_objects(
                fields,
                serde_json::json!({
                    "operation_id": super::hex(&response.operation_id),
                    "expected_revision": response.expected_revision,
                }),
            ),
            Err(_) => fields,
        };
        self.log_result("migration_start", fields, result)
    }

    async fn migration_start_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        request: MigrationStartRequest,
    ) -> Result<MigrationStartResponse, ServerError> {
        if let Some(kind) = request.kind
            && kind != MaintenancePurpose::Migration
        {
            return Err(ServerError::InvalidInput(
                "only migration maintenance operations are supported here".into(),
            ));
        }
        let now = super::unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let maint = authenticate_maintenance_on(
            &mut tx,
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )
        .await?;
        let vault = lock_vault(&mut tx, vault_id).await?;
        if vault.account_id != maint.account_id {
            return Err(ServerError::VaultNotFound);
        }
        let existing = sqlx::query(
            "SELECT id, account_id, vault_id, state, owner_session_id, lease_expires_at,
                    expected_revision, final_revision, revisions_written, records_written, has_manifest
             FROM maintenance_operations
             WHERE vault_id = $1 AND state NOT IN ('completed', 'aborted')
             FOR UPDATE",
        )
        .bind(vault_id.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(row) = existing {
            let op = op_from_row(&row)?;
            if op.owner_session_id == maint.maintenance_session_id {
                tx.commit().await.map_err(db_err)?;
                return Ok(start_response(&op));
            }
            return Err(ServerError::OperationStateConflict);
        }
        if vault.state != VaultState::Provisioning {
            return Err(ServerError::OperationStateConflict);
        }
        let operation_id = super::random_id()?;
        let lease_expires_at = now.saturating_add(self.config.migration_lease_seconds);
        let lease_expires_at_i64 = super::u64_to_i64(lease_expires_at, "lease expiry")?;
        let expected_revision_i64 = super::u64_to_i64(vault.current_revision, "revision")?;
        let now_i64 = super::u64_to_i64(now, "timestamp")?;
        sqlx::query(
            "UPDATE vaults SET state = 'migrating' WHERE id = $1",
        )
        .bind(vault_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        insert_vault_state_event_tx(
            &mut tx,
            vault_id,
            VaultState::Migrating,
            vault.current_revision,
            vault.restore_epoch,
            now,
        )
        .await?;
        sqlx::query(
            "INSERT INTO maintenance_operations
             (id, account_id, vault_id, kind, state, owner_session_id, lease_expires_at, expected_revision, final_revision, revisions_written, records_written, staged_payload, created_at, updated_at)
             VALUES ($1, $2, $3, 'migration', 'uploading', $4, $5, $6, NULL, 0, 0, NULL, $7, $7)",
        )
        .bind(operation_id.as_slice())
        .bind(maint.account_id.as_slice())
        .bind(vault_id.as_slice())
        .bind(maint.maintenance_session_id.as_slice())
        .bind(lease_expires_at_i64)
        .bind(expected_revision_i64)
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.wake_outbox_publisher();
        Ok(MigrationStartResponse {
            operation_id,
            vault_id,
            state: MaintenanceOperationState::Uploading,
            lease_expires_at,
            expected_revision: vault.current_revision,
        })
    }

    pub(super) async fn migration_status(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "operation_id": super::hex(&operation_id),
            }),
        );
        let result = self
            .migration_status_inner(access_token, maintenance_token, vault_id, operation_id)
            .await;
        self.log_result("migration_status", fields, result)
    }

    async fn migration_status_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let maint = authenticate_maintenance_on(
            &mut conn,
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )
        .await?;
        let row = sqlx::query(
            "SELECT id, account_id, vault_id, state, owner_session_id, lease_expires_at,
                    expected_revision, final_revision, revisions_written, records_written, has_manifest
             FROM maintenance_operations WHERE id = $1",
        )
        .bind(operation_id.as_slice())
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::OperationNotFound)?;
        let op = op_from_row(&row)?;
        if op.account_id != maint.account_id || op.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        status_response_on(&mut conn, &op).await
    }

    pub(super) async fn migration_heartbeat(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationHeartbeatResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "operation_id": super::hex(&operation_id),
            }),
        );
        let result = self
            .migration_heartbeat_inner(access_token, maintenance_token, vault_id, operation_id)
            .await;
        self.log_result("migration_heartbeat", fields, result)
    }

    async fn migration_heartbeat_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationHeartbeatResponse, ServerError> {
        let now = super::unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let maint = authenticate_maintenance_on(
            &mut tx,
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )
        .await?;
        let op = lock_operation(&mut tx, operation_id).await?;
        if op.account_id != maint.account_id || op.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if op.state != "uploading" {
            return Err(ServerError::OperationStateConflict);
        }
        if op.owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= op.lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }
        let new_lease = now.saturating_add(self.config.migration_lease_seconds);
        sqlx::query(
            "UPDATE maintenance_operations SET lease_expires_at = $1, updated_at = $2 WHERE id = $3",
        )
        .bind(new_lease as i64)
        .bind(now as i64)
        .bind(operation_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(MigrationHeartbeatResponse {
            lease_expires_at: new_lease,
        })
    }

    pub(super) async fn migration_takeover(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "operation_id": super::hex(&operation_id),
            }),
        );
        let result = self
            .migration_takeover_inner(access_token, maintenance_token, vault_id, operation_id)
            .await;
        self.log_result("migration_takeover", fields, result)
    }

    async fn migration_takeover_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let now = super::unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let maint = authenticate_maintenance_on(
            &mut tx,
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )
        .await?;
        let op = lock_operation(&mut tx, operation_id).await?;
        if op.account_id != maint.account_id || op.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if op.state != "uploading" && op.state != "staged" {
            return Err(ServerError::OperationStateConflict);
        }
        if now < op.lease_expires_at && op.owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        let new_lease = now.saturating_add(self.config.migration_lease_seconds);
        sqlx::query(
            "UPDATE maintenance_operations SET owner_session_id = $1, lease_expires_at = $2, updated_at = $3 WHERE id = $4",
        )
        .bind(maint.maintenance_session_id.as_slice())
        .bind(new_lease as i64)
        .bind(now as i64)
        .bind(operation_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut updated = op;
        updated.owner_session_id = maint.maintenance_session_id;
        updated.lease_expires_at = new_lease;
        let response = status_response_on(&mut tx, &updated).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(response)
    }

    pub(super) async fn migration_upload_chunk(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
        sequence: u64,
        raw_body: &[u8],
    ) -> Result<MigrationChunkResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "operation_id": super::hex(&operation_id),
                "sequence": sequence,
                "chunk_bytes": raw_body.len(),
            }),
        );
        let result = self
            .migration_upload_chunk_inner(
                access_token,
                maintenance_token,
                vault_id,
                operation_id,
                sequence,
                raw_body,
            )
            .await;
        self.log_result("migration_chunk", fields, result)
    }

    async fn migration_upload_chunk_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
        sequence: u64,
        raw_body: &[u8],
    ) -> Result<MigrationChunkResponse, ServerError> {
        if raw_body.len() > self.config.max_batch_body_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        if sequence >= self.config.max_migration_chunks as u64 {
            return Err(ServerError::InvalidInput(
                "migration chunk sequence out of range".into(),
            ));
        }
        let sequence_i64 = i64::try_from(sequence)
            .map_err(|_| ServerError::InvalidInput("migration chunk sequence out of range".into()))?;
        let now = super::unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let maint = authenticate_maintenance_on(
            &mut tx,
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )
        .await?;
        let request: MigrationChunkRequest = serde_json::from_slice(raw_body)
            .map_err(|_| ServerError::InvalidInput("invalid migration chunk json".into()))?;
        if request.records.is_empty() {
            return Err(ServerError::InvalidInput(
                "migration chunk must contain at least one record".into(),
            ));
        }
        let mut manifest_records = 0usize;
        for record in &request.records {
            record.validate_envelope()?;
            if record.vault_id != vault_id {
                return Err(ServerError::InvalidInput(
                    "migration record vault id mismatch".into(),
                ));
            }
            match record.record_kind {
                RecordKind::Manifest => {
                    if record.operation != Operation::ManifestUpdate {
                        return Err(ServerError::Protocol(
                            pnb_protocol::ProtocolError::InvalidRecord,
                        ));
                    }
                    manifest_records += 1;
                }
                RecordKind::Entry => {
                    if record.operation != Operation::Upsert {
                        return Err(ServerError::Protocol(
                            pnb_protocol::ProtocolError::InvalidRecord,
                        ));
                    }
                }
                RecordKind::PurgeTombstone => {
                    return Err(ServerError::InvalidInput(
                        "migration chunks may only contain entry and manifest records".into(),
                    ));
                }
            }
        }
        if manifest_records > 1 {
            return Err(ServerError::InvalidInput(
                "migration may contain only one initial manifest".into(),
            ));
        }
        let hash = sha256(raw_body);
        let vault = lock_vault(&mut tx, vault_id).await?;
        if vault.account_id != maint.account_id {
            return Err(ServerError::VaultNotFound);
        }
        for record in &request.records {
            if record.key_version != vault.key_version || record.record_version != 1 {
                return Err(ServerError::InvalidRecordState);
            }
        }
        let op = lock_operation(&mut tx, operation_id).await?;
        if op.account_id != maint.account_id || op.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if op.state != "uploading" {
            return Err(ServerError::OperationStateConflict);
        }
        if op.owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= op.lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }
        let existing = sqlx::query(
            "SELECT chunk_hash FROM staged_records WHERE operation_id = $1 AND sequence = $2 FOR UPDATE",
        )
        .bind(operation_id.as_slice())
        .bind(sequence_i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(row) = existing {
            let stored_hash = array32(&col::<Vec<u8>>(&row, "chunk_hash")?)?;
            if stored_hash != hash {
                return Err(ServerError::ChunkHashMismatch);
            }
            let totals = chunk_totals(&mut tx, operation_id).await?;
            tx.commit().await.map_err(db_err)?;
            return Ok(MigrationChunkResponse {
                sequence,
                chunk_hash: stored_hash,
                received_chunks: totals.0,
                staged_bytes: totals.1,
            });
        }
        let totals = chunk_totals(&mut tx, operation_id).await?;
        if totals.0 >= self.config.max_migration_chunks {
            return Err(ServerError::OperationStateConflict);
        }
        if totals.1.saturating_add(raw_body.len()) > self.config.max_staged_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        if manifest_records > 0 && op.has_manifest {
            return Err(ServerError::InvalidInput(
                "migration may contain only one initial manifest".into(),
            ));
        }
        let mut new_ids = HashSet::new();
        for record in &request.records {
            if !new_ids.insert(record.record_id) {
                return Err(ServerError::InvalidInput(
                    "duplicate record id in migration".into(),
                ));
            }
        }
        let record_ids: Vec<[u8; 16]> = new_ids.into_iter().collect();
        for batch in record_ids.chunks(1000) {
            let mut builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
                "INSERT INTO staged_record_ids (operation_id, record_id) ",
            );
            builder.push_values(batch, |mut binds, record_id| {
                binds.push_bind(operation_id.as_slice());
                binds.push_bind(record_id.as_slice());
            });
            builder.push(" ON CONFLICT DO NOTHING RETURNING record_id");
            let inserted = builder
                .build()
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
            if inserted.len() != batch.len() {
                return Err(ServerError::InvalidInput(
                    "duplicate record id in migration".into(),
                ));
            }
        }
        sqlx::query(
            "INSERT INTO staged_records (operation_id, vault_id, sequence, chunk_hash, chunk_payload, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(operation_id.as_slice())
        .bind(vault_id.as_slice())
        .bind(sequence_i64)
        .bind(hash.as_slice())
        .bind(raw_body)
        .bind(now as i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "UPDATE maintenance_operations
             SET updated_at = $1, has_manifest = has_manifest OR $2
             WHERE id = $3",
        )
        .bind(now as i64)
        .bind(manifest_records > 0)
        .bind(operation_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(MigrationChunkResponse {
            sequence,
            chunk_hash: hash,
            received_chunks: totals.0 + 1,
            staged_bytes: totals.1 + raw_body.len(),
        })
    }

    pub(super) async fn migration_activate(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationActivateResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "operation_id": super::hex(&operation_id),
            }),
        );
        let result = self
            .migration_activate_inner(access_token, maintenance_token, vault_id, operation_id)
            .await;
        let fields = match &result {
            Ok(response) => super::merge_objects(
                fields,
                serde_json::json!({
                    "final_revision": response.final_revision,
                    "revisions_written": response.revisions_written,
                    "records_written": response.records_written,
                }),
            ),
            Err(_) => fields,
        };
        self.log_result("migration_activate", fields, result)
    }

    async fn migration_activate_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationActivateResponse, ServerError> {
        let now = super::unix_now();
        let now_i64 = super::u64_to_i64(now, "timestamp")?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let maint = authenticate_maintenance_on(
            &mut tx,
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )
        .await?;
        let vault = lock_vault(&mut tx, vault_id).await?;
        if vault.account_id != maint.account_id {
            return Err(ServerError::VaultNotFound);
        }
        let op = lock_operation(&mut tx, operation_id).await?;
        if op.account_id != maint.account_id || op.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if op.state == "completed" {
            let summary = vault_summary_on(&mut tx, vault_id).await?;
            let final_revision = op.final_revision.unwrap_or(summary.current_revision);
            tx.commit().await.map_err(db_err)?;
            return Ok(MigrationActivateResponse {
                vault: summary,
                final_revision,
                revisions_written: op.revisions_written,
                records_written: op.records_written,
            });
        }
        if op.state == "aborted" {
            return Err(ServerError::OperationStateConflict);
        }
        if op.owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= op.lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }
        if vault.state != VaultState::Migrating || vault.current_revision != op.expected_revision {
            return Err(ServerError::OperationStateConflict);
        }
        let existing_record = sqlx::query("SELECT 1 FROM records WHERE vault_id = $1 LIMIT 1")
            .bind(vault_id.as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if existing_record.is_some() {
            return Err(ServerError::OperationStateConflict);
        }
        let chunk_rows = sqlx::query(
            "SELECT sequence, chunk_payload FROM staged_records WHERE operation_id = $1 ORDER BY sequence ASC",
        )
        .bind(operation_id.as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        if chunk_rows.is_empty() {
            return Err(ServerError::InvalidInput(
                "migration requires at least one staged chunk".into(),
            ));
        }
        let mut records = Vec::new();
        for (index, row) in chunk_rows.into_iter().enumerate() {
            let sequence = col::<i64>(&row, "sequence")?.max(0) as u64;
            if sequence != index as u64 {
                return Err(ServerError::InvalidInput(
                    "migration chunks must be contiguous from sequence 0".into(),
                ));
            }
            let payload: Vec<u8> = col(&row, "chunk_payload")?;
            let chunk: MigrationChunkRequest = serde_json::from_slice(&payload)
                .map_err(|_| ServerError::Io("invalid staged chunk payload".into()))?;
            records.extend(chunk.records);
        }
        let mut manifest = None;
        let mut entries = Vec::new();
        let mut seen_ids = HashSet::new();
        for record in records {
            record.validate_envelope()?;
            if record.vault_id != vault_id
                || record.key_version != vault.key_version
                || record.record_version != 1
            {
                return Err(ServerError::InvalidRecordState);
            }
            if !seen_ids.insert(record.record_id) {
                return Err(ServerError::InvalidInput(
                    "duplicate record id in migration".into(),
                ));
            }
            match record.record_kind {
                RecordKind::Manifest => {
                    if manifest.is_some() {
                        return Err(ServerError::InvalidInput(
                            "migration may contain only one initial manifest".into(),
                        ));
                    }
                    manifest = Some(record);
                }
                RecordKind::Entry => entries.push(record),
                RecordKind::PurgeTombstone => {
                    return Err(ServerError::InvalidInput(
                        "migration chunks may only contain entry and manifest records".into(),
                    ));
                }
            }
        }
        let manifest = manifest.ok_or_else(|| {
            ServerError::InvalidInput("migration requires an initial manifest".into())
        })?;
        let budget = self.config.max_batch_body_bytes.saturating_sub(512);
        let mut groups: Vec<Vec<usize>> = Vec::new();
        let mut group: Vec<usize> = Vec::new();
        let mut group_bytes = 0usize;
        for (index, entry) in entries.iter().enumerate() {
            let size = serde_json::to_vec(entry)
                .map_err(|_| ServerError::Io("migration serialization failed".into()))?
                .len()
                .saturating_add(64);
            if size > budget {
                return Err(ServerError::PayloadTooLarge);
            }
            if !group.is_empty()
                && (group.len() >= self.config.max_batch_records
                    || group_bytes.saturating_add(size) > budget)
            {
                groups.push(std::mem::take(&mut group));
                group_bytes = 0;
            }
            group.push(index);
            group_bytes = group_bytes.saturating_add(size);
        }
        if !group.is_empty() {
            groups.push(group);
        }
        let revisions_written = 1u64
            .checked_add(
                u64::try_from(groups.len())
                    .map_err(|_| ServerError::InvalidInput("too many migration revisions".into()))?,
            )
            .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
        let records_written = 1usize
            .checked_add(entries.len())
            .ok_or_else(|| ServerError::InvalidInput("too many migration records".into()))?;
        let final_revision = vault
            .current_revision
            .checked_add(revisions_written)
            .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
        let final_revision_i64 = super::u64_to_i64(final_revision, "revision")?;
        let revisions_written_i64 = super::u64_to_i64(revisions_written, "revision")?;
        let records_written_i64 = i64::try_from(records_written)
            .map_err(|_| ServerError::InvalidInput("too many migration records".into()))?;
        let mut revision = vault
            .current_revision
            .checked_add(1)
            .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
        let mut outbox_revisions = Vec::with_capacity(groups.len() + 1);
        let mut all_records: Vec<(&EncryptedRecord, u64)> = Vec::with_capacity(records_written);
        all_records.push((&manifest, revision));
        outbox_revisions.push(revision);
        for group in &groups {
            revision = revision
                .checked_add(1)
                .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
            for &index in group {
                all_records.push((&entries[index], revision));
            }
            outbox_revisions.push(revision);
        }
        insert_records_tx(&mut tx, vault_id, &all_records, now).await?;
        insert_outbox_tx(&mut tx, vault_id, &outbox_revisions, now).await?;
        sqlx::query(
            "UPDATE vaults SET current_revision = $1, state = $2 WHERE id = $3",
        )
        .bind(final_revision_i64)
        .bind(vault_state_str(VaultState::Active))
        .bind(vault_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        insert_vault_state_event_tx(
            &mut tx,
            vault_id,
            VaultState::Active,
            final_revision,
            vault.restore_epoch,
            now,
        )
        .await?;
        sqlx::query(
            "UPDATE maintenance_operations
             SET state = 'completed', final_revision = $1, revisions_written = $2,
                 records_written = $3, updated_at = $4
             WHERE id = $5",
        )
        .bind(final_revision_i64)
        .bind(revisions_written_i64)
        .bind(records_written_i64)
        .bind(now_i64)
        .bind(operation_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query("DELETE FROM staged_records WHERE operation_id = $1")
            .bind(operation_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM staged_record_ids WHERE operation_id = $1")
            .bind(operation_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let summary = vault_summary_on(&mut tx, vault_id).await?;
        tx.commit().await.map_err(db_err)?;
        self.wake_outbox_publisher();
        Ok(MigrationActivateResponse {
            vault: summary,
            final_revision,
            revisions_written,
            records_written,
        })
    }

    pub(super) async fn migration_abort(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let fields = super::merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({
                "request_vault_id": super::hex(&vault_id),
                "operation_id": super::hex(&operation_id),
            }),
        );
        let result = self
            .migration_abort_inner(access_token, maintenance_token, vault_id, operation_id)
            .await;
        self.log_result("migration_abort", fields, result)
    }

    async fn migration_abort_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let now = super::unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let maint = authenticate_maintenance_on(
            &mut tx,
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )
        .await?;
        let vault = lock_vault(&mut tx, vault_id).await?;
        if vault.account_id != maint.account_id {
            return Err(ServerError::VaultNotFound);
        }
        let op = lock_operation(&mut tx, operation_id).await?;
        if op.account_id != maint.account_id || op.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if op.state == "completed" {
            return Err(ServerError::OperationStateConflict);
        }
        if op.state == "aborted" {
            tx.commit().await.map_err(db_err)?;
            return Ok(EmptyResponse {});
        }
        if op.owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= op.lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }
        let now_i64 = super::u64_to_i64(now, "timestamp")?;
        sqlx::query(
            "UPDATE maintenance_operations SET state = 'aborted', updated_at = $1 WHERE id = $2",
        )
        .bind(now_i64)
        .bind(operation_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query("DELETE FROM staged_records WHERE operation_id = $1")
            .bind(operation_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM staged_record_ids WHERE operation_id = $1")
            .bind(operation_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "UPDATE vaults SET state = 'provisioning' WHERE id = $1 AND state = 'migrating'",
        )
        .bind(vault_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let state_event_written = vault.state == VaultState::Migrating;
        if state_event_written {
            insert_vault_state_event_tx(
                &mut tx,
                vault_id,
                VaultState::Provisioning,
                vault.current_revision,
                vault.restore_epoch,
                now,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        if state_event_written {
            self.wake_outbox_publisher();
        }
        Ok(EmptyResponse {})
    }
}

fn op_from_row(row: &sqlx::postgres::PgRow) -> Result<MigrationOp, ServerError> {
    let final_revision: Option<i64> = col(row, "final_revision")?;
    Ok(MigrationOp {
        id: array16(&col::<Vec<u8>>(row, "id")?)?,
        account_id: array16(&col::<Vec<u8>>(row, "account_id")?)?,
        vault_id: array16(&col::<Vec<u8>>(row, "vault_id")?)?,
        state: col(row, "state")?,
        owner_session_id: array16(&col::<Vec<u8>>(row, "owner_session_id")?)?,
        lease_expires_at: col::<i64>(row, "lease_expires_at")?.max(0) as u64,
        expected_revision: col::<i64>(row, "expected_revision")?.max(0) as u64,
        final_revision: final_revision.map(|value| value.max(0) as u64),
        revisions_written: col::<i64>(row, "revisions_written")?.max(0) as u64,
        records_written: col::<i64>(row, "records_written")?.max(0) as usize,
        has_manifest: col::<bool>(row, "has_manifest")?,
    })
}

async fn lock_operation(
    conn: &mut PgConnection,
    operation_id: [u8; 16],
) -> Result<MigrationOp, ServerError> {
    let row = sqlx::query(
        "SELECT id, account_id, vault_id, state, owner_session_id, lease_expires_at,
                expected_revision, final_revision, revisions_written, records_written, has_manifest
         FROM maintenance_operations WHERE id = $1 FOR UPDATE",
    )
    .bind(operation_id.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or(ServerError::OperationNotFound)?;
    op_from_row(&row)
}

fn start_response(op: &MigrationOp) -> MigrationStartResponse {
    MigrationStartResponse {
        operation_id: op.id,
        vault_id: op.vault_id,
        state: operation_state(&op.state),
        lease_expires_at: op.lease_expires_at,
        expected_revision: op.expected_revision,
    }
}

fn operation_state(value: &str) -> MaintenanceOperationState {
    match value {
        "staged" => MaintenanceOperationState::Staged,
        "uploading" => MaintenanceOperationState::Uploading,
        "activating" => MaintenanceOperationState::Activating,
        "completed" => MaintenanceOperationState::Completed,
        "aborted" => MaintenanceOperationState::Aborted,
        _ => MaintenanceOperationState::Uploading,
    }
}

async fn status_response_on(
    conn: &mut PgConnection,
    op: &MigrationOp,
) -> Result<MigrationStatusResponse, ServerError> {
    let rows = sqlx::query(
        "SELECT sequence, chunk_hash, octet_length(chunk_payload) AS bytes
         FROM staged_records WHERE operation_id = $1 ORDER BY sequence ASC",
    )
    .bind(op.id.as_slice())
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let mut received_chunks = Vec::with_capacity(rows.len());
    let mut staged_bytes = 0usize;
    let mut max_sequence: Option<u64> = None;
    for row in rows {
        let sequence = col::<i64>(&row, "sequence")?.max(0) as u64;
        let hash = array32(&col::<Vec<u8>>(&row, "chunk_hash")?)?;
        let bytes = col::<i32>(&row, "bytes")?.max(0) as usize;
        staged_bytes = staged_bytes.saturating_add(bytes);
        max_sequence = Some(max_sequence.map_or(sequence, |current| current.max(sequence)));
        received_chunks.push(AcceptedChunk {
            sequence,
            chunk_hash: hash,
        });
    }
    let next_sequence = max_sequence.map_or(0, |last| last.saturating_add(1));
    let mut missing_sequences = Vec::new();
    if next_sequence > 0 {
        let received: HashSet<u64> = received_chunks.iter().map(|c| c.sequence).collect();
        for sequence in 0..next_sequence {
            if !received.contains(&sequence) {
                missing_sequences.push(sequence);
            }
        }
    }
    Ok(MigrationStatusResponse {
        operation_id: op.id,
        vault_id: op.vault_id,
        state: operation_state(&op.state),
        lease_expires_at: op.lease_expires_at,
        expected_revision: op.expected_revision,
        received_chunks,
        missing_sequences,
        next_sequence,
        staged_bytes,
        final_revision: op.final_revision,
    })
}

async fn chunk_totals(
    conn: &mut PgConnection,
    operation_id: [u8; 16],
) -> Result<(usize, usize), ServerError> {
    let row = sqlx::query(
        "SELECT COUNT(*)::bigint AS count,
                COALESCE(SUM(octet_length(chunk_payload)), 0)::bigint AS bytes
         FROM staged_records WHERE operation_id = $1",
    )
    .bind(operation_id.as_slice())
    .fetch_one(&mut *conn)
    .await
    .map_err(db_err)?;
    let count = col::<i64>(&row, "count")?.max(0) as usize;
    let bytes = col::<i64>(&row, "bytes")?.max(0) as usize;
    Ok((count, bytes))
}
