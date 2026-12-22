use super::records::{append_history_record, finish_revision, sha256};
use super::*;
use pnb_protocol::envelope::{Operation, RecordKind};

impl ServerCore {
    pub fn migration_start(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        request: MigrationStartRequest,
    ) -> Result<MigrationStartResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "kind": request.kind.map(maintenance_purpose_name),
            }),
        );
        let result = self.migration_start_inner(
            access_token,
            maintenance_token,
            vault_id,
            request,
        );
        let fields = match &result {
            Ok(response) => merge_objects(
                fields,
                json!({
                    "operation_id": hex(&response.operation_id),
                    "expected_revision": response.expected_revision,
                }),
            ),
            Err(_) => fields,
        };
        self.log_result("migration_start", fields, result)
    }

    fn migration_start_inner(
        &mut self,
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
        let maint = self.authenticate_maintenance(
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )?;
        let now = unix_now();
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != maint.account_id {
            return Err(ServerError::VaultNotFound);
        }
        if let Some(existing_id) = self.active_migration_by_vault.get(&vault_id) {
            let existing = self
                .migrations
                .get(existing_id)
                .ok_or(ServerError::OperationNotFound)?;
            if existing.state == MigrationState::Completed || existing.state == MigrationState::Aborted
            {
                self.active_migration_by_vault.remove(&vault_id);
            } else if existing.owner_session_id == maint.maintenance_session_id {
                return Ok(start_response(existing));
            } else {
                return Err(ServerError::OperationStateConflict);
            }
        }
        let operation_id = random_id()?;
        let vault = self
            .vaults
            .get_mut(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.state != VaultState::Provisioning {
            return Err(ServerError::OperationStateConflict);
        }
        let expected_revision = vault.current_revision;
        let restore_epoch = vault.restore_epoch;
        vault.state = VaultState::Migrating;
        let lease_expires_at = now.saturating_add(self.config.migration_lease_seconds);
        let operation = MigrationOperation {
            id: operation_id,
            vault_id,
            account_id: maint.account_id,
            owner_session_id: maint.maintenance_session_id,
            state: MigrationState::Uploading,
            lease_expires_at,
            expected_revision,
            chunks: BTreeMap::new(),
            staged_record_ids: HashSet::new(),
            has_manifest: false,
            staged_bytes: 0,
            updated_at: now,
            final_revision: None,
            revisions_written: 0,
            records_written: 0,
        };
        let response = start_response(&operation);
        self.migrations.insert(operation_id, operation);
        self.active_migration_by_vault.insert(vault_id, operation_id);
        self.pending_events.push(NotificationEvent::vault_state_changed(
            maint.account_id,
            vault_id,
            VaultState::Migrating,
            expected_revision,
            restore_epoch,
        ));
        Ok(response)
    }

    pub fn migration_status(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "operation_id": hex(&operation_id),
            }),
        );
        let result = self.migration_status_inner(
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        );
        self.log_result("migration_status", fields, result)
    }

    fn migration_status_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let maint = self.authenticate_maintenance(
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )?;
        let operation = self
            .migrations
            .get(&operation_id)
            .ok_or(ServerError::OperationNotFound)?;
        if operation.account_id != maint.account_id || operation.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        Ok(status_response(operation))
    }

    pub fn migration_heartbeat(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationHeartbeatResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "operation_id": hex(&operation_id),
            }),
        );
        let result = self.migration_heartbeat_inner(
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        );
        self.log_result("migration_heartbeat", fields, result)
    }

    fn migration_heartbeat_inner(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationHeartbeatResponse, ServerError> {
        let maint = self.authenticate_maintenance(
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )?;
        let now = unix_now();
        let operation = self
            .migrations
            .get_mut(&operation_id)
            .ok_or(ServerError::OperationNotFound)?;
        if operation.account_id != maint.account_id || operation.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if operation.state != MigrationState::Uploading {
            return Err(ServerError::OperationStateConflict);
        }
        if operation.owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= operation.lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }
        operation.lease_expires_at = now.saturating_add(self.config.migration_lease_seconds);
        operation.updated_at = now;
        Ok(MigrationHeartbeatResponse {
            lease_expires_at: operation.lease_expires_at,
        })
    }

    pub fn migration_takeover(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "operation_id": hex(&operation_id),
            }),
        );
        let result = self.migration_takeover_inner(
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        );
        self.log_result("migration_takeover", fields, result)
    }

    fn migration_takeover_inner(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let maint = self.authenticate_maintenance(
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )?;
        let now = unix_now();
        let operation = self
            .migrations
            .get_mut(&operation_id)
            .ok_or(ServerError::OperationNotFound)?;
        if operation.account_id != maint.account_id || operation.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if operation.state != MigrationState::Uploading && operation.state != MigrationState::Staged {
            return Err(ServerError::OperationStateConflict);
        }
        if now < operation.lease_expires_at
            && operation.owner_session_id != maint.maintenance_session_id
        {
            return Err(ServerError::OperationStateConflict);
        }
        operation.owner_session_id = maint.maintenance_session_id;
        operation.lease_expires_at = now.saturating_add(self.config.migration_lease_seconds);
        operation.updated_at = now;
        Ok(status_response(operation))
    }

    pub fn migration_upload_chunk(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
        sequence: u64,
        raw_body: &[u8],
    ) -> Result<MigrationChunkResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "operation_id": hex(&operation_id),
                "sequence": sequence,
                "chunk_bytes": raw_body.len(),
            }),
        );
        let result = self.migration_upload_chunk_inner(
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
            sequence,
            raw_body,
        );
        self.log_result("migration_chunk", fields, result)
    }

    fn migration_upload_chunk_inner(
        &mut self,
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
        let maint = self.authenticate_maintenance(
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )?;
        let vault_key_version = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?
            .key_version;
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
            if record.key_version != vault_key_version || record.record_version != 1 {
                return Err(ServerError::InvalidRecordState);
            }
            match record.record_kind {
                RecordKind::Manifest => {
                    if record.record_id != MANIFEST_RECORD_ID
                        || record.operation != Operation::ManifestUpdate
                    {
                        return Err(ServerError::Protocol(ProtocolError::InvalidRecord));
                    }
                    manifest_records += 1;
                }
                RecordKind::Entry => {
                    if record.record_id == MANIFEST_RECORD_ID
                        || record.operation != Operation::Upsert
                    {
                        return Err(ServerError::Protocol(ProtocolError::InvalidRecord));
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
        let now = unix_now();
        let operation = self
            .migrations
            .get_mut(&operation_id)
            .ok_or(ServerError::OperationNotFound)?;
        if operation.account_id != maint.account_id || operation.vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if operation.state != MigrationState::Uploading {
            return Err(ServerError::OperationStateConflict);
        }
        if operation.owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= operation.lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }
        if let Some(existing) = operation.chunks.get(&sequence) {
            if existing.chunk_hash != hash {
                return Err(ServerError::ChunkHashMismatch);
            }
            return Ok(MigrationChunkResponse {
                sequence,
                chunk_hash: existing.chunk_hash,
                received_chunks: operation.chunks.len(),
                staged_bytes: operation.staged_bytes,
            });
        }
        if operation.chunks.len() >= self.config.max_migration_chunks {
            return Err(ServerError::OperationStateConflict);
        }
        if operation.staged_bytes.saturating_add(raw_body.len()) > self.config.max_staged_bytes {
            return Err(ServerError::PayloadTooLarge);
        }
        if manifest_records > 0 && operation.has_manifest {
            return Err(ServerError::InvalidInput(
                "migration may contain only one initial manifest".into(),
            ));
        }
        let mut new_ids = HashSet::new();
        for record in &request.records {
            if operation.staged_record_ids.contains(&record.record_id)
                || !new_ids.insert(record.record_id)
            {
                return Err(ServerError::InvalidInput(
                    "duplicate record id in migration".into(),
                ));
            }
        }
        let added_bytes = raw_body.len();
        operation.staged_record_ids.extend(new_ids);
        if manifest_records > 0 {
            operation.has_manifest = true;
        }
        operation.chunks.insert(
            sequence,
            StagedChunk {
                chunk_hash: hash,
                records: request.records,
            },
        );
        operation.staged_bytes = operation.staged_bytes.saturating_add(added_bytes);
        operation.state = MigrationState::Uploading;
        operation.updated_at = now;
        Ok(MigrationChunkResponse {
            sequence,
            chunk_hash: hash,
            received_chunks: operation.chunks.len(),
            staged_bytes: operation.staged_bytes,
        })
    }

    pub fn migration_activate(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationActivateResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "operation_id": hex(&operation_id),
            }),
        );
        let result = self.migration_activate_inner(
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        );
        let fields = match &result {
            Ok(response) => merge_objects(
                fields,
                json!({
                    "final_revision": response.final_revision,
                    "revisions_written": response.revisions_written,
                    "records_written": response.records_written,
                }),
            ),
            Err(_) => fields,
        };
        self.log_result("migration_activate", fields, result)
    }

    fn migration_activate_inner(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationActivateResponse, ServerError> {
        let maint = self.authenticate_maintenance(
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )?;
        let now = unix_now();
        let (state, account_id, op_vault_id, owner_session_id, lease_expires_at, expected_revision, final_revision, revisions_written, records_written) = {
            let operation = self
                .migrations
                .get(&operation_id)
                .ok_or(ServerError::OperationNotFound)?;
            (
                operation.state,
                operation.account_id,
                operation.vault_id,
                operation.owner_session_id,
                operation.lease_expires_at,
                operation.expected_revision,
                operation.final_revision,
                operation.revisions_written,
                operation.records_written,
            )
        };
        if account_id != maint.account_id || op_vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if state == MigrationState::Completed {
            let vault = self
                .vaults
                .get(&vault_id)
                .ok_or(ServerError::VaultNotFound)?;
            return Ok(MigrationActivateResponse {
                vault: vault_summary(vault),
                final_revision: final_revision.unwrap_or(vault.current_revision),
                revisions_written,
                records_written,
            });
        }
        if state == MigrationState::Aborted {
            return Err(ServerError::OperationStateConflict);
        }
        if owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }

        let vault_key_version = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?
            .key_version;
        let (manifest_count, entry_count) = {
            let operation = self
                .migrations
                .get(&operation_id)
                .ok_or(ServerError::OperationNotFound)?;
            let contiguous = operation
                .chunks
                .keys()
                .enumerate()
                .all(|(index, sequence)| *sequence == index as u64);
            if !contiguous || operation.chunks.is_empty() {
                return Err(ServerError::InvalidInput(
                    "migration chunks must be contiguous from sequence 0".into(),
                ));
            }
            let mut seen_ids = HashSet::new();
            let mut manifest_count = 0usize;
            let mut entry_count = 0usize;
            let mut total_records = 0usize;
            for chunk in operation.chunks.values() {
                for record in &chunk.records {
                    total_records += 1;
                    record.validate_envelope()?;
                    if record.vault_id != vault_id
                        || record.key_version != vault_key_version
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
                        RecordKind::Manifest => manifest_count += 1,
                        RecordKind::Entry => entry_count += 1,
                        RecordKind::PurgeTombstone => {
                            return Err(ServerError::InvalidInput(
                                "migration chunks may only contain entry and manifest records"
                                    .into(),
                            ));
                        }
                    }
                }
            }
            if total_records == 0 {
                return Err(ServerError::InvalidInput(
                    "migration chunks must be contiguous from sequence 0".into(),
                ));
            }
            if manifest_count > 1 {
                return Err(ServerError::InvalidInput(
                    "migration may contain only one initial manifest".into(),
                ));
            }
            (manifest_count, entry_count)
        };
        if manifest_count != 1 {
            return Err(ServerError::InvalidInput(
                "migration requires an initial manifest".into(),
            ));
        }

        let base_revision = {
            let vault = self
                .vaults
                .get(&vault_id)
                .ok_or(ServerError::VaultNotFound)?;
            if vault.state != VaultState::Migrating
                || vault.account_id != maint.account_id
                || vault.current_revision != expected_revision
                || !vault.records.is_empty()
            {
                return Err(ServerError::OperationStateConflict);
            }
            vault.current_revision
        };
        let budget = self.config.max_batch_body_bytes.saturating_sub(512);
        let mut group_lens: Vec<usize> = Vec::new();
        let mut group_len = 0usize;
        let mut group_bytes = 0usize;
        {
            let operation = self
                .migrations
                .get(&operation_id)
                .ok_or(ServerError::OperationNotFound)?;
            for chunk in operation.chunks.values() {
                for record in &chunk.records {
                    if record.record_kind != RecordKind::Entry {
                        continue;
                    }
                    let size = serde_json::to_vec(record)
                        .map_err(|_| ServerError::Io("migration serialization failed".into()))?
                        .len()
                        .saturating_add(64);
                    if size > budget {
                        return Err(ServerError::PayloadTooLarge);
                    }
                    if group_len > 0
                        && (group_len >= self.config.max_batch_records
                            || group_bytes.saturating_add(size) > budget)
                    {
                        group_lens.push(group_len);
                        group_len = 0;
                        group_bytes = 0;
                    }
                    group_len += 1;
                    group_bytes = group_bytes.saturating_add(size);
                }
            }
        }
        if group_len > 0 {
            group_lens.push(group_len);
        }
        let revisions_written = 1u64
            .checked_add(
                u64::try_from(group_lens.len())
                    .map_err(|_| ServerError::InvalidInput("too many migration revisions".into()))?,
            )
            .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;
        let records_written = 1usize
            .checked_add(entry_count)
            .ok_or_else(|| ServerError::InvalidInput("too many migration records".into()))?;
        let final_revision = base_revision
            .checked_add(revisions_written)
            .ok_or_else(|| ServerError::InvalidInput("revision overflow".into()))?;

        let manifest = {
            let operation = self
                .migrations
                .get(&operation_id)
                .ok_or(ServerError::OperationNotFound)?;
            operation
                .chunks
                .values()
                .flat_map(|chunk| chunk.records.iter())
                .find(|record| record.record_kind == RecordKind::Manifest)
                .cloned()
                .ok_or_else(|| {
                    ServerError::InvalidInput("migration requires an initial manifest".into())
                })?
        };
        let chunks = {
            let operation = self
                .migrations
                .get_mut(&operation_id)
                .ok_or(ServerError::OperationNotFound)?;
            std::mem::take(&mut operation.chunks)
        };
        let mut entries = Vec::with_capacity(entry_count);
        for chunk in chunks.into_values() {
            for record in chunk.records {
                if record.record_kind != RecordKind::Manifest {
                    entries.push(record);
                }
            }
        }
        let restore_epoch;
        {
            let vault = self
                .vaults
                .get_mut(&vault_id)
                .ok_or(ServerError::VaultNotFound)?;
            let mut revision = base_revision.saturating_add(1);
            append_history_record(vault, &manifest, revision);
            finish_revision(vault, revision);
            let mut entries_iter = entries.into_iter();
            for group_len in group_lens {
                revision = revision.saturating_add(1);
                for _ in 0..group_len {
                    if let Some(entry) = entries_iter.next() {
                        append_history_record(vault, &entry, revision);
                    }
                }
                finish_revision(vault, revision);
            }
            vault.state = VaultState::Active;
            restore_epoch = vault.restore_epoch;
        }
        let summary = {
            let vault = self
                .vaults
                .get(&vault_id)
                .ok_or(ServerError::VaultNotFound)?;
            vault_summary(vault)
        };
        let operation = self
            .migrations
            .get_mut(&operation_id)
            .ok_or(ServerError::OperationNotFound)?;
        operation.state = MigrationState::Completed;
        operation.final_revision = Some(summary.current_revision);
        operation.revisions_written = revisions_written;
        operation.records_written = records_written;
        operation.chunks.clear();
        operation.staged_record_ids.clear();
        operation.has_manifest = false;
        operation.staged_bytes = 0;
        operation.updated_at = now;
        self.active_migration_by_vault.remove(&vault_id);
        for revision in base_revision.saturating_add(1)..=final_revision {
            self.pending_events.push(NotificationEvent::vault_changed(
                maint.account_id,
                vault_id,
                revision,
                restore_epoch,
            ));
        }
        self.pending_events.push(NotificationEvent::vault_state_changed(
            maint.account_id,
            vault_id,
            VaultState::Active,
            final_revision,
            restore_epoch,
        ));
        Ok(MigrationActivateResponse {
            vault: summary,
            final_revision,
            revisions_written,
            records_written,
        })
    }

    pub fn migration_abort(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "request_vault_id": hex(&vault_id),
                "operation_id": hex(&operation_id),
            }),
        );
        let result = self.migration_abort_inner(
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        );
        self.log_result("migration_abort", fields, result)
    }

    fn migration_abort_inner(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let maint = self.authenticate_maintenance(
            access_token,
            maintenance_token,
            vault_id,
            MaintenancePurpose::Migration,
        )?;
        let now = unix_now();
        let (state, account_id, op_vault_id, owner_session_id, lease_expires_at) = {
            let operation = self
                .migrations
                .get(&operation_id)
                .ok_or(ServerError::OperationNotFound)?;
            (
                operation.state,
                operation.account_id,
                operation.vault_id,
                operation.owner_session_id,
                operation.lease_expires_at,
            )
        };
        if account_id != maint.account_id || op_vault_id != vault_id {
            return Err(ServerError::OperationNotFound);
        }
        if state == MigrationState::Completed {
            return Err(ServerError::OperationStateConflict);
        }
        if state == MigrationState::Aborted {
            return Ok(EmptyResponse {});
        }
        if owner_session_id != maint.maintenance_session_id {
            return Err(ServerError::OperationStateConflict);
        }
        if now >= lease_expires_at {
            return Err(ServerError::LeaseExpired);
        }
        {
            let operation = self
                .migrations
                .get_mut(&operation_id)
                .ok_or(ServerError::OperationNotFound)?;
            operation.state = MigrationState::Aborted;
            operation.chunks.clear();
            operation.staged_record_ids.clear();
            operation.has_manifest = false;
            operation.staged_bytes = 0;
            operation.updated_at = now;
        }
        let mut state_event = None;
        if let Some(vault) = self.vaults.get_mut(&vault_id)
            && vault.state == VaultState::Migrating
        {
            vault.state = VaultState::Provisioning;
            state_event = Some((vault.current_revision, vault.restore_epoch));
        }
        self.active_migration_by_vault.remove(&vault_id);
        if let Some((latest_revision, restore_epoch)) = state_event {
            self.pending_events.push(NotificationEvent::vault_state_changed(
                maint.account_id,
                vault_id,
                VaultState::Provisioning,
                latest_revision,
                restore_epoch,
            ));
        }
        Ok(EmptyResponse {})
    }
}

fn start_response(operation: &MigrationOperation) -> MigrationStartResponse {
    MigrationStartResponse {
        operation_id: operation.id,
        vault_id: operation.vault_id,
        state: operation_state_name(operation.state),
        lease_expires_at: operation.lease_expires_at,
        expected_revision: operation.expected_revision,
    }
}

fn status_response(operation: &MigrationOperation) -> MigrationStatusResponse {
    let received_chunks: Vec<AcceptedChunk> = operation
        .chunks
        .iter()
        .map(|(sequence, chunk)| AcceptedChunk {
            sequence: *sequence,
            chunk_hash: chunk.chunk_hash,
        })
        .collect();
    let next_sequence = operation
        .chunks
        .keys()
        .next_back()
        .map_or(0, |last| last.saturating_add(1));
    let mut missing_sequences = Vec::new();
    if next_sequence > 0 {
        for sequence in 0..next_sequence {
            if !operation.chunks.contains_key(&sequence) {
                missing_sequences.push(sequence);
            }
        }
    }
    MigrationStatusResponse {
        operation_id: operation.id,
        vault_id: operation.vault_id,
        state: operation_state_name(operation.state),
        lease_expires_at: operation.lease_expires_at,
        expected_revision: operation.expected_revision,
        received_chunks,
        missing_sequences,
        next_sequence,
        staged_bytes: operation.staged_bytes,
        final_revision: operation.final_revision,
    }
}

fn operation_state_name(state: MigrationState) -> MaintenanceOperationState {
    match state {
        MigrationState::Staged => MaintenanceOperationState::Staged,
        MigrationState::Uploading => MaintenanceOperationState::Uploading,
        MigrationState::Completed => MaintenanceOperationState::Completed,
        MigrationState::Aborted => MaintenanceOperationState::Aborted,
    }
}

fn maintenance_purpose_name(purpose: MaintenancePurpose) -> &'static str {
    match purpose {
        MaintenancePurpose::Migration => "migration",
        MaintenancePurpose::Import => "import",
        MaintenancePurpose::CredentialRotation => "credential_rotation",
    }
}
