use opaque_ke::{
    RegistrationRequest, RegistrationUpload, ServerRegistration,
};
use pnb_protocol::api::*;
use pnb_protocol::keyslot::SlotType;
use pnb_protocol::opaque::PnbOpaqueSuite;
use serde_json::json;

use super::records::lock_vault;
use super::{
    PostgresBackend, array16, authenticate_access_on, authenticate_maintenance_for_auth_on, col,
    db_err, merge_objects, opaque_error, optional_u64_col, random_id, slot_name, u64_col, unix_now,
};
use crate::core::{MAX_CREDENTIAL_ROTATIONS_PER_ACCOUNT, MAX_DEVICE_LIST};
use crate::error::ServerError;
use crate::notify::WsCloseReason;

const CREDENTIAL_ROTATION_RETENTION_SECONDS: i64 = 24 * 60 * 60;

fn ensure_active(state: VaultState) -> Result<(), ServerError> {
    match state {
        VaultState::Active => Ok(()),
        VaultState::Provisioning => Err(ServerError::VaultNotActive),
        VaultState::Migrating | VaultState::Restoring => {
            Err(ServerError::MaintenanceInProgress)
        }
    }
}

impl PostgresBackend {
    pub(super) async fn rotate_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<RotateStartResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self
            .rotate_start_inner(access_token, maintenance_token, slot_type, request_bytes)
            .await;
        self.log_result("credential_rotate_start", fields, result)
    }

    async fn rotate_start_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<RotateStartResponse, ServerError> {
        let slot = slot_type.as_u8();
        let now = unix_now();
        let now_i64 = super::u64_to_i64(now, "timestamp")?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        let maint = authenticate_maintenance_for_auth_on(
            &mut tx,
            &auth,
            maintenance_token,
            auth.vault_id,
            Some(MaintenancePurpose::CredentialRotation),
        )
        .await?;
        if maint.account_id != auth.account_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        let opaque_request =
            RegistrationRequest::deserialize(request_bytes).map_err(|err| opaque_error(&err))?;
        let started = ServerRegistration::<PnbOpaqueSuite>::start(
            &self.setup,
            opaque_request,
            &super::credential_identifier(&auth.username, slot_type),
        )
        .map_err(|err| opaque_error(&err))?;
        let message = started.message.serialize().to_vec();

        let vault = lock_vault(&mut tx, auth.vault_id).await?;
        let vault_id = auth.vault_id;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let maint = authenticate_maintenance_for_auth_on(
            &mut tx,
            &auth,
            maintenance_token,
            vault_id,
            Some(MaintenancePurpose::CredentialRotation),
        )
        .await?;
        if maint.account_id != auth.account_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_active(vault.state)?;
        let rotation_cutoff = now_i64.saturating_sub(CREDENTIAL_ROTATION_RETENTION_SECONDS);
        sqlx::query(
            "DELETE FROM credential_rotations WHERE account_id = $1 AND updated_at <= $2",
        )
        .bind(auth.account_id.as_slice())
        .bind(rotation_cutoff)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let rotation_count_row = sqlx::query(
            "SELECT COUNT(*) AS count FROM credential_rotations WHERE account_id = $1",
        )
        .bind(auth.account_id.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let rotation_count = col::<i64>(&rotation_count_row, "count")?;
        if rotation_count
            >= i64::try_from(MAX_CREDENTIAL_ROTATIONS_PER_ACCOUNT).unwrap_or(i64::MAX)
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        let row = sqlx::query(
            "SELECT c.credential_generation AS active_generation,
                    ks.credential_generation AS slot_credential_generation,
                    ks.slot_generation, ks.key_version AS slot_key_version,
                    v.key_version AS vault_key_version,
                    v.password_generation, v.recovery_generation
             FROM vaults v
             JOIN auth_credentials c
               ON c.account_id = v.account_id AND c.slot_type = $2 AND c.status = 'active'
             JOIN key_slots ks
               ON ks.vault_id = v.id AND ks.slot_type = $2
              AND ks.credential_id = c.id
             WHERE v.id = $1
             FOR UPDATE OF c, ks",
        )
        .bind(auth.vault_id.as_slice())
        .bind(i16::from(slot))
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::OperationStateConflict)?;
        let active_generation = u64_col(&row, "active_generation")?;
        let slot_credential_generation = u64_col(&row, "slot_credential_generation")?;
        let expected_slot_generation = u64_col(&row, "slot_generation")?;
        let slot_key_version = u64_col(&row, "slot_key_version")?;
        let vault_key_version = u64_col(&row, "vault_key_version")?;
        let vault_generation = match slot_type {
            SlotType::Master => u64_col(&row, "password_generation")?,
            SlotType::Recovery => u64_col(&row, "recovery_generation")?,
        };
        if active_generation != vault_generation
            || slot_credential_generation != active_generation
            || slot_key_version != vault_key_version
        {
            return Err(ServerError::OperationStateConflict);
        }
        let expected_credential_generation = active_generation;
        let expected_key_version = vault_key_version;
        let expected_credential_generation_i64 =
            super::u64_to_i64(expected_credential_generation, "credential_generation")?;
        let expected_slot_generation_i64 =
            super::u64_to_i64(expected_slot_generation, "slot_generation")?;
        let expected_key_version_i64 =
            super::u64_to_i64(expected_key_version, "key_version")?;

        sqlx::query(
            "UPDATE credential_rotations SET state = 'aborted', updated_at = $1
             WHERE vault_id = $2 AND slot_type = $3 AND state = 'staged'",
        )
        .bind(now_i64)
        .bind(auth.vault_id.as_slice())
        .bind(i16::from(slot))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let rotation_id = random_id()?;
        sqlx::query(
            "INSERT INTO credential_rotations
             (id, account_id, vault_id, slot_type, state, expected_credential_generation,
              expected_slot_generation, expected_key_version, staged_registration,
              staged_wrapped_dek, result, created_at, updated_at, consumed_at)
             VALUES ($1, $2, $3, $4, 'staged', $5, $6, $7, NULL, NULL, NULL, $8, $8, NULL)",
        )
        .bind(rotation_id.as_slice())
        .bind(auth.account_id.as_slice())
        .bind(auth.vault_id.as_slice())
        .bind(i16::from(slot))
        .bind(expected_credential_generation_i64)
        .bind(expected_slot_generation_i64)
        .bind(expected_key_version_i64)
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(RotateStartResponse {
            rotation_id,
            message,
        })
    }

    pub(super) async fn rotate_finish(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            json!({
                "slot_type": slot_name(slot_type),
                "rotation_id": super::hex(&request.rotation_id),
            }),
        );
        let result = self
            .rotate_finish_inner(access_token, maintenance_token, slot_type, request)
            .await;
        let fields = match &result {
            Ok(response) => merge_objects(
                fields,
                json!({
                    "credential_generation": response.slot.credential_generation,
                    "slot_generation": response.slot.slot_generation,
                }),
            ),
            Err(_) => fields,
        };
        self.log_result("credential_rotate_finish", fields, result)
    }

    async fn rotate_finish_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ServerError> {
        let slot = slot_type.as_u8();
        let now = unix_now();
        let now_i64 = super::u64_to_i64(now, "timestamp")?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        let maint = authenticate_maintenance_for_auth_on(
            &mut tx,
            &auth,
            maintenance_token,
            auth.vault_id,
            Some(MaintenancePurpose::CredentialRotation),
        )
        .await?;
        if maint.account_id != auth.account_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        let request_bytes = serde_json::to_vec(&request)
            .map_err(|_| ServerError::Io("rotation request serialization failed".into()))?;
        let request_hash = super::sha256(&request_bytes);
        if let Some(row) = sqlx::query(
            "SELECT account_id, vault_id, slot_type, state, request_hash, result
             FROM credential_rotations WHERE id = $1",
        )
        .bind(request.rotation_id.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        {
            let account_id = array16(&col::<Vec<u8>>(&row, "account_id")?)?;
            let vault_id = array16(&col::<Vec<u8>>(&row, "vault_id")?)?;
            let stored_slot = super::slot_from_i16(col(&row, "slot_type")?)?;
            if account_id != auth.account_id || vault_id != auth.vault_id || stored_slot != slot_type
            {
                return Err(ServerError::OperationNotFound);
            }
            let state: String = col(&row, "state")?;
            match state.as_str() {
                "active" => {
                    let stored_hash: Option<Vec<u8>> = col(&row, "request_hash")?;
                    if stored_hash.as_deref() != Some(request_hash.as_slice()) {
                        return Err(ServerError::OperationStateConflict);
                    }
                    let result_bytes: Option<Vec<u8>> = col(&row, "result")?;
                    let result_bytes = result_bytes
                        .ok_or_else(|| ServerError::Io("missing rotation result".into()))?;
                    let response: RotateFinishResponse = serde_json::from_slice(&result_bytes)
                        .map_err(|_| ServerError::Io("invalid stored rotation result".into()))?;
                    tx.commit().await.map_err(db_err)?;
                    return Ok(response);
                }
                "aborted" => return Err(ServerError::OperationStateConflict),
                "staged" => {}
                _ => return Err(ServerError::Io("invalid rotation state in database".into())),
            }
        }
        let upload = RegistrationUpload::<PnbOpaqueSuite>::deserialize(&request.upload)
            .map_err(|err| opaque_error(&err))?;
        let registration = ServerRegistration::<PnbOpaqueSuite>::finish(upload);
        let registration_bytes = registration.serialize().to_vec();
        request.slot.validate()?;

        // Lock the vault, then re-check access and maintenance tokens so a
        // concurrent rotation or revocation cannot race past these checks.
        let vault = lock_vault(&mut tx, auth.vault_id).await?;
        let vault_id = auth.vault_id;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let maint = authenticate_maintenance_for_auth_on(
            &mut tx,
            &auth,
            maintenance_token,
            vault_id,
            Some(MaintenancePurpose::CredentialRotation),
        )
        .await?;
        if maint.account_id != auth.account_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_active(vault.state)?;
        let rotation_row = sqlx::query(
            "SELECT account_id, vault_id, slot_type, state,
                    expected_credential_generation, expected_slot_generation,
                    expected_key_version, request_hash, result
             FROM credential_rotations WHERE id = $1 FOR UPDATE",
        )
        .bind(request.rotation_id.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::OperationNotFound)?;
        let rotation_account = array16(&col::<Vec<u8>>(&rotation_row, "account_id")?)?;
        let rotation_vault = array16(&col::<Vec<u8>>(&rotation_row, "vault_id")?)?;
        let rotation_slot = super::slot_from_i16(col(&rotation_row, "slot_type")?)?;
        if rotation_account != auth.account_id
            || rotation_vault != auth.vault_id
            || rotation_slot != slot_type
        {
            return Err(ServerError::OperationNotFound);
        }
        let state: String = col(&rotation_row, "state")?;
        match state.as_str() {
            "active" => {
                let stored_hash: Option<Vec<u8>> = col(&rotation_row, "request_hash")?;
                if stored_hash.as_deref() != Some(request_hash.as_slice()) {
                    return Err(ServerError::OperationStateConflict);
                }
                let result_bytes: Option<Vec<u8>> = col(&rotation_row, "result")?;
                let result_bytes = result_bytes
                    .ok_or_else(|| ServerError::Io("missing rotation result".into()))?;
                let response: RotateFinishResponse = serde_json::from_slice(&result_bytes)
                    .map_err(|_| ServerError::Io("invalid stored rotation result".into()))?;
                tx.commit().await.map_err(db_err)?;
                return Ok(response);
            }
            "aborted" => return Err(ServerError::OperationStateConflict),
            "staged" => {}
            _ => return Err(ServerError::Io("invalid rotation state in database".into())),
        }
        let rotation_expected_credential =
            u64_col(&rotation_row, "expected_credential_generation")?;
        let rotation_expected_slot = u64_col(&rotation_row, "expected_slot_generation")?;
        let rotation_expected_key = u64_col(&rotation_row, "expected_key_version")?;
        if request.expected_credential_generation != rotation_expected_credential
            || request.expected_slot_generation != rotation_expected_slot
            || request.expected_key_version != rotation_expected_key
        {
            return Err(ServerError::OperationStateConflict);
        }
        let new_credential_generation = rotation_expected_credential
            .checked_add(1)
            .ok_or_else(|| ServerError::InvalidInput("credential generation overflow".into()))?;
        let new_slot_generation = rotation_expected_slot
            .checked_add(1)
            .ok_or_else(|| ServerError::InvalidInput("slot generation overflow".into()))?;

        let current_row = sqlx::query(
            "SELECT c.id AS active_credential_id,
                    c.credential_generation AS active_generation,
                    ks.credential_id AS slot_credential_id,
                    ks.credential_generation AS slot_credential_generation,
                    ks.slot_generation, ks.key_version AS slot_key_version,
                    v.key_version AS vault_key_version,
                    v.password_generation, v.recovery_generation
             FROM vaults v
             JOIN auth_credentials c
               ON c.account_id = v.account_id AND c.slot_type = $2 AND c.status = 'active'
             JOIN key_slots ks
               ON ks.vault_id = v.id AND ks.slot_type = $2
             WHERE v.id = $1
             FOR UPDATE OF c, ks",
        )
        .bind(auth.vault_id.as_slice())
        .bind(i16::from(slot))
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::OperationStateConflict)?;
        let active_credential_id =
            array16(&col::<Vec<u8>>(&current_row, "active_credential_id")?)?;
        let slot_credential_id =
            array16(&col::<Vec<u8>>(&current_row, "slot_credential_id")?)?;
        let active_generation = u64_col(&current_row, "active_generation")?;
        let slot_credential_generation = u64_col(&current_row, "slot_credential_generation")?;
        let slot_generation = u64_col(&current_row, "slot_generation")?;
        let slot_key_version = u64_col(&current_row, "slot_key_version")?;
        let vault_key_version = u64_col(&current_row, "vault_key_version")?;
        let vault_generation = match slot_type {
            SlotType::Master => u64_col(&current_row, "password_generation")?,
            SlotType::Recovery => u64_col(&current_row, "recovery_generation")?,
        };
        if slot_credential_id != active_credential_id
            || active_generation != rotation_expected_credential
            || vault_generation != rotation_expected_credential
            || slot_credential_generation != rotation_expected_credential
            || slot_generation != rotation_expected_slot
            || slot_key_version != rotation_expected_key
            || vault_key_version != rotation_expected_key
        {
            return Err(ServerError::OperationStateConflict);
        }
        if request.slot.vault_id != auth.vault_id
            || request.slot.slot_type != slot_type
            || request.slot.credential_generation != new_credential_generation
            || request.slot.slot_generation != new_slot_generation
            || request.slot.key_version != rotation_expected_key
        {
            return Err(ServerError::InvalidInput(
                "invalid rotated key slot metadata".into(),
            ));
        }

        let new_credential_id = random_id()?;
        let new_credential_generation_i64 =
            super::u64_to_i64(new_credential_generation, "credential_generation")?;
        let new_slot_generation_i64 =
            super::u64_to_i64(new_slot_generation, "slot_generation")?;
        let expected_key_i64 = super::u64_to_i64(rotation_expected_key, "key_version")?;
        sqlx::query(
            "UPDATE auth_credentials SET status = 'revoked', updated_at = $1
             WHERE id = $2 AND status = 'active'",
        )
        .bind(now_i64)
        .bind(active_credential_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO auth_credentials
             (id, account_id, slot_type, opaque_registration, credential_generation,
              suite_id, oprf_key_id, ksf_m_cost_kib, ksf_t_cost, ksf_p_cost,
              status, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'active', $11, $11)",
        )
        .bind(new_credential_id.as_slice())
        .bind(auth.account_id.as_slice())
        .bind(i16::from(slot))
        .bind(registration_bytes.as_slice())
        .bind(new_credential_generation_i64)
        .bind(request.slot.suite_id as i16)
        .bind(request.slot.oprf_key_id as i16)
        .bind(request.slot.ksf_params.m_cost_kib as i32)
        .bind(request.slot.ksf_params.t_cost as i32)
        .bind(request.slot.ksf_params.p_cost as i32)
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "UPDATE key_slots SET credential_id = $1, credential_generation = $2,
                    key_version = $3, slot_generation = $4, suite_id = $5,
                    oprf_key_id = $6, ksf_m_cost_kib = $7, ksf_t_cost = $8,
                    ksf_p_cost = $9, hkdf_version = $10, salt = $11, nonce = $12,
                    wrapped_dek = $13, schema_version = $14
             WHERE vault_id = $15 AND slot_type = $16",
        )
        .bind(new_credential_id.as_slice())
        .bind(new_credential_generation_i64)
        .bind(expected_key_i64)
        .bind(new_slot_generation_i64)
        .bind(request.slot.suite_id as i16)
        .bind(request.slot.oprf_key_id as i16)
        .bind(request.slot.ksf_params.m_cost_kib as i32)
        .bind(request.slot.ksf_params.t_cost as i32)
        .bind(request.slot.ksf_params.p_cost as i32)
        .bind(request.slot.hkdf_params.version as i16)
        .bind(request.slot.salt.as_slice())
        .bind(request.slot.nonce.as_slice())
        .bind(request.slot.wrapped_dek.as_slice())
        .bind(request.slot.schema_version as i16)
        .bind(auth.vault_id.as_slice())
        .bind(i16::from(slot))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut revoked_session_ids = Vec::new();
        match slot_type {
            SlotType::Master => {
                sqlx::query("UPDATE vaults SET password_generation = $1 WHERE id = $2")
                    .bind(new_credential_generation_i64)
                    .bind(auth.vault_id.as_slice())
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                let updated = sqlx::query(
                    "UPDATE accounts SET session_epoch = session_epoch + 1
                     WHERE id = $1 AND session_epoch < $2",
                )
                .bind(auth.account_id.as_slice())
                .bind(i64::MAX)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?
                .rows_affected();
                if updated != 1 {
                    return Err(ServerError::InvalidInput("session epoch overflow".into()));
                }
                let revoked_rows = sqlx::query(
                    "UPDATE sessions SET revoked_at = $1, revoked_reason = 'credential_rotated'
                     WHERE account_id = $2 AND revoked_at IS NULL
                     RETURNING id",
                )
                .bind(now_i64)
                .bind(auth.account_id.as_slice())
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
                for row in &revoked_rows {
                    revoked_session_ids.push(array16(&col::<Vec<u8>>(row, "id")?)?);
                }
                sqlx::query("DELETE FROM ws_tickets WHERE account_id = $1")
                    .bind(auth.account_id.as_slice())
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                sqlx::query(
                    "UPDATE maintenance_sessions SET consumed_at = $1
                     WHERE account_id = $2 AND consumed_at IS NULL",
                )
                .bind(now_i64)
                .bind(auth.account_id.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
            SlotType::Recovery => {
                sqlx::query("UPDATE vaults SET recovery_generation = $1 WHERE id = $2")
                    .bind(new_credential_generation_i64)
                    .bind(auth.vault_id.as_slice())
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                let revoked_rows = sqlx::query(
                    "UPDATE sessions SET revoked_at = $1, revoked_reason = 'credential_rotated'
                     WHERE account_id = $2 AND slot_type = 2 AND revoked_at IS NULL
                     RETURNING id",
                )
                .bind(now_i64)
                .bind(auth.account_id.as_slice())
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
                for row in &revoked_rows {
                    revoked_session_ids.push(array16(&col::<Vec<u8>>(row, "id")?)?);
                }
                sqlx::query(
                    "DELETE FROM ws_tickets w USING sessions s
                     WHERE w.session_id = s.id AND s.account_id = $1 AND s.slot_type = 2",
                )
                .bind(auth.account_id.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                sqlx::query(
                    "UPDATE maintenance_sessions SET consumed_at = $1
                     WHERE account_id = $2 AND slot_type = 2 AND consumed_at IS NULL",
                )
                .bind(now_i64)
                .bind(auth.account_id.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
        }
        let summary = super::vault_summary_on(&mut tx, auth.vault_id).await?;
        let response = RotateFinishResponse {
            rotation_id: request.rotation_id,
            slot_type,
            vault: summary,
            slot: request.slot.clone(),
        };
        let result_bytes = serde_json::to_vec(&response)
            .map_err(|_| ServerError::Io("rotation result serialization failed".into()))?;
        sqlx::query(
            "UPDATE credential_rotations SET state = 'active',
                    staged_registration = NULL, staged_wrapped_dek = NULL,
                    request_hash = $1, result = $2, updated_at = $3, consumed_at = $3
             WHERE id = $4",
        )
        .bind(request_hash.as_slice())
        .bind(result_bytes.as_slice())
        .bind(now_i64)
        .bind(request.rotation_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.hub.close_sessions(
            &revoked_session_ids,
            WsCloseReason::CredentialGenerationChanged,
        );
        match slot_type {
            SlotType::Master => {
                self.pending_logins
                    .lock()
                    .await
                    .retain(|_, pending| pending.account_id != Some(auth.account_id));
                self.pending_reauths
                    .lock()
                    .await
                    .retain(|_, pending| pending.account_id != auth.account_id);
            }
            SlotType::Recovery => {
                self.pending_logins.lock().await.retain(|_, pending| {
                    pending.account_id != Some(auth.account_id)
                        || pending.slot_type != SlotType::Recovery
                });
                self.pending_reauths.lock().await.retain(|_, pending| {
                    pending.account_id != auth.account_id
                        || pending.slot_type != SlotType::Recovery
                });
            }
        }
        Ok(response)
    }

    pub(super) async fn rotate_status(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; 16],
    ) -> Result<RotateFinishResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            json!({
                "slot_type": slot_name(slot_type),
                "rotation_id": super::hex(&rotation_id),
            }),
        );
        let result = self
            .rotate_status_inner(access_token, slot_type, rotation_id)
            .await;
        self.log_result("credential_rotate_status", fields, result)
    }

    async fn rotate_status_inner(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; 16],
    ) -> Result<RotateFinishResponse, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        let row = sqlx::query(
            "SELECT account_id, vault_id, slot_type, state, result
             FROM credential_rotations WHERE id = $1",
        )
        .bind(rotation_id.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::OperationNotFound)?;
        let account_id = array16(&col::<Vec<u8>>(&row, "account_id")?)?;
        let vault_id = array16(&col::<Vec<u8>>(&row, "vault_id")?)?;
        let stored_slot = super::slot_from_i16(col(&row, "slot_type")?)?;
        if account_id != auth.account_id || vault_id != auth.vault_id || stored_slot != slot_type {
            return Err(ServerError::OperationNotFound);
        }
        let state: String = col(&row, "state")?;
        if state != "active" {
            return Err(ServerError::OperationStateConflict);
        }
        let result_bytes: Option<Vec<u8>> = col(&row, "result")?;
        let result_bytes =
            result_bytes.ok_or_else(|| ServerError::Io("missing rotation result".into()))?;
        serde_json::from_slice(&result_bytes)
            .map_err(|_| ServerError::Io("invalid stored rotation result".into()))
    }

    pub(super) async fn list_devices(
        &self,
        access_token: &str,
    ) -> Result<DevicesResponse, ServerError> {
        let fields = self.session_log_fields(access_token).await;
        let result = self.list_devices_inner(access_token).await;
        self.log_result("devices_list", fields, result)
    }

    async fn list_devices_inner(
        &self,
        access_token: &str,
    ) -> Result<DevicesResponse, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        let now_i64 = super::u64_to_i64(unix_now(), "timestamp")?;
        let limit = i64::try_from(MAX_DEVICE_LIST)
            .map_err(|_| ServerError::Io("invalid device list limit".into()))?;
        let rows = sqlx::query(
            "SELECT s.id, s.device_id, s.device_name, s.slot_type,
                    s.created_at, s.last_refreshed_at, s.expires_at
             FROM sessions s
             JOIN accounts a ON a.id = s.account_id
             JOIN auth_credentials c
               ON c.account_id = s.account_id AND c.slot_type = s.slot_type
              AND c.status = 'active'
             WHERE s.account_id = $1
               AND s.revoked_at IS NULL
               AND s.expires_at > $2
               AND s.session_epoch = a.session_epoch
               AND s.credential_generation = c.credential_generation
             ORDER BY s.created_at DESC, s.id ASC
             LIMIT $3",
        )
        .bind(auth.account_id.as_slice())
        .bind(now_i64)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut devices = Vec::with_capacity(rows.len());
        for row in rows {
            let session_id = array16(&col::<Vec<u8>>(&row, "id")?)?;
            let slot_type = super::slot_from_i16(col(&row, "slot_type")?)?;
            devices.push(DeviceSummary {
                session_id,
                device_id: col(&row, "device_id")?,
                device_name: col(&row, "device_name")?,
                slot_type,
                current: session_id == auth.session_id,
                created_at: u64_col(&row, "created_at")?,
                last_refreshed_at: optional_u64_col(&row, "last_refreshed_at")?,
                expires_at: u64_col(&row, "expires_at")?,
            });
        }
        Ok(DevicesResponse { devices })
    }

    pub(super) async fn delete_device(
        &self,
        access_token: &str,
        session_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            json!({ "target_session_id": super::hex(&session_id) }),
        );
        let result = self.delete_device_inner(access_token, session_id).await;
        self.log_result("device_delete", fields, result)
    }

    async fn delete_device_inner(
        &self,
        access_token: &str,
        session_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let now_i64 = super::u64_to_i64(unix_now(), "timestamp")?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        let row = sqlx::query(
            "SELECT account_id, revoked_at FROM sessions WHERE id = $1 FOR UPDATE",
        )
        .bind(session_id.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::SessionNotFound)?;
        let target_account = array16(&col::<Vec<u8>>(&row, "account_id")?)?;
        if target_account != auth.account_id {
            return Err(ServerError::SessionNotFound);
        }
        let revoked_at: Option<i64> = col(&row, "revoked_at")?;
        if revoked_at.is_none() {
            sqlx::query(
                "UPDATE sessions SET revoked_at = $1, revoked_reason = 'device_removed'
                 WHERE id = $2",
            )
            .bind(now_i64)
            .bind(session_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        sqlx::query("DELETE FROM ws_tickets WHERE session_id = $1")
            .bind(session_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.pending_reauths
            .lock()
            .await
            .retain(|_, pending| pending.session_id != session_id);
        self.hub
            .close_session(session_id, WsCloseReason::SessionRevoked);
        Ok(EmptyResponse {})
    }
}
