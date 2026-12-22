use opaque_ke::{RegistrationRequest, RegistrationUpload, ServerRegistration};
use pnb_protocol::keyslot::SlotType;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;

fn rotation_request_hash(request: &RotateFinishRequest) -> Result<[u8; 32], ServerError> {
    let bytes = serde_json::to_vec(request)
        .map_err(|_| ServerError::Io("rotation request serialization failed".into()))?;
    let digest = Sha256::digest(&bytes);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    Ok(hash)
}

impl ServerCore {
    pub fn rotate_start(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<RotateStartResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self.rotate_start_inner(access_token, maintenance_token, slot_type, request_bytes);
        self.log_result("credential_rotate_start", fields, result)
    }

    fn rotate_start_inner(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<RotateStartResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let maint = self.authenticate_maintenance_for_auth(
            &auth,
            maintenance_token,
            auth.vault_id,
            Some(MaintenancePurpose::CredentialRotation),
        )?;
        if maint.account_id != auth.account_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        let slot = slot_type.as_u8();
        let account = self
            .accounts
            .get(&auth.account_id)
            .ok_or(ServerError::InvalidCredentials)?;
        let credential = account
            .credentials
            .get(&slot)
            .ok_or(ServerError::CredentialGenerationChanged)?;
        let vault = self
            .vaults
            .get(&auth.vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_vault_active(vault)?;
        let vault_generation = match slot_type {
            SlotType::Master => vault.password_generation,
            SlotType::Recovery => vault.recovery_generation,
        };
        let key_slot = vault
            .key_slots
            .get(&slot)
            .ok_or(ServerError::VaultNotFound)?;
        if credential.credential_generation != vault_generation
            || key_slot.credential_generation != credential.credential_generation
            || key_slot.key_version != vault.key_version
        {
            return Err(ServerError::OperationStateConflict);
        }
        let expected_credential_generation = credential.credential_generation;
        let expected_slot_generation = key_slot.slot_generation;
        let expected_key_version = vault.key_version;
        let username = account.username.clone();

        let opaque_request =
            RegistrationRequest::deserialize(request_bytes).map_err(|err| opaque_error(&err))?;
        let started = ServerRegistration::<PnbOpaqueSuite>::start(
            &self.setup,
            opaque_request,
            &credential_identifier(&username, slot_type),
        )
        .map_err(|err| opaque_error(&err))?;
        let message = started.message.serialize().to_vec();
        let now = unix_now();
        self.maybe_cleanup(now);
        let account_rotations = self
            .credential_rotations
            .values()
            .filter(|rotation| rotation.account_id == auth.account_id)
            .count();
        if self.credential_rotations.len() >= MAX_CREDENTIAL_ROTATIONS
            || account_rotations >= MAX_CREDENTIAL_ROTATIONS_PER_ACCOUNT
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        for rotation in self.credential_rotations.values_mut() {
            if rotation.vault_id == auth.vault_id
                && rotation.slot_type == slot_type
                && rotation.state == RotationState::Staged
            {
                rotation.state = RotationState::Aborted;
                rotation.updated_at = now;
            }
        }
        let rotation_id = random_id()?;
        self.credential_rotations.insert(
            rotation_id,
            CredentialRotation {
                id: rotation_id,
                account_id: auth.account_id,
                vault_id: auth.vault_id,
                slot_type,
                state: RotationState::Staged,
                expected_credential_generation,
                expected_slot_generation,
                expected_key_version,
                request_hash: None,
                result: None,
                updated_at: now,
                consumed_at: None,
            },
        );
        Ok(RotateStartResponse {
            rotation_id,
            message,
        })
    }

    pub fn rotate_finish(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "slot_type": slot_name(slot_type),
                "rotation_id": hex(&request.rotation_id),
            }),
        );
        let result = self.rotate_finish_inner(access_token, maintenance_token, slot_type, request);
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

    fn rotate_finish_inner(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let maint = self.authenticate_maintenance_for_auth(
            &auth,
            maintenance_token,
            auth.vault_id,
            Some(MaintenancePurpose::CredentialRotation),
        )?;
        if maint.account_id != auth.account_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        let rotation = self
            .credential_rotations
            .get(&request.rotation_id)
            .cloned()
            .ok_or(ServerError::OperationNotFound)?;
        if rotation.account_id != auth.account_id
            || rotation.vault_id != auth.vault_id
            || rotation.slot_type != slot_type
        {
            return Err(ServerError::OperationNotFound);
        }
        let request_hash = rotation_request_hash(&request)?;
        match rotation.state {
            RotationState::Active => {
                if rotation.request_hash != Some(request_hash) {
                    return Err(ServerError::OperationStateConflict);
                }
                return rotation
                    .result
                    .ok_or_else(|| ServerError::Io("missing rotation result".into()));
            }
            RotationState::Aborted => return Err(ServerError::OperationStateConflict),
            RotationState::Staged => {}
        }

        let upload = RegistrationUpload::<PnbOpaqueSuite>::deserialize(&request.upload)
            .map_err(|err| opaque_error(&err))?;
        let registration = ServerRegistration::<PnbOpaqueSuite>::finish(upload);
        let registration_bytes = registration.serialize().to_vec();
        request.slot.validate()?;
        let slot = slot_type.as_u8();
        let expected_credential_generation = rotation.expected_credential_generation;
        let expected_slot_generation = rotation.expected_slot_generation;
        let expected_key_version = rotation.expected_key_version;
        if request.expected_credential_generation != expected_credential_generation
            || request.expected_slot_generation != expected_slot_generation
            || request.expected_key_version != expected_key_version
        {
            return Err(ServerError::OperationStateConflict);
        }
        let new_credential_generation = expected_credential_generation
            .checked_add(1)
            .ok_or_else(|| ServerError::InvalidInput("credential generation overflow".into()))?;
        let new_slot_generation = expected_slot_generation
            .checked_add(1)
            .ok_or_else(|| ServerError::InvalidInput("slot generation overflow".into()))?;

        let account = self
            .accounts
            .get(&auth.account_id)
            .ok_or(ServerError::InvalidCredentials)?;
        let current_credential_generation = account
            .credentials
            .get(&slot)
            .map(|credential| credential.credential_generation)
            .ok_or(ServerError::CredentialGenerationChanged)?;
        let new_session_epoch = if slot_type == SlotType::Master {
            Some(
                account
                    .session_epoch
                    .checked_add(1)
                    .ok_or_else(|| ServerError::InvalidInput("session epoch overflow".into()))?,
            )
        } else {
            None
        };
        let vault = self
            .vaults
            .get(&auth.vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        ensure_vault_active(vault)?;
        let vault_generation = match slot_type {
            SlotType::Master => vault.password_generation,
            SlotType::Recovery => vault.recovery_generation,
        };
        let key_slot = vault
            .key_slots
            .get(&slot)
            .ok_or(ServerError::VaultNotFound)?;
        if current_credential_generation != expected_credential_generation
            || vault_generation != expected_credential_generation
            || key_slot.credential_generation != expected_credential_generation
            || key_slot.slot_generation != expected_slot_generation
            || key_slot.key_version != expected_key_version
            || vault.key_version != expected_key_version
        {
            return Err(ServerError::OperationStateConflict);
        }
        if request.slot.vault_id != auth.vault_id
            || request.slot.slot_type != slot_type
            || request.slot.credential_generation != new_credential_generation
            || request.slot.slot_generation != new_slot_generation
            || request.slot.key_version != expected_key_version
        {
            return Err(ServerError::InvalidInput(
                "invalid rotated key slot metadata".into(),
            ));
        }

        let new_slot = request.slot;
        let account = self
            .accounts
            .get_mut(&auth.account_id)
            .ok_or(ServerError::InvalidCredentials)?;
        account.credentials.insert(
            slot,
            Credential {
                registration: registration_bytes.clone(),
                credential_generation: new_credential_generation,
            },
        );
        if let Some(epoch) = new_session_epoch {
            account.session_epoch = epoch;
        }
        let vault = self
            .vaults
            .get_mut(&auth.vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        match slot_type {
            SlotType::Master => vault.password_generation = new_credential_generation,
            SlotType::Recovery => vault.recovery_generation = new_credential_generation,
        }
        vault.key_slots.insert(slot, new_slot.clone());
        let response = RotateFinishResponse {
            rotation_id: rotation.id,
            slot_type,
            vault: vault_summary(vault),
            slot: new_slot.clone(),
        };

        let now = unix_now();
        let revoke_reason = Some("credential_rotated".to_owned());
        let mut revoked_sessions = HashSet::new();
        match slot_type {
            SlotType::Master => {
                for (session_id, session) in self.sessions.iter_mut() {
                    if session.account_id == auth.account_id && session.revoked_at.is_none() {
                        session.revoked_at = Some(now);
                        session.revoked_reason = revoke_reason.clone();
                        revoked_sessions.insert(*session_id);
                    }
                }
                for maintenance in self.maintenance_sessions.values_mut() {
                    if maintenance.account_id == auth.account_id
                        && maintenance.consumed_at.is_none()
                    {
                        maintenance.consumed_at = Some(now);
                    }
                }
            }
            SlotType::Recovery => {
                for (session_id, session) in self.sessions.iter_mut() {
                    if session.account_id == auth.account_id
                        && session.slot_type == SlotType::Recovery
                        && session.revoked_at.is_none()
                    {
                        session.revoked_at = Some(now);
                        session.revoked_reason = revoke_reason.clone();
                        revoked_sessions.insert(*session_id);
                    }
                }
                for maintenance in self.maintenance_sessions.values_mut() {
                    if maintenance.account_id == auth.account_id
                        && maintenance.slot_type == SlotType::Recovery
                        && maintenance.consumed_at.is_none()
                    {
                        maintenance.consumed_at = Some(now);
                    }
                }
            }
        }
        match slot_type {
            SlotType::Master => {
                self.pending_logins
                    .retain(|_, pending| pending.account_id != Some(auth.account_id));
                self.pending_reauths
                    .retain(|_, pending| pending.account_id != auth.account_id);
            }
            SlotType::Recovery => {
                self.pending_logins.retain(|_, pending| {
                    pending.account_id != Some(auth.account_id)
                        || pending.slot_type != SlotType::Recovery
                });
                self.pending_reauths.retain(|_, pending| {
                    pending.account_id != auth.account_id
                        || pending.slot_type != SlotType::Recovery
                });
            }
        }

        let stored = self
            .credential_rotations
            .get_mut(&request.rotation_id)
            .ok_or(ServerError::OperationNotFound)?;
        stored.state = RotationState::Active;
        stored.request_hash = Some(request_hash);
        stored.result = Some(response.clone());
        stored.updated_at = now;
        stored.consumed_at = Some(now);
        match slot_type {
            SlotType::Master => {
                self.ws_tickets
                    .retain(|_, ticket| ticket.account_id != auth.account_id);
            }
            SlotType::Recovery => {
                let recovery_sessions: HashSet<[u8; 16]> = self
                    .sessions
                    .values()
                    .filter(|session| {
                        session.account_id == auth.account_id
                            && session.slot_type == SlotType::Recovery
                    })
                    .map(|session| session.id)
                    .collect();
                self.remove_ws_tickets_for_sessions(&recovery_sessions);
            }
        }
        self.queue_ws_close_sessions(
            revoked_sessions,
            WsCloseReason::CredentialGenerationChanged,
        );
        Ok(response)
    }

    pub fn rotate_status(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; 16],
    ) -> Result<RotateFinishResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({
                "slot_type": slot_name(slot_type),
                "rotation_id": hex(&rotation_id),
            }),
        );
        let result = self.rotate_status_inner(access_token, slot_type, rotation_id);
        self.log_result("credential_rotate_status", fields, result)
    }

    fn rotate_status_inner(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; 16],
    ) -> Result<RotateFinishResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let rotation = self
            .credential_rotations
            .get(&rotation_id)
            .ok_or(ServerError::OperationNotFound)?;
        if rotation.account_id != auth.account_id
            || rotation.vault_id != auth.vault_id
            || rotation.slot_type != slot_type
        {
            return Err(ServerError::OperationNotFound);
        }
        match rotation.state {
            RotationState::Active => rotation
                .result
                .clone()
                .ok_or_else(|| ServerError::Io("missing rotation result".into())),
            RotationState::Staged | RotationState::Aborted => {
                Err(ServerError::OperationStateConflict)
            }
        }
    }

    pub fn list_devices(&self, access_token: &str) -> Result<DevicesResponse, ServerError> {
        let fields = self.session_log_fields(access_token);
        let result = self.list_devices_inner(access_token);
        self.log_result("devices_list", fields, result)
    }

    fn list_devices_inner(&self, access_token: &str) -> Result<DevicesResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let now = unix_now();
        let account = self
            .accounts
            .get(&auth.account_id)
            .ok_or(ServerError::InvalidAccessToken)?;
        let mut devices: Vec<DeviceSummary> = self
            .sessions
            .values()
            .filter(|session| {
                session.account_id == auth.account_id
                    && session.revoked_at.is_none()
                    && session.expires_at > now
                    && session.session_epoch == account.session_epoch
                    && account
                        .credentials
                        .get(&session.slot_type.as_u8())
                        .is_some_and(|credential| {
                            credential.credential_generation == session.credential_generation
                        })
            })
            .map(|session| DeviceSummary {
                session_id: session.id,
                device_id: session.device_id.clone(),
                device_name: session.device_name.clone(),
                slot_type: session.slot_type,
                current: session.id == auth.session_id,
                created_at: session.created_at,
                last_refreshed_at: session.last_refreshed_at,
                expires_at: session.expires_at,
            })
            .collect();
        devices.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| left.session_id.cmp(&right.session_id))
        });
        devices.truncate(MAX_DEVICE_LIST);
        Ok(DevicesResponse { devices })
    }

    pub fn delete_device(
        &mut self,
        access_token: &str,
        session_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "target_session_id": hex(&session_id) }),
        );
        let result = self.delete_device_inner(access_token, session_id);
        self.log_result("device_delete", fields, result)
    }

    fn delete_device_inner(
        &mut self,
        access_token: &str,
        session_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        {
            let target = self
                .sessions
                .get_mut(&session_id)
                .ok_or(ServerError::SessionNotFound)?;
            if target.account_id != auth.account_id {
                return Err(ServerError::SessionNotFound);
            }
            if target.revoked_at.is_none() {
                target.revoked_at = Some(unix_now());
                target.revoked_reason = Some("device_removed".into());
            }
        }
        self.pending_reauths
            .retain(|_, pending| pending.session_id != session_id);
        self.remove_ws_tickets_for_session(session_id);
        self.queue_ws_close_session(session_id, WsCloseReason::SessionRevoked);
        Ok(EmptyResponse {})
    }
}
