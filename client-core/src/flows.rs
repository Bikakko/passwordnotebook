//! High-level OPAQUE and HTTP flows built on the low-level OPAQUE helpers and
//! [`RemoteClient`].
//!
//! These flows intentionally keep secrets in non-`Clone`, zeroizing wrappers
//! with redacted `Debug` output. Callers receive no partial token/DEK state on
//! error, and rotation requests are prepared once so a lost response can be
//! retried or queried idempotently.

use std::fmt;

use pnb_protocol::ID_LEN;
use pnb_protocol::KEY_LEN;
use pnb_protocol::ProtocolError;
use pnb_protocol::api::{
    LoginFinishRequest, LoginStartRequest, MaintenancePurpose, RegisterFinishRequest,
    RegisterStartRequest, ReauthFinishRequest, ReauthStartRequest, RotateFinishRequest,
    RotateFinishResponse, RotateStartRequest, SetupFinishRequest, SetupMode, SetupStatusResponse,
    VaultState, VaultSummary, decode_id_hex,
};
use pnb_protocol::envelope::EncryptedRecord;
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use zeroize::Zeroizing;

use crate::api::{LoginSession, ReauthResult, RemoteClient, SecretString, SetupFinish};
use crate::error::ClientError;
use crate::vault_keys::VaultKeys;
use crate::{login_finish, login_start, registration_finish, registration_start};

const REDACTED: &str = "<redacted>";

/// Staged dual-credential setup started by [`begin_setup`].
///
/// The OPAQUE registration export keys and the setup bearer token stay inside
/// this value until the setup is finished or the value is dropped. Both are
/// zeroized on drop and never appear in `Debug`.
pub struct StagedSetup {
    setup_id: String,
    setup_token: SecretString,
    master_export_key: Zeroizing<Vec<u8>>,
    recovery_export_key: Zeroizing<Vec<u8>>,
}

impl StagedSetup {
    #[must_use]
    pub fn setup_id(&self) -> &str {
        &self.setup_id
    }

    #[must_use]
    pub fn setup_token_secret(&self) -> &SecretString {
        &self.setup_token
    }

    #[must_use]
    pub fn setup_token(&self) -> &str {
        self.setup_token.expose_secret()
    }

    /// `GET /v1/setup/{operation_id}` using this staged setup's token.
    pub async fn setup_status(
        &self,
        client: &RemoteClient,
    ) -> Result<SetupStatusResponse, ClientError> {
        client
            .setup_status(&self.setup_id, self.setup_token.expose_secret())
            .await
    }

    /// Abandons the setup operation. The token remains usable for a status
    /// query (the server reports `aborted`).
    pub async fn abort(&self, client: &RemoteClient) -> Result<(), ClientError> {
        client
            .setup_abort(&self.setup_id, self.setup_token.expose_secret())
            .await
    }

    /// Wraps the caller's DEK into the initial master and recovery key slots
    /// and activates the vault.
    ///
    /// New recovery codes may be shown to the user only after this method
    /// returns `Ok`; a failed or lost `setup/finish` response must be resolved
    /// through [`Self::setup_status`] first (the server replays the completed
    /// vault for the same setup operation).
    pub async fn finish(
        &self,
        client: &RemoteClient,
        mode: SetupMode,
        vault_id: [u8; ID_LEN],
        dek: &[u8; KEY_LEN],
        initial_manifest: Option<EncryptedRecord>,
    ) -> Result<SetupCompleted, ClientError> {
        match (mode, initial_manifest.is_some()) {
            (SetupMode::Empty, false) => {
                return Err(ClientError::InvalidInput(
                    "empty setup requires an initial encrypted manifest",
                ));
            }
            (SetupMode::Migration, true) => {
                return Err(ClientError::InvalidInput(
                    "migration setup must not include an initial manifest",
                ));
            }
            _ => {}
        }

        let master_slot = KeySlot::seal_dek(
            self.master_export_key.as_slice(),
            vault_id,
            SlotType::Master,
            1,
            1,
            1,
            dek,
        )
        .map_err(ClientError::Protocol)?;
        let recovery_slot = KeySlot::seal_dek(
            self.recovery_export_key.as_slice(),
            vault_id,
            SlotType::Recovery,
            1,
            1,
            1,
            dek,
        )
        .map_err(ClientError::Protocol)?;
        let finish = client
            .setup_finish(
                &self.setup_id,
                self.setup_token.expose_secret(),
                &SetupFinishRequest {
                    mode,
                    vault_id,
                    slots: vec![master_slot, recovery_slot],
                    initial_manifest,
                },
            )
            .await?;
        validate_setup_summary(finish.vault(), mode, vault_id)?;
        Ok(SetupCompleted { finish })
    }
}

impl fmt::Debug for StagedSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedSetup")
            .field("setup_id", &self.setup_id)
            .field("setup_token", &REDACTED)
            .field("master_export_key", &REDACTED)
            .field("recovery_export_key", &REDACTED)
            .finish()
    }
}

/// Result of a successful [`StagedSetup::finish`].
///
/// `maintenance_token` is only present for migration setups. The wrapper is
/// not `Clone` and redacts the token from `Debug`.
pub struct SetupCompleted {
    finish: SetupFinish,
}

impl SetupCompleted {
    #[must_use]
    pub fn vault(&self) -> &VaultSummary {
        self.finish.vault()
    }

    #[must_use]
    pub fn vault_summary(&self) -> &VaultSummary {
        self.finish.vault()
    }

    #[must_use]
    pub fn maintenance_token(&self) -> Option<&str> {
        self.finish.maintenance_token()
    }

    #[must_use]
    pub fn maintenance_token_secret(&self) -> Option<&SecretString> {
        self.finish.maintenance_token_secret()
    }

    #[must_use]
    pub fn maintenance_expires_at(&self) -> Option<u64> {
        self.finish.maintenance_expires_at()
    }

    #[must_use]
    pub fn into_setup_finish(self) -> SetupFinish {
        self.finish
    }
}

impl fmt::Debug for SetupCompleted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupCompleted")
            .field("vault", self.finish.vault())
            .field(
                "maintenance_token",
                &self.finish.maintenance_token().map(|_| REDACTED),
            )
            .field("maintenance_expires_at", &self.finish.maintenance_expires_at())
            .finish()
    }
}

/// Performs both OPAQUE registrations for a new vault setup.
///
/// The first `register/start` is anonymous and returns the setup identifier
/// and bearer token. The recovery credential is registered under the same
/// setup operation using that token. Export keys remain available for
/// [`StagedSetup::finish`], which wraps the caller-provided DEK.
pub async fn begin_setup(
    client: &RemoteClient,
    username: &str,
    master_password: &[u8],
    recovery_code: &[u8],
) -> Result<StagedSetup, ClientError> {
    let (master_pending, master_request) =
        registration_start(master_password).map_err(ClientError::Protocol)?;
    let master_started = client
        .register_start(
            &RegisterStartRequest {
                username: username.to_owned(),
                slot_type: SlotType::Master,
                request: master_request,
                setup_id: None,
            },
            None,
        )
        .await?;
    let (setup_id, setup_token, master_start_message) = master_started.into_parts();
    let setup_token = setup_token
        .ok_or(ClientError::InvalidResponse("setup response is missing a setup token"))?;

    let staged = async {
        validate_setup_id(&setup_id)?;
        let master_finished =
            registration_finish(master_pending, master_password, &master_start_message)
                .map_err(ClientError::Protocol)?;
        client
            .register_finish(
                &RegisterFinishRequest {
                    setup_id: setup_id.clone(),
                    slot_type: SlotType::Master,
                    upload: master_finished.upload,
                },
                setup_token.expose_secret(),
            )
            .await?;

        let (recovery_pending, recovery_request) =
            registration_start(recovery_code).map_err(ClientError::Protocol)?;
        let recovery_started = client
            .register_start(
                &RegisterStartRequest {
                    username: username.to_owned(),
                    slot_type: SlotType::Recovery,
                    request: recovery_request,
                    setup_id: Some(setup_id.clone()),
                },
                Some(setup_token.expose_secret()),
            )
            .await?;
        let (recovery_setup_id, recovery_token, recovery_start_message) =
            recovery_started.into_parts();
        if recovery_setup_id != setup_id {
            return Err(ClientError::InvalidResponse(
                "setup identifier changed during recovery registration",
            ));
        }
        if recovery_token.is_some() {
            return Err(ClientError::InvalidResponse(
                "setup token must not be reissued during recovery registration",
            ));
        }
        let recovery_finished =
            registration_finish(recovery_pending, recovery_code, &recovery_start_message)
                .map_err(ClientError::Protocol)?;
        client
            .register_finish(
                &RegisterFinishRequest {
                    setup_id: setup_id.clone(),
                    slot_type: SlotType::Recovery,
                    upload: recovery_finished.upload,
                },
                setup_token.expose_secret(),
            )
            .await?;

        Ok::<_, ClientError>((master_finished.export_key, recovery_finished.export_key))
    }
    .await;

    match staged {
        Ok((master_export_key, recovery_export_key)) => Ok(StagedSetup {
            setup_id,
            setup_token,
            master_export_key,
            recovery_export_key,
        }),
        Err(error) => {
            // Best-effort cleanup so a failed multi-step setup does not leave
            // an orphaned staging operation. The original error wins.
            let _ = client
                .setup_abort(&setup_id, setup_token.expose_secret())
                .await;
            Err(error)
        }
    }
}

/// Authenticates the account with OPAQUE and returns the login session plus
/// the export key needed to unwrap the vault key slots later.
///
/// Unlike [`login_and_unlock`], this does not fetch key slots or derive the
/// DEK; the online UI uses it as stage one before the device-local vault
/// unlock. Callers must keep `export_key` zeroized and never log it.
pub async fn login_account(
    client: &RemoteClient,
    username: &str,
    slot_type: SlotType,
    secret: &[u8],
    device_id: &str,
    device_name: &str,
) -> Result<AccountLogin, ClientError> {
    let (pending, request) = login_start(secret).map_err(ClientError::Protocol)?;
    let started = client
        .login_start(&LoginStartRequest {
            username: username.to_owned(),
            slot_type,
            request,
        })
        .await?;
    let crate::LoginFinished {
        finalization,
        export_key,
    } = login_finish(pending, secret, &started.message).map_err(ClientError::Protocol)?;
    let session = client
        .login_finish(&LoginFinishRequest {
            login_id: started.login_id,
            finalization,
            device_id: Some(device_id.to_owned()),
            device_name: Some(device_name.to_owned()),
        })
        .await?;
    Ok(AccountLogin {
        session,
        export_key,
    })
}

/// Stage-one account authentication result. `Debug` never prints the export
/// key; `export_key` is zeroized on drop.
pub struct AccountLogin {
    session: LoginSession,
    export_key: Zeroizing<Vec<u8>>,
}

impl AccountLogin {
    #[must_use]
    pub fn session(&self) -> &LoginSession {
        &self.session
    }

    #[must_use]
    pub fn export_key(&self) -> &[u8] {
        self.export_key.as_slice()
    }

    #[must_use]
    pub fn into_parts(self) -> (LoginSession, Zeroizing<Vec<u8>>) {
        (self.session, self.export_key)
    }
}

impl fmt::Debug for AccountLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountLogin")
            .field("session", &self.session)
            .field("export_key", &REDACTED)
            .finish()
    }
}

/// Logs in with OPAQUE and immediately unlocks the vault key material.
///
/// If any step after a successful `login/finish` fails, the fresh access token
/// is used for a best-effort `logout` (errors ignored), the session secrets
/// are dropped, and no partial session or DEK is returned.
pub async fn login_and_unlock(
    client: &RemoteClient,
    username: &str,
    slot_type: SlotType,
    secret: &[u8],
    device_id: &str,
    device_name: &str,
) -> Result<UnlockedLogin, ClientError> {
    let (pending, request) = login_start(secret).map_err(ClientError::Protocol)?;
    let started = client
        .login_start(&LoginStartRequest {
            username: username.to_owned(),
            slot_type,
            request,
        })
        .await?;
    let crate::LoginFinished {
        finalization,
        export_key,
    } = login_finish(pending, secret, &started.message).map_err(ClientError::Protocol)?;
    let session = client
        .login_finish(&LoginFinishRequest {
            login_id: started.login_id,
            finalization,
            device_id: Some(device_id.to_owned()),
            device_name: Some(device_name.to_owned()),
        })
        .await?;

    let unlock_result = async {
        let summary = client.get_current_vault(session.access_token()).await?;
        let key_slots = client
            .get_key_slots(session.access_token(), summary.vault_id)
            .await?;
        VaultKeys::unlock(&summary, &key_slots, slot_type, &export_key)
    }
    .await;
    drop(export_key);

    match unlock_result {
        Ok(keys) => Ok(UnlockedLogin { session, keys }),
        Err(error) => {
            let _ = client.logout(session.access_token()).await;
            drop(session);
            Err(error)
        }
    }
}

/// Login session plus the verified vault keys for later session management.
pub struct UnlockedLogin {
    session: LoginSession,
    keys: VaultKeys,
}

impl UnlockedLogin {
    #[must_use]
    pub fn session(&self) -> &LoginSession {
        &self.session
    }

    #[must_use]
    pub fn keys(&self) -> &VaultKeys {
        &self.keys
    }

    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.keys.vault_id()
    }

    #[must_use]
    pub fn into_parts(self) -> (LoginSession, VaultKeys) {
        (self.session, self.keys)
    }
}

impl fmt::Debug for UnlockedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedLogin")
            .field("session", &self.session)
            .field("keys", &self.keys)
            .finish()
    }
}

/// Re-authenticates with OPAQUE and obtains a short-lived maintenance token
/// for the given purpose.
pub async fn reauth_with_secret(
    client: &RemoteClient,
    access_token: &str,
    slot_type: SlotType,
    purpose: MaintenancePurpose,
    secret: &[u8],
) -> Result<ReauthResult, ClientError> {
    let (pending, request) = login_start(secret).map_err(ClientError::Protocol)?;
    let started = client
        .reauth_start(
            access_token,
            &ReauthStartRequest {
                slot_type,
                request,
                purpose,
            },
        )
        .await?;
    let crate::LoginFinished {
        finalization,
        export_key,
    } = login_finish(pending, secret, &started.message).map_err(ClientError::Protocol)?;
    drop(export_key);
    client
        .reauth_finish(
            access_token,
            &ReauthFinishRequest {
                login_id: started.login_id,
                finalization,
            },
        )
        .await
}

/// Starts an OPAQUE credential rotation for the target slot and records the
/// exact expected slot generation from the caller's already-unlocked keys.
///
/// The target slot does not have to be the slot that unlocked the keys: a
/// vault unlocked with the master credential may rotate the recovery slot and
/// vice versa. The server still requires a credential-rotation maintenance
/// token for the account, and the target slot's own expectation must be
/// non-zero and still current when the finish request is prepared.
pub async fn begin_rotation(
    client: &RemoteClient,
    access_token: &str,
    maintenance_token: &str,
    keys: &VaultKeys,
    slot_type: SlotType,
    new_secret: &[u8],
) -> Result<PendingRotation, ClientError> {
    let expected = keys.expectation_for_slot(slot_type);
    if expected.credential_generation == 0
        || expected.slot_generation == 0
        || expected.key_version == 0
        || keys.password_generation() == 0
        || keys.recovery_generation() == 0
    {
        return Err(invalid_key_slot());
    }

    let (pending, request) = registration_start(new_secret).map_err(ClientError::Protocol)?;
    let started = client
        .rotate_start(
            access_token,
            maintenance_token,
            slot_type,
            &RotateStartRequest { request },
        )
        .await?;
    Ok(PendingRotation {
        rotation_id: started.rotation_id,
        slot_type,
        message: started.message,
        expected,
        password_generation: keys.password_generation(),
        recovery_generation: keys.recovery_generation(),
        pending,
    })
}

/// Staged rotation after `rotate/start`, before the new OPAQUE registration is
/// finished and the new key slot is built.
pub struct PendingRotation {
    rotation_id: [u8; ID_LEN],
    slot_type: SlotType,
    message: Vec<u8>,
    expected: KeySlotExpectation,
    password_generation: u64,
    recovery_generation: u64,
    pending: crate::RegistrationPending,
}

impl PendingRotation {
    #[must_use]
    pub fn rotation_id(&self) -> [u8; ID_LEN] {
        self.rotation_id
    }

    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        self.slot_type
    }

    #[must_use]
    pub fn expected_key_slot(&self) -> KeySlotExpectation {
        self.expected
    }

    #[must_use]
    pub fn expected_credential_generation(&self) -> u64 {
        self.expected.credential_generation
    }

    #[must_use]
    pub fn expected_slot_generation(&self) -> u64 {
        self.expected.slot_generation
    }

    #[must_use]
    pub fn expected_key_version(&self) -> u64 {
        self.expected.key_version
    }

    /// Consumes the OPAQUE pending state and returns one immutable finish
    /// request that can be replayed with [`PreparedRotation::submit`].
    ///
    /// The new export key and the copied DEK are zeroized after sealing the new
    /// slot; `new_secret` itself is not retained.
    pub fn prepare_finish(
        self,
        keys: &VaultKeys,
        new_secret: &[u8],
    ) -> Result<PreparedRotation, ClientError> {
        if keys.vault_id() != self.expected.vault_id
            || keys.key_version() != self.expected.key_version
            || keys.expectation_for_slot(self.slot_type) != self.expected
            || keys.password_generation() != self.password_generation
            || keys.recovery_generation() != self.recovery_generation
        {
            return Err(invalid_key_slot());
        }
        let new_credential_generation = self
            .expected
            .credential_generation
            .checked_add(1)
            .ok_or_else(invalid_key_slot)?;
        let new_slot_generation = self
            .expected
            .slot_generation
            .checked_add(1)
            .ok_or_else(invalid_key_slot)?;

        let crate::RegistrationFinished { upload, export_key } =
            registration_finish(self.pending, new_secret, &self.message)
                .map_err(ClientError::Protocol)?;
        let dek = keys.copy_dek();
        let slot = KeySlot::seal_dek(
            export_key.as_slice(),
            self.expected.vault_id,
            self.slot_type,
            new_credential_generation,
            self.expected.key_version,
            new_slot_generation,
            &dek,
        )
        .map_err(ClientError::Protocol)?;
        drop(export_key);
        drop(dek);

        Ok(PreparedRotation {
            request: RotateFinishRequest {
                rotation_id: self.rotation_id,
                upload,
                slot,
                expected_credential_generation: self.expected.credential_generation,
                expected_slot_generation: self.expected.slot_generation,
                expected_key_version: self.expected.key_version,
            },
            previous_password_generation: self.password_generation,
            previous_recovery_generation: self.recovery_generation,
        })
    }
}

impl fmt::Debug for PendingRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRotation")
            .field("rotation_id", &self.rotation_id)
            .field("slot_type", &self.slot_type)
            .field("expected_credential_generation", &self.expected.credential_generation)
            .field("expected_slot_generation", &self.expected.slot_generation)
            .field("expected_key_version", &self.expected.key_version)
            .field("message", &REDACTED)
            .field("opaque_pending", &REDACTED)
            .finish()
    }
}

/// Fully prepared, immutable `rotate/finish` request.
///
/// The request contains only the OPAQUE registration upload and the sealed
/// new key slot; the plaintext new credential is not retained. `Debug` shows
/// only identifiers and expected generations.
pub struct PreparedRotation {
    request: RotateFinishRequest,
    previous_password_generation: u64,
    previous_recovery_generation: u64,
}

impl PreparedRotation {
    #[must_use]
    pub fn rotation_id(&self) -> [u8; ID_LEN] {
        self.request.rotation_id
    }

    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        self.request.slot.slot_type
    }

    #[must_use]
    pub fn prepared_slot(&self) -> &KeySlot {
        &self.request.slot
    }

    #[must_use]
    pub fn request(&self) -> &RotateFinishRequest {
        &self.request
    }

    #[must_use]
    pub fn expected_credential_generation(&self) -> u64 {
        self.request.expected_credential_generation
    }

    #[must_use]
    pub fn expected_slot_generation(&self) -> u64 {
        self.request.expected_slot_generation
    }

    #[must_use]
    pub fn expected_key_version(&self) -> u64 {
        self.request.expected_key_version
    }

    /// Submits `rotate/finish` (never automatically retried by the transport).
    /// The identical request can be submitted again after a lost response.
    pub async fn submit(
        &self,
        client: &RemoteClient,
        access_token: &str,
        maintenance_token: &str,
    ) -> Result<RotationCompleted, ClientError> {
        let response = client
            .rotate_finish(
                access_token,
                maintenance_token,
                self.slot_type(),
                &self.request,
            )
            .await?;
        self.validate_response(response)
    }

    /// Queries `GET .../rotate/{rotation_id}` and validates the idempotently
    /// replayed response exactly like [`Self::submit`].
    ///
    /// After a master rotation the old access token is revoked; the caller
    /// must log in again with the new master password before querying. A
    /// recovery rotation leaves the master session usable.
    pub async fn query_status(
        &self,
        client: &RemoteClient,
        access_token: &str,
    ) -> Result<RotationCompleted, ClientError> {
        let response = client
            .rotate_status(access_token, self.slot_type(), self.rotation_id())
            .await?;
        self.validate_response(response)
    }

    fn validate_response(
        &self,
        response: RotateFinishResponse,
    ) -> Result<RotationCompleted, ClientError> {
        if response.rotation_id != self.request.rotation_id {
            return Err(ClientError::InvalidResponse(
                "rotation response identifier mismatch",
            ));
        }
        if response.slot_type != self.slot_type() {
            return Err(ClientError::InvalidResponse(
                "rotation response slot type mismatch",
            ));
        }
        response.slot.validate().map_err(ClientError::Protocol)?;
        if response.slot != self.request.slot {
            return Err(invalid_key_slot());
        }

        let prepared = &self.request.slot;
        let expected_new_credential = self
            .request
            .expected_credential_generation
            .checked_add(1)
            .ok_or_else(invalid_key_slot)?;
        let expected_new_slot = self
            .request
            .expected_slot_generation
            .checked_add(1)
            .ok_or_else(invalid_key_slot)?;
        if prepared.vault_id != response.vault.vault_id
            || prepared.slot_type != response.slot_type
            || prepared.credential_generation != expected_new_credential
            || prepared.slot_generation != expected_new_slot
            || prepared.key_version != self.request.expected_key_version
        {
            return Err(invalid_key_slot());
        }
        if response.vault.state != VaultState::Active
            || response.vault.key_version != self.request.expected_key_version
        {
            return Err(ClientError::InvalidResponse(
                "rotated vault metadata mismatch",
            ));
        }
        let (password_generation, recovery_generation) = match self.slot_type() {
            SlotType::Master => (expected_new_credential, self.previous_recovery_generation),
            SlotType::Recovery => (self.previous_password_generation, expected_new_credential),
        };
        let rotated_generation_matches = match self.slot_type() {
            SlotType::Master => response.vault.password_generation == password_generation,
            SlotType::Recovery => response.vault.recovery_generation == recovery_generation,
        };
        // A concurrent rotation of the other credential may legitimately
        // advance its generation; only a regression below the snapshot taken
        // when this rotation started is rejected.
        let other_generation_is_not_rolled_back = match self.slot_type() {
            SlotType::Master => {
                response.vault.recovery_generation >= self.previous_recovery_generation
            }
            SlotType::Recovery => {
                response.vault.password_generation >= self.previous_password_generation
            }
        };
        if !rotated_generation_matches || !other_generation_is_not_rolled_back {
            return Err(ClientError::InvalidResponse(
                "rotated vault generations mismatch",
            ));
        }

        Ok(RotationCompleted {
            vault: response.vault,
            slot: response.slot,
            slot_type: response.slot_type,
            rotation_id: response.rotation_id,
        })
    }
}

impl fmt::Debug for PreparedRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedRotation")
            .field("rotation_id", &self.rotation_id())
            .field("slot_type", &self.slot_type())
            .field(
                "expected_credential_generation",
                &self.request.expected_credential_generation,
            )
            .field(
                "expected_slot_generation",
                &self.request.expected_slot_generation,
            )
            .field(
                "expected_key_version",
                &self.request.expected_key_version,
            )
            .field("request", &REDACTED)
            .finish()
    }
}

/// Validated result of an activated credential rotation.
pub struct RotationCompleted {
    vault: VaultSummary,
    slot: KeySlot,
    slot_type: SlotType,
    rotation_id: [u8; ID_LEN],
}

impl RotationCompleted {
    #[must_use]
    pub fn vault(&self) -> &VaultSummary {
        &self.vault
    }

    #[must_use]
    pub fn vault_summary(&self) -> &VaultSummary {
        &self.vault
    }

    #[must_use]
    pub fn slot(&self) -> &KeySlot {
        &self.slot
    }

    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        self.slot_type
    }

    #[must_use]
    pub fn rotation_id(&self) -> [u8; ID_LEN] {
        self.rotation_id
    }

    #[must_use]
    pub fn into_parts(self) -> (VaultSummary, KeySlot) {
        (self.vault, self.slot)
    }
}

impl fmt::Debug for RotationCompleted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotationCompleted")
            .field("rotation_id", &self.rotation_id)
            .field("slot_type", &self.slot_type)
            .field("vault", &self.vault)
            .field("slot", &REDACTED)
            .finish()
    }
}

fn validate_setup_id(setup_id: &str) -> Result<(), ClientError> {
    decode_id_hex(setup_id)
        .map(|_| ())
        .map_err(|_| ClientError::InvalidResponse("setup response contains an invalid identifier"))
}

pub(crate) fn validate_setup_summary(
    summary: &VaultSummary,
    mode: SetupMode,
    vault_id: [u8; ID_LEN],
) -> Result<(), ClientError> {
    if summary.vault_id != vault_id {
        return Err(ClientError::InvalidResponse(
            "setup response vault identifier mismatch",
        ));
    }
    if summary.key_version != 1
        || summary.password_generation != 1
        || summary.recovery_generation != 1
    {
        return Err(ClientError::InvalidResponse(
            "setup response key version or generations mismatch",
        ));
    }
    let expected_state = match mode {
        SetupMode::Empty => summary.state == VaultState::Active,
        SetupMode::Migration => {
            matches!(
                summary.state,
                VaultState::Provisioning | VaultState::Migrating
            )
        }
    };
    if !expected_state {
        return Err(ClientError::InvalidResponse(
            "setup response has an unexpected vault state",
        ));
    }
    let expected_revision = match mode {
        SetupMode::Empty => 1,
        SetupMode::Migration => 0,
    };
    if summary.current_revision != expected_revision {
        return Err(ClientError::InvalidResponse(
            "setup response has an unexpected initial revision",
        ));
    }
    Ok(())
}

fn invalid_key_slot() -> ClientError {
    ClientError::Protocol(ProtocolError::InvalidKeySlot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(state: VaultState, current_revision: u64) -> VaultSummary {
        VaultSummary {
            vault_id: [0x31; ID_LEN],
            state,
            current_revision,
            min_retained_revision: 0,
            restore_epoch: [0x41; ID_LEN],
            key_version: 1,
            password_generation: 1,
            recovery_generation: 1,
        }
    }

    #[test]
    fn setup_summary_requires_the_initial_revision_for_each_mode() {
        let vault_id = [0x31; ID_LEN];

        assert!(
            validate_setup_summary(&summary(VaultState::Active, 1), SetupMode::Empty, vault_id)
                .is_ok()
        );
        let empty_later_revision = validate_setup_summary(
            &summary(VaultState::Active, 2),
            SetupMode::Empty,
            vault_id,
        )
        .expect_err("empty setup requires revision 1");
        assert!(matches!(empty_later_revision, ClientError::InvalidResponse(_)));

        for state in [VaultState::Provisioning, VaultState::Migrating] {
            assert!(
                validate_setup_summary(&summary(state, 0), SetupMode::Migration, vault_id).is_ok()
            );
            let migration_advanced = validate_setup_summary(
                &summary(state, 1),
                SetupMode::Migration,
                vault_id,
            )
            .expect_err("migration setup requires revision 0");
            assert!(matches!(
                migration_advanced,
                ClientError::InvalidResponse(_)
            ));
        }

        let wrong_state =
            validate_setup_summary(&summary(VaultState::Provisioning, 1), SetupMode::Empty, vault_id)
                .expect_err("empty setup must be active");
        assert!(matches!(wrong_state, ClientError::InvalidResponse(_)));
        let wrong_vault = validate_setup_summary(
            &summary(VaultState::Active, 1),
            SetupMode::Empty,
            [0x32; ID_LEN],
        )
        .expect_err("setup vault identifier must match");
        assert!(matches!(wrong_vault, ClientError::InvalidResponse(_)));
    }

    #[test]
    fn setup_summary_requires_generation_one_metadata() {
        let vault_id = [0x31; ID_LEN];
        for mutate in [
            (|summary: &mut VaultSummary| summary.key_version = 2)
                as fn(&mut VaultSummary),
            |summary: &mut VaultSummary| summary.password_generation = 2,
            |summary: &mut VaultSummary| summary.recovery_generation = 2,
        ] {
            let mut candidate = summary(VaultState::Active, 1);
            mutate(&mut candidate);
            let error = validate_setup_summary(&candidate, SetupMode::Empty, vault_id)
                .expect_err("non-initial generations must be rejected");
            assert!(matches!(error, ClientError::InvalidResponse(_)));
        }
    }
}
