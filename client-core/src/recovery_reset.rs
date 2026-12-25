//! Recovery-code reset: rotate the account master password and return the
//! unchanged DEK so the caller can re-seal the device-local vault key.

use std::fmt;

use pnb_protocol::ID_LEN;
use pnb_protocol::KEY_LEN;
use pnb_protocol::api::MaintenancePurpose;
use pnb_protocol::keyslot::SlotType;
use zeroize::Zeroizing;

use crate::api::{RemoteClient, SecretString};
use crate::error::ClientError;
use crate::flows;

const REDACTED: &str = "<redacted>";

/// Result of a recovery-code reset. The DEK is zeroized on drop and hidden
/// from Debug output.
pub struct RecoveryResetOutcome {
    vault_id: [u8; ID_LEN],
    key_version: u64,
    password_generation: u64,
    recovery_generation: u64,
    master_credential_generation: u64,
    master_slot_generation: u64,
    dek: Zeroizing<[u8; KEY_LEN]>,
}

impl RecoveryResetOutcome {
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
    pub fn master_credential_generation(&self) -> u64 {
        self.master_credential_generation
    }

    #[must_use]
    pub fn master_slot_generation(&self) -> u64 {
        self.master_slot_generation
    }

    #[must_use]
    pub fn copy_dek(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.dek)
    }
}

impl fmt::Debug for RecoveryResetOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryResetOutcome")
            .field("vault_id", &self.vault_id)
            .field("key_version", &self.key_version)
            .field("password_generation", &self.password_generation)
            .field("recovery_generation", &self.recovery_generation)
            .field(
                "master_credential_generation",
                &self.master_credential_generation,
            )
            .field("master_slot_generation", &self.master_slot_generation)
            .field("dek", &REDACTED)
            .finish()
    }
}

/// Authenticates with the recovery credential, rotates the master credential
/// to `new_master_secret` and returns the unchanged DEK plus the new master
/// slot metadata. The temporary recovery session is logged out best-effort.
pub async fn reset_account_password_with_recovery(
    client: &RemoteClient,
    username: &str,
    recovery_secret: &[u8],
    new_master_secret: &[u8],
    device_id: &str,
    device_name: &str,
) -> Result<RecoveryResetOutcome, ClientError> {
    if recovery_secret.is_empty() || new_master_secret.is_empty() {
        return Err(ClientError::InvalidInput(
            "recovery code and new master password must not be empty",
        ));
    }
    let unlocked = flows::login_and_unlock(
        client,
        username,
        SlotType::Recovery,
        recovery_secret,
        device_id,
        device_name,
    )
    .await?;
    let access = SecretString::new(unlocked.session().access_token().to_owned());
    let result = async {
        let reauth = flows::reauth_with_secret(
            client,
            access.expose_secret(),
            SlotType::Recovery,
            MaintenancePurpose::CredentialRotation,
            recovery_secret,
        )
        .await?;
        let pending = flows::begin_rotation(
            client,
            access.expose_secret(),
            reauth.maintenance_token(),
            unlocked.keys(),
            SlotType::Master,
            new_master_secret,
        )
        .await?;
        let prepared = pending.prepare_finish(unlocked.keys(), new_master_secret)?;
        prepared
            .submit(client, access.expose_secret(), reauth.maintenance_token())
            .await
    }
    .await;
    let _ = client.logout(access.expose_secret()).await;
    let completed = result?;
    let dek = unlocked.keys().copy_dek();
    let outcome = RecoveryResetOutcome {
        vault_id: completed.vault().vault_id,
        key_version: completed.vault().key_version,
        password_generation: completed.vault().password_generation,
        recovery_generation: completed.vault().recovery_generation,
        master_credential_generation: completed.slot().credential_generation,
        master_slot_generation: completed.slot().slot_generation,
        dek,
    };
    Ok(outcome)
}

