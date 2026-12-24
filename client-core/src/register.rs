//! Creates an empty online vault through the existing OPAQUE setup flow.
//!
//! The helper keeps the finish/retry ambiguity local: a lost `setup/finish`
//! response must be reconciled with `GET /v1/setup/{id}` before reporting a
//! result. It never returns a recovery code, password, export key or DEK.

use std::fmt;

use pnb_protocol::api::{SetupMode, SetupState, VaultState};
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::{ID_LEN, KEY_LEN, random_array};
use zeroize::Zeroizing;

use crate::api::RemoteClient;
use crate::error::{ClientError, codes};
use crate::flows::{StagedSetup, begin_setup, validate_setup_summary};
use crate::record_codec::{ManifestPayload, SharedSettings};

const MAX_FINISH_ATTEMPTS: usize = 3;

/// Whether a registration failure leaves the account possibly created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationOutcome {
    /// The server explicitly rejected the setup, or it was aborted before
    /// activation. No account exists for this setup operation.
    NotCreated,
    /// The final server state could not be confirmed. The account may already
    /// exist; the caller must tell the user to try logging in rather than
    /// blindly retrying registration.
    Unknown,
}

/// Result of a successful empty-vault registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisteredAccount {
    vault_id: [u8; ID_LEN],
}

impl RegisteredAccount {
    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.vault_id
    }
}

/// Registration failure with an explicit outcome classification.
#[derive(Debug)]
pub struct RegisterNewAccountError {
    error: ClientError,
    outcome: RegistrationOutcome,
}

impl RegisterNewAccountError {
    fn not_created(error: ClientError) -> Self {
        Self {
            error,
            outcome: RegistrationOutcome::NotCreated,
        }
    }

    fn unknown(error: ClientError) -> Self {
        Self {
            error,
            outcome: RegistrationOutcome::Unknown,
        }
    }

    #[must_use]
    pub fn error(&self) -> &ClientError {
        &self.error
    }

    #[must_use]
    pub fn outcome(&self) -> RegistrationOutcome {
        self.outcome
    }
}

impl fmt::Display for RegisterNewAccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for RegisterNewAccountError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Registers a new account and activates an empty vault with the initial
/// Manifest.
///
/// `recovery_code` is the caller's normalized credential bytes (the UI keeps
/// the grouped display form separately and shows it only after success).
pub async fn register_new_account(
    client: &RemoteClient,
    username: &str,
    master_password: &[u8],
    recovery_code: &[u8],
) -> Result<RegisteredAccount, RegisterNewAccountError> {
    let username = validate_username(username).map_err(RegisterNewAccountError::not_created)?;
    if master_password.is_empty() {
        return Err(RegisterNewAccountError::not_created(
            ClientError::InvalidInput("master password must not be empty"),
        ));
    }
    if recovery_code.is_empty() {
        return Err(RegisterNewAccountError::not_created(
            ClientError::InvalidInput("recovery code must not be empty"),
        ));
    }

    let vault_id = random_array::<ID_LEN>().map_err(|error| {
        RegisterNewAccountError::not_created(ClientError::Protocol(error))
    })?;
    let dek = Zeroizing::new(random_array::<KEY_LEN>().map_err(|error| {
        RegisterNewAccountError::not_created(ClientError::Protocol(error))
    })?);
    let manifest = build_initial_manifest(vault_id, &dek)
        .map_err(RegisterNewAccountError::not_created)?;

    let staged = begin_setup(client, username, master_password, recovery_code)
        .await
        .map_err(RegisterNewAccountError::not_created)?;

    finish_staged_setup(client, &staged, vault_id, &dek, &manifest)
        .await
        .map(|()| RegisteredAccount { vault_id })
}

fn validate_username(username: &str) -> Result<&str, ClientError> {
    let trimmed = username.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(ClientError::InvalidInput("invalid username"));
    }
    Ok(trimmed)
}

fn build_initial_manifest(
    vault_id: [u8; ID_LEN],
    dek: &[u8; KEY_LEN],
) -> Result<EncryptedRecord, ClientError> {
    let payload = ManifestPayload::new(vec![], vec![], SharedSettings::default())?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|_| ClientError::InvalidInput("failed to serialize initial manifest"))?,
    );
    let mutation_id = random_array::<ID_LEN>().map_err(ClientError::Protocol)?;
    EncryptedRecord::seal(
        dek,
        RecordMeta {
            vault_id,
            record_id: MANIFEST_RECORD_ID,
            record_kind: RecordKind::Manifest,
            operation: Operation::ManifestUpdate,
            mutation_id,
            key_version: 1,
            record_version: 1,
        },
        &plaintext,
    )
    .map_err(ClientError::Protocol)
}

async fn finish_staged_setup(
    client: &RemoteClient,
    staged: &StagedSetup,
    vault_id: [u8; ID_LEN],
    dek: &[u8; KEY_LEN],
    manifest: &EncryptedRecord,
) -> Result<(), RegisterNewAccountError> {
    let mut attempts = 0usize;

    loop {
        attempts += 1;
        let error = match staged
            .finish(client, SetupMode::Empty, vault_id, dek, Some(manifest.clone()))
            .await
        {
            Ok(completed) => {
                if completed.vault().vault_id != vault_id {
                    return Err(RegisterNewAccountError::unknown(
                        ClientError::InvalidResponse(
                            "setup response vault identifier mismatch",
                        ),
                    ));
                }
                return Ok(());
            }
            Err(error) => {
                if is_local_validation_error(&error) {
                    return Err(RegisterNewAccountError::not_created(error));
                }
                error
            }
        };

        // A lost response or an ambiguous error may still have committed the
        // setup. Query the setup operation before deciding whether to retry or
        // abort.
        match staged.setup_status(client).await {
            Ok(status) if status.state == SetupState::Completed => {
                return validate_completed_status(status.vault.as_ref(), vault_id);
            }
            Ok(status) if status.state == SetupState::Aborted => {
                return Err(RegisterNewAccountError::not_created(error));
            }
            Ok(_) => {
                // Still provisioning: no account exists yet for this setup.
                if error.is_retryable() && attempts < MAX_FINISH_ATTEMPTS {
                    continue;
                }
                return abort_unfinished_setup(client, staged, vault_id, error).await;
            }
            Err(_status_error) => {
                // The status query failed. If finish itself was a definite
                // server rejection (other than an already-completed race), no
                // account can exist; otherwise the outcome is unknown.
                if is_definite_finish_rejection(&error) {
                    return Err(RegisterNewAccountError::not_created(error));
                }
                return Err(RegisterNewAccountError::unknown(error));
            }
        }
    }
}

fn validate_completed_status(
    summary: Option<&pnb_protocol::api::VaultSummary>,
    vault_id: [u8; ID_LEN],
) -> Result<(), RegisterNewAccountError> {
    let summary = summary.ok_or_else(|| {
        RegisterNewAccountError::unknown(ClientError::InvalidResponse(
            "completed setup status is missing the vault summary",
        ))
    })?;
    validate_setup_summary(summary, SetupMode::Empty, vault_id)
        .map_err(RegisterNewAccountError::unknown)?;
    if summary.state != VaultState::Active {
        return Err(RegisterNewAccountError::unknown(
            ClientError::InvalidResponse("setup vault is not active"),
        ));
    }
    Ok(())
}

async fn abort_unfinished_setup(
    client: &RemoteClient,
    staged: &StagedSetup,
    vault_id: [u8; ID_LEN],
    error: ClientError,
) -> Result<(), RegisterNewAccountError> {
    match staged.abort(client).await {
        Ok(()) => Err(RegisterNewAccountError::not_created(error)),
        Err(abort_error) => {
            if is_api_code(&abort_error, codes::SETUP_ALREADY_COMPLETED) {
                // A concurrent finish won the race; verify the committed
                // result before reporting success.
                match staged.setup_status(client).await {
                    Ok(status) if status.state == SetupState::Completed => {
                        validate_completed_status(status.vault.as_ref(), vault_id)
                    }
                    _ => Err(RegisterNewAccountError::unknown(error)),
                }
            } else {
                // The last status said Provisioning, so no account was created;
                // a failed abort cleanup is still a definite non-creation for
                // this setup operation.
                Err(RegisterNewAccountError::not_created(error))
            }
        }
    }
}

fn is_local_validation_error(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::InvalidInput(_)
            | ClientError::InvalidEndpoint(_)
            | ClientError::InsecureEndpoint
            | ClientError::InvalidHeader(_)
            | ClientError::InvalidConfig(_)
            | ClientError::InvalidCache(_)
            | ClientError::SessionLocked
            | ClientError::SessionState(_)
    )
}

fn is_definite_finish_rejection(error: &ClientError) -> bool {
    match error {
        ClientError::Api(api) => {
            (400..500).contains(&api.status)
                && api.status != 408
                && api.code != codes::SETUP_ALREADY_COMPLETED
        }
        _ => false,
    }
}

fn is_api_code(error: &ClientError, code: &str) -> bool {
    error.api().is_some_and(|api| api.code == code)
}
