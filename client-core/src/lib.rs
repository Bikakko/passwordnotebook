//! Portable client core for PasswordNotebook remote mode.
//!
//! The crate keeps the existing OPAQUE registration/login helpers and adds a
//! reusable background HTTP/TLS/WebSocket network layer, typed API methods and
//! redacted error/secret wrappers. It has no Win32 dependency and can be built
//! and tested on Linux and Windows targets.

pub mod api;
pub mod error;
pub mod flows;
pub mod record_codec;
pub mod recovery_reset;
pub mod register;
pub mod remote_service;
pub mod secret_store;
pub mod session;
pub mod sync;
pub mod sync_checkpoint;
pub mod transport;
pub mod vault_keys;
pub mod write;
pub mod ws;

pub use api::{
    LoginSession, LoginTokens, ReauthResult, RefreshTokens, RemoteClient, SecretString,
    SetupFinish, SetupStart, WsTicket,
};
pub use record_codec::{
    DecodedRecord, EntryPayload, ManifestPayload, PurgeTombstonePayload, RecordCodec,
    SharedSettings, open_record, read_current_record, seal_entry, seal_manifest,
    seal_purge_tombstone,
};
pub use remote_service::{
    ConflictPayload, ConflictReport, Draft, ManifestDraft, OpenReport, RemoteVaultService,
    SaveOutcome, ServiceError, ServiceStatus,
};
pub use write::{
    BatchChangeInput, ConflictKind, MutationResult, PreparedMutation, WriteConflict,
    WriteOutcome,
};
pub use error::{
    ApiError, ClientError, TransportError, TransportErrorKind, WsCloseReason, WsError, codes,
};
pub use flows::{
    AccountLogin, PendingRotation, PreparedRotation, RotationCompleted, SetupCompleted, StagedSetup,
    UnlockedLogin, begin_rotation, begin_setup, login_account, login_and_unlock, reauth_with_secret,
};
pub use recovery_reset::{RecoveryResetOutcome, reset_account_password_with_recovery};
pub use register::{
    RegisterNewAccountError, RegisteredAccount, RegistrationOutcome, register_new_account,
};
pub use secret_store::{
    MAX_SECRET_CACHE_BYTES, MemorySecretStore, SECRET_CACHE_VERSION, SecretCache, SecretStore,
    SecretStoreError,
};
pub use session::{LockReason, SessionConfig, SessionInfo, SessionManager, SessionStatus};
pub use sync::{
    RestoreReason, RestoreRequirement, SyncEngine, SyncEngineConfig, SyncError, SyncReport,
    SyncStatus, SyncedEntry, SyncedTombstone, SyncedVault,
};
pub use sync_checkpoint::{
    MAX_SYNC_CHECKPOINT_BYTES, MAX_SYNC_CHECKPOINT_RECORDS, MemorySyncStateStore,
    SYNC_CHECKPOINT_VERSION, SyncCheckpoint, SyncCheckpointError, SyncStateStore,
    SyncStateStoreError,
};
pub use transport::{
    HttpTransport, Method, RemoteEndpoint, RequestOptions, RetryConfig, RetryMode,
    TransportConfig,
};
pub use vault_keys::{VaultKeyMetadata, VaultKeys};
pub use ws::WsClient;

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
};
use pnb_protocol::api::PublicProtocolParams;
use pnb_protocol::opaque::{PnbKsf, PnbOpaqueSuite, identifiers};
use pnb_protocol::{ProtocolError, ProtocolParams};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

pub struct RegistrationPending {
    state: ClientRegistration<PnbOpaqueSuite>,
}

pub struct RegistrationFinished {
    pub upload: Vec<u8>,
    pub export_key: Zeroizing<Vec<u8>>,
}

pub struct LoginPending {
    state: ClientLogin<PnbOpaqueSuite>,
}

pub struct LoginFinished {
    pub finalization: Vec<u8>,
    pub export_key: Zeroizing<Vec<u8>>,
}

pub fn registration_start(
    password: &[u8],
) -> Result<(RegistrationPending, Vec<u8>), ProtocolError> {
    let mut rng = rng();
    let started = ClientRegistration::<PnbOpaqueSuite>::start(&mut rng, password)
        .map_err(|err| opaque_error(&err))?;
    Ok((
        RegistrationPending {
            state: started.state,
        },
        started.message.serialize().to_vec(),
    ))
}

pub fn registration_finish(
    pending: RegistrationPending,
    password: &[u8],
    server_response_bytes: &[u8],
) -> Result<RegistrationFinished, ProtocolError> {
    let response = RegistrationResponse::deserialize(server_response_bytes)
        .map_err(|err| opaque_error(&err))?;
    let ksf = PnbKsf;
    let params = ClientRegistrationFinishParameters::new(identifiers(), Some(&ksf));
    let mut rng = rng();
    let finished = pending
        .state
        .finish(&mut rng, password, response, params)
        .map_err(|err| opaque_error(&err))?;
    Ok(RegistrationFinished {
        upload: finished.message.serialize().to_vec(),
        export_key: Zeroizing::new(finished.export_key.to_vec()),
    })
}

pub fn login_start(password: &[u8]) -> Result<(LoginPending, Vec<u8>), ProtocolError> {
    let mut rng = rng();
    let started = ClientLogin::<PnbOpaqueSuite>::start(&mut rng, password)
        .map_err(|err| opaque_error(&err))?;
    Ok((
        LoginPending {
            state: started.state,
        },
        started.message.serialize().to_vec(),
    ))
}

pub fn login_finish(
    pending: LoginPending,
    password: &[u8],
    server_response_bytes: &[u8],
) -> Result<LoginFinished, ProtocolError> {
    let response =
        CredentialResponse::deserialize(server_response_bytes).map_err(|err| opaque_error(&err))?;
    let ksf = PnbKsf;
    let params = ClientLoginFinishParameters::new(None, identifiers(), Some(&ksf));
    let mut rng = rng();
    let finished = pending
        .state
        .finish(&mut rng, password, response, params)
        .map_err(|err| opaque_error(&err))?;
    Ok(LoginFinished {
        finalization: finished.message.serialize().to_vec(),
        export_key: Zeroizing::new(finished.export_key.to_vec()),
    })
}

/// Validates the public protocol parameters against this client's fixed baseline.
pub fn validate_public_protocol_params(
    response: &PublicProtocolParams,
) -> Result<(), ProtocolError> {
    if response.params != ProtocolParams::v0_0_0() {
        return Err(ProtocolError::InvalidParams);
    }
    let client = parse_version(env!("CARGO_PKG_VERSION")).ok_or(ProtocolError::InvalidParams)?;
    let minimum =
        parse_version(&response.min_client_version).ok_or(ProtocolError::InvalidParams)?;
    if client < minimum {
        return Err(ProtocolError::InvalidVersion);
    }
    Ok(())
}

fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let mut parts = value.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn opaque_error<E: std::fmt::Debug>(err: &E) -> ProtocolError {
    ProtocolError::Opaque(format!("{err:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_protocol_params_must_match_baseline() {
        let valid = PublicProtocolParams {
            params: ProtocolParams::v0_0_0(),
            min_client_version: env!("CARGO_PKG_VERSION").into(),
        };
        assert!(validate_public_protocol_params(&valid).is_ok());

        let newer_client = PublicProtocolParams {
            min_client_version: "99.0.0".into(),
            ..valid.clone()
        };
        assert_eq!(
            validate_public_protocol_params(&newer_client),
            Err(ProtocolError::InvalidVersion)
        );

        let mut downgraded = valid.clone();
        downgraded.params.suite_id = 2;
        assert_eq!(
            validate_public_protocol_params(&downgraded),
            Err(ProtocolError::InvalidParams)
        );

        let malformed = PublicProtocolParams {
            min_client_version: "not-a-version".into(),
            ..valid
        };
        assert_eq!(
            validate_public_protocol_params(&malformed),
            Err(ProtocolError::InvalidParams)
        );
    }
}
