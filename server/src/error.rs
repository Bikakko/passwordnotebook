use std::fmt;

use pnb_protocol::ProtocolError;
use pnb_protocol::api::{ConflictDetail, ErrorResponse};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    Protocol(ProtocolError),
    UsernameTaken,
    VaultIdTaken,
    CredentialAlreadyExists,
    RegistrationNotStarted,
    SetupAlreadyCompleted,
    SetupAborted,
    InvalidCredentials,
    InvalidLogin,
    InvalidAccessToken,
    InvalidWsTicket,
    InvalidRefreshToken,
    TokenExpired,
    SessionRevoked,
    CredentialGenerationChanged,
    InvalidMaintenanceToken,
    MaintenanceTokenExpired,
    LeaseExpired,
    ChunkHashMismatch,
    VaultNotFound,
    SessionNotFound,
    VaultNotActive,
    MaintenanceInProgress,
    RecordNotFound,
    RecordPurged,
    VersionConflict {
        record_id: [u8; 16],
        current_version: u64,
        current_revision: u64,
    },
    ManifestConflict {
        current_manifest_version: u64,
        current_revision: u64,
    },
    IdempotencyKeyReused,
    InvalidRecordVersion,
    InvalidRecordState,
    KeyVersionMismatch,
    SnapshotRequired,
    BatchTooLarge,
    PayloadTooLarge,
    OperationNotFound,
    OperationStateConflict,
    RateLimited {
        retry_after_seconds: u64,
    },
    InvalidInput(String),
    Io(String),
}

impl ServerError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protocol(_) => "protocol_error",
            Self::UsernameTaken => "username_taken",
            Self::VaultIdTaken => "vault_id_taken",
            Self::CredentialAlreadyExists => "credential_exists",
            Self::RegistrationNotStarted => "registration_not_started",
            Self::SetupAlreadyCompleted => "setup_already_completed",
            Self::SetupAborted => "setup_aborted",
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidLogin => "invalid_login",
            Self::InvalidAccessToken => "unauthorized",
            Self::InvalidWsTicket => "ws_ticket_invalid",
            Self::InvalidRefreshToken => "invalid_token",
            Self::TokenExpired => "token_expired",
            Self::SessionRevoked => "session_revoked",
            Self::CredentialGenerationChanged => "credential_generation_changed",
            Self::InvalidMaintenanceToken => "maintenance_token_invalid",
            Self::MaintenanceTokenExpired => "maintenance_token_expired",
            Self::LeaseExpired => "lease_expired",
            Self::ChunkHashMismatch => "chunk_hash_mismatch",
            Self::VaultNotFound => "vault_not_found",
            Self::SessionNotFound => "session_not_found",
            Self::VaultNotActive => "vault_not_active",
            Self::MaintenanceInProgress => "maintenance_in_progress",
            Self::RecordNotFound => "record_not_found",
            Self::RecordPurged => "record_purged",
            Self::VersionConflict { .. } => "version_conflict",
            Self::ManifestConflict { .. } => "manifest_conflict",
            Self::IdempotencyKeyReused => "idempotency_key_reused",
            Self::InvalidRecordVersion => "invalid_record_version",
            Self::InvalidRecordState => "invalid_record_state",
            Self::KeyVersionMismatch => "key_version_mismatch",
            Self::SnapshotRequired => "snapshot_required",
            Self::BatchTooLarge => "batch_too_large",
            Self::PayloadTooLarge => "payload_too_large",
            Self::OperationNotFound => "operation_not_found",
            Self::OperationStateConflict => "operation_state_conflict",
            Self::RateLimited { .. } => "rate_limited",
            Self::InvalidInput(_) => "invalid_input",
            Self::Io(_) => "internal_error",
        }
    }

    #[must_use]
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Protocol(_)
            | Self::InvalidRecordVersion
            | Self::InvalidInput(_)
            | Self::InvalidLogin => 400,
            Self::InvalidCredentials
            | Self::InvalidAccessToken
            | Self::InvalidWsTicket
            | Self::InvalidRefreshToken
            | Self::TokenExpired
            | Self::SessionRevoked
            | Self::CredentialGenerationChanged
            | Self::InvalidMaintenanceToken
            | Self::MaintenanceTokenExpired => 401,
            Self::VaultNotFound
            | Self::RecordNotFound
            | Self::OperationNotFound
            | Self::SessionNotFound => 404,
            Self::BatchTooLarge | Self::PayloadTooLarge => 413,
            Self::MaintenanceInProgress => 423,
            Self::RateLimited { .. } => 429,
            Self::Io(_) => 500,
            Self::UsernameTaken
            | Self::VaultIdTaken
            | Self::CredentialAlreadyExists
            | Self::RegistrationNotStarted
            | Self::SetupAlreadyCompleted
            | Self::SetupAborted
            | Self::VaultNotActive
            | Self::RecordPurged
            | Self::VersionConflict { .. }
            | Self::ManifestConflict { .. }
            | Self::IdempotencyKeyReused
            | Self::LeaseExpired
            | Self::ChunkHashMismatch
            | Self::InvalidRecordState
            | Self::KeyVersionMismatch
            | Self::SnapshotRequired
            | Self::OperationStateConflict => 409,
        }
    }

    #[must_use]
    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::VaultNotActive | Self::MaintenanceInProgress => Some(5),
            Self::RateLimited {
                retry_after_seconds,
            } => Some(*retry_after_seconds),
            _ => None,
        }
    }

    /// Terminal business conflicts that are part of the idempotency cache.
    #[must_use]
    pub fn is_cacheable_conflict(&self) -> bool {
        matches!(
            self,
            Self::RecordPurged
                | Self::VersionConflict { .. }
                | Self::ManifestConflict { .. }
                | Self::InvalidRecordState
                | Self::KeyVersionMismatch
        )
    }

    #[must_use]
    pub fn to_response(&self) -> ErrorResponse {
        let message = match self {
            Self::Io(_) => "internal server error".to_owned(),
            _ => self.to_string(),
        };
        let mut response = ErrorResponse::new(self.code(), message);
        response.retry_after_seconds = self.retry_after_seconds();
        match self {
            Self::VersionConflict {
                record_id,
                current_version,
                current_revision,
            } => {
                response.conflict = Some(ConflictDetail {
                    record_id: *record_id,
                    current_version: *current_version,
                    current_revision: *current_revision,
                });
            }
            Self::ManifestConflict {
                current_manifest_version,
                current_revision,
            } => {
                response.conflict = Some(ConflictDetail {
                    record_id: pnb_protocol::envelope::MANIFEST_RECORD_ID,
                    current_version: *current_manifest_version,
                    current_revision: *current_revision,
                });
            }
            _ => {}
        }
        response
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::UsernameTaken => f.write_str("username is already taken"),
            Self::VaultIdTaken => f.write_str("vault id is already taken"),
            Self::CredentialAlreadyExists => f.write_str("credential already exists"),
            Self::RegistrationNotStarted => f.write_str("registration was not started"),
            Self::SetupAlreadyCompleted => f.write_str("setup operation already completed"),
            Self::SetupAborted => f.write_str("setup operation was aborted"),
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::InvalidLogin => f.write_str("invalid or expired login attempt"),
            Self::InvalidAccessToken => f.write_str("invalid access token"),
            Self::InvalidWsTicket => f.write_str("invalid or expired WebSocket ticket"),
            Self::InvalidRefreshToken => f.write_str("invalid refresh token"),
            Self::TokenExpired => f.write_str("access token expired"),
            Self::SessionRevoked => f.write_str("session revoked"),
            Self::CredentialGenerationChanged => f.write_str("credential generation changed"),
            Self::InvalidMaintenanceToken => f.write_str("invalid maintenance token"),
            Self::MaintenanceTokenExpired => f.write_str("maintenance token expired"),
            Self::LeaseExpired => f.write_str("maintenance lease expired"),
            Self::ChunkHashMismatch => f.write_str("chunk hash mismatch"),
            Self::VaultNotFound => f.write_str("vault not found"),
            Self::SessionNotFound => f.write_str("session not found"),
            Self::VaultNotActive => f.write_str("vault is not active"),
            Self::MaintenanceInProgress => f.write_str("vault maintenance in progress"),
            Self::RecordNotFound => f.write_str("record not found"),
            Self::RecordPurged => f.write_str("purged record is terminal"),
            Self::VersionConflict {
                current_version, ..
            } => write!(f, "record version conflict (current {current_version})"),
            Self::ManifestConflict {
                current_manifest_version,
                ..
            } => write!(
                f,
                "manifest conflict (current manifest version {current_manifest_version})"
            ),
            Self::IdempotencyKeyReused => {
                f.write_str("idempotency key reused with a different request")
            }
            Self::InvalidRecordVersion => f.write_str("record version must equal base + 1"),
            Self::InvalidRecordState => f.write_str("invalid record state transition"),
            Self::KeyVersionMismatch => f.write_str("record key version does not match vault"),
            Self::SnapshotRequired => f.write_str("snapshot sync required"),
            Self::BatchTooLarge => f.write_str("batch exceeds configured limits"),
            Self::PayloadTooLarge => f.write_str("request payload exceeds limit"),
            Self::OperationNotFound => f.write_str("operation not found"),
            Self::OperationStateConflict => f.write_str("operation state conflict"),
            Self::RateLimited { .. } => f.write_str("too many requests"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<ProtocolError> for ServerError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

impl From<std::io::Error> for ServerError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_response_hides_internal_details() {
        let error = ServerError::Io("duplicate key value violates constraint accounts_pkey".into());
        let response = error.to_response();
        assert_eq!(response.code, "internal_error");
        assert_eq!(response.message, "internal server error");
    }

    #[test]
    fn manifest_conflict_includes_current_revision() {
        let error = ServerError::ManifestConflict {
            current_manifest_version: 3,
            current_revision: 9,
        };
        let response = error.to_response();
        assert_eq!(response.code, "manifest_conflict");
        let conflict = response.conflict.expect("conflict detail");
        assert_eq!(conflict.current_version, 3);
        assert_eq!(conflict.current_revision, 9);
    }

    #[test]
    fn inactive_vault_advertises_retry_after() {
        assert_eq!(ServerError::VaultNotActive.retry_after_seconds(), Some(5));
        assert_eq!(
            ServerError::VaultNotActive.to_response().retry_after_seconds,
            Some(5)
        );
    }

    #[test]
    fn invalid_ws_ticket_is_unauthorized_with_stable_code() {
        let error = ServerError::InvalidWsTicket;
        assert_eq!(error.code(), "ws_ticket_invalid");
        assert_eq!(error.status_code(), 401);
        let response = error.to_response();
        assert_eq!(response.code, "ws_ticket_invalid");
        assert_eq!(response.message, "invalid or expired WebSocket ticket");
    }
}
