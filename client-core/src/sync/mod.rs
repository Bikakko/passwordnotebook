//! Portable in-memory synced vault document, strict high-water checkpoint and
//! snapshot/delta synchronization engine.
//!
//! The engine never persists plaintext or ciphertext vault data: only the
//! protected high-water checkpoint survives lock/restart. All network awaits
//! happen without holding the engine state mutex, and every result is checked
//! against the session generation captured before network/decryption work
//! before it can replace in-memory state.

use std::fmt;

use pnb_protocol::api::VaultState;

use crate::error::ClientError;
use crate::sync_checkpoint::{SyncCheckpointError, SyncStateStoreError};

pub mod engine;
pub mod realtime;
pub mod vault;

pub use engine::{SyncEngine, SyncEngineConfig};
pub use vault::{SyncedEntry, SyncedTombstone, SyncedVault};

/// Coarse synchronization state exposed to the UI/background tasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncStatus {
    /// No usable unlocked session or the in-memory document was cleared.
    Locked,
    /// A full snapshot sync is required before incremental updates can apply.
    FullSync,
    /// The in-memory vault matches the cursor and high-water checkpoint.
    Ready,
    /// A recoverable transport/server failure; existing document remains
    /// available read-only and retries may resume from the current cursor.
    Reconnecting,
    /// The server requires a full snapshot before further incremental pages.
    SnapshotRequired,
    /// The server state conflicts with the stored high-water checkpoint and
    /// requires an explicit user-confirmed restore snapshot.
    RestoreRequired,
    /// The vault is not active; no data is applied until it is active again.
    Inactive(VaultState),
    /// Fail-closed protocol/store/validation error; no further progress is
    /// made without an explicit recovery operation.
    Error,
}

/// Reason a restore snapshot confirmation is required.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreReason {
    RestoreEpochChanged,
    RevisionRegression,
    GenerationRegression,
    KeyVersionMismatch,
    MissingCheckpointRecord,
}

/// Safe metadata describing why a restore snapshot confirmation is required.
///
/// Contains only identifiers, generations, epochs and revisions; never any
/// record plaintext, ciphertext, token or DEK material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreRequirement {
    pub reason: RestoreReason,
    pub stored_restore_epoch: [u8; 16],
    pub observed_restore_epoch: [u8; 16],
    pub stored_applied_revision: u64,
    pub observed_revision: u64,
    pub stored_key_version: u64,
    pub observed_key_version: u64,
    pub stored_password_generation: u64,
    pub observed_password_generation: u64,
    pub stored_recovery_generation: u64,
    pub observed_recovery_generation: u64,
}

/// Summary of one successful full or incremental synchronization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReport {
    pub applied_revision: u64,
    pub pages: usize,
    pub records: usize,
    pub deduplicated: usize,
    pub full_sync: bool,
}

/// Safe synchronization error. Fixed text or a wrapped safe ClientError only;
/// never includes plaintext, ciphertext, tokens or raw response bodies.
#[derive(Debug)]
pub enum SyncError {
    /// No unlocked session is available.
    SessionLocked,
    /// The session generation changed while the operation was in flight.
    SessionChanged,
    /// Wrapped safe client/network/protocol error.
    Client(ClientError),
    /// Protected sync state store failure.
    Store(SyncStateStoreError),
    /// Checkpoint encoding/decoding/invariant failure.
    Checkpoint(SyncCheckpointError),
    /// Invalid or inconsistent server data or local sync state.
    InvalidData(&'static str),
    /// No in-memory vault document is available.
    NoDocument,
    /// Explicit user confirmation is required before accepting a restore.
    RestoreRequired,
    /// A full snapshot must be performed before incremental syncing.
    SnapshotRequired,
    /// The vault is not active.
    Inactive(VaultState),
    /// Invalid operation for the current synchronization state.
    State(&'static str),
    /// Invalid engine configuration.
    InvalidConfig(&'static str),
}

impl SyncError {
    #[must_use]
    pub fn client_error(&self) -> Option<&ClientError> {
        match self {
            Self::Client(error) => Some(error),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_session_fatal(&self) -> bool {
        match self {
            Self::Client(error) => error.is_session_fatal(),
            Self::SessionLocked | Self::SessionChanged => true,
            _ => false,
        }
    }
}

impl From<ClientError> for SyncError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<SyncStateStoreError> for SyncError {
    fn from(error: SyncStateStoreError) -> Self {
        Self::Store(error)
    }
}

impl From<SyncCheckpointError> for SyncError {
    fn from(error: SyncCheckpointError) -> Self {
        Self::Checkpoint(error)
    }
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionLocked => f.write_str("session is locked"),
            Self::SessionChanged => f.write_str("session generation changed during sync"),
            Self::Client(error) => write!(f, "sync request failed: {error}"),
            Self::Store(error) => write!(f, "sync checkpoint store failed: {error}"),
            Self::Checkpoint(error) => write!(f, "sync checkpoint failed: {error}"),
            Self::InvalidData(reason) => write!(f, "invalid sync data: {reason}"),
            Self::NoDocument => f.write_str("no synchronized vault document is loaded"),
            Self::RestoreRequired => {
                f.write_str("restore snapshot confirmation is required before syncing")
            }
            Self::SnapshotRequired => f.write_str("full snapshot sync is required"),
            Self::Inactive(state) => write!(f, "vault is not active: {state:?}"),
            Self::State(reason) => write!(f, "invalid sync state: {reason}"),
            Self::InvalidConfig(reason) => write!(f, "invalid sync engine config: {reason}"),
        }
    }
}

impl std::error::Error for SyncError {}
