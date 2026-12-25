//! Portable high-level remote vault facade.
//!
//! [`RemoteVaultService`] composes the online session lifecycle
//! ([`SessionManager`]), the snapshot/delta synchronization engine
//! ([`SyncEngine`]), immutable record mutations ([`PreparedMutation`]),
//! single-record conflict reads and the in-memory synchronized document into
//! one thread-safe handle for the UI/background layers.
//!
//! # Design rules
//!
//! - The service itself has no long-lived state mutex: sessions, documents and
//!   checkpoints stay owned by the session manager and sync engine. The only
//!   mutex guards the background realtime task handle.
//! - Lock order is always service -> engine -> session. Record mutations and
//!   conflict reads never happen while an engine/session state lock is held.
//! - Every network/decrypt result is validated against the session generation
//!   captured before any network work. A lock/logout/relogin in flight drops
//!   the result with [`ServiceError::SessionLocked`] or
//!   [`ServiceError::SessionChanged`] and no engine/session state is mutated.
//! - Drafts are passed by value and never registered globally; dropping a
//!   draft zeroizes its secret fields.
//! - `Debug` output never contains passwords, API keys, tokens, ciphertext or
//!   entry payloads.
//!
//! Locking keeps the protected local quick-unlock cache
//! (`keep_cache_on_lock = true`) because the Win32 application intentionally
//! supports Windows Hello/DPAPI fast unlock; every reason that must clear the
//! cache still does so inside [`SessionManager`].

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use futures_util::future::BoxFuture;
use pnb_protocol::ID_LEN;
use pnb_protocol::api::VaultState;
use pnb_protocol::envelope::MANIFEST_RECORD_ID;
use pnb_protocol::keyslot::SlotType;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::api::{RemoteClient, SecretString};
use crate::error::ClientError;
use crate::record_codec::{DecodedRecord, EntryPayload, ManifestPayload, read_current_record};
use crate::secret_store::SecretStore;
use crate::session::{LockReason, SessionConfig, SessionManager, SessionStatus};
use crate::sync::{
    RestoreRequirement, SyncEngine, SyncEngineConfig, SyncError, SyncReport, SyncStatus, SyncedVault,
};
use crate::sync_checkpoint::SyncStateStore;
use crate::vault_keys::VaultKeys;
use crate::write::{ConflictKind, MutationResult, PreparedMutation, WriteConflict, WriteOutcome};

const REDACTED: &str = "<redacted>";

/// Coarse state of the remote vault facade.
///
/// It mirrors [`SyncStatus`] but carries the safe
/// [`RestoreRequirement`] metadata for `RestoreRequired` and reports
/// `SignedOut` when the session was explicitly signed out. The value may be
/// read from any thread; it never contains secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceStatus {
    /// No account session is present (explicit logout or account deletion).
    SignedOut,
    /// No unlocked session is available; the in-memory document is empty.
    Locked,
    /// Account authentication succeeded but the device-local vault unlock is
    /// still pending; the in-memory document is empty.
    VaultLocked,
    /// A full snapshot sync is required before incremental updates can apply.
    FullSync,
    /// The in-memory vault matches the cursor and high-water checkpoint.
    Ready,
    /// A recoverable transport/server failure; the existing document remains
    /// available read-only and retries may resume from the current cursor.
    Reconnecting,
    /// The server requires a full snapshot before further incremental pages.
    SnapshotRequired,
    /// The server state conflicts with the stored high-water checkpoint and
    /// requires an explicit user-confirmed restore snapshot.
    RestoreRequired(RestoreRequirement),
    /// The vault is not active; no data is applied until it is active again.
    Inactive(VaultState),
    /// Fail-closed protocol/store/validation error.
    Error,
}

impl ServiceStatus {
    /// Whether the in-memory document is current and editable.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Whether the facade currently holds an unlocked document.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        matches!(self, Self::Ready | Self::Reconnecting)
    }
}

/// Safe error returned by every [`RemoteVaultService`] operation.
///
/// Fixed text or wrapped errors that already guarantee redacted `Display` and
/// `Debug` output; no password, recovery code, token, DEK, plaintext payload
/// or ciphertext is ever included.
#[derive(Debug)]
pub enum ServiceError {
    /// Wrapped safe HTTP/network/protocol error.
    Client(ClientError),
    /// Wrapped safe synchronization error.
    Sync(SyncError),
    /// No unlocked session is available.
    SessionLocked,
    /// The session generation changed while the operation was in flight; the
    /// result was discarded without mutating state.
    SessionChanged,
    /// The request or response violated the record protocol.
    Protocol(&'static str),
    /// An explicit restore snapshot confirmation is required.
    RestoreRequired(RestoreRequirement),
    /// The vault is not active.
    Inactive(VaultState),
    /// No in-memory vault document is loaded.
    NoDocument,
    /// Invalid operation for the current service state.
    State(&'static str),
}

impl ServiceError {
    /// Wrapped client error, when this failure came from HTTP/network code.
    #[must_use]
    pub fn client_error(&self) -> Option<&ClientError> {
        match self {
            Self::Client(error) => Some(error),
            Self::Sync(error) => error.client_error(),
            _ => None,
        }
    }

    /// Whether the failure means the session is no longer usable and must be
    /// re-authenticated (locked, signed out or fatal session error).
    #[must_use]
    pub fn is_session_lost(&self) -> bool {
        match self {
            Self::SessionLocked | Self::SessionChanged => true,
            Self::Client(error) => error.is_session_fatal(),
            Self::Sync(error) => error.is_session_fatal(),
            _ => false,
        }
    }

    /// Whether retrying the same operation later may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Client(error) => error.is_retryable(),
            Self::Sync(SyncError::Client(error)) => error.is_retryable(),
            _ => false,
        }
    }

    /// Whether this error means the operation belonged to a session that was
    /// locked, signed out or re-authenticated while the request was in flight.
    ///
    /// Such results (including a lock that happened after a committed write
    /// while refreshing) are discarded instead of surfaced as user failures.
    #[must_use]
    pub fn is_stale_session_result(&self) -> bool {
        matches!(
            self,
            Self::SessionLocked
                | Self::SessionChanged
                | Self::Client(ClientError::SessionState(_))
        )
    }

    /// Safe restore metadata when a restore snapshot must be confirmed.
    #[must_use]
    pub fn restore_requirement(&self) -> Option<&RestoreRequirement> {
        match self {
            Self::RestoreRequired(requirement) => Some(requirement),
            _ => None,
        }
    }
}

impl From<ClientError> for ServiceError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<SyncError> for ServiceError {
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::SessionLocked => Self::SessionLocked,
            SyncError::SessionChanged => Self::SessionChanged,
            SyncError::NoDocument => Self::NoDocument,
            SyncError::Inactive(state) => Self::Inactive(state),
            SyncError::State(reason) => Self::State(reason),
            other => Self::Sync(other),
        }
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(error) => write!(f, "remote request failed: {error}"),
            Self::Sync(error) => write!(f, "remote sync failed: {error}"),
            Self::SessionLocked => f.write_str("session is locked"),
            Self::SessionChanged => {
                f.write_str("session generation changed during the operation")
            }
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
            Self::RestoreRequired(requirement) => write!(
                f,
                "restore snapshot confirmation is required ({:?})",
                requirement.reason
            ),
            Self::Inactive(state) => write!(f, "vault is not active: {state:?}"),
            Self::NoDocument => f.write_str("no remote vault document is loaded"),
            Self::State(reason) => write!(f, "invalid remote vault state: {reason}"),
        }
    }
}

impl std::error::Error for ServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Client(error) => Some(error),
            Self::Sync(error) => Some(error),
            _ => None,
        }
    }
}

/// Non-secret summary of a successful online open (login/unlock + full sync).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenReport {
    pub vault_id: [u8; ID_LEN],
    pub account_id: [u8; ID_LEN],
    /// Applied revision of the freshly built in-memory document.
    pub revision: u64,
    pub entry_count: usize,
    pub tombstone_count: usize,
    pub restore_epoch: [u8; ID_LEN],
    pub key_version: u64,
    pub password_generation: u64,
    pub recovery_generation: u64,
    /// Whether the open finished with a full snapshot (always true today).
    pub full_sync: bool,
    /// Number of snapshot pages fetched.
    pub pages: usize,
}

/// One record-level edit draft.
///
/// The payload keeps its zeroizing secret fields; the draft is deliberately
/// not `Clone` and its `Debug` output is redacted. Callers edit
/// [`Self::payload`] and retry [`RemoteVaultService::save_draft`], which
/// updates [`Self::base_version`] on a version conflict.
pub struct Draft {
    pub payload: EntryPayload,
    /// Record version the edit is based on (`0` for a new record).
    pub base_version: u64,
    /// Manifest version the edit is based on.
    pub base_manifest_version: u64,
    /// Whether this draft creates a brand-new record (`base_version == 0`).
    ///
    /// A create draft that hits a conflict must never be rebased onto the
    /// existing record's version: that would silently turn "create" into
    /// "overwrite someone else's record". Create drafts therefore only accept
    /// a purge-tombstone outcome.
    is_create: bool,
    /// Record id the draft was started for. A conflict report and any retry
    /// must always target this record, never another id from the response.
    target_record_id: [u8; ID_LEN],
    /// Prepared request kept so a retry of an unchanged draft reuses the same
    /// mutation id / idempotency key instead of creating a new write. Without
    /// this a retry after a lost response could apply the edit twice or
    /// conflict with the client's own earlier write.
    ///
    /// The cache remembers the exact payload it was sealed from: editing the
    /// payload between a retryable failure and the retry drops it, because
    /// replaying stale bytes under the old key is either rejected
    /// (idempotency_key_reused) or, once the server cache has expired,
    /// silently writes the older content.
    prepared: Option<CachedRequest>,
    /// Session generation the draft was built against.
    ///
    /// A lock, logout or re-login advances the generation, which permanently
    /// invalidates the draft: [`RemoteVaultService::save_draft`] refuses it
    /// with [`ServiceError::SessionChanged`] instead of replaying an edit that
    /// was based on another session's document.
    generation: u64,
}

impl Draft {
    /// Decodes the draft payload record identifier.
    pub fn record_id(&self) -> Result<[u8; ID_LEN], ServiceError> {
        self.payload.record_id().map_err(ServiceError::Client)
    }

    /// Session generation the draft was built against.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl Draft {
    /// The record this draft always writes. Fixed at `begin_*` time.
    #[must_use]
    pub fn target_record_id(&self) -> [u8; ID_LEN] {
        self.target_record_id
    }

    /// Whether the draft creates a new record.
    #[must_use]
    pub fn is_create(&self) -> bool {
        self.is_create
    }

    /// Checks that the caller did not change the payload identity or turn a
    /// create draft into an overwrite by rewriting `base_version`.
    fn check_identity(&self) -> Result<(), ServiceError> {
        if self.payload.record_id().map_err(ServiceError::Client)? != self.target_record_id {
            return Err(ServiceError::State(
                "draft payload id was changed after the draft was started",
            ));
        }
        if self.is_create && self.base_version != 0 {
            return Err(ServiceError::State(
                "create draft base_version must stay 0",
            ));
        }
        if !self.is_create && self.base_version == 0 {
            return Err(ServiceError::State(
                "update draft base_version cannot become 0",
            ));
        }
        Ok(())
    }

    /// Drops the cached prepared request so the next save rebuilds it.
    fn invalidate_prepared(&mut self) {
        self.prepared = None;
    }

    /// Returns the cached request only when it was sealed from the current
    /// payload and base versions, dropping it otherwise.
    fn take_cached_request(&mut self) -> Option<Arc<PreparedMutation>> {
        match &self.prepared {
            Some(cached)
                if cached.sealed_payload == self.payload
                    && cached.base_version == self.base_version
                    && cached.base_manifest_version == self.base_manifest_version =>
            {
                Some(cached.mutation.clone())
            }
            Some(_) => {
                self.prepared = None;
                None
            }
            None => None,
        }
    }
}

/// A prepared single-record request plus the exact state it was sealed from.
struct CachedRequest {
    mutation: Arc<PreparedMutation>,
    sealed_payload: EntryPayload,
    base_version: u64,
    base_manifest_version: u64,
}

/// Manifest counterpart of CachedRequest.
struct CachedManifestRequest {
    mutation: Arc<PreparedMutation>,
    sealed_payload: ManifestPayload,
    base_manifest_version: u64,
}

/// One Manifest-level edit draft (categories, tags, shared settings).
///
/// Keeping the base version in a draft lets the caller merge a
/// `manifest_conflict` response into [`Self::payload`] and retry without
/// re-reading the whole document. The payload is not `Clone`; Debug output is
/// fully redacted.
pub struct ManifestDraft {
    pub payload: ManifestPayload,
    /// Manifest version the edit is based on; rebased after a conflict.
    pub base_manifest_version: u64,
    /// See [`Draft`](struct@Draft): reused verbatim on retry of an unchanged
    /// draft so the idempotency key stays stable.
    prepared: Option<CachedManifestRequest>,
    generation: u64,
}

impl ManifestDraft {
    /// Session generation the draft was built against.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the cached request only when it was sealed from the current
    /// payload, dropping it otherwise.
    fn take_cached_request(&mut self) -> Option<Arc<PreparedMutation>> {
        match &self.prepared {
            Some(cached)
                if cached.sealed_payload == self.payload
                    && cached.base_manifest_version == self.base_manifest_version =>
            {
                Some(cached.mutation.clone())
            }
            Some(_) => {
                self.prepared = None;
                None
            }
            None => None,
        }
    }
}

impl fmt::Debug for ManifestDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestDraft")
            .field("base_manifest_version", &self.base_manifest_version)
            .field("generation", &self.generation)
            .field("payload", &REDACTED)
            .finish()
    }
}

impl fmt::Debug for Draft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Draft")
            .field("record_id", &self.payload.id)
            .field("base_version", &self.base_version)
            .field("base_manifest_version", &self.base_manifest_version)
            .field("generation", &self.generation)
            .field("payload", &REDACTED)
            .finish()
    }
}

/// Outcome of one record-level write.
// https://rust-lang.github.io/rust-clippy/master/index.html#large_enum_variant
// The conflict variant intentionally carries the freshly read payload so the
// caller can show it and merge without another network round trip.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum SaveOutcome {
    /// The record write was applied by the server.
    Applied {
        /// Record version the server assigned to the written record.
        record_version: u64,
        /// Revision reflected by the in-memory document after the write;
        /// falls back to the server response revision when the follow-up
        /// incremental refresh could not run (the engine status then reports
        /// `Reconnecting`/`SnapshotRequired`/`Error`).
        vault_revision: u64,
    },
    /// The server rejected the write with a typed CAS conflict and the
    /// in-memory document was left untouched.
    Conflict(ConflictReport),
}

/// Freshly read payload of a conflicting record.
///
/// `Debug` never prints payload fields; entry payloads are identified by their
/// record id and manifest payloads are fully redacted.
#[allow(clippy::large_enum_variant)]
pub enum ConflictPayload {
    Entry(EntryPayload),
    Manifest(ManifestPayload),
    /// The record was permanently deleted by another client.
    Tombstone,
}

impl fmt::Debug for ConflictPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entry(payload) => f
                .debug_struct("Entry")
                .field("id", &payload.id)
                .finish_non_exhaustive(),
            Self::Manifest(_) => f.write_str("Manifest(<redacted>)"),
            Self::Tombstone => f.write_str("Tombstone"),
        }
    }
}

/// Safe description of a typed 409 CAS conflict with the current server state.
///
/// Only identifiers, versions and the freshly read payload are exposed; the
/// payload's own `Debug` is never used, the entry title is redacted, and no
/// ciphertext or token is kept.
pub struct ConflictReport {
    /// Conflict class reported by the server.
    pub kind: ConflictKind,
    /// Conflicting record identifier (`MANIFEST_RECORD_ID` for manifest
    /// conflicts).
    pub record_id: [u8; ID_LEN],
    /// Current server record version (the base version for a retry).
    pub current_version: u64,
    /// Server revision reported with the conflict, or `0` when the response
    /// carried no conflict detail.
    pub current_revision: u64,
    /// Current entry title (empty for manifest and tombstone conflicts).
    pub current_title: String,
    /// Current decrypted payload for the caller to display/merge.
    pub current_payload: ConflictPayload,
}

impl fmt::Debug for ConflictReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConflictReport")
            .field("kind", &self.kind)
            .field("record_id", &self.record_id)
            .field("current_version", &self.current_version)
            .field("current_revision", &self.current_revision)
            .field("current_title", &REDACTED)
            .field("current_payload", &self.current_payload)
            .finish()
    }
}

impl fmt::Debug for RemoteVaultService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteVaultService")
            .field("status", &self.status())
            .field("revision", &self.revision())
            .field("session", &self.session)
            .field("engine", &self.engine)
            .field("realtime_running", &self.realtime_running())
            .field("realtime_handle", &REDACTED)
            .finish()
    }
}

/// Cloneable, `Send + Sync` high-level facade for one online vault device.
///
/// Clones share the same session, engine and background realtime task.
#[derive(Clone)]
pub struct RemoteVaultService {
    session: SessionManager,
    engine: SyncEngine,
    realtime: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl RemoteVaultService {
    /// Builds the facade from a remote client, an optional protected local
    /// secret cache, the protected sync checkpoint store and an engine
    /// configuration.
    ///
    /// `keep_cache_on_lock` is fixed to `true` so the application can offer
    /// Windows Hello/DPAPI quick unlock after a manual, idle or screen-lock
    /// lock; reasons that must always clear the cache (logout, device removal,
    /// account deletion, revoked session, refresh failure, invalid cache)
    /// still do so inside [`SessionManager`].
    pub fn new(
        client: RemoteClient,
        secret_store: Option<Arc<dyn SecretStore>>,
        sync_store: Arc<dyn SyncStateStore>,
        config: SyncEngineConfig,
    ) -> Result<Self, ServiceError> {
        let session = SessionManager::from_config(SessionConfig::new(client, secret_store, true));
        let engine = SyncEngine::new(session.clone(), sync_store, config)?;
        Ok(Self {
            session,
            engine,
            realtime: Arc::new(Mutex::new(None)),
        })
    }

    /// Read-only session manager handle for maintenance flows (credential
    /// rotation, device management, re-authentication).
    ///
    /// Callers must keep the facade's generation discipline: long maintenance
    /// operations should hold their own copy of [`SessionManager`] and act
    /// through it, never hold a session state lock across an await.
    #[must_use]
    pub fn session(&self) -> &SessionManager {
        &self.session
    }

    /// Read-only sync engine handle for diagnostics/tests.
    #[must_use]
    pub fn engine(&self) -> &SyncEngine {
        &self.engine
    }

    fn realtime_slot(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.realtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Current generation of an unlocked session.
    fn live_generation(&self) -> Result<u64, ServiceError> {
        if !self.session.is_unlocked() {
            return Err(ServiceError::SessionLocked);
        }
        Ok(self.session.generation())
    }

    /// Rejects local edits unless the loaded document is authoritative.
    ///
    /// Edits are only allowed in `Ready`. In `Reconnecting` the document is a
    /// read-only view that may lag the server, so a draft based on it could
    /// silently overwrite newer data; `FullSync`/`SnapshotRequired`/
    /// `RestoreRequired`/`Inactive`/`Error` have no trustworthy base version.
    fn ensure_editable(&self) -> Result<u64, ServiceError> {
        let generation = self.live_generation()?;
        match self.engine.status() {
            SyncStatus::Ready => Ok(generation),
            SyncStatus::Reconnecting => Err(ServiceError::State(
                "editing is paused while the connection is recovering",
            )),
            SyncStatus::RestoreRequired => Err(ServiceError::Sync(SyncError::RestoreRequired)),
            SyncStatus::SnapshotRequired => Err(ServiceError::Sync(SyncError::SnapshotRequired)),
            SyncStatus::Inactive(state) => Err(ServiceError::Inactive(state)),
            SyncStatus::Error => Err(ServiceError::State("sync engine is in an error state")),
            SyncStatus::Locked => Err(ServiceError::SessionLocked),
            SyncStatus::FullSync => Err(ServiceError::State(
                "the vault has not finished its initial synchronization",
            )),
        }
    }

    /// Verifies that the session captured before an await is still current.
    fn check_generation(&self, expected: u64) -> Result<(), ServiceError> {
        if !self.session.is_unlocked() {
            return Err(ServiceError::SessionLocked);
        }
        if self.session.generation() != expected {
            return Err(ServiceError::SessionChanged);
        }
        Ok(())
    }

    fn session_stopped(&self) -> ServiceError {
        if self.session.is_unlocked() {
            ServiceError::SessionChanged
        } else {
            ServiceError::SessionLocked
        }
    }

    fn copy_keys(&self) -> Result<VaultKeys, ServiceError> {
        self.session
            .copy_vault_keys()
            .ok_or(ServiceError::SessionLocked)
    }

    fn map_sync_error(&self, error: SyncError) -> ServiceError {
        if matches!(error, SyncError::RestoreRequired)
            && let Some(requirement) = self.engine.restore_requirement()
        {
            return ServiceError::RestoreRequired(requirement);
        }
        ServiceError::from(error)
    }

    /// Validates one engine result against the generation captured before the
    /// call.
    ///
    /// A successful result is only used when the session is unchanged. A failed
    /// result is replaced by [`ServiceError::SessionLocked`] /
    /// [`ServiceError::SessionChanged`] when the session was locked or
    /// re-authenticated while the engine was running: the engine's own failure
    /// then describes a session that no longer exists, and reporting its
    /// transport error would hide the far more actionable "log in again".
    fn resolve_sync_result<T>(
        &self,
        start_generation: u64,
        result: Result<T, SyncError>,
    ) -> Result<T, ServiceError> {
        match result {
            Ok(value) => {
                self.check_generation(start_generation)?;
                Ok(value)
            }
            Err(error) => {
                match self.check_generation(start_generation) {
                    Ok(()) => Err(self.map_sync_error(error)),
                    Err(stale @ (ServiceError::SessionLocked | ServiceError::SessionChanged)) => {
                        Err(stale)
                    }
                    Err(_) => Err(self.map_sync_error(error)),
                }
            }
        }
    }

    fn current_manifest_version(&self) -> Option<u64> {
        self.engine
            .with_vault(SyncedVault::manifest_version)
            .flatten()
    }

    /// Handles a safe client error from an authenticated request: session-fatal
    /// errors clear the session through the generation-aware handler, while a
    /// concurrent lock/relogin takes precedence over the stale error.
    fn handle_client_error(&self, observed_generation: u64, error: &ClientError) {
        if error.is_session_fatal() {
            let _ = self.session.handle_session_error(observed_generation, error);
        }
    }

    /// Runs one authenticated client call with a single token refresh retry.
    ///
    /// The access token and its session generation are captured atomically
    /// before the call. On `token_expired` the single-flight refresh runs once
    /// and the same request is replayed exactly once; a second expiry locks the
    /// session with `RefreshFailure`. Every result is validated against
    /// `expected_generation` before it may be used.
    async fn execute_authed<T, F>(
        &self,
        expected_generation: u64,
        mut call: F,
    ) -> Result<T, ServiceError>
    where
        T: Send,
        F: FnMut(SecretString) -> BoxFuture<'static, Result<T, ClientError>>,
    {
        let Some((token, generation)) = self.session.access_token_with_generation() else {
            return Err(ServiceError::SessionLocked);
        };
        if generation != expected_generation {
            return Err(self.session_stopped());
        }
        let failed_token = SecretString::new(token.expose_secret().to_owned());
        match call(token).await {
            Ok(value) => {
                self.check_generation(expected_generation)?;
                Ok(value)
            }
            Err(error) if error.is_token_expired() => {
                let refreshed = match self
                    .session
                    .refresh_after_token_expired(failed_token.expose_secret())
                    .await
                {
                    Ok(token) => token,
                    Err(refresh_error) => {
                        self.handle_client_error(generation, &refresh_error);
                        // A failed refresh locks the session inside
                        // SessionManager (even for 5xx/network errors), so the
                        // stale 503 must not be reported as "retryable".
                        self.check_generation(expected_generation)?;
                        return Err(ServiceError::Client(refresh_error));
                    }
                };
                self.check_generation(expected_generation)?;
                match call(refreshed).await {
                    Ok(value) => {
                        self.check_generation(expected_generation)?;
                        Ok(value)
                    }
                    Err(error) if error.is_token_expired() => {
                        self.session.lock(LockReason::RefreshFailure);
                        Err(ServiceError::SessionLocked)
                    }
                    Err(error) => {
                        self.handle_client_error(generation, &error);
                        self.check_generation(expected_generation)?;
                        Err(ServiceError::Client(error))
                    }
                }
            }
            Err(error) => {
                self.handle_client_error(generation, &error);
                self.check_generation(expected_generation)?;
                Err(ServiceError::Client(error))
            }
        }
    }

    /// Logs in with the master or recovery credential slot and performs the
    /// first full snapshot sync.
    ///
    /// On success the in-memory document is bound to the new session
    /// generation. On [`ServiceError::RestoreRequired`] the session stays
    /// unlocked and the caller must either confirm
    /// [`Self::accept_restore_snapshot`] or [`Self::lock`]/[`Self::logout`].
    pub async fn open_with_password(
        &self,
        username: &str,
        slot_type: SlotType,
        secret: &[u8],
        device_id: &str,
        device_name: &str,
    ) -> Result<OpenReport, ServiceError> {
        // Fail before touching the loaded document: an already unlocked
        // session must keep its document bound to its own generation.
        if self.session.is_unlocked() {
            return Err(ServiceError::Client(ClientError::SessionState(
                "session is already unlocked",
            )));
        }
        // The engine holds a document bound to a session generation. Dropping
        // the stale one before login keeps a failed login from leaving a
        // document bound to a previous session while the engine reports
        // `FullSync`; the checkpoint itself is preserved.
        self.reset_document();
        self.session
            .login_with_password(username, slot_type, secret, device_id, device_name)
            .await?;
        let generation = self.live_generation()?;
        self.complete_open(generation).await
    }

    /// Logs in with the recovery credential slot and performs the first full
    /// snapshot sync. Behaves exactly like [`Self::open_with_password`].
    pub async fn open_with_recovery(
        &self,
        username: &str,
        secret: &[u8],
        device_id: &str,
        device_name: &str,
    ) -> Result<OpenReport, ServiceError> {
        self.open_with_password(
            username,
            SlotType::Recovery,
            secret,
            device_id,
            device_name,
        )
        .await
    }

    /// Stage one account authentication: validates OPAQUE credentials and
    /// keeps the session in `VaultLocked` without exposing vault keys or
    /// syncing the document.
    pub async fn authenticate_account(
        &self,
        username: &str,
        slot_type: SlotType,
        secret: &[u8],
        device_id: &str,
        device_name: &str,
        persist_cache: bool,
    ) -> Result<(), ServiceError> {
        if self.session.is_unlocked() || self.session.is_vault_locked() {
            return Err(ServiceError::Client(ClientError::SessionState(
                "an account session is already present",
            )));
        }
        self.reset_document();
        self.session
            .authenticate_with_password(
                username,
                slot_type,
                secret,
                device_id,
                device_name,
                persist_cache,
            )
            .await?;
        Ok(())
    }

    /// Restores the authenticated account from the protected local cache
    /// without installing vault keys or syncing the document.
    pub async fn restore_account_cached(&self) -> Result<(), ServiceError> {
        if self.session.is_unlocked() || self.session.is_vault_locked() {
            return Err(ServiceError::Client(ClientError::SessionState(
                "an account session is already present",
            )));
        }
        self.reset_document();
        self.session.restore_account_from_cache().await?;
        Ok(())
    }

    /// Derives vault keys for a fresh-login device setup. The caller must
    /// write the local vault-key file before installing the keys.
    pub async fn derive_pending_vault_keys(&self) -> Result<VaultKeys, ServiceError> {
        self.session
            .derive_pending_vault_keys()
            .await
            .map_err(ServiceError::Client)
    }

    /// Installs keys derived for a new device, then performs the first full
    /// sync. A sync failure locks the vault again (keeping the account
    /// session) so the UI never stays in an ambiguous half-unlocked state.
    pub async fn install_pending_vault_keys(
        &self,
        keys: VaultKeys,
        expected_generation: u64,
    ) -> Result<OpenReport, ServiceError> {
        self.reset_document();
        self.session
            .install_unlocked_keys(keys, expected_generation)
            .map_err(ServiceError::Client)?;
        let generation = self.live_generation()?;
        match self.complete_open(generation).await {
            Ok(report) => Ok(report),
            Err(error) => {
                if !matches!(error, ServiceError::RestoreRequired(_)) {
                    self.lock_vault(LockReason::Manual);
                }
                Err(error)
            }
        }
    }

    /// Unlocks the vault with a locally decrypted DEK, validates the server
    /// metadata and performs a full sync. A sync failure locks the vault
    /// again while preserving the authenticated account session.
    pub async fn unlock_vault_with_dek(
        &self,
        dek: Zeroizing<[u8; pnb_protocol::KEY_LEN]>,
        vault_id: [u8; ID_LEN],
        key_version: u64,
    ) -> Result<OpenReport, ServiceError> {
        self.reset_document();
        self.session
            .unlock_vault_with_dek(dek, vault_id, key_version)
            .await?;
        let generation = self.live_generation()?;
        match self.complete_open(generation).await {
            Ok(report) => Ok(report),
            Err(error) => {
                if !matches!(error, ServiceError::RestoreRequired(_)) {
                    self.lock_vault(LockReason::Manual);
                }
                Err(error)
            }
        }
    }

    /// Locks the vault while keeping the authenticated account session for a
    /// device-local re-unlock.
    pub fn lock_vault(&self, reason: LockReason) {
        self.reset_document();
        self.session.lock_vault(reason);
    }

    /// Restores an unlocked session from the protected local cache (online
    /// refresh + vault metadata validation) and performs a full snapshot sync.
    pub async fn unlock_cached(&self) -> Result<OpenReport, ServiceError> {
        if self.session.is_unlocked() {
            return Err(ServiceError::Client(ClientError::SessionState(
                "session is already unlocked",
            )));
        }
        self.reset_document();
        self.session.unlock_with_cached_secret().await?;
        let generation = self.live_generation()?;
        self.complete_open(generation).await
    }

    /// Drops the in-memory document (and any restore requirement) before a new
    /// session is established, keeping the stored checkpoint.
    ///
    /// Realtime is stopped first so no background task can repopulate the
    /// document while the session changes. Drafts are owned by the caller and
    /// are invalidated by their recorded generation.
    fn reset_document(&self) {
        self.stop_realtime();
        self.engine.clear();
    }

    async fn complete_open(&self, start_generation: u64) -> Result<OpenReport, ServiceError> {
        let report = self
            .resolve_sync_result(start_generation, self.engine.full_sync().await)?;
        let info = self.session.info().ok_or(ServiceError::SessionLocked)?;
        let (revision, entry_count, tombstone_count, restore_epoch) = self
            .engine
            .with_vault(|vault| {
                (
                    vault.applied_revision(),
                    vault.entry_count(),
                    vault.tombstone_count(),
                    vault.restore_epoch(),
                )
            })
            .ok_or(ServiceError::NoDocument)?;
        Ok(OpenReport {
            vault_id: info.vault_id,
            account_id: info.account_id,
            revision,
            entry_count,
            tombstone_count,
            restore_epoch,
            key_version: info.key_version,
            password_generation: info.password_generation,
            recovery_generation: info.recovery_generation,
            full_sync: report.full_sync,
            pages: report.pages,
        })
    }

    /// Locks the session and discards the in-memory document.
    ///
    /// Stops the realtime driver, clears the synced document (drafts are owned
    /// by the caller and must be dropped by it), then locks the session with
    /// the given reason. The protected high-water checkpoint is preserved so
    /// the next unlock performs a full sync and validates it strictly. The
    /// operation is idempotent.
    pub fn lock(&self, reason: LockReason) {
        self.reset_document();
        self.session.lock(reason);
    }

    /// Stops realtime, clears the document, the protected checkpoint and then
    /// logs out.
    ///
    /// A checkpoint clear failure is reported after the logout still runs, so
    /// the in-memory session and cache are never left alive by a store error.
    pub async fn logout(&self) -> Result<(), ServiceError> {
        self.reset_document();
        let checkpoint_result = self.engine.clear_checkpoint();
        let logout_result = self.session.logout().await;
        match (checkpoint_result, logout_result) {
            (Err(error), _) => Err(self.map_sync_error(error)),
            (Ok(()), Err(error)) => Err(ServiceError::Client(error)),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// Current facade state; safe to call from any thread.
    #[must_use]
    pub fn status(&self) -> ServiceStatus {
        match self.session.status() {
            SessionStatus::SignedOut => ServiceStatus::SignedOut,
            SessionStatus::Locked => ServiceStatus::Locked,
            SessionStatus::VaultLocked => ServiceStatus::VaultLocked,
            SessionStatus::Unlocked => match self.engine.status() {
                SyncStatus::Locked => ServiceStatus::Locked,
                SyncStatus::FullSync => ServiceStatus::FullSync,
                SyncStatus::Ready => ServiceStatus::Ready,
                SyncStatus::Reconnecting => ServiceStatus::Reconnecting,
                SyncStatus::SnapshotRequired => ServiceStatus::SnapshotRequired,
                SyncStatus::RestoreRequired => match self.engine.restore_requirement() {
                    Some(requirement) => ServiceStatus::RestoreRequired(requirement),
                    // The engine always stores the requirement alongside the
                    // state; a missing one is treated as a fail-closed error.
                    None => ServiceStatus::Error,
                },
                SyncStatus::Inactive(state) => ServiceStatus::Inactive(state),
                SyncStatus::Error => ServiceStatus::Error,
            },
        }
    }

    /// Applied revision cursor of the in-memory document, if loaded.
    #[must_use]
    pub fn revision(&self) -> Option<u64> {
        self.engine.revision()
    }

    /// Runs a short synchronous read closure against the in-memory document.
    ///
    /// The engine state mutex is held for the closure only; callers must not
    /// await or perform I/O inside it.
    pub fn with_document<R>(&self, f: impl FnOnce(&SyncedVault) -> R) -> Option<R> {
        self.engine.with_vault(f)
    }

    /// Runs one synchronization step (full snapshot or incremental, chosen by
    /// the engine state).
    pub async fn sync_once(&self) -> Result<SyncReport, ServiceError> {
        let generation = self.live_generation()?;
        self.resolve_sync_result(generation, self.engine.sync_once().await)
    }

    /// Starts the background realtime notification driver on the caller's
    /// Tokio runtime.
    ///
    /// The driver calls [`SyncEngine::run_realtime`]: it performs one sync
    /// first, then follows WebSocket notifications with fallback polling. The
    /// service keeps the task handle so [`Self::stop_realtime`] and
    /// [`Self::lock`]/[`Self::logout`] can stop it. Calling while a live task
    /// is already running is a no-op.
    pub fn start_realtime(&self) -> Result<(), ServiceError> {
        if !self.session.is_unlocked() {
            return Err(ServiceError::SessionLocked);
        }
        let mut slot = self.realtime_slot();
        if let Some(handle) = slot.as_ref()
            && !handle.is_finished()
        {
            return Ok(());
        }
        let engine = self.engine.clone();
        let handle = tokio::spawn(async move {
            let _ = engine.run_realtime().await;
        });
        *slot = Some(handle);
        Ok(())
    }

    /// Stops the background realtime driver and forgets its handle.
    ///
    /// Cooperative cancellation is requested first so the engine drops its
    /// realtime registration, then the task handle is aborted as a hard stop.
    /// Idempotent and safe to call while nothing is running.
    pub fn stop_realtime(&self) {
        self.engine.stop_realtime();
        let handle = self.realtime_slot().take();
        if let Some(handle) = handle {
            handle.abort();
        }
    }

    /// Whether a background realtime task is currently running.
    #[must_use]
    pub fn realtime_running(&self) -> bool {
        let mut slot = self.realtime_slot();
        match slot.as_ref() {
            Some(handle) if !handle.is_finished() => true,
            Some(_) => {
                *slot = None;
                false
            }
            None => false,
        }
    }

    /// Explicitly accepts the server restore snapshot after
    /// [`ServiceError::RestoreRequired`].
    ///
    /// Clears the stored high-water checkpoint and the old document, then
    /// performs a full sync to establish the new restore epoch.
    pub async fn accept_restore_snapshot(&self) -> Result<SyncReport, ServiceError> {
        let generation = self.live_generation()?;
        self.resolve_sync_result(generation, self.engine.accept_restore_snapshot().await)
    }

    /// Starts a draft for a new entry.
    ///
    /// The record identifier comes from the payload (`base_version = 0`);
    /// `base_manifest_version` is the current Manifest version of the loaded
    /// document. Requires a loaded document so category/tag references are
    /// based on synchronized state.
    pub fn begin_create(&self, payload: EntryPayload) -> Result<Draft, ServiceError> {
        let generation = self.ensure_editable()?;
        payload.validate().map_err(ServiceError::Client)?;
        let target_record_id = payload.record_id().map_err(ServiceError::Client)?;
        let base_manifest_version = self
            .engine
            .with_vault(SyncedVault::manifest_version)
            .ok_or(ServiceError::NoDocument)?
            .unwrap_or(1);
        Ok(Draft {
            payload,
            base_version: 0,
            base_manifest_version,
            is_create: true,
            target_record_id,
            prepared: None,
            generation,
        })
    }

    /// Starts a draft for an existing entry from the in-memory document.
    ///
    /// The payload is a local copy (secret fields stay zeroizing) and
    /// `base_version` is the record version currently loaded.
    pub fn begin_update(&self, record_id: [u8; ID_LEN]) -> Result<Draft, ServiceError> {
        let generation = self.ensure_editable()?;
        let (payload, base_version) = self
            .engine
            .with_vault(|vault| {
                vault
                    .entry(&record_id)
                    .map(|entry| (duplicate_entry_payload(entry.payload()), entry.record_version()))
            })
            .ok_or(ServiceError::NoDocument)?
            .ok_or(ServiceError::State(
                "record is not a live entry in the loaded document",
            ))?;
        let base_manifest_version = self
            .engine
            .with_vault(SyncedVault::manifest_version)
            .ok_or(ServiceError::NoDocument)?
            .unwrap_or(1);
        Ok(Draft {
            payload,
            base_version,
            base_manifest_version,
            is_create: false,
            target_record_id: record_id,
            prepared: None,
            generation,
        })
    }

    /// Submits one draft as a single-record CAS write.
    ///
    /// On success the record is written with `base_version + 1` and one
    /// incremental sync refreshes the in-memory document. On a typed 409
    /// conflict the current payload is read back and returned in
    /// [`ConflictReport`]; the in-memory document is not mutated and
    /// [`Draft::base_version`] (or [`Draft::base_manifest_version`] for a
    /// manifest conflict) is updated so the caller can merge and retry.
    pub async fn save_draft(&self, draft: &mut Draft) -> Result<SaveOutcome, ServiceError> {
        let start_generation = self.ensure_editable()?;
        if draft.generation != start_generation {
            // The draft belongs to a session that has since been locked,
            // signed out or re-authenticated. Its payload and base versions
            // describe another document, so it must be rebuilt.
            return Err(ServiceError::SessionChanged);
        }
        draft.check_identity()?;
        let record_id = draft.target_record_id;
        // Reuse the prepared request when the draft was not edited since the
        // last attempt: a retry after a lost response must carry the same
        // mutation id / idempotency key, otherwise the server applies the edit
        // twice (or rejects the retry as a conflict with the client's own
        // earlier write).
        let mutation = match draft.take_cached_request() {
            Some(prepared) => prepared,
            None => {
                let keys = self.copy_keys()?;
                let prepared = Arc::new(PreparedMutation::prepare_entry(
                    &keys,
                    &draft.payload,
                    draft.base_version,
                    draft.base_manifest_version,
                )?);
                drop(keys);
                draft.prepared = Some(CachedRequest {
                    mutation: prepared.clone(),
                    sealed_payload: duplicate_entry_payload(&draft.payload),
                    base_version: draft.base_version,
                    base_manifest_version: draft.base_manifest_version,
                });
                prepared
            }
        };
        let outcome = match self.submit_mutation(mutation, start_generation).await {
            Ok(outcome) => outcome,
            Err(error) => {
                // A retryable transport failure leaves the prepared request in
                // place so the caller's retry replays the identical write.
                if !error.is_retryable() {
                    draft.invalidate_prepared();
                }
                return Err(error);
            }
        };
        match outcome {
            WriteOutcome::Applied(MutationResult::Single(response)) => {
                draft.invalidate_prepared();
                let vault_revision = self
                    .refresh_after_write(start_generation, response.vault_revision)
                    .await?;
                Ok(SaveOutcome::Applied {
                    record_version: response.record_version,
                    vault_revision,
                })
            }
            WriteOutcome::Applied(MutationResult::Batch(_)) => {
                draft.invalidate_prepared();
                Err(ServiceError::State("unexpected batch mutation result"))
            }
            WriteOutcome::Conflict(conflict) => {
                // The submitted bytes are now stale whatever happens next.
                draft.invalidate_prepared();
                let report = self
                    .read_conflict_report(&conflict, record_id, start_generation)
                    .await?;
                self.check_generation(start_generation)?;
                // A retry must be based on whichever constraint actually
                // conflicted: a version conflict rebases the record version, a
                // manifest conflict keeps the record version and rebases the
                // manifest version so category/tag references stay valid.
                //
                // A create draft is never rebased: "create" must not become
                // "overwrite the record that is now there under the same id".
                // Use the normalized report kind: a version_conflict whose
                // read-back is a tombstone is terminal Purged here, so its
                // tombstone version must never be adopted as a retry base.
                match report.kind {
                    ConflictKind::Version if !draft.is_create => {
                        draft.base_version = report.current_version;
                    }
                    ConflictKind::Manifest => {
                        draft.base_manifest_version = report.current_version;
                    }
                    _ => {}
                }
                Ok(SaveOutcome::Conflict(report))
            }
        }
    }

    /// Permanently deletes one entry with a purge tombstone.
    ///
    /// The base version comes from the loaded document. A version conflict
    /// means another client changed the record; the returned
    /// [`ConflictReport`] carries the current payload and the caller should
    /// refresh the document (for example with [`Self::sync_once`]) before
    /// retrying.
    pub async fn purge_record(&self, record_id: [u8; ID_LEN]) -> Result<SaveOutcome, ServiceError> {
        self.purge_record_in_generation(record_id, None).await
    }

    /// Permanently deletes one entry only when the session is still the
    /// generation captured when the command was issued.
    ///
    /// The background write path uses this to close the race where a lock or
    /// re-login lands between its own generation check and the facade
    /// capturing the current session.
    pub async fn purge_record_expected(
        &self,
        record_id: [u8; ID_LEN],
        expected_generation: u64,
    ) -> Result<SaveOutcome, ServiceError> {
        self.purge_record_in_generation(record_id, Some(expected_generation))
            .await
    }

    async fn purge_record_in_generation(
        &self,
        record_id: [u8; ID_LEN],
        expected_generation: Option<u64>,
    ) -> Result<SaveOutcome, ServiceError> {
        let start_generation = self.ensure_editable()?;
        if let Some(expected) = expected_generation
            && start_generation != expected
        {
            return Err(ServiceError::SessionChanged);
        }
        self.check_generation(start_generation)?;
        if record_id == MANIFEST_RECORD_ID {
            return Err(ServiceError::Protocol(
                "the manifest record cannot be purged",
            ));
        }
        let (base_version, already_tombstoned) = self
            .engine
            .with_vault(|vault| {
                (
                    vault.record_version(record_id),
                    vault.is_tombstoned(&record_id),
                )
            })
            .ok_or(ServiceError::NoDocument)?;
        if already_tombstoned {
            return Err(ServiceError::State("record is already purged"));
        }
        let base_version = base_version.ok_or(ServiceError::State(
            "record is not present in the loaded document",
        ))?;
        let base_manifest_version = self.current_manifest_version().unwrap_or(1);
        let keys = self.copy_keys()?;
        let mutation = Arc::new(PreparedMutation::prepare_purge(
            &keys,
            record_id,
            base_version,
            base_manifest_version,
        )?);
        drop(keys);
        let outcome = self.submit_mutation(mutation, start_generation).await?;
        match outcome {
            WriteOutcome::Applied(MutationResult::Single(response)) => {
                let vault_revision = self
                    .refresh_after_write(start_generation, response.vault_revision)
                    .await?;
                Ok(SaveOutcome::Applied {
                    record_version: response.record_version,
                    vault_revision,
                })
            }
            WriteOutcome::Applied(MutationResult::Batch(_)) => {
                Err(ServiceError::State("unexpected batch mutation result"))
            }
            WriteOutcome::Conflict(conflict) => {
                // A purge conflict needs no payload merge: either the record
                // changed (version conflict: refresh and retry) or it was
                // already permanently deleted (record_purged: terminal).
                let report = self
                    .read_conflict_report(&conflict, record_id, start_generation)
                    .await?;
                self.check_generation(start_generation)?;
                Ok(SaveOutcome::Conflict(report))
            }
        }
    }

    /// Writes a new shared Manifest (categories, tags, shared settings).
    ///
    /// The base version is the Manifest version of the loaded document. A
    /// manifest conflict returns the current Manifest payload so the caller can
    /// merge category/tag changes and retry via [`Self::begin_manifest`] /
    /// [`Self::save_manifest_draft`] (a fresh call to this method would use the
    /// same stale base again).
    pub async fn save_manifest(&self, payload: ManifestPayload) -> Result<SaveOutcome, ServiceError> {
        let mut draft = self.begin_manifest(payload)?;
        self.save_manifest_draft(&mut draft).await
    }

    /// Starts a Manifest draft from the desired payload and the loaded
    /// document's current Manifest version.
    pub fn begin_manifest(&self, payload: ManifestPayload) -> Result<ManifestDraft, ServiceError> {
        let generation = self.ensure_editable()?;
        payload.validate().map_err(ServiceError::Client)?;
        let base_manifest_version = self
            .engine
            .with_vault(SyncedVault::manifest_version)
            .ok_or(ServiceError::NoDocument)?
            .ok_or(ServiceError::NoDocument)?;
        Ok(ManifestDraft {
            payload,
            base_manifest_version,
            prepared: None,
            generation,
        })
    }

    /// Submits a Manifest draft, rebasing [`ManifestDraft::base_manifest_version`]
    /// from the typed conflict so the caller can merge and retry.
    pub async fn save_manifest_draft(
        &self,
        draft: &mut ManifestDraft,
    ) -> Result<SaveOutcome, ServiceError> {
        let start_generation = self.ensure_editable()?;
        if draft.generation != start_generation {
            return Err(ServiceError::SessionChanged);
        }
        draft
            .payload
            .validate()
            .map_err(ServiceError::Client)?;
        // Same retry contract as save_draft: an unchanged draft replays the
        // identical bytes under the same idempotency key.
        let mutation = match draft.take_cached_request() {
            Some(prepared) => prepared,
            None => {
                let keys = self.copy_keys()?;
                let prepared = Arc::new(PreparedMutation::prepare_manifest(
                    &keys,
                    &draft.payload,
                    draft.base_manifest_version,
                )?);
                drop(keys);
                draft.prepared = Some(CachedManifestRequest {
                    mutation: prepared.clone(),
                    sealed_payload: draft.payload.clone(),
                    base_manifest_version: draft.base_manifest_version,
                });
                prepared
            }
        };
        let outcome = match self.submit_mutation(mutation, start_generation).await {
            Ok(outcome) => outcome,
            Err(error) => {
                if !error.is_retryable() {
                    draft.prepared = None;
                }
                return Err(error);
            }
        };
        match outcome {
            WriteOutcome::Applied(MutationResult::Single(response)) => {
                draft.prepared = None;
                let vault_revision = self
                    .refresh_after_write(start_generation, response.vault_revision)
                    .await?;
                Ok(SaveOutcome::Applied {
                    record_version: response.record_version,
                    vault_revision,
                })
            }
            WriteOutcome::Applied(MutationResult::Batch(_)) => {
                draft.prepared = None;
                Err(ServiceError::State("unexpected batch mutation result"))
            }
            WriteOutcome::Conflict(conflict) => {
                draft.prepared = None;
                let report = self
                    .read_conflict_report(&conflict, MANIFEST_RECORD_ID, start_generation)
                    .await?;
                self.check_generation(start_generation)?;
                match report.kind {
                    ConflictKind::Manifest => {
                        draft.base_manifest_version = report.current_version;
                    }
                    // The Manifest record cannot be purged; a record-version
                    // conflict on it can only be reported as a Manifest
                    // conflict, and Purged is impossible here.
                    ConflictKind::Version | ConflictKind::Purged => {}
                }
                Ok(SaveOutcome::Conflict(report))
            }
        }
    }

    async fn submit_mutation(
        &self,
        mutation: Arc<PreparedMutation>,
        start_generation: u64,
    ) -> Result<WriteOutcome<MutationResult>, ServiceError> {
        let client = self.session.client().clone();
        self.execute_authed(start_generation, move |token| {
            let client = client.clone();
            let mutation = mutation.clone();
            Box::pin(async move { mutation.submit(&client, token.expose_secret()).await })
        })
        .await
    }

    /// Refresh after an applied write and validate the captured session.
    ///
    /// The write already committed, so an ordinary refresh failure is not a
    /// failed save: the engine status (`Reconnecting`/`SnapshotRequired`) and
    /// the write task's follow-up `StatusChanged` event tell the caller to
    /// show "saved, still syncing". A `SnapshotRequired` result gets one
    /// compensating `sync_once`. A lock/re-login during the write or refresh
    /// instead discards the result with `SessionLocked`/`SessionChanged` so
    /// no stale success is reported for a dead session. Returns the document
    /// revision, falling back to the server response revision when the
    /// follow-up refresh could not run.
    async fn refresh_after_write(
        &self,
        start_generation: u64,
        fallback: u64,
    ) -> Result<u64, ServiceError> {
        self.check_generation(start_generation)?;
        let mut refreshed = self.engine.sync_incremental().await;
        if matches!(refreshed, Err(SyncError::SnapshotRequired)) {
            self.check_generation(start_generation)?;
            refreshed = self.engine.sync_once().await;
        }
        let applied = match refreshed {
            Ok(_) => true,
            Err(SyncError::SessionChanged) => return Err(ServiceError::SessionChanged),
            Err(SyncError::SessionLocked) => return Err(ServiceError::SessionLocked),
            Err(_) => false,
        };
        self.check_generation(start_generation)?;
        if applied {
            Ok(self.engine.revision().unwrap_or(fallback))
        } else {
            Ok(fallback)
        }
    }

    /// Reads the current record or manifest named by a typed conflict and
    /// builds a safe report. Performs one authenticated GET with a single
    /// token-refresh retry and validates the captured session generation.
    async fn read_conflict_report(
        &self,
        conflict: &WriteConflict,
        fallback_record_id: [u8; ID_LEN],
        start_generation: u64,
    ) -> Result<ConflictReport, ServiceError> {
        let conflict_kind = conflict.kind();
        // Always read the record this operation actually wrote. Never fall
        // back to "the first detail in the response": a stray detail would make
        // the caller rebase a draft onto another record's version.
        let target_record_id = match conflict_kind {
            ConflictKind::Manifest => MANIFEST_RECORD_ID,
            ConflictKind::Version | ConflictKind::Purged => fallback_record_id,
        };
        let detail = conflict
            .conflicts()
            .iter()
            .find(|detail| detail.record_id == target_record_id);
        let current_revision = detail.map_or(0, |detail| detail.current_revision);
        let (current_version, decoded) = self
            .read_record(target_record_id, start_generation)
            .await?;
        self.check_generation(start_generation)?;
        // A 409 version_conflict can race with another client's purge before
        // this read-back. The tombstone is terminal regardless of the status
        // code class that triggered the read, so normalize it to Purged and
        // never let callers rebase/stage a retry onto a tombstone version.
        let (kind, current_title, current_payload) = match decoded {
            DecodedRecord::Entry(payload) => (
                conflict_kind,
                payload.title.clone(),
                ConflictPayload::Entry(payload),
            ),
            DecodedRecord::Manifest(payload) => (
                conflict_kind,
                String::new(),
                ConflictPayload::Manifest(payload),
            ),
            DecodedRecord::PurgeTombstone(_) => {
                (ConflictKind::Purged, String::new(), ConflictPayload::Tombstone)
            }
        };
        Ok(ConflictReport {
            kind,
            record_id: target_record_id,
            current_version,
            current_revision,
            current_title,
            current_payload,
        })
    }

    async fn read_record(
        &self,
        record_id: [u8; ID_LEN],
        start_generation: u64,
    ) -> Result<(u64, DecodedRecord), ServiceError> {
        let keys = Arc::new(self.copy_keys()?);
        let client = self.session.client().clone();
        let (record, decoded) = self
            .execute_authed(start_generation, move |token| {
                let client = client.clone();
                let keys = keys.clone();
                Box::pin(async move {
                    read_current_record(&client, token.expose_secret(), &keys, record_id).await
                })
            })
            .await?;
        Ok((record.record_version, decoded))
    }
}

/// Local copy of an entry payload for editing; secret fields stay zeroizing.
fn duplicate_entry_payload(payload: &EntryPayload) -> EntryPayload {
    EntryPayload {
        schema_version: payload.schema_version,
        record_kind: payload.record_kind,
        id: payload.id.clone(),
        title: payload.title.clone(),
        username: payload.username.clone(),
        password: Zeroizing::new(payload.password.as_str().to_owned()),
        url: payload.url.clone(),
        api_key: Zeroizing::new(payload.api_key.as_str().to_owned()),
        api_endpoint: payload.api_endpoint.clone(),
        notes: payload.notes.clone(),
        category: payload.category.clone(),
        tags: payload.tags.clone(),
        favorite: payload.favorite,
        created: payload.created,
        updated: payload.updated,
        deleted: payload.deleted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn facade_types_are_send_sync() {
        assert_send_sync::<RemoteVaultService>();
        assert_send_sync::<ServiceStatus>();
        assert_send_sync::<ServiceError>();
        assert_send_sync::<OpenReport>();
        assert_send_sync::<Draft>();
        assert_send_sync::<ConflictReport>();
    }

    #[test]
    fn sync_errors_map_to_facade_errors() {
        assert!(matches!(
            ServiceError::from(SyncError::SessionLocked),
            ServiceError::SessionLocked
        ));
        assert!(matches!(
            ServiceError::from(SyncError::SessionChanged),
            ServiceError::SessionChanged
        ));
        assert!(matches!(
            ServiceError::from(SyncError::NoDocument),
            ServiceError::NoDocument
        ));
        assert!(matches!(
            ServiceError::from(SyncError::Inactive(VaultState::Migrating)),
            ServiceError::Inactive(VaultState::Migrating)
        ));
        assert!(matches!(
            ServiceError::from(SyncError::State("bad")),
            ServiceError::State("bad")
        ));
        assert!(matches!(
            ServiceError::from(SyncError::RestoreRequired),
            ServiceError::Sync(SyncError::RestoreRequired)
        ));
        let error = ServiceError::State("reason");
        assert!(!error.is_session_lost());
        assert!(!error.is_retryable());
        assert!(error.restore_requirement().is_none());
        assert!(ServiceError::SessionLocked.is_session_lost());
        assert!(ServiceError::SessionChanged.is_session_lost());
        assert!(ServiceError::SessionLocked.is_stale_session_result());
        assert!(ServiceError::SessionChanged.is_stale_session_result());
        assert!(
            ServiceError::Client(ClientError::SessionState("session changed"))
                .is_stale_session_result()
        );
        assert!(!ServiceError::State("reason").is_stale_session_result());
        assert!(!ServiceError::Protocol("reason").is_stale_session_result());
    }
}
