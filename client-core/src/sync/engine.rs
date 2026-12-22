//! Snapshot/delta synchronization engine with generation-bound session
//! integration and strict checkpoint commits.
//!
//! Network awaits never hold the engine state mutex or any VaultKeys snapshot.
//! Every request captures the session generation with the access token, uses
//! single-flight refresh exactly once on token_expired, and maps fatal session
//! errors through the generation-aware SessionManager path. In-memory document
//! installs and checkpoint stores are verified against the captured generation
//! inside the state lock before committing.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::future::BoxFuture;
use pnb_protocol::ID_LEN;
use pnb_protocol::api::{
    DeltaResponse, SnapshotResponse, VaultNotification, VaultState, VaultSummary,
};
use tokio::sync::Mutex as AsyncMutex;

use super::realtime::RealtimeControl;
use super::vault::{StagedDeltaPage, SyncedVault};
use super::{
    RestoreReason, RestoreRequirement, SyncError, SyncReport, SyncStatus,
};
use crate::api::SecretString;
use crate::error::{ClientError, codes};
use crate::record_codec::open_record;
use crate::session::{LockReason, SessionInfo, SessionManager};
use crate::sync_checkpoint::{
    MAX_SYNC_CHECKPOINT_RECORDS, SyncCheckpoint, SyncStateStore,
};
use crate::vault_keys::VaultKeys;

const MAX_SNAPSHOT_REQUIRED_RETRIES: usize = 3;

/// Configuration for SyncEngine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncEngineConfig {
    /// Snapshot/delta soft page limit passed to the typed data queries.
    pub page_limit: u32,
    /// Maximum wait per WebSocket notification poll. Must be non-zero and no
    /// more than 30 seconds so queued Pong replies are flushed well inside the
    /// server Ping/idle windows.
    pub ws_poll_timeout: Duration,
    /// Fallback HTTPS poll interval (default 45 seconds, safe range 30-60s for
    /// production; tests may use a short interval). Must be non-zero.
    pub fallback_poll_interval: Duration,
    /// Initial reconnect backoff delay. Must be non-zero and <= max delay.
    pub reconnect_base_delay: Duration,
    /// Maximum reconnect backoff delay. Must be non-zero.
    pub reconnect_max_delay: Duration,
    /// Enables WebSocket notification driving. When false the engine only
    /// performs fallback polling.
    pub websocket_enabled: bool,
}

impl Default for SyncEngineConfig {
    fn default() -> Self {
        Self {
            page_limit: 500,
            ws_poll_timeout: Duration::from_secs(20),
            fallback_poll_interval: Duration::from_secs(45),
            reconnect_base_delay: Duration::from_millis(250),
            reconnect_max_delay: Duration::from_secs(5),
            websocket_enabled: true,
        }
    }
}

impl SyncEngineConfig {
    /// Validates all configuration bounds with fixed safe errors.
    pub fn validate(&self) -> Result<(), SyncError> {
        if self.page_limit == 0 {
            return Err(SyncError::InvalidConfig("page_limit must be positive"));
        }
        if self.ws_poll_timeout.is_zero() || self.ws_poll_timeout > Duration::from_secs(30) {
            return Err(SyncError::InvalidConfig(
                "ws_poll_timeout must be positive and at most 30 seconds",
            ));
        }
        if self.fallback_poll_interval.is_zero() {
            return Err(SyncError::InvalidConfig(
                "fallback_poll_interval must be positive",
            ));
        }
        if self.reconnect_base_delay.is_zero() || self.reconnect_max_delay.is_zero() {
            return Err(SyncError::InvalidConfig(
                "reconnect delays must be positive",
            ));
        }
        if self.reconnect_base_delay > self.reconnect_max_delay {
            return Err(SyncError::InvalidConfig(
                "reconnect_base_delay must not exceed reconnect_max_delay",
            ));
        }
        Ok(())
    }
}

struct EngineState {
    status: SyncStatus,
    vault: Option<SyncedVault>,
    bound_generation: Option<u64>,
    restore_requirement: Option<RestoreRequirement>,
}

impl EngineState {
    fn new(initial_status: SyncStatus) -> Self {
        Self {
            status: initial_status,
            vault: None,
            bound_generation: None,
            restore_requirement: None,
        }
    }
}

pub(super) struct SyncEngineInner {
    pub(super) session: SessionManager,
    pub(super) store: Arc<dyn SyncStateStore>,
    pub(super) config: SyncEngineConfig,
    state: Mutex<EngineState>,
    pub(super) sync_gate: AsyncMutex<()>,
    pub(super) realtime: Mutex<Option<Arc<RealtimeControl>>>,
}

/// Cloneable, Send + Sync synchronization engine handle with redacted Debug.
#[derive(Clone)]
pub struct SyncEngine {
    pub(super) inner: Arc<SyncEngineInner>,
}

impl SyncEngine {
    /// Builds an engine after validating the configuration.
    pub fn new(
        session: SessionManager,
        store: Arc<dyn SyncStateStore>,
        config: SyncEngineConfig,
    ) -> Result<Self, SyncError> {
        config.validate()?;
        let initial_status = if session.is_unlocked() {
            SyncStatus::FullSync
        } else {
            SyncStatus::Locked
        };
        Ok(Self {
            inner: Arc::new(SyncEngineInner {
                session,
                store,
                config,
                state: Mutex::new(EngineState::new(initial_status)),
                sync_gate: AsyncMutex::new(()),
                realtime: Mutex::new(None),
            }),
        })
    }

    /// Builds an engine with the default configuration.
    pub fn with_default_config(
        session: SessionManager,
        store: Arc<dyn SyncStateStore>,
    ) -> Result<Self, SyncError> {
        Self::new(session, store, SyncEngineConfig::default())
    }

    #[must_use]
    pub fn config(&self) -> &SyncEngineConfig {
        &self.inner.config
    }

    #[must_use]
    pub fn session(&self) -> &SessionManager {
        &self.inner.session
    }

    fn lock_state(&self) -> MutexGuard<'_, EngineState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn normalize_locked(&self, state: &mut EngineState) {
        let unlocked = self.inner.session.is_unlocked();
        if !unlocked {
            state.vault = None;
            state.bound_generation = None;
            state.restore_requirement = None;
            state.status = SyncStatus::Locked;
            return;
        }
        let current_generation = self.inner.session.generation();
        if let Some(bound) = state.bound_generation {
            if bound != current_generation {
                state.vault = None;
                state.bound_generation = None;
                state.restore_requirement = None;
                state.status = SyncStatus::FullSync;
            }
        } else if state.vault.is_some() {
            state.vault = None;
            state.restore_requirement = None;
            state.status = SyncStatus::FullSync;
        } else if state.status == SyncStatus::Locked {
            state.status = SyncStatus::FullSync;
        }
    }

    /// Current synchronization state, normalized against the live session.
    #[must_use]
    pub fn status(&self) -> SyncStatus {
        let mut state = self.lock_state();
        self.normalize_locked(&mut state);
        state.status
    }

    /// Applied revision cursor of the current document, if any.
    #[must_use]
    pub fn revision(&self) -> Option<u64> {
        self.with_vault(|vault| vault.applied_revision())
    }

    /// Restore epoch of the current document, if any.
    #[must_use]
    pub fn restore_epoch(&self) -> Option<[u8; ID_LEN]> {
        self.with_vault(|vault| vault.restore_epoch())
    }

    /// Safe metadata explaining why RestoreRequired is active.
    #[must_use]
    pub fn restore_requirement(&self) -> Option<RestoreRequirement> {
        let mut state = self.lock_state();
        self.normalize_locked(&mut state);
        state.restore_requirement.clone()
    }

    /// Runs a short synchronous read closure against the loaded vault.
    ///
    /// The state mutex is held for the closure only; callers must not await or
    /// perform network I/O inside it.
    pub fn with_vault<R>(&self, f: impl FnOnce(&SyncedVault) -> R) -> Option<R> {
        let mut state = self.lock_state();
        self.normalize_locked(&mut state);
        state.vault.as_ref().map(f)
    }

    /// Clears only the in-memory document, tombstones, restore requirement and
    /// bound generation while retaining the stored high-water checkpoint.
    pub fn clear(&self) {
        let mut state = self.lock_state();
        let unlocked = self.inner.session.is_unlocked();
        state.vault = None;
        state.bound_generation = None;
        state.restore_requirement = None;
        state.status = if unlocked {
            SyncStatus::FullSync
        } else {
            SyncStatus::Locked
        };
    }

    /// Explicitly clears the stored high-water checkpoint (for logout/account
    /// deletion paths). On store failure the old state and store are retained.
    pub fn clear_checkpoint(&self) -> Result<(), SyncError> {
        let mut state = self.lock_state();
        self.inner
            .store
            .clear()
            .map_err(SyncError::Store)?;
        state.vault = None;
        state.bound_generation = None;
        state.restore_requirement = None;
        state.status = if self.inner.session.is_unlocked() {
            SyncStatus::FullSync
        } else {
            SyncStatus::Locked
        };
        Ok(())
    }

    pub(super) fn mark_locked_clear(&self) {
        let mut state = self.lock_state();
        state.vault = None;
        state.bound_generation = None;
        state.restore_requirement = None;
        state.status = SyncStatus::Locked;
    }

    pub(super) fn invalidate_expected(&self, expected_generation: u64) -> SyncError {
        let unlocked = self.inner.session.is_unlocked();
        let current_generation = self.inner.session.generation();
        let mut state = self.lock_state();
        let bound_to_newer = unlocked
            && current_generation != expected_generation
            && state.bound_generation == Some(current_generation);
        if !bound_to_newer
            && (state.bound_generation.is_none()
                || state.bound_generation == Some(expected_generation)
                || !unlocked
                || current_generation != expected_generation)
        {
            state.vault = None;
            state.bound_generation = None;
            state.restore_requirement = None;
            state.status = if unlocked {
                SyncStatus::FullSync
            } else {
                SyncStatus::Locked
            };
        }
        if unlocked {
            SyncError::SessionChanged
        } else {
            SyncError::SessionLocked
        }
    }

    pub(super) fn check_generation_for(
        &self,
        expected_generation: u64,
    ) -> Result<(), SyncError> {
        let session = &self.inner.session;
        if !session.is_unlocked() {
            self.mark_locked_clear();
            return Err(SyncError::SessionLocked);
        }
        if session.generation() != expected_generation {
            let _ = self.invalidate_expected(expected_generation);
            return Err(SyncError::SessionChanged);
        }
        Ok(())
    }

    fn capture_access_token_for(
        &self,
        expected_generation: u64,
    ) -> Result<(SecretString, u64), SyncError> {
        let session = &self.inner.session;
        let Some((token, generation)) = session.access_token_with_generation() else {
            self.mark_locked_clear();
            return Err(SyncError::SessionLocked);
        };
        if generation != expected_generation {
            drop(token);
            let _ = self.invalidate_expected(expected_generation);
            return Err(if session.is_unlocked() {
                SyncError::SessionChanged
            } else {
                SyncError::SessionLocked
            });
        }
        Ok((token, generation))
    }

    pub(super) fn capture_session_start(&self) -> Result<(u64, SessionInfo), SyncError> {
        let session = &self.inner.session;
        let Some((token, generation)) = session.access_token_with_generation() else {
            self.mark_locked_clear();
            return Err(SyncError::SessionLocked);
        };
        drop(token);
        let info = match session.info() {
            Some(info) => info,
            None => {
                self.mark_locked_clear();
                return Err(SyncError::SessionLocked);
            }
        };
        if !session.is_unlocked() || session.generation() != generation {
            if !session.is_unlocked() {
                self.mark_locked_clear();
                return Err(SyncError::SessionLocked);
            }
            let _ = self.invalidate_expected(generation);
            return Err(SyncError::SessionChanged);
        }
        let mut state = self.lock_state();
        self.normalize_locked(&mut state);
        Ok((generation, info))
    }

    fn copy_keys_for(&self, expected_generation: u64) -> Result<VaultKeys, SyncError> {
        self.check_generation_for(expected_generation)?;
        let keys = match self.inner.session.copy_vault_keys() {
            Some(keys) => keys,
            None => {
                self.mark_locked_clear();
                return Err(SyncError::SessionLocked);
            }
        };
        self.check_generation_for(expected_generation)?;
        Ok(keys)
    }

    fn sync_session_state_after_failure(&self, observed_generation: u64) {
        let session = &self.inner.session;
        if !session.is_unlocked() {
            self.mark_locked_clear();
        } else if session.generation() != observed_generation {
            let _ = self.invalidate_expected(observed_generation);
        }
    }

    pub(super) fn handle_session_failure(&self, observed_generation: u64, error: &ClientError) {
        if error.is_session_fatal()
            && self
                .inner
                .session
                .handle_session_error(observed_generation, error)
        {
            self.mark_locked_clear();
            return;
        }
        self.sync_session_state_after_failure(observed_generation);
    }

    pub(super) fn mark_reconnecting(&self) {
        let mut state = self.lock_state();
        if !matches!(
            state.status,
            SyncStatus::Locked | SyncStatus::RestoreRequired | SyncStatus::Inactive(_)
        ) {
            state.status = SyncStatus::Reconnecting;
        }
    }

    pub(super) fn mark_failure_status(&self, error: &SyncError, start_generation: u64) {
        if let SyncError::Client(client) = error
            && (client.is_session_fatal() || client.is_token_expired())
        {
            self.sync_session_state_after_failure(start_generation);
            return;
        }
        if error.is_session_fatal() {
            return;
        }
        let session = &self.inner.session;
        if !session.is_unlocked() {
            self.mark_locked_clear();
            return;
        }
        if session.generation() != start_generation {
            let _ = self.invalidate_expected(start_generation);
            return;
        }
        let mut state = self.lock_state();
        state.status = match error {
            SyncError::Client(client) if client.is_retryable() => SyncStatus::Reconnecting,
            _ => SyncStatus::Error,
        };
    }

    pub(super) async fn execute_authed<T, F>(
        &self,
        expected_generation: u64,
        mut call: F,
    ) -> Result<T, SyncError>
    where
        T: Send,
        F: FnMut(SecretString) -> BoxFuture<'static, Result<T, ClientError>>,
    {
        let (token, generation) = self.capture_access_token_for(expected_generation)?;
        let failed_token = SecretString::new(token.expose_secret().to_owned());
        let first = call(token).await;
        match first {
            Ok(value) => {
                self.check_generation_for(generation)?;
                Ok(value)
            }
            Err(error) if error.is_token_expired() => {
                let refreshed = match self
                    .inner
                    .session
                    .refresh_after_token_expired(failed_token.expose_secret())
                    .await
                {
                    Ok(token) => token,
                    Err(refresh_error) => {
                        self.handle_session_failure(generation, &refresh_error);
                        return Err(SyncError::Client(refresh_error));
                    }
                };
                self.check_generation_for(generation)?;
                let second = call(refreshed).await;
                match second {
                    Ok(value) => {
                        self.check_generation_for(generation)?;
                        Ok(value)
                    }
                    Err(error) if error.is_token_expired() => {
                        self.inner.session.lock(LockReason::RefreshFailure);
                        self.mark_locked_clear();
                        Err(SyncError::Client(error))
                    }
                    Err(error) => {
                        self.handle_session_failure(generation, &error);
                        Err(SyncError::Client(error))
                    }
                }
            }
            Err(error) => {
                self.handle_session_failure(generation, &error);
                Err(SyncError::Client(error))
            }
        }
    }

    async fn fetch_summary(
        &self,
        expected_generation: u64,
        vault_id: [u8; ID_LEN],
    ) -> Result<VaultSummary, SyncError> {
        let client = self.inner.session.client().clone();
        self.execute_authed(expected_generation, move |token| {
            let client = client.clone();
            Box::pin(async move {
                client.get_vault(token.expose_secret(), vault_id).await
            })
        })
        .await
    }

    async fn fetch_snapshot_page(
        &self,
        expected_generation: u64,
        vault_id: [u8; ID_LEN],
        snapshot_revision: u64,
        after_record_id: Option<[u8; ID_LEN]>,
        limit: u32,
    ) -> Result<SnapshotResponse, SyncError> {
        let client = self.inner.session.client().clone();
        self.execute_authed(expected_generation, move |token| {
            let client = client.clone();
            Box::pin(async move {
                client
                    .snapshot(
                        token.expose_secret(),
                        vault_id,
                        snapshot_revision,
                        after_record_id,
                        limit,
                    )
                    .await
            })
        })
        .await
    }

    async fn fetch_delta_page(
        &self,
        expected_generation: u64,
        vault_id: [u8; ID_LEN],
        since: u64,
        limit: u32,
    ) -> Result<DeltaResponse, SyncError> {
        let client = self.inner.session.client().clone();
        self.execute_authed(expected_generation, move |token| {
            let client = client.clone();
            Box::pin(async move {
                client
                    .delta(token.expose_secret(), vault_id, since, limit)
                    .await
            })
        })
        .await
    }

    fn load_checkpoint(&self) -> Result<Option<SyncCheckpoint>, SyncError> {
        let _state = self.lock_state();
        match self.inner.store.load() {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => SyncCheckpoint::decode(bytes.as_slice())
                .map(Some)
                .map_err(SyncError::Checkpoint),
            Err(error) => Err(SyncError::Store(error)),
        }
    }

    fn notification_checkpoint(
        &self,
        info: &SessionInfo,
        start_generation: u64,
    ) -> Result<SyncCheckpoint, SyncError> {
        let checkpoint = match self.load_checkpoint() {
            Ok(Some(checkpoint)) => checkpoint,
            Ok(None) => {
                let error =
                    SyncError::InvalidData("missing sync checkpoint for epoch change");
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            Err(error) => {
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
        };
        let origin = self.inner.session.endpoint_origin().to_owned();
        if !checkpoint.matches_binding(&origin, info.account_id, info.vault_id) {
            let error = SyncError::InvalidData("sync checkpoint binding mismatch");
            self.mark_failure_status(&error, start_generation);
            return Err(error);
        }
        Ok(checkpoint)
    }

    fn make_checkpoint(
        &self,
        info: &SessionInfo,
        restore_epoch: [u8; ID_LEN],
        applied_revision: u64,
        record_versions: BTreeMap<[u8; ID_LEN], u64>,
    ) -> Result<SyncCheckpoint, SyncError> {
        SyncCheckpoint::new(
            self.inner.session.endpoint_origin().to_owned(),
            info.account_id,
            info.vault_id,
            info.key_version,
            info.password_generation,
            info.recovery_generation,
            restore_epoch,
            applied_revision,
            record_versions,
        )
        .map_err(SyncError::Checkpoint)
    }

    fn build_restore_requirement(
        &self,
        reason: RestoreReason,
        checkpoint: &SyncCheckpoint,
        info: &SessionInfo,
        observed_restore_epoch: [u8; ID_LEN],
        observed_revision: u64,
    ) -> RestoreRequirement {
        RestoreRequirement {
            reason,
            stored_restore_epoch: checkpoint.restore_epoch(),
            observed_restore_epoch,
            stored_applied_revision: checkpoint.applied_revision(),
            observed_revision,
            stored_key_version: checkpoint.key_version(),
            observed_key_version: info.key_version,
            stored_password_generation: checkpoint.password_generation(),
            observed_password_generation: info.password_generation,
            stored_recovery_generation: checkpoint.recovery_generation(),
            observed_recovery_generation: info.recovery_generation,
        }
    }

    fn enter_restore_required(&self, requirement: RestoreRequirement) -> SyncError {
        let mut state = self.lock_state();
        state.status = SyncStatus::RestoreRequired;
        state.restore_requirement = Some(requirement);
        SyncError::RestoreRequired
    }

    fn enter_inactive(&self, vault_state: VaultState) -> SyncError {
        let mut state = self.lock_state();
        state.status = SyncStatus::Inactive(vault_state);
        SyncError::Inactive(vault_state)
    }

    /// Performs a full snapshot sync. An explicit full sync while
    /// RestoreRequired is rejected without clearing stored high-water.
    pub async fn full_sync(&self) -> Result<SyncReport, SyncError> {
        let _gate = self.inner.sync_gate.lock().await;
        if self.status() == SyncStatus::RestoreRequired {
            return Err(SyncError::RestoreRequired);
        }
        self.full_sync_locked().await
    }

    async fn full_sync_locked(&self) -> Result<SyncReport, SyncError> {
        let (start_generation, info) = self.capture_session_start()?;
        {
            let mut state = self.lock_state();
            state.status = SyncStatus::FullSync;
        }
        let checkpoint = match self.load_checkpoint() {
            Ok(checkpoint) => checkpoint,
            Err(error) => {
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
        };
        let origin = self.inner.session.endpoint_origin().to_owned();
        let mut snapshot_required_retries = 0usize;

        'summary: loop {
            let summary = match self
                .fetch_summary(start_generation, info.vault_id)
                .await
            {
                Ok(summary) => summary,
                Err(error) => {
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            };
            self.check_generation_for(start_generation)?;
            if summary.vault_id != info.vault_id || summary.key_version != info.key_version {
                let error = SyncError::InvalidData(
                    "vault summary does not match the unlocked vault keys",
                );
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            if summary.current_revision < summary.min_retained_revision {
                let error =
                    SyncError::InvalidData("vault summary revision is below retention floor");
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            let same_binding = checkpoint.as_ref().is_some_and(|checkpoint| {
                checkpoint.matches_binding(&origin, info.account_id, info.vault_id)
            });

            if summary.state != VaultState::Active {
                if summary.state == VaultState::Restoring
                    && let Some(checkpoint) = checkpoint.as_ref().filter(|_| same_binding)
                    && checkpoint.restore_epoch() != summary.restore_epoch
                {
                    let requirement = self.build_restore_requirement(
                        RestoreReason::RestoreEpochChanged,
                        checkpoint,
                        &info,
                        summary.restore_epoch,
                        summary.current_revision,
                    );
                    return Err(self.enter_restore_required(requirement));
                }
                return Err(self.enter_inactive(summary.state));
            }

            if let Some(checkpoint) = checkpoint.as_ref().filter(|_| same_binding) {
                if checkpoint.restore_epoch() != summary.restore_epoch {
                    let requirement = self.build_restore_requirement(
                        RestoreReason::RestoreEpochChanged,
                        checkpoint,
                        &info,
                        summary.restore_epoch,
                        summary.current_revision,
                    );
                    return Err(self.enter_restore_required(requirement));
                }
                if !checkpoint.matches_key_version(info.key_version) {
                    let requirement = self.build_restore_requirement(
                        RestoreReason::KeyVersionMismatch,
                        checkpoint,
                        &info,
                        summary.restore_epoch,
                        summary.current_revision,
                    );
                    return Err(self.enter_restore_required(requirement));
                }
                if checkpoint
                    .generations_regressed(info.password_generation, info.recovery_generation)
                {
                    let requirement = self.build_restore_requirement(
                        RestoreReason::GenerationRegression,
                        checkpoint,
                        &info,
                        summary.restore_epoch,
                        summary.current_revision,
                    );
                    return Err(self.enter_restore_required(requirement));
                }
                if summary.current_revision < checkpoint.applied_revision() {
                    let requirement = self.build_restore_requirement(
                        RestoreReason::RevisionRegression,
                        checkpoint,
                        &info,
                        summary.restore_epoch,
                        summary.current_revision,
                    );
                    return Err(self.enter_restore_required(requirement));
                }
            }

            let snapshot_revision = summary.current_revision;
            if snapshot_revision == 0 {
                let error = SyncError::InvalidData("active vault has zero current revision");
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            let mut staging_vault = SyncedVault::new(
                snapshot_revision,
                summary.restore_epoch,
                summary.min_retained_revision,
            );
            let mut after: Option<[u8; ID_LEN]> = None;
            let mut page_count = 0usize;
            let mut total_records = 0usize;

            loop {
                let page_result = self
                    .fetch_snapshot_page(
                        start_generation,
                        info.vault_id,
                        snapshot_revision,
                        after,
                        self.inner.config.page_limit,
                    )
                    .await;
                let page = match page_result {
                    Ok(page) => page,
                    Err(SyncError::Client(error))
                        if is_snapshot_required_error(&error) =>
                    {
                        if snapshot_required_retries < MAX_SNAPSHOT_REQUIRED_RETRIES {
                            snapshot_required_retries = snapshot_required_retries
                                .saturating_add(1);
                            continue 'summary;
                        }
                        let error = SyncError::Client(error);
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                    Err(error) => {
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                };
                self.check_generation_for(start_generation)?;
                if page.snapshot_revision != snapshot_revision
                    || page.restore_epoch != summary.restore_epoch
                    || page.min_retained_revision != summary.min_retained_revision
                {
                    let error = SyncError::InvalidData(
                        "snapshot page metadata does not match the fixed snapshot",
                    );
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
                page_count = page_count.saturating_add(1);
                let keys = match self.copy_keys_for(start_generation) {
                    Ok(keys) => keys,
                    Err(error) => return Err(error),
                };
                let mut page_last_id: Option<[u8; ID_LEN]> = None;
                for record in page.records {
                    if let Some(previous) = page_last_id.as_ref().or(after.as_ref())
                        && record.record_id <= *previous
                    {
                        let error = SyncError::InvalidData(
                            "snapshot records are not strictly ascending",
                        );
                        drop(keys);
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                    let decoded = match open_record(&keys, &record) {
                        Ok(decoded) => decoded,
                        Err(_) => {
                            let error = SyncError::InvalidData(
                                "snapshot record failed authentication or validation",
                            );
                            drop(keys);
                            self.mark_failure_status(&error, start_generation);
                            return Err(error);
                        }
                    };
                    page_last_id = Some(record.record_id);
                    total_records = total_records.saturating_add(1);
                    if total_records > MAX_SYNC_CHECKPOINT_RECORDS {
                        let error =
                            SyncError::InvalidData("snapshot exceeds the maximum record count");
                        drop(keys);
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                    if let Err(error) = staging_vault.stage_snapshot_record(record, decoded) {
                        drop(keys);
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                }
                drop(keys);
                if page.has_more {
                    let Some(next_after) = page.next_after_record_id else {
                        let error = SyncError::InvalidData(
                            "snapshot has_more requires next_after_record_id",
                        );
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    };
                    let Some(last_id) = page_last_id else {
                        let error =
                            SyncError::InvalidData("snapshot has_more with an empty page");
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    };
                    if next_after != last_id {
                        let error = SyncError::InvalidData(
                            "snapshot next_after_record_id does not match the page tail",
                        );
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                    after = Some(next_after);
                } else {
                    if page.next_after_record_id.is_some() {
                        let error = SyncError::InvalidData(
                            "snapshot without has_more must not include next_after_record_id",
                        );
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                    break;
                }
            }

            if let Err(error) = staging_vault.finish_snapshot() {
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }

            if let Some(checkpoint) = checkpoint.as_ref().filter(|_| same_binding) {
                for (&record_id, &stored_version) in checkpoint.record_versions() {
                    match staging_vault.record_version(record_id) {
                        None => {
                            let requirement = self.build_restore_requirement(
                                RestoreReason::MissingCheckpointRecord,
                                checkpoint,
                                &info,
                                summary.restore_epoch,
                                summary.current_revision,
                            );
                            return Err(self.enter_restore_required(requirement));
                        }
                        Some(version) if version < stored_version => {
                            let requirement = self.build_restore_requirement(
                                RestoreReason::RevisionRegression,
                                checkpoint,
                                &info,
                                summary.restore_epoch,
                                summary.current_revision,
                            );
                            return Err(self.enter_restore_required(requirement));
                        }
                        Some(_) => {}
                    }
                }
                let mut mismatch = false;
                {
                    let mut state = self.lock_state();
                    self.normalize_locked(&mut state);
                    if let Some(current) = state.vault.as_ref() {
                        for (&record_id, &stored_version) in checkpoint.record_versions() {
                            if staging_vault.record_version(record_id) == Some(stored_version)
                                && let (Some(current_record), Some(staged_record)) =
                                    (current.record(record_id), staging_vault.record(record_id))
                                && current_record != staged_record
                            {
                                mismatch = true;
                                break;
                            }
                        }
                    }
                }
                if mismatch {
                    let error = SyncError::InvalidData(
                        "same snapshot record version has different encrypted content",
                    );
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            }

            let record_versions = staging_vault.record_versions();
            let new_checkpoint = match self.make_checkpoint(
                &info,
                summary.restore_epoch,
                snapshot_revision,
                record_versions,
            ) {
                Ok(checkpoint) => checkpoint,
                Err(error) => {
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            };

            let mut state = self.lock_state();
            if !self.inner.session.is_unlocked()
                || self.inner.session.generation() != start_generation
            {
                drop(state);
                if !self.inner.session.is_unlocked() {
                    self.mark_locked_clear();
                    return Err(SyncError::SessionLocked);
                }
                let _ = self.invalidate_expected(start_generation);
                return Err(SyncError::SessionChanged);
            }
            let encoded = match new_checkpoint.encode() {
                Ok(encoded) => encoded,
                Err(checkpoint_error) => {
                    drop(state);
                    let error = SyncError::Checkpoint(checkpoint_error);
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            };
            if let Err(store_error) = self.inner.store.store(encoded.as_slice()) {
                drop(state);
                let error = SyncError::Store(store_error);
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            state.vault = Some(staging_vault);
            state.bound_generation = Some(start_generation);
            state.status = SyncStatus::Ready;
            state.restore_requirement = None;
            drop(state);
            return Ok(SyncReport {
                applied_revision: snapshot_revision,
                pages: page_count,
                records: total_records,
                deduplicated: 0,
                full_sync: true,
            });
        }
    }

    /// Applies incremental delta pages from the current cursor.
    pub async fn sync_incremental(&self) -> Result<SyncReport, SyncError> {
        let _gate = self.inner.sync_gate.lock().await;
        self.sync_incremental_locked().await
    }

    async fn sync_incremental_locked(&self) -> Result<SyncReport, SyncError> {
        let (start_generation, info) = self.capture_session_start()?;
        let (mut cursor, local_epoch) = {
            let mut state = self.lock_state();
            self.normalize_locked(&mut state);
            match state.status {
                SyncStatus::RestoreRequired => return Err(SyncError::RestoreRequired),
                SyncStatus::Inactive(vault_state) => {
                    return Err(SyncError::Inactive(vault_state));
                }
                SyncStatus::Locked => return Err(SyncError::SessionLocked),
                SyncStatus::Error => {
                    return Err(SyncError::State("sync engine is in an error state"));
                }
                SyncStatus::SnapshotRequired => return Err(SyncError::SnapshotRequired),
                _ => {}
            }
            let Some(vault) = state.vault.as_ref() else {
                state.status = SyncStatus::FullSync;
                return Err(SyncError::NoDocument);
            };
            if state.bound_generation != Some(start_generation) {
                state.vault = None;
                state.bound_generation = None;
                state.restore_requirement = None;
                state.status = SyncStatus::FullSync;
                return Err(SyncError::SessionChanged);
            }
            (vault.applied_revision(), vault.restore_epoch())
        };
        let mut current_checkpoint = match self.load_checkpoint() {
            Ok(Some(checkpoint)) => checkpoint,
            Ok(None) => {
                let error = SyncError::InvalidData(
                    "missing sync checkpoint for the loaded document",
                );
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            Err(error) => {
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
        };
        let origin = self.inner.session.endpoint_origin().to_owned();
        if !current_checkpoint.matches_binding(&origin, info.account_id, info.vault_id) {
            let error = SyncError::InvalidData("sync checkpoint binding mismatch");
            self.mark_failure_status(&error, start_generation);
            return Err(error);
        }
        if current_checkpoint.restore_epoch() != local_epoch {
            let requirement = self.build_restore_requirement(
                RestoreReason::RestoreEpochChanged,
                &current_checkpoint,
                &info,
                local_epoch,
                cursor,
            );
            return Err(self.enter_restore_required(requirement));
        }
        if !current_checkpoint.matches_key_version(info.key_version) {
            let requirement = self.build_restore_requirement(
                RestoreReason::KeyVersionMismatch,
                &current_checkpoint,
                &info,
                local_epoch,
                cursor,
            );
            return Err(self.enter_restore_required(requirement));
        }
        if current_checkpoint
            .generations_regressed(info.password_generation, info.recovery_generation)
        {
            let requirement = self.build_restore_requirement(
                RestoreReason::GenerationRegression,
                &current_checkpoint,
                &info,
                local_epoch,
                cursor,
            );
            return Err(self.enter_restore_required(requirement));
        }
        if current_checkpoint.applied_revision() > cursor {
            let requirement = self.build_restore_requirement(
                RestoreReason::RevisionRegression,
                &current_checkpoint,
                &info,
                local_epoch,
                cursor,
            );
            return Err(self.enter_restore_required(requirement));
        }
        if current_checkpoint.applied_revision() < cursor {
            let error = SyncError::InvalidData(
                "stored checkpoint revision is behind the loaded document",
            );
            self.mark_failure_status(&error, start_generation);
            return Err(error);
        }
        {
            let state = self.lock_state();
            let matches = state
                .vault
                .as_ref()
                .is_some_and(|vault| vault.record_versions() == *current_checkpoint.record_versions());
            if !matches {
                drop(state);
                let error = SyncError::InvalidData(
                    "checkpoint record versions do not match the loaded document",
                );
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
        }

        let mut page_count = 0usize;
        let mut total_applied = 0usize;
        let mut total_deduplicated = 0usize;

        loop {
            let since = cursor;
            let response = match self
                .fetch_delta_page(
                    start_generation,
                    info.vault_id,
                    since,
                    self.inner.config.page_limit,
                )
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            };
            self.check_generation_for(start_generation)?;
            if response.restore_epoch != local_epoch
                || response.restore_epoch != current_checkpoint.restore_epoch()
            {
                let requirement = self.build_restore_requirement(
                    RestoreReason::RestoreEpochChanged,
                    &current_checkpoint,
                    &info,
                    response.restore_epoch,
                    response.latest_revision,
                );
                return Err(self.enter_restore_required(requirement));
            }
            if response.snapshot_required {
                let highwater = cursor.max(current_checkpoint.applied_revision());
                if response.latest_revision < highwater {
                    let requirement = self.build_restore_requirement(
                        RestoreReason::RevisionRegression,
                        &current_checkpoint,
                        &info,
                        response.restore_epoch,
                        response.latest_revision,
                    );
                    return Err(self.enter_restore_required(requirement));
                }
                let mut state = self.lock_state();
                state.status = SyncStatus::SnapshotRequired;
                return Err(SyncError::SnapshotRequired);
            }
            if let Err(error) = validate_delta_structure(&response, since) {
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }

            let next_cursor = response.next_cursor;
            let has_more = response.has_more;
            let mut staged = StagedDeltaPage::new();
            let keys = match self.copy_keys_for(start_generation) {
                Ok(keys) => keys,
                Err(error) => return Err(error),
            };
            for revision_record in response.records {
                let record = revision_record.record;
                let decoded = match open_record(&keys, &record) {
                    Ok(decoded) => decoded,
                    Err(_) => {
                        let error = SyncError::InvalidData(
                            "delta record failed authentication or validation",
                        );
                        drop(keys);
                        drop(staged);
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                };
                staged.push(record, decoded);
            }
            drop(keys);

            let mut state = self.lock_state();
            if !self.inner.session.is_unlocked()
                || self.inner.session.generation() != start_generation
            {
                drop(state);
                drop(staged);
                if !self.inner.session.is_unlocked() {
                    self.mark_locked_clear();
                    return Err(SyncError::SessionLocked);
                }
                let _ = self.invalidate_expected(start_generation);
                return Err(SyncError::SessionChanged);
            }
            if state.bound_generation != Some(start_generation) {
                drop(state);
                drop(staged);
                let error = SyncError::SessionChanged;
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            let cursor_matches = state.vault.as_ref().is_some_and(|vault| {
                vault.applied_revision() == since && vault.restore_epoch() == local_epoch
            });
            if !cursor_matches {
                drop(state);
                drop(staged);
                let error =
                    SyncError::InvalidData("loaded document cursor changed during delta sync");
                self.mark_failure_status(&error, start_generation);
                return Err(error);
            }
            {
                let vault = state.vault.as_mut().expect("vault checked above");
                if let Err(error) = vault.validate_delta_page(&mut staged) {
                    drop(state);
                    drop(staged);
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            }
            let applied_count = staged.applied_count();
            let deduplicated_count = staged.deduplicated_count();
            let mut record_versions = current_checkpoint.record_versions().clone();
            for (record_id, version) in staged.final_versions() {
                record_versions.insert(record_id, version);
            }
            let new_checkpoint = match self.make_checkpoint(
                &info,
                local_epoch,
                next_cursor,
                record_versions,
            ) {
                Ok(checkpoint) => checkpoint,
                Err(error) => {
                    drop(state);
                    drop(staged);
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            };
            let checkpoint_changed = new_checkpoint != current_checkpoint;
            if checkpoint_changed {
                let encoded = match new_checkpoint.encode() {
                    Ok(encoded) => encoded,
                    Err(checkpoint_error) => {
                        drop(state);
                        drop(staged);
                        let error = SyncError::Checkpoint(checkpoint_error);
                        self.mark_failure_status(&error, start_generation);
                        return Err(error);
                    }
                };
                if let Err(store_error) = self.inner.store.store(encoded.as_slice()) {
                    drop(state);
                    drop(staged);
                    let error = SyncError::Store(store_error);
                    self.mark_failure_status(&error, start_generation);
                    return Err(error);
                }
            }
            if let Some(vault) = state.vault.as_mut() {
                vault.apply_staged_delta_page(staged, next_cursor);
            }
            state.status = SyncStatus::Ready;
            state.restore_requirement = None;
            drop(state);
            current_checkpoint = new_checkpoint;
            cursor = next_cursor;
            page_count = page_count.saturating_add(1);
            total_applied = total_applied.saturating_add(applied_count);
            total_deduplicated = total_deduplicated.saturating_add(deduplicated_count);
            if !has_more {
                break;
            }
        }

        Ok(SyncReport {
            applied_revision: cursor,
            pages: page_count,
            records: total_applied,
            deduplicated: total_deduplicated,
            full_sync: false,
        })
    }

    /// Runs one sync step according to the current state.
    pub async fn sync_once(&self) -> Result<SyncReport, SyncError> {
        let _gate = self.inner.sync_gate.lock().await;
        self.sync_once_locked().await
    }

    async fn sync_once_locked(&self) -> Result<SyncReport, SyncError> {
        let Some((token, generation)) = self.inner.session.access_token_with_generation() else {
            self.mark_locked_clear();
            return Err(SyncError::SessionLocked);
        };
        drop(token);
        let status = self.status();
        match status {
            SyncStatus::Locked => {
                self.mark_locked_clear();
                Err(SyncError::SessionLocked)
            }
            SyncStatus::RestoreRequired => Err(SyncError::RestoreRequired),
            SyncStatus::Inactive(vault_state) => Err(SyncError::Inactive(vault_state)),
            SyncStatus::Error => {
                Err(SyncError::State("sync engine is in an error state"))
            }
            SyncStatus::SnapshotRequired => self.full_sync_locked().await,
            SyncStatus::FullSync => self.full_sync_locked().await,
            SyncStatus::Ready | SyncStatus::Reconnecting => {
                let has_document = {
                    let state = self.lock_state();
                    state.bound_generation == Some(generation)
                        && state.vault.is_some()
                        && self.inner.session.is_unlocked()
                        && self.inner.session.generation() == generation
                };
                if !has_document {
                    return self.full_sync_locked().await;
                }
                match self.sync_incremental_locked().await {
                    Ok(report) => Ok(report),
                    Err(SyncError::SnapshotRequired) => self.full_sync_locked().await,
                    Err(error) => Err(error),
                }
            }
        }
    }

    /// Explicitly accepts a restore snapshot after RestoreRequired.
    ///
    /// Clears the stored high-water checkpoint and old in-memory document, then
    /// performs a full sync to establish the new restore epoch checkpoint.
    pub async fn accept_restore_snapshot(&self) -> Result<SyncReport, SyncError> {
        let _gate = self.inner.sync_gate.lock().await;
        let (start_generation, _info) = self.capture_session_start()?;
        {
            let mut state = self.lock_state();
            self.normalize_locked(&mut state);
            if state.status != SyncStatus::RestoreRequired {
                return Err(SyncError::State(
                    "restore snapshot confirmation is not required",
                ));
            }
            if !self.inner.session.is_unlocked()
                || self.inner.session.generation() != start_generation
            {
                return Err(if self.inner.session.is_unlocked() {
                    SyncError::SessionChanged
                } else {
                    SyncError::SessionLocked
                });
            }
            if let Err(store_error) = self.inner.store.clear() {
                return Err(SyncError::Store(store_error));
            }
            state.vault = None;
            state.bound_generation = None;
            state.restore_requirement = None;
            state.status = SyncStatus::FullSync;
        }
        let result = self.full_sync_locked().await;
        match result {
            Ok(report) => Ok(report),
            Err(error) => {
                let mut state = self.lock_state();
                self.normalize_locked(&mut state);
                let session_alive = self.inner.session.is_unlocked()
                    && self.inner.session.generation() == start_generation;
                if session_alive
                    && state.vault.is_none()
                    && matches!(
                        state.status,
                        SyncStatus::FullSync | SyncStatus::Reconnecting | SyncStatus::Error
                    )
                {
                    state.status = SyncStatus::Reconnecting;
                }
                Err(error)
            }
        }
    }

    /// Processes one parsed VaultNotification. Notification handling is safe for
    /// duplicates, out-of-order hints, wrong vault ids and lost messages; the
    /// final authority is the HTTPS summary/snapshot/delta response.
    pub async fn handle_notification(
        &self,
        notification: &VaultNotification,
    ) -> Result<Option<SyncReport>, SyncError> {
        let _gate = self.inner.sync_gate.lock().await;
        let (start_generation, info) = self.capture_session_start()?;
        match notification {
            VaultNotification::VaultChanged {
                vault_id,
                latest_revision,
                restore_epoch,
            } => {
                if *vault_id != info.vault_id {
                    return Ok(None);
                }
                let local = {
                    let mut state = self.lock_state();
                    self.normalize_locked(&mut state);
                    match state.status {
                        SyncStatus::RestoreRequired => {
                            return Err(SyncError::RestoreRequired);
                        }
                        SyncStatus::Inactive(vault_state) => {
                            return Err(SyncError::Inactive(vault_state));
                        }
                        SyncStatus::Locked => return Err(SyncError::SessionLocked),
                        SyncStatus::Error => {
                            return Err(SyncError::State(
                                "sync engine is in an error state",
                            ));
                        }
                        _ => {}
                    }
                    state
                        .vault
                        .as_ref()
                        .map(|vault| (vault.applied_revision(), vault.restore_epoch()))
                };
                match local {
                    Some((cursor, epoch)) => {
                        if *restore_epoch != epoch {
                            let checkpoint =
                                self.notification_checkpoint(&info, start_generation)?;
                            let requirement = self.build_restore_requirement(
                                RestoreReason::RestoreEpochChanged,
                                &checkpoint,
                                &info,
                                *restore_epoch,
                                *latest_revision,
                            );
                            return Err(self.enter_restore_required(requirement));
                        }
                        if *latest_revision <= cursor {
                            return Ok(None);
                        }
                        let report = self.sync_once_locked().await?;
                        Ok(Some(report))
                    }
                    None => {
                        let report = self.sync_once_locked().await?;
                        Ok(Some(report))
                    }
                }
            }
            VaultNotification::VaultStateChanged {
                vault_id,
                state: vault_state,
                latest_revision,
                restore_epoch,
            } => {
                if *vault_id != info.vault_id {
                    return Ok(None);
                }
                let local = {
                    let mut state = self.lock_state();
                    self.normalize_locked(&mut state);
                    match state.status {
                        SyncStatus::Locked => return Err(SyncError::SessionLocked),
                        SyncStatus::RestoreRequired => {
                            return Err(SyncError::RestoreRequired);
                        }
                        SyncStatus::Error => {
                            return Err(SyncError::State(
                                "sync engine is in an error state",
                            ));
                        }
                        _ => {}
                    }
                    if *vault_state != VaultState::Active {
                        state.status = SyncStatus::Inactive(*vault_state);
                        return Err(SyncError::Inactive(*vault_state));
                    }
                    if matches!(state.status, SyncStatus::Inactive(_)) {
                        state.status = if state.vault.is_some() {
                            SyncStatus::Ready
                        } else {
                            SyncStatus::FullSync
                        };
                    }
                    state
                        .vault
                        .as_ref()
                        .map(|vault| (vault.applied_revision(), vault.restore_epoch()))
                };
                match local {
                    Some((cursor, epoch)) => {
                        if *restore_epoch != epoch {
                            let checkpoint =
                                self.notification_checkpoint(&info, start_generation)?;
                            let requirement = self.build_restore_requirement(
                                RestoreReason::RestoreEpochChanged,
                                &checkpoint,
                                &info,
                                *restore_epoch,
                                *latest_revision,
                            );
                            return Err(self.enter_restore_required(requirement));
                        }
                        if *latest_revision <= cursor {
                            return Ok(None);
                        }
                        let report = self.sync_once_locked().await?;
                        Ok(Some(report))
                    }
                    None => {
                        let report = self.sync_once_locked().await?;
                        Ok(Some(report))
                    }
                }
            }
        }
    }
}

fn is_snapshot_required_error(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Api(api)
            if api.status == 409 && api.code == codes::SNAPSHOT_REQUIRED
    )
}

fn validate_delta_structure(
    response: &DeltaResponse,
    since: u64,
) -> Result<(), SyncError> {
    let next_cursor = response.next_cursor;
    let latest_revision = response.latest_revision;
    if next_cursor < since {
        return Err(SyncError::InvalidData("delta next_cursor moved backwards"));
    }
    if next_cursor > latest_revision {
        return Err(SyncError::InvalidData(
            "delta next_cursor exceeds latest_revision",
        ));
    }
    if response.has_more != (next_cursor < latest_revision) {
        return Err(SyncError::InvalidData(
            "delta has_more does not match next_cursor and latest_revision",
        ));
    }
    if next_cursor == since {
        if response.has_more {
            return Err(SyncError::InvalidData(
                "delta made no progress while has_more is true",
            ));
        }
        if !response.records.is_empty() {
            return Err(SyncError::InvalidData(
                "delta includes records without advancing the cursor",
            ));
        }
        return Ok(());
    }
    if response.records.is_empty() {
        return Err(SyncError::InvalidData(
            "delta advanced the cursor without returning records",
        ));
    }
    let mut expected_revision = since
        .checked_add(1)
        .ok_or(SyncError::InvalidData("delta cursor revision overflow"))?;
    let mut previous_revision: Option<u64> = None;
    let mut previous_id: Option<[u8; ID_LEN]> = None;
    for revision_record in &response.records {
        let revision = revision_record.change_revision;
        let record_id = revision_record.record.record_id;
        if revision <= since || revision > next_cursor {
            return Err(SyncError::InvalidData(
                "delta record change_revision is outside the cursor window",
            ));
        }
        if previous_revision != Some(revision) {
            if revision != expected_revision {
                return Err(SyncError::InvalidData(
                    "delta change_revision values have a gap",
                ));
            }
            expected_revision = revision
                .checked_add(1)
                .ok_or(SyncError::InvalidData("delta revision overflow"))?;
        } else if let Some(previous_id) = previous_id
            && record_id <= previous_id
        {
            return Err(SyncError::InvalidData(
                "delta same-revision record identifiers are duplicate or unordered",
            ));
        }
        previous_revision = Some(revision);
        previous_id = Some(record_id);
    }
    if previous_revision != Some(next_cursor) {
        return Err(SyncError::InvalidData(
            "delta next_cursor does not match the last returned revision",
        ));
    }
    Ok(())
}

impl fmt::Debug for SyncEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.status();
        let revision = self.revision();
        f.debug_struct("SyncEngine")
            .field("status", &status)
            .field("revision", &revision)
            .field("config", &self.inner.config)
            .field("session", &self.inner.session)
            .field("store", &"<protected sync state store>")
            .finish()
    }
}

