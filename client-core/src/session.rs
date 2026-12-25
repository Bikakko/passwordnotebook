//! Session lifecycle manager for online unlock, single-flight token refresh,
//! lock/fatal cleanup and protected cache coordination.
//!
//! The manager keeps only non-secret metadata visible. Tokens, DEK material
//! and cache payloads stay in zeroizing wrappers, `Debug` is redacted, and
//! every store operation runs while holding the short-lived state mutex so a
//! concurrent lock/logout cannot race with a cache load/store/clear.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use pnb_protocol::ID_LEN;
use pnb_protocol::KEY_LEN;
use pnb_protocol::api::{DeleteAccountRequest, KeySlotsResponse, RefreshRequest, VaultState, VaultSummary};
use pnb_protocol::keyslot::SlotType;
use zeroize::{Zeroize, Zeroizing};

use crate::api::{LoginSession, RemoteClient, SecretString};
use crate::error::ClientError;
use crate::flows::{self, RotationCompleted};
use crate::secret_store::{SecretCache, SecretStore};
use crate::vault_keys::{VaultKeyMetadata, VaultKeys};

const REDACTED: &str = "<redacted>";

/// Coarse session state exposed to the UI/background tasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionStatus {
    /// No account session is present (explicit logout or account deletion).
    SignedOut,
    /// No in-memory session is unlocked; a protected cache may still be used.
    Locked,
    /// Account OPAQUE authentication succeeded, but the device-local vault
    /// unlock has not happened yet. Tokens/summary are held; DEK accessors
    /// stay unavailable and the sync engine cannot use the session.
    VaultLocked,
    /// Tokens and vault key material are available in memory.
    Unlocked,
}

/// Non-secret metadata about the currently unlocked session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub account_id: [u8; ID_LEN],
    pub session_id: [u8; ID_LEN],
    pub device_id: String,
    pub vault_id: [u8; ID_LEN],
    pub slot_type: SlotType,
    pub credential_generation: u64,
    pub slot_generation: u64,
    pub key_version: u64,
    pub password_generation: u64,
    pub recovery_generation: u64,
    pub restore_epoch: [u8; ID_LEN],
    pub current_revision: u64,
}

impl SessionInfo {
    #[must_use]
    pub fn account_id(&self) -> [u8; ID_LEN] {
        self.account_id
    }

    #[must_use]
    pub fn session_id(&self) -> [u8; ID_LEN] {
        self.session_id
    }

    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.vault_id
    }

    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        self.slot_type
    }

    #[must_use]
    pub fn credential_generation(&self) -> u64 {
        self.credential_generation
    }

    #[must_use]
    pub fn slot_generation(&self) -> u64 {
        self.slot_generation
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
    pub fn restore_epoch(&self) -> [u8; ID_LEN] {
        self.restore_epoch
    }

    #[must_use]
    pub fn current_revision(&self) -> u64 {
        self.current_revision
    }
}

/// Reason a session was locked or signed out. It also documents the cache
/// preservation rule:
///
/// - [`Self::Manual`], [`Self::Idle`] and [`Self::ScreenLock`] may preserve
///   the protected cache only when `keep_cache_on_lock` is enabled and no
///   token-rotating auth/refresh operation is in flight.
/// - Every other reason (logout, device removal, account deletion, fatal
///   session errors, refresh failure and invalid cache) always clears it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReason {
    Manual,
    Idle,
    ScreenLock,
    Logout,
    DeviceRemoved,
    AccountDeleted,
    SessionRevoked,
    CredentialGenerationChanged,
    RefreshFailure,
    InvalidCache,
}

impl LockReason {
    /// Whether this reason normally allows a local quick-unlock cache to be
    /// preserved (subject to `keep_cache_on_lock` and in-flight operations).
    #[must_use]
    pub fn allows_cache_preservation(self) -> bool {
        matches!(self, Self::Manual | Self::Idle | Self::ScreenLock)
    }

    /// Whether this reason always clears the protected cache.
    #[must_use]
    pub fn always_clears_cache(self) -> bool {
        !self.allows_cache_preservation()
    }

    fn target_status(self) -> SessionStatus {
        match self {
            Self::Logout | Self::AccountDeleted => SessionStatus::SignedOut,
            _ => SessionStatus::Locked,
        }
    }
}

/// Configuration for [`SessionManager`].
pub struct SessionConfig {
    pub client: RemoteClient,
    pub secret_store: Option<Arc<dyn SecretStore>>,
    pub keep_cache_on_lock: bool,
}

impl SessionConfig {
    #[must_use]
    pub fn new(
        client: RemoteClient,
        secret_store: Option<Arc<dyn SecretStore>>,
        keep_cache_on_lock: bool,
    ) -> Self {
        Self {
            client,
            secret_store,
            keep_cache_on_lock,
        }
    }
}

impl fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionConfig")
            .field("origin", &self.client.endpoint().origin())
            .field("secret_store_configured", &self.secret_store.is_some())
            .field("keep_cache_on_lock", &self.keep_cache_on_lock)
            .finish()
    }
}

struct State {
    status: SessionStatus,
    generation: u64,
    session: Option<LoginSession>,
    keys: Option<VaultKeys>,
    summary: Option<VaultSummary>,
    export_key: Option<Zeroizing<Vec<u8>>>,
    slot_type: Option<SlotType>,
    persist_cache: bool,
    last_lock_reason: Option<LockReason>,
}

impl State {
    fn new() -> Self {
        Self {
            status: SessionStatus::Locked,
            generation: 0,
            session: None,
            keys: None,
            summary: None,
            export_key: None,
            slot_type: None,
            persist_cache: true,
            last_lock_reason: None,
        }
    }
}

struct Inner {
    client: RemoteClient,
    secret_store: Option<Arc<dyn SecretStore>>,
    keep_cache_on_lock: bool,
    state: Mutex<State>,
    auth_gate: tokio::sync::Mutex<()>,
    refresh_gate: tokio::sync::Mutex<()>,
    auth_in_flight: AtomicUsize,
    refresh_in_flight: AtomicUsize,
}

struct InFlightGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let _ = self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Cloneable handle to one device's online session lifecycle.
///
/// The manager owns only in-memory secret material plus the optional
/// [`SecretStore`] cache. `Clone` shares the same underlying state and gates;
/// it never duplicates secret buffers.
#[derive(Clone)]
pub struct SessionManager {
    inner: Arc<Inner>,
}

impl SessionManager {
    /// Creates a manager with an optional protected cache store.
    #[must_use]
    pub fn new(
        client: RemoteClient,
        secret_store: Option<Arc<dyn SecretStore>>,
        keep_cache_on_lock: bool,
    ) -> Self {
        Self::from_config(SessionConfig::new(
            client,
            secret_store,
            keep_cache_on_lock,
        ))
    }

    /// Creates a manager from an explicit [`SessionConfig`].
    #[must_use]
    pub fn from_config(config: SessionConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                client: config.client,
                secret_store: config.secret_store,
                keep_cache_on_lock: config.keep_cache_on_lock,
                state: Mutex::new(State::new()),
                auth_gate: tokio::sync::Mutex::new(()),
                refresh_gate: tokio::sync::Mutex::new(()),
                auth_in_flight: AtomicUsize::new(0),
                refresh_in_flight: AtomicUsize::new(0),
            }),
        }
    }

    /// Alias for [`Self::from_config`].
    #[must_use]
    pub fn with_config(config: SessionConfig) -> Self {
        Self::from_config(config)
    }

    #[must_use]
    pub fn client(&self) -> &RemoteClient {
        &self.inner.client
    }

    #[must_use]
    pub fn endpoint_origin(&self) -> &str {
        self.inner.client.endpoint().origin()
    }

    #[must_use]
    pub fn keep_cache_on_lock(&self) -> bool {
        self.inner.keep_cache_on_lock
    }

    #[must_use]
    pub fn has_secret_store(&self) -> bool {
        self.inner.secret_store.is_some()
    }

    /// Current coarse state.
    #[must_use]
    pub fn status(&self) -> SessionStatus {
        self.lock_state().status
    }

    /// Whether tokens and DEK material are currently in memory.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.lock_state().status == SessionStatus::Unlocked
    }

    /// Whether the account is authenticated but the local vault unlock has
    /// not happened yet.
    #[must_use]
    pub fn is_vault_locked(&self) -> bool {
        self.lock_state().status == SessionStatus::VaultLocked
    }

    /// Non-secret vault summary held while the vault is locally locked.
    #[must_use]
    pub fn pending_vault_summary(&self) -> Option<VaultSummary> {
        let state = self.lock_state();
        if state.status != SessionStatus::VaultLocked {
            return None;
        }
        state.summary.clone()
    }

    /// Whether a fresh account login left an export key available for
    /// setting up this device's vault-key file.
    #[must_use]
    pub fn has_pending_export_key(&self) -> bool {
        let state = self.lock_state();
        state.status == SessionStatus::VaultLocked && state.export_key.is_some()
    }

    /// Monotonic session generation. It changes on install/unlock, lock,
    /// fatal cleanup, rotation and metadata updates so stale async results
    /// can be discarded.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.lock_state().generation
    }

    /// Non-secret metadata for the unlocked session, if any.
    #[must_use]
    pub fn info(&self) -> Option<SessionInfo> {
        let state = self.lock_state();
        session_info_locked(&state)
    }

    /// Redacted copy of the current access token, or `None` when locked.
    #[must_use]
    pub fn access_token(&self) -> Option<SecretString> {
        self.access_token_with_generation()
            .map(|(access_token, _generation)| access_token)
    }

    /// Atomically copies the current access token together with the session
    /// generation it belongs to, or `None` when locked.
    ///
    /// Background HTTP/WebSocket tasks should capture this pair when they
    /// start a request or connection and pass the generation to
    /// [`Self::handle_session_error`], so a fatal error from an older request
    /// or connection cannot clear a newer session installed afterwards.
    #[must_use]
    pub fn access_token_with_generation(&self) -> Option<(SecretString, u64)> {
        let state = self.lock_state();
        if state.status != SessionStatus::Unlocked {
            return None;
        }
        let session = state.session.as_ref()?;
        Some((
            SecretString::new(session.access_token().to_owned()),
            state.generation,
        ))
    }

    /// Zeroizing copy of the current DEK, or `None` when locked.
    #[must_use]
    pub fn copy_dek(&self) -> Option<Zeroizing<[u8; KEY_LEN]>> {
        let state = self.lock_state();
        if state.status != SessionStatus::Unlocked {
            return None;
        }
        state.keys.as_ref().map(VaultKeys::copy_dek)
    }

    /// Constructs a fresh, non-Clone VaultKeys snapshot while holding the
    /// short session state lock. The snapshot copies the validated metadata
    /// and a zeroizing DEK copy; callers must hold it only for short local
    /// decryption/validation work and never across a network await.
    #[must_use]
    pub fn copy_vault_keys(&self) -> Option<VaultKeys> {
        let state = self.lock_state();
        if state.status != SessionStatus::Unlocked {
            return None;
        }
        let keys = state.keys.as_ref()?;
        Some(keys.metadata().clone().into_vault_keys(keys.copy_dek()))
    }

    /// Clone of the current validated key metadata, or `None` when locked.
    #[must_use]
    pub fn key_metadata(&self) -> Option<VaultKeyMetadata> {
        let state = self.lock_state();
        if state.status != SessionStatus::Unlocked {
            return None;
        }
        state.keys.as_ref().map(|keys| keys.metadata().clone())
    }

    /// Slot generation for either validated slot while unlocked.
    #[must_use]
    pub fn slot_generation_for(&self, slot_type: SlotType) -> Option<u64> {
        let state = self.lock_state();
        if state.status != SessionStatus::Unlocked {
            return None;
        }
        state
            .keys
            .as_ref()
            .map(|keys| keys.slot_generation_for(slot_type))
    }

    /// Vault identifier for the unlocked session, if any.
    #[must_use]
    pub fn vault_id(&self) -> Option<[u8; ID_LEN]> {
        let state = self.lock_state();
        if state.status != SessionStatus::Unlocked {
            return None;
        }
        state.keys.as_ref().map(VaultKeys::vault_id)
    }

    /// Reason passed to the most recent lock/sign-out/fatal cleanup.
    #[must_use]
    pub fn last_lock_reason(&self) -> Option<LockReason> {
        self.lock_state().last_lock_reason
    }

    /// Logs in with OPAQUE, unlocks the vault and installs the session.
    ///
    /// Password login is rejected with a safe `SessionState` error while the
    /// manager is already `Unlocked`: the current session, tokens, DEK and
    /// cache stay untouched and no server session is created. The check runs
    /// both before any OPAQUE/network work and again after acquiring the auth
    /// gate.
    ///
    /// If the manager generation changed while the flow was in flight, the
    /// fresh session is logged out best-effort and discarded. A cache write
    /// failure never fails an otherwise successful login; the stale store is
    /// cleared best-effort instead.
    pub async fn login_with_password(
        &self,
        username: &str,
        slot_type: SlotType,
        secret: &[u8],
        device_id: &str,
        device_name: &str,
    ) -> Result<(), ClientError> {
        if self.is_unlocked() {
            return Err(ClientError::SessionState("session is already unlocked"));
        }
        let (start_generation, _flight) = self.begin_auth_operation();
        let _auth_gate = self.inner.auth_gate.lock().await;
        {
            let state = self.lock_state();
            if state.status == SessionStatus::Unlocked {
                return Err(ClientError::SessionState("session is already unlocked"));
            }
            if state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed while waiting to log in",
                ));
            }
        }

        let unlocked = flows::login_and_unlock(
            &self.inner.client,
            username,
            slot_type,
            secret,
            device_id,
            device_name,
        )
        .await?;
        let (session, keys) = unlocked.into_parts();
        let fresh_access_token = SecretString::new(session.access_token().to_owned());
        let mut session = Some(session);
        let mut keys = Some(keys);

        let stale = {
            let mut state = self.lock_state();
            if state.generation != start_generation {
                true
            } else {
                state.session = session.take();
                state.keys = keys.take();
                state.status = SessionStatus::Unlocked;
                state.last_lock_reason = None;
                state.generation = state.generation.saturating_add(1);
                self.write_cache_best_effort_locked(&state);
                false
            }
        };
        drop(session);
        drop(keys);
        if stale {
            let _ = self
                .inner
                .client
                .logout(fresh_access_token.expose_secret())
                .await;
            return Err(ClientError::SessionState("session changed during login"));
        }
        Ok(())
    }

    /// Stage one of the online login: authenticate the account with OPAQUE
    /// and keep the session in `VaultLocked` without exposing any DEK.
    ///
    /// `persist_cache` controls whether the auto-login session cache should
    /// be written once the vault is actually unlocked. Any previous cached
    /// session is cleared so a cancelled login cannot leave an older account's
    /// auto-login cache behind.
    pub async fn authenticate_with_password(
        &self,
        username: &str,
        slot_type: SlotType,
        secret: &[u8],
        device_id: &str,
        device_name: &str,
        persist_cache: bool,
    ) -> Result<(), ClientError> {
        {
            let state = self.lock_state();
            if matches!(state.status, SessionStatus::VaultLocked | SessionStatus::Unlocked) {
                return Err(ClientError::SessionState("account is already authenticated"));
            }
        }
        let (start_generation, _flight) = self.begin_auth_operation();
        let _auth_gate = self.inner.auth_gate.lock().await;
        {
            let state = self.lock_state();
            if matches!(state.status, SessionStatus::VaultLocked | SessionStatus::Unlocked) {
                return Err(ClientError::SessionState("account is already authenticated"));
            }
            if state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed while waiting to authenticate",
                ));
            }
        }

        let account = flows::login_account(
            &self.inner.client,
            username,
            slot_type,
            secret,
            device_id,
            device_name,
        )
        .await?;
        let (session, export_key) = account.into_parts();
        let fresh_access_token = SecretString::new(session.access_token().to_owned());
        let summary = match self.inner.client.get_current_vault(session.access_token()).await {
            Ok(summary) => summary,
            Err(error) => {
                let _ = self
                    .inner
                    .client
                    .logout(fresh_access_token.expose_secret())
                    .await;
                return Err(error);
            }
        };
        if summary.state != VaultState::Active {
            let _ = self
                .inner
                .client
                .logout(fresh_access_token.expose_secret())
                .await;
            return Err(ClientError::InvalidResponse("vault is not active"));
        }

        let mut session = Some(session);
        let mut export_key = Some(export_key);
        let stale = {
            let mut state = self.lock_state();
            if state.generation != start_generation
                || matches!(state.status, SessionStatus::VaultLocked | SessionStatus::Unlocked)
            {
                true
            } else {
                state.session = session.take();
                state.keys = None;
                state.summary = Some(summary);
                state.export_key = export_key.take();
                state.slot_type = Some(slot_type);
                state.persist_cache = persist_cache;
                state.status = SessionStatus::VaultLocked;
                state.last_lock_reason = None;
                state.generation = state.generation.saturating_add(1);
                self.clear_cache_locked(&state);
                false
            }
        };
        drop(session);
        drop(export_key);
        if stale {
            let _ = self
                .inner
                .client
                .logout(fresh_access_token.expose_secret())
                .await;
            return Err(ClientError::SessionState(
                "session changed during account authentication",
            ));
        }
        Ok(())
    }

    /// Restores the account session from the protected cache without
    /// installing vault keys. The caller must still complete the device-local
    /// vault unlock before the engine can read or write the vault.
    pub async fn restore_account_from_cache(&self) -> Result<(), ClientError> {
        {
            let state = self.lock_state();
            if !matches!(state.status, SessionStatus::SignedOut | SessionStatus::Locked) {
                return Err(ClientError::SessionState(
                    "an account session is already present",
                ));
            }
        }
        let store = self
            .inner
            .secret_store
            .as_ref()
            .ok_or(ClientError::CacheUnavailable(
                "no protected secret store is configured",
            ))?
            .clone();
        let (start_generation, _flight) = self.begin_auth_operation();
        let _auth_gate = self.inner.auth_gate.lock().await;

        let payload = {
            let state = self.lock_state();
            if !matches!(state.status, SessionStatus::SignedOut | SessionStatus::Locked) {
                return Err(ClientError::SessionState(
                    "an account session is already present",
                ));
            }
            if state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed while waiting to restore the account",
                ));
            }
            match store.load() {
                Ok(Some(payload)) => payload,
                Ok(None) => {
                    return Err(ClientError::CacheUnavailable(
                        "no cached session is stored",
                    ));
                }
                Err(_) => {
                    return Err(ClientError::CacheUnavailable(
                        "failed to load the protected session cache",
                    ));
                }
            }
        };

        let cache = match SecretCache::decode(&payload) {
            Ok(cache) => cache,
            Err(error) => {
                let _ = self.fail_cached_unlock(start_generation, LockReason::InvalidCache);
                return Err(error);
            }
        };
        drop(payload);
        if cache.origin() != self.inner.client.endpoint().origin() {
            let error = ClientError::InvalidCache(
                "cached origin does not match the configured endpoint",
            );
            let _ = self.fail_cached_unlock(start_generation, LockReason::InvalidCache);
            return Err(error);
        }
        {
            let state = self.lock_state();
            if state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed before online cache restore",
                ));
            }
        }

        let mut request = RefreshRequest {
            refresh_token: cache.refresh_token().to_owned(),
        };
        let refresh_result = self.inner.client.refresh(&request).await;
        request.refresh_token.zeroize();
        let tokens = match refresh_result {
            Ok(tokens) => tokens,
            Err(error) => {
                if self.fail_cached_unlock(start_generation, LockReason::RefreshFailure) {
                    return Err(error);
                }
                return Err(ClientError::SessionState(
                    "session changed during cached account restore",
                ));
            }
        };

        let stale_after_refresh = {
            let state = self.lock_state();
            if state.generation != start_generation {
                if state.session.is_none() {
                    self.clear_cache_locked(&state);
                }
                true
            } else {
                false
            }
        };
        if stale_after_refresh {
            let _ = self.inner.client.logout(tokens.access_token()).await;
            drop(tokens);
            return Err(ClientError::SessionState(
                "session changed during cached account restore",
            ));
        }

        let summary = {
            let restored = async {
                let summary = self
                    .inner
                    .client
                    .get_current_vault(tokens.access_token())
                    .await?;
                if summary.state != VaultState::Active {
                    return Err(ClientError::InvalidResponse("vault is not active"));
                }
                let key_slots = self
                    .inner
                    .client
                    .get_key_slots(tokens.access_token(), summary.vault_id)
                    .await?;
                let _metadata = VaultKeys::validate_cached(
                    &summary,
                    &key_slots,
                    cache.slot_type(),
                    &cache.expected_key_slot(),
                )?;
                Ok::<VaultSummary, ClientError>(summary)
            }
            .await;
            match restored {
                Ok(summary) => summary,
                Err(error) => {
                    let reason = cached_unlock_failure_reason(&error);
                    let same_generation = {
                        let mut state = self.lock_state();
                        if state.generation == start_generation {
                            self.invalidate_locked(
                                &mut state,
                                reason,
                                SessionStatus::Locked,
                                true,
                            );
                            true
                        } else {
                            false
                        }
                    };
                    let _ = self.inner.client.logout(tokens.access_token()).await;
                    drop(tokens);
                    if same_generation {
                        return Err(error);
                    }
                    return Err(ClientError::SessionState(
                        "session changed during cached account restore",
                    ));
                }
            }
        };

        let session = LoginSession::from_cached_identity(
            cache.account_id(),
            cache.session_id(),
            cache.device_id().to_owned(),
            tokens,
        );
        let fresh_access_token = SecretString::new(session.access_token().to_owned());
        let mut session = Some(session);
        let stale = {
            let mut state = self.lock_state();
            if state.generation != start_generation
                || !matches!(state.status, SessionStatus::SignedOut | SessionStatus::Locked)
            {
                true
            } else {
                state.session = session.take();
                state.keys = None;
                state.summary = Some(summary);
                state.export_key = None;
                state.slot_type = Some(cache.slot_type());
                state.persist_cache = true;
                state.status = SessionStatus::VaultLocked;
                state.last_lock_reason = None;
                state.generation = state.generation.saturating_add(1);
                self.write_cache_best_effort_locked(&state);
                false
            }
        };
        drop(session);
        drop(cache);
        if stale {
            let _ = self
                .inner
                .client
                .logout(fresh_access_token.expose_secret())
                .await;
            return Err(ClientError::SessionState(
                "session changed during cached account restore",
            ));
        }
        Ok(())
    }

    /// Derives the vault keys from the export key retained by a fresh account
    /// login. Used only when this device has no local vault-key file yet.
    pub async fn derive_pending_vault_keys(&self) -> Result<VaultKeys, ClientError> {
        let start_generation = {
            let state = self.lock_state();
            if state.status != SessionStatus::VaultLocked {
                return Err(ClientError::SessionState("vault is not awaiting local unlock"));
            }
            state.generation
        };
        let (summary, key_slots) = self.fetch_vault_metadata(start_generation).await?;
        let (export_key, slot_type) = {
            let state = self.lock_state();
            if state.status != SessionStatus::VaultLocked || state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed during vault key derivation",
                ));
            }
            let export_key = state.export_key.as_ref().ok_or(ClientError::SessionState(
                "account export key is unavailable; log in again",
            ))?;
            (
                Zeroizing::new(export_key.to_vec()),
                state.slot_type.unwrap_or(SlotType::Master),
            )
        };
        VaultKeys::unlock(&summary, &key_slots, slot_type, &export_key)
    }

    /// Promotes a `VaultLocked` session to `Unlocked` after the device-local
    /// vault-key file or quick-unlock cache has been verified.
    pub fn install_unlocked_keys(
        &self,
        keys: VaultKeys,
        expected_generation: u64,
    ) -> Result<(), ClientError> {
        let mut state = self.lock_state();
        if state.status != SessionStatus::VaultLocked || state.generation != expected_generation {
            return Err(ClientError::SessionState(
                "session changed while unlocking the vault",
            ));
        }
        state.summary = Some(keys.vault_summary());
        state.keys = Some(keys);
        state.export_key = None;
        state.slot_type = None;
        state.status = SessionStatus::Unlocked;
        state.last_lock_reason = None;
        state.generation = state.generation.saturating_add(1);
        self.write_cache_best_effort_locked(&state);
        Ok(())
    }

    /// Fetches current server metadata, binds the locally decrypted DEK to
    /// that validated metadata and installs the unlocked vault keys.
    pub async fn unlock_vault_with_dek(
        &self,
        dek: Zeroizing<[u8; KEY_LEN]>,
        expected_vault_id: [u8; ID_LEN],
        expected_key_version: u64,
    ) -> Result<(), ClientError> {
        let start_generation = {
            let state = self.lock_state();
            if state.status != SessionStatus::VaultLocked {
                return Err(ClientError::SessionState("vault is not awaiting local unlock"));
            }
            state.generation
        };
        let (summary, key_slots) = self.fetch_vault_metadata(start_generation).await?;
        if summary.vault_id != expected_vault_id || summary.key_version != expected_key_version {
            return Err(ClientError::InvalidCache(
                "local vault key does not match the current vault metadata",
            ));
        }
        let slot_type = {
            let state = self.lock_state();
            if state.status != SessionStatus::VaultLocked || state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed during vault unlock",
                ));
            }
            state.slot_type.unwrap_or(SlotType::Master)
        };
        let keys = VaultKeys::from_local_dek(&summary, &key_slots, slot_type, dek)?;
        self.install_unlocked_keys(keys, start_generation)
    }

    /// Locks the vault but keeps the authenticated account session so the UI
    /// can require the device-local unlock password / Windows Hello again.
    pub fn lock_vault(&self, reason: LockReason) {
        if !reason.allows_cache_preservation() {
            self.lock(reason);
            return;
        }
        let mut state = self.lock_state();
        match state.status {
            SessionStatus::Unlocked => {
                let summary = state.keys.as_ref().map(VaultKeys::vault_summary);
                let slot_type = state.keys.as_ref().map(VaultKeys::slot_type);
                state.keys = None;
                state.export_key = None;
                state.summary = summary;
                state.slot_type = slot_type;
                state.status = SessionStatus::VaultLocked;
                state.last_lock_reason = Some(reason);
                state.generation = state.generation.saturating_add(1);
            }
            SessionStatus::VaultLocked => {
                state.keys = None;
                state.last_lock_reason = Some(reason);
                state.generation = state.generation.saturating_add(1);
            }
            SessionStatus::Locked | SessionStatus::SignedOut => {
                drop(state);
                self.lock(reason);
            }
        }
    }

    async fn fetch_vault_metadata(
        &self,
        start_generation: u64,
    ) -> Result<(VaultSummary, KeySlotsResponse), ClientError> {
        let (token, generation) = self
            .session_access_token_with_generation(true)
            .ok_or(ClientError::SessionLocked)?;
        if generation != start_generation {
            return Err(ClientError::SessionState(
                "session changed before vault metadata request",
            ));
        }
        match fetch_vault_metadata_with_token(&self.inner.client, token.expose_secret()).await {
            Ok(result) => {
                self.check_vault_locked_generation(start_generation)?;
                Ok(result)
            }
            Err(error) if error.is_token_expired() => {
                let refreshed = self
                    .refresh_access_token(token.expose_secret(), true)
                    .await?;
                let result = fetch_vault_metadata_with_token(
                    &self.inner.client,
                    refreshed.expose_secret(),
                )
                .await?;
                self.check_vault_locked_generation(start_generation)?;
                Ok(result)
            }
            Err(error) => Err(error),
        }
    }

    fn check_vault_locked_generation(&self, expected: u64) -> Result<(), ClientError> {
        let state = self.lock_state();
        if state.status != SessionStatus::VaultLocked {
            return Err(ClientError::SessionLocked);
        }
        if state.generation != expected {
            return Err(ClientError::SessionState(
                "session changed during vault metadata request",
            ));
        }
        Ok(())
    }

    fn session_access_token_with_generation(
        &self,
        allow_vault_locked: bool,
    ) -> Option<(SecretString, u64)> {
        let state = self.lock_state();
        let allowed = state.status == SessionStatus::Unlocked
            || (allow_vault_locked && state.status == SessionStatus::VaultLocked);
        if !allowed {
            return None;
        }
        let session = state.session.as_ref()?;
        Some((
            SecretString::new(session.access_token().to_owned()),
            state.generation,
        ))
    }

    /// Restores an unlocked session from the protected cache using an online
    /// refresh + vault metadata validation.
    ///
    /// While already `Unlocked`, rejects immediately with `SessionState`
    /// before touching the store or incrementing the in-flight auth counter.
    /// Any validation or refresh failure is fail-closed: memory and cache are
    /// cleared, generation advances and the session stays `Locked`.
    pub async fn unlock_with_cached_secret(&self) -> Result<(), ClientError> {
        if self.is_unlocked() {
            return Err(ClientError::SessionState("session is already unlocked"));
        }
        let store = self
            .inner
            .secret_store
            .as_ref()
            .ok_or(ClientError::CacheUnavailable(
                "no protected secret store is configured",
            ))?
            .clone();
        let (start_generation, _flight) = self.begin_auth_operation();
        let _auth_gate = self.inner.auth_gate.lock().await;

        let payload = {
            let state = self.lock_state();
            if state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed while waiting to unlock from cache",
                ));
            }
            if state.status == SessionStatus::Unlocked {
                return Err(ClientError::SessionState("session is already unlocked"));
            }
            match store.load() {
                Ok(Some(payload)) => payload,
                Ok(None) => {
                    return Err(ClientError::CacheUnavailable(
                        "no cached session is stored",
                    ));
                }
                Err(_) => {
                    return Err(ClientError::CacheUnavailable(
                        "failed to load the protected session cache",
                    ));
                }
            }
        };

        let cache = match SecretCache::decode(&payload) {
            Ok(cache) => cache,
            Err(error) => {
                let _ = self.fail_cached_unlock(start_generation, LockReason::InvalidCache);
                return Err(error);
            }
        };
        drop(payload);
        if cache.origin() != self.inner.client.endpoint().origin() {
            let error = ClientError::InvalidCache(
                "cached origin does not match the configured endpoint",
            );
            let _ = self.fail_cached_unlock(start_generation, LockReason::InvalidCache);
            return Err(error);
        }
        {
            let state = self.lock_state();
            if state.generation != start_generation {
                return Err(ClientError::SessionState(
                    "session changed before online cache unlock",
                ));
            }
        }

        let mut request = RefreshRequest {
            refresh_token: cache.refresh_token().to_owned(),
        };
        let refresh_result = self.inner.client.refresh(&request).await;
        request.refresh_token.zeroize();
        let tokens = match refresh_result {
            Ok(tokens) => tokens,
            Err(error) => {
                if self.fail_cached_unlock(start_generation, LockReason::RefreshFailure) {
                    return Err(error);
                }
                return Err(ClientError::SessionState(
                    "session changed during cached unlock",
                ));
            }
        };

        let stale_after_refresh = {
            let state = self.lock_state();
            if state.generation != start_generation {
                if state.session.is_none() {
                    self.clear_cache_locked(&state);
                }
                true
            } else {
                false
            }
        };
        if stale_after_refresh {
            let _ = self.inner.client.logout(tokens.access_token()).await;
            drop(tokens);
            return Err(ClientError::SessionState(
                "session changed during cached unlock",
            ));
        }

        let restored = {
            let summary = self
                .inner
                .client
                .get_current_vault(tokens.access_token())
                .await;
            match summary {
                Ok(summary) => {
                    let key_slots = self
                        .inner
                        .client
                        .get_key_slots(tokens.access_token(), summary.vault_id)
                        .await;
                    match key_slots {
                        Ok(key_slots) => cache.restore_vault_keys(&summary, &key_slots),
                        Err(error) => Err(error),
                    }
                }
                Err(error) => Err(error),
            }
        };
        let keys = match restored {
            Ok(keys) => keys,
            Err(error) => {
                let reason = cached_unlock_failure_reason(&error);
                let same_generation = {
                    let mut state = self.lock_state();
                    if state.generation == start_generation {
                        self.invalidate_locked(
                            &mut state,
                            reason,
                            SessionStatus::Locked,
                            true,
                        );
                        true
                    } else {
                        false
                    }
                };
                let _ = self.inner.client.logout(tokens.access_token()).await;
                drop(tokens);
                if same_generation {
                    return Err(error);
                }
                return Err(ClientError::SessionState(
                    "session changed during cached unlock",
                ));
            }
        };

        let session = LoginSession::from_cached_identity(
            cache.account_id(),
            cache.session_id(),
            cache.device_id().to_owned(),
            tokens,
        );
        let fresh_access_token = SecretString::new(session.access_token().to_owned());
        let mut session = Some(session);
        let mut keys = Some(keys);
        let stale = {
            let mut state = self.lock_state();
            if state.generation != start_generation || state.status == SessionStatus::Unlocked {
                true
            } else {
                state.session = session.take();
                state.keys = keys.take();
                state.status = SessionStatus::Unlocked;
                state.last_lock_reason = None;
                state.generation = state.generation.saturating_add(1);
                self.write_cache_best_effort_locked(&state);
                false
            }
        };
        drop(session);
        drop(keys);
        if stale {
            let _ = self
                .inner
                .client
                .logout(fresh_access_token.expose_secret())
                .await;
            return Err(ClientError::SessionState(
                "session changed during cached unlock",
            ));
        }
        Ok(())
    }

    /// Single-flight refresh for one expired access token.
    ///
    /// Caller rule: retry the original request exactly once with the returned
    /// token. If that retry reports `token_expired` again, the caller must
    /// call [`Self::lock`] or otherwise clear the session; this manager never
    /// loops refreshes automatically.
    pub async fn refresh_after_token_expired(
        &self,
        failed_access_token: &str,
    ) -> Result<SecretString, ClientError> {
        self.refresh_access_token(failed_access_token, false).await
    }

    async fn refresh_access_token(
        &self,
        failed_access_token: &str,
        allow_vault_locked: bool,
    ) -> Result<SecretString, ClientError> {
        let status_allowed = |status: SessionStatus| {
            status == SessionStatus::Unlocked
                || (allow_vault_locked && status == SessionStatus::VaultLocked)
        };
        {
            let state = self.lock_state();
            if !status_allowed(state.status) {
                return Err(ClientError::SessionLocked);
            }
            let session = state.session.as_ref().ok_or(ClientError::SessionLocked)?;
            if session.access_token() != failed_access_token {
                return Ok(SecretString::new(session.access_token().to_owned()));
            }
        }

        let _refresh_gate = self.inner.refresh_gate.lock().await;
        let (start_generation, used_refresh_token, _flight) = {
            let state = self.lock_state();
            if !status_allowed(state.status) {
                return Err(ClientError::SessionLocked);
            }
            let session = state.session.as_ref().ok_or(ClientError::SessionLocked)?;
            if session.access_token() != failed_access_token {
                return Ok(SecretString::new(session.access_token().to_owned()));
            }
            let used_refresh_token = SecretString::new(session.refresh_token().to_owned());
            self.inner.refresh_in_flight.fetch_add(1, Ordering::SeqCst);
            (
                state.generation,
                used_refresh_token,
                InFlightGuard {
                    counter: &self.inner.refresh_in_flight,
                },
            )
        };

        let mut request = RefreshRequest {
            refresh_token: used_refresh_token.expose_secret().to_owned(),
        };
        let refresh_result = self.inner.client.refresh(&request).await;
        request.refresh_token.zeroize();
        let mut tokens = match refresh_result {
            Ok(tokens) => Some(tokens),
            Err(error) => {
                let handled = {
                    let mut state = self.lock_state();
                    let same_generation = state.generation == start_generation;
                    let same_old_session = status_allowed(state.status)
                        && state.session.as_ref().is_some_and(|session| {
                            session.refresh_token() == used_refresh_token.expose_secret()
                        });
                    if same_generation || same_old_session {
                        self.invalidate_locked(
                            &mut state,
                            LockReason::RefreshFailure,
                            SessionStatus::Locked,
                            true,
                        );
                        true
                    } else {
                        false
                    }
                };
                if handled {
                    return Err(error);
                }
                return Err(ClientError::SessionState("session changed during refresh"));
            }
        };

        let mut updated_access = None;
        let stale = {
            let mut state = self.lock_state();
            let stale = state.generation != start_generation
                || !status_allowed(state.status)
                || state
                    .session
                    .as_ref()
                    .is_none_or(|session| session.access_token() != failed_access_token);
            if stale {
                let same_old_session = state.session.as_ref().is_some_and(|session| {
                    session.refresh_token() == used_refresh_token.expose_secret()
                });
                if same_old_session {
                    self.invalidate_locked(
                        &mut state,
                        LockReason::RefreshFailure,
                        SessionStatus::Locked,
                        true,
                    );
                } else if state.session.is_none() {
                    self.clear_cache_locked(&state);
                }
                true
            } else {
                let session = state.session.as_mut().ok_or(ClientError::SessionLocked)?;
                let fresh = tokens.take().ok_or(ClientError::SessionLocked)?;
                session.replace_tokens(fresh);
                let access_token = SecretString::new(session.access_token().to_owned());
                self.write_cache_best_effort_locked(&state);
                updated_access = Some(access_token);
                false
            }
        };

        if stale {
            let logout_token = tokens
                .as_ref()
                .map(|tokens| SecretString::new(tokens.access_token().to_owned()));
            drop(tokens);
            drop(used_refresh_token);
            if let Some(token) = logout_token {
                let _ = self.inner.client.logout(token.expose_secret()).await;
            }
            return Err(ClientError::SessionState(
                "session changed during token refresh",
            ));
        }
        drop(used_refresh_token);
        updated_access.ok_or(ClientError::SessionLocked)
    }

    /// Handles a session error reported by HTTP/WebSocket code.
    ///
    /// `observed_generation` must be the generation the caller captured when
    /// it started the request or opened the WebSocket (for example from
    /// [`Self::access_token_with_generation`]). Session-fatal errors clear
    /// memory + cache, lock and advance the generation only when that
    /// generation is still current; a fatal error from an older request or
    /// connection returns `false` and leaves the newer session unchanged.
    /// Non-fatal errors (including unexpected data frames and ordinary
    /// disconnects) always return `false` without touching state.
    pub fn handle_session_error(&self, observed_generation: u64, error: &ClientError) -> bool {
        if !error.is_session_fatal() {
            return false;
        }
        let reason = if error.is_session_revoked() {
            LockReason::SessionRevoked
        } else {
            LockReason::CredentialGenerationChanged
        };
        let mut state = self.lock_state();
        if state.generation != observed_generation {
            return false;
        }
        self.invalidate_locked(&mut state, reason, SessionStatus::Locked, true);
        true
    }

    /// Immediately locks the session without waiting for in-flight network
    /// operations.
    ///
    /// Manual/idle/screen-lock may preserve the protected cache only when
    /// `keep_cache_on_lock` is set and no auth/refresh operation is in flight;
    /// otherwise (and for every non-lock reason) the cache is cleared.
    pub fn lock(&self, reason: LockReason) {
        let mut state = self.lock_state();
        let preserve_cache = self.inner.keep_cache_on_lock
            && reason.allows_cache_preservation()
            && self.inner.auth_in_flight.load(Ordering::SeqCst) == 0
            && self.inner.refresh_in_flight.load(Ordering::SeqCst) == 0;
        self.invalidate_locked(&mut state, reason, reason.target_status(), !preserve_cache);
    }

    /// Logs out best-effort and unconditionally clears memory and cache.
    ///
    /// Cleanup happens before the network call, so concurrent logins or
    /// in-flight operations cannot resurrect stale state; the API result is
    /// returned to the caller. Calling while locked/signed out still clears
    /// the cache and returns `Ok(())`.
    pub async fn logout(&self) -> Result<(), ClientError> {
        let token = {
            let mut state = self.lock_state();
            let token = state
                .session
                .as_ref()
                .map(|session| SecretString::new(session.access_token().to_owned()));
            self.invalidate_locked(
                &mut state,
                LockReason::Logout,
                SessionStatus::SignedOut,
                true,
            );
            token
        };
        match token {
            Some(token) => self.inner.client.logout(token.expose_secret()).await,
            None => Ok(()),
        }
    }

    /// Deletes one device session. Deleting the current session clears memory
    /// and cache unconditionally (even on API error) and signs out; deleting
    /// another session leaves the current session unchanged on success. A
    /// session-fatal error returned while deleting another session is routed
    /// through the generation-aware fatal handler (unless a newer session has
    /// replaced the observed one) and the original error is returned.
    pub async fn delete_device(&self, session_id: [u8; ID_LEN]) -> Result<(), ClientError> {
        let (access_token, observed_generation, is_self) = {
            let mut state = self.lock_state();
            if state.status != SessionStatus::Unlocked {
                return Err(ClientError::SessionLocked);
            }
            let session = state.session.as_ref().ok_or(ClientError::SessionLocked)?;
            let observed_generation = state.generation;
            let access_token = SecretString::new(session.access_token().to_owned());
            let is_self = session.session_id() == session_id;
            if is_self {
                self.invalidate_locked(
                    &mut state,
                    LockReason::DeviceRemoved,
                    SessionStatus::SignedOut,
                    true,
                );
            }
            (access_token, observed_generation, is_self)
        };
        let result = self
            .inner
            .client
            .delete_device(access_token.expose_secret(), session_id)
            .await;
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                if !is_self && error.is_session_fatal() {
                    let _ = self.handle_session_error(observed_generation, &error);
                }
                Err(error)
            }
        }
    }

    /// Deletes the account using a maintenance token. Requires an unlocked
    /// session. The generation is captured before the network call; success
    /// clears memory + cache and signs out only when that generation is still
    /// current, so a concurrent newer session is left untouched even when a
    /// late success or stale session-fatal error arrives. Non-fatal API
    /// errors (for example a rejected active-account deletion) keep the
    /// unlocked session intact.
    pub async fn delete_account(&self, maintenance_token: &str) -> Result<(), ClientError> {
        let (access_token, observed_generation) = self
            .access_token_with_generation()
            .ok_or(ClientError::SessionLocked)?;
        let result = self
            .inner
            .client
            .delete_account(
                access_token.expose_secret(),
                maintenance_token,
                &DeleteAccountRequest { confirm: true },
            )
            .await;
        match result {
            Ok(()) => {
                let mut state = self.lock_state();
                if state.generation == observed_generation {
                    self.invalidate_locked(
                        &mut state,
                        LockReason::AccountDeleted,
                        SessionStatus::SignedOut,
                        true,
                    );
                }
                Ok(())
            }
            Err(error) => {
                if error.is_session_fatal() {
                    let _ = self.handle_session_error(observed_generation, &error);
                }
                Err(error)
            }
        }
    }

    /// Applies a validated, activated credential rotation to the current
    /// session.
    ///
    /// A master rotation or a recovery rotation from a recovery-unlocked
    /// session revokes the current session and clears/locks unconditionally.
    /// A recovery rotation from a master session keeps the session and token,
    /// updates vault key metadata (recovery generation and slot generation)
    /// and rewrites the cache with the same DEK/session bindings.
    pub fn apply_rotation(&self, completed: RotationCompleted) -> Result<(), ClientError> {
        let mut state = self.lock_state();
        if state.status != SessionStatus::Unlocked {
            return Err(ClientError::SessionLocked);
        }
        let session_slot = state
            .keys
            .as_ref()
            .ok_or(ClientError::SessionLocked)?
            .slot_type();
        {
            let keys = state.keys.as_ref().ok_or(ClientError::SessionLocked)?;
            validate_rotation_against_keys(keys, &completed)?;
        }
        let target = completed.slot_type();
        if target == SlotType::Master || session_slot == target {
            self.invalidate_locked(
                &mut state,
                LockReason::CredentialGenerationChanged,
                SessionStatus::Locked,
                true,
            );
            return Ok(());
        }
        if target != SlotType::Recovery || session_slot != SlotType::Master {
            return Err(ClientError::SessionState(
                "unsupported credential rotation for the unlocked session",
            ));
        }
        {
            let keys = state.keys.as_mut().ok_or(ClientError::SessionLocked)?;
            keys.apply_recovery_rotation(completed.vault(), completed.slot())?;
        }
        state.generation = state.generation.saturating_add(1);
        self.write_cache_best_effort_locked(&state);
        Ok(())
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn begin_auth_operation(&self) -> (u64, InFlightGuard<'_>) {
        let state = self.lock_state();
        let generation = state.generation;
        self.inner.auth_in_flight.fetch_add(1, Ordering::SeqCst);
        (
            generation,
            InFlightGuard {
                counter: &self.inner.auth_in_flight,
            },
        )
    }

    fn invalidate_locked(
        &self,
        state: &mut State,
        reason: LockReason,
        status: SessionStatus,
        clear_cache: bool,
    ) {
        state.session = None;
        state.keys = None;
        state.summary = None;
        state.export_key = None;
        state.slot_type = None;
        state.persist_cache = true;
        state.status = status;
        state.last_lock_reason = Some(reason);
        state.generation = state.generation.saturating_add(1);
        if clear_cache {
            self.clear_cache_locked(state);
        }
    }

    fn fail_cached_unlock(&self, start_generation: u64, reason: LockReason) -> bool {
        let mut state = self.lock_state();
        if state.generation != start_generation {
            return false;
        }
        self.invalidate_locked(&mut state, reason, SessionStatus::Locked, true);
        true
    }

    fn build_cache_locked(&self, state: &State) -> Result<SecretCache, ClientError> {
        let session = state.session.as_ref().ok_or(ClientError::SessionLocked)?;
        let keys = state.keys.as_ref().ok_or(ClientError::SessionLocked)?;
        SecretCache::from_fields(
            self.inner.client.endpoint().origin().to_owned(),
            session.account_id(),
            keys.vault_id(),
            session.device_id().to_owned(),
            session.session_id(),
            keys.slot_type(),
            keys.credential_generation(),
            keys.slot_generation(),
            keys.key_version(),
            keys.password_generation(),
            keys.recovery_generation(),
            Zeroizing::new(session.refresh_token().to_owned()),
            session.refresh_expires_at(),
            keys.copy_dek(),
        )
    }

    fn store_cache_locked(&self, state: &State) -> Result<(), ClientError> {
        let Some(store) = &self.inner.secret_store else {
            return Ok(());
        };
        let cache = self.build_cache_locked(state)?;
        let encoded = cache.encode()?;
        store.store(&encoded).map_err(|_| {
            ClientError::CacheUnavailable("failed to store the protected session cache")
        })
    }

    fn write_cache_best_effort_locked(&self, state: &State) {
        let Some(store) = &self.inner.secret_store else {
            return;
        };
        if !state.persist_cache {
            let _ = store.clear();
            return;
        }
        if state.status == SessionStatus::Unlocked && state.keys.is_some() {
            if self.store_cache_locked(state).is_err() {
                self.clear_cache_locked(state);
            }
            return;
        }
        if state.status != SessionStatus::VaultLocked {
            return;
        }
        // VaultLocked has no DEK in memory; only refresh the tokens of an
        // existing auto-login cache so a rotated refresh token is not lost.
        let Some(session) = state.session.as_ref() else {
            return;
        };
        let updated = (|| -> Result<(), ClientError> {
            let Some(payload) = store.load().map_err(|_| {
                ClientError::CacheUnavailable("failed to load the protected session cache")
            })?
            else {
                return Ok(());
            };
            let cache = SecretCache::decode(&payload)?;
            let refreshed = cache.with_refreshed_tokens(
                session.refresh_token(),
                session.refresh_expires_at(),
            )?;
            let encoded = refreshed.encode()?;
            store.store(&encoded).map_err(|_| {
                ClientError::CacheUnavailable("failed to store the protected session cache")
            })
        })();
        if updated.is_err() {
            let _ = store.clear();
        }
    }

    fn clear_cache_locked(&self, _state: &State) {
        if let Some(store) = &self.inner.secret_store {
            let _ = store.clear();
        }
    }
}

async fn fetch_vault_metadata_with_token(
    client: &RemoteClient,
    access_token: &str,
) -> Result<(VaultSummary, KeySlotsResponse), ClientError> {
    let summary = client.get_current_vault(access_token).await?;
    if summary.state != VaultState::Active {
        return Err(ClientError::InvalidResponse("vault is not active"));
    }
    let key_slots = client.get_key_slots(access_token, summary.vault_id).await?;
    Ok((summary, key_slots))
}

fn session_info_locked(state: &State) -> Option<SessionInfo> {
    if state.status != SessionStatus::Unlocked {
        return None;
    }
    let session = state.session.as_ref()?;
    let keys = state.keys.as_ref()?;
    Some(SessionInfo {
        account_id: session.account_id(),
        session_id: session.session_id(),
        device_id: session.device_id().to_owned(),
        vault_id: keys.vault_id(),
        slot_type: keys.slot_type(),
        credential_generation: keys.credential_generation(),
        slot_generation: keys.slot_generation(),
        key_version: keys.key_version(),
        password_generation: keys.password_generation(),
        recovery_generation: keys.recovery_generation(),
        restore_epoch: keys.restore_epoch(),
        current_revision: keys.current_revision(),
    })
}

fn cached_unlock_failure_reason(error: &ClientError) -> LockReason {
    if error.is_session_revoked() {
        LockReason::SessionRevoked
    } else if error.is_credential_generation_changed() {
        LockReason::CredentialGenerationChanged
    } else if matches!(
        error,
        ClientError::InvalidCache(_) | ClientError::Protocol(_) | ClientError::InvalidResponse(_)
    ) {
        LockReason::InvalidCache
    } else {
        LockReason::RefreshFailure
    }
}

fn rotation_mismatch() -> ClientError {
    ClientError::SessionState("credential rotation does not match the unlocked vault")
}

fn validate_rotation_against_keys(
    keys: &VaultKeys,
    completed: &RotationCompleted,
) -> Result<(), ClientError> {
    let summary = completed.vault();
    let slot = completed.slot();
    let target = completed.slot_type();
    slot.validate().map_err(ClientError::Protocol)?;
    if summary.state != VaultState::Active {
        return Err(ClientError::InvalidResponse("rotated vault is not active"));
    }
    if summary.vault_id != keys.vault_id() || slot.vault_id != keys.vault_id() {
        return Err(rotation_mismatch());
    }
    if summary.key_version != keys.key_version() || slot.key_version != keys.key_version() {
        return Err(rotation_mismatch());
    }
    if slot.slot_type != target {
        return Err(rotation_mismatch());
    }
    let expected_credential_generation = match target {
        SlotType::Master => keys.password_generation(),
        SlotType::Recovery => keys.recovery_generation(),
    };
    let expected_slot_generation = keys.slot_generation_for(target);
    let next_credential_generation = expected_credential_generation
        .checked_add(1)
        .ok_or_else(rotation_mismatch)?;
    let next_slot_generation = expected_slot_generation
        .checked_add(1)
        .ok_or_else(rotation_mismatch)?;
    if slot.credential_generation != next_credential_generation
        || slot.slot_generation != next_slot_generation
    {
        return Err(rotation_mismatch());
    }
    match target {
        SlotType::Master => {
            if summary.password_generation != next_credential_generation
                || summary.recovery_generation < keys.recovery_generation()
            {
                return Err(rotation_mismatch());
            }
        }
        SlotType::Recovery => {
            if summary.recovery_generation != next_credential_generation
                || summary.password_generation < keys.password_generation()
            {
                return Err(rotation_mismatch());
            }
            if keys.slot_type() == SlotType::Master
                && summary.password_generation != keys.password_generation()
            {
                return Err(rotation_mismatch());
            }
        }
    }
    Ok(())
}

impl fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock_state();
        f.debug_struct("SessionManager")
            .field("status", &state.status)
            .field("generation", &state.generation)
            .field("info", &session_info_locked(&state))
            .field("has_tokens", &state.session.is_some())
            .field(
                "access_token",
                &state.session.as_ref().map(|_| REDACTED),
            )
            .field(
                "refresh_token",
                &state.session.as_ref().map(|_| REDACTED),
            )
            .field("has_keys", &state.keys.is_some())
            .field("dek", &state.keys.as_ref().map(|_| REDACTED))
            .field(
                "auth_in_flight",
                &self.inner.auth_in_flight.load(Ordering::SeqCst),
            )
            .field(
                "refresh_in_flight",
                &self.inner.refresh_in_flight.load(Ordering::SeqCst),
            )
            .field("keep_cache_on_lock", &self.inner.keep_cache_on_lock)
            .field("secret_store", &self.inner.secret_store.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn session_manager_is_send_sync_clone() {
        assert_send_sync::<SessionManager>();
        assert_send_sync::<SessionConfig>();
        assert_send_sync::<SessionInfo>();
    }

    #[test]
    fn lock_reasons_document_cache_policy() {
        for reason in [LockReason::Manual, LockReason::Idle, LockReason::ScreenLock] {
            assert!(reason.allows_cache_preservation());
            assert!(!reason.always_clears_cache());
        }
        for reason in [
            LockReason::Logout,
            LockReason::DeviceRemoved,
            LockReason::AccountDeleted,
            LockReason::SessionRevoked,
            LockReason::CredentialGenerationChanged,
            LockReason::RefreshFailure,
            LockReason::InvalidCache,
        ] {
            assert!(!reason.allows_cache_preservation());
            assert!(reason.always_clears_cache());
        }
        assert_eq!(LockReason::Logout.target_status(), SessionStatus::SignedOut);
        assert_eq!(
            LockReason::AccountDeleted.target_status(),
            SessionStatus::SignedOut
        );
        assert_eq!(LockReason::Manual.target_status(), SessionStatus::Locked);
    }
}
