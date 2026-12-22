mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use common::TestServer;
use pnb_client_core::{
    ApiError, ClientError, LockReason, MemorySecretStore, RemoteClient, RetryConfig, RotationCompleted,
    SecretCache, SecretStore, SecretStoreError, SessionManager, SessionStatus, TransportConfig,
    WsCloseReason, WsError, begin_rotation, begin_setup, codes, login_and_unlock, reauth_with_secret,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::SlotType;
use pnb_protocol::{ID_LEN, KEY_LEN, random_array};
use pnb_server::backend::MemoryBackend;
use pnb_server::http::router_with_backend;
use pnb_server::{ServerConfig, ServerCore, ServerLogger};
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"session-test-master-password";
const RECOVERY: &[u8] = b"session-test-recovery-code";
const NEW_MASTER: &[u8] = b"session-test-rotated-master-password";
const NEW_RECOVERY: &[u8] = b"session-test-rotated-recovery-code";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-session-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp log dir");
    dir
}

fn cleanup_dir(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

fn loopback_config() -> TransportConfig {
    TransportConfig {
        connect_timeout: Duration::from_secs(1),
        request_timeout: Duration::from_secs(5),
        ws_handshake_timeout: Duration::from_secs(2),
        max_response_bytes: 256 * 1024,
        retry: RetryConfig {
            max_attempts: 2,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(4),
            max_retry_after: Duration::from_millis(50),
            max_total_delay: Duration::from_millis(100),
        },
        allow_loopback_http: true,
    }
}

fn client_for(server: &TestServer) -> RemoteClient {
    RemoteClient::from_url(&format!("http://{}", server.addr), loopback_config())
        .expect("remote client for loopback server")
}

#[derive(Clone, Debug)]
struct InjectedFailure {
    method: String,
    path: String,
    status: u16,
    body: String,
}

#[derive(Clone, Default)]
struct Hooks {
    inner: Arc<HooksInner>,
}

#[derive(Default)]
struct HooksInner {
    requests: Mutex<Vec<(String, String)>>,
    delays: Mutex<Vec<(String, String, Duration)>>,
    failures: Mutex<Vec<InjectedFailure>>,
}

impl Hooks {
    fn new() -> Self {
        Self::default()
    }

    fn record(&self, method: &str, path: &str) {
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((method.to_owned(), path.to_owned()));
    }

    fn count(&self, method: &str, path: &str) -> usize {
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(m, p)| m == method && p == path)
            .count()
    }

    async fn wait_for(&self, method: &str, path: &str, count: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if self.count(method, path) >= count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {method} {path} x{count}"));
    }

    fn set_delay(&self, method: &str, path: &str, delay: Duration) {
        let mut delays = self.inner.delays.lock().unwrap_or_else(|p| p.into_inner());
        delays.retain(|(m, p, _)| !(m == method && p == path));
        delays.push((method.to_owned(), path.to_owned(), delay));
    }

    fn clear_delay(&self, method: &str, path: &str) {
        let mut delays = self.inner.delays.lock().unwrap_or_else(|p| p.into_inner());
        delays.retain(|(m, p, _)| !(m == method && p == path));
    }

    fn delay_for(&self, method: &str, path: &str) -> Option<Duration> {
        self.inner
            .delays
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|(m, p, _)| m == method && p == path)
            .map(|(_, _, delay)| *delay)
    }

    fn fail(&self, method: &str, path: &str, status: u16, body: &str) {
        self.inner
            .failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(InjectedFailure {
                method: method.to_owned(),
                path: path.to_owned(),
                status,
                body: body.to_owned(),
            });
    }

    fn clear_failures(&self) {
        self.inner
            .failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    fn failure_for(&self, method: &str, path: &str) -> Option<(u16, String)> {
        self.inner
            .failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|failure| failure.method == method && failure.path == path)
            .map(|failure| (failure.status, failure.body.clone()))
    }
}

async fn hooks_middleware(
    State(hooks): State<Hooks>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    hooks.record(&method, &path);
    if let Some(delay) = hooks.delay_for(&method, &path) {
        tokio::time::sleep(delay).await;
    }
    if let Some((status, body)) = hooks.failure_for(&method, &path) {
        return (
            StatusCode::from_u16(status).expect("valid injected status"),
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response();
    }
    next.run(request).await
}

async fn start_server(name: &str) -> (TestServer, PathBuf, Hooks) {
    let log_dir = temp_log_dir(name);
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let config = ServerConfig {
        refresh_grace_seconds: 0,
        ..ServerConfig::default()
    };
    let core = ServerCore::with_config_and_logger(config, logger).expect("server core");
    let backend = Arc::new(MemoryBackend::new(core));
    let hooks = Hooks::new();
    let router = router_with_backend(backend).layer(middleware::from_fn_with_state(
        hooks.clone(),
        hooks_middleware,
    ));
    let server = TestServer::start(router).await;
    (server, log_dir, hooks)
}

fn make_manifest(vault_id: [u8; ID_LEN], dek: &[u8; KEY_LEN]) -> EncryptedRecord {
    EncryptedRecord::seal(
        dek,
        RecordMeta {
            vault_id,
            record_id: MANIFEST_RECORD_ID,
            record_kind: RecordKind::Manifest,
            operation: Operation::ManifestUpdate,
            mutation_id: random_array::<ID_LEN>().expect("manifest mutation"),
            key_version: 1,
            record_version: 1,
        },
        b"{\"categories\":[],\"tags\":[]}",
    )
    .expect("seal manifest")
}

async fn setup_empty(client: &RemoteClient, username: &str) -> ([u8; ID_LEN], [u8; KEY_LEN]) {
    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = random_array::<KEY_LEN>().expect("dek");
    let manifest = make_manifest(vault_id, &dek);
    let staged = begin_setup(client, username, PASSWORD, RECOVERY)
        .await
        .expect("begin setup");
    let completed = staged
        .finish(client, SetupMode::Empty, vault_id, &dek, Some(manifest))
        .await
        .expect("finish empty setup");
    assert_eq!(completed.vault().state, VaultState::Active);
    (vault_id, dek)
}

fn manager_with(
    client: &RemoteClient,
    store: Option<Arc<dyn SecretStore>>,
    keep_cache_on_lock: bool,
) -> SessionManager {
    SessionManager::new(client.clone(), store, keep_cache_on_lock)
}

async fn login_manager(
    manager: &SessionManager,
    username: &str,
    slot_type: SlotType,
    secret: &[u8],
    device_id: &str,
) -> pnb_client_core::SessionInfo {
    manager
        .login_with_password(username, slot_type, secret, device_id, "Session Device")
        .await
        .expect("manager login");
    manager.info().expect("session info after login")
}

fn memory_store() -> Arc<MemorySecretStore> {
    Arc::new(MemorySecretStore::new())
}

fn as_store(store: &Arc<MemorySecretStore>) -> Arc<dyn SecretStore> {
    store.clone()
}

fn decode_memory_cache(store: &MemorySecretStore) -> SecretCache {
    let payload = store
        .load()
        .expect("load stored cache")
        .expect("cache payload present");
    SecretCache::decode(&payload).expect("decode stored cache")
}

fn api_error(status: u16, code: &str, message: &str) -> ClientError {
    ClientError::Api(Box::new(ApiError {
        status,
        code: code.to_owned(),
        message: message.to_owned(),
        retry_after_seconds: None,
        retry_after_header: None,
        conflict: None,
        conflicts: None,
        request_id: None,
    }))
}

#[derive(Default)]
struct TestStore {
    payload: Mutex<Option<Zeroizing<Vec<u8>>>>,
    fail_store: AtomicBool,
    fail_load: AtomicBool,
    load_calls: AtomicUsize,
    store_calls: AtomicUsize,
    clear_calls: AtomicUsize,
}

impl TestStore {
    fn new() -> Self {
        Self::default()
    }

    fn seed(&self, payload: &[u8]) {
        *self.payload.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(Zeroizing::new(payload.to_vec()));
    }

    fn is_empty(&self) -> bool {
        self.payload
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
    }

    fn stored(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.payload
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|payload| Zeroizing::new(payload.to_vec()))
    }

    fn set_fail_store(&self, fail: bool) {
        self.fail_store.store(fail, Ordering::SeqCst);
    }

    fn set_fail_load(&self, fail: bool) {
        self.fail_load.store(fail, Ordering::SeqCst);
    }

    fn clear_count(&self) -> usize {
        self.clear_calls.load(Ordering::SeqCst)
    }
}

impl SecretStore for TestStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_load.load(Ordering::SeqCst) {
            return Err(SecretStoreError::Io);
        }
        Ok(self.stored())
    }

    fn store(&self, payload: &[u8]) -> Result<(), SecretStoreError> {
        self.store_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_store.load(Ordering::SeqCst) {
            return Err(SecretStoreError::Io);
        }
        self.seed(payload);
        Ok(())
    }

    fn clear(&self) -> Result<(), SecretStoreError> {
        self.clear_calls.fetch_add(1, Ordering::SeqCst);
        *self.payload.lock().unwrap_or_else(|p| p.into_inner()) = None;
        Ok(())
    }
}

async fn completed_rotation(
    client: &RemoteClient,
    username: &str,
    target: SlotType,
    new_secret: &[u8],
) -> RotationCompleted {
    let source = login_and_unlock(
        client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-rotation-source",
        "Rotation Source",
    )
    .await
    .expect("rotation source login");
    let access = source.session().access_token();
    let keys = source.keys();
    let reauth = reauth_with_secret(
        client,
        access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("rotation source reauth");
    let pending = begin_rotation(client, access, reauth.maintenance_token(), keys, target, new_secret)
        .await
        .expect("begin rotation");
    let prepared = pending
        .prepare_finish(keys, new_secret)
        .expect("prepare rotation finish");
    prepared
        .submit(client, access, reauth.maintenance_token())
        .await
        .expect("submit rotation")
}

#[tokio::test]
async fn password_login_installs_session_and_stores_cache() {
    let (server, log_dir, _hooks) = start_server("login").await;
    let client = client_for(&server);
    let username = "SessionLoginUser";
    let (vault_id, dek) = setup_empty(&client, username).await;

    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(!manager.is_unlocked());
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());

    let before_generation = manager.generation();
    let info = login_manager(&manager, username, SlotType::Master, PASSWORD, "device-alpha").await;
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert!(manager.is_unlocked());
    assert!(manager.generation() > before_generation);
    assert_eq!(info.device_id, "device-alpha");
    assert_eq!(info.vault_id, vault_id);
    assert_eq!(info.slot_type, SlotType::Master);
    assert_eq!(info.credential_generation, 1);
    assert_eq!(info.slot_generation, 1);
    assert_eq!(info.key_version, 1);
    assert_eq!(info.password_generation, 1);
    assert_eq!(info.recovery_generation, 1);

    let access_token = manager.access_token().expect("access token while unlocked");
    assert!(!access_token.expose_secret().is_empty());
    let shown = format!("{access_token:?}");
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains(access_token.expose_secret()));

    let summary = client
        .get_current_vault(access_token.expose_secret())
        .await
        .expect("vault summary with manager token");
    assert_eq!(summary.vault_id, vault_id);
    assert_eq!(info.restore_epoch, summary.restore_epoch);
    assert_eq!(info.current_revision, summary.current_revision);
    assert_eq!(manager.info(), Some(info.clone()));
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    assert_eq!(manager.vault_id(), Some(vault_id));

    let already_unlocked = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("already unlocked manager rejects cached unlock");
    assert!(
        matches!(already_unlocked, ClientError::SessionState(_)),
        "{already_unlocked:?}"
    );
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);

    let rendered = format!("{manager:?}");
    assert!(rendered.contains("SessionManager"));
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(access_token.expose_secret()));
    assert!(!rendered.contains(std::str::from_utf8(PASSWORD).expect("password utf8")));
    assert!(!rendered.contains(&format!("{dek:?}")));
    let info_debug = format!("{info:?}");
    assert!(!info_debug.contains(std::str::from_utf8(PASSWORD).expect("password utf8")));
    assert!(!info_debug.contains(access_token.expose_secret()));

    let cache = decode_memory_cache(&store);
    assert_eq!(cache.origin(), client.endpoint().origin());
    assert_eq!(cache.account_id(), info.account_id);
    assert_eq!(cache.vault_id(), vault_id);
    assert_eq!(cache.device_id(), "device-alpha");
    assert_eq!(cache.session_id(), info.session_id);
    assert_eq!(cache.slot_type(), SlotType::Master);
    assert_eq!(cache.credential_generation(), 1);
    assert_eq!(cache.slot_generation(), 1);
    assert_eq!(cache.key_version(), 1);
    assert_eq!(cache.password_generation(), 1);
    assert_eq!(cache.recovery_generation(), 1);
    assert!(cache.expected_key_slot().vault_id == vault_id);

    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(
        store.load().expect("load").is_some(),
        "rejected cached unlock must not count as an auth operation in flight"
    );

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn lock_without_policy_clears_memory_and_cache() {
    let (server, log_dir, _hooks) = start_server("lock-clear").await;
    let client = client_for(&server);
    let username = "SessionLockClearUser";
    let (_, _) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), false);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-lock").await;
    assert!(manager.copy_dek().is_some());
    assert!(manager.access_token().is_some());
    assert!(store.load().expect("load").is_some());
    let before_generation = manager.generation();

    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(!manager.is_unlocked());
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(manager.key_metadata().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::Manual));

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn lock_with_policy_preserves_cache_and_cached_unlock_restores_dek() {
    let (server, log_dir, hooks) = start_server("lock-preserve").await;
    let client = client_for(&server);
    let username = "SessionLockPreserveUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info = login_manager(&manager, username, SlotType::Master, PASSWORD, "device-preserve").await;
    let first_access = manager.access_token().expect("access").expose_secret().to_owned();

    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_some());
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 0);

    manager
        .unlock_with_cached_secret()
        .await
        .expect("cached unlock after manual lock");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    let restored = manager.info().expect("info");
    assert_eq!(restored.account_id, info.account_id);
    assert_eq!(restored.session_id, info.session_id);
    assert_eq!(restored.device_id, info.device_id);
    assert_eq!(restored.vault_id, vault_id);
    assert_eq!(restored.slot_type, SlotType::Master);
    assert_eq!(restored.credential_generation, 1);
    assert_eq!(restored.slot_generation, 1);
    let second_access = manager
        .access_token()
        .expect("new access")
        .expose_secret()
        .to_owned();
    assert_ne!(second_access, first_access);
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 1);
    let decoded = decode_memory_cache(&store);
    assert_eq!(decoded.session_id(), info.session_id);
    assert_eq!(decoded.vault_id(), vault_id);

    for reason in [LockReason::Idle, LockReason::ScreenLock] {
        manager.lock(reason);
        assert_eq!(manager.status(), SessionStatus::Locked);
        assert!(manager.copy_dek().is_none());
        assert!(manager.access_token().is_none());
        assert!(
            store.load().expect("load").is_some(),
            "{reason:?} should preserve cache"
        );
        manager
            .unlock_with_cached_secret()
            .await
            .unwrap_or_else(|err| panic!("cached unlock after {reason:?}: {err:?}"));
        assert_eq!(manager.status(), SessionStatus::Unlocked);
        assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
        assert_eq!(manager.info().expect("info").session_id, info.session_id);
    }
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 3);

    // A non-lock reason always clears the cache even when keep_cache is enabled.
    manager.lock(LockReason::SessionRevoked);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(store.load().expect("load").is_none());

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cached_unlock_rejects_corrupt_and_foreign_origin_cache() {
    let (server_a, log_dir_a, hooks_a) = start_server("cache-corrupt").await;
    let client_a = client_for(&server_a);
    let store = memory_store();
    store.store(b"corrupt-cache-payload").expect("seed corrupt cache");
    let manager = manager_with(&client_a, Some(as_store(&store)), true);
    let before_generation = manager.generation();
    let error = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("corrupt cache must not unlock");
    assert!(matches!(error, ClientError::InvalidCache(_)), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.copy_dek().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.info().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::InvalidCache));
    assert_eq!(hooks_a.count("POST", "/v1/auth/refresh"), 0);

    let username = "SessionOriginUser";
    let (vault_id, _) = setup_empty(&client_a, username).await;
    let store_origin = memory_store();
    let manager_a = manager_with(&client_a, Some(as_store(&store_origin)), true);
    let info = login_manager(&manager_a, username, SlotType::Master, PASSWORD, "device-origin").await;
    assert_eq!(info.vault_id, vault_id);
    manager_a.lock(LockReason::Manual);
    assert!(store_origin.load().expect("load").is_some());

    let (server_b, log_dir_b, hooks_b) = start_server("cache-foreign").await;
    let client_b = client_for(&server_b);
    let manager_b = manager_with(&client_b, Some(as_store(&store_origin)), true);
    let before_generation_b = manager_b.generation();
    let error = manager_b
        .unlock_with_cached_secret()
        .await
        .expect_err("foreign origin cache must not unlock");
    assert!(matches!(error, ClientError::InvalidCache(_)), "{error:?}");
    assert_eq!(manager_b.status(), SessionStatus::Locked);
    assert!(manager_b.copy_dek().is_none());
    assert!(manager_b.access_token().is_none());
    assert!(store_origin.load().expect("load").is_none());
    assert!(manager_b.generation() > before_generation_b);
    assert_eq!(
        manager_b.last_lock_reason(),
        Some(LockReason::InvalidCache)
    );
    assert_eq!(hooks_b.count("POST", "/v1/auth/refresh"), 0);

    drop(server_a);
    drop(server_b);
    cleanup_dir(&log_dir_a);
    cleanup_dir(&log_dir_b);
}

#[tokio::test]
async fn cached_unlock_refresh_failure_clears_cache_and_locks() {
    let (server, log_dir, _hooks) = start_server("cache-revoked").await;
    let client = client_for(&server);
    let username = "SessionRevokedCacheUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-revoked").await;
    let access = manager.access_token().expect("access").expose_secret().to_owned();
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());

    // Revoke the session on the server directly; the manager still holds the
    // protected cache with the now-revoked refresh token.
    client.logout(&access).await.expect("server logout");
    let before_generation = manager.generation();
    let error = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("revoked refresh token must fail closed");
    assert!(error.is_session_fatal() || matches!(error, ClientError::Api(_)));
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.copy_dek().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.info().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::RefreshFailure)
    );

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cached_unlock_network_failure_clears_cache_and_locks() {
    let (server, log_dir, _hooks) = start_server("cache-network").await;
    let client = client_for(&server);
    let username = "SessionNetworkCacheUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-network").await;
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());
    drop(server);

    let before_generation = manager.generation();
    let error = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("network failure must not unlock");
    assert!(error.is_retryable() || error.is_timeout() || matches!(error, ClientError::Transport(_)));
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::RefreshFailure)
    );
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cached_unlock_post_refresh_fetch_failure_clears_cache_and_locks() {
    let (server, log_dir, hooks) = start_server("cache-fetch").await;
    let client = client_for(&server);
    let username = "SessionFetchCacheUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-fetch").await;
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());
    hooks.fail(
        "GET",
        "/v1/vault",
        500,
        "{\"code\":\"internal_error\",\"message\":\"injected\"}",
    );
    let before_generation = manager.generation();
    let error = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("post-refresh fetch failure must fail closed");
    assert!(matches!(error, ClientError::Api(_)), "{error:?}");
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 1);
    assert!(hooks.count("GET", "/v1/vault") >= 1);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.copy_dek().is_none());
    assert!(manager.access_token().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::RefreshFailure)
    );

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cached_unlock_post_refresh_failure_uses_error_based_lock_reason() {
    let (server, log_dir, hooks) = start_server("cache-fetch-reasons").await;
    let client = client_for(&server);
    let username = "SessionFetchReasonUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(
        &manager,
        username,
        SlotType::Master,
        PASSWORD,
        "device-fetch-reason",
    )
    .await;

    let cases = [
        (
            401,
            "{\"code\":\"session_revoked\",\"message\":\"revoked\"}",
            LockReason::SessionRevoked,
        ),
        (
            401,
            "{\"code\":\"credential_generation_changed\",\"message\":\"changed\"}",
            LockReason::CredentialGenerationChanged,
        ),
        (200, "not-json", LockReason::InvalidCache),
    ];
    for (status, body, expected_reason) in cases {
        hooks.clear_failures();
        if manager.status() != SessionStatus::Unlocked {
            login_manager(
                &manager,
                username,
                SlotType::Master,
                PASSWORD,
                "device-fetch-reason",
            )
            .await;
        }
        manager.lock(LockReason::Manual);
        assert!(store.load().expect("load").is_some());
        hooks.fail("GET", "/v1/vault", status, body);
        let error = manager
            .unlock_with_cached_secret()
            .await
            .expect_err("post-refresh failure must fail closed");
        assert!(hooks.count("POST", "/v1/auth/refresh") >= 1);
        assert_eq!(manager.status(), SessionStatus::Locked);
        assert!(manager.info().is_none());
        assert!(manager.access_token().is_none());
        assert!(manager.copy_dek().is_none());
        assert!(store.load().expect("load").is_none());
        assert_eq!(
            manager.last_lock_reason(),
            Some(expected_reason),
            "{error:?}"
        );
    }

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cached_unlock_store_load_failure_stays_locked_safely() {
    let (server, log_dir, _hooks) = start_server("cache-load").await;
    let client = client_for(&server);
    let store = Arc::new(TestStore::new());
    store.seed(b"some-protected-bytes");
    store.set_fail_load(true);
    let manager = manager_with(&client, Some(store.clone()), true);
    let before_generation = manager.generation();
    let error = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("load failure must not unlock");
    assert!(matches!(error, ClientError::CacheUnavailable(_)), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.copy_dek().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.info().is_none());
    assert_eq!(manager.generation(), before_generation);
    assert_eq!(store.load_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.clear_count(), 0);

    store.set_fail_load(false);
    let empty_store = Arc::new(TestStore::new());
    let manager_no_cache = manager_with(&client, Some(empty_store.clone()), true);
    let error = manager_no_cache
        .unlock_with_cached_secret()
        .await
        .expect_err("missing cache must not unlock");
    assert!(matches!(error, ClientError::CacheUnavailable(_)), "{error:?}");
    assert_eq!(manager_no_cache.status(), SessionStatus::Locked);
    assert!(manager_no_cache.copy_dek().is_none());

    let no_store = manager_with(&client, None, true);
    let error = no_store
        .unlock_with_cached_secret()
        .await
        .expect_err("missing store must not unlock");
    assert!(matches!(error, ClientError::CacheUnavailable(_)), "{error:?}");
    assert_eq!(no_store.status(), SessionStatus::Locked);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn logout_clears_memory_cache_and_returns_api_result() {
    let (server, log_dir, hooks) = start_server("logout").await;
    let client = client_for(&server);
    let username = "SessionLogoutUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-logout").await;
    assert!(store.load().expect("load").is_some());
    let before_generation = manager.generation();

    manager.logout().await.expect("logout ok");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert!(!manager.is_unlocked());
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::Logout));

    // Logout while locked still clears the preserved cache and returns Ok.
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-logout-2").await;
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());
    manager.logout().await.expect("logout while locked");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert!(store.load().expect("load").is_none());

    // API errors are returned after cleanup has already been performed.
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-logout-3").await;
    assert!(store.load().expect("load").is_some());
    hooks.fail(
        "POST",
        "/v1/auth/logout",
        500,
        "{\"code\":\"internal_error\",\"message\":\"injected\"}",
    );
    let error = manager.logout().await.expect_err("injected logout failure");
    assert!(matches!(error, ClientError::Api(_)), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn delete_device_self_and_other_targets() {
    let (server, log_dir, hooks) = start_server("delete-device").await;
    let client = client_for(&server);
    let username = "SessionDeleteDeviceUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info = login_manager(&manager, username, SlotType::Master, PASSWORD, "device-self").await;
    let access = manager.access_token().expect("access").expose_secret().to_owned();
    let dek_before = manager.copy_dek().expect("dek");

    let other = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-other",
        "Other Device",
    )
    .await
    .expect("other login");
    let other_session = other.session().session_id();
    let other_access = other.session().access_token().to_owned();
    assert_ne!(other_session, info.session_id);
    assert_ne!(other_access, access);

    manager
        .delete_device(other_session)
        .await
        .expect("delete other device");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.info(), Some(info.clone()));
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), dek_before.as_ref());
    assert!(store.load().expect("load").is_some());
    let revoked = client
        .get_current_vault(&other_access)
        .await
        .expect_err("other session revoked");
    assert!(revoked.is_session_fatal(), "{revoked:?}");

    let own_path = format!("/v1/devices/{}", encode_id_hex(&info.session_id));
    hooks.fail(
        "DELETE",
        &own_path,
        500,
        "{\"code\":\"internal_error\",\"message\":\"injected\"}",
    );
    let before_generation = manager.generation();
    let error = manager
        .delete_device(info.session_id)
        .await
        .expect_err("injected self delete failure");
    assert!(matches!(error, ClientError::Api(_)), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::DeviceRemoved));

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn delete_account_rejected_success_and_fatal_error() {
    let (server, log_dir, hooks) = start_server("delete-account").await;
    let client = client_for(&server);
    let username = "SessionDeleteAccountUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info = login_manager(&manager, username, SlotType::Master, PASSWORD, "device-account").await;
    let access = manager.access_token().expect("access").expose_secret().to_owned();
    let maintenance = reauth_with_secret(
        &client,
        &access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("reauth for account delete");
    let before_generation = manager.generation();
    let error = manager
        .delete_account(maintenance.maintenance_token())
        .await
        .expect_err("active account cannot be deleted");
    let api = error.api().expect("api error");
    assert_eq!(api.status, 400);
    assert_eq!(api.code, codes::INVALID_INPUT);
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.info(), Some(info));
    assert_eq!(manager.generation(), before_generation);
    assert!(manager.copy_dek().is_some());
    assert!(store.load().expect("load").is_some());

    hooks.clear_failures();
    hooks.fail("DELETE", "/v1/account", 200, "{}");
    manager
        .delete_account("injected-maintenance")
        .await
        .expect("injected account delete success");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::AccountDeleted));

    let before_generation = manager.generation();
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-account-2").await;
    assert!(store.load().expect("load").is_some());
    hooks.clear_failures();
    hooks.fail(
        "DELETE",
        "/v1/account",
        401,
        "{\"code\":\"session_revoked\",\"message\":\"revoked\"}",
    );
    let error = manager
        .delete_account("injected-maintenance")
        .await
        .expect_err("fatal account delete error");
    assert!(error.is_session_fatal(), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn delete_account_stale_fatal_error_keeps_newer_session() {
    let (server, log_dir, hooks) = start_server("delete-account-stale").await;
    let client = client_for(&server);
    let username = "SessionDeleteAccountStaleUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-account-old").await;
    let old_access = manager
        .access_token()
        .expect("old access")
        .expose_secret()
        .to_owned();
    let maintenance = reauth_with_secret(
        &client,
        &old_access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("reauth for stale account delete");
    let maintenance_token = maintenance.maintenance_token().to_owned();

    hooks.set_delay("DELETE", "/v1/account", Duration::from_millis(350));
    hooks.fail(
        "DELETE",
        "/v1/account",
        401,
        "{\"code\":\"session_revoked\",\"message\":\"revoked\"}",
    );
    let task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.delete_account(&maintenance_token).await })
    };
    hooks.wait_for("DELETE", "/v1/account", 1).await;

    manager.lock(LockReason::Manual);
    let new_info =
        login_manager(&manager, username, SlotType::Master, PASSWORD, "device-account-new").await;
    let new_generation = manager.generation();
    let new_access = manager
        .access_token()
        .expect("new access")
        .expose_secret()
        .to_owned();
    let cache_before = store.load().expect("load cache").expect("cache present");

    let error = task
        .await
        .expect("delete task join")
        .expect_err("injected fatal account delete error");
    assert!(error.is_session_fatal(), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.info(), Some(new_info));
    assert_eq!(manager.generation(), new_generation);
    assert_eq!(
        manager.access_token().expect("new access").expose_secret(),
        new_access
    );
    let cache_after = store
        .load()
        .expect("load cache after stale error")
        .expect("newer cache present");
    assert_eq!(*cache_before, *cache_after);
    let summary = client
        .get_current_vault(&new_access)
        .await
        .expect("newer session still usable");
    assert_eq!(summary.vault_id, manager.vault_id().expect("vault id"));

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn delete_account_success_keeps_newer_session_after_generation_change() {
    let (server, log_dir, hooks) = start_server("delete-account-success-race").await;
    let client = client_for(&server);
    let old_username = "SessionDeleteAccountOldUser";
    let new_username = "SessionDeleteAccountNewUser";
    setup_empty(&client, old_username).await;
    let (new_vault_id, new_dek) = setup_empty(&client, new_username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(
        &manager,
        old_username,
        SlotType::Master,
        PASSWORD,
        "device-account-old",
    )
    .await;
    let old_access = manager
        .access_token()
        .expect("old access")
        .expose_secret()
        .to_owned();
    let maintenance = reauth_with_secret(
        &client,
        &old_access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("reauth for delayed account delete");
    let maintenance_token = maintenance.maintenance_token().to_owned();

    hooks.set_delay("DELETE", "/v1/account", Duration::from_millis(350));
    hooks.fail("DELETE", "/v1/account", 200, "{}");
    let task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.delete_account(&maintenance_token).await })
    };
    hooks.wait_for("DELETE", "/v1/account", 1).await;

    manager.lock(LockReason::Manual);
    let new_info = login_manager(
        &manager,
        new_username,
        SlotType::Master,
        PASSWORD,
        "device-account-new",
    )
    .await;
    let new_generation = manager.generation();
    let new_access = manager
        .access_token()
        .expect("new access")
        .expose_secret()
        .to_owned();
    let cache_before = store.load().expect("load cache").expect("cache present");

    task.await
        .expect("delete task join")
        .expect("delayed account delete success");

    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.info(), Some(new_info));
    assert_eq!(manager.generation(), new_generation);
    assert_eq!(manager.last_lock_reason(), None);
    assert_eq!(
        manager.access_token().expect("new access").expose_secret(),
        new_access
    );
    assert_eq!(manager.copy_dek().expect("new dek").as_ref(), &new_dek);
    let cache_after = store
        .load()
        .expect("load cache after delayed success")
        .expect("newer cache present");
    assert_eq!(*cache_before, *cache_after);
    let summary = client
        .get_current_vault(&new_access)
        .await
        .expect("newer session still usable");
    assert_eq!(summary.vault_id, new_vault_id);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn delete_device_other_fatal_error_locks_and_clears_session() {
    let (server, log_dir, hooks) = start_server("delete-device-fatal").await;
    let client = client_for(&server);
    let username = "SessionDeleteDeviceFatalUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(
        &manager,
        username,
        SlotType::Master,
        PASSWORD,
        "device-fatal-self",
    )
    .await;
    let other = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-fatal-other",
        "Other Fatal Device",
    )
    .await
    .expect("other login");
    let other_session = other.session().session_id();
    let other_path = format!("/v1/devices/{}", encode_id_hex(&other_session));
    hooks.fail(
        "DELETE",
        &other_path,
        401,
        "{\"code\":\"session_revoked\",\"message\":\"revoked\"}",
    );
    let before_generation = manager.generation();

    let error = manager
        .delete_device(other_session)
        .await
        .expect_err("injected fatal error while deleting other device");
    assert!(error.is_session_fatal(), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::SessionRevoked));

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn handle_session_error_clears_only_fatal_errors() {
    let (server, log_dir, _hooks) = start_server("session-errors").await;
    let client = client_for(&server);
    let username = "SessionErrorUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info = login_manager(&manager, username, SlotType::Master, PASSWORD, "device-errors").await;
    let generation = manager.generation();
    let (observed_token, observed_generation) = manager
        .access_token_with_generation()
        .expect("token and generation while unlocked");
    assert_eq!(observed_generation, generation);
    assert_eq!(
        observed_token.expose_secret(),
        manager.access_token().expect("access").expose_secret()
    );

    let nonfatal = [
        ClientError::WebSocket(WsError::Closed {
            code: Some(1008),
            reason: WsCloseReason::UnexpectedDataFrame,
        }),
        ClientError::WebSocket(WsError::Closed {
            code: None,
            reason: WsCloseReason::Other,
        }),
        ClientError::WebSocket(WsError::Timeout),
        api_error(401, codes::TOKEN_EXPIRED, "access token expired"),
    ];
    for error in &nonfatal {
        assert!(
            !manager.handle_session_error(generation, error),
            "{error:?}"
        );
        assert_eq!(manager.status(), SessionStatus::Unlocked);
        assert_eq!(manager.generation(), generation);
        assert_eq!(manager.info(), Some(info.clone()));
        assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
        assert!(store.load().expect("load").is_some());
    }

    let revoked = api_error(401, codes::SESSION_REVOKED, "session revoked");
    assert!(manager.handle_session_error(generation, &revoked));
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.access_token_with_generation().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::SessionRevoked));

    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-errors-2").await;
    let generation = manager.generation();
    let changed = api_error(
        401,
        codes::CREDENTIAL_GENERATION_CHANGED,
        "credential generation changed",
    );
    assert!(manager.handle_session_error(generation, &changed));
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > generation);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::CredentialGenerationChanged)
    );

    // Real WebSocket close mapped to SessionRevoked clears the manager; the
    // observed generation is captured before the connection is opened.
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-ws").await;
    let ws_info = manager.info().expect("ws info");
    let (ws_access, ws_generation) = manager
        .access_token_with_generation()
        .expect("ws token and generation");
    let ticket = client
        .ws_ticket(ws_access.expose_secret(), vault_id)
        .await
        .expect("ws ticket");
    let mut ws = client
        .connect_ws(vault_id, ticket.ticket())
        .await
        .expect("connected ws");
    let other = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-ws-killer",
        "Killer",
    )
    .await
    .expect("killer login");
    client
        .delete_device(other.session().access_token(), ws_info.session_id)
        .await
        .expect("delete manager device from the other session");
    // The delete above uses the other session token to remove the manager
    // session; the server closes the manager's websocket with session_revoked.
    let close_error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("fatal websocket close");
    assert!(close_error.is_session_fatal(), "{close_error:?}");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert!(manager.handle_session_error(ws_generation, &close_error));
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());

    drop(ws);
    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn stale_fatal_session_error_does_not_clear_newer_session() {
    let (server, log_dir, _hooks) = start_server("stale-fatal").await;
    let client = client_for(&server);
    let username = "SessionStaleFatalUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);

    let old_info =
        login_manager(&manager, username, SlotType::Master, PASSWORD, "device-stale-old").await;
    let old_generation = manager.generation();
    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);

    let new_info =
        login_manager(&manager, username, SlotType::Master, PASSWORD, "device-stale-new").await;
    let new_generation = manager.generation();
    assert!(new_generation > old_generation);
    let new_access = manager
        .access_token()
        .expect("new access")
        .expose_secret()
        .to_owned();
    assert_ne!(old_info.session_id, new_info.session_id);
    assert_ne!(old_info.device_id, new_info.device_id);
    let cache_before = store
        .load()
        .expect("load cache before stale error")
        .expect("newer cache present");

    let stale_errors = [
        api_error(401, codes::SESSION_REVOKED, "old session revoked"),
        api_error(
            401,
            codes::CREDENTIAL_GENERATION_CHANGED,
            "old credential generation changed",
        ),
    ];
    for error in &stale_errors {
        assert!(
            !manager.handle_session_error(old_generation, error),
            "stale fatal error must be ignored: {error:?}"
        );
        assert_eq!(manager.status(), SessionStatus::Unlocked);
        assert_eq!(manager.info(), Some(new_info.clone()));
        assert_eq!(manager.generation(), new_generation);
        assert_eq!(
            manager
                .access_token()
                .expect("newer access intact")
                .expose_secret(),
            new_access
        );
        assert_eq!(manager.copy_dek().expect("newer dek intact").as_ref(), &dek);
        let cache_after = store
            .load()
            .expect("load cache after stale error")
            .expect("newer cache still present");
        assert_eq!(*cache_before, *cache_after);
        let decoded = decode_memory_cache(&store);
        assert_eq!(decoded.session_id(), new_info.session_id);
        assert_eq!(decoded.device_id(), "device-stale-new");
        assert_eq!(decoded.vault_id(), vault_id);
        assert_eq!(decoded.account_id(), new_info.account_id);
    }

    // The current generation is still able to clear the session on a fatal
    // error, and the cache/origin/token are gone afterwards.
    assert!(manager.handle_session_error(new_generation, &stale_errors[0]));
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.access_token_with_generation().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > new_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::SessionRevoked));

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn second_password_login_while_unlocked_is_rejected_without_side_effects() {
    let (server, log_dir, hooks) = start_server("login-unlocked-reject").await;
    let client = client_for(&server);
    let username = "SessionSecondLoginUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info =
        login_manager(&manager, username, SlotType::Master, PASSWORD, "device-first-login").await;
    let generation = manager.generation();
    let access = manager
        .access_token()
        .expect("first access")
        .expose_secret()
        .to_owned();
    let cache_before = store.load().expect("load cache").expect("cache present");
    let start_before = hooks.count("POST", "/v1/auth/opaque/login/start");
    let finish_before = hooks.count("POST", "/v1/auth/opaque/login/finish");
    let logout_before = hooks.count("POST", "/v1/auth/logout");

    let error = manager
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "device-second-login",
            "Second Login",
        )
        .await
        .expect_err("second password login while unlocked must be rejected");
    assert!(matches!(error, ClientError::SessionState(_)), "{error:?}");
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(&access));
    assert!(!rendered.contains(std::str::from_utf8(PASSWORD).expect("password utf8")));

    assert_eq!(hooks.count("POST", "/v1/auth/opaque/login/start"), start_before);
    assert_eq!(hooks.count("POST", "/v1/auth/opaque/login/finish"), finish_before);
    assert_eq!(hooks.count("POST", "/v1/auth/logout"), logout_before);
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.info(), Some(info.clone()));
    assert_eq!(manager.generation(), generation);
    assert_eq!(
        manager.access_token().expect("same access").expose_secret(),
        access
    );
    assert_eq!(manager.copy_dek().expect("same dek").as_ref(), &dek);
    let cache_after = store
        .load()
        .expect("load cache after rejection")
        .expect("cache still present");
    assert_eq!(*cache_before, *cache_after);

    // The original session stays usable and no second server device/session
    // exists.
    let summary = client
        .get_current_vault(&access)
        .await
        .expect("original session still usable");
    assert_eq!(summary.vault_id, vault_id);
    let devices = client
        .list_devices(&access)
        .await
        .expect("list devices with original session");
    assert_eq!(devices.devices.len(), 1);
    assert_eq!(devices.devices[0].device_id, "device-first-login");
    assert_eq!(devices.devices[0].session_id, info.session_id);
    assert!(devices.devices[0].current);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn concurrent_second_password_login_is_rejected_after_gate_recheck() {
    let (server, log_dir, hooks) = start_server("login-unlocked-race").await;
    let client = client_for(&server);
    let username = "SessionConcurrentLoginUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    hooks.set_delay(
        "POST",
        "/v1/auth/opaque/login/finish",
        Duration::from_millis(350),
    );
    let first = {
        let manager = manager.clone();
        let username = username.to_owned();
        tokio::spawn(async move {
            manager
                .login_with_password(
                    &username,
                    SlotType::Master,
                    PASSWORD,
                    "device-race-first",
                    "First",
                )
                .await
        })
    };
    hooks
        .wait_for("POST", "/v1/auth/opaque/login/finish", 1)
        .await;
    let second = {
        let manager = manager.clone();
        let username = username.to_owned();
        tokio::spawn(async move {
            manager
                .login_with_password(
                    &username,
                    SlotType::Master,
                    PASSWORD,
                    "device-race-second",
                    "Second",
                )
                .await
        })
    };
    // The first login has not installed its session yet, so the second task
    // passes the fast pre-check and waits on the auth gate.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(hooks.count("POST", "/v1/auth/opaque/login/start"), 1);

    first.await.expect("first join").expect("first login succeeds");
    let error = second
        .await
        .expect("second join")
        .expect_err("second login must be rejected after the gate re-check");
    assert!(matches!(error, ClientError::SessionState(_)), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    let info = manager.info().expect("first session installed");
    assert_eq!(info.device_id, "device-race-first");
    assert_eq!(hooks.count("POST", "/v1/auth/opaque/login/start"), 1);
    assert_eq!(hooks.count("POST", "/v1/auth/opaque/login/finish"), 1);
    let devices = client
        .list_devices(
            manager
                .access_token()
                .expect("first access")
                .expose_secret(),
        )
        .await
        .expect("list devices");
    assert_eq!(devices.devices.len(), 1);
    assert_eq!(devices.devices[0].device_id, "device-race-first");
    assert_eq!(devices.devices[0].session_id, info.session_id);
    assert!(store.load().expect("load").is_some());

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn concurrent_refresh_is_single_flight_and_updates_cache() {
    let (server, log_dir, hooks) = start_server("refresh-single").await;
    let client = client_for(&server);
    let username = "SessionRefreshUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info = login_manager(&manager, username, SlotType::Master, PASSWORD, "device-refresh").await;
    let failed_token = manager.access_token().expect("access").expose_secret().to_owned();
    let generation_before = manager.generation();
    hooks.set_delay(
        "POST",
        "/v1/auth/refresh",
        Duration::from_millis(250),
    );

    let mut handles = Vec::new();
    for _ in 0..8 {
        let manager = manager.clone();
        let failed_token = failed_token.clone();
        handles.push(tokio::spawn(async move {
            manager.refresh_after_token_expired(&failed_token).await
        }));
    }
    let mut refreshed = Vec::new();
    for handle in handles {
        let token = handle
            .await
            .expect("refresh task join")
            .expect("single-flight refresh result");
        refreshed.push(token.expose_secret().to_owned());
    }
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 1);
    assert!(!refreshed.is_empty());
    let first = refreshed[0].clone();
    assert_ne!(first, failed_token);
    for token in &refreshed {
        assert_eq!(token, &first);
    }
    let current = manager
        .access_token()
        .expect("current access")
        .expose_secret()
        .to_owned();
    assert_eq!(current, first);
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.generation(), generation_before);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    assert_eq!(manager.info().expect("info").session_id, info.session_id);
    assert_eq!(manager.info().expect("info").vault_id, vault_id);

    let current_copy = manager
        .refresh_after_token_expired(&failed_token)
        .await
        .expect("current token is returned without a request");
    assert_eq!(current_copy.expose_secret(), current);
    assert!(!format!("{current_copy:?}").contains(&current));
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 1);

    // With a zero server-side refresh grace, a successful cached unlock
    // proves the cache was rewritten with the rotated refresh token.
    hooks.clear_delay("POST", "/v1/auth/refresh");
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());
    manager
        .unlock_with_cached_secret()
        .await
        .expect("cached unlock with rotated refresh token");
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 2);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    assert_eq!(manager.info().expect("info").session_id, info.session_id);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn concurrent_refresh_failure_locks_once_and_clears_secrets() {
    let (server, log_dir, hooks) = start_server("refresh-fail").await;
    let client = client_for(&server);
    let username = "SessionRefreshFailUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-refresh-fail").await;
    let failed_token = manager.access_token().expect("access").expose_secret().to_owned();
    let before_generation = manager.generation();
    hooks.set_delay(
        "POST",
        "/v1/auth/refresh",
        Duration::from_millis(200),
    );
    client
        .logout(&failed_token)
        .await
        .expect("revoke session before refresh");

    let mut handles = Vec::new();
    for _ in 0..8 {
        let manager = manager.clone();
        let failed_token = failed_token.clone();
        handles.push(tokio::spawn(async move {
            manager.refresh_after_token_expired(&failed_token).await
        }));
    }
    for handle in handles {
        let result = handle.await.expect("refresh task join");
        assert!(result.is_err(), "all callers must receive a safe error");
    }
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 1);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::RefreshFailure));

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn lock_during_inflight_refresh_discards_result_and_cache() {
    let (server, log_dir, hooks) = start_server("lock-refresh-race").await;
    let client = client_for(&server);
    let username = "SessionLockRefreshUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-lock-refresh").await;
    let failed_token = manager.access_token().expect("access").expose_secret().to_owned();
    let before_generation = manager.generation();
    hooks.set_delay(
        "POST",
        "/v1/auth/refresh",
        Duration::from_millis(350),
    );
    let task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.refresh_after_token_expired(&failed_token).await })
    };
    hooks
        .wait_for("POST", "/v1/auth/refresh", 1)
        .await;
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    let started = Instant::now();
    manager.lock(LockReason::Manual);
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "lock must not wait for the refresh network call"
    );
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(manager.info().is_none());
    assert!(store.load().expect("load").is_none());

    let result = task.await.expect("refresh task join");
    assert!(result.is_err(), "stale refresh result must be discarded");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(manager.info().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 1);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn lock_during_inflight_cached_unlock_discards_result() {
    let (server, log_dir, hooks) = start_server("lock-cache-race").await;
    let client = client_for(&server);
    let username = "SessionLockCacheUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-lock-cache").await;
    let vault_fetches = hooks.count("GET", "/v1/vault");
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());
    hooks.set_delay(
        "POST",
        "/v1/auth/refresh",
        Duration::from_millis(350),
    );
    let task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.unlock_with_cached_secret().await })
    };
    hooks
        .wait_for("POST", "/v1/auth/refresh", 1)
        .await;
    assert_eq!(manager.status(), SessionStatus::Locked);
    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());

    let result = task.await.expect("cached unlock task join");
    assert!(result.is_err(), "stale cached unlock must be discarded");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(manager.info().is_none());
    assert!(store.load().expect("load").is_none());
    assert_eq!(hooks.count("POST", "/v1/auth/refresh"), 1);
    assert_eq!(
        hooks.count("GET", "/v1/vault"),
        vault_fetches,
        "stale cached unlock must not fetch the vault after lock"
    );

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn lock_during_inflight_login_discards_and_logs_out() {
    let (server, log_dir, hooks) = start_server("lock-login-race").await;
    let client = client_for(&server);
    let username = "SessionLockLoginUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    assert_eq!(manager.status(), SessionStatus::Locked);
    let before_generation = manager.generation();
    hooks.set_delay(
        "POST",
        "/v1/auth/opaque/login/finish",
        Duration::from_millis(400),
    );
    let task = {
        let manager = manager.clone();
        let username = username.to_owned();
        tokio::spawn(async move {
            manager
                .login_with_password(&username, SlotType::Master, PASSWORD, "device-login-race", "Race")
                .await
        })
    };
    hooks
        .wait_for("POST", "/v1/auth/opaque/login/finish", 1)
        .await;
    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);

    let result = task.await.expect("login task join");
    assert!(result.is_err(), "stale login result must be discarded");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(manager.info().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert!(
        hooks.count("POST", "/v1/auth/logout") >= 1,
        "stale login must log out the fresh session"
    );

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn recovery_rotation_on_master_session_updates_metadata_and_cache() {
    let (server, log_dir, hooks) = start_server("rotation-recovery-master").await;
    let client = client_for(&server);
    let username = "SessionRecoveryRotationUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info = login_manager(&manager, username, SlotType::Master, PASSWORD, "device-master-rot").await;
    let access_before = manager.access_token().expect("access").expose_secret().to_owned();
    let generation_before = manager.generation();
    let completed = completed_rotation(&client, username, SlotType::Recovery, NEW_RECOVERY).await;

    manager
        .apply_rotation(completed)
        .expect("recovery rotation on master session");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(
        manager.access_token().expect("access").expose_secret(),
        access_before
    );
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    let updated = manager.info().expect("info after rotation");
    assert_eq!(updated.account_id, info.account_id);
    assert_eq!(updated.session_id, info.session_id);
    assert_eq!(updated.device_id, info.device_id);
    assert_eq!(updated.vault_id, vault_id);
    assert_eq!(updated.slot_type, SlotType::Master);
    assert_eq!(updated.credential_generation, 1);
    assert_eq!(updated.slot_generation, 1);
    assert_eq!(updated.key_version, 1);
    assert_eq!(updated.password_generation, 1);
    assert_eq!(updated.recovery_generation, 2);
    assert_eq!(manager.slot_generation_for(SlotType::Master), Some(1));
    assert_eq!(manager.slot_generation_for(SlotType::Recovery), Some(2));
    assert!(manager.generation() > generation_before);

    let cache = decode_memory_cache(&store);
    assert_eq!(cache.account_id(), info.account_id);
    assert_eq!(cache.vault_id(), vault_id);
    assert_eq!(cache.device_id(), info.device_id);
    assert_eq!(cache.session_id(), info.session_id);
    assert_eq!(cache.slot_type(), SlotType::Master);
    assert_eq!(cache.credential_generation(), 1);
    assert_eq!(cache.slot_generation(), 1);
    assert_eq!(cache.password_generation(), 1);
    assert_eq!(cache.recovery_generation(), 2);

    let refresh_before = hooks.count("POST", "/v1/auth/refresh");
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());
    manager
        .unlock_with_cached_secret()
        .await
        .expect("cached unlock after recovery rotation");
    assert_eq!(
        hooks.count("POST", "/v1/auth/refresh"),
        refresh_before + 1
    );
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    let restored = manager.info().expect("restored info");
    assert_eq!(restored.session_id, info.session_id);
    assert_eq!(restored.recovery_generation, 2);
    assert_eq!(restored.password_generation, 1);
    assert_eq!(manager.slot_generation_for(SlotType::Recovery), Some(2));

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn master_rotation_locks_and_clears_cache() {
    let (server, log_dir, _hooks) = start_server("rotation-master").await;
    let client = client_for(&server);
    let username = "SessionMasterRotationUser";
    let (vault_id, _) = setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-master-rotated").await;
    let before_generation = manager.generation();
    let completed = completed_rotation(&client, username, SlotType::Master, NEW_MASTER).await;

    manager
        .apply_rotation(completed)
        .expect("master rotation revokes current session");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::CredentialGenerationChanged)
    );
    assert_eq!(manager.vault_id(), None);

    // The new master credential can log in to the same vault.
    let relogin = manager
        .login_with_password(
            username,
            SlotType::Master,
            NEW_MASTER,
            "device-master-new",
            "New Master",
        )
        .await;
    relogin.expect("login with rotated master password");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.info().expect("info").vault_id, vault_id);
    assert_eq!(manager.info().expect("info").password_generation, 2);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn recovery_rotation_from_recovery_session_locks_and_clears_cache() {
    let (server, log_dir, _hooks) = start_server("rotation-recovery-session").await;
    let client = client_for(&server);
    let username = "SessionRecoverySessionUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    let info = login_manager(&manager, username, SlotType::Recovery, RECOVERY, "device-recovery-rot").await;
    assert_eq!(info.slot_type, SlotType::Recovery);
    let before_generation = manager.generation();
    let completed = completed_rotation(&client, username, SlotType::Recovery, NEW_RECOVERY).await;

    manager
        .apply_rotation(completed)
        .expect("recovery rotation revokes the recovery session");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_none());
    assert!(manager.generation() > before_generation);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::CredentialGenerationChanged)
    );

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn apply_rotation_requires_unlocked_session() {
    let (server, log_dir, _hooks) = start_server("rotation-locked").await;
    let client = client_for(&server);
    let username = "SessionLockedRotationUser";
    setup_empty(&client, username).await;
    let store = memory_store();
    let manager = manager_with(&client, Some(as_store(&store)), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-rotation-locked").await;
    let completed = completed_rotation(&client, username, SlotType::Recovery, NEW_RECOVERY).await;
    manager.lock(LockReason::Manual);
    assert!(store.load().expect("load").is_some());
    let before_generation = manager.generation();
    let error = manager
        .apply_rotation(completed)
        .expect_err("locked manager cannot apply a rotation");
    assert!(matches!(error, ClientError::SessionLocked), "{error:?}");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(manager.generation(), before_generation);
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load").is_some());

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cache_store_failure_clears_stale_cache_but_keeps_login() {
    let (server, log_dir, _hooks) = start_server("cache-store-fail").await;
    let client = client_for(&server);
    let username = "SessionStoreFailureUser";
    setup_empty(&client, username).await;
    let store = Arc::new(TestStore::new());
    store.seed(b"stale-unrelated-cache-bytes");
    store.set_fail_store(true);
    let manager = manager_with(&client, Some(store.clone()), true);
    manager
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "device-store-fail",
            "Store Failure",
        )
        .await
        .expect("cache store failure must not fail login");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert!(manager.access_token().is_some());
    assert!(manager.copy_dek().is_some());
    assert!(store.is_empty(), "stale cache must be cleared");
    assert!(store.clear_count() >= 1);
    let rendered = format!("{manager:?}");
    assert!(!rendered.contains(std::str::from_utf8(PASSWORD).expect("password utf8")));
    assert_eq!(store.store_calls.load(Ordering::SeqCst), 1);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cache_write_failure_keeps_cached_unlock_and_refresh_unlocked() {
    let (server, log_dir, _hooks) = start_server("cache-write-fail").await;
    let client = client_for(&server);
    let username = "SessionWriteFailureUser";
    let (_, dek) = setup_empty(&client, username).await;
    let store = Arc::new(TestStore::new());
    let manager = manager_with(&client, Some(store.clone()), true);
    login_manager(&manager, username, SlotType::Master, PASSWORD, "device-write-fail").await;
    let first_access = manager.access_token().expect("access").expose_secret().to_owned();
    manager.lock(LockReason::Manual);
    assert!(!store.is_empty());
    store.set_fail_store(true);
    let clears_before = store.clear_count();
    manager
        .unlock_with_cached_secret()
        .await
        .expect("cache write failure must not fail cached unlock");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    let second_access = manager
        .access_token()
        .expect("access after cached unlock")
        .expose_secret()
        .to_owned();
    assert_ne!(second_access, first_access);
    assert!(store.is_empty(), "stale consumed-token cache must be cleared");
    assert!(store.clear_count() > clears_before);

    let third = manager
        .refresh_after_token_expired(&second_access)
        .await
        .expect("refresh with cache write failure");
    let third_access = third.expose_secret().to_owned();
    assert_ne!(third_access, second_access);
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    assert!(store.is_empty());
    assert_eq!(
        manager.access_token().expect("access").expose_secret(),
        third_access
    );

    drop(server);
    cleanup_dir(&log_dir);
}
