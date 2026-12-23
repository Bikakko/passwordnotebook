mod common;

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use common::TestServer;
use pnb_client_core::{
    EntryPayload, LockReason, ManifestPayload, MemorySyncStateStore, RemoteClient, RestoreReason,
    RetryConfig, SessionConfig, SessionManager, SessionStatus, SharedSettings, SyncCheckpoint,
    SyncEngine,
    SyncEngineConfig, SyncError, SyncStateStore, SyncStateStoreError, SyncStatus,
    TransportConfig, WriteOutcome, begin_setup, seal_entry, seal_manifest, seal_purge_tombstone,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::SlotType;
use pnb_protocol::{ID_LEN, KEY_LEN, SCHEMA_VERSION, random_array};
use pnb_server::ServerLogger;
use pnb_server::backend::MemoryBackend;
use pnb_server::http::router_with_backend;
use pnb_server::ServerCore;
use tokio::sync::oneshot;
use tokio::time::Instant;
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"sync-engine-master-password";
const RECOVERY: &[u8] = b"sync-engine-recovery-code";

fn transport_config(max_attempts: u32) -> TransportConfig {
    TransportConfig {
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(5),
        ws_handshake_timeout: Duration::from_secs(2),
        max_response_bytes: 8 * 1024 * 1024,
        retry: RetryConfig {
            max_attempts,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_retry_after: Duration::from_millis(20),
            max_total_delay: Duration::from_millis(50),
        },
        allow_loopback_http: true,
    }
}

fn client_for(server: &TestServer, max_attempts: u32) -> RemoteClient {
    RemoteClient::from_url(
        &format!("http://{}", server.addr),
        transport_config(max_attempts),
    )
    .expect("remote client for loopback server")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "pnb-sync-engine-{name}-{}-{nanos}-{counter}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp log dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
}

impl RecordedRequest {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.header_values(name).into_iter().next()
    }
}

enum AfterForwardAction {
    PutRequest {
        client: RemoteClient,
        token: String,
        vault_id: [u8; ID_LEN],
        request: PutRecordRequest,
    },
}

enum Intercept {
    Respond {
        method: String,
        path: String,
        status: u16,
        body: String,
    },
    WaitRespond {
        method: String,
        path: String,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
        status: u16,
        body: String,
    },
    ForwardThen {
        method: String,
        path: String,
        action: Box<AfterForwardAction>,
    },
}

struct HarnessState {
    requests: Mutex<Vec<RecordedRequest>>,
    intercepts: Mutex<VecDeque<Intercept>>,
    ws_connected: AtomicUsize,
    forward_writes: AtomicUsize,
    forward_errors: Mutex<Vec<String>>,
}

impl HarnessState {
    fn new() -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            intercepts: Mutex::new(VecDeque::new()),
            ws_connected: AtomicUsize::new(0),
            forward_writes: AtomicUsize::new(0),
            forward_errors: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, request: RecordedRequest) {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(request);
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn requests_since(&self, start: usize) -> Vec<RecordedRequest> {
        self.requests().into_iter().skip(start).collect()
    }

    fn enqueue(&self, intercept: Intercept) {
        self.intercepts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_back(intercept);
    }

    fn respond(&self, method: &str, path: &str, status: u16, body: String) {
        self.enqueue(Intercept::Respond {
            method: method.to_owned(),
            path: path.to_owned(),
            status,
            body,
        });
    }

    fn take_intercept(&self, method: &str, path: &str) -> Option<Intercept> {
        let mut queue = self
            .intercepts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = queue
            .iter()
            .position(|intercept| match intercept {
                Intercept::Respond {
                    method: m,
                    path: p,
                    ..
                }
                | Intercept::WaitRespond {
                    method: m,
                    path: p,
                    ..
                }
                | Intercept::ForwardThen {
                    method: m,
                    path: p,
                    ..
                } => m == method && p == path,
            })?;
        queue.remove(index)
    }

    fn push_forward_error(&self, error: String) {
        self.forward_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(error);
    }

    fn forward_error_count(&self) -> usize {
        self.forward_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

fn failure_response(status: u16, body: &str) -> Response {
    (
        StatusCode::from_u16(status).expect("valid injected status"),
        [(header::CONTENT_TYPE, "application/json")],
        body.to_owned(),
    )
        .into_response()
}

async fn harness_middleware(
    State(state): State<Arc<HarnessState>>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, 32 * 1024 * 1024).await.unwrap_or_default();
    let method = parts.method.as_str().to_owned();
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().map(str::to_owned);
    let headers = parts
        .headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    state.record(RecordedRequest {
        method: method.clone(),
        path: path.clone(),
        query,
        headers,
    });
    let intercept = state.take_intercept(&method, &path);
    let request = Request::from_parts(parts, Body::from(bytes));
    match intercept {
        Some(Intercept::Respond { status, body, .. }) => failure_response(status, &body),
        Some(Intercept::WaitRespond {
            entered,
            release,
            status,
            body,
            ..
        }) => {
            let _ = entered.send(());
            let _ = release.await;
            failure_response(status, &body)
        }
        Some(Intercept::ForwardThen { action, .. }) => {
            let response = next.run(request).await;
            match *action {
                AfterForwardAction::PutRequest {
                    client,
                    token,
                    vault_id,
                    request,
                } => {
                    let result = client.put_record(&token, vault_id, &request).await;
                    state.forward_writes.fetch_add(1, Ordering::SeqCst);
                    match result {
                        Ok(WriteOutcome::Applied(_)) => {}
                        Ok(other) => state.push_forward_error(format!("{other:?}")),
                        Err(error) => state.push_forward_error(format!("{error:?}")),
                    }
                }
            }
            response
        }
        None => {
            let response = next.run(request).await;
            if path.ends_with("/ws") && response.status() == StatusCode::SWITCHING_PROTOCOLS {
                state.ws_connected.fetch_add(1, Ordering::SeqCst);
            }
            response
        }
    }
}

struct Harness {
    server: TestServer,
    _log_dir: TempDir,
    state: Arc<HarnessState>,
}

impl Harness {
    async fn start(name: &str) -> Self {
        let log_dir = TempDir::new(name);
        let logger = ServerLogger::new(log_dir.path()).expect("server logger");
        let core = ServerCore::with_logger(logger).expect("server core");
        let backend = Arc::new(MemoryBackend::new(core));
        let state = Arc::new(HarnessState::new());
        let router = router_with_backend(backend).layer(middleware::from_fn_with_state(
            state.clone(),
            harness_middleware,
        ));
        let server = TestServer::start(router).await;
        Self {
            server,
            _log_dir: log_dir,
            state,
        }
    }

    fn client(&self) -> RemoteClient {
        client_for(&self.server, 1)
    }
}

struct TestVault {
    client: RemoteClient,
    session: SessionManager,
    vault_id: [u8; ID_LEN],
    username: String,
}

fn entry_payload(id: [u8; ID_LEN], title: &str, password: &str) -> EntryPayload {
    EntryPayload {
        schema_version: SCHEMA_VERSION,
        record_kind: RecordKind::Entry,
        id: pnb_protocol::api::encode_id_hex(&id),
        title: title.to_owned(),
        username: "user@example.test".to_owned(),
        password: Zeroizing::new(password.to_owned()),
        url: "https://example.test".to_owned(),
        api_key: Zeroizing::new("api-key-marker".to_owned()),
        api_endpoint: "https://api.example.test".to_owned(),
        notes: "notes-marker".to_owned(),
        category: "Work".to_owned(),
        tags: vec!["Tag".to_owned()],
        favorite: false,
        created: 100,
        updated: 200,
        deleted: None,
    }
}

fn initial_manifest(vault_id: [u8; ID_LEN], dek: &[u8; KEY_LEN]) -> EncryptedRecord {
    let payload = ManifestPayload::new(
        vec!["Work".to_owned()],
        vec!["Tag".to_owned()],
        SharedSettings::default(),
    )
    .expect("initial manifest payload");
    let plaintext = serde_json::to_vec(&payload).expect("serialize initial manifest");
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
        &plaintext,
    )
    .expect("seal initial manifest")
}

async fn setup_vault(harness: &Harness, username: &str) -> TestVault {
    let client = harness.client();
    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = Zeroizing::new(random_array::<KEY_LEN>().expect("dek"));
    let manifest = initial_manifest(vault_id, &dek);
    let staged = begin_setup(&client, username, PASSWORD, RECOVERY)
        .await
        .expect("begin setup");
    let completed = staged
        .finish(&client, SetupMode::Empty, vault_id, &dek, Some(manifest))
        .await
        .expect("finish empty setup");
    assert_eq!(completed.vault().state, VaultState::Active);
    drop(dek);
    let session = SessionConfig::new(client.clone(), None, false);
    let session = SessionManager::from_config(session);
    session
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "sync-engine-device",
            "Sync Engine Device",
        )
        .await
        .expect("login and unlock");
    TestVault {
        client,
        session,
        vault_id,
        username: username.to_owned(),
    }
}

fn unique_record_id(index: u64) -> [u8; ID_LEN] {
    let mut id = [0u8; ID_LEN];
    id[..8].copy_from_slice(&(index + 1).to_be_bytes());
    id
}

fn summary_path(vault_id: [u8; ID_LEN]) -> String {
    format!("/v1/vault/{}", encode_id_hex(&vault_id))
}

fn snapshot_path(vault_id: [u8; ID_LEN]) -> String {
    format!("/v1/vault/{}/records/snapshot", encode_id_hex(&vault_id))
}

fn delta_path(vault_id: [u8; ID_LEN]) -> String {
    format!("/v1/vault/{}/records/delta", encode_id_hex(&vault_id))
}

fn ws_ticket_path(vault_id: [u8; ID_LEN]) -> String {
    format!("/v1/vault/{}/ws-ticket", encode_id_hex(&vault_id))
}

fn ws_path(vault_id: [u8; ID_LEN]) -> String {
    format!("/v1/vault/{}/ws", encode_id_hex(&vault_id))
}

fn error_json(code: &str, message: &str) -> String {
    serde_json::to_string(&ErrorResponse::new(code, message)).expect("serialize error response")
}

fn engine_config(page_limit: u32) -> SyncEngineConfig {
    SyncEngineConfig {
        page_limit,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_millis(80),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(100),
        websocket_enabled: true,
    }
}

fn make_engine(
    vault: &TestVault,
    store: Arc<dyn SyncStateStore>,
    config: SyncEngineConfig,
) -> SyncEngine {
    SyncEngine::new(vault.session.clone(), store, config).expect("sync engine")
}

async fn seal_new_entry_record(
    session: &SessionManager,
    id: [u8; ID_LEN],
    title: &str,
    password: &str,
    record_version: u64,
) -> EncryptedRecord {
    let keys = session.copy_vault_keys().expect("vault keys");
    let payload = entry_payload(id, title, password);
    seal_entry(
        &keys,
        &payload,
        record_version,
        random_array::<ID_LEN>().expect("mutation id"),
    )
    .expect("seal entry")
}

async fn seal_purge_record(
    session: &SessionManager,
    id: [u8; ID_LEN],
    record_version: u64,
) -> EncryptedRecord {
    let keys = session.copy_vault_keys().expect("vault keys");
    seal_purge_tombstone(
        &keys,
        id,
        record_version,
        random_array::<ID_LEN>().expect("mutation id"),
    )
    .expect("seal purge")
}

async fn seal_manifest_record(
    session: &SessionManager,
    categories: Vec<String>,
    tags: Vec<String>,
    record_version: u64,
) -> EncryptedRecord {
    let keys = session.copy_vault_keys().expect("vault keys");
    let payload = ManifestPayload::new(categories, tags, SharedSettings::default())
        .expect("manifest payload");
    seal_manifest(
        &keys,
        &payload,
        record_version,
        random_array::<ID_LEN>().expect("mutation id"),
    )
    .expect("seal manifest")
}


async fn seal_entry_with_mutation(
    session: &SessionManager,
    id: [u8; ID_LEN],
    title: &str,
    password: &str,
    record_version: u64,
    mutation_id: [u8; ID_LEN],
) -> EncryptedRecord {
    let keys = session.copy_vault_keys().expect("vault keys");
    let payload = entry_payload(id, title, password);
    seal_entry(&keys, &payload, record_version, mutation_id).expect("seal entry")
}

async fn seal_purge_with_mutation(
    session: &SessionManager,
    id: [u8; ID_LEN],
    record_version: u64,
    mutation_id: [u8; ID_LEN],
) -> EncryptedRecord {
    let keys = session.copy_vault_keys().expect("vault keys");
    seal_purge_tombstone(&keys, id, record_version, mutation_id).expect("seal purge")
}

async fn seal_manifest_with_mutation(
    session: &SessionManager,
    categories: Vec<String>,
    tags: Vec<String>,
    record_version: u64,
    mutation_id: [u8; ID_LEN],
) -> EncryptedRecord {
    let keys = session.copy_vault_keys().expect("vault keys");
    let payload = ManifestPayload::new(categories, tags, SharedSettings::default())
        .expect("manifest payload");
    seal_manifest(&keys, &payload, record_version, mutation_id).expect("seal manifest")
}

async fn put_batch_new_entries(
    vault: &TestVault,
    entries: &[([u8; ID_LEN], &str)],
    manifest_version: u64,
) -> BatchWriteResponse {
    let mutation_id = random_array::<ID_LEN>().expect("batch mutation id");
    let mut changes = Vec::new();
    for (id, title) in entries {
        let record = seal_entry_with_mutation(
            &vault.session,
            *id,
            title,
            "batch-secret",
            1,
            mutation_id,
        )
        .await;
        changes.push(BatchChange {
            record_id: *id,
            base_version: 0,
            record,
        });
    }
    let token = vault.session.access_token().expect("access token");
    let outcome = vault
        .client
        .write_batch(
            token.expose_secret(),
            vault.vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: manifest_version,
                changes,
            },
        )
        .await
        .expect("batch write");
    match outcome {
        WriteOutcome::Applied(response) => response,
        other => panic!("unexpected batch outcome: {other:?}"),
    }
}

fn serve_delta_response(
    harness: &Harness,
    vault_id: [u8; ID_LEN],
    response: &DeltaResponse,
) {
    harness.state.respond(
        "GET",
        &delta_path(vault_id),
        200,
        serde_json::to_string(response).expect("serialize delta"),
    );
}

async fn reset_engine_to_server(engine: &SyncEngine) {
    engine.full_sync().await.expect("reset full sync");
    assert_eq!(engine.status(), SyncStatus::Ready);
}

async fn put_new_entry(
    vault: &TestVault,
    id: [u8; ID_LEN],
    title: &str,
    manifest_version: u64,
) -> PutRecordResponse {
    let record = seal_new_entry_record(&vault.session, id, title, "secret-password", 1).await;
    let token = vault.session.access_token().expect("access token");
    let outcome = vault
        .client
        .put_record(
            token.expose_secret(),
            vault.vault_id,
            &PutRecordRequest {
                base_manifest_version: manifest_version,
                base_version: 0,
                record,
            },
        )
        .await
        .expect("put entry");
    match outcome {
        WriteOutcome::Applied(response) => response,
        other => panic!("unexpected write outcome: {other:?}"),
    }
}

async fn put_entry_update(
    vault: &TestVault,
    id: [u8; ID_LEN],
    title: &str,
    base_version: u64,
    manifest_version: u64,
) -> PutRecordResponse {
    let record =
        seal_new_entry_record(&vault.session, id, title, "updated-password", base_version + 1)
            .await;
    let token = vault.session.access_token().expect("access token");
    let outcome = vault
        .client
        .put_record(
            token.expose_secret(),
            vault.vault_id,
            &PutRecordRequest {
                base_manifest_version: manifest_version,
                base_version,
                record,
            },
        )
        .await
        .expect("update entry");
    match outcome {
        WriteOutcome::Applied(response) => response,
        other => panic!("unexpected write outcome: {other:?}"),
    }
}

async fn put_purge(
    vault: &TestVault,
    id: [u8; ID_LEN],
    base_version: u64,
    manifest_version: u64,
) -> PutRecordResponse {
    let record = seal_purge_record(&vault.session, id, base_version + 1).await;
    let token = vault.session.access_token().expect("access token");
    let outcome = vault
        .client
        .put_record(
            token.expose_secret(),
            vault.vault_id,
            &PutRecordRequest {
                base_manifest_version: manifest_version,
                base_version,
                record,
            },
        )
        .await
        .expect("purge entry");
    match outcome {
        WriteOutcome::Applied(response) => response,
        other => panic!("unexpected write outcome: {other:?}"),
    }
}

async fn put_manifest_update(
    vault: &TestVault,
    categories: Vec<String>,
    tags: Vec<String>,
    old_version: u64,
) -> PutRecordResponse {
    let record = seal_manifest_record(&vault.session, categories, tags, old_version + 1).await;
    let token = vault.session.access_token().expect("access token");
    let outcome = vault
        .client
        .put_record(
            token.expose_secret(),
            vault.vault_id,
            &PutRecordRequest {
                base_manifest_version: old_version,
                base_version: old_version,
                record,
            },
        )
        .await
        .expect("update manifest");
    match outcome {
        WriteOutcome::Applied(response) => response,
        other => panic!("unexpected write outcome: {other:?}"),
    }
}

fn checkpoint_from_store(
    store: &pnb_client_core::MemorySyncStateStore,
) -> Option<SyncCheckpoint> {
    store
        .load()
        .expect("store load")
        .map(|bytes| SyncCheckpoint::decode(bytes.as_slice()).expect("decode checkpoint"))
}

async fn wait_until<F: FnMut() -> bool>(mut predicate: F, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return predicate();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn engine_config_defaults_validation_and_engine_debug_are_safe() {
    let config = SyncEngineConfig::default();
    assert_eq!(config.page_limit, 500);
    assert_eq!(config.ws_poll_timeout, Duration::from_secs(20));
    assert_eq!(config.fallback_poll_interval, Duration::from_secs(45));
    assert_eq!(config.reconnect_base_delay, Duration::from_millis(250));
    assert_eq!(config.reconnect_max_delay, Duration::from_secs(5));
    assert!(config.websocket_enabled);
    assert!(config.validate().is_ok());

    let mut invalid = config.clone();
    invalid.page_limit = 0;
    assert!(matches!(invalid.validate(), Err(SyncError::InvalidConfig(_))));
    let mut invalid = config.clone();
    invalid.ws_poll_timeout = Duration::ZERO;
    assert!(matches!(invalid.validate(), Err(SyncError::InvalidConfig(_))));
    let mut invalid = config.clone();
    invalid.ws_poll_timeout = Duration::from_secs(31);
    assert!(matches!(invalid.validate(), Err(SyncError::InvalidConfig(_))));
    let mut invalid = config.clone();
    invalid.fallback_poll_interval = Duration::ZERO;
    assert!(matches!(invalid.validate(), Err(SyncError::InvalidConfig(_))));
    let mut invalid = config.clone();
    invalid.reconnect_base_delay = Duration::ZERO;
    assert!(matches!(invalid.validate(), Err(SyncError::InvalidConfig(_))));
    let mut invalid = config.clone();
    invalid.reconnect_base_delay = Duration::from_secs(6);
    invalid.reconnect_max_delay = Duration::from_secs(5);
    assert!(matches!(invalid.validate(), Err(SyncError::InvalidConfig(_))));

    let harness = Harness::start("config").await;
    let vault = setup_vault(&harness, "config-user").await;
    let store = Arc::new(pnb_client_core::MemorySyncStateStore::new());
    let engine = make_engine(&vault, store, config);
    let debug = format!("{engine:?}");
    assert!(debug.contains("SyncEngine"));
    assert!(!debug.contains(std::str::from_utf8(PASSWORD).unwrap()));
    let token = vault
        .session
        .access_token()
        .expect("token")
        .expose_secret()
        .to_owned();
    assert!(!debug.contains(&token));
    assert_eq!(engine.status(), SyncStatus::FullSync);
    assert!(engine.revision().is_none());
}

#[tokio::test]
async fn copy_vault_keys_is_redacted_and_locked_with_session() {
    let harness = Harness::start("copy-keys").await;
    let vault = setup_vault(&harness, "copy-keys-user").await;
    let keys = vault.session.copy_vault_keys().expect("keys snapshot");
    let dek = keys.copy_dek();
    let dek_hex: String = dek.iter().map(|byte| format!("{byte:02x}")).collect();
    let debug = format!("{keys:?}");
    assert!(debug.contains("VaultKeys"));
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(&dek_hex));
    assert_eq!(keys.vault_id(), vault.vault_id);
    drop(keys);
    drop(dek);
    vault.session.lock(LockReason::Manual);
    assert_eq!(vault.session.status(), SessionStatus::Locked);
    assert!(vault.session.copy_vault_keys().is_none());
    let dek_copy = vault.session.copy_dek();
    assert!(dek_copy.is_none());
}

#[tokio::test]
async fn full_sync_multi_page_builds_vault_and_checkpoint() {
    let harness = Harness::start("full-multi").await;
    let vault = setup_vault(&harness, "full-multi-user").await;
    let mut ids = Vec::new();
    for index in 0..5u64 {
        let id = unique_record_id(index);
        ids.push(id);
        put_new_entry(&vault, id, &format!("entry-{index}"), 1).await;
    }
    let store = Arc::new(pnb_client_core::MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(2));
    let report = engine.full_sync().await.expect("full sync");
    assert_eq!(report.applied_revision, 6);
    assert!(report.full_sync);
    assert!(report.pages >= 2);
    assert_eq!(report.records, 6);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(6));
    let summary = vault
        .client
        .get_vault(
            vault
                .session
                .access_token()
                .expect("token")
                .expose_secret(),
            vault.vault_id,
        )
        .await
        .expect("summary");
    assert_eq!(engine.restore_epoch(), Some(summary.restore_epoch));
    let (manifest_version, entry_count, tombstone_count, found) = engine
        .with_vault(|synced| {
            let found = ids
                .iter()
                .all(|id| synced.entry(id).is_some_and(|entry| entry.record_version() == 1));
            (
                synced.manifest_version(),
                synced.entry_count(),
                synced.tombstone_count(),
                found,
            )
        })
        .expect("vault");
    assert_eq!(manifest_version, Some(1));
    assert_eq!(entry_count, 5);
    assert_eq!(tombstone_count, 0);
    assert!(found);
    let checkpoint = checkpoint_from_store(&store).expect("checkpoint");
    assert_eq!(checkpoint.applied_revision(), 6);
    assert_eq!(checkpoint.vault_id(), vault.vault_id);
    assert_eq!(checkpoint.record_count(), 6);
    assert_eq!(checkpoint.record_version(MANIFEST_RECORD_ID), Some(1));
    assert_eq!(checkpoint.record_version(ids[0]), Some(1));
    let debug = format!("{:?}", engine.with_vault(|v| format!("{v:?}")).unwrap());
    assert!(!debug.contains("secret-password"));
    assert!(!debug.contains("ciphertext"));
}

#[tokio::test]
async fn realtime_ws_notification_triggers_incremental_update_and_stops_cleanly() {
    let harness = Harness::start("realtime-ws").await;
    let vault = setup_vault(&harness, "realtime-ws-user").await;
    let store = Arc::new(pnb_client_core::MemorySyncStateStore::new());
    let config = SyncEngineConfig {
        page_limit: 50,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_secs(30),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(100),
        websocket_enabled: true,
    };
    let engine = make_engine(&vault, store.clone(), config);
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    assert!(
        wait_until(
            || harness.state.ws_connected.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(3)
        )
        .await,
        "websocket did not connect"
    );
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(1));

    let id = unique_record_id(0);
    put_new_entry(&vault, id, "notified-entry", 1).await;
    assert!(
        wait_until(
            || engine
                .with_vault(|vault| vault.entry(&id).is_some() && vault.applied_revision() == 2)
                .unwrap_or(false),
            Duration::from_secs(3)
        )
        .await,
        "notification did not update the vault"
    );
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(2));

    engine.stop_realtime();
    engine.stop_realtime();
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("realtime task should stop")
        .expect("realtime task join");
    assert!(result.is_ok(), "realtime stop result: {result:?}");
    assert_eq!(engine.revision(), Some(2));
    assert!(engine.with_vault(|vault| vault.entry(&id).is_some()).unwrap());

    // Sequential restart after a stop must work without leaking a task.
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    assert!(
        wait_until(
            || harness.state.ws_connected.load(Ordering::SeqCst) >= 2,
            Duration::from_secs(3)
        )
        .await,
        "websocket did not reconnect on restart"
    );
    engine.stop_realtime();
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("restarted realtime task should stop")
        .expect("restarted realtime task join");
    assert!(result.is_ok());
}

struct TestStore {
    inner: MemorySyncStateStore,
    fail_load: std::sync::atomic::AtomicBool,
    fail_store: std::sync::atomic::AtomicBool,
    fail_clear: std::sync::atomic::AtomicBool,
    store_calls: AtomicUsize,
    load_calls: AtomicUsize,
    clear_calls: AtomicUsize,
}

impl TestStore {
    fn new() -> Self {
        Self {
            inner: MemorySyncStateStore::new(),
            fail_load: std::sync::atomic::AtomicBool::new(false),
            fail_store: std::sync::atomic::AtomicBool::new(false),
            fail_clear: std::sync::atomic::AtomicBool::new(false),
            store_calls: AtomicUsize::new(0),
            load_calls: AtomicUsize::new(0),
            clear_calls: AtomicUsize::new(0),
        }
    }

    fn bytes(&self) -> Option<Vec<u8>> {
        self.inner
            .load()
            .expect("inner load")
            .map(|bytes| bytes.to_vec())
    }

    fn put_raw(&self, bytes: &[u8]) {
        self.inner.store(bytes).expect("inner store");
    }

    fn set_fail_load(&self, value: bool) {
        self.fail_load.store(value, Ordering::SeqCst);
    }

    fn set_fail_store(&self, value: bool) {
        self.fail_store.store(value, Ordering::SeqCst);
    }

    fn set_fail_clear(&self, value: bool) {
        self.fail_clear.store(value, Ordering::SeqCst);
    }
}

impl SyncStateStore for TestStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SyncStateStoreError> {
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_load.load(Ordering::SeqCst) {
            return Err(SyncStateStoreError::Io);
        }
        self.inner.load()
    }

    fn store(&self, payload: &[u8]) -> Result<(), SyncStateStoreError> {
        self.store_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_store.load(Ordering::SeqCst) {
            return Err(SyncStateStoreError::Io);
        }
        self.inner.store(payload)
    }

    fn clear(&self) -> Result<(), SyncStateStoreError> {
        self.clear_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_clear.load(Ordering::SeqCst) {
            return Err(SyncStateStoreError::Io);
        }
        self.inner.clear()
    }
}

fn build_checkpoint_like(
    checkpoint: &SyncCheckpoint,
    overrides: CheckpointOverrides,
) -> SyncCheckpoint {
    SyncCheckpoint::new(
        overrides
            .origin
            .unwrap_or_else(|| checkpoint.origin().to_owned()),
        overrides.account_id.unwrap_or_else(|| checkpoint.account_id()),
        overrides.vault_id.unwrap_or_else(|| checkpoint.vault_id()),
        overrides.key_version.unwrap_or_else(|| checkpoint.key_version()),
        overrides
            .password_generation
            .unwrap_or_else(|| checkpoint.password_generation()),
        overrides
            .recovery_generation
            .unwrap_or_else(|| checkpoint.recovery_generation()),
        overrides
            .restore_epoch
            .unwrap_or_else(|| checkpoint.restore_epoch()),
        overrides
            .applied_revision
            .unwrap_or_else(|| checkpoint.applied_revision()),
        overrides
            .record_versions
            .unwrap_or_else(|| checkpoint.record_versions().clone()),
    )
    .expect("build checkpoint variant")
}

#[derive(Default)]
struct CheckpointOverrides {
    origin: Option<String>,
    account_id: Option<[u8; ID_LEN]>,
    vault_id: Option<[u8; ID_LEN]>,
    key_version: Option<u64>,
    password_generation: Option<u64>,
    recovery_generation: Option<u64>,
    restore_epoch: Option<[u8; ID_LEN]>,
    applied_revision: Option<u64>,
    record_versions: Option<BTreeMap<[u8; ID_LEN], u64>>,
}

async fn summary_of(vault: &TestVault) -> VaultSummary {
    let token = vault.session.access_token().expect("access token");
    vault
        .client
        .get_vault(token.expose_secret(), vault.vault_id)
        .await
        .expect("vault summary")
}

#[tokio::test]
async fn snapshot_pagination_concurrent_write_fixed_revision_then_delta_catches_up() {
    let harness = Harness::start("snapshot-concurrent").await;
    let vault = setup_vault(&harness, "snapshot-concurrent-user").await;
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    let id_c = unique_record_id(2);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    put_new_entry(&vault, id_b, "entry-b", 1).await;
    assert_eq!(summary_of(&vault).await.current_revision, 3);

    let concurrent = seal_new_entry_record(&vault.session, id_c, "concurrent-entry", "secret", 1)
        .await;
    let token = vault.session.access_token().expect("access token").expose_secret().to_owned();
    harness.state.enqueue(Intercept::ForwardThen {
        method: "GET".to_owned(),
        path: snapshot_path(vault.vault_id),
        action: Box::new(AfterForwardAction::PutRequest {
            client: vault.client.clone(),
            token,
            vault_id: vault.vault_id,
            request: PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: concurrent,
            },
        }),
    });
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(1));
    let report = engine.full_sync().await.expect("full snapshot");
    assert_eq!(report.applied_revision, 3);
    assert_eq!(harness.state.forward_writes.load(Ordering::SeqCst), 1);
    assert_eq!(harness.state.forward_error_count(), 0);
    assert_eq!(engine.revision(), Some(3));
    assert!(engine.with_vault(|v| v.entry(&id_c).is_none() && v.entry(&id_a).is_some()).unwrap());
    let checkpoint = checkpoint_from_store(&store).expect("checkpoint");
    assert_eq!(checkpoint.applied_revision(), 3);
    assert_eq!(checkpoint.record_version(id_c), None);
    assert_eq!(checkpoint.record_version(id_a), Some(1));

    let incremental = engine.sync_incremental().await.expect("delta catch-up");
    assert_eq!(incremental.applied_revision, 4);
    assert!(!incremental.full_sync);
    assert_eq!(engine.revision(), Some(4));
    assert!(engine.with_vault(|v| v.entry(&id_c).is_some()).unwrap());
    let checkpoint = checkpoint_from_store(&store).expect("checkpoint");
    assert_eq!(checkpoint.applied_revision(), 4);
    assert_eq!(checkpoint.record_version(id_c), Some(1));
}

#[tokio::test]
async fn snapshot_failures_are_atomic_and_preserve_previous_state() {
    let harness = Harness::start("snapshot-failures").await;
    let vault = setup_vault(&harness, "snapshot-failures-user").await;
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    put_new_entry(&vault, id_b, "entry-b", 1).await;
    let summary = summary_of(&vault).await;
    assert_eq!(summary.current_revision, 3);
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(1));
    engine.full_sync().await.expect("initial full sync");
    let old_store = store.load().unwrap().unwrap().to_vec();
    let old_revision = engine.revision();
    assert_eq!(old_revision, Some(3));

    let manifest_record = engine
        .with_vault(|v| v.manifest_record().expect("manifest").clone())
        .unwrap();
    let mut entry_records = engine
        .with_vault(|v| {
            let mut records: Vec<( [u8; ID_LEN], EncryptedRecord)> = v
                .entries()
                .map(|(id, entry)| (*id, entry.record().clone()))
                .collect();
            records.sort_by_key(|(id, _)| *id);
            records
        })
        .unwrap();
    assert_eq!(entry_records.len(), 2);
    let entry_b_record = entry_records.pop().unwrap().1;
    let entry_a_record = entry_records.pop().unwrap().1;
    assert_eq!(manifest_record.record_id, MANIFEST_RECORD_ID);

    let epoch = summary.restore_epoch;
    let make_page = |records: Vec<EncryptedRecord>,
                     snapshot_revision: u64,
                     restore_epoch: [u8; ID_LEN],
                     min_retained_revision: u64,
                     has_more: bool,
                     next_after: Option<[u8; ID_LEN]>| SnapshotResponse {
        snapshot_revision,
        restore_epoch,
        min_retained_revision,
        records,
        has_more,
        next_after_record_id: next_after,
    };
    let assert_preserved = |expected_status: SyncStatus| {
        assert_eq!(engine.status(), expected_status);
        assert_eq!(engine.revision(), old_revision);
        assert_eq!(store.load().unwrap().unwrap().as_slice(), old_store.as_slice());
        assert!(
            engine
                .with_vault(|v| {
                    v.entry(&id_a).is_some()
                        && v.entry(&id_b).is_some()
                        && v.applied_revision() == 3
                })
                .unwrap_or(false)
        );
    };

    // Page 2 transport/server failure: retryable, existing document retained.
    let page1 = make_page(
        vec![manifest_record.clone()],
        3,
        epoch,
        0,
        true,
        Some(MANIFEST_RECORD_ID),
    );
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&page1).unwrap(),
    );
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        500,
        error_json("internal_error", "page failure"),
    );
    let result = engine.full_sync().await;
    assert!(result.is_err());
    assert_preserved(SyncStatus::Reconnecting);

    // Page 2 tampered AEAD record.
    let mut tampered = entry_a_record.clone();
    tampered.ciphertext[0] ^= 1;
    let page2 = make_page(vec![tampered], 3, epoch, 0, false, None);
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&page1).unwrap(),
    );
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&page2).unwrap(),
    );
    assert!(engine.full_sync().await.is_err());
    assert_preserved(SyncStatus::Error);

    // Wrong restore epoch.
    let wrong_epoch = make_page(vec![manifest_record.clone()], 3, [0xaa; ID_LEN], 0, false, None);
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&wrong_epoch).unwrap(),
    );
    assert!(engine.full_sync().await.is_err());
    assert_preserved(SyncStatus::Error);

    // Wrong snapshot revision.
    let wrong_revision = make_page(vec![manifest_record.clone()], 2, epoch, 0, false, None);
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&wrong_revision).unwrap(),
    );
    assert!(engine.full_sync().await.is_err());
    assert_preserved(SyncStatus::Error);

    // Wrong min_retained_revision.
    let wrong_retained = make_page(vec![manifest_record.clone()], 3, epoch, 1, false, None);
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&wrong_retained).unwrap(),
    );
    assert!(engine.full_sync().await.is_err());
    assert_preserved(SyncStatus::Error);

    // Out-of-order records.
    let unordered = make_page(
        vec![
            manifest_record.clone(),
            entry_b_record.clone(),
            entry_a_record.clone(),
        ],
        3,
        epoch,
        0,
        false,
        None,
    );
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&unordered).unwrap(),
    );
    assert!(engine.full_sync().await.is_err());
    assert_preserved(SyncStatus::Error);

    // Missing manifest.
    let no_manifest = make_page(
        vec![entry_a_record.clone(), entry_b_record.clone()],
        3,
        epoch,
        0,
        false,
        None,
    );
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&no_manifest).unwrap(),
    );
    assert!(engine.full_sync().await.is_err());
    assert_preserved(SyncStatus::Error);

    // has_more without next_after_record_id.
    let bad_more = make_page(vec![manifest_record], 3, epoch, 0, true, None);
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&bad_more).unwrap(),
    );
    assert!(engine.full_sync().await.is_err());
    assert_preserved(SyncStatus::Error);
}

#[tokio::test]
async fn snapshot_409_snapshot_required_retries_are_bounded_and_rebuild() {
    let harness = Harness::start("snapshot-409").await;
    let vault = setup_vault(&harness, "snapshot-409-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(5));

    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        409,
        error_json("snapshot_required", "snapshot required"),
    );
    let report = engine.full_sync().await.expect("retry after 409");
    assert_eq!(report.applied_revision, 1);
    assert!(report.full_sync);
    assert_eq!(engine.status(), SyncStatus::Ready);
    let snapshot_requests: Vec<_> = harness
        .state
        .requests()
        .into_iter()
        .filter(|request| request.path == snapshot_path(vault.vault_id))
        .collect();
    assert_eq!(snapshot_requests.len(), 2);

    let old_store = store.load().unwrap().unwrap().to_vec();
    for _ in 0..4 {
        harness.state.respond(
            "GET",
            &snapshot_path(vault.vault_id),
            409,
            error_json("snapshot_required", "snapshot required"),
        );
    }
    let start = harness.state.requests().len();
    let result = engine.full_sync().await;
    assert!(matches!(result, Err(SyncError::Client(_))));
    let retried: Vec<_> = harness
        .state
        .requests_since(start)
        .into_iter()
        .filter(|request| request.path == snapshot_path(vault.vault_id))
        .collect();
    assert_eq!(retried.len(), 4, "at most 3 bounded retries");
    assert_eq!(engine.status(), SyncStatus::Error);
    assert_eq!(engine.revision(), Some(1));
    assert_eq!(store.load().unwrap().unwrap().as_slice(), old_store.as_slice());
    assert!(engine.with_vault(|v| v.manifest_version() == Some(1)).unwrap());
}

#[tokio::test]
async fn full_sync_same_version_mismatch_and_different_binding_checkpoint() {
    let harness = Harness::start("snapshot-binding").await;
    let vault = setup_vault(&harness, "snapshot-binding-user").await;
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    put_new_entry(&vault, id_b, "entry-b", 1).await;
    let summary = summary_of(&vault).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(5));
    engine.full_sync().await.expect("initial full sync");
    let old_store = store.load().unwrap().unwrap().to_vec();

    let manifest_record = engine
        .with_vault(|v| v.manifest_record().unwrap().clone())
        .unwrap();
    let entry_b_record = engine
        .with_vault(|v| v.entry(&id_b).unwrap().record().clone())
        .unwrap();
    let replacement = seal_new_entry_record(
        &vault.session,
        id_a,
        "same-version-different",
        "different-secret",
        1,
    )
    .await;
    let mismatch = SnapshotResponse {
        snapshot_revision: 3,
        restore_epoch: summary.restore_epoch,
        min_retained_revision: 0,
        records: vec![manifest_record.clone(), replacement, entry_b_record.clone()],
        has_more: false,
        next_after_record_id: None,
    };
    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        200,
        serde_json::to_string(&mismatch).unwrap(),
    );
    let result = engine.full_sync().await;
    assert!(matches!(result, Err(SyncError::InvalidData(_))));
    assert_eq!(engine.status(), SyncStatus::Error);
    assert_eq!(store.load().unwrap().unwrap().as_slice(), old_store.as_slice());
    assert_eq!(
        engine
            .with_vault(|v| v.entry(&id_a).unwrap().payload().title.clone())
            .unwrap(),
        "entry-a"
    );

    let mut versions = BTreeMap::new();
    versions.insert(MANIFEST_RECORD_ID, 5);
    versions.insert(id_a, 9);
    let foreign = SyncCheckpoint::new(
        "https://other.example".to_owned(),
        [0x22; ID_LEN],
        [0x33; ID_LEN],
        1,
        1,
        1,
        [0x44; ID_LEN],
        999,
        versions,
    )
    .expect("foreign checkpoint");
    let foreign_bytes = foreign.encode().unwrap();
    store.store(foreign_bytes.as_slice()).unwrap();
    let report = engine.full_sync().await.expect("different binding is new baseline");
    assert_eq!(report.applied_revision, 3);
    assert_eq!(engine.status(), SyncStatus::Ready);
    let checkpoint = checkpoint_from_store(&store).expect("replaced checkpoint");
    assert_eq!(checkpoint.vault_id(), vault.vault_id);
    assert_eq!(checkpoint.applied_revision(), 3);
    assert_eq!(checkpoint.record_count(), 3);
    assert_eq!(
        checkpoint.origin(),
        vault.session.endpoint_origin()
    );
    assert_eq!(
        engine
            .with_vault(|v| v.entry(&id_a).unwrap().payload().title.clone())
            .unwrap(),
        "entry-a"
    );
}

#[tokio::test]
async fn restore_required_detection_preserves_store_and_requires_explicit_confirmation() {
    let harness = Harness::start("restore-required").await;
    let vault = setup_vault(&harness, "restore-required-user").await;
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    put_new_entry(&vault, id_b, "entry-b", 1).await;
    let summary = summary_of(&vault).await;
    assert_eq!(summary.current_revision, 3);
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(5));
    engine.full_sync().await.expect("initial full sync");
    let baseline = checkpoint_from_store(&store).expect("baseline checkpoint");
    assert_eq!(baseline.applied_revision(), 3);

    let write_variant = |variant: SyncCheckpoint| {
        let encoded = variant.encode().expect("encode variant");
        store.store(encoded.as_slice()).expect("store variant");
        encoded.to_vec()
    };

    // Epoch change detected by a fresh engine instance.
    let epoch_variant = build_checkpoint_like(
        &baseline,
        CheckpointOverrides {
            restore_epoch: Some([0xaa; ID_LEN]),
            ..Default::default()
        },
    );
    let epoch_bytes = write_variant(epoch_variant);
    let engine2 = make_engine(&vault, store.clone(), engine_config(5));
    assert!(matches!(
        engine2.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine2.status(), SyncStatus::RestoreRequired);
    let requirement = engine2.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, [0xaa; ID_LEN]);
    assert_eq!(requirement.observed_restore_epoch, summary.restore_epoch);
    assert_eq!(requirement.stored_applied_revision, 3);
    assert_eq!(requirement.observed_revision, 3);
    assert!(engine2.with_vault(|_| ()).is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        epoch_bytes.as_slice()
    );
    let request_start = harness.state.requests().len();
    assert!(matches!(
        engine2.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert!(matches!(
        engine2.sync_once().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(
        harness.state.requests().len(),
        request_start,
        "RestoreRequired must not retry automatically"
    );
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        epoch_bytes.as_slice()
    );
    let report = engine2
        .accept_restore_snapshot()
        .await
        .expect("accept restore");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, 3);
    assert_eq!(engine2.status(), SyncStatus::Ready);
    assert!(engine2.restore_requirement().is_none());
    assert_eq!(engine2.revision(), Some(3));
    assert!(engine2.with_vault(|v| v.entry_count() == 2).unwrap());
    let accepted = checkpoint_from_store(&store).expect("accepted checkpoint");
    assert_eq!(accepted.restore_epoch(), summary.restore_epoch);
    assert_eq!(accepted.applied_revision(), 3);
    assert!(matches!(
        engine2.accept_restore_snapshot().await,
        Err(SyncError::State(_))
    ));
    let accepted_bytes = store.load().unwrap().unwrap().to_vec();
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        accepted_bytes.as_slice()
    );

    // Same-epoch high-water revision regression on the original engine.
    let highwater_variant = build_checkpoint_like(
        &accepted,
        CheckpointOverrides {
            applied_revision: Some(13),
            ..Default::default()
        },
    );
    let highwater_bytes = write_variant(highwater_variant);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RevisionRegression);
    assert_eq!(requirement.stored_applied_revision, 13);
    assert_eq!(requirement.observed_revision, 3);
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    assert_eq!(engine.revision(), Some(3));
    assert!(engine.with_vault(|v| v.entry_count() == 2).unwrap());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        highwater_bytes.as_slice()
    );
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept highwater restore");
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(checkpoint_from_store(&store).unwrap().applied_revision(), 3);

    // Generation regression.
    let recovered = checkpoint_from_store(&store).unwrap();
    let generation_variant = build_checkpoint_like(
        &recovered,
        CheckpointOverrides {
            password_generation: Some(recovered.password_generation() + 1),
            ..Default::default()
        },
    );
    let generation_bytes = write_variant(generation_variant);
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::GenerationRegression);
    assert_eq!(
        requirement.stored_password_generation,
        recovered.password_generation() + 1
    );
    assert_eq!(
        requirement.observed_password_generation,
        recovered.password_generation()
    );
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        generation_bytes.as_slice()
    );
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept generation restore");

    // Key version mismatch.
    let recovered = checkpoint_from_store(&store).unwrap();
    let key_variant = build_checkpoint_like(
        &recovered,
        CheckpointOverrides {
            key_version: Some(recovered.key_version() + 1),
            ..Default::default()
        },
    );
    let key_bytes = write_variant(key_variant);
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::KeyVersionMismatch);
    assert_eq!(requirement.stored_key_version, 2);
    assert_eq!(requirement.observed_key_version, 1);
    assert_eq!(store.load().unwrap().unwrap().as_slice(), key_bytes.as_slice());
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept key restore");

    // Missing checkpoint record in the snapshot.
    let recovered = checkpoint_from_store(&store).unwrap();
    let mut versions = recovered.record_versions().clone();
    let extra_id = [0xee; ID_LEN];
    versions.insert(extra_id, 1);
    let missing_variant = build_checkpoint_like(
        &recovered,
        CheckpointOverrides {
            record_versions: Some(versions),
            ..Default::default()
        },
    );
    let missing_bytes = write_variant(missing_variant);
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::MissingCheckpointRecord);
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        missing_bytes.as_slice()
    );
    assert_eq!(engine.revision(), Some(3));
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept missing restore");

    // Snapshot record version lower than the checkpoint high-water.
    let recovered = checkpoint_from_store(&store).unwrap();
    let mut versions = recovered.record_versions().clone();
    versions.insert(id_a, 2);
    let lower_variant = build_checkpoint_like(
        &recovered,
        CheckpointOverrides {
            record_versions: Some(versions),
            ..Default::default()
        },
    );
    let lower_bytes = write_variant(lower_variant);
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RevisionRegression);
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        lower_bytes.as_slice()
    );
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept lower restore");
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(3));
}

#[tokio::test]
async fn incremental_local_checkpoint_epoch_mismatch_reports_local_observed_epoch() {
    let harness = Harness::start("delta-local-epoch").await;
    let vault = setup_vault(&harness, "delta-local-epoch-user").await;
    put_new_entry(&vault, unique_record_id(0), "entry-a", 1).await;
    let summary = summary_of(&vault).await;
    let info = vault.session.info().expect("session info");
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let baseline = checkpoint_from_store(&store).expect("baseline checkpoint");
    let variant = build_checkpoint_like(
        &baseline,
        CheckpointOverrides {
            restore_epoch: Some([0xdd; ID_LEN]),
            applied_revision: Some(baseline.applied_revision() + 4),
            ..Default::default()
        },
    );
    let variant_bytes = variant.encode().expect("encode variant").to_vec();
    store.store(variant_bytes.as_slice()).expect("store variant");

    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, [0xdd; ID_LEN]);
    assert_eq!(requirement.observed_restore_epoch, summary.restore_epoch);
    assert_eq!(requirement.stored_applied_revision, variant.applied_revision());
    assert_eq!(requirement.observed_revision, summary.current_revision);
    assert_eq!(requirement.stored_key_version, variant.key_version());
    assert_eq!(requirement.observed_key_version, info.key_version);
    assert_eq!(
        requirement.stored_password_generation,
        variant.password_generation()
    );
    assert_eq!(
        requirement.observed_password_generation,
        info.password_generation
    );
    assert_eq!(
        requirement.stored_recovery_generation,
        variant.recovery_generation()
    );
    assert_eq!(
        requirement.observed_recovery_generation,
        info.recovery_generation
    );
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        variant_bytes.as_slice()
    );
    assert_eq!(engine.revision(), Some(summary.current_revision));
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept restore");
    assert_eq!(engine.status(), SyncStatus::Ready);
}

#[tokio::test]
async fn accept_restore_failure_keeps_empty_reconnecting_state_retryable() {
    let harness = Harness::start("restore-retry").await;
    let vault = setup_vault(&harness, "restore-retry-user").await;
    put_new_entry(&vault, unique_record_id(0), "entry-a", 1).await;
    let summary = summary_of(&vault).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(5));
    engine.full_sync().await.expect("initial full sync");
    let accepted = checkpoint_from_store(&store).unwrap();
    let variant = build_checkpoint_like(
        &accepted,
        CheckpointOverrides {
            restore_epoch: Some([0x55; ID_LEN]),
            ..Default::default()
        },
    );
    let encoded = variant.encode().unwrap();
    store.store(encoded.as_slice()).unwrap();
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    assert!(engine.with_vault(|_| ()).is_some());

    harness.state.respond(
        "GET",
        &snapshot_path(vault.vault_id),
        500,
        error_json("internal_error", "snapshot unavailable"),
    );
    let result = engine.accept_restore_snapshot().await;
    assert!(matches!(result, Err(SyncError::Client(_))));
    assert_eq!(engine.status(), SyncStatus::Reconnecting);
    assert!(engine.with_vault(|_| ()).is_none());
    assert!(store.load().unwrap().is_none(), "high-water checkpoint was cleared");
    assert!(engine.restore_requirement().is_none());

    let report = engine.sync_once().await.expect("next sync_once retries full sync");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, 2);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(2));
    let checkpoint = checkpoint_from_store(&store).expect("new epoch checkpoint");
    assert_eq!(checkpoint.restore_epoch(), summary.restore_epoch);
    assert_eq!(checkpoint.applied_revision(), 2);
    assert!(
        engine
            .with_vault(|v| v.entry(&unique_record_id(0)).is_some())
            .unwrap()
    );
}

#[tokio::test]
async fn store_failures_corruption_and_clear_failures_never_advance_state() {
    let harness = Harness::start("store-failures").await;
    let vault = setup_vault(&harness, "store-failures-user").await;
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    let id_c = unique_record_id(2);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let store = Arc::new(TestStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(5));
    engine.full_sync().await.expect("initial full sync");
    let checkpoint_bytes = store.bytes().expect("checkpoint bytes");
    assert_eq!(engine.revision(), Some(2));

    put_new_entry(&vault, id_b, "entry-b", 1).await;
    store.set_fail_store(true);
    let result = engine.sync_incremental().await;
    assert!(matches!(result, Err(SyncError::Store(SyncStateStoreError::Io))));
    assert_eq!(store.bytes().expect("old checkpoint"), checkpoint_bytes);
    assert_eq!(engine.revision(), Some(2));
    assert_eq!(engine.status(), SyncStatus::Error);
    assert!(
        engine
            .with_vault(|v| v.entry(&id_b).is_none() && v.entry(&id_a).is_some())
            .unwrap()
    );
    store.set_fail_store(false);
    engine.full_sync().await.expect("explicit full sync after store failure");
    assert_eq!(engine.revision(), Some(3));

    let engine_no_doc = make_engine(&vault, store.clone(), engine_config(5));
    let before_bytes = store.bytes().expect("checkpoint rev3");
    put_new_entry(&vault, id_c, "entry-c", 1).await;
    store.set_fail_store(true);
    let result = engine_no_doc.full_sync().await;
    assert!(matches!(result, Err(SyncError::Store(SyncStateStoreError::Io))));
    assert_eq!(engine_no_doc.status(), SyncStatus::Error);
    assert!(engine_no_doc.with_vault(|_| ()).is_none());
    assert_eq!(store.bytes().expect("unchanged checkpoint"), before_bytes);
    store.set_fail_store(false);
    engine_no_doc
        .full_sync()
        .await
        .expect("full sync retry succeeds");
    assert_eq!(engine_no_doc.revision(), Some(4));
    assert!(engine_no_doc.with_vault(|v| v.entry(&id_c).is_some()).unwrap());

    store.set_fail_load(true);
    let result = engine_no_doc.sync_incremental().await;
    assert!(matches!(result, Err(SyncError::Store(SyncStateStoreError::Io))));
    assert_eq!(engine_no_doc.revision(), Some(4));
    assert_eq!(engine_no_doc.status(), SyncStatus::Error);
    store.set_fail_load(false);
    engine_no_doc
        .full_sync()
        .await
        .expect("full sync retry after load failure");
    assert_eq!(engine_no_doc.status(), SyncStatus::Ready);
    assert_eq!(engine_no_doc.revision(), Some(4));

    store.put_raw(b"corrupt-checkpoint-bytes");
    let result = engine_no_doc.sync_incremental().await;
    assert!(matches!(result, Err(SyncError::Checkpoint(_))));
    assert_eq!(engine_no_doc.revision(), Some(4));
    assert_eq!(engine_no_doc.status(), SyncStatus::Error);
    assert_eq!(
        store.bytes().expect("corrupt bytes remain untouched"),
        b"corrupt-checkpoint-bytes".to_vec()
    );
    // Full sync must fail closed on a corrupt checkpoint without overwriting it.
    let result = engine_no_doc.full_sync().await;
    assert!(matches!(result, Err(SyncError::Checkpoint(_))));
    assert_eq!(
        store.bytes().expect("corrupt bytes still untouched"),
        b"corrupt-checkpoint-bytes".to_vec()
    );
    assert_eq!(engine_no_doc.revision(), Some(4));

    // accept_restore_snapshot clear failure preserves RestoreRequired state.
    let harness2 = Harness::start("store-clear-failure").await;
    let vault2 = setup_vault(&harness2, "store-clear-failure-user").await;
    put_new_entry(&vault2, id_a, "entry-a", 1).await;
    let store2 = Arc::new(TestStore::new());
    let engine2 = make_engine(&vault2, store2.clone(), engine_config(5));
    engine2.full_sync().await.expect("initial full sync");
    let cp = SyncCheckpoint::decode(store2.bytes().expect("checkpoint").as_slice()).unwrap();
    let variant = build_checkpoint_like(
        &cp,
        CheckpointOverrides {
            restore_epoch: Some([0x66; ID_LEN]),
            ..Default::default()
        },
    );
    let variant_bytes = variant.encode().unwrap().to_vec();
    store2.put_raw(&variant_bytes);
    assert!(matches!(
        engine2.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert!(engine2.with_vault(|v| v.entry_count() == 1).unwrap());
    store2.set_fail_clear(true);
    let result = engine2.accept_restore_snapshot().await;
    assert!(matches!(result, Err(SyncError::Store(SyncStateStoreError::Io))));
    assert_eq!(engine2.status(), SyncStatus::RestoreRequired);
    assert!(engine2.restore_requirement().is_some());
    assert_eq!(store2.bytes().expect("variant preserved"), variant_bytes);
    assert_eq!(engine2.revision(), Some(2));
    assert!(engine2.with_vault(|v| v.entry_count() == 1).unwrap());
    store2.set_fail_clear(false);
    engine2
        .accept_restore_snapshot()
        .await
        .expect("accept after clear succeeds");
    assert_eq!(engine2.status(), SyncStatus::Ready);
    assert_eq!(engine2.revision(), Some(2));
}

#[tokio::test]
async fn incremental_multi_page_applies_updates_manifest_and_tombstones() {
    let harness = Harness::start("delta-multi").await;
    let vault = setup_vault(&harness, "delta-multi-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(2));
    engine.full_sync().await.expect("initial full sync");
    assert_eq!(engine.revision(), Some(1));
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    let id_c = unique_record_id(2);
    let batch = put_batch_new_entries(
        &vault,
        &[(id_a, "entry-a"), (id_b, "entry-b")],
        1,
    )
    .await;
    assert_eq!(batch.results.len(), 2);
    put_entry_update(&vault, id_a, "entry-a-v2", 1, 1).await;
    put_new_entry(&vault, id_c, "entry-c", 1).await;
    put_manifest_update(
        &vault,
        vec!["Work".to_owned(), "Personal".to_owned()],
        vec!["Tag".to_owned(), "New".to_owned()],
        1,
    )
    .await;
    put_purge(&vault, id_b, 1, 2).await;
    assert_eq!(summary_of(&vault).await.current_revision, 6);

    let start = harness.state.requests().len();
    let report = engine.sync_incremental().await.expect("incremental delta");
    assert!(!report.full_sync);
    assert_eq!(report.applied_revision, 6);
    assert_eq!(report.pages, 3);
    assert_eq!(report.records, 6);
    assert_eq!(report.deduplicated, 0);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(6));
    let new_requests = harness.state.requests_since(start);
    assert!(
        new_requests
            .iter()
            .all(|request| request.path != snapshot_path(vault.vault_id)),
        "incremental sync must not request a snapshot"
    );
    let delta_requests: Vec<_> = new_requests
        .iter()
        .filter(|request| request.path == delta_path(vault.vault_id))
        .collect();
    assert_eq!(delta_requests.len(), 3);
    assert!(
        delta_requests[0]
            .query
            .as_deref()
            .is_some_and(|query| query.contains("since=1"))
    );
    assert!(
        delta_requests[1]
            .query
            .as_deref()
            .is_some_and(|query| query.contains("since=2"))
    );
    assert!(
        delta_requests[2]
            .query
            .as_deref()
            .is_some_and(|query| query.contains("since=4"))
    );

    let (
        manifest_version,
        manifest_categories,
        entry_count,
        tombstone_count,
        a_title,
        a_version,
        c_present,
        b_entry,
        b_tombstone,
        tombstone_version,
    ) = engine
        .with_vault(|synced| {
            (
                synced.manifest_version(),
                synced
                    .manifest_payload()
                    .map(|manifest| manifest.categories.clone())
                    .unwrap_or_default(),
                synced.entry_count(),
                synced.tombstone_count(),
                synced
                    .entry(&id_a)
                    .map(|entry| entry.payload().title.clone())
                    .unwrap_or_default(),
                synced.entry(&id_a).map(|entry| entry.record_version()),
                synced.entry(&id_c).is_some(),
                synced.entry(&id_b).is_some(),
                synced.tombstone(&id_b).is_some(),
                synced.tombstone(&id_b).map(|tombstone| tombstone.record_version()),
            )
        })
        .expect("vault");
    assert_eq!(manifest_version, Some(2));
    assert_eq!(manifest_categories, vec!["Work".to_owned(), "Personal".to_owned()]);
    assert_eq!(entry_count, 2);
    assert_eq!(tombstone_count, 1);
    assert_eq!(a_title, "entry-a-v2");
    assert_eq!(a_version, Some(2));
    assert!(c_present);
    assert!(!b_entry);
    assert!(b_tombstone);
    assert_eq!(tombstone_version, Some(2));

    let checkpoint = checkpoint_from_store(&store).expect("checkpoint");
    assert_eq!(checkpoint.applied_revision(), 6);
    assert_eq!(checkpoint.record_version(MANIFEST_RECORD_ID), Some(2));
    assert_eq!(checkpoint.record_version(id_a), Some(2));
    assert_eq!(checkpoint.record_version(id_b), Some(2));
    assert_eq!(checkpoint.record_version(id_c), Some(1));
    assert_eq!(checkpoint.record_count(), 4);
}

#[tokio::test]
async fn incremental_dedupes_identical_records_and_accepts_identical_tombstone_only() {
    let harness = Harness::start("delta-dedupe").await;
    let vault = setup_vault(&harness, "delta-dedupe-user").await;
    let id_a = unique_record_id(0);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let summary = summary_of(&vault).await;
    assert_eq!(summary.current_revision, 2);
    let a_record = engine
        .with_vault(|v| v.entry(&id_a).unwrap().record().clone())
        .unwrap();
    let cp_bytes = store.load().unwrap().unwrap().to_vec();

    // Identical same-version record is deduplicated without changing state,
    // while the cursor and checkpoint advance to the response cursor.
    let duplicate = DeltaResponse {
        restore_epoch: summary.restore_epoch,
        records: vec![RevisionRecord {
            change_revision: 3,
            record: a_record.clone(),
        }],
        next_cursor: 3,
        latest_revision: 3,
        has_more: false,
        snapshot_required: false,
    };
    serve_delta_response(&harness, vault.vault_id, &duplicate);
    let report = engine.sync_incremental().await.expect("dedupe identical");
    assert_eq!(report.applied_revision, 3);
    assert_eq!(report.records, 0);
    assert_eq!(report.deduplicated, 1);
    assert_eq!(engine.revision(), Some(3));
    assert_eq!(
        engine
            .with_vault(|v| v.entry(&id_a).unwrap().record().clone())
            .unwrap(),
        a_record
    );
    let checkpoint = checkpoint_from_store(&store).expect("checkpoint");
    assert_eq!(checkpoint.applied_revision(), 3);
    assert_eq!(checkpoint.record_version(id_a), Some(1));
    assert_ne!(
        store.load().unwrap().unwrap().as_slice(),
        cp_bytes.as_slice(),
        "cursor advance updates the checkpoint"
    );

    // Fresh vault with a tombstone to verify identical tombstone dedupe and
    // rejection of any revival or subsequent write.
    let harness2 = Harness::start("delta-tombstone").await;
    let vault2 = setup_vault(&harness2, "delta-tombstone-user").await;
    let id_b = unique_record_id(5);
    put_new_entry(&vault2, id_b, "entry-b", 1).await;
    put_purge(&vault2, id_b, 1, 1).await;
    let store2 = Arc::new(MemorySyncStateStore::new());
    let engine2 = make_engine(&vault2, store2.clone(), engine_config(10));
    engine2.full_sync().await.expect("full sync with tombstone");
    assert_eq!(engine2.revision(), Some(3));
    assert!(engine2.with_vault(|v| v.tombstone(&id_b).is_some()).unwrap());
    let summary2 = summary_of(&vault2).await;
    let tombstone_record = engine2
        .with_vault(|v| v.tombstone(&id_b).unwrap().record().clone())
        .unwrap();
    let identical_tombstone = DeltaResponse {
        restore_epoch: summary2.restore_epoch,
        records: vec![RevisionRecord {
            change_revision: 4,
            record: tombstone_record.clone(),
        }],
        next_cursor: 4,
        latest_revision: 4,
        has_more: false,
        snapshot_required: false,
    };
    serve_delta_response(&harness2, vault2.vault_id, &identical_tombstone);
    let report = engine2.sync_incremental().await.expect("identical tombstone");
    assert_eq!(report.deduplicated, 1);
    assert_eq!(report.records, 0);
    assert_eq!(engine2.revision(), Some(4));
    assert!(engine2.with_vault(|v| v.tombstone(&id_b).is_some()).unwrap());
    let cp_before = store2.load().unwrap().unwrap().to_vec();

    let revival = seal_entry_with_mutation(
        &vault2.session,
        id_b,
        "revived",
        "secret",
        3,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    let revival_response = DeltaResponse {
        restore_epoch: summary2.restore_epoch,
        records: vec![RevisionRecord {
            change_revision: 5,
            record: revival,
        }],
        next_cursor: 5,
        latest_revision: 5,
        has_more: false,
        snapshot_required: false,
    };
    serve_delta_response(&harness2, vault2.vault_id, &revival_response);
    let result = engine2.sync_incremental().await;
    assert!(matches!(result, Err(SyncError::InvalidData(_))));
    assert_eq!(engine2.status(), SyncStatus::Error);
    assert_eq!(engine2.revision(), Some(4));
    assert!(engine2.with_vault(|v| v.tombstone(&id_b).is_some()).unwrap());
    assert_eq!(store2.load().unwrap().unwrap().as_slice(), cp_before.as_slice());
}

#[tokio::test]
async fn incremental_rejects_inconsistent_versions_and_atomic_page_failure() {
    let harness = Harness::start("delta-inconsistent").await;
    let vault = setup_vault(&harness, "delta-inconsistent-user").await;
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    let id_c = unique_record_id(2);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    put_new_entry(&vault, id_b, "entry-b", 1).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    put_entry_update(&vault, id_a, "entry-a-v2", 1, 1).await;
    engine.sync_incremental().await.expect("valid update");
    assert_eq!(engine.revision(), Some(4));
    let summary = summary_of(&vault).await;
    assert_eq!(summary.current_revision, 4);
    let baseline_cp = store.load().unwrap().unwrap().to_vec();

    let assert_unchanged = || {
        assert_eq!(engine.status(), SyncStatus::Error);
        assert_eq!(engine.revision(), Some(4));
        assert_eq!(store.load().unwrap().unwrap().as_slice(), baseline_cp.as_slice());
        let (a_title, a_version, b_present, c_present) = engine
            .with_vault(|v| {
                (
                    v.entry(&id_a)
                        .map(|entry| entry.payload().title.clone())
                        .unwrap_or_default(),
                    v.entry(&id_a).map(|entry| entry.record_version()),
                    v.entry(&id_b).is_some(),
                    v.entry(&id_c).is_some(),
                )
            })
            .unwrap();
        assert_eq!(a_title, "entry-a-v2");
        assert_eq!(a_version, Some(2));
        assert!(b_present);
        assert!(!c_present);
    };
    let make_delta = |records: Vec<RevisionRecord>,
                      next_cursor: u64,
                      latest_revision: u64,
                      has_more: bool|
     -> DeltaResponse {
        DeltaResponse {
            restore_epoch: summary.restore_epoch,
            records,
            next_cursor,
            latest_revision,
            has_more,
            snapshot_required: false,
        }
    };

    // Same version with different encrypted content.
    let same_version_different = seal_entry_with_mutation(
        &vault.session,
        id_a,
        "same-version-different",
        "secret",
        2,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: same_version_different,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Version regression.
    let regression = seal_entry_with_mutation(
        &vault.session,
        id_a,
        "regressed",
        "secret",
        1,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: regression,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Version jump.
    let jump = seal_entry_with_mutation(
        &vault.session,
        id_a,
        "jumped",
        "secret",
        4,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: jump,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // New entry must start at version 1.
    let new_v2 = seal_entry_with_mutation(
        &vault.session,
        id_c,
        "new-v2",
        "secret",
        2,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: new_v2,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Purge only applies to an existing entry.
    let orphan_purge = seal_purge_with_mutation(
        &vault.session,
        id_c,
        1,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: orphan_purge,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Purge version must advance by exactly one.
    let purge_jump = seal_purge_with_mutation(
        &vault.session,
        id_a,
        4,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: purge_jump,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Manifest version must advance by exactly one.
    let manifest_jump = seal_manifest_with_mutation(
        &vault.session,
        vec!["Work".to_owned()],
        vec!["Tag".to_owned()],
        3,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: manifest_jump,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Same manifest version with different content.
    let manifest_same_different = seal_manifest_with_mutation(
        &vault.session,
        vec!["Different".to_owned()],
        vec!["Tag".to_owned()],
        1,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: manifest_same_different,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Whole page failure: valid first revision must not be partially applied.
    let valid_update = seal_entry_with_mutation(
        &vault.session,
        id_a,
        "entry-a-v3",
        "secret",
        3,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![
                RevisionRecord {
                    change_revision: 5,
                    record: valid_update,
                },
                RevisionRecord {
                    change_revision: 6,
                    record: seal_entry_with_mutation(
                        &vault.session,
                        id_c,
                        "new-bad",
                        "secret",
                        2,
                        random_array::<ID_LEN>().unwrap(),
                    )
                    .await,
                },
            ],
            6,
            6,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
    reset_engine_to_server(&engine).await;

    // Tampered AEAD record fails the whole page.
    let mut tampered = seal_entry_with_mutation(
        &vault.session,
        id_b,
        "entry-b-v2",
        "secret",
        2,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    tampered.ciphertext[0] ^= 1;
    serve_delta_response(
        &harness,
        vault.vault_id,
        &make_delta(
            vec![RevisionRecord {
                change_revision: 5,
                record: tampered,
            }],
            5,
            5,
            false,
        ),
    );
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_unchanged();
}

#[tokio::test]
async fn incremental_rejects_structural_invalid_responses() {
    let harness = Harness::start("delta-structural").await;
    let vault = setup_vault(&harness, "delta-structural-user").await;
    let id_a = unique_record_id(0);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let summary = summary_of(&vault).await;
    assert_eq!(summary.current_revision, 2);
    let baseline_cp = store.load().unwrap().unwrap().to_vec();
    let (a_record, manifest_record) = engine
        .with_vault(|v| {
            (
                v.entry(&id_a).unwrap().record().clone(),
                v.manifest_record().unwrap().clone(),
            )
        })
        .unwrap();
    let make = |records: Vec<RevisionRecord>,
                next_cursor: u64,
                latest_revision: u64,
                has_more: bool| -> DeltaResponse {
        DeltaResponse {
            restore_epoch: summary.restore_epoch,
            records,
            next_cursor,
            latest_revision,
            has_more,
            snapshot_required: false,
        }
    };
    let revision_record = |change_revision: u64, record: &EncryptedRecord| RevisionRecord {
        change_revision,
        record: record.clone(),
    };

    let cases: Vec<(&str, DeltaResponse)> = vec![
        (
            "backward cursor",
            make(Vec::new(), 1, 1, false),
        ),
        (
            "cursor beyond latest",
            make(Vec::new(), 3, 2, false),
        ),
        (
            "has_more mismatch",
            make(
                vec![revision_record(3, &a_record)],
                3,
                4,
                false,
            ),
        ),
        (
            "no progress with has_more",
            make(Vec::new(), 2, 4, true),
        ),
        (
            "records without progress",
            make(vec![revision_record(3, &a_record)], 2, 2, false),
        ),
        (
            "advanced cursor with empty page",
            make(Vec::new(), 3, 3, false),
        ),
        (
            "revision gap",
            make(vec![revision_record(4, &a_record)], 4, 4, false),
        ),
        (
            "change revision outside window",
            make(vec![revision_record(2, &a_record)], 3, 3, false),
        ),
        (
            "change revision beyond next cursor",
            make(vec![revision_record(4, &a_record)], 3, 5, true),
        ),
        (
            "same revision duplicate or unordered",
            make(
                vec![
                    revision_record(3, &a_record),
                    revision_record(3, &manifest_record),
                ],
                3,
                3,
                false,
            ),
        ),
        (
            "last revision does not match next cursor",
            make(
                vec![
                    revision_record(3, &a_record),
                    revision_record(4, &manifest_record),
                ],
                5,
                5,
                false,
            ),
        ),
    ];
    for (name, response) in cases {
        reset_engine_to_server(&engine).await;
        serve_delta_response(&harness, vault.vault_id, &response);
        let result = engine.sync_incremental().await;
        assert!(
            matches!(result, Err(SyncError::InvalidData(_))),
            "case {name} should be rejected structurally, got {result:?}"
        );
        assert_eq!(engine.status(), SyncStatus::Error, "case {name}");
        assert_eq!(engine.revision(), Some(2), "case {name}");
        assert_eq!(
            store.load().unwrap().unwrap().as_slice(),
            baseline_cp.as_slice(),
            "case {name}"
        );
        assert!(
            engine
                .with_vault(|v| v.entry(&id_a).is_some() && v.entry_count() == 1)
                .unwrap(),
            "case {name}"
        );
    }
}

#[tokio::test]
async fn incremental_epoch_change_snapshot_required_and_rollback_flow() {
    let harness = Harness::start("delta-restore").await;
    let vault = setup_vault(&harness, "delta-restore-user").await;
    let id_a = unique_record_id(0);
    let id_b = unique_record_id(1);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let summary = summary_of(&vault).await;
    assert_eq!(summary.current_revision, 2);

    // Delta restore epoch mismatch enters RestoreRequired without changes.
    let epoch_mismatch = DeltaResponse {
        restore_epoch: [0xab; ID_LEN],
        records: Vec::new(),
        next_cursor: 2,
        latest_revision: 2,
        has_more: false,
        snapshot_required: false,
    };
    serve_delta_response(&harness, vault.vault_id, &epoch_mismatch);
    let before = store.load().unwrap().unwrap().to_vec();
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, summary.restore_epoch);
    assert_eq!(requirement.observed_restore_epoch, [0xab; ID_LEN]);
    assert_eq!(requirement.stored_applied_revision, 2);
    assert_eq!(requirement.observed_revision, 2);
    assert_eq!(engine.revision(), Some(2));
    assert_eq!(store.load().unwrap().unwrap().as_slice(), before.as_slice());
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept epoch restore");
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(2));

    // snapshot_required with latest >= cursor sets SnapshotRequired, and
    // sync_once safely runs a full snapshot that catches the newer revision.
    put_new_entry(&vault, id_b, "entry-b", 1).await;
    assert_eq!(summary_of(&vault).await.current_revision, 3);
    let cp_before_snapshot = store.load().unwrap().unwrap().to_vec();
    let snapshot_required = DeltaResponse {
        restore_epoch: summary.restore_epoch,
        records: Vec::new(),
        next_cursor: 2,
        latest_revision: 3,
        has_more: false,
        snapshot_required: true,
    };
    serve_delta_response(&harness, vault.vault_id, &snapshot_required);
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::SnapshotRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::SnapshotRequired);
    assert_eq!(engine.revision(), Some(2));
    assert!(engine.with_vault(|v| v.entry(&id_b).is_none()).unwrap());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        cp_before_snapshot.as_slice()
    );
    let report = engine
        .sync_once()
        .await
        .expect("sync_once rebuilds from snapshot");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, 3);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(3));
    assert!(engine.with_vault(|v| v.entry(&id_b).is_some()).unwrap());
    assert_eq!(checkpoint_from_store(&store).unwrap().applied_revision(), 3);

    // snapshot_required with latest below the local high-water is a rollback.
    let cp_before_rollback = store.load().unwrap().unwrap().to_vec();
    let rollback = DeltaResponse {
        restore_epoch: summary.restore_epoch,
        records: Vec::new(),
        next_cursor: 3,
        latest_revision: 2,
        has_more: false,
        snapshot_required: true,
    };
    serve_delta_response(&harness, vault.vault_id, &rollback);
    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RevisionRegression);
    assert_eq!(requirement.stored_applied_revision, 3);
    assert_eq!(requirement.observed_revision, 2);
    assert_eq!(engine.revision(), Some(3));
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        cp_before_rollback.as_slice()
    );
    let report = engine
        .accept_restore_snapshot()
        .await
        .expect("accept rollback restore");
    assert!(report.full_sync);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(3));
    assert!(engine.with_vault(|v| v.entry(&id_a).is_some() && v.entry(&id_b).is_some()).unwrap());
    assert!(engine.restore_requirement().is_none());
}

#[tokio::test]
async fn token_expired_refreshes_once_replays_and_second_expiry_locks_and_clears() {
    let harness = Harness::start("token-expiry").await;
    let vault = setup_vault(&harness, "token-expiry-user").await;
    let id_b = unique_record_id(0);
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let old_token = vault
        .session
        .access_token()
        .expect("access token")
        .expose_secret()
        .to_owned();
    let old_generation = vault.session.generation();
    put_new_entry(&vault, id_b, "entry-b", 1).await;

    harness.state.respond(
        "GET",
        &delta_path(vault.vault_id),
        401,
        error_json("token_expired", "expired"),
    );
    let start = harness.state.requests().len();
    let report = engine
        .sync_incremental()
        .await
        .expect("single refresh replay succeeds");
    assert_eq!(report.applied_revision, 2);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(2));
    assert!(engine.with_vault(|v| v.entry(&id_b).is_some()).unwrap());
    assert!(vault.session.is_unlocked());
    assert_eq!(vault.session.generation(), old_generation);
    let new_token = vault
        .session
        .access_token()
        .expect("new access token")
        .expose_secret()
        .to_owned();
    assert_ne!(new_token, old_token);
    let new_requests = harness.state.requests_since(start);
    let refresh_requests: Vec<_> = new_requests
        .iter()
        .filter(|request| request.path == "/v1/auth/refresh")
        .collect();
    assert_eq!(refresh_requests.len(), 1, "exactly one refresh request");
    let delta_requests: Vec<_> = new_requests
        .iter()
        .filter(|request| request.path == delta_path(vault.vault_id))
        .collect();
    assert_eq!(delta_requests.len(), 2);
    assert_eq!(
        delta_requests[0].header("authorization"),
        Some(format!("Bearer {old_token}").as_str())
    );
    assert_eq!(
        delta_requests[1].header("authorization"),
        Some(format!("Bearer {new_token}").as_str())
    );

    let checkpoint_bytes = store.load().unwrap().unwrap().to_vec();
    let id_c = unique_record_id(1);
    put_new_entry(&vault, id_c, "entry-c", 1).await;
    for _ in 0..2 {
        harness.state.respond(
            "GET",
            &delta_path(vault.vault_id),
            401,
            error_json("token_expired", "expired again"),
        );
    }
    let refresh_start = harness.state.requests().len();
    let result = engine.sync_incremental().await;
    assert!(matches!(result, Err(SyncError::Client(_))));
    assert_eq!(vault.session.status(), SessionStatus::Locked);
    assert_eq!(
        vault.session.last_lock_reason(),
        Some(LockReason::RefreshFailure)
    );
    assert_eq!(engine.status(), SyncStatus::Locked);
    assert!(engine.with_vault(|_| ()).is_none());
    assert!(engine.revision().is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        checkpoint_bytes.as_slice(),
        "failed sync must not advance the checkpoint"
    );
    let second_requests = harness.state.requests_since(refresh_start);
    let refresh_count = second_requests
        .iter()
        .filter(|request| request.path == "/v1/auth/refresh")
        .count();
    assert_eq!(refresh_count, 1, "only one refresh before second expiry");
    let delta_count = second_requests
        .iter()
        .filter(|request| request.path == delta_path(vault.vault_id))
        .count();
    assert_eq!(delta_count, 2, "original request plus one replay");
}

#[tokio::test]
async fn fatal_session_error_locks_and_clears_without_touching_checkpoint() {
    let harness = Harness::start("session-fatal").await;
    let vault = setup_vault(&harness, "session-fatal-user").await;
    let id_a = unique_record_id(0);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let checkpoint_bytes = store.load().unwrap().unwrap().to_vec();
    let old_generation = vault.session.generation();
    put_new_entry(&vault, unique_record_id(1), "entry-b", 1).await;

    harness.state.respond(
        "GET",
        &delta_path(vault.vault_id),
        401,
        error_json("session_revoked", "revoked"),
    );
    let result = engine.sync_incremental().await;
    assert!(matches!(result, Err(SyncError::Client(_))));
    assert_eq!(vault.session.status(), SessionStatus::Locked);
    assert_eq!(
        vault.session.last_lock_reason(),
        Some(LockReason::SessionRevoked)
    );
    assert!(vault.session.generation() > old_generation);
    assert_eq!(engine.status(), SyncStatus::Locked);
    assert!(engine.with_vault(|_| ()).is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        checkpoint_bytes.as_slice(),
        "high-water checkpoint survives lock"
    );
}

#[tokio::test]
async fn stale_fatal_error_from_old_generation_does_not_clear_newer_session() {
    let harness = Harness::start("stale-fatal").await;
    let vault = setup_vault(&harness, "stale-fatal-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let checkpoint_bytes = store.load().unwrap().unwrap().to_vec();
    put_new_entry(&vault, unique_record_id(0), "entry-b", 1).await;

    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    harness.state.enqueue(Intercept::WaitRespond {
        method: "GET".to_owned(),
        path: delta_path(vault.vault_id),
        entered: entered_tx,
        release: release_rx,
        status: 401,
        body: error_json("session_revoked", "revoked"),
    });
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.sync_incremental().await });
    tokio::time::timeout(Duration::from_secs(3), entered_rx)
        .await
        .expect("request entered")
        .expect("entered signal");

    vault.session.lock(LockReason::Manual);
    assert_eq!(vault.session.status(), SessionStatus::Locked);
    vault
        .session
        .login_with_password(
            &vault.username,
            SlotType::Master,
            PASSWORD,
            "sync-engine-device-2",
            "Sync Engine Device 2",
        )
        .await
        .expect("login new session");
    let new_generation = vault.session.generation();
    assert!(vault.session.is_unlocked());
    release_tx.send(()).expect("release response");

    let result = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("sync task completes")
        .expect("sync task join");
    assert!(matches!(result, Err(SyncError::Client(_))));
    assert!(vault.session.is_unlocked());
    assert_eq!(vault.session.generation(), new_generation);
    assert_eq!(vault.session.last_lock_reason(), None);
    assert_eq!(engine.status(), SyncStatus::FullSync);
    assert!(engine.with_vault(|_| ()).is_none());
    assert!(engine.revision().is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        checkpoint_bytes.as_slice()
    );

    let report = engine
        .sync_once()
        .await
        .expect("new generation can full sync");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, 2);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert!(engine.with_vault(|v| v.entry_count() == 1).unwrap());
}

#[tokio::test]
async fn generation_change_discards_inflight_success_and_clears_old_document() {
    let harness = Harness::start("stale-success").await;
    let vault = setup_vault(&harness, "stale-success-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let checkpoint_bytes = store.load().unwrap().unwrap().to_vec();
    let summary = summary_of(&vault).await;
    let id_b = unique_record_id(0);
    let record = seal_entry_with_mutation(
        &vault.session,
        id_b,
        "entry-b",
        "secret",
        1,
        random_array::<ID_LEN>().unwrap(),
    )
    .await;
    let stale_delta = DeltaResponse {
        restore_epoch: summary.restore_epoch,
        records: vec![RevisionRecord {
            change_revision: 3,
            record,
        }],
        next_cursor: 3,
        latest_revision: 3,
        has_more: false,
        snapshot_required: false,
    };

    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    harness.state.enqueue(Intercept::WaitRespond {
        method: "GET".to_owned(),
        path: delta_path(vault.vault_id),
        entered: entered_tx,
        release: release_rx,
        status: 200,
        body: serde_json::to_string(&stale_delta).unwrap(),
    });
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.sync_incremental().await });
    tokio::time::timeout(Duration::from_secs(3), entered_rx)
        .await
        .expect("request entered")
        .expect("entered signal");
    vault.session.lock(LockReason::Manual);
    vault
        .session
        .login_with_password(
            &vault.username,
            SlotType::Master,
            PASSWORD,
            "sync-engine-device-3",
            "Sync Engine Device 3",
        )
        .await
        .expect("login new session");
    let new_generation = vault.session.generation();
    release_tx.send(()).expect("release response");

    let result = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("sync task completes")
        .expect("sync task join");
    assert!(matches!(result, Err(SyncError::SessionChanged)));
    assert!(vault.session.is_unlocked());
    assert_eq!(vault.session.generation(), new_generation);
    assert_eq!(engine.status(), SyncStatus::FullSync);
    assert!(engine.with_vault(|_| ()).is_none());
    assert!(engine.revision().is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        checkpoint_bytes.as_slice(),
        "stale result must not overwrite the checkpoint"
    );
}

#[tokio::test]
async fn clear_and_clear_checkpoint_behavior() {
    let harness = Harness::start("clear-behavior").await;
    let vault = setup_vault(&harness, "clear-behavior-user").await;
    put_new_entry(&vault, unique_record_id(0), "entry-a", 1).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let checkpoint_bytes = store.load().unwrap().unwrap().to_vec();

    engine.clear();
    assert_eq!(engine.status(), SyncStatus::FullSync);
    assert!(engine.with_vault(|_| ()).is_none());
    assert!(engine.revision().is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        checkpoint_bytes.as_slice(),
        "clear keeps the stored checkpoint"
    );
    let report = engine.sync_once().await.expect("resync after clear");
    assert!(report.full_sync);
    assert_eq!(engine.revision(), Some(2));

    engine.clear_checkpoint().expect("clear checkpoint");
    assert!(store.load().unwrap().is_none());
    assert_eq!(engine.status(), SyncStatus::FullSync);
    assert!(engine.with_vault(|_| ()).is_none());
    let report = engine.full_sync().await.expect("full sync after clear checkpoint");
    assert_eq!(report.applied_revision, 2);
    assert!(checkpoint_from_store(&store).is_some());

    vault.session.lock(LockReason::Manual);
    assert_eq!(engine.status(), SyncStatus::Locked);
    assert!(engine.with_vault(|_| ()).is_none());
    assert!(engine.revision().is_none());
    assert!(checkpoint_from_store(&store).is_some());
}

#[tokio::test]
async fn notification_handling_ignores_wrong_vault_duplicates_and_old_revisions() {
    let harness = Harness::start("notification-hints").await;
    let vault = setup_vault(&harness, "notification-hints-user").await;
    let id_a = unique_record_id(0);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let summary = summary_of(&vault).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    assert_eq!(engine.revision(), Some(2));
    let cp_bytes = store.load().unwrap().unwrap().to_vec();
    let requests_before = harness.state.requests().len();

    let wrong_vault = VaultNotification::VaultChanged {
        vault_id: [0xef; ID_LEN],
        latest_revision: 99,
        restore_epoch: summary.restore_epoch,
    };
    assert!(engine.handle_notification(&wrong_vault).await.unwrap().is_none());
    let duplicate = VaultNotification::VaultChanged {
        vault_id: vault.vault_id,
        latest_revision: 2,
        restore_epoch: summary.restore_epoch,
    };
    assert!(engine.handle_notification(&duplicate).await.unwrap().is_none());
    let old = VaultNotification::VaultChanged {
        vault_id: vault.vault_id,
        latest_revision: 1,
        restore_epoch: summary.restore_epoch,
    };
    assert!(engine.handle_notification(&old).await.unwrap().is_none());
    assert_eq!(harness.state.requests().len(), requests_before);
    assert_eq!(engine.revision(), Some(2));

    let wrong_state = VaultNotification::VaultStateChanged {
        vault_id: [0xef; ID_LEN],
        state: VaultState::Restoring,
        latest_revision: 2,
        restore_epoch: summary.restore_epoch,
    };
    assert!(engine.handle_notification(&wrong_state).await.unwrap().is_none());

    let epoch_mismatch = VaultNotification::VaultChanged {
        vault_id: vault.vault_id,
        latest_revision: 2,
        restore_epoch: [0xaa; ID_LEN],
    };
    assert!(matches!(
        engine.handle_notification(&epoch_mismatch).await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    assert_eq!(
        engine.restore_requirement().unwrap().reason,
        RestoreReason::RestoreEpochChanged
    );
    assert_eq!(store.load().unwrap().unwrap().as_slice(), cp_bytes.as_slice());
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept restore after epoch hint");
    assert_eq!(engine.status(), SyncStatus::Ready);

    let inactive = VaultNotification::VaultStateChanged {
        vault_id: vault.vault_id,
        state: VaultState::Migrating,
        latest_revision: 2,
        restore_epoch: summary.restore_epoch,
    };
    assert!(matches!(
        engine.handle_notification(&inactive).await,
        Err(SyncError::Inactive(VaultState::Migrating))
    ));
    assert_eq!(engine.status(), SyncStatus::Inactive(VaultState::Migrating));
    assert_eq!(engine.revision(), Some(2));
    assert!(engine.with_vault(|v| v.entry(&id_a).is_some()).unwrap());

    let active_again = VaultNotification::VaultStateChanged {
        vault_id: vault.vault_id,
        state: VaultState::Active,
        latest_revision: 2,
        restore_epoch: summary.restore_epoch,
    };
    assert!(engine.handle_notification(&active_again).await.unwrap().is_none());
    assert_eq!(engine.status(), SyncStatus::Ready);
}

#[tokio::test]
async fn notification_restore_requirement_uses_actual_stored_checkpoint_metadata() {
    let harness = Harness::start("notification-restore-meta").await;
    let vault = setup_vault(&harness, "notification-restore-meta-user").await;
    put_new_entry(&vault, unique_record_id(0), "entry-a", 1).await;
    let summary = summary_of(&vault).await;
    let info = vault.session.info().expect("session info");
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let baseline = checkpoint_from_store(&store).expect("baseline checkpoint");
    let variant = build_checkpoint_like(
        &baseline,
        CheckpointOverrides {
            restore_epoch: Some(summary.restore_epoch),
            key_version: Some(baseline.key_version() + 2),
            password_generation: Some(baseline.password_generation() + 3),
            recovery_generation: Some(baseline.recovery_generation() + 4),
            applied_revision: Some(baseline.applied_revision() + 5),
            ..Default::default()
        },
    );
    let variant_bytes = variant.encode().expect("encode variant").to_vec();

    store.store(variant_bytes.as_slice()).expect("store variant");
    let changed = VaultNotification::VaultChanged {
        vault_id: vault.vault_id,
        latest_revision: 9,
        restore_epoch: [0xaa; ID_LEN],
    };
    assert!(matches!(
        engine.handle_notification(&changed).await,
        Err(SyncError::RestoreRequired)
    ));
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, summary.restore_epoch);
    assert_eq!(requirement.observed_restore_epoch, [0xaa; ID_LEN]);
    assert_eq!(requirement.stored_applied_revision, variant.applied_revision());
    assert_eq!(requirement.observed_revision, 9);
    assert_eq!(requirement.stored_key_version, variant.key_version());
    assert_eq!(requirement.observed_key_version, info.key_version);
    assert_eq!(
        requirement.stored_password_generation,
        variant.password_generation()
    );
    assert_eq!(
        requirement.observed_password_generation,
        info.password_generation
    );
    assert_eq!(
        requirement.stored_recovery_generation,
        variant.recovery_generation()
    );
    assert_eq!(
        requirement.observed_recovery_generation,
        info.recovery_generation
    );
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        variant_bytes.as_slice()
    );
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept restore from changed notification");
    assert_eq!(engine.status(), SyncStatus::Ready);

    let accepted = checkpoint_from_store(&store).expect("accepted checkpoint");
    let state_variant = build_checkpoint_like(
        &accepted,
        CheckpointOverrides {
            restore_epoch: Some(summary.restore_epoch),
            applied_revision: Some(accepted.applied_revision() + 6),
            recovery_generation: Some(accepted.recovery_generation() + 1),
            ..Default::default()
        },
    );
    let state_variant_bytes = state_variant.encode().expect("encode variant").to_vec();
    store
        .store(state_variant_bytes.as_slice())
        .expect("store state variant");
    let state_changed = VaultNotification::VaultStateChanged {
        vault_id: vault.vault_id,
        state: VaultState::Active,
        latest_revision: 8,
        restore_epoch: [0xbb; ID_LEN],
    };
    assert!(matches!(
        engine.handle_notification(&state_changed).await,
        Err(SyncError::RestoreRequired)
    ));
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, summary.restore_epoch);
    assert_eq!(requirement.observed_restore_epoch, [0xbb; ID_LEN]);
    assert_eq!(
        requirement.stored_applied_revision,
        state_variant.applied_revision()
    );
    assert_eq!(requirement.observed_revision, 8);
    assert_eq!(requirement.stored_key_version, state_variant.key_version());
    assert_eq!(
        requirement.stored_recovery_generation,
        state_variant.recovery_generation()
    );
    assert_eq!(
        requirement.observed_recovery_generation,
        info.recovery_generation
    );
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        state_variant_bytes.as_slice()
    );
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept restore from state notification");
    assert_eq!(engine.status(), SyncStatus::Ready);
}

#[tokio::test]
async fn vault_state_notifications_do_not_override_terminal_states() {
    let harness = Harness::start("notification-terminal-states").await;
    let vault = setup_vault(&harness, "notification-terminal-states-user").await;
    let id_a = unique_record_id(0);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let summary = summary_of(&vault).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let baseline = checkpoint_from_store(&store).expect("baseline checkpoint");
    let variant = build_checkpoint_like(
        &baseline,
        CheckpointOverrides {
            restore_epoch: Some([0xcc; ID_LEN]),
            ..Default::default()
        },
    );
    let variant_bytes = variant.encode().expect("encode variant").to_vec();
    store.store(variant_bytes.as_slice()).expect("store variant");
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    let requirement = engine.restore_requirement().expect("requirement");

    let migrating = VaultNotification::VaultStateChanged {
        vault_id: vault.vault_id,
        state: VaultState::Migrating,
        latest_revision: summary.current_revision,
        restore_epoch: summary.restore_epoch,
    };
    assert!(matches!(
        engine.handle_notification(&migrating).await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    assert_eq!(engine.restore_requirement(), Some(requirement.clone()));
    assert!(engine.with_vault(|v| v.entry(&id_a).is_some()).unwrap());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        variant_bytes.as_slice()
    );

    let active_current = VaultNotification::VaultStateChanged {
        vault_id: vault.vault_id,
        state: VaultState::Active,
        latest_revision: summary.current_revision,
        restore_epoch: summary.restore_epoch,
    };
    assert!(matches!(
        engine.handle_notification(&active_current).await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    assert_eq!(engine.restore_requirement(), Some(requirement));
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        variant_bytes.as_slice()
    );

    engine
        .accept_restore_snapshot()
        .await
        .expect("accept restore");
    assert_eq!(engine.status(), SyncStatus::Ready);

    let accepted_bytes = store.load().unwrap().unwrap().to_vec();
    let mut mismatched = summary.clone();
    mismatched.key_version += 1;
    harness.state.respond(
        "GET",
        &summary_path(vault.vault_id),
        200,
        serde_json::to_string(&mismatched).unwrap(),
    );
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_eq!(engine.status(), SyncStatus::Error);
    let requests_before = harness.state.requests().len();

    assert!(matches!(
        engine.handle_notification(&migrating).await,
        Err(SyncError::State(_))
    ));
    assert_eq!(engine.status(), SyncStatus::Error);
    assert!(engine.with_vault(|v| v.entry(&id_a).is_some()).unwrap());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        accepted_bytes.as_slice()
    );
    assert!(matches!(
        engine.handle_notification(&active_current).await,
        Err(SyncError::State(_))
    ));
    assert_eq!(engine.status(), SyncStatus::Error);
    assert_eq!(engine.restore_requirement(), None);
    assert_eq!(
        harness.state.requests().len(),
        requests_before,
        "terminal-state notifications must not issue sync requests"
    );
}

#[tokio::test]
async fn realtime_poll_only_compensates_without_websocket() {
    let harness = Harness::start("realtime-poll-only").await;
    let vault = setup_vault(&harness, "realtime-poll-only-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let config = SyncEngineConfig {
        page_limit: 50,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_millis(60),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(100),
        websocket_enabled: false,
    };
    let engine = make_engine(&vault, store.clone(), config);
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    assert!(
        wait_until(
            || engine.status() == SyncStatus::Ready && engine.revision() == Some(1),
            Duration::from_secs(3)
        )
        .await
    );
    let id = unique_record_id(0);
    put_new_entry(&vault, id, "polled-entry", 1).await;
    assert!(
        wait_until(
            || engine
                .with_vault(|v| v.entry(&id).is_some() && v.applied_revision() == 2)
                .unwrap_or(false),
            Duration::from_secs(3)
        )
        .await,
        "fallback poll did not fetch the update"
    );
    engine.stop_realtime();
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("poll task stops")
        .expect("poll task join");
    assert!(result.is_ok());
    let requests = harness.state.requests();
    assert!(
        requests
            .iter()
            .all(|request| request.path != ws_ticket_path(vault.vault_id)
                && request.path != ws_path(vault.vault_id)),
        "poll-only mode must not request websocket tickets or connections"
    );
    assert_eq!(harness.state.ws_connected.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn realtime_poll_fallback_works_while_websocket_is_disconnected() {
    let harness = Harness::start("realtime-disconnected").await;
    let vault = setup_vault(&harness, "realtime-disconnected-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let config = SyncEngineConfig {
        page_limit: 50,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_millis(60),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(80),
        websocket_enabled: true,
    };
    for _ in 0..80 {
        harness.state.respond(
            "POST",
            &ws_ticket_path(vault.vault_id),
            500,
            error_json("internal_error", "ticket unavailable"),
        );
    }
    let engine = make_engine(&vault, store.clone(), config);
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    assert!(
        wait_until(
            || harness
                .state
                .requests()
                .iter()
                .any(|request| request.path == ws_ticket_path(vault.vault_id)),
            Duration::from_secs(3)
        )
        .await,
        "ticket request was not attempted"
    );
    let id = unique_record_id(0);
    put_new_entry(&vault, id, "while-disconnected", 1).await;
    assert!(
        wait_until(
            || engine
                .with_vault(|v| v.entry(&id).is_some() && v.applied_revision() == 2)
                .unwrap_or(false),
            Duration::from_secs(3)
        )
        .await,
        "fallback poll did not compensate while websocket was disconnected"
    );
    assert_eq!(
        harness.state.ws_connected.load(Ordering::SeqCst),
        0,
        "websocket was expected to remain disconnected"
    );
    engine.stop_realtime();
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("driver stops")
        .expect("driver join");
    assert!(result.is_ok());
}

#[tokio::test]
async fn realtime_ws_ticket_and_connect_failures_use_new_tickets_and_recover() {
    let harness = Harness::start("realtime-retry-ticket").await;
    let vault = setup_vault(&harness, "realtime-retry-ticket-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    harness.state.respond(
        "POST",
        &ws_ticket_path(vault.vault_id),
        500,
        error_json("internal_error", "ticket issue failed"),
    );
    harness.state.respond(
        "GET",
        &ws_path(vault.vault_id),
        500,
        error_json("internal_error", "connect failed"),
    );
    let config = SyncEngineConfig {
        page_limit: 50,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_secs(30),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(120),
        websocket_enabled: true,
    };
    let engine = make_engine(&vault, store.clone(), config);
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    assert!(
        wait_until(
            || harness.state.ws_connected.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(4)
        )
        .await,
        "websocket did not recover after ticket/connect failures"
    );
    let requests = harness.state.requests();
    let ticket_requests: Vec<_> = requests
        .iter()
        .filter(|request| request.path == ws_ticket_path(vault.vault_id))
        .collect();
    assert_eq!(
        ticket_requests.len(),
        3,
        "each connection attempt must request a fresh ticket"
    );
    let ws_requests: Vec<_> = requests
        .iter()
        .filter(|request| request.path == ws_path(vault.vault_id))
        .collect();
    assert_eq!(ws_requests.len(), 2);
    assert_eq!(ws_requests[0].method, "GET");
    assert!(ws_requests.iter().all(|request| request.query.is_none()));
    let first_auth = ws_requests[0].header("authorization").expect("auth");
    let second_auth = ws_requests[1].header("authorization").expect("auth");
    assert!(first_auth.starts_with("Bearer "));
    assert!(second_auth.starts_with("Bearer "));
    assert_ne!(first_auth, second_auth, "a fresh ticket must be used");
    assert!(
        wait_until(
            || engine.status() == SyncStatus::Ready,
            Duration::from_secs(3)
        )
        .await,
        "engine did not leave Reconnecting after the post-reconnect catch-up poll"
    );

    let id = unique_record_id(0);
    put_new_entry(&vault, id, "after-reconnect", 1).await;
    assert!(
        wait_until(
            || engine
                .with_vault(|v| v.entry(&id).is_some() && v.applied_revision() == 2)
                .unwrap_or(false),
            Duration::from_secs(3)
        )
        .await,
        "notification after reconnect did not update the vault"
    );
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), engine.run_realtime()).await,
        Ok(Err(SyncError::State(_)))
    ));
    engine.stop_realtime();
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("driver stops")
        .expect("driver join");
    assert!(result.is_ok());
}

#[tokio::test]
async fn realtime_permanent_ticket_error_exits_without_retrying() {
    let harness = Harness::start("realtime-permanent-ticket-error").await;
    let vault = setup_vault(&harness, "realtime-permanent-ticket-error-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    harness.state.respond(
        "POST",
        &ws_ticket_path(vault.vault_id),
        403,
        error_json("invalid_input", "ticket request rejected"),
    );
    let config = SyncEngineConfig {
        page_limit: 50,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_secs(30),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(120),
        websocket_enabled: true,
    };
    let engine = make_engine(&vault, store, config);
    let start = harness.state.requests().len();
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    let result = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("permanent ticket error must terminate realtime driver")
        .expect("realtime task join");
    assert!(matches!(result, Err(SyncError::Client(_))), "{result:?}");
    assert_eq!(engine.status(), SyncStatus::Ready);
    let requests = harness.state.requests_since(start);
    let ticket_requests: Vec<_> = requests
        .iter()
        .filter(|request| request.path == ws_ticket_path(vault.vault_id))
        .collect();
    assert_eq!(ticket_requests.len(), 1, "permanent ticket errors must not retry");
    assert!(
        requests
            .iter()
            .all(|request| request.path != ws_path(vault.vault_id))
    );
}

#[tokio::test]
async fn realtime_session_revoked_ws_close_clears_and_locks() {
    let harness = Harness::start("realtime-revoked").await;
    let vault = setup_vault(&harness, "realtime-revoked-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let config = SyncEngineConfig {
        page_limit: 50,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_secs(30),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(100),
        websocket_enabled: true,
    };
    let engine = make_engine(&vault, store.clone(), config);
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    assert!(
        wait_until(
            || harness.state.ws_connected.load(Ordering::SeqCst) >= 1
                && engine.status() == SyncStatus::Ready,
            Duration::from_secs(3)
        )
        .await
    );
    let checkpoint_bytes = store.load().unwrap().unwrap().to_vec();
    let token = vault
        .session
        .access_token()
        .expect("access token")
        .expose_secret()
        .to_owned();
    vault.client.logout(&token).await.expect("raw logout");
    let result = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("realtime task exits after revocation")
        .expect("realtime task join");
    assert!(result.is_err());
    assert_eq!(vault.session.status(), SessionStatus::Locked);
    assert_eq!(
        vault.session.last_lock_reason(),
        Some(LockReason::SessionRevoked)
    );
    assert_eq!(engine.status(), SyncStatus::Locked);
    assert!(engine.with_vault(|_| ()).is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        checkpoint_bytes.as_slice(),
        "checkpoint survives fatal websocket close"
    );
    engine.stop_realtime();
}

#[tokio::test]
async fn realtime_manual_session_lock_exits_and_clears_document() {
    let harness = Harness::start("realtime-manual-lock").await;
    let vault = setup_vault(&harness, "realtime-manual-lock-user").await;
    let store = Arc::new(MemorySyncStateStore::new());
    let config = SyncEngineConfig {
        page_limit: 50,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_secs(30),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(100),
        websocket_enabled: true,
    };
    let engine = make_engine(&vault, store.clone(), config);
    let task_engine = engine.clone();
    let handle = tokio::spawn(async move { task_engine.run_realtime().await });
    assert!(
        wait_until(
            || harness.state.ws_connected.load(Ordering::SeqCst) >= 1
                && engine.status() == SyncStatus::Ready,
            Duration::from_secs(3)
        )
        .await
    );
    let checkpoint_bytes = store.load().unwrap().unwrap().to_vec();
    vault.session.lock(LockReason::Manual);
    let result = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("realtime task exits after manual lock")
        .expect("realtime task join");
    assert!(matches!(result, Err(SyncError::SessionLocked)));
    assert_eq!(engine.status(), SyncStatus::Locked);
    assert!(engine.with_vault(|_| ()).is_none());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        checkpoint_bytes.as_slice()
    );
}

#[tokio::test]
async fn realtime_startup_safe_failures_do_not_connect_or_accept_restore() {
    let harness = Harness::start("realtime-startup").await;
    let vault = setup_vault(&harness, "realtime-startup-user").await;
    let store = Arc::new(MemorySyncStateStore::new());

    // Fresh engine with a failing initial sync must not open a websocket.
    harness.state.respond(
        "GET",
        &summary_path(vault.vault_id),
        500,
        error_json("internal_error", "summary unavailable"),
    );
    let engine = make_engine(&vault, store.clone(), engine_config(50));
    let result = engine.run_realtime().await;
    assert!(matches!(result, Err(SyncError::Client(_))));
    assert!(engine.with_vault(|_| ()).is_none());
    let requests = harness.state.requests();
    assert!(
        requests
            .iter()
            .all(|request| request.path != ws_ticket_path(vault.vault_id)
                && request.path != ws_path(vault.vault_id))
    );
    assert_eq!(harness.state.ws_connected.load(Ordering::SeqCst), 0);

    // Existing document with a conflicting checkpoint enters RestoreRequired
    // and run_realtime returns safely without accepting or connecting.
    engine.full_sync().await.expect("full sync now succeeds");
    let accepted = checkpoint_from_store(&store).expect("checkpoint");
    let variant = build_checkpoint_like(
        &accepted,
        CheckpointOverrides {
            restore_epoch: Some([0x77; ID_LEN]),
            ..Default::default()
        },
    );
    let variant_bytes = variant.encode().unwrap().to_vec();
    store.store(&variant_bytes).unwrap();
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    let requests_before = harness.state.requests().len();
    let result = engine.run_realtime().await;
    assert!(matches!(result, Err(SyncError::RestoreRequired)));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    assert!(engine.restore_requirement().is_some());
    assert_eq!(harness.state.requests().len(), requests_before);
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        variant_bytes.as_slice()
    );
    assert_eq!(harness.state.ws_connected.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn fresh_engine_detects_same_epoch_highwater_rollback_and_accepts_restore() {
    let harness = Harness::start("fresh-highwater").await;
    let vault = setup_vault(&harness, "fresh-highwater-user").await;
    let id_a = unique_record_id(0);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine1 = make_engine(&vault, store.clone(), engine_config(10));
    engine1.full_sync().await.expect("engine1 full sync");
    let checkpoint = checkpoint_from_store(&store).expect("checkpoint");
    assert_eq!(checkpoint.applied_revision(), 2);
    let variant = build_checkpoint_like(
        &checkpoint,
        CheckpointOverrides {
            applied_revision: Some(12),
            ..Default::default()
        },
    );
    let variant_bytes = variant.encode().unwrap().to_vec();
    store.store(&variant_bytes).unwrap();

    let engine2 = make_engine(&vault, store.clone(), engine_config(10));
    assert!(matches!(
        engine2.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine2.status(), SyncStatus::RestoreRequired);
    assert!(engine2.with_vault(|_| ()).is_none());
    let requirement = engine2.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RevisionRegression);
    assert_eq!(requirement.stored_applied_revision, 12);
    assert_eq!(requirement.observed_revision, 2);
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        variant_bytes.as_slice()
    );
    let report = engine2
        .accept_restore_snapshot()
        .await
        .expect("explicit restore acceptance");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, 2);
    assert_eq!(engine2.status(), SyncStatus::Ready);
    assert!(engine2.with_vault(|v| v.entry(&id_a).is_some()).unwrap());
    let accepted = checkpoint_from_store(&store).expect("accepted checkpoint");
    assert_eq!(accepted.applied_revision(), 2);
    assert_eq!(accepted.vault_id(), vault.vault_id);
}

#[tokio::test]
async fn full_sync_inactive_and_restoring_summary_handling() {
    let harness = Harness::start("full-inactive").await;
    let vault = setup_vault(&harness, "full-inactive-user").await;
    let id_a = unique_record_id(0);
    put_new_entry(&vault, id_a, "entry-a", 1).await;
    let summary = summary_of(&vault).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let engine = make_engine(&vault, store.clone(), engine_config(10));
    engine.full_sync().await.expect("initial full sync");
    let cp_bytes = store.load().unwrap().unwrap().to_vec();

    let mut migrating = summary.clone();
    migrating.state = VaultState::Migrating;
    let start = harness.state.requests().len();
    harness.state.respond(
        "GET",
        &summary_path(vault.vault_id),
        200,
        serde_json::to_string(&migrating).unwrap(),
    );
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::Inactive(VaultState::Migrating))
    ));
    assert_eq!(engine.status(), SyncStatus::Inactive(VaultState::Migrating));
    assert_eq!(engine.revision(), Some(2));
    assert!(engine.with_vault(|v| v.entry(&id_a).is_some()).unwrap());
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        cp_bytes.as_slice()
    );
    assert!(
        harness
            .state
            .requests_since(start)
            .iter()
            .all(|request| request.path != snapshot_path(vault.vault_id))
    );

    let mut restoring = summary.clone();
    restoring.state = VaultState::Restoring;
    harness.state.respond(
        "GET",
        &summary_path(vault.vault_id),
        200,
        serde_json::to_string(&restoring).unwrap(),
    );
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::Inactive(VaultState::Restoring))
    ));
    assert_eq!(engine.status(), SyncStatus::Inactive(VaultState::Restoring));
    assert_eq!(engine.revision(), Some(2));
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        cp_bytes.as_slice()
    );

    let mut restoring_new_epoch = restoring.clone();
    restoring_new_epoch.restore_epoch = [0xcd; ID_LEN];
    harness.state.respond(
        "GET",
        &summary_path(vault.vault_id),
        200,
        serde_json::to_string(&restoring_new_epoch).unwrap(),
    );
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    let requirement = engine.restore_requirement().expect("requirement");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, summary.restore_epoch);
    assert_eq!(requirement.observed_restore_epoch, [0xcd; ID_LEN]);
    assert_eq!(engine.revision(), Some(2));
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        cp_bytes.as_slice()
    );
    engine
        .accept_restore_snapshot()
        .await
        .expect("accept restore from restoring hint");
    assert_eq!(engine.status(), SyncStatus::Ready);

    let mut mismatched = summary.clone();
    mismatched.key_version = 2;
    harness.state.respond(
        "GET",
        &summary_path(vault.vault_id),
        200,
        serde_json::to_string(&mismatched).unwrap(),
    );
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::InvalidData(_))
    ));
    assert_eq!(engine.status(), SyncStatus::Error);
    assert_eq!(engine.revision(), Some(2));
    assert_eq!(
        store.load().unwrap().unwrap().as_slice(),
        cp_bytes.as_slice()
    );
    engine.full_sync().await.expect("real summary recovers");
    assert_eq!(engine.status(), SyncStatus::Ready);
}

