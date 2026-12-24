//! High-level facade tests: open/login, record drafts, typed conflicts,
//! lock/logout cleanup, session-generation discipline and restore handling.
//!
//! The harness below is a deliberately minimal copy of the synchronization
//! engine harness (loopback server, memory backend, request interception).
//! Test crates cannot import each other's helpers, so the small amount of
//! duplicate scaffolding stays local to this file.

mod common;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use common::TestServer;
use pnb_client_core::{
    ClientError, ConflictKind, ConflictPayload, EntryPayload, LockReason, ManifestPayload,
    MemorySyncStateStore, RemoteClient, RemoteVaultService, RestoreReason, RetryConfig,
    SaveOutcome, ServiceError, ServiceStatus, SessionConfig, SessionManager, SessionStatus,
    SharedSettings, SyncCheckpoint, SyncEngineConfig, SyncStateStore, TransportConfig,
    WriteOutcome, begin_setup, seal_entry, seal_manifest, seal_purge_tombstone,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::SlotType;
use pnb_protocol::{ID_LEN, KEY_LEN, SCHEMA_VERSION, random_array};
use pnb_server::ServerCore;
use pnb_server::ServerLogger;
use pnb_server::backend::MemoryBackend;
use pnb_server::http::router_with_backend;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"remote-service-master-password";
const RECOVERY: &[u8] = b"remote-service-recovery-code";
const DEVICE_ID: &str = "remote-service-device";
const DEVICE_NAME: &str = "Remote Service Device";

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
            "pnb-remote-service-{name}-{}-{nanos}-{counter}",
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
    idempotency_key: Option<String>,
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
    /// Forward the request to the real backend, then discard its response and
    /// return an injected failure (simulates a lost response after commit).
    CommitThenFail {
        method: String,
        path: String,
        status: u16,
        body: String,
    },
}

struct HarnessState {
    requests: Mutex<Vec<RecordedRequest>>,
    intercepts: Mutex<VecDeque<Intercept>>,
}

impl HarnessState {
    fn new() -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            intercepts: Mutex::new(VecDeque::new()),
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

    fn count(&self, method: &str, path: &str) -> usize {
        self.requests()
            .into_iter()
            .filter(|request| request.method == method && request.path == path)
            .count()
    }

    fn idempotency_keys(&self, method: &str, path: &str) -> Vec<Option<String>> {
        self.requests()
            .into_iter()
            .filter(|request| request.method == method && request.path == path)
            .map(|request| request.idempotency_key)
            .collect()
    }

    fn respond(&self, method: &str, path: &str, status: u16, body: String) {
        self.enqueue(Intercept::Respond {
            method: method.to_owned(),
            path: path.to_owned(),
            status,
            body,
        });
    }

    fn enqueue(&self, intercept: Intercept) {
        self.intercepts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_back(intercept);
    }

    fn commit_then_fail(&self, method: &str, path: &str, status: u16, body: String) {
        self.enqueue(Intercept::CommitThenFail {
            method: method.to_owned(),
            path: path.to_owned(),
            status,
            body,
        });
    }

    fn hold(&self, method: &str, path: &str, status: u16) -> HoldGuard {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        self.enqueue(Intercept::WaitRespond {
            method: method.to_owned(),
            path: path.to_owned(),
            entered: entered_tx,
            release: release_rx,
            status,
            body: error_json("internal_error", "held by test"),
        });
        HoldGuard {
            entered: entered_rx,
            release: Some(release_tx),
        }
    }

    fn take_intercept(&self, method: &str, path: &str) -> Option<Intercept> {
        let mut queue = self
            .intercepts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = queue.iter().position(|intercept| match intercept {
            Intercept::Respond { method: m, path: p, .. }
            | Intercept::WaitRespond { method: m, path: p, .. }
            | Intercept::CommitThenFail { method: m, path: p, .. } => {
                m == method && p == path
            }
        })?;
        queue.remove(index)
    }
}

struct HoldGuard {
    entered: oneshot::Receiver<()>,
    release: Option<oneshot::Sender<()>>,
}

impl HoldGuard {
    async fn wait_entered(&mut self) {
        (&mut self.entered)
            .await
            .expect("the held request never reached the interceptor");
    }

    fn release(&mut self) {
        if let Some(sender) = self.release.take() {
            let _ = sender.send(());
        }
    }
}

impl Drop for HoldGuard {
    fn drop(&mut self) {
        self.release();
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
    let idempotency_key = parts
        .headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    state.record(RecordedRequest {
        method: method.clone(),
        path: path.clone(),
        idempotency_key,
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
        Some(Intercept::CommitThenFail { status, body, .. }) => {
            let _ = next.run(request).await;
            failure_response(status, &body)
        }
        None => next.run(request).await,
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

    fn service(&self, store: Arc<dyn SyncStateStore>) -> RemoteVaultService {
        RemoteVaultService::new(self.client(), None, store, engine_config())
            .expect("remote vault service")
    }
}

fn engine_config() -> SyncEngineConfig {
    SyncEngineConfig {
        page_limit: 5,
        ws_poll_timeout: Duration::from_millis(200),
        fallback_poll_interval: Duration::from_millis(80),
        reconnect_base_delay: Duration::from_millis(20),
        reconnect_max_delay: Duration::from_millis(100),
        websocket_enabled: true,
    }
}

fn entry_payload(id: [u8; ID_LEN], title: &str, password: &str) -> EntryPayload {
    EntryPayload {
        schema_version: SCHEMA_VERSION,
        record_kind: RecordKind::Entry,
        id: encode_id_hex(&id),
        title: title.to_owned(),
        username: "service-user".to_owned(),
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

/// Creates an empty vault on the server. This is test scaffolding, not the
/// facade under test.
async fn create_vault(client: &RemoteClient, username: &str) -> [u8; ID_LEN] {
    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = Zeroizing::new(random_array::<KEY_LEN>().expect("dek"));
    let manifest = initial_manifest(vault_id, &dek);
    let staged = begin_setup(client, username, PASSWORD, RECOVERY)
        .await
        .expect("begin setup");
    let completed = staged
        .finish(client, SetupMode::Empty, vault_id, &dek, Some(manifest))
        .await
        .expect("finish empty setup");
    assert_eq!(completed.vault().state, VaultState::Active);
    vault_id
}

fn unique_record_id(index: u64) -> [u8; ID_LEN] {
    let mut id = [0u8; ID_LEN];
    id[..8].copy_from_slice(&(index + 1).to_be_bytes());
    id
}

fn record_path(vault_id: [u8; ID_LEN], record_id: [u8; ID_LEN]) -> String {
    format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault_id),
        encode_id_hex(&record_id)
    )
}

fn error_json(code: &str, message: &str) -> String {
    serde_json::to_string(&ErrorResponse::new(code, message)).expect("serialize error response")
}

/// Builds a 409 body whose single conflict detail names another record.
fn conflict_json_naming(
    code: &str,
    message: &str,
    record_id: [u8; ID_LEN],
    current_version: u64,
    current_revision: u64,
) -> String {
    let detail = ConflictDetail {
        record_id,
        current_version,
        current_revision,
    };
    let mut response = ErrorResponse::new(code, message);
    response.conflicts = Some(vec![detail]);
    serde_json::to_string(&response).expect("serialize conflict response")
}

fn checkpoint_of(store: &MemorySyncStateStore) -> Option<SyncCheckpoint> {
    store
        .load()
        .expect("checkpoint load")
        .map(|bytes| SyncCheckpoint::decode(bytes.as_slice()).expect("decode checkpoint"))
}

fn deep_sleep() -> Duration {
    Duration::from_millis(150)
}

async fn open_service(
    service: &RemoteVaultService,
    username: &str,
) -> pnb_client_core::OpenReport {
    service
        .open_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            DEVICE_ID,
            DEVICE_NAME,
        )
        .await
        .expect("open with password")
}

// ---------------------------------------------------------------------------
// Test 1: open with the master credential, then create/update/manifest/purge
// entirely through drafts and the in-memory document.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn open_with_password_full_sync_then_save_create_update_purge_manifest() {
    let harness = Harness::start("open-crud").await;
    let username = "remote-service-open-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    assert_eq!(service.status(), ServiceStatus::Locked);
    assert!(service.revision().is_none());
    assert!(service.with_document(|_| ()).is_none());

    let report = open_service(&service, username).await;
    assert_eq!(report.vault_id, vault_id);
    assert_eq!(report.revision, 1, "the initial manifest is revision 1");
    assert_eq!(report.entry_count, 0);
    assert_eq!(report.tombstone_count, 0);
    assert!(report.full_sync);
    assert_eq!(report.key_version, 1);
    assert_eq!(report.password_generation, 1);
    assert_eq!(report.recovery_generation, 1);
    assert_eq!(report.pages, 1);
    assert_eq!(service.status(), ServiceStatus::Ready);
    assert!(service.status().is_ready());
    assert!(service.status().is_synced());
    assert_eq!(service.revision(), Some(1));
    let checkpoint = checkpoint_of(&store).expect("checkpoint written by the full sync");
    assert_eq!(checkpoint.applied_revision(), 1);
    assert_eq!(report.restore_epoch, checkpoint.restore_epoch());
    assert_eq!(
        service.session().status(),
        SessionStatus::Unlocked,
        "the facade keeps the session unlocked"
    );

    // Create through a draft.
    let new_id = unique_record_id(0);
    let mut draft = service
        .begin_create(entry_payload(new_id, "created-title", "created-secret"))
        .expect("begin create");
    assert_eq!(draft.base_version, 0);
    assert_eq!(
        draft.base_manifest_version, 1,
        "base manifest version copied from the document"
    );
    assert_eq!(draft.record_id().expect("draft record id"), new_id);
    let outcome = service.save_draft(&mut draft).await.expect("save create");
    let SaveOutcome::Applied {
        record_version,
        vault_revision,
    } = outcome
    else {
        panic!("create should apply");
    };
    assert_eq!(record_version, 1);
    assert_eq!(
        vault_revision, 2,
        "the document is refreshed by one incremental sync"
    );
    assert_eq!(service.revision(), Some(2));
    assert_eq!(service.with_document(|v| v.entry_count()), Some(1));
    assert_eq!(
        service
            .with_document(|v| v.entry(&new_id).map(|entry| entry.record_version())),
        Some(Some(1))
    );
    assert_eq!(service.status(), ServiceStatus::Ready);

    // Update through a draft built from the loaded document.
    let mut update = service.begin_update(new_id).expect("begin update");
    assert_eq!(update.base_version, 1);
    assert_eq!(update.payload.title, "created-title");
    update.payload.title = "updated-title".to_owned();
    update.payload.password = Zeroizing::new("updated-secret".to_owned());
    let outcome = service.save_draft(&mut update).await.expect("save update");
    let SaveOutcome::Applied {
        record_version,
        vault_revision,
    } = outcome
    else {
        panic!("update should apply");
    };
    assert_eq!(record_version, 2);
    assert_eq!(vault_revision, 3);
    assert_eq!(
        service.with_document(|v| v
            .entry(&new_id)
            .map(|entry| entry.payload().title.clone())),
        Some(Some("updated-title".to_owned()))
    );

    // Manifest write.
    let manifest = ManifestPayload::new(
        vec!["Work".to_owned(), "Personal".to_owned()],
        vec!["Tag".to_owned(), "Second".to_owned()],
        SharedSettings::default(),
    )
    .expect("manifest payload");
    let outcome = service.save_manifest(manifest).await.expect("save manifest");
    let SaveOutcome::Applied {
        record_version,
        vault_revision,
    } = outcome
    else {
        panic!("manifest should apply");
    };
    assert_eq!(record_version, 2);
    assert_eq!(vault_revision, 4);
    assert_eq!(
        service.with_document(|v| v.manifest_version()),
        Some(Some(2))
    );

    // A stale expected generation is rejected before any purge is attempted.
    let stale_generation = service
        .purge_record_expected(new_id, service.session().generation() + 1)
        .await
        .expect_err("a stale command generation must not purge");
    assert!(matches!(stale_generation, ServiceError::SessionChanged));
    assert_eq!(
        service.with_document(|v| v.entry_count()),
        Some(1),
        "the stale purge must leave the record untouched"
    );

    // Purge using the base version from the document.
    let outcome = service.purge_record(new_id).await.expect("purge record");
    let SaveOutcome::Applied {
        record_version,
        vault_revision,
    } = outcome
    else {
        panic!("purge should apply");
    };
    assert_eq!(record_version, 3);
    assert_eq!(vault_revision, 5);
    assert_eq!(service.revision(), Some(5));
    assert_eq!(service.with_document(|v| v.entry_count()), Some(0));
    assert_eq!(service.with_document(|v| v.tombstone_count()), Some(1));
    assert_eq!(service.status(), ServiceStatus::Ready);

    // Guard rails.
    assert!(matches!(
        service.purge_record(new_id).await,
        Err(ServiceError::State("record is already purged"))
    ));
    assert!(matches!(
        service.purge_record(MANIFEST_RECORD_ID).await,
        Err(ServiceError::Protocol(_))
    ));
    assert!(matches!(
        service.purge_record(unique_record_id(77)).await,
        Err(ServiceError::State("record is not present in the loaded document"))
    ));
    assert!(matches!(
        service.begin_update(unique_record_id(78)),
        Err(ServiceError::State(_))
    ));

    // The state survives a reopen through the recovery slot.
    assert_eq!(
        store
            .load()
            .expect("checkpoint load")
            .map(|bytes| SyncCheckpoint::decode(bytes.as_slice()).expect("decode"))
            .expect("checkpoint")
            .applied_revision(),
        5
    );
    service.lock(LockReason::Manual);
    let recovery_report = service
        .open_with_recovery(username, RECOVERY, DEVICE_ID, DEVICE_NAME)
        .await
        .expect("open with recovery");
    assert_eq!(recovery_report.vault_id, vault_id);
    assert_eq!(recovery_report.revision, 5);
    assert_eq!(recovery_report.tombstone_count, 1);
}

// ---------------------------------------------------------------------------
// Test 2: a stale draft conflicts, the facade returns the current payload and
// leaves the document alone, then the rebased retry succeeds.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stale_draft_conflict_returns_current_payload_and_retry_succeeds() {
    let harness = Harness::start("stale-draft").await;
    let username = "remote-service-conflict-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(1);
    let mut draft = service
        .begin_create(entry_payload(record_id, "draft-title", "draft-secret"))
        .expect("begin create");
    let outcome = service.save_draft(&mut draft).await.expect("initial create");
    let SaveOutcome::Applied { record_version, .. } = outcome else {
        panic!("initial create should apply");
    };
    assert_eq!(record_version, 1);

    // A second client on the same account updates the same record.
    let other_client = harness.client();
    let other = SessionManager::from_config(SessionConfig::new(other_client.clone(), None, false));
    other
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "remote-service-device-2",
            "Remote Service Device 2",
        )
        .await
        .expect("second client login");
    let other_keys = other.copy_vault_keys().expect("second client vault keys");
    let other_record = seal_entry(
        &other_keys,
        &entry_payload(record_id, "other-title", "other-secret"),
        2,
        random_array::<ID_LEN>().expect("mutation id"),
    )
    .expect("seal the competing entry");
    let other_token = other.access_token().expect("second client token");
    let outcome = other_client
        .put_record(
            other_token.expose_secret(),
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 1,
                record: other_record,
            },
        )
        .await
        .expect("second client write");
    assert!(matches!(outcome, WriteOutcome::Applied(_)));

    // The facade still holds base_version = 1, so its write conflicts.
    draft.payload.title = "stale-title".to_owned();
    let mut update = service.begin_update(record_id).expect("begin update");
    update.payload.notes = "local-edit".to_owned();
    let revision_before = service.revision();
    let entries_before = service.with_document(|v| v.entry_count());
    let request_count_before = harness.state.count("GET", &record_path(vault_id, record_id));

    let outcome = service.save_draft(&mut update).await.expect("conflict outcome");
    let SaveOutcome::Conflict(report) = outcome else {
        panic!("a stale draft must conflict");
    };
    assert_eq!(report.kind, ConflictKind::Version);
    assert_eq!(report.record_id, record_id);
    assert_eq!(report.current_version, 2);
    assert_eq!(
        report.current_revision, 3,
        "the conflict detail reports the vault revision that produced version 2"
    );
    assert_eq!(report.current_title, "other-title");
    match &report.current_payload {
        ConflictPayload::Entry(payload) => {
            assert_eq!(payload.title, "other-title");
            assert_eq!(payload.password.as_str(), "other-secret");
        }
        other => panic!("expected the current entry payload, got {other:?}"),
    }
    assert_eq!(
        update.base_version, 2,
        "the draft is rebased on the conflicting version"
    );
    assert_eq!(
        update.payload.notes, "local-edit",
        "the caller's edit is preserved"
    );
    assert_eq!(
        harness.state.count("GET", &record_path(vault_id, record_id)),
        request_count_before + 1,
        "the conflict payload is read back exactly once"
    );

    // The conflict must not mutate the in-memory document.
    assert_eq!(service.revision(), revision_before);
    assert_eq!(service.with_document(|v| v.entry_count()), entries_before);
    assert_eq!(
        service.with_document(|v| v
            .entry(&record_id)
            .map(|entry| entry.payload().title.clone())),
        Some(Some("draft-title".to_owned())),
        "the stale local copy stays untouched until the caller resyncs"
    );

    // The reported payload is safe to print.
    let debug = format!("{report:?}");
    assert!(!debug.contains("other-secret"), "payload leaked: {debug}");
    assert!(!debug.contains("draft-secret"), "payload leaked: {debug}");

    // Retrying the rebased draft applies.
    let outcome = service.save_draft(&mut update).await.expect("retry outcome");
    let SaveOutcome::Applied { record_version, .. } = outcome else {
        panic!("the rebased retry should apply");
    };
    assert_eq!(record_version, 3);
    assert_eq!(
        service.with_document(|v| v.entry(&record_id).map(|entry| (
            entry.payload().title.clone(),
            entry.payload().notes.clone(),
        ))),
        Some(Some(("draft-title".to_owned(), "local-edit".to_owned()))),
        "the retried write is the caller's merged payload"
    );
    // The stale draft (never rebased) now conflicts again.
    let outcome = service.save_draft(&mut draft).await.expect("stale conflict");
    assert!(matches!(outcome, SaveOutcome::Conflict(_)));
}

// ---------------------------------------------------------------------------
// Test 3: locking discards the document and preserves the checkpoint; an
// in-flight write that finishes after the lock touches no state.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lock_discards_document_and_draft_and_preserves_checkpoint() {
    let harness = Harness::start("lock-cleanup").await;
    let username = "remote-service-lock-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    let report = open_service(&service, username).await;
    let checkpoint_before = store.load().expect("checkpoint load");
    assert!(checkpoint_before.is_some());
    let revision_before = service.revision();
    assert_eq!(revision_before, Some(report.revision));

    // Hold one record write so it is still in flight when the session locks.
    let held_id = unique_record_id(2);
    let mut hold = harness
        .state
        .hold("PUT", &record_path(vault_id, held_id), 503);
    let held_draft = service
        .begin_create(entry_payload(held_id, "held-title", "held-secret"))
        .expect("begin held create");
    let saving = {
        let service = service.clone();
        tokio::spawn(async move {
            let mut draft = held_draft;
            service.save_draft(&mut draft).await
        })
    };
    hold.wait_entered().await;

    // Lock while the write is in flight.
    service.lock(LockReason::Manual);
    assert_eq!(service.status(), ServiceStatus::Locked);
    assert!(!service.status().is_synced());
    assert!(!service.session().is_unlocked());
    assert!(service.with_document(|_| ()).is_none());
    assert!(service.revision().is_none());
    assert_eq!(store.load().expect("checkpoint load"), checkpoint_before);
    assert!(matches!(
        service.begin_create(entry_payload(unique_record_id(90), "blocked", "blocked")),
        Err(ServiceError::SessionLocked)
    ));
    assert!(matches!(
        service.begin_update(held_id),
        Err(ServiceError::SessionLocked)
    ));
    assert!(matches!(
        service.sync_once().await,
        Err(ServiceError::SessionLocked) | Err(ServiceError::SessionChanged)
    ));
    assert!(matches!(
        service.start_realtime(),
        Err(ServiceError::SessionLocked)
    ));

    hold.release();
    let outcome = saving.await.expect("save task");
    assert!(
        matches!(
            outcome,
            Err(ServiceError::SessionLocked) | Err(ServiceError::SessionChanged)
        ),
        "an in-flight result must be dropped, got {outcome:?}"
    );
    assert!(service.with_document(|_| ()).is_none());
    assert!(service.revision().is_none());
    assert_eq!(service.status(), ServiceStatus::Locked);
    assert_eq!(
        store.load().expect("checkpoint load"),
        checkpoint_before,
        "the dropped write must not touch the checkpoint"
    );
    assert!(!harness.state.requests().is_empty());

    // Locking is idempotent.
    service.lock(LockReason::Manual);
    service.lock(LockReason::ScreenLock);
    assert_eq!(service.status(), ServiceStatus::Locked);

    // A draft built against an earlier session cannot be replayed later.
    let _reopened = open_service(&service, username).await;
    let mut stale = service
        .begin_create(entry_payload(unique_record_id(91), "pre-lock", "pre-lock"))
        .expect("begin pre-lock draft");
    service.lock(LockReason::Manual);
    let reopened = open_service(&service, username).await;
    assert_eq!(reopened.revision, report.revision);
    assert_eq!(service.with_document(|v| v.entry_count()), Some(0));
    assert_eq!(service.status(), ServiceStatus::Ready);
    assert!(
        matches!(
            service.save_draft(&mut stale).await,
            Err(ServiceError::SessionChanged)
        ),
        "a draft from a previous session must never be replayed"
    );
    // The record was never written; the document is unchanged.
    assert_eq!(service.with_document(|v| v.entry_count()), Some(0));
    assert_eq!(service.revision(), Some(report.revision));
    // A fresh draft for the new session works.
    let mut fresh = service
        .begin_create(entry_payload(unique_record_id(92), "post-lock", "post-lock"))
        .expect("begin post-lock draft");
    assert!(matches!(
        service.save_draft(&mut fresh).await,
        Ok(SaveOutcome::Applied { .. })
    ));
}

// ---------------------------------------------------------------------------
// Test 4: a result that arrives after a lock + relogin (a new generation) is
// discarded instead of being applied to the new session.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn generation_change_discards_inflight_result() {
    let harness = Harness::start("generation-change").await;
    let username = "remote-service-generation-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    // Hold the delta page so an incremental sync is in flight.
    let mut hold = harness
        .state
        .hold("GET", &format!("/v1/vault/{}/records/delta", encode_id_hex(&vault_id)), 503);
    let syncing = {
        let service = service.clone();
        tokio::spawn(async move { service.sync_once().await })
    };
    hold.wait_entered().await;

    // Lock and log in again: the generation changes while the sync is held.
    service.lock(LockReason::Manual);
    assert_eq!(service.status(), ServiceStatus::Locked);
    assert!(matches!(
        service.sync_once().await,
        Err(ServiceError::SessionLocked) | Err(ServiceError::SessionChanged)
    ));
    let reopened = open_service(&service, username).await;
    let new_generation = service.session().generation();
    assert_eq!(service.status(), ServiceStatus::Ready);
    assert_eq!(service.revision(), Some(reopened.revision));

    hold.release();
    let outcome = syncing.await.expect("sync task");
    assert!(
        matches!(
            outcome,
            Err(ServiceError::SessionChanged) | Err(ServiceError::SessionLocked)
        ),
        "the stale sync result must be dropped, got {outcome:?}"
    );
    assert_eq!(
        service.session().generation(),
        new_generation,
        "the new session generation is untouched"
    );
    assert_eq!(service.status(), ServiceStatus::Ready);
    assert_eq!(service.revision(), Some(reopened.revision));
    assert_eq!(service.with_document(|v| v.entry_count()), Some(0));
    assert_eq!(
        checkpoint_of(&store).map(|checkpoint| checkpoint.applied_revision()),
        Some(1)
    );

    // The facade is still fully usable after dropping the stale result.
    let mut draft = service
        .begin_create(entry_payload(unique_record_id(5), "after-relogin", "secret"))
        .expect("begin create after relogin");
    let outcome = service.save_draft(&mut draft).await.expect("save draft");
    assert!(matches!(outcome, SaveOutcome::Applied { .. }));
    tokio::time::sleep(deep_sleep()).await;
    assert_eq!(service.status(), ServiceStatus::Ready);
}

// ---------------------------------------------------------------------------
// Test 5: restore/inactive states surface without mutating the document or the
// checkpoint, and accepting the restore snapshot recovers.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_and_inactive_are_surfaced_without_mutation() {
    let harness = Harness::start("restore-surface").await;
    let username = "remote-service-restore-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    let report = open_service(&service, username).await;
    let baseline = checkpoint_of(&store).expect("baseline checkpoint");

    // Rewrite the checkpoint with a foreign restore epoch so the next full
    // sync detects a restore requirement.
    let stale_epoch = [0x5a; ID_LEN];
    let tampered = SyncCheckpoint::new(
        baseline.origin().to_owned(),
        baseline.account_id(),
        baseline.vault_id(),
        baseline.key_version(),
        baseline.password_generation(),
        baseline.recovery_generation(),
        stale_epoch,
        baseline.applied_revision(),
        baseline.record_versions().clone(),
    )
    .expect("tampered checkpoint");
    let tampered_bytes = tampered.encode().expect("encode tampered checkpoint");
    store
        .store(tampered_bytes.as_slice())
        .expect("store tampered checkpoint");

    // A fresh service over the same store observes the restore requirement.
    let fresh = harness.service(store.clone());
    let error = open_service_error(&fresh, username).await;
    let requirement = error
        .restore_requirement()
        .cloned()
        .expect("restore requirement surfaced");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, stale_epoch);
    assert_eq!(requirement.observed_restore_epoch, report.restore_epoch);
    assert_eq!(requirement.observed_revision, report.revision);
    assert!(
        matches!(error, ServiceError::RestoreRequired(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        fresh.status(),
        ServiceStatus::RestoreRequired(requirement),
        "status mirrors the restore requirement"
    );
    assert!(!fresh.status().is_ready());
    assert!(!fresh.status().is_synced());
    assert!(fresh.with_document(|_| ()).is_none());
    assert!(matches!(
        fresh.sync_once().await,
        Err(ServiceError::RestoreRequired(_))
    ));
    assert_eq!(
        store.load().expect("checkpoint load"),
        Some(tampered_bytes.clone()),
        "a restore requirement must not rewrite the checkpoint"
    );

    // Accepting the snapshot recovers the document and rewrites the epoch.
    let accepted = fresh
        .accept_restore_snapshot()
        .await
        .expect("accept the restore snapshot");
    assert!(accepted.full_sync);
    assert_eq!(fresh.status(), ServiceStatus::Ready);
    assert_eq!(fresh.revision(), Some(report.revision));
    let recovered = checkpoint_of(&store).expect("recovered checkpoint");
    assert_eq!(recovered.restore_epoch(), report.restore_epoch);
    assert_eq!(recovered.applied_revision(), report.revision);

    // An inactive vault is surfaced through a full sync summary and neither
    // the document nor the checkpoint is touched.
    let summary = pnb_protocol::api::VaultSummary {
        vault_id,
        state: VaultState::Restoring,
        current_revision: report.revision,
        min_retained_revision: 0,
        restore_epoch: report.restore_epoch,
        key_version: report.key_version,
        password_generation: report.password_generation,
        recovery_generation: report.recovery_generation,
    };
    harness.state.respond(
        "GET",
        &format!("/v1/vault/{}", encode_id_hex(&vault_id)),
        200,
        serde_json::to_string(&summary).expect("serialize summary"),
    );
    let entries_before = fresh.with_document(|v| v.entry_count());
    // Ask for a snapshot through a delta page so the engine re-reads the vault
    // summary (the only place an inactive state is visible).
    harness.state.respond(
        "GET",
        &format!("/v1/vault/{}/records/delta", encode_id_hex(&vault_id)),
        200,
        serde_json::to_string(&DeltaResponse {
            restore_epoch: report.restore_epoch,
            records: Vec::new(),
            next_cursor: report.revision,
            latest_revision: report.revision,
            has_more: false,
            snapshot_required: true,
        })
        .expect("serialize delta"),
    );
    let error = fresh
        .sync_once()
        .await
        .expect_err("an inactive vault must surface");
    assert!(
        matches!(error, ServiceError::Inactive(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        fresh.status(),
        ServiceStatus::Inactive(VaultState::Restoring),
        "status mirrors the inactive vault state"
    );
    assert_eq!(
        fresh.with_document(|v| v.entry_count()),
        entries_before,
        "an inactive result must not clear the document"
    );
    let after = checkpoint_of(&store).expect("checkpoint still present");
    assert_eq!(after.restore_epoch(), report.restore_epoch);
    assert_eq!(after.applied_revision(), report.revision);

    // `Inactive` is terminal for the paginated paths: it clears only when the
    // server announces the vault is active again.
    assert!(matches!(
        fresh.sync_once().await,
        Err(ServiceError::Inactive(VaultState::Restoring))
    ));
    fresh
        .engine()
        .handle_notification(&VaultNotification::VaultStateChanged {
            vault_id,
            state: VaultState::Active,
            latest_revision: report.revision,
            restore_epoch: report.restore_epoch,
        })
        .await
        .expect("the active notification is accepted");
    assert_eq!(fresh.status(), ServiceStatus::Ready);
    assert_eq!(fresh.revision(), Some(report.revision));
}

async fn open_service_error(service: &RemoteVaultService, username: &str) -> ServiceError {
    service
        .open_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            DEVICE_ID,
            DEVICE_NAME,
        )
        .await
        .expect_err("open must fail")
}

// ---------------------------------------------------------------------------
// Test 6: Debug/Display never leak passwords, payloads, keys or tokens.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn debug_and_errors_are_redacted() {
    let harness = Harness::start("redaction").await;
    let username = "remote-service-redaction-user";
    create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;
    let token = service
        .session()
        .access_token()
        .expect("access token")
        .expose_secret()
        .to_owned();
    let mut draft = service
        .begin_create(entry_payload(
            unique_record_id(3),
            "redaction-title",
            "redaction-secret",
        ))
        .expect("begin create");
    draft.payload.api_key = Zeroizing::new("redaction-api-key".to_owned());

    let secrets = [
        std::str::from_utf8(PASSWORD).expect("master password is ascii"),
        "redaction-secret",
        "redaction-api-key",
        "api-key-marker",
        token.as_str(),
    ];
    let surfaces = [
        ("service", format!("{service:?}")),
        ("draft", format!("{draft:?}")),
        ("status", format!("{:?}", service.status())),
        (
            "document",
            format!("{:?}", service.with_document(|vault| format!("{vault:?}"))),
        ),
        ("session", format!("{:?}", service.session())),
        ("engine", format!("{:?}", service.engine())),
    ];
    for (label, text) in &surfaces {
        for secret in &secrets {
            assert!(
                !text.contains(secret),
                "{label} leaked {secret:?}: {text}"
            );
        }
    }
    assert!(format!("{draft:?}").contains("base_version"));
    assert!(format!("{service:?}").contains("RemoteVaultService"));

    // Safe errors keep their shape and carry no secrets.
    let mut invalid_manifest =
        ManifestPayload::new(vec![], vec![], SharedSettings::default()).expect("manifest shell");
    invalid_manifest.categories = vec![String::new()];
    let error = service
        .save_manifest(invalid_manifest)
        .await
        .expect_err("the invalid manifest is rejected before the network");
    let text = format!("{error} {error:?}");
    for secret in &secrets {
        assert!(!text.contains(secret), "error leaked {secret:?}: {text}");
    }
    assert!(matches!(
        error,
        ServiceError::Client(_) | ServiceError::Protocol(_)
    ));

    // A locked facade prints no secrets either, and every operation is safe.
    drop(draft);
    service.lock(LockReason::Manual);
    let locked = format!("{service:?}");
    for secret in &secrets {
        assert!(!locked.contains(secret), "locked facade leaked {secret:?}");
    }
    assert!(matches!(
        service.save_manifest(
            ManifestPayload::new(vec!["Work".to_owned()], vec![], SharedSettings::default())
                .expect("valid manifest")
        )
        .await,
        Err(ServiceError::SessionLocked)
    ));
    assert_eq!(service.status(), ServiceStatus::Locked);
    assert!(service.revision().is_none());
    assert!(service.with_document(|_| ()).is_none());
}

// ---------------------------------------------------------------------------
// Test 7: opening an already-unlocked facade fails before touching the loaded
// document, so a stray second "open" never destroys a live document.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn second_open_while_unlocked_preserves_document() {
    let harness = Harness::start("double-open").await;
    let username = "remote-service-double-open-user";
    create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;
    let revision = service.revision();
    let entries = service.with_document(|v| v.entry_count());
    assert_eq!(entries, Some(0));

    // Second open (both password and cached) must be rejected with no state
    // change: the document stays bound to the existing session generation.
    let password_error = open_service_error(&service, username).await;
    assert!(
        matches!(password_error, ServiceError::Client(ClientError::SessionState(_))),
        "unexpected error: {password_error:?}"
    );
    let cached_error = service.unlock_cached().await.expect_err("cached open while unlocked");
    assert!(
        matches!(cached_error, ServiceError::Client(ClientError::SessionState(_))),
        "unexpected error: {cached_error:?}"
    );
    assert_eq!(service.status(), ServiceStatus::Ready);
    assert_eq!(service.revision(), revision);
    assert_eq!(service.with_document(|v| v.entry_count()), entries);
    assert!(service.session().is_unlocked());

    // The facade is still fully usable afterwards.
    let mut draft = service
        .begin_create(entry_payload(unique_record_id(70), "after-double-open", "secret"))
        .expect("begin create after a rejected second open");
    assert!(matches!(
        service.save_draft(&mut draft).await,
        Ok(SaveOutcome::Applied { .. })
    ));
}

// ---------------------------------------------------------------------------
// Test 8: while the connection is recovering (Reconnecting) the document is a
// read-only view and every local edit is rejected without touching state.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reconnecting_pauses_edits_and_preserves_document() {
    let harness = Harness::start("reconnecting-readonly").await;
    let username = "remote-service-reconnecting-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;
    let record_id = unique_record_id(60);
    let mut draft = service
        .begin_create(entry_payload(record_id, "before-reconnect", "secret"))
        .expect("begin create");
    assert!(matches!(
        service.save_draft(&mut draft).await,
        Ok(SaveOutcome::Applied { .. })
    ));
    let revision = service.revision();
    let entries = service.with_document(|v| v.entry_count());
    assert_eq!(entries, Some(1));

    // A retryable 503 on the delta page drops the engine into Reconnecting.
    harness.state.respond(
        "GET",
        &format!("/v1/vault/{}/records/delta", encode_id_hex(&vault_id)),
        503,
        error_json("internal_error", "transient failure"),
    );
    assert!(service.sync_once().await.is_err());
    assert_eq!(service.status(), ServiceStatus::Reconnecting);
    assert!(!service.status().is_ready());
    assert!(service.status().is_synced());

    // Read access is preserved.
    assert_eq!(service.revision(), revision);
    assert_eq!(service.with_document(|v| v.entry_count()), entries);

    // Every edit entry point is refused, and none of them mutate the document.
    let edit_error = service
        .begin_create(entry_payload(unique_record_id(61), "blocked", "blocked"))
        .expect_err("begin_create must be paused while reconnecting");
    assert!(matches!(edit_error, ServiceError::State(_)), "unexpected error: {edit_error:?}");
    assert!(matches!(
        service.begin_update(record_id),
        Err(ServiceError::State(_))
    ));
    assert!(matches!(
        service.purge_record(record_id).await,
        Err(ServiceError::State(_))
    ));
    assert!(matches!(
        service
            .save_manifest(
                ManifestPayload::new(vec!["Work".to_owned()], vec![], SharedSettings::default())
                    .expect("valid manifest")
            )
            .await,
        Err(ServiceError::State(_))
    ));
    assert!(matches!(
        service.save_draft(&mut draft).await,
        Err(ServiceError::State(_))
    ));
    assert_eq!(service.status(), ServiceStatus::Reconnecting);
    assert_eq!(service.revision(), revision);
    assert_eq!(service.with_document(|v| v.entry_count()), entries);
}

// ---------------------------------------------------------------------------
// Test 9: a stale Manifest draft conflicts, the current Manifest payload is
// returned, the draft base is rebased and the retry applies.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn manifest_conflict_retry_via_draft_succeeds() {
    let harness = Harness::start("manifest-conflict").await;
    let username = "remote-service-manifest-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    // A second client advances the Manifest to version 2 with its own payload.
    let other_client = harness.client();
    let other = SessionManager::from_config(SessionConfig::new(other_client.clone(), None, false));
    other
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "remote-service-device-m2",
            "Remote Service Device M2",
        )
        .await
        .expect("second client login");
    let other_keys = other.copy_vault_keys().expect("second client vault keys");
    let other_payload = ManifestPayload::new(
        vec!["Other".to_owned()],
        vec!["OtherTag".to_owned()],
        SharedSettings::default(),
    )
    .expect("other manifest payload");
    let other_record = seal_manifest(
        &other_keys,
        &other_payload,
        2,
        random_array::<ID_LEN>().expect("manifest mutation"),
    )
    .expect("seal the competing manifest");
    let other_token = other.access_token().expect("second client token");
    let outcome = other_client
        .put_record(
            other_token.expose_secret(),
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 1,
                record: other_record,
            },
        )
        .await
        .expect("second client manifest write");
    assert!(matches!(outcome, WriteOutcome::Applied(_)));

    // The facade still bases its Manifest on version 1, so its write conflicts.
    let desired = ManifestPayload::new(
        vec!["Work".to_owned(), "Local".to_owned()],
        vec!["Tag".to_owned()],
        SharedSettings::default(),
    )
    .expect("desired manifest payload");
    let mut draft = service.begin_manifest(desired).expect("begin manifest");
    assert_eq!(draft.base_manifest_version, 1);
    let outcome = service
        .save_manifest_draft(&mut draft)
        .await
        .expect("manifest conflict outcome");
    let SaveOutcome::Conflict(report) = outcome else {
        panic!("a stale manifest draft must conflict");
    };
    assert_eq!(report.kind, ConflictKind::Manifest);
    assert_eq!(report.record_id, MANIFEST_RECORD_ID);
    assert_eq!(report.current_version, 2);
    match &report.current_payload {
        ConflictPayload::Manifest(payload) => {
            assert_eq!(payload.categories, vec!["Other".to_owned()]);
            assert_eq!(payload.tags, vec!["OtherTag".to_owned()]);
        }
        other => panic!("expected the current manifest payload, got {other:?}"),
    }
    assert_eq!(
        draft.base_manifest_version, 2,
        "the draft is rebased on the conflicting manifest version"
    );
    // The caller's payload is preserved (no server payload swallowed).
    assert_eq!(draft.payload.categories, vec!["Work".to_owned(), "Local".to_owned()]);

    // The rebased retry applies and the document reflects version 3.
    let outcome = service
        .save_manifest_draft(&mut draft)
        .await
        .expect("manifest retry outcome");
    let SaveOutcome::Applied { record_version, .. } = outcome else {
        panic!("the rebased manifest retry should apply");
    };
    assert_eq!(record_version, 3);
    assert_eq!(service.with_document(|v| v.manifest_version()), Some(Some(3)));
    assert_eq!(
        service.with_document(|v| v
            .manifest_payload()
            .map(|payload| payload.categories.clone())),
        Some(Some(vec!["Work".to_owned(), "Local".to_owned()])),
        "the retried write is the caller's merged manifest"
    );

    // A plain save_manifest rebuilt from the document's current version applies.
    let next = ManifestPayload::new(
        vec!["Work".to_owned(), "Local".to_owned(), "Third".to_owned()],
        vec!["Tag".to_owned()],
        SharedSettings::default(),
    )
    .expect("next manifest payload");
    let mut next_draft = service.begin_manifest(next).expect("begin next manifest");
    assert_eq!(next_draft.base_manifest_version, 3);
    assert!(matches!(
        service.save_manifest_draft(&mut next_draft).await,
        Ok(SaveOutcome::Applied { .. })
    ));
}

// ---------------------------------------------------------------------------
// Test 8: a retry after a retryable failure replays the identical idempotency
// key, but editing the draft in between forces a fresh key (never stale bytes
// under an old key).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn retry_replays_the_same_idempotency_key_until_the_draft_is_edited() {
    let harness = Harness::start("idempotent-retry").await;
    let username = "remote-service-idempotency-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(30);
    let path = record_path(vault_id, record_id);
    let mut draft = service
        .begin_create(entry_payload(record_id, "retry-title", "retry-secret"))
        .expect("begin create");

    // The first attempt hits an injected retryable 5xx and keeps its request.
    harness.state.respond(
        "PUT",
        &path,
        503,
        error_json("internal_error", "injected retryable failure"),
    );
    let error = service
        .save_draft(&mut draft)
        .await
        .expect_err("the injected 503 must surface as an error");
    assert!(error.is_retryable(), "the failure must be retryable: {error:?}");

    // Retrying the unchanged draft replays the very same idempotency key.
    let outcome = service.save_draft(&mut draft).await.expect("retry applies");
    assert!(matches!(outcome, SaveOutcome::Applied { .. }));
    let keys = harness.state.idempotency_keys("PUT", &path);
    assert_eq!(keys.len(), 2, "one failed attempt plus one retry: {keys:?}");
    assert!(keys[0].is_some(), "every write carries an idempotency key");
    assert_eq!(
        keys[0], keys[1],
        "an unchanged draft must replay the identical key"
    );

    // Editing between a failure and the retry must not reuse the old key: the
    // server would either reject the body change or, after its cache expires,
    // silently write the older bytes.
    let mut update = service.begin_update(record_id).expect("begin update");
    update.payload.notes = "first-edit".to_owned();
    harness.state.respond(
        "PUT",
        &path,
        503,
        error_json("internal_error", "injected retryable failure"),
    );
    service
        .save_draft(&mut update)
        .await
        .expect_err("the injected 503 must surface as an error");
    update.payload.notes = "second-edit".to_owned();
    let outcome = service.save_draft(&mut update).await.expect("retry applies");
    assert!(matches!(outcome, SaveOutcome::Applied { .. }));
    let keys = harness.state.idempotency_keys("PUT", &path);
    assert_eq!(keys.len(), 4);
    assert_ne!(
        keys[2], keys[3],
        "an edited draft must be resent under a fresh key"
    );
    assert_eq!(
        service.with_document(|v| v
            .entry(&record_id)
            .map(|entry| entry.payload().notes.clone())),
        Some(Some("second-edit".to_owned())),
        "the retried write is the edited payload"
    );

    // A base_version change alone (identical payload) must also drop the
    // cached request: replaying identical bytes under a new base is invalid.
    let mut rebased = service.begin_update(record_id).expect("begin update");
    harness.state.respond(
        "PUT",
        &path,
        503,
        error_json("internal_error", "injected retryable failure"),
    );
    service
        .save_draft(&mut rebased)
        .await
        .expect_err("the injected 503 must surface as an error");
    rebased.base_version += 1;
    assert!(matches!(
        service.save_draft(&mut rebased).await,
        Ok(SaveOutcome::Conflict(_))
    ));
    let keys = harness.state.idempotency_keys("PUT", &path);
    assert_eq!(keys.len(), 6);
    assert_ne!(
        keys[4], keys[5],
        "a base_version change must force a fresh key"
    );

    // The Manifest draft follows the same contract.
    let manifest_path = record_path(vault_id, MANIFEST_RECORD_ID);
    let mut manifest_draft = service
        .begin_manifest(
            ManifestPayload::new(vec!["Work".to_owned()], vec![], SharedSettings::default())
                .expect("manifest payload"),
        )
        .expect("begin manifest");
    harness.state.respond(
        "PUT",
        &manifest_path,
        503,
        error_json("internal_error", "injected retryable failure"),
    );
    service
        .save_manifest_draft(&mut manifest_draft)
        .await
        .expect_err("the injected 503 must surface as an error");
    manifest_draft.payload.categories = vec!["Work".to_owned(), "Later".to_owned()];
    assert!(matches!(
        service.save_manifest_draft(&mut manifest_draft).await,
        Ok(SaveOutcome::Applied { .. })
    ));
    let keys = harness.state.idempotency_keys("PUT", &manifest_path);
    assert_eq!(keys.len(), 2);
    assert_ne!(
        keys[0], keys[1],
        "the edited manifest must be resent under a fresh key"
    );

    // Changing base_manifest_version alone must also force a fresh key.
    let mut rebased_manifest = service
        .begin_manifest(
            ManifestPayload::new(
                vec!["Work".to_owned(), "Later".to_owned()],
                vec![],
                SharedSettings::default(),
            )
            .expect("manifest payload"),
        )
        .expect("begin manifest");
    harness.state.respond(
        "PUT",
        &manifest_path,
        503,
        error_json("internal_error", "injected retryable failure"),
    );
    service
        .save_manifest_draft(&mut rebased_manifest)
        .await
        .expect_err("the injected 503 must surface as an error");
    rebased_manifest.base_manifest_version += 1;
    assert!(matches!(
        service.save_manifest_draft(&mut rebased_manifest).await,
        Ok(SaveOutcome::Conflict(_))
    ));
    let keys = harness.state.idempotency_keys("PUT", &manifest_path);
    assert_eq!(keys.len(), 4);
    assert_ne!(
        keys[2], keys[3],
        "a base_manifest_version change must force a fresh key"
    );
}

// ---------------------------------------------------------------------------
// Test 9: a create draft is never rebased, and a purged record reports a
// terminal Purged conflict with a tombstone payload.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn purged_record_is_a_terminal_conflict_and_creates_are_not_rebased() {
    let harness = Harness::start("purged-conflict").await;
    let username = "remote-service-purged-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(40);
    let mut create = service
        .begin_create(entry_payload(record_id, "doomed", "secret"))
        .expect("begin create");
    assert!(matches!(
        service.save_draft(&mut create).await,
        Ok(SaveOutcome::Applied { .. })
    ));
    assert_eq!(
        service.with_document(|v| v.entry(&record_id).map(|entry| entry.record_version())),
        Some(Some(1))
    );

    // Another client purges the record: server state becomes version 2 +
    // permanent tombstone.
    let other_client = harness.client();
    let other = SessionManager::from_config(SessionConfig::new(other_client.clone(), None, false));
    other
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "remote-service-device-purge",
            "Remote Service Device Purge",
        )
        .await
        .expect("second client login");
    let other_keys = other.copy_vault_keys().expect("second client vault keys");
    let tombstone = seal_purge_tombstone(
        &other_keys,
        record_id,
        2,
        random_array::<ID_LEN>().expect("purge mutation"),
    )
    .expect("seal the competing purge");
    let other_token = other.access_token().expect("second client token");
    let outcome = other_client
        .put_record(
            other_token.expose_secret(),
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 1,
                record: tombstone,
            },
        )
        .await
        .expect("second client purge");
    assert!(matches!(outcome, WriteOutcome::Applied(_)));

    // The local draft still holds base_version 1; the server rejects it with
    // record_purged (checked before the version comparison).
    let mut update = service.begin_update(record_id).expect("begin update");
    update.payload.notes = "late-edit".to_owned();
    let outcome = service.save_draft(&mut update).await.expect("purged outcome");
    let SaveOutcome::Conflict(report) = outcome else {
        panic!("a write to a purged record must be a typed conflict");
    };
    assert_eq!(
        report.kind,
        ConflictKind::Purged,
        "record_purged must be its own terminal conflict class"
    );
    assert_eq!(report.record_id, record_id);
    assert_eq!(report.current_version, 2, "the tombstone version is reported");
    assert!(report.current_title.is_empty());
    assert!(
        matches!(report.current_payload, ConflictPayload::Tombstone),
        "a purged record must report a tombstone payload"
    );
    assert_eq!(
        update.base_version, 1,
        "a purged record is never rebased onto the tombstone version"
    );
    // The document keeps the stale entry until the caller resyncs.
    assert_eq!(service.with_document(|v| v.entry_count()), Some(1));

    // Purge conflicts carry the same typed tombstone payload.
    let outcome = service
        .purge_record(record_id)
        .await
        .expect("purge conflict outcome");
    let SaveOutcome::Conflict(report) = outcome else {
        panic!("a purged record cannot be purged again");
    };
    assert_eq!(report.kind, ConflictKind::Purged);
    assert!(matches!(report.current_payload, ConflictPayload::Tombstone));

    // A create draft for a record id that another client already purged must
    // never be rebased into an overwrite: it stays a terminal conflict.
    let mut recreate = service
        .begin_create(entry_payload(record_id, "resurrect", "resurrect"))
        .expect("begin recreate");
    assert!(recreate.is_create());
    assert_eq!(recreate.target_record_id(), record_id);
    let outcome = service
        .save_draft(&mut recreate)
        .await
        .expect("recreate conflict outcome");
    let SaveOutcome::Conflict(report) = outcome else {
        panic!("creating over a purged id must conflict");
    };
    assert_eq!(report.kind, ConflictKind::Purged);
    assert_eq!(
        recreate.base_version, 0,
        "a create draft must keep base_version 0 after a conflict"
    );

    // A version_conflict 409 whose read-back is a tombstone (a purge raced
    // between the rejected PUT and the conflict GET) must normalize to Purged
    // and must not rebase or offer a retry onto the tombstone version.
    let mut raced = service
        .begin_update(record_id)
        .expect("begin update from the still-stale document");
    assert_eq!(raced.base_version, 1);
    harness.state.respond(
        "PUT",
        &record_path(vault_id, record_id),
        409,
        conflict_json_naming("version_conflict", "purge raced", record_id, 2, 2),
    );
    let outcome = service
        .save_draft(&mut raced)
        .await
        .expect("the raced conflict must be a typed outcome");
    let SaveOutcome::Conflict(report) = outcome else {
        panic!("the injected version_conflict must surface as a conflict");
    };
    assert_eq!(
        report.kind,
        ConflictKind::Purged,
        "a tombstone read-back normalizes a version conflict to Purged"
    );
    assert!(matches!(report.current_payload, ConflictPayload::Tombstone));
    assert_eq!(
        raced.base_version, 1,
        "a tombstone read-back must not rebase the draft onto the tombstone"
    );
}

// ---------------------------------------------------------------------------
// Test 10: a conflict report is built from the record this operation wrote,
// never from a stray detail that names another record.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conflict_report_ignores_a_detail_about_another_record() {
    let harness = Harness::start("stray-conflict-detail").await;
    let username = "remote-service-stray-conflict-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(50);
    let mut create = service
        .begin_create(entry_payload(record_id, "target", "target-secret"))
        .expect("begin create");
    assert!(matches!(
        service.save_draft(&mut create).await,
        Ok(SaveOutcome::Applied { .. })
    ));

    // Inject a 409 whose only detail names an unrelated record. A naive client
    // would rebase this draft onto the stranger's version.
    let stranger = unique_record_id(51);
    harness.state.respond(
        "PUT",
        &record_path(vault_id, record_id),
        409,
        conflict_json_naming("version_conflict", "stray detail", stranger, 9_999, 9_999),
    );
    let mut update = service.begin_update(record_id).expect("begin update");
    update.payload.notes = "stray-detail-edit".to_owned();
    let outcome = service.save_draft(&mut update).await.expect("conflict outcome");
    let SaveOutcome::Conflict(report) = outcome else {
        panic!("the injected 409 must surface as a typed conflict");
    };
    assert_eq!(report.kind, ConflictKind::Version);
    assert_eq!(
        report.record_id, record_id,
        "the report must name the record this operation wrote"
    );
    assert_eq!(
        report.current_version, 1,
        "the version comes from reading that record, not from the stray detail"
    );
    assert_eq!(
        report.current_revision, 0,
        "a detail about another record must not be adopted"
    );
    assert_eq!(
        update.base_version, 1,
        "the draft is rebased on its own record's version"
    );
    let reads = harness
        .state
        .count("GET", &record_path(vault_id, record_id));
    assert_eq!(reads, 1, "exactly one read-back of the operated record");
    assert_eq!(
        harness.state.count("GET", &record_path(vault_id, stranger)),
        0,
        "the stranger's record is never read"
    );
    assert_eq!(
        service.with_document(|v| v.entry_count()),
        Some(1),
        "the in-memory document is untouched by the conflict"
    );
}

// ---------------------------------------------------------------------------
// Test 11: a committed write whose response is lost is replayed with the same
// idempotency key and does not allocate a second revision or self-conflict.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn committed_write_with_lost_response_replays_without_double_apply() {
    let harness = Harness::start("lost-response").await;
    let username = "remote-service-lost-response-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(60);
    let path = record_path(vault_id, record_id);
    let mut draft = service
        .begin_create(entry_payload(record_id, "lost-response-title", "lost-response-secret"))
        .expect("begin create");
    let before_revision = service.revision().expect("document revision");
    assert_eq!(
        service.with_document(|v| v.entry_count()),
        Some(0),
        "fresh vault starts empty"
    );

    // The server commits the write but the client sees a 503.
    harness.state.commit_then_fail(
        "PUT",
        &path,
        503,
        error_json("internal_error", "response lost after commit"),
    );
    let error = service
        .save_draft(&mut draft)
        .await
        .expect_err("the lost response must surface as retryable");
    assert!(error.is_retryable(), "{error:?}");
    assert!(!error.is_session_lost(), "{error:?}");
    assert_eq!(
        service.with_document(|v| v.entry_count()),
        Some(0),
        "the in-memory document is not updated by a failed response"
    );

    // Retrying the unchanged draft replays the identical key/body; the server
    // returns its cached 2xx result instead of applying or conflicting twice.
    let outcome = service.save_draft(&mut draft).await.expect("replay applies");
    let SaveOutcome::Applied {
        record_version,
        vault_revision,
    } = outcome
    else {
        panic!("the idempotent replay must be applied");
    };
    assert_eq!(record_version, 1);
    assert_eq!(
        vault_revision,
        before_revision + 1,
        "one logical write allocates exactly one revision"
    );
    assert_eq!(service.revision(), Some(before_revision + 1));
    assert_eq!(
        service.with_document(|v| v.entry_count()),
        Some(1),
        "the committed record is present after refresh"
    );
    let keys = harness.state.idempotency_keys("PUT", &path);
    assert_eq!(keys.len(), 2, "one lost attempt plus one replay");
    assert_eq!(
        keys[0], keys[1],
        "a replay after a lost response must reuse the identical key"
    );
}

// ---------------------------------------------------------------------------
// Test 12: a token refresh failure (even a 503) locks the session and must not
// be reported as a retryable client error.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refresh_failure_locks_session_and_is_not_retryable() {
    let harness = Harness::start("refresh-failure").await;
    let username = "remote-service-refresh-failure-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(70);
    let path = record_path(vault_id, record_id);
    let mut create = service
        .begin_create(entry_payload(record_id, "refresh-failure-title", "refresh-failure-secret"))
        .expect("begin create");
    assert!(matches!(
        service.save_draft(&mut create).await,
        Ok(SaveOutcome::Applied { .. })
    ));

    let mut update = service.begin_update(record_id).expect("begin update");
    update.payload.notes = "must-not-apply".to_owned();
    harness.state.respond(
        "PUT",
        &path,
        401,
        error_json("token_expired", "access token expired"),
    );
    harness.state.respond(
        "POST",
        "/v1/auth/refresh",
        503,
        error_json("internal_error", "refresh endpoint unavailable"),
    );
    let generation_before = service.session().generation();
    let error = service
        .save_draft(&mut update)
        .await
        .expect_err("a failed refresh must lock the session");
    assert!(
        matches!(error, ServiceError::SessionLocked),
        "refresh failure must surface as SessionLocked, not retryable 503: {error:?}"
    );
    assert!(!error.is_retryable(), "{error:?}");
    assert!(error.is_session_lost(), "{error:?}");
    assert_eq!(service.session().status(), SessionStatus::Locked);
    assert_eq!(
        service.session().last_lock_reason(),
        Some(LockReason::RefreshFailure)
    );
    assert_ne!(service.session().generation(), generation_before);
    assert_eq!(service.status(), ServiceStatus::Locked);
    assert!(service.revision().is_none());
    assert_eq!(
        harness.state.count("POST", "/v1/auth/refresh"),
        1,
        "the expired token triggers exactly one refresh attempt"
    );
    // The stale draft cannot be saved on the locked session either.
    let error = service
        .save_draft(&mut update)
        .await
        .expect_err("locked session rejects the stale draft");
    assert!(matches!(error, ServiceError::SessionLocked));
}

// ---------------------------------------------------------------------------
// Test 13: if the follow-up incremental refresh fails after a committed write,
// the write still reports Applied with the server revision as fallback and the
// engine enters Reconnecting (never a false Ready).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refresh_failure_after_committed_write_reports_fallback_and_reconnecting() {
    let harness = Harness::start("post-write-refresh-failure").await;
    let username = "remote-service-post-write-refresh-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(80);
    let delta_path = format!(
        "/v1/vault/{}/records/delta",
        encode_id_hex(&vault_id)
    );
    harness.state.respond(
        "GET",
        &delta_path,
        503,
        error_json("internal_error", "delta endpoint unavailable"),
    );
    let before_revision = service.revision().expect("document revision");
    let mut draft = service
        .begin_create(entry_payload(record_id, "post-write-title", "post-write-secret"))
        .expect("begin create");
    let outcome = service
        .save_draft(&mut draft)
        .await
        .expect("the committed write is still applied");
    let SaveOutcome::Applied {
        record_version,
        vault_revision,
    } = outcome
    else {
        panic!("the server applied the write before the refresh failed");
    };
    assert_eq!(record_version, 1);
    assert_eq!(
        vault_revision,
        before_revision + 1,
        "falls back to the server response revision when refresh failed"
    );
    assert_eq!(
        service.revision(),
        Some(before_revision),
        "the in-memory document still reflects the pre-refresh cursor"
    );
    assert_eq!(service.status(), ServiceStatus::Reconnecting);
    assert!(!service.status().is_ready());

    // A later sync catches the document up to the committed write.
    let report = service.sync_once().await.expect("later sync succeeds");
    assert_eq!(report.applied_revision, before_revision + 1);
    assert_eq!(service.status(), ServiceStatus::Ready);
    assert_eq!(service.revision(), Some(before_revision + 1));
    assert_eq!(service.with_document(|v| v.entry_count()), Some(1));
}

// ---------------------------------------------------------------------------
// Test 14: ConflictReport Debug redacts the current entry title.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conflict_report_debug_redacts_entry_title() {
    let harness = Harness::start("conflict-debug-redaction").await;
    let username = "remote-service-conflict-redaction-user";
    let vault_id = create_vault(&harness.client(), username).await;
    let store = Arc::new(MemorySyncStateStore::new());
    let service = harness.service(store.clone());
    open_service(&service, username).await;

    let record_id = unique_record_id(90);
    let path = record_path(vault_id, record_id);
    let mut create = service
        .begin_create(entry_payload(record_id, "secret-report-title", "secret-report-password"))
        .expect("begin create");
    assert!(matches!(
        service.save_draft(&mut create).await,
        Ok(SaveOutcome::Applied { .. })
    ));
    harness.state.respond(
        "PUT",
        &path,
        409,
        conflict_json_naming("version_conflict", "conflict", record_id, 1, 1),
    );
    let mut update = service.begin_update(record_id).expect("begin update");
    update.payload.notes = "conflicting-edit".to_owned();
    let SaveOutcome::Conflict(report) = service
        .save_draft(&mut update)
        .await
        .expect("typed conflict")
    else {
        panic!("the injected 409 must be a typed conflict");
    };
    assert_eq!(report.current_title, "secret-report-title");
    let rendered = format!("{report:?}");
    assert!(
        !rendered.contains("secret-report-title"),
        "ConflictReport Debug must redact the entry title: {rendered}"
    );
    assert!(
        !rendered.contains("secret-report-password"),
        "ConflictReport Debug must not leak password: {rendered}"
    );
    assert!(rendered.contains("<redacted>"), "{rendered}");
}
