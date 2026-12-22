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
    BatchChangeInput, ClientError, ConflictKind, DecodedRecord, EntryPayload, ManifestPayload,
    Method, MutationResult, PreparedMutation, RemoteClient, RequestOptions, RetryConfig,
    SharedSettings, TransportConfig, VaultKeys, WriteOutcome, begin_setup, codes,
    login_and_unlock, open_record, read_current_record, seal_entry,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, SlotType};
use pnb_protocol::{
    ID_LEN, KEY_LEN, MAX_RECORD_PLAINTEXT_BYTES, SCHEMA_VERSION, random_array,
};
use pnb_server::backend::MemoryBackend;
use pnb_server::http::router_with_backend;
use pnb_server::{ServerCore, ServerLogger};
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"sync-data-master-password";
const RECOVERY: &[u8] = b"sync-data-recovery-code-for-tests";
const SECRET_TOKEN: &str = "secret-access-token-must-not-leak";

fn fast_config(max_attempts: u32) -> TransportConfig {
    TransportConfig {
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(10),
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

fn client_for(server: &TestServer, config: TransportConfig) -> RemoteClient {
    RemoteClient::from_url(&format!("http://{}", server.addr), config)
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
            "pnb-sync-data-{name}-{}-{nanos}-{counter}",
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
    body: Vec<u8>,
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

#[derive(Clone, Debug)]
struct Failure {
    method: String,
    path: String,
    status: u16,
    body: String,
    after_forward: bool,
}

#[derive(Clone, Default)]
struct Hooks {
    inner: Arc<HooksInner>,
}

#[derive(Default)]
struct HooksInner {
    requests: Mutex<Vec<RecordedRequest>>,
    failures: Mutex<VecDeque<Failure>>,
}

impl Hooks {
    fn new() -> Self {
        Self::default()
    }

    fn record(&self, request: RecordedRequest) {
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(request);
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn requests_since(&self, start: usize) -> Vec<RecordedRequest> {
        let requests = self.requests();
        requests.into_iter().skip(start).collect()
    }

    fn fail_once(&self, method: &str, path: &str, status: u16, body: &str) {
        self.inner
            .failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_back(Failure {
                method: method.to_owned(),
                path: path.to_owned(),
                status,
                body: body.to_owned(),
                after_forward: false,
            });
    }

    fn fail_after_forward_once(&self, method: &str, path: &str, status: u16, body: &str) {
        self.inner
            .failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_back(Failure {
                method: method.to_owned(),
                path: path.to_owned(),
                status,
                body: body.to_owned(),
                after_forward: true,
            });
    }

    fn next_failure(&self, method: &str, path: &str) -> Option<Failure> {
        let mut failures = self
            .inner
            .failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = failures
            .iter()
            .position(|failure| failure.method == method && failure.path == path)?;
        failures.remove(index)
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

async fn hooks_middleware(
    State(hooks): State<Hooks>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, 32 * 1024 * 1024)
        .await
        .unwrap_or_default();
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
    hooks.record(RecordedRequest {
        method: method.clone(),
        path: path.clone(),
        query,
        headers,
        body: bytes.to_vec(),
    });
    let request = Request::from_parts(parts, Body::from(bytes));
    if let Some(failure) = hooks.next_failure(&method, &path) {
        if failure.after_forward {
            let _ = next.run(request).await;
        }
        return failure_response(failure.status, &failure.body);
    }
    next.run(request).await
}

async fn start_server(name: &str) -> (TestServer, TempDir, Hooks) {
    let log_dir = TempDir::new(name);
    let logger = ServerLogger::new(log_dir.path()).expect("server logger");
    let core = ServerCore::with_logger(logger).expect("server core");
    let backend = Arc::new(MemoryBackend::new(core));
    let hooks = Hooks::new();
    let router = router_with_backend(backend).layer(middleware::from_fn_with_state(
        hooks.clone(),
        hooks_middleware,
    ));
    let server = TestServer::start(router).await;
    (server, log_dir, hooks)
}

fn error_json(code: &str, message: &str) -> String {
    serde_json::to_string(&ErrorResponse::new(code, message)).expect("serialize error response")
}

fn put_path(vault_id: [u8; ID_LEN], record_id: [u8; ID_LEN]) -> String {
    format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault_id),
        encode_id_hex(&record_id)
    )
}

fn batch_path(vault_id: [u8; ID_LEN]) -> String {
    format!("/v1/vault/{}/batches", encode_id_hex(&vault_id))
}

fn snapshot_path(vault_id: [u8; ID_LEN]) -> String {
    format!(
        "/v1/vault/{}/records/snapshot",
        encode_id_hex(&vault_id)
    )
}

fn delta_path(vault_id: [u8; ID_LEN]) -> String {
    format!("/v1/vault/{}/records/delta", encode_id_hex(&vault_id))
}

fn entry_payload(id: [u8; ID_LEN], title: &str, password: &str) -> EntryPayload {
    EntryPayload {
        schema_version: SCHEMA_VERSION,
        record_kind: RecordKind::Entry,
        id: encode_id_hex(&id),
        title: title.to_owned(),
        username: "user@example.test".to_owned(),
        password: Zeroizing::new(password.to_owned()),
        url: "https://example.test".to_owned(),
        api_key: Zeroizing::new("api-key-marker-for-tests".to_owned()),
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

async fn setup_vault(
    client: &RemoteClient,
    username: &str,
) -> (String, VaultKeys, [u8; ID_LEN]) {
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
    assert_eq!(completed.vault().current_revision, 1);
    let unlocked = login_and_unlock(
        client,
        username,
        SlotType::Master,
        PASSWORD,
        "sync-data-device",
        "Sync Data Device",
    )
    .await
    .expect("login and unlock");
    let (session, keys) = unlocked.into_parts();
    let token = session.access_token().to_owned();
    assert_eq!(keys.vault_id(), vault_id);
    (token, keys, vault_id)
}

fn offline_keys(vault_id: [u8; ID_LEN]) -> VaultKeys {
    let export = [0x51; 64];
    let dek = [0x42; KEY_LEN];
    let summary = VaultSummary {
        vault_id,
        state: VaultState::Active,
        current_revision: 1,
        min_retained_revision: 0,
        restore_epoch: [8; ID_LEN],
        key_version: 1,
        password_generation: 1,
        recovery_generation: 1,
    };
    let slots = KeySlotsResponse {
        vault_id,
        key_version: 1,
        slots: vec![
            KeySlot::seal_dek(&export, vault_id, SlotType::Master, 1, 1, 1, &dek)
                .expect("master slot"),
            KeySlot::seal_dek(&[0x52; 64], vault_id, SlotType::Recovery, 1, 1, 1, &dek)
                .expect("recovery slot"),
        ],
    };
    VaultKeys::unlock(&summary, &slots, SlotType::Master, &export).expect("offline vault keys")
}

fn sealed_record(
    vault_id: [u8; ID_LEN],
    record_id: [u8; ID_LEN],
    kind: RecordKind,
    operation: Operation,
    mutation_id: [u8; ID_LEN],
    record_version: u64,
    plaintext: &[u8],
) -> EncryptedRecord {
    EncryptedRecord::seal(
        &[0x55; KEY_LEN],
        RecordMeta {
            vault_id,
            record_id,
            record_kind: kind,
            operation,
            mutation_id,
            key_version: 1,
            record_version,
        },
        plaintext,
    )
    .expect("seal test record")
}

fn unique_record_id(index: u64) -> [u8; ID_LEN] {
    let mut id = [0u8; ID_LEN];
    id[..8].copy_from_slice(&(index + 1).to_be_bytes());
    id
}

fn assert_local_error(error: &ClientError, token: &str) {
    assert!(
        matches!(
            error,
            ClientError::InvalidInput(_) | ClientError::Protocol(_)
        ),
        "expected local validation error, got {error:?}"
    );
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(token));
    assert!(!rendered.contains("secret-password"));
    assert!(!rendered.contains("ciphertext"));
}

const RECORD_RESPONSE_MISMATCH: &str = "record response does not match request";
const WRITE_RESPONSE_MISMATCH: &str = "write response does not match request";

fn assert_invalid_response(error: &ClientError, expected_reason: &str, forbidden: &[&str]) {
    match error {
        ClientError::InvalidResponse(reason) => {
            assert_eq!(*reason, expected_reason, "unexpected InvalidResponse reason");
        }
        other => panic!("expected InvalidResponse, got {other:?}"),
    }
    let rendered = format!("{error} {error:?}");
    for value in forbidden {
        assert!(
            !rendered.contains(value),
            "error rendered leaked forbidden value"
        );
    }
}

fn assert_single_request(requests: &[RecordedRequest], method: &str, path: &str) {
    assert_eq!(requests.len(), 1, "expected exactly one request");
    assert_eq!(requests[0].method, method);
    assert_eq!(requests[0].path, path);
}

fn applied_single(outcome: WriteOutcome<MutationResult>) -> PutRecordResponse {
    match outcome {
        WriteOutcome::Applied(MutationResult::Single(response)) => response,
        other => panic!("expected applied single response, got {other:?}"),
    }
}

#[tokio::test]
async fn snapshot_and_delta_use_typed_queries_without_leaking_tokens() {
    let (server, _log_dir, hooks) = start_server("snapshot-delta").await;
    let client = client_for(&server, fast_config(3));
    let username = "SyncQueryUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;
    let expected_auth = format!("Bearer {token}");

    let record_id = [0x11; ID_LEN];
    let payload = entry_payload(record_id, "Alpha", "secret-password-alpha");
    let prepared = PreparedMutation::prepare_entry(&keys, &payload, 0, 1).expect("prepare entry");
    let response = applied_single(prepared.submit(&client, &token).await.expect("submit"));
    assert_eq!(response.record_version, 1);

    let summary = client
        .get_vault(&token, vault_id)
        .await
        .expect("vault summary");
    assert_eq!(summary.current_revision, 2);
    assert_eq!(summary.state, VaultState::Active);

    let before = hooks.requests().len();
    let snapshot = client
        .snapshot(&token, vault_id, summary.current_revision, None, 500)
        .await
        .expect("snapshot");
    assert_eq!(snapshot.snapshot_revision, 2);
    assert_eq!(snapshot.restore_epoch, summary.restore_epoch);
    assert_eq!(
        snapshot.min_retained_revision,
        summary.min_retained_revision
    );
    assert_eq!(snapshot.records.len(), 2);
    assert!(!snapshot.has_more);
    assert_eq!(snapshot.next_after_record_id, None);
    let mut saw_entry = false;
    let mut saw_manifest = false;
    for record in &snapshot.records {
        match open_record(&keys, record).expect("open snapshot record") {
            DecodedRecord::Entry(payload) => {
                saw_entry = true;
                assert_eq!(payload.id, encode_id_hex(&record_id));
                assert_eq!(payload.title, "Alpha");
                assert_eq!(payload.password.as_str(), "secret-password-alpha");
            }
            DecodedRecord::Manifest(_) => saw_manifest = true,
            DecodedRecord::PurgeTombstone(_) => panic!("unexpected tombstone"),
        }
    }
    assert!(saw_entry && saw_manifest);

    let snapshot_requests = hooks.requests_since(before);
    assert_eq!(snapshot_requests.len(), 1);
    let request = &snapshot_requests[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, snapshot_path(vault_id));
    assert_eq!(
        request.query.as_deref(),
        Some("snapshot_revision=2&limit=500")
    );
    assert_eq!(request.header_values("authorization"), vec![expected_auth.as_str()]);
    assert!(request.header("content-type").is_none());
    assert!(request.body.is_empty());
    assert!(!request.path.contains(&token));
    assert!(!request.query.as_deref().unwrap_or("").contains(&token));

    let after = snapshot.records[0].record_id;
    let before = hooks.requests().len();
    let page = client
        .snapshot(&token, vault_id, 2, Some(after), 1)
        .await
        .expect("snapshot page");
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].record_id, record_id);
    assert!(!page.has_more);
    let page_requests = hooks.requests_since(before);
    assert_eq!(page_requests.len(), 1);
    assert_eq!(page_requests[0].method, "GET");
    assert_eq!(page_requests[0].path, snapshot_path(vault_id));
    let expected_query = format!(
        "snapshot_revision=2&after_record_id={}&limit=1",
        encode_id_hex(&after)
    );
    assert_eq!(page_requests[0].query.as_deref(), Some(expected_query.as_str()));

    let count = hooks.requests().len();
    let error = client
        .snapshot(&token, vault_id, 2, None, 0)
        .await
        .expect_err("limit zero must fail locally");
    assert!(matches!(error, ClientError::InvalidInput(_)));
    assert_eq!(hooks.requests().len(), count);
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(&token));

    let count = hooks.requests().len();
    let raw_query_path = format!(
        "{}?snapshot_revision=2&limit=1",
        snapshot_path(vault_id)
    );
    let error = client
        .transport()
        .send_no_body::<serde_json::Value>(
            Method::GET,
            &raw_query_path,
            RequestOptions::new().bearer(&token),
        )
        .await
        .expect_err("generic transport path must still reject queries");
    assert!(matches!(error, ClientError::InvalidInput(_)));
    assert_eq!(hooks.requests().len(), count);

    let snapshot_route = snapshot_path(vault_id);
    hooks.fail_once(
        "GET",
        &snapshot_route,
        503,
        &error_json("internal_error", "try later"),
    );
    let before = hooks.requests().len();
    let retried = client
        .snapshot(&token, vault_id, 2, None, 7)
        .await
        .expect("safe GET retry");
    assert_eq!(retried.snapshot_revision, 2);
    let retry_requests = hooks.requests_since(before);
    assert_eq!(retry_requests.len(), 2);
    for request in &retry_requests {
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, snapshot_route);
        assert_eq!(
            request.query.as_deref(),
            Some("snapshot_revision=2&limit=7")
        );
        assert_eq!(request.header_values("authorization"), vec![expected_auth.as_str()]);
    }

    let before = hooks.requests().len();
    let capped = client
        .snapshot(&token, vault_id, 2, None, u32::MAX)
        .await
        .expect("high positive limit is server-capped");
    assert_eq!(capped.records.len(), 2);
    let capped_requests = hooks.requests_since(before);
    assert_eq!(capped_requests.len(), 1);
    assert_eq!(
        capped_requests[0].query.as_deref(),
        Some("snapshot_revision=2&limit=4294967295")
    );

    let before = hooks.requests().len();
    let delta = client
        .delta(&token, vault_id, 1, 12)
        .await
        .expect("delta");
    assert_eq!(delta.restore_epoch, summary.restore_epoch);
    assert_eq!(delta.next_cursor, 2);
    assert_eq!(delta.latest_revision, 2);
    assert!(!delta.has_more);
    assert!(!delta.snapshot_required);
    assert_eq!(delta.records.len(), 1);
    assert_eq!(delta.records[0].change_revision, 2);
    assert_eq!(delta.records[0].record.record_id, record_id);
    match open_record(&keys, &delta.records[0].record).expect("open delta record") {
        DecodedRecord::Entry(payload) => assert_eq!(payload.title, "Alpha"),
        other => panic!("expected entry delta, got {other:?}"),
    }
    let delta_requests = hooks.requests_since(before);
    assert_eq!(delta_requests.len(), 1);
    let request = &delta_requests[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, delta_path(vault_id));
    assert_eq!(request.query.as_deref(), Some("since=1&limit=12"));
    assert_eq!(request.header_values("authorization"), vec![expected_auth.as_str()]);
    assert!(request.header("content-type").is_none());
    assert!(request.body.is_empty());

    let count = hooks.requests().len();
    let error = client
        .delta(&token, vault_id, 1, 0)
        .await
        .expect_err("delta limit zero must fail locally");
    assert!(matches!(error, ClientError::InvalidInput(_)));
    assert_eq!(hooks.requests().len(), count);

    for request in hooks.requests() {
        assert!(!request.path.contains(&token));
        assert!(!request.query.as_deref().unwrap_or("").contains(&token));
        assert!(!request.path.contains("secret-password"));
        assert!(!request.query.as_deref().unwrap_or("").contains("secret-password"));
    }
}

#[tokio::test]
async fn single_write_retries_and_repeated_submit_reuse_exact_bytes_and_key() {
    let (server, _log_dir, hooks) = start_server("single-write").await;
    let client = client_for(&server, fast_config(3));
    let username = "SyncSingleWriteUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_id = [0x21; ID_LEN];
    let payload = entry_payload(record_id, "Single A", "secret-password-single-a");
    let prepared = PreparedMutation::prepare_entry(&keys, &payload, 0, 1).expect("prepare");
    let mutation_id = prepared.mutation_id();
    let idempotency_key = prepared.idempotency_key().to_owned();
    let encoded_len = prepared.encoded_len();
    assert_eq!(idempotency_key, encode_id_hex(&mutation_id));
    let path = put_path(vault_id, record_id);
    hooks.fail_after_forward_once(
        "PUT",
        &path,
        503,
        &error_json("internal_error", "lost response"),
    );
    let before = hooks.requests().len();
    let response = applied_single(prepared.submit(&client, &token).await.expect("submit"));
    assert_eq!(response.mutation_id, mutation_id);
    assert_eq!(response.record_id, record_id);
    assert_eq!(response.record_version, 1);
    assert_eq!(response.vault_revision, 2);
    let requests = hooks.requests_since(before);
    assert_eq!(requests.len(), 2);
    let first_body = requests[0].body.clone();
    for request in &requests {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.path, path);
        assert_eq!(request.query, None);
        assert_eq!(
            request.header_values("idempotency-key"),
            vec![idempotency_key.as_str()]
        );
        assert_eq!(request.header_values("authorization").len(), 1);
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.header("accept"), Some("application/json"));
        assert_eq!(request.body, first_body);
        assert_eq!(request.body.len(), encoded_len);
        assert!(!request.path.contains(&token));
        assert!(!request.query.as_deref().unwrap_or("").contains(&token));
    }
    let parsed: PutRecordRequest =
        serde_json::from_slice(&first_body).expect("parse put request body");
    assert_eq!(parsed.record.mutation_id, mutation_id);
    assert_eq!(parsed.record.record_id, record_id);
    assert_eq!(parsed.record.vault_id, vault_id);
    assert_eq!(parsed.base_version, 0);
    assert_eq!(parsed.base_manifest_version, 1);
    assert_eq!(
        serde_json::to_vec(&parsed).expect("reserialize put request"),
        first_body
    );
    let summary = client
        .get_vault(&token, vault_id)
        .await
        .expect("vault summary");
    assert_eq!(summary.current_revision, 2);
    let (record, decoded) = read_current_record(&client, &token, &keys, record_id)
        .await
        .expect("read current record");
    assert_eq!(record.record_version, 1);
    assert_eq!(record.mutation_id, mutation_id);
    match decoded {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "Single A");
            assert_eq!(entry.password.as_str(), "secret-password-single-a");
        }
        other => panic!("expected entry, got {other:?}"),
    }

    let record_id_b = [0x22; ID_LEN];
    let payload_b = entry_payload(record_id_b, "Single B", "secret-password-single-b");
    let prepared_b = PreparedMutation::prepare_entry(&keys, &payload_b, 0, 1)
        .expect("prepare second entry");
    let mutation_b = prepared_b.mutation_id();
    let key_b = prepared_b.idempotency_key().to_owned();
    let len_b = prepared_b.encoded_len();
    let path_b = put_path(vault_id, record_id_b);
    for _ in 0..3 {
        hooks.fail_once(
            "PUT",
            &path_b,
            503,
            &error_json("internal_error", "retry later"),
        );
    }
    let before = hooks.requests().len();
    let error = prepared_b
        .submit(&client, &token)
        .await
        .expect_err("retry attempts exhausted");
    assert!(matches!(&error, ClientError::Api(api) if api.status == 503));
    let failed_requests = hooks.requests_since(before);
    assert_eq!(failed_requests.len(), 3);
    let missing = client
        .get_record(&token, vault_id, record_id_b)
        .await
        .expect_err("record is not committed yet");
    assert_eq!(missing.api().expect("api error").status, 404);

    let before = hooks.requests().len();
    let response = applied_single(prepared_b.submit(&client, &token).await.expect("resubmit"));
    assert_eq!(response.mutation_id, mutation_b);
    assert_eq!(response.record_version, 1);
    assert_eq!(response.vault_revision, 3);
    let repeated_requests = hooks.requests_since(before);
    assert_eq!(repeated_requests.len(), 1);
    let all_requests: Vec<_> = failed_requests
        .iter()
        .chain(repeated_requests.iter())
        .collect();
    assert_eq!(all_requests.len(), 4);
    let first_body = failed_requests[0].body.clone();
    assert_eq!(first_body.len(), len_b);
    for request in all_requests {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.path, path_b);
        assert_eq!(request.body, first_body);
        assert_eq!(
            request.header_values("idempotency-key"),
            vec![key_b.as_str()]
        );
    }
    let summary = client
        .get_vault(&token, vault_id)
        .await
        .expect("vault summary");
    assert_eq!(summary.current_revision, 3);
    let rendered = format!("{prepared_b:?}");
    assert!(!rendered.contains("secret-password-single-b"));
    assert!(!rendered.contains(&token));

    let record_id_c = [0x23; ID_LEN];
    let payload_c = entry_payload(record_id_c, "Single C", "secret-password-single-c");
    let mutation_c = [0x78; ID_LEN];
    let sealed_c = seal_entry(&keys, &payload_c, 1, mutation_c).expect("seal C");
    let request_c = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: sealed_c,
    };
    let expected_body_c = serde_json::to_vec(&request_c).expect("serialize C body");
    let key_c = encode_id_hex(&mutation_c);
    let path_c = put_path(vault_id, record_id_c);
    hooks.fail_after_forward_once(
        "PUT",
        &path_c,
        503,
        &error_json("internal_error", "lost direct response"),
    );
    let before = hooks.requests().len();
    let outcome = client
        .put_record(&token, vault_id, &request_c)
        .await
        .expect("direct put retry");
    let WriteOutcome::Applied(response) = outcome else {
        panic!("expected applied direct put");
    };
    assert_eq!(response.mutation_id, mutation_c);
    assert_eq!(response.record_version, 1);
    assert_eq!(response.vault_revision, 4);
    let direct_requests = hooks.requests_since(before);
    assert_eq!(direct_requests.len(), 2);
    for request in &direct_requests {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.path, path_c);
        assert_eq!(request.body, expected_body_c);
        assert_eq!(request.header_values("idempotency-key"), vec![key_c.as_str()]);
    }
}

#[tokio::test]
async fn batch_write_retries_and_repeated_submit_reuse_exact_bytes_and_key() {
    let (server, _log_dir, hooks) = start_server("batch-write").await;
    let client = client_for(&server, fast_config(3));
    let username = "SyncBatchWriteUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_a = [0x31; ID_LEN];
    let record_b = [0x32; ID_LEN];
    let changes = vec![
        BatchChangeInput::Entry {
            payload: entry_payload(record_a, "Batch A", "secret-password-batch-a"),
            base_version: 0,
        },
        BatchChangeInput::Entry {
            payload: entry_payload(record_b, "Batch B", "secret-password-batch-b"),
            base_version: 0,
        },
    ];
    let prepared = PreparedMutation::prepare_batch(&keys, 1, changes).expect("prepare batch");
    let mutation_id = prepared.mutation_id();
    let idempotency_key = prepared.idempotency_key().to_owned();
    let encoded_len = prepared.encoded_len();
    let path = batch_path(vault_id);

    hooks.fail_after_forward_once(
        "POST",
        &path,
        503,
        &error_json("internal_error", "lost response"),
    );
    hooks.fail_once(
        "POST",
        &path,
        503,
        &error_json("internal_error", "retry later"),
    );
    hooks.fail_once(
        "POST",
        &path,
        503,
        &error_json("internal_error", "retry later"),
    );
    let before = hooks.requests().len();
    let error = prepared
        .submit(&client, &token)
        .await
        .expect_err("attempts exhausted after ambiguous failure");
    assert!(matches!(&error, ClientError::Api(api) if api.status == 503));
    let failed_requests = hooks.requests_since(before);
    assert_eq!(failed_requests.len(), 3);

    let (record_a_current, _) = read_current_record(&client, &token, &keys, record_a)
        .await
        .expect("first attempt committed batch");
    assert_eq!(record_a_current.record_version, 1);
    assert_eq!(record_a_current.mutation_id, mutation_id);
    let summary = client
        .get_vault(&token, vault_id)
        .await
        .expect("vault summary");
    assert_eq!(summary.current_revision, 2);

    let before = hooks.requests().len();
    let outcome = prepared
        .submit(&client, &token)
        .await
        .expect("resubmit batch");
    let WriteOutcome::Applied(MutationResult::Batch(response)) = outcome else {
        panic!("expected applied batch response");
    };
    assert_eq!(response.mutation_id, mutation_id);
    assert_eq!(response.vault_revision, 2);
    assert_eq!(response.results.len(), 2);
    assert_eq!(response.results[0].record_id, record_a);
    assert_eq!(response.results[0].record_version, 1);
    assert_eq!(response.results[1].record_id, record_b);
    assert_eq!(response.results[1].record_version, 1);
    let success_requests = hooks.requests_since(before);
    assert_eq!(success_requests.len(), 1);

    let first_body = failed_requests[0].body.clone();
    assert_eq!(first_body.len(), encoded_len);
    for request in failed_requests.iter().chain(success_requests.iter()) {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, path);
        assert_eq!(request.query, None);
        assert_eq!(request.body, first_body);
        assert_eq!(
            request.header_values("idempotency-key"),
            vec![idempotency_key.as_str()]
        );
        assert_eq!(request.header_values("authorization").len(), 1);
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert!(!request.path.contains(&token));
        assert!(!request.query.as_deref().unwrap_or("").contains(&token));
    }
    let parsed: BatchWriteRequest =
        serde_json::from_slice(&first_body).expect("parse batch request body");
    assert_eq!(parsed.mutation_id, mutation_id);
    assert_eq!(parsed.base_manifest_version, 1);
    assert_eq!(parsed.changes.len(), 2);
    for change in &parsed.changes {
        assert_eq!(change.record_id, change.record.record_id);
        assert_eq!(change.record.vault_id, vault_id);
        assert_eq!(change.record.mutation_id, mutation_id);
        assert_eq!(change.base_version, 0);
        assert_eq!(change.record.record_version, 1);
    }
    assert_eq!(
        serde_json::to_vec(&parsed).expect("reserialize batch request"),
        first_body
    );
    let summary = client
        .get_vault(&token, vault_id)
        .await
        .expect("vault summary");
    assert_eq!(summary.current_revision, 2);
    for (record_id, expected_title) in [(record_a, "Batch A"), (record_b, "Batch B")] {
        let (_, decoded) = read_current_record(&client, &token, &keys, record_id)
            .await
            .expect("read batch record");
        match decoded {
            DecodedRecord::Entry(entry) => assert_eq!(entry.title, expected_title),
            other => panic!("expected entry, got {other:?}"),
        }
    }

    let record_c = [0x33; ID_LEN];
    let payload_c = entry_payload(record_c, "Batch C", "secret-password-batch-c");
    let mutation_c = [0x79; ID_LEN];
    let sealed_c = seal_entry(&keys, &payload_c, 1, mutation_c).expect("seal batch C");
    let request_c = BatchWriteRequest {
        mutation_id: mutation_c,
        base_manifest_version: 1,
        changes: vec![BatchChange {
            record_id: record_c,
            base_version: 0,
            record: sealed_c,
        }],
    };
    let expected_body_c = serde_json::to_vec(&request_c).expect("serialize batch C body");
    let key_c = encode_id_hex(&mutation_c);
    hooks.fail_after_forward_once(
        "POST",
        &path,
        503,
        &error_json("internal_error", "lost direct batch response"),
    );
    let before = hooks.requests().len();
    let outcome = client
        .write_batch(&token, vault_id, &request_c)
        .await
        .expect("direct batch retry");
    let WriteOutcome::Applied(response) = outcome else {
        panic!("expected applied direct batch");
    };
    assert_eq!(response.mutation_id, mutation_c);
    assert_eq!(response.vault_revision, 3);
    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].record_id, record_c);
    assert_eq!(response.results[0].record_version, 1);
    let direct_requests = hooks.requests_since(before);
    assert_eq!(direct_requests.len(), 2);
    for request in &direct_requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, path);
        assert_eq!(request.body, expected_body_c);
        assert_eq!(request.header_values("idempotency-key"), vec![key_c.as_str()]);
    }
}

#[tokio::test]
async fn write_conflicts_are_typed_not_retried_and_recover_after_reread() {
    let (server, _log_dir, hooks) = start_server("conflicts").await;
    let client = client_for(&server, fast_config(3));
    let username = "SyncConflictUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_id = [0x41; ID_LEN];
    let original_payload = entry_payload(
        record_id,
        "Original",
        "secret-password-original",
    );
    let original = PreparedMutation::prepare_entry(&keys, &original_payload, 0, 1)
        .expect("prepare original");
    let original_mutation = original.mutation_id();
    let response = applied_single(original.submit(&client, &token).await.expect("create"));
    assert_eq!(response.record_version, 1);
    assert_eq!(response.vault_revision, 2);

    let stale_payload = entry_payload(record_id, "StaleEdit", "secret-password-stale");
    let stale = PreparedMutation::prepare_entry(&keys, &stale_payload, 0, 1)
        .expect("prepare stale edit");
    let stale_mutation = stale.mutation_id();
    let stale_key = stale.idempotency_key().to_owned();
    assert_ne!(stale_mutation, original_mutation);
    let path = put_path(vault_id, record_id);
    let before = hooks.requests().len();
    let outcome = stale.submit(&client, &token).await.expect("conflict outcome");
    let WriteOutcome::Conflict(conflict) = outcome else {
        panic!("expected typed version conflict");
    };
    assert_eq!(conflict.kind(), ConflictKind::Version);
    assert_eq!(conflict.status(), 409);
    assert_eq!(conflict.code(), codes::VERSION_CONFLICT);
    assert_eq!(conflict.conflicts().len(), 1);
    let detail = &conflict.conflicts()[0];
    assert_eq!(detail.record_id, record_id);
    assert_eq!(detail.current_version, 1);
    assert_eq!(detail.current_revision, 2);
    let requests = hooks.requests_since(before);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "PUT");
    assert_eq!(requests[0].path, path);
    assert_eq!(
        requests[0].header_values("idempotency-key"),
        vec![stale_key.as_str()]
    );
    let conflict_request_body = requests[0].body.clone();
    let rendered = format!("{conflict} {conflict:?}");
    assert!(!rendered.contains(&token));
    assert!(!rendered.contains("secret-password-stale"));
    assert!(!rendered.contains("secret-password-original"));

    let (current_record, current_decoded) =
        read_current_record(&client, &token, &keys, record_id)
            .await
            .expect("reread after conflict");
    assert_eq!(current_record.record_version, 1);
    assert_eq!(current_record.mutation_id, original_mutation);
    match current_decoded {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "Original");
            assert_eq!(entry.password.as_str(), "secret-password-original");
        }
        other => panic!("expected entry, got {other:?}"),
    }

    let fixed_payload = entry_payload(
        record_id,
        "Recovered",
        "secret-password-recovered",
    );
    let fixed = PreparedMutation::prepare_entry(&keys, &fixed_payload, 1, 1)
        .expect("prepare recovered edit");
    assert_ne!(fixed.mutation_id(), stale_mutation);
    assert_ne!(fixed.mutation_id(), original_mutation);
    let before = hooks.requests().len();
    let response = applied_single(fixed.submit(&client, &token).await.expect("fixed apply"));
    assert_eq!(response.record_version, 2);
    assert_eq!(response.vault_revision, 3);
    assert_eq!(response.mutation_id, fixed.mutation_id());
    let fixed_requests = hooks.requests_since(before);
    assert_eq!(fixed_requests.len(), 1);
    assert_ne!(fixed_requests[0].body, conflict_request_body);
    assert_eq!(
        fixed_requests[0].header_values("idempotency-key"),
        vec![fixed.idempotency_key()]
    );
    let (record, decoded) = read_current_record(&client, &token, &keys, record_id)
        .await
        .expect("read recovered record");
    assert_eq!(record.record_version, 2);
    assert_eq!(record.mutation_id, fixed.mutation_id());
    match decoded {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "Recovered");
            assert_eq!(entry.password.as_str(), "secret-password-recovered");
        }
        other => panic!("expected entry, got {other:?}"),
    }

    let new_manifest = ManifestPayload::new(
        vec!["Work".to_owned(), "Personal".to_owned()],
        vec!["Tag".to_owned()],
        SharedSettings {
            bin_retention_days: 45,
        },
    )
    .expect("new manifest payload");
    let stale_manifest =
        PreparedMutation::prepare_manifest(&keys, &new_manifest, 0).expect("prepare stale manifest");
    let manifest_path = put_path(vault_id, MANIFEST_RECORD_ID);
    let before = hooks.requests().len();
    let outcome = stale_manifest
        .submit(&client, &token)
        .await
        .expect("manifest conflict outcome");
    let WriteOutcome::Conflict(conflict) = outcome else {
        panic!("expected typed manifest conflict");
    };
    assert_eq!(conflict.kind(), ConflictKind::Manifest);
    assert_eq!(conflict.status(), 409);
    assert_eq!(conflict.code(), codes::MANIFEST_CONFLICT);
    assert_eq!(conflict.conflicts().len(), 1);
    let detail = &conflict.conflicts()[0];
    assert_eq!(detail.record_id, MANIFEST_RECORD_ID);
    assert_eq!(detail.current_version, 1);
    assert_eq!(detail.current_revision, 3);
    let manifest_requests = hooks.requests_since(before);
    assert_eq!(manifest_requests.len(), 1);
    assert_eq!(manifest_requests[0].path, manifest_path);

    let (manifest_record, manifest_decoded) =
        read_current_record(&client, &token, &keys, MANIFEST_RECORD_ID)
            .await
            .expect("read current manifest");
    assert_eq!(manifest_record.record_version, 1);
    match manifest_decoded {
        DecodedRecord::Manifest(manifest) => {
            assert_eq!(manifest.categories, vec!["Work"]);
            assert_eq!(manifest.tags, vec!["Tag"]);
            assert_eq!(manifest.settings.bin_retention_days, 30);
        }
        other => panic!("expected manifest, got {other:?}"),
    }

    let fresh_manifest = PreparedMutation::prepare_manifest(&keys, &new_manifest, 1)
        .expect("prepare fresh manifest");
    let response =
        applied_single(fresh_manifest.submit(&client, &token).await.expect("manifest apply"));
    assert_eq!(response.record_id, MANIFEST_RECORD_ID);
    assert_eq!(response.record_version, 2);
    assert_eq!(response.vault_revision, 4);
    let (manifest_record, manifest_decoded) =
        read_current_record(&client, &token, &keys, MANIFEST_RECORD_ID)
            .await
            .expect("read updated manifest");
    assert_eq!(manifest_record.record_version, 2);
    match manifest_decoded {
        DecodedRecord::Manifest(manifest) => {
            assert_eq!(manifest.categories, vec!["Work", "Personal"]);
            assert_eq!(manifest.tags, vec!["Tag"]);
            assert_eq!(manifest.settings.bin_retention_days, 45);
        }
        other => panic!("expected manifest, got {other:?}"),
    }

    let record_b = [0x42; ID_LEN];
    let payload_b = entry_payload(record_b, "Entry B", "secret-password-b");
    let mutation_b = [0x77; ID_LEN];
    let sealed_b = seal_entry(&keys, &payload_b, 1, mutation_b).expect("seal B");
    let request_b = PutRecordRequest {
        base_manifest_version: 2,
        base_version: 0,
        record: sealed_b,
    };
    let outcome = client
        .put_record(&token, vault_id, &request_b)
        .await
        .expect("put B");
    let WriteOutcome::Applied(response_b) = outcome else {
        panic!("expected applied B");
    };
    assert_eq!(response_b.record_version, 1);
    assert_eq!(response_b.vault_revision, 5);

    let altered_payload = entry_payload(record_b, "Entry B altered", "secret-password-b2");
    let altered_record = seal_entry(&keys, &altered_payload, 1, mutation_b)
        .expect("seal altered B with same mutation id");
    let altered_request = PutRecordRequest {
        base_manifest_version: 2,
        base_version: 0,
        record: altered_record,
    };
    let before = hooks.requests().len();
    let error = client
        .put_record(&token, vault_id, &altered_request)
        .await
        .expect_err("reused idempotency key with different body is an API error");
    let api = error.api().expect("api error");
    assert_eq!(api.status, 409);
    assert_eq!(api.code, codes::IDEMPOTENCY_KEY_REUSED);
    assert_eq!(hooks.requests_since(before).len(), 1);
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(&token));
    assert!(!rendered.contains("secret-password-b2"));
    let (_, decoded) = read_current_record(&client, &token, &keys, record_b)
        .await
        .expect("read B after rejected replay");
    match decoded {
        DecodedRecord::Entry(entry) => assert_eq!(entry.title, "Entry B"),
        other => panic!("expected entry, got {other:?}"),
    }

    let before = hooks.requests().len();
    let missing = client
        .get_record(&token, vault_id, [0xEE; ID_LEN])
        .await
        .expect_err("missing record is an API error");
    let api = missing.api().expect("api error");
    assert_eq!(api.status, 404);
    assert_eq!(api.code, codes::RECORD_NOT_FOUND);
    assert_eq!(hooks.requests_since(before).len(), 1);
}

#[tokio::test]
async fn batch_conflict_is_atomic_and_reread_recovers() {
    let (server, _log_dir, hooks) = start_server("batch-conflict").await;
    let client = client_for(&server, fast_config(3));
    let username = "SyncBatchConflictUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_c = [0x51; ID_LEN];
    let record_a = [0x52; ID_LEN];
    let manifest_payload = ManifestPayload::new(
        vec!["Work".to_owned()],
        vec!["Tag".to_owned(), "Extra".to_owned()],
        SharedSettings {
            bin_retention_days: 20,
        },
    )
    .expect("manifest payload");

    let stale_manifest_batch = PreparedMutation::prepare_batch(
        &keys,
        0,
        vec![
            BatchChangeInput::Entry {
                payload: entry_payload(record_c, "Batch C", "secret-password-c"),
                base_version: 0,
            },
            BatchChangeInput::Manifest {
                payload: manifest_payload.clone(),
                base_version: 0,
            },
        ],
    )
    .expect("locally valid stale manifest batch");
    let before = hooks.requests().len();
    let outcome = stale_manifest_batch
        .submit(&client, &token)
        .await
        .expect("manifest conflict outcome");
    let WriteOutcome::Conflict(conflict) = outcome else {
        panic!("expected manifest conflict");
    };
    assert_eq!(conflict.kind(), ConflictKind::Manifest);
    assert_eq!(conflict.code(), codes::MANIFEST_CONFLICT);
    assert_eq!(conflict.conflicts().len(), 1);
    assert_eq!(conflict.conflicts()[0].record_id, MANIFEST_RECORD_ID);
    assert_eq!(conflict.conflicts()[0].current_version, 1);
    assert_eq!(conflict.conflicts()[0].current_revision, 1);
    assert_eq!(hooks.requests_since(before).len(), 1);
    let missing = client
        .get_record(&token, vault_id, record_c)
        .await
        .expect_err("batch must not partially commit");
    assert_eq!(missing.api().expect("api error").status, 404);

    let payload_a = entry_payload(record_a, "AOriginal", "secret-password-a");
    let prepared_a = PreparedMutation::prepare_entry(&keys, &payload_a, 0, 1)
        .expect("prepare A original");
    let response_a =
        applied_single(prepared_a.submit(&client, &token).await.expect("create A"));
    assert_eq!(response_a.vault_revision, 2);
    assert_eq!(response_a.record_version, 1);

    let version_batch = PreparedMutation::prepare_batch(
        &keys,
        1,
        vec![
            BatchChangeInput::Entry {
                payload: entry_payload(record_c, "Batch C", "secret-password-c"),
                base_version: 0,
            },
            BatchChangeInput::Entry {
                payload: entry_payload(record_a, "AStaleBatch", "secret-password-stale-a"),
                base_version: 0,
            },
        ],
    )
    .expect("locally valid stale version batch");
    let version_batch_mutation = version_batch.mutation_id();
    let before = hooks.requests().len();
    let outcome = version_batch
        .submit(&client, &token)
        .await
        .expect("version conflict outcome");
    let WriteOutcome::Conflict(conflict) = outcome else {
        panic!("expected version conflict");
    };
    assert_eq!(conflict.kind(), ConflictKind::Version);
    assert_eq!(conflict.code(), codes::VERSION_CONFLICT);
    assert_eq!(conflict.conflicts().len(), 1);
    assert_eq!(conflict.conflicts()[0].record_id, record_a);
    assert_eq!(conflict.conflicts()[0].current_version, 1);
    assert_eq!(conflict.conflicts()[0].current_revision, 2);
    assert_eq!(hooks.requests_since(before).len(), 1);

    let missing = client
        .get_record(&token, vault_id, record_c)
        .await
        .expect_err("stale batch must not commit C");
    assert_eq!(missing.api().expect("api error").status, 404);
    let (record_a_current, decoded_a_current) =
        read_current_record(&client, &token, &keys, record_a)
            .await
            .expect("reread A after batch conflict");
    assert_eq!(record_a_current.record_version, 1);
    match decoded_a_current {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "AOriginal");
            assert_eq!(entry.password.as_str(), "secret-password-a");
        }
        other => panic!("expected entry, got {other:?}"),
    }
    let summary = client
        .get_vault(&token, vault_id)
        .await
        .expect("vault summary");
    assert_eq!(summary.current_revision, 2);

    let recovered_batch = PreparedMutation::prepare_batch(
        &keys,
        1,
        vec![
            BatchChangeInput::Entry {
                payload: entry_payload(record_c, "Batch C", "secret-password-c"),
                base_version: 0,
            },
            BatchChangeInput::Entry {
                payload: entry_payload(record_a, "AFixed", "secret-password-a-fixed"),
                base_version: 1,
            },
        ],
    )
    .expect("prepare recovered batch");
    let recovered_mutation = recovered_batch.mutation_id();
    assert_ne!(recovered_mutation, version_batch_mutation);
    let before = hooks.requests().len();
    let outcome = recovered_batch
        .submit(&client, &token)
        .await
        .expect("recovered batch outcome");
    let WriteOutcome::Applied(MutationResult::Batch(response)) = outcome else {
        panic!("expected applied batch");
    };
    assert_eq!(response.mutation_id, recovered_mutation);
    assert_eq!(response.vault_revision, 3);
    assert_eq!(response.results.len(), 2);
    let result_c = response
        .results
        .iter()
        .find(|result| result.record_id == record_c)
        .expect("C result");
    let result_a = response
        .results
        .iter()
        .find(|result| result.record_id == record_a)
        .expect("A result");
    assert_eq!(result_c.record_version, 1);
    assert_eq!(result_a.record_version, 2);
    assert_eq!(hooks.requests_since(before).len(), 1);

    let (record_c_stored, decoded_c) = read_current_record(&client, &token, &keys, record_c)
        .await
        .expect("read C after recovered batch");
    assert_eq!(record_c_stored.record_version, 1);
    assert_eq!(record_c_stored.mutation_id, recovered_mutation);
    match decoded_c {
        DecodedRecord::Entry(entry) => assert_eq!(entry.title, "Batch C"),
        other => panic!("expected entry, got {other:?}"),
    }
    let (record_a_stored, decoded_a) = read_current_record(&client, &token, &keys, record_a)
        .await
        .expect("read A after recovered batch");
    assert_eq!(record_a_stored.record_version, 2);
    assert_eq!(record_a_stored.mutation_id, recovered_mutation);
    match decoded_a {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "AFixed");
            assert_eq!(entry.password.as_str(), "secret-password-a-fixed");
        }
        other => panic!("expected entry, got {other:?}"),
    }
}

#[tokio::test]
async fn local_validation_rejects_invalid_writes_before_any_network() {
    let (server, _log_dir, hooks) = start_server("local-validation").await;
    let client = client_for(&server, fast_config(1));
    let vault_id = [0x60; ID_LEN];
    let token = SECRET_TOKEN;
    let record_id = [0x61; ID_LEN];
    let mutation_id = [0x71; ID_LEN];
    let base_record = sealed_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        1,
        b"local-validation-payload",
    );
    let wrong_vault = [0x62; ID_LEN];

    let mut bad_vault_record = base_record.clone();
    bad_vault_record.vault_id = wrong_vault;
    let error = client
        .put_record(
            token,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: bad_vault_record,
            },
        )
        .await
        .expect_err("vault mismatch");
    assert_local_error(&error, token);

    let mut invalid_envelope = base_record.clone();
    invalid_envelope.record_version = 0;
    let error = client
        .put_record(
            token,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: invalid_envelope,
            },
        )
        .await
        .expect_err("invalid envelope");
    assert_local_error(&error, token);

    let error = client
        .put_record(
            token,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: u64::MAX,
                record: base_record.clone(),
            },
        )
        .await
        .expect_err("base version overflow");
    assert_local_error(&error, token);

    let manifest_record = sealed_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        mutation_id,
        2,
        b"manifest-plaintext",
    );
    let error = client
        .put_record(
            token,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 2,
                base_version: 1,
                record: manifest_record.clone(),
            },
        )
        .await
        .expect_err("manifest base mismatch");
    assert_local_error(&error, token);

    let valid_change = BatchChange {
        record_id,
        base_version: 0,
        record: base_record.clone(),
    };
    let error = client
        .write_batch(
            token,
            vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: 1,
                changes: Vec::new(),
            },
        )
        .await
        .expect_err("empty batch");
    assert_local_error(&error, token);

    let duplicate = BatchWriteRequest {
        mutation_id,
        base_manifest_version: 1,
        changes: vec![valid_change.clone(), valid_change.clone()],
    };
    let error = client
        .write_batch(token, vault_id, &duplicate)
        .await
        .expect_err("duplicate record ids");
    assert_local_error(&error, token);

    let mut many_changes = Vec::with_capacity(MAX_BATCH_RECORDS + 1);
    for index in 0..=MAX_BATCH_RECORDS {
        let unique_id = unique_record_id(index as u64);
        let mut record = base_record.clone();
        record.record_id = unique_id;
        many_changes.push(BatchChange {
            record_id: unique_id,
            base_version: 0,
            record,
        });
    }
    let too_many = BatchWriteRequest {
        mutation_id,
        base_manifest_version: 1,
        changes: many_changes,
    };
    let error = client
        .write_batch(token, vault_id, &too_many)
        .await
        .expect_err("batch over record limit");
    assert_local_error(&error, token);

    let mutation_mismatch = BatchWriteRequest {
        mutation_id: [0x73; ID_LEN],
        base_manifest_version: 1,
        changes: vec![valid_change.clone()],
    };
    let error = client
        .write_batch(token, vault_id, &mutation_mismatch)
        .await
        .expect_err("mutation id mismatch");
    assert_local_error(&error, token);

    let mut record_id_mismatch = valid_change.clone();
    record_id_mismatch.record_id = [0x64; ID_LEN];
    let error = client
        .write_batch(
            token,
            vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: 1,
                changes: vec![record_id_mismatch],
            },
        )
        .await
        .expect_err("change record id mismatch");
    assert_local_error(&error, token);

    let mut wrong_vault_change = valid_change.clone();
    wrong_vault_change.record.vault_id = wrong_vault;
    let error = client
        .write_batch(
            token,
            vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: 1,
                changes: vec![wrong_vault_change],
            },
        )
        .await
        .expect_err("batch vault mismatch");
    assert_local_error(&error, token);

    let mut invalid_change = valid_change.clone();
    invalid_change.record.key_version = 0;
    let error = client
        .write_batch(
            token,
            vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: 1,
                changes: vec![invalid_change],
            },
        )
        .await
        .expect_err("batch invalid envelope");
    assert_local_error(&error, token);

    let mut bad_base_change = valid_change.clone();
    bad_base_change.base_version = 1;
    let error = client
        .write_batch(
            token,
            vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: 1,
                changes: vec![bad_base_change],
            },
        )
        .await
        .expect_err("batch base version mismatch");
    assert_local_error(&error, token);

    let mut overflow_change = valid_change.clone();
    overflow_change.base_version = u64::MAX;
    let error = client
        .write_batch(
            token,
            vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: 1,
                changes: vec![overflow_change],
            },
        )
        .await
        .expect_err("batch base version overflow");
    assert_local_error(&error, token);

    let manifest_change = BatchChange {
        record_id: MANIFEST_RECORD_ID,
        base_version: 1,
        record: manifest_record,
    };
    let error = client
        .write_batch(
            token,
            vault_id,
            &BatchWriteRequest {
                mutation_id,
                base_manifest_version: 2,
                changes: vec![manifest_change],
            },
        )
        .await
        .expect_err("batch manifest base mismatch");
    assert_local_error(&error, token);

    let large_record = sealed_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        1,
        &vec![b'x'; MAX_RECORD_PLAINTEXT_BYTES],
    );
    let mut large_changes = Vec::with_capacity(40);
    for index in 0..40 {
        let unique_id = unique_record_id(index as u64);
        let mut record = large_record.clone();
        record.record_id = unique_id;
        large_changes.push(BatchChange {
            record_id: unique_id,
            base_version: 0,
            record,
        });
    }
    let too_large = BatchWriteRequest {
        mutation_id,
        base_manifest_version: 1,
        changes: large_changes,
    };
    assert!(
        serde_json::to_vec(&too_large)
            .expect("serialize oversized batch")
            .len()
            > MAX_BATCH_BODY_BYTES
    );
    let error = client
        .write_batch(token, vault_id, &too_large)
        .await
        .expect_err("oversized batch body");
    assert_local_error(&error, token);

    assert!(
        hooks.requests().is_empty(),
        "local validation must reject before any network request"
    );

    let offline_keys = offline_keys(vault_id);
    let payload = entry_payload(record_id, "Offline", "secret-password-offline");
    let error = PreparedMutation::prepare_batch(&offline_keys, 1, Vec::new())
        .expect_err("empty prepared batch");
    assert_local_error(&error, token);
    let error = PreparedMutation::prepare_batch(
        &offline_keys,
        1,
        vec![
            BatchChangeInput::Entry {
                payload: entry_payload(record_id, "Offline", "secret-password-offline"),
                base_version: 0,
            },
            BatchChangeInput::Entry {
                payload: entry_payload(record_id, "Offline duplicate", "secret-password-duplicate"),
                base_version: 0,
            },
        ],
    )
    .expect_err("duplicate prepared batch");
    assert_local_error(&error, token);
    let error = PreparedMutation::prepare_batch(
        &offline_keys,
        1,
        vec![BatchChangeInput::Manifest {
            payload: ManifestPayload::new(
                vec!["Work".to_owned()],
                vec!["Tag".to_owned()],
                SharedSettings::default(),
            )
            .expect("manifest"),
            base_version: 2,
        }],
    )
    .expect_err("prepared batch manifest base mismatch");
    assert_local_error(&error, token);

    let mut too_many_inputs = Vec::with_capacity(MAX_BATCH_RECORDS + 1);
    for index in 0..=MAX_BATCH_RECORDS {
        let id = unique_record_id(index as u64);
        too_many_inputs.push(BatchChangeInput::Entry {
            payload: entry_payload(id, "Bulk", "secret-password-bulk"),
            base_version: 0,
        });
    }
    let error = PreparedMutation::prepare_batch(&offline_keys, 1, too_many_inputs)
        .expect_err("prepared batch over record limit");
    assert_local_error(&error, token);

    let error = PreparedMutation::prepare_entry(&offline_keys, &payload, u64::MAX, 1)
        .expect_err("entry version overflow");
    assert_local_error(&error, token);
    let error = PreparedMutation::prepare_purge(&offline_keys, record_id, u64::MAX, 1)
        .expect_err("purge version overflow");
    assert_local_error(&error, token);
    let manifest = ManifestPayload::new(
        vec!["Work".to_owned()],
        vec!["Tag".to_owned()],
        SharedSettings::default(),
    )
    .expect("manifest");
    let error = PreparedMutation::prepare_manifest(&offline_keys, &manifest, u64::MAX)
        .expect_err("manifest version overflow");
    assert_local_error(&error, token);
    let error = PreparedMutation::prepare_purge(&offline_keys, MANIFEST_RECORD_ID, 0, 1)
        .expect_err("purge manifest id");
    assert_local_error(&error, token);

    let mut large_inputs = Vec::with_capacity(40);
    for index in 0..40 {
        let id = unique_record_id(index as u64);
        let mut large_payload = entry_payload(id, "Large", "secret-password-large");
        large_payload.notes = "x".repeat(160_000);
        large_inputs.push(BatchChangeInput::Entry {
            payload: large_payload,
            base_version: 0,
        });
    }
    let error = PreparedMutation::prepare_batch(&offline_keys, 1, large_inputs)
        .expect_err("prepared oversized batch body");
    assert_local_error(&error, token);

    let first = PreparedMutation::prepare_entry(&offline_keys, &payload, 0, 1)
        .expect("prepare first random mutation");
    let second = PreparedMutation::prepare_entry(&offline_keys, &payload, 0, 1)
        .expect("prepare second random mutation");
    assert_ne!(first.mutation_id(), second.mutation_id());
    assert_ne!(first.idempotency_key(), second.idempotency_key());
    assert_eq!(
        first.idempotency_key(),
        encode_id_hex(&first.mutation_id())
    );
    assert_eq!(
        second.idempotency_key(),
        encode_id_hex(&second.mutation_id())
    );
    assert!(first.encoded_len() > 0);
    assert!(!first.is_batch());
    let first_debug = format!("{first:?} {second:?}");
    assert!(!first_debug.contains("secret-password-offline"));
    assert!(!first_debug.contains("ciphertext"));

    assert!(
        hooks.requests().is_empty(),
        "local validation/construction must not perform network requests"
    );
}

#[tokio::test]
async fn prepared_helpers_cover_entry_update_purge_manifest_and_atomic_batch() {
    let (server, _log_dir, hooks) = start_server("helpers").await;
    let client = client_for(&server, fast_config(3));
    let username = "SyncHelpersUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_one = [0x91; ID_LEN];
    let mut payload_one = entry_payload(record_one, "Entry One", "secret-password-one");
    payload_one.favorite = true;
    payload_one.created = 111;
    payload_one.updated = 222;
    let create = PreparedMutation::prepare_entry(&keys, &payload_one, 0, 1)
        .expect("prepare entry create");
    let create_mutation = create.mutation_id();
    let before = hooks.requests().len();
    let response =
        applied_single(create.submit(&client, &token).await.expect("create entry"));
    assert_eq!(response.mutation_id, create_mutation);
    assert_eq!(response.record_version, 1);
    assert_eq!(response.vault_revision, 2);
    let create_requests = hooks.requests_since(before);
    assert_eq!(create_requests.len(), 1);
    assert_eq!(
        create_requests[0].header_values("idempotency-key"),
        vec![encode_id_hex(&create_mutation).as_str()]
    );
    let create_body: PutRecordRequest =
        serde_json::from_slice(&create_requests[0].body).expect("parse create body");
    assert_eq!(create_body.base_version, 0);
    assert_eq!(create_body.base_manifest_version, 1);
    assert_eq!(create_body.record.record_version, 1);
    assert_eq!(create_body.record.mutation_id, create_mutation);
    let (stored, decoded) = read_current_record(&client, &token, &keys, record_one)
        .await
        .expect("read created entry");
    assert_eq!(stored.record_version, 1);
    assert_eq!(stored.mutation_id, create_mutation);
    match decoded {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "Entry One");
            assert_eq!(entry.username, "user@example.test");
            assert_eq!(entry.password.as_str(), "secret-password-one");
            assert_eq!(entry.url, "https://example.test");
            assert_eq!(entry.api_key.as_str(), "api-key-marker-for-tests");
            assert_eq!(entry.api_endpoint, "https://api.example.test");
            assert_eq!(entry.notes, "notes-marker");
            assert_eq!(entry.category, "Work");
            assert_eq!(entry.tags, vec!["Tag"]);
            assert!(entry.favorite);
            assert_eq!(entry.created, 111);
            assert_eq!(entry.updated, 222);
            assert_eq!(entry.deleted, None);
        }
        other => panic!("expected entry, got {other:?}"),
    }

    let mut updated_payload = entry_payload(record_one, "Entry One Updated", "secret-password-one-u");
    updated_payload.favorite = true;
    let update = PreparedMutation::prepare_entry(&keys, &updated_payload, 1, 1)
        .expect("prepare entry update");
    let update_mutation = update.mutation_id();
    assert_ne!(update_mutation, create_mutation);
    let response =
        applied_single(update.submit(&client, &token).await.expect("update entry"));
    assert_eq!(response.record_version, 2);
    assert_eq!(response.vault_revision, 3);
    let (stored, decoded) = read_current_record(&client, &token, &keys, record_one)
        .await
        .expect("read updated entry");
    assert_eq!(stored.record_version, 2);
    assert_eq!(stored.mutation_id, update_mutation);
    match decoded {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "Entry One Updated");
            assert_eq!(entry.password.as_str(), "secret-password-one-u");
            assert!(entry.favorite);
        }
        other => panic!("expected entry, got {other:?}"),
    }

    let purge = PreparedMutation::prepare_purge(&keys, record_one, 2, 1)
        .expect("prepare purge");
    let purge_mutation = purge.mutation_id();
    assert_ne!(purge_mutation, update_mutation);
    let response =
        applied_single(purge.submit(&client, &token).await.expect("purge entry"));
    assert_eq!(response.record_version, 3);
    assert_eq!(response.vault_revision, 4);
    let tombstone_envelope = client
        .get_record(&token, vault_id, record_one)
        .await
        .expect("get tombstone envelope");
    assert_eq!(tombstone_envelope.record_kind, RecordKind::PurgeTombstone);
    assert_eq!(tombstone_envelope.operation, Operation::Purge);
    assert_eq!(tombstone_envelope.record_version, 3);
    assert_eq!(tombstone_envelope.mutation_id, purge_mutation);
    match open_record(&keys, &tombstone_envelope).expect("open tombstone") {
        DecodedRecord::PurgeTombstone(tombstone) => {
            assert_eq!(tombstone.id, encode_id_hex(&record_one));
            let value = serde_json::to_value(&tombstone).expect("serialize tombstone");
            assert_eq!(value.as_object().expect("object").len(), 3);
        }
        other => panic!("expected tombstone, got {other:?}"),
    }

    let new_manifest = ManifestPayload::new(
        vec!["Work".to_owned(), "Personal".to_owned()],
        vec!["Tag".to_owned(), "New".to_owned()],
        SharedSettings {
            bin_retention_days: 45,
        },
    )
    .expect("manifest payload");
    let manifest_update = PreparedMutation::prepare_manifest(&keys, &new_manifest, 1)
        .expect("prepare manifest update");
    let manifest_mutation = manifest_update.mutation_id();
    let response = applied_single(
        manifest_update
            .submit(&client, &token)
            .await
            .expect("update manifest"),
    );
    assert_eq!(response.record_id, MANIFEST_RECORD_ID);
    assert_eq!(response.record_version, 2);
    assert_eq!(response.vault_revision, 5);
    let (manifest_record, manifest_decoded) =
        read_current_record(&client, &token, &keys, MANIFEST_RECORD_ID)
            .await
            .expect("read manifest");
    assert_eq!(manifest_record.record_version, 2);
    assert_eq!(manifest_record.mutation_id, manifest_mutation);
    match manifest_decoded {
        DecodedRecord::Manifest(manifest) => assert_eq!(manifest, new_manifest),
        other => panic!("expected manifest, got {other:?}"),
    }
    assert!(manifest_mutation != purge_mutation);

    let record_two = [0x92; ID_LEN];
    let payload_two = entry_payload(record_two, "Entry Two", "secret-password-two");
    let batch_manifest = ManifestPayload::new(
        vec!["Work".to_owned()],
        vec!["Tag".to_owned(), "Batch".to_owned()],
        SharedSettings {
            bin_retention_days: 60,
        },
    )
    .expect("batch manifest payload");
    let batch = PreparedMutation::prepare_batch(
        &keys,
        2,
        vec![
            BatchChangeInput::Manifest {
                payload: batch_manifest.clone(),
                base_version: 2,
            },
            BatchChangeInput::Entry {
                payload: payload_two,
                base_version: 0,
            },
        ],
    )
    .expect("prepare atomic batch");
    let batch_mutation = batch.mutation_id();
    assert_ne!(batch_mutation, manifest_mutation);
    let before = hooks.requests().len();
    let outcome = batch
        .submit(&client, &token)
        .await
        .expect("submit atomic batch");
    let WriteOutcome::Applied(MutationResult::Batch(response)) = outcome else {
        panic!("expected applied batch");
    };
    assert_eq!(response.mutation_id, batch_mutation);
    assert_eq!(response.vault_revision, 6);
    assert_eq!(response.results.len(), 2);
    let batch_requests = hooks.requests_since(before);
    assert_eq!(batch_requests.len(), 1);
    assert_eq!(
        batch_requests[0].header_values("idempotency-key"),
        vec![encode_id_hex(&batch_mutation).as_str()]
    );
    let batch_body: BatchWriteRequest =
        serde_json::from_slice(&batch_requests[0].body).expect("parse batch body");
    assert_eq!(batch_body.mutation_id, batch_mutation);
    assert_eq!(batch_body.base_manifest_version, 2);
    assert_eq!(batch_body.changes.len(), 2);
    assert!(batch_body.changes.iter().all(|change| {
        change.record.mutation_id == batch_mutation
            && change.record_id == change.record.record_id
            && change.record.vault_id == vault_id
    }));
    let manifest_change = batch_body
        .changes
        .iter()
        .find(|change| change.record_id == MANIFEST_RECORD_ID)
        .expect("manifest change");
    assert_eq!(manifest_change.base_version, 2);
    assert_eq!(manifest_change.record.record_version, 3);
    assert_eq!(manifest_change.record.record_kind, RecordKind::Manifest);
    let entry_change = batch_body
        .changes
        .iter()
        .find(|change| change.record_id == record_two)
        .expect("entry change");
    assert_eq!(entry_change.base_version, 0);
    assert_eq!(entry_change.record.record_version, 1);
    assert_eq!(entry_change.record.record_kind, RecordKind::Entry);

    let (manifest_record, manifest_decoded) =
        read_current_record(&client, &token, &keys, MANIFEST_RECORD_ID)
            .await
            .expect("read batch manifest");
    assert_eq!(manifest_record.record_version, 3);
    assert_eq!(manifest_record.mutation_id, batch_mutation);
    match manifest_decoded {
        DecodedRecord::Manifest(manifest) => assert_eq!(manifest, batch_manifest),
        other => panic!("expected manifest, got {other:?}"),
    }
    let (record_two_stored, decoded_two) = read_current_record(&client, &token, &keys, record_two)
        .await
        .expect("read batch entry");
    assert_eq!(record_two_stored.record_version, 1);
    assert_eq!(record_two_stored.mutation_id, batch_mutation);
    match decoded_two {
        DecodedRecord::Entry(entry) => {
            assert_eq!(entry.title, "Entry Two");
            assert_eq!(entry.password.as_str(), "secret-password-two");
        }
        other => panic!("expected entry, got {other:?}"),
    }
}

#[tokio::test]
async fn record_responses_must_match_requested_vault_and_record_ids() {
    let (server, _log_dir, hooks) = start_server("record-correlation").await;
    let client = client_for(&server, fast_config(1));
    let username = "SyncRecordCorrelationUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_id = [0x27; ID_LEN];
    let other_record_id = [0x28; ID_LEN];
    let other_payload = entry_payload(other_record_id, "Other", "secret-password-other");
    let other_record =
        seal_entry(&keys, &other_payload, 1, [0x77; ID_LEN]).expect("seal same-vault other record");
    assert_eq!(other_record.vault_id, vault_id);
    assert_eq!(other_record.record_id, other_record_id);

    let wrong_vault = [0x29; ID_LEN];
    let wrong_vault_payload = entry_payload(record_id, "WrongVault", "secret-password-wrong-vault");
    let wrong_vault_plaintext =
        serde_json::to_vec(&wrong_vault_payload).expect("serialize wrong vault payload");
    let dek = keys.copy_dek();
    let wrong_vault_record = EncryptedRecord::seal(
        &dek,
        RecordMeta {
            vault_id: wrong_vault,
            record_id,
            record_kind: RecordKind::Entry,
            operation: Operation::Upsert,
            mutation_id: [0x78; ID_LEN],
            key_version: keys.key_version(),
            record_version: 1,
        },
        &wrong_vault_plaintext,
    )
    .expect("seal wrong vault record");
    assert_eq!(wrong_vault_record.vault_id, wrong_vault);
    assert_eq!(wrong_vault_record.record_id, record_id);

    let cases = [
        serde_json::to_string(&other_record).expect("serialize other record"),
        serde_json::to_string(&wrong_vault_record).expect("serialize wrong vault record"),
    ];
    let path = put_path(vault_id, record_id);
    let forbidden = [
        token.as_str(),
        "secret-password-other",
        "secret-password-wrong-vault",
        "ciphertext",
    ];

    for body in &cases {
        hooks.fail_once("GET", &path, 200, body);
        let before = hooks.requests().len();
        let error = client
            .get_record(&token, vault_id, record_id)
            .await
            .expect_err("mismatched get_record response must fail");
        assert_single_request(&hooks.requests_since(before), "GET", &path);
        assert_invalid_response(&error, RECORD_RESPONSE_MISMATCH, &forbidden);
    }

    for body in &cases {
        hooks.fail_once("GET", &path, 200, body);
        let before = hooks.requests().len();
        let error = read_current_record(&client, &token, &keys, record_id)
            .await
            .expect_err("mismatched read_current_record response must fail");
        assert_single_request(&hooks.requests_since(before), "GET", &path);
        assert_invalid_response(&error, RECORD_RESPONSE_MISMATCH, &forbidden);
    }
}

#[tokio::test]
async fn direct_write_responses_must_echo_requests() {
    let (server, _log_dir, hooks) = start_server("write-correlation").await;
    let client = client_for(&server, fast_config(1));
    let username = "SyncWriteCorrelationUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_id = [0x2a; ID_LEN];
    let payload = entry_payload(record_id, "PutCorrelation", "secret-password-put-correlation");
    let mutation_id = [0x7a; ID_LEN];
    let sealed = seal_entry(&keys, &payload, 1, mutation_id).expect("seal put record");
    let request = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: sealed,
    };
    let path = put_path(vault_id, record_id);
    let good_put = PutRecordResponse {
        mutation_id,
        vault_revision: 2,
        record_id,
        record_version: 1,
    };
    let bad_puts = [
        PutRecordResponse {
            mutation_id: [0x7b; ID_LEN],
            ..good_put.clone()
        },
        PutRecordResponse {
            record_id: [0x7c; ID_LEN],
            ..good_put.clone()
        },
        PutRecordResponse {
            record_version: 2,
            ..good_put.clone()
        },
    ];
    let forbidden = [
        token.as_str(),
        "secret-password-put-correlation",
        "ciphertext",
    ];
    for bad in &bad_puts {
        let body = serde_json::to_string(bad).expect("serialize bad put response");
        hooks.fail_once("PUT", &path, 200, &body);
        let before = hooks.requests().len();
        let error = client
            .put_record(&token, vault_id, &request)
            .await
            .expect_err("mismatched put response must fail");
        assert_single_request(&hooks.requests_since(before), "PUT", &path);
        assert_invalid_response(&error, WRITE_RESPONSE_MISMATCH, &forbidden);
    }

    let before = hooks.requests().len();
    let outcome = client
        .put_record(&token, vault_id, &request)
        .await
        .expect("valid put response");
    let WriteOutcome::Applied(response) = outcome else {
        panic!("expected applied put");
    };
    assert_single_request(&hooks.requests_since(before), "PUT", &path);
    assert_eq!(response, good_put);

    let record_a = [0x2b; ID_LEN];
    let record_b = [0x2c; ID_LEN];
    let batch_mutation = [0x7d; ID_LEN];
    let sealed_a = seal_entry(
        &keys,
        &entry_payload(record_a, "BatchCorrelationA", "secret-password-batch-correlation-a"),
        1,
        batch_mutation,
    )
    .expect("seal batch A");
    let sealed_b = seal_entry(
        &keys,
        &entry_payload(record_b, "BatchCorrelationB", "secret-password-batch-correlation-b"),
        1,
        batch_mutation,
    )
    .expect("seal batch B");
    let batch_request = BatchWriteRequest {
        mutation_id: batch_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: record_a,
                base_version: 0,
                record: sealed_a,
            },
            BatchChange {
                record_id: record_b,
                base_version: 0,
                record: sealed_b,
            },
        ],
    };
    let batch_route = batch_path(vault_id);
    let result_a = BatchChangeResult {
        record_id: record_a,
        record_version: 1,
    };
    let result_b = BatchChangeResult {
        record_id: record_b,
        record_version: 1,
    };
    let good_batch = BatchWriteResponse {
        mutation_id: batch_mutation,
        vault_revision: 3,
        results: vec![result_b.clone(), result_a.clone()],
    };
    let bad_batches = [
        BatchWriteResponse {
            mutation_id: [0x7e; ID_LEN],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![result_a.clone()],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![
                result_a.clone(),
                result_b.clone(),
                BatchChangeResult {
                    record_id: [0x2d; ID_LEN],
                    record_version: 1,
                },
            ],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![result_a.clone(), result_a.clone()],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![
                result_a.clone(),
                BatchChangeResult {
                    record_id: [0x2e; ID_LEN],
                    record_version: 1,
                },
            ],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![
                result_a.clone(),
                BatchChangeResult {
                    record_id: record_b,
                    record_version: 2,
                },
            ],
            ..good_batch.clone()
        },
    ];
    let batch_forbidden = [
        token.as_str(),
        "secret-password-batch-correlation-a",
        "secret-password-batch-correlation-b",
        "ciphertext",
    ];
    for bad in &bad_batches {
        let body = serde_json::to_string(bad).expect("serialize bad batch response");
        hooks.fail_once("POST", &batch_route, 200, &body);
        let before = hooks.requests().len();
        let error = client
            .write_batch(&token, vault_id, &batch_request)
            .await
            .expect_err("mismatched batch response must fail");
        assert_single_request(&hooks.requests_since(before), "POST", &batch_route);
        assert_invalid_response(&error, WRITE_RESPONSE_MISMATCH, &batch_forbidden);
    }

    let good_body = serde_json::to_string(&good_batch).expect("serialize good batch response");
    hooks.fail_after_forward_once("POST", &batch_route, 200, &good_body);
    let before = hooks.requests().len();
    let outcome = client
        .write_batch(&token, vault_id, &batch_request)
        .await
        .expect("valid batch response");
    let WriteOutcome::Applied(response) = outcome else {
        panic!("expected applied batch");
    };
    assert_single_request(&hooks.requests_since(before), "POST", &batch_route);
    assert_eq!(response, good_batch);
}

#[tokio::test]
async fn prepared_mutations_validate_responses_and_resubmit_after_mismatch() {
    let (server, _log_dir, hooks) = start_server("prepared-correlation").await;
    let client = client_for(&server, fast_config(3));
    let username = "SyncPreparedCorrelationUser";
    let (token, keys, vault_id) = setup_vault(&client, username).await;

    let record_id = [0x31; ID_LEN];
    let payload = entry_payload(
        record_id,
        "PreparedCorrelation",
        "secret-password-prepared-correlation",
    );
    let prepared = PreparedMutation::prepare_entry(&keys, &payload, 0, 1).expect("prepare entry");
    let mutation_id = prepared.mutation_id();
    let path = put_path(vault_id, record_id);
    let good_put = PutRecordResponse {
        mutation_id,
        vault_revision: 2,
        record_id,
        record_version: 1,
    };
    let bad_puts = [
        PutRecordResponse {
            mutation_id: [0x81; ID_LEN],
            ..good_put.clone()
        },
        PutRecordResponse {
            record_id: [0x32; ID_LEN],
            ..good_put.clone()
        },
        PutRecordResponse {
            record_version: 2,
            ..good_put.clone()
        },
    ];
    let forbidden = [
        token.as_str(),
        "secret-password-prepared-correlation",
        "ciphertext",
    ];
    for bad in &bad_puts {
        let body = serde_json::to_string(bad).expect("serialize bad prepared response");
        hooks.fail_once("PUT", &path, 200, &body);
        let before = hooks.requests().len();
        let error = prepared
            .submit(&client, &token)
            .await
            .expect_err("mismatched prepared response must fail");
        assert_single_request(&hooks.requests_since(before), "PUT", &path);
        assert_invalid_response(&error, WRITE_RESPONSE_MISMATCH, &forbidden);
    }

    let mismatch_body = serde_json::to_string(&PutRecordResponse {
        record_version: 2,
        ..good_put.clone()
    })
    .expect("serialize committed mismatch response");
    hooks.fail_after_forward_once("PUT", &path, 200, &mismatch_body);
    let before = hooks.requests().len();
    let error = prepared
        .submit(&client, &token)
        .await
        .expect_err("mismatched response after commit must fail");
    let first_requests = hooks.requests_since(before);
    assert_single_request(&first_requests, "PUT", &path);
    assert_invalid_response(&error, WRITE_RESPONSE_MISMATCH, &forbidden);
    let key_hex = encode_id_hex(&mutation_id);
    assert_eq!(
        first_requests[0].header_values("idempotency-key"),
        vec![key_hex.as_str()]
    );

    let before = hooks.requests().len();
    let outcome = prepared
        .submit(&client, &token)
        .await
        .expect("resubmit after mismatch");
    let WriteOutcome::Applied(MutationResult::Single(response)) = outcome else {
        panic!("expected applied prepared put");
    };
    let resubmit_requests = hooks.requests_since(before);
    assert_single_request(&resubmit_requests, "PUT", &path);
    assert_eq!(resubmit_requests[0].body, first_requests[0].body);
    assert_eq!(
        resubmit_requests[0].header_values("idempotency-key"),
        vec![key_hex.as_str()]
    );
    assert_eq!(response, good_put);
    let (stored, decoded) = read_current_record(&client, &token, &keys, record_id)
        .await
        .expect("read prepared record");
    assert_eq!(stored.record_version, 1);
    assert_eq!(stored.mutation_id, mutation_id);
    match decoded {
        DecodedRecord::Entry(entry) => assert_eq!(entry.title, "PreparedCorrelation"),
        other => panic!("expected entry, got {other:?}"),
    }

    let record_a = [0x33; ID_LEN];
    let record_b = [0x34; ID_LEN];
    let batch = PreparedMutation::prepare_batch(
        &keys,
        1,
        vec![
            BatchChangeInput::Entry {
                payload: entry_payload(
                    record_a,
                    "PreparedBatchA",
                    "secret-password-prepared-batch-a",
                ),
                base_version: 0,
            },
            BatchChangeInput::Entry {
                payload: entry_payload(
                    record_b,
                    "PreparedBatchB",
                    "secret-password-prepared-batch-b",
                ),
                base_version: 0,
            },
        ],
    )
    .expect("prepare batch");
    let batch_mutation = batch.mutation_id();
    let batch_route = batch_path(vault_id);
    let result_a = BatchChangeResult {
        record_id: record_a,
        record_version: 1,
    };
    let result_b = BatchChangeResult {
        record_id: record_b,
        record_version: 1,
    };
    let good_batch = BatchWriteResponse {
        mutation_id: batch_mutation,
        vault_revision: 3,
        results: vec![result_a.clone(), result_b.clone()],
    };
    let bad_batches = [
        BatchWriteResponse {
            mutation_id: [0x85; ID_LEN],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![result_a.clone()],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![
                result_a.clone(),
                result_b.clone(),
                BatchChangeResult {
                    record_id: [0x35; ID_LEN],
                    record_version: 1,
                },
            ],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![result_a.clone(), result_a.clone()],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![
                result_a.clone(),
                BatchChangeResult {
                    record_id: [0x36; ID_LEN],
                    record_version: 1,
                },
            ],
            ..good_batch.clone()
        },
        BatchWriteResponse {
            results: vec![
                result_a.clone(),
                BatchChangeResult {
                    record_id: record_b,
                    record_version: 2,
                },
            ],
            ..good_batch.clone()
        },
    ];
    let batch_forbidden = [
        token.as_str(),
        "secret-password-prepared-batch-a",
        "secret-password-prepared-batch-b",
        "ciphertext",
    ];
    for bad in &bad_batches {
        let body = serde_json::to_string(bad).expect("serialize bad prepared batch response");
        hooks.fail_once("POST", &batch_route, 200, &body);
        let before = hooks.requests().len();
        let error = batch
            .submit(&client, &token)
            .await
            .expect_err("mismatched prepared batch response must fail");
        assert_single_request(&hooks.requests_since(before), "POST", &batch_route);
        assert_invalid_response(&error, WRITE_RESPONSE_MISMATCH, &batch_forbidden);
    }

    let missing_body = serde_json::to_string(&BatchWriteResponse {
        results: vec![result_a.clone()],
        ..good_batch.clone()
    })
    .expect("serialize committed batch mismatch response");
    hooks.fail_after_forward_once("POST", &batch_route, 200, &missing_body);
    let before = hooks.requests().len();
    let error = batch
        .submit(&client, &token)
        .await
        .expect_err("mismatched batch response after commit must fail");
    let first_batch_requests = hooks.requests_since(before);
    assert_single_request(&first_batch_requests, "POST", &batch_route);
    assert_invalid_response(&error, WRITE_RESPONSE_MISMATCH, &batch_forbidden);
    let batch_key = encode_id_hex(&batch_mutation);
    assert_eq!(
        first_batch_requests[0].header_values("idempotency-key"),
        vec![batch_key.as_str()]
    );

    let before = hooks.requests().len();
    let outcome = batch
        .submit(&client, &token)
        .await
        .expect("resubmit batch after mismatch");
    let WriteOutcome::Applied(MutationResult::Batch(response)) = outcome else {
        panic!("expected applied prepared batch");
    };
    let resubmit_batch_requests = hooks.requests_since(before);
    assert_single_request(&resubmit_batch_requests, "POST", &batch_route);
    assert_eq!(resubmit_batch_requests[0].body, first_batch_requests[0].body);
    assert_eq!(
        resubmit_batch_requests[0].header_values("idempotency-key"),
        vec![batch_key.as_str()]
    );
    assert_eq!(response.mutation_id, batch_mutation);
    assert_eq!(response.vault_revision, 3);
    assert_eq!(response.results.len(), 2);
    assert!(response.results.contains(&result_a));
    assert!(response.results.contains(&result_b));
    for (id, title) in [(record_a, "PreparedBatchA"), (record_b, "PreparedBatchB")] {
        let (stored, decoded) = read_current_record(&client, &token, &keys, id)
            .await
            .expect("read prepared batch record");
        assert_eq!(stored.record_version, 1);
        assert_eq!(stored.mutation_id, batch_mutation);
        match decoded {
            DecodedRecord::Entry(entry) => assert_eq!(entry.title, title),
            other => panic!("expected entry, got {other:?}"),
        }
    }
}
