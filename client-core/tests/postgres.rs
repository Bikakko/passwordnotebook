mod common;

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use common::{TestServer, WsClient, WsConnect, WsReadError, ws_connect};
use opaque_ke::ServerSetup;
use pnb_client_core::{
    ClientError, ConflictKind, DecodedRecord, EntryPayload, LockReason, ManifestPayload,
    MemorySecretStore, MemorySyncStateStore, MutationResult, PreparedMutation, RemoteClient,
    RestoreReason, RetryConfig, SecretCache, SecretStore, SessionInfo, SessionManager,
    SessionStatus, SharedSettings, SyncCheckpoint, SyncEngine, SyncEngineConfig, SyncError,
    SyncStateStore, SyncStatus, TransportConfig, VaultKeys, WriteOutcome, begin_rotation,
    begin_setup, login_and_unlock, login_finish, login_start, read_current_record,
    reauth_with_secret, registration_finish, registration_start,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::opaque::PnbOpaqueSuite;
use pnb_protocol::random_array;
use pnb_protocol::{ID_LEN, KEY_LEN, SCHEMA_VERSION};
use pnb_server::backend::ServerBackend;
use pnb_server::db::PostgresBackend;
use pnb_server::http::router_with_backend;
use pnb_server::{ServerConfig, ServerError, ServerLogger};
use serde::de::DeserializeOwned;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY: &[u8] = b"recovery-code-for-tests-only";

struct TestDatabase {
    admin_url: String,
    name: String,
    url: String,
    cleaned: AtomicBool,
}

fn database_url_with_name(base_url: &str, name: &str) -> String {
    let (base, suffix) = match base_url.split_once('?') {
        Some((base, query)) => (base, format!("?{query}")),
        None => (base_url, String::new()),
    };
    let prefix = base.rsplit_once('/').expect("database URL path").0;
    format!("{prefix}/{name}{suffix}")
}

async fn create_test_database() -> Option<TestDatabase> {
    let base_url = match std::env::var("PNB_TEST_DATABASE_URL") {
        Ok(url) if !url.is_empty() => url,
        _ => {
            eprintln!("skipping PostgreSQL integration test: PNB_TEST_DATABASE_URL is not set");
            return None;
        }
    };
    let admin = PgPool::connect(&base_url)
        .await
        .expect("connect to PostgreSQL test server");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let name = format!("pnb_it_{}_{}", std::process::id(), nanos);
    sqlx::query(&format!(r#"CREATE DATABASE "{name}""#))
        .execute(&admin)
        .await
        .expect("create isolated test database");
    let url = database_url_with_name(&base_url, &name);
    admin.close().await;
    Some(TestDatabase {
        admin_url: base_url,
        name,
        url,
        cleaned: AtomicBool::new(false),
    })
}

async fn drop_test_database(admin_url: &str, name: &str) {
    if let Ok(admin) = PgPool::connect(admin_url).await {
        let _ = sqlx::query(&format!(
            r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
            name
        ))
        .execute(&admin)
        .await;
        admin.close().await;
    }
}

impl TestDatabase {
    async fn cleanup(&self) {
        if self.cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        drop_test_database(&self.admin_url, &self.name).await;
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        if self.cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        let admin_url = self.admin_url.clone();
        let name = self.name.clone();
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(drop_test_database(&admin_url, &name));
        })
        .join();
    }
}

struct TempDir {
    path: PathBuf,
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn temp_log_dir(name: &str) -> TempDir {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "pnb-pg-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create temp log dir");
    TempDir { path }
}

fn read_logs(directory: &Path) -> String {
    let mut out = String::new();
    for entry in std::fs::read_dir(directory).expect("read log dir") {
        let entry = entry.expect("log entry");
        if entry.path().extension().and_then(|ext| ext.to_str()) == Some("log") {
            out.push_str(&std::fs::read_to_string(entry.path()).expect("read log"));
        }
    }
    out
}

fn setup_bytes() -> Vec<u8> {
    PostgresBackend::generate_server_setup()
        .expect("generate server setup")
        .serialize()
        .to_vec()
}

fn deserialize_setup(bytes: &[u8]) -> ServerSetup<PnbOpaqueSuite> {
    ServerSetup::<PnbOpaqueSuite>::deserialize(bytes).expect("deserialize server setup")
}

async fn connect_backend_with_config(
    url: &str,
    log_dir: &Path,
    setup: &[u8],
    config: ServerConfig,
) -> Arc<PostgresBackend> {
    let logger = ServerLogger::new(log_dir).expect("logger");
    let backend = PostgresBackend::connect(url, config, logger, deserialize_setup(setup))
        .await
        .expect("connect PostgreSQL backend");
    Arc::new(backend)
}

async fn connect_backend(
    url: &str,
    log_dir: &Path,
    setup: &[u8],
) -> Arc<PostgresBackend> {
    connect_backend_with_config(url, log_dir, setup, ServerConfig::default()).await
}

fn build_router(backend: &Arc<PostgresBackend>) -> Router {
    let backend: Arc<dyn ServerBackend> = backend.clone();
    router_with_backend(backend)
}

struct Client {
    router: Router,
}

impl Client {
    fn new(router: Router) -> Self {
        Self { router }
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, value);
        }
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder
            .body(body.map_or_else(Body::empty, Body::from))
            .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("route response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 32 * 1024 * 1024)
            .await
            .expect("body bytes");
        (status, headers, bytes.to_vec())
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        uri: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
    ) -> T {
        let (status, _, bytes) = self.send(method, uri, headers, body).await;
        assert!(
            status.is_success(),
            "unexpected status {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).expect("parse json body")
    }

    async fn error(
        &self,
        method: Method,
        uri: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
        expected_status: u16,
        expected_code: &str,
    ) -> ErrorResponse {
        let (status, _, bytes) = self.send(method, uri, headers, body).await;
        assert_eq!(
            status.as_u16(),
            expected_status,
            "unexpected status body: {}",
            String::from_utf8_lossy(&bytes)
        );
        let error: ErrorResponse = serde_json::from_slice(&bytes).expect("parse error");
        assert_eq!(error.code, expected_code);
        error
    }
}

struct EmptyVault {
    account_id: [u8; 16],
    session_id: [u8; 16],
    access_token: String,
    refresh_token: String,
    vault_id: [u8; 16],
    dek: [u8; 32],
}

async fn create_empty_vault(client: &Client, username: &str) -> EmptyVault {
    let registered = register_credentials(client, username).await;
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let manifest = make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        random_array::<16>().expect("manifest mutation"),
        1,
        &dek,
        b"{\"categories\":[],\"tags\":[]}",
    );
    let finished: SetupFinishResponse = client
        .json(
            Method::POST,
            &format!("/v1/setup/{}/finish", registered.setup_id),
            &[bearer(&registered.setup_token)],
            Some(
                serde_json::to_vec(&SetupFinishRequest {
                    mode: SetupMode::Empty,
                    vault_id,
                    slots: vec![
                        make_slot(
                            &registered.master_export,
                            vault_id,
                            SlotType::Master,
                            &dek,
                        ),
                        make_slot(
                            &registered.recovery_export,
                            vault_id,
                            SlotType::Recovery,
                            &dek,
                        ),
                    ],
                    initial_manifest: Some(manifest),
                })
                .expect("serialize setup finish"),
            ),
        )
        .await;
    assert_eq!(finished.vault.state, VaultState::Active);
    assert_eq!(finished.vault.current_revision, 1);
    let (login, _) =
        login_http(client, username, PASSWORD, SlotType::Master, "pg-empty-device").await;
    EmptyVault {
        account_id: login.account_id,
        session_id: login.session_id,
        access_token: login.access_token,
        refresh_token: login.refresh_token,
        vault_id,
        dek,
    }
}

struct Registered {
    setup_id: String,
    setup_token: String,
    master_export: Zeroizing<Vec<u8>>,
    recovery_export: Zeroizing<Vec<u8>>,
}

async fn register_credentials(client: &Client, username: &str) -> Registered {
    let (pending, request) = registration_start(PASSWORD).expect("registration start");
    let register_start: RegisterStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/register/start",
            &[],
            Some(
                serde_json::to_vec(&RegisterStartRequest {
                    username: username.into(),
                    slot_type: SlotType::Master,
                    request,
                    setup_id: None,
                })
                .expect("serialize register start"),
            ),
        )
        .await;
    let setup_id = register_start.setup_id.clone();
    let setup_token = register_start.setup_token.clone().expect("setup token");
    let master = registration_finish(pending, PASSWORD, &register_start.message)
        .expect("master registration finish");
    let auth_setup = [("authorization", format!("Bearer {setup_token}"))];
    client
        .json::<EmptyResponse>(
            Method::POST,
            "/v1/auth/opaque/register/finish",
            &auth_setup,
            Some(
                serde_json::to_vec(&RegisterFinishRequest {
                    setup_id: setup_id.clone(),
                    slot_type: SlotType::Master,
                    upload: master.upload,
                })
                .expect("serialize register finish"),
            ),
        )
        .await;

    let (pending, request) = registration_start(RECOVERY).expect("recovery registration start");
    let recovery_start: RegisterStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/register/start",
            &auth_setup,
            Some(
                serde_json::to_vec(&RegisterStartRequest {
                    username: username.into(),
                    slot_type: SlotType::Recovery,
                    request,
                    setup_id: Some(setup_id.clone()),
                })
                .expect("serialize recovery register start"),
            ),
        )
        .await;
    assert!(recovery_start.setup_token.is_none());
    let recovery = registration_finish(pending, RECOVERY, &recovery_start.message)
        .expect("recovery registration finish");
    client
        .json::<EmptyResponse>(
            Method::POST,
            "/v1/auth/opaque/register/finish",
            &auth_setup,
            Some(
                serde_json::to_vec(&RegisterFinishRequest {
                    setup_id: setup_id.clone(),
                    slot_type: SlotType::Recovery,
                    upload: recovery.upload,
                })
                .expect("serialize recovery register finish"),
            ),
        )
        .await;
    Registered {
        setup_id,
        setup_token,
        master_export: master.export_key,
        recovery_export: recovery.export_key,
    }
}

fn make_slot(
    export_key: &[u8],
    vault_id: [u8; 16],
    slot_type: SlotType,
    dek: &[u8; 32],
) -> KeySlot {
    KeySlot::seal_dek(export_key, vault_id, slot_type, 1, 1, 1, dek).expect("wrap dek")
}

#[allow(clippy::too_many_arguments)]
fn make_record(
    vault_id: [u8; 16],
    record_id: [u8; 16],
    record_kind: RecordKind,
    operation: Operation,
    mutation_id: [u8; 16],
    record_version: u64,
    dek: &[u8; 32],
    plaintext: &[u8],
) -> EncryptedRecord {
    EncryptedRecord::seal(
        dek,
        RecordMeta {
            vault_id,
            record_id,
            record_kind,
            operation,
            mutation_id,
            key_version: 1,
            record_version,
        },
        plaintext,
    )
    .expect("seal record")
}

async fn login_http(
    client: &Client,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
    device_id: &str,
) -> (LoginFinishResponse, Zeroizing<Vec<u8>>) {
    login_http_with_name(
        client,
        username,
        password,
        slot_type,
        device_id,
        "PostgreSQL Test Device",
    )
    .await
}

async fn login_http_with_name(
    client: &Client,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
    device_id: &str,
    device_name: &str,
) -> (LoginFinishResponse, Zeroizing<Vec<u8>>) {
    let (pending, request) = login_start(password).expect("login start");
    let login_started: LoginStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/start",
            &[],
            Some(
                serde_json::to_vec(&LoginStartRequest {
                    username: username.into(),
                    slot_type,
                    request,
                })
                .expect("serialize login start"),
            ),
        )
        .await;
    let finished =
        login_finish(pending, password, &login_started.message).expect("login client finish");
    let login: LoginFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/finish",
            &[],
            Some(
                serde_json::to_vec(&LoginFinishRequest {
                    login_id: login_started.login_id,
                    finalization: finished.finalization,
                    device_id: Some(device_id.into()),
                    device_name: Some(device_name.into()),
                })
                .expect("serialize login finish"),
            ),
        )
        .await;
    assert_eq!(login.device_id, device_id);
    (login, finished.export_key)
}

fn bearer(token: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {token}"))
}

fn idempotency(key: [u8; 16]) -> (&'static str, String) {
    ("idempotency-key", encode_id_hex(&key))
}

fn maintenance(token: &str) -> (&'static str, String) {
    ("x-maintenance-token", token.to_owned())
}

async fn reauth_maintenance(
    client: &Client,
    access: &str,
    purpose: MaintenancePurpose,
) -> ReauthFinishResponse {
    reauth_maintenance_with_password(client, access, PASSWORD, SlotType::Master, purpose).await
}

async fn reauth_maintenance_with_password(
    client: &Client,
    access: &str,
    password: &[u8],
    slot_type: SlotType,
    purpose: MaintenancePurpose,
) -> ReauthFinishResponse {
    let auth = [bearer(access)];
    let (pending, request) = login_start(password).expect("reauth client start");
    let started: ReauthStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/reauth/start",
            &auth,
            Some(
                serde_json::to_vec(&ReauthStartRequest {
                    slot_type,
                    request,
                    purpose,
                })
                .expect("serialize reauth start"),
            ),
        )
        .await;
    let finished =
        login_finish(pending, password, &started.message).expect("reauth client finish");
    client
        .json(
            Method::POST,
            "/v1/auth/reauth/finish",
            &auth,
            Some(
                serde_json::to_vec(&ReauthFinishRequest {
                    login_id: started.login_id,
                    finalization: finished.finalization,
                })
                .expect("serialize reauth finish"),
            ),
        )
        .await
}

#[tokio::test]
async fn postgres_http_flow_persistence_and_append_only_history() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("flow");
    let setup = setup_bytes();

    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let client = Client::new(build_router(&backend));

    let params: PublicProtocolParams = client
        .json(Method::GET, "/v1/protocol/params", &[], None)
        .await;
    assert_eq!(params.params.protocol_version, 1);

    let registered = register_credentials(&client, "Alice").await;
    let status: SetupStatusResponse = client
        .json(
            Method::GET,
            &format!("/v1/setup/{}", registered.setup_id),
            &[bearer(&registered.setup_token)],
            None,
        )
        .await;
    assert_eq!(status.state, SetupState::Provisioning);
    assert!(status.has_master_credential && status.has_recovery_credential);

    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let manifest = make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        random_array::<16>().expect("manifest mutation"),
        1,
        &dek,
        b"{\"categories\":[],\"tags\":[]}",
    );
    let setup_finished: SetupFinishResponse = client
        .json(
            Method::POST,
            &format!("/v1/setup/{}/finish", registered.setup_id),
            &[bearer(&registered.setup_token)],
            Some(
                serde_json::to_vec(&SetupFinishRequest {
                    mode: SetupMode::Empty,
                    vault_id,
                    slots: vec![
                        make_slot(
                            &registered.master_export,
                            vault_id,
                            SlotType::Master,
                            &dek,
                        ),
                        make_slot(
                            &registered.recovery_export,
                            vault_id,
                            SlotType::Recovery,
                            &dek,
                        ),
                    ],
                    initial_manifest: Some(manifest),
                })
                .expect("serialize setup finish"),
            ),
        )
        .await;
    assert_eq!(setup_finished.vault.state, VaultState::Active);
    assert_eq!(setup_finished.vault.current_revision, 1);

    let (login, login_export) =
        login_http(&client, "Alice", PASSWORD, SlotType::Master, "pg-device-1").await;
    let access = login.access_token.clone();
    let refresh = login.refresh_token.clone();
    let auth = [bearer(&access)];
    let slots: KeySlotsResponse = client
        .json(
            Method::GET,
            &format!("/v1/vault/{}/key-slots", encode_id_hex(&vault_id)),
            &auth,
            None,
        )
        .await;
    assert_eq!(slots.slots.len(), 2);
    let master_slot = slots
        .slots
        .iter()
        .find(|slot| slot.slot_type == SlotType::Master)
        .expect("master slot");
    let opened = master_slot
        .open_dek_checked(
            &login_export,
            &KeySlotExpectation {
                vault_id,
                slot_type: SlotType::Master,
                credential_generation: 1,
                key_version: 1,
                slot_generation: 1,
            },
        )
        .expect("unwrap dek from PostgreSQL key slot");
    assert_eq!(opened.as_ref(), &dek);

    // Record write, idempotent replay and version conflict.
    let record_id = random_array::<16>().expect("record id");
    let mutation_id = random_array::<16>().expect("mutation id");
    let plaintext = b"{\"title\":\"GitHub\",\"password\":\"secret\"}";
    let entry = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        1,
        &dek,
        plaintext,
    );
    let put_body = serde_json::to_vec(&PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: entry.clone(),
    })
    .expect("serialize put");
    let put_headers = [bearer(&access), idempotency(mutation_id)];
    let put_uri = format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault_id),
        encode_id_hex(&record_id)
    );
    let (status, _, first_body) = client
        .send(
            Method::PUT,
            &put_uri,
            &put_headers,
            Some(put_body.clone()),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "put failed: {}",
        String::from_utf8_lossy(&first_body)
    );
    let put_response: PutRecordResponse =
        serde_json::from_slice(&first_body).expect("parse put response");
    assert_eq!(put_response.vault_revision, 2);
    let (replay_status, _, replay_body) = client
        .send(Method::PUT, &put_uri, &put_headers, Some(put_body.clone()))
        .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay_body, first_body);

    let conflict_mutation = random_array::<16>().expect("conflict mutation");
    let conflict_entry = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        conflict_mutation,
        1,
        &dek,
        b"stale",
    );
    client
        .error(
            Method::PUT,
            &put_uri,
            &[bearer(&access), idempotency(conflict_mutation)],
            Some(
                serde_json::to_vec(&PutRecordRequest {
                    base_manifest_version: 1,
                    base_version: 0,
                    record: conflict_entry,
                })
                .expect("serialize conflict put"),
            ),
            409,
            "version_conflict",
        )
        .await;
    client
        .error(
            Method::PUT,
            &put_uri,
            &[bearer(&access), ("idempotency-key", "not-valid".into())],
            Some(put_body.clone()),
            400,
            "invalid_input",
        )
        .await;

    let fetched: EncryptedRecord = client.json(Method::GET, &put_uri, &auth, None).await;
    assert_eq!(
        fetched.open(&dek).expect("open fetched").as_slice(),
        plaintext
    );

    // Batch write at revision 3.
    let batch_mutation = random_array::<16>().expect("batch mutation");
    let batch_b = random_array::<16>().expect("batch b");
    let batch_c = random_array::<16>().expect("batch c");
    let batch_body = serde_json::to_vec(&BatchWriteRequest {
        mutation_id: batch_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: batch_b,
                base_version: 0,
                record: make_record(
                    vault_id,
                    batch_b,
                    RecordKind::Entry,
                    Operation::Upsert,
                    batch_mutation,
                    1,
                    &dek,
                    b"batch-b",
                ),
            },
            BatchChange {
                record_id: batch_c,
                base_version: 0,
                record: make_record(
                    vault_id,
                    batch_c,
                    RecordKind::Entry,
                    Operation::Upsert,
                    batch_mutation,
                    1,
                    &dek,
                    b"batch-c",
                ),
            },
        ],
    })
    .expect("serialize batch");
    let batch: BatchWriteResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/batches", encode_id_hex(&vault_id)),
            &[bearer(&access), idempotency(batch_mutation)],
            Some(batch_body.clone()),
        )
        .await;
    assert_eq!(batch.vault_revision, 3);
    assert_eq!(batch.results.len(), 2);
    let (batch_replay_status, _, batch_replay_body) = client
        .send(
            Method::POST,
            &format!("/v1/vault/{}/batches", encode_id_hex(&vault_id)),
            &[bearer(&access), idempotency(batch_mutation)],
            Some(batch_body),
        )
        .await;
    assert_eq!(batch_replay_status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<BatchWriteResponse>(&batch_replay_body)
            .expect("parse batch replay")
            .vault_revision,
        3
    );

    // Snapshot pagination and complete-revision delta pagination.
    let snapshot_page: SnapshotResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=3&limit=1",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(snapshot_page.records.len(), 1);
    assert!(snapshot_page.has_more);
    let after = snapshot_page
        .next_after_record_id
        .expect("next snapshot cursor");
    let snapshot_page_2: SnapshotResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=3&after_record_id={}&limit=1",
                encode_id_hex(&vault_id),
                encode_id_hex(&after)
            ),
            &auth,
            None,
        )
        .await;
    assert_ne!(
        snapshot_page.records[0].record_id,
        snapshot_page_2.records[0].record_id
    );
    let delta_page: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since=1&limit=1",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(delta_page.next_cursor, 2);
    assert!(delta_page.has_more);
    let delta_page_2: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since=2&limit=1",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(delta_page_2.next_cursor, 3);
    assert_eq!(delta_page_2.records.len(), 2);
    assert!(!delta_page_2.has_more);

    // Refresh rotates the access token and revokes the old one.
    let refreshed: RefreshResponse = client
        .json(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: refresh.clone(),
                })
                .expect("serialize refresh"),
            ),
        )
        .await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &auth,
            None,
            401,
            "unauthorized",
        )
        .await;
    let refreshed_auth = [bearer(&refreshed.access_token)];
    let summary: VaultSummary = client
        .json(Method::GET, "/v1/vault", &refreshed_auth, None)
        .await;
    assert_eq!(summary.current_revision, 3);

    // The exact previous refresh token is accepted again inside the grace window.
    let grace: RefreshResponse = client
        .json(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: refresh.clone(),
                })
                .expect("serialize grace refresh"),
            ),
        )
        .await;
    let grace_auth = [bearer(&grace.access_token)];
    client
        .json::<VaultSummary>(Method::GET, "/v1/vault", &grace_auth, None)
        .await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &refreshed_auth,
            None,
            401,
            "unauthorized",
        )
        .await;

    client
        .json::<EmptyResponse>(
            Method::POST,
            "/v1/auth/logout",
            &grace_auth,
            None,
        )
        .await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &grace_auth,
            None,
            401,
            "session_revoked",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: grace.refresh_token.clone(),
                })
                .expect("serialize revoked refresh"),
            ),
            401,
            "session_revoked",
        )
        .await;

    let db_pool = PgPool::connect(&db.url)
        .await
        .expect("connect direct verification pool");
    let migration_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pnb_schema_migrations WHERE version = 1")
            .fetch_one(&db_pool)
            .await
            .expect("migration version count");
    assert_eq!(migration_count, 1);
    let revisions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM record_revisions WHERE vault_id = $1",
    )
    .bind(vault_id.as_slice())
    .fetch_one(&db_pool)
    .await
    .expect("record revisions count");
    assert_eq!(revisions, 4);
    let outbox_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE vault_id = $1")
            .bind(vault_id.as_slice())
            .fetch_one(&db_pool)
            .await
            .expect("outbox count");
    assert_eq!(outbox_count, 3);
    let update_error = sqlx::query(
        "UPDATE record_revisions SET record_version = record_version WHERE vault_id = $1",
    )
    .bind(vault_id.as_slice())
    .execute(&db_pool)
    .await
    .expect_err("append-only trigger must reject updates");
    assert!(
        update_error.to_string().contains("append-only"),
        "unexpected trigger error: {update_error}"
    );
    let delete_error = sqlx::query("DELETE FROM record_revisions WHERE vault_id = $1")
        .bind(vault_id.as_slice())
        .execute(&db_pool)
        .await
        .expect_err("append-only trigger must reject deletes");
    assert!(
        delete_error.to_string().contains("append-only"),
        "unexpected trigger error: {delete_error}"
    );
    let key_slot_error = sqlx::query(
        "UPDATE key_slots SET credential_generation = credential_generation + 1 WHERE vault_id = $1",
    )
    .bind(vault_id.as_slice())
    .execute(&db_pool)
    .await
    .expect_err("key slot consistency trigger must reject mismatched generation");
    assert!(
        key_slot_error.to_string().contains("key_slots credential"),
        "unexpected trigger error: {key_slot_error}"
    );

    let logs = read_logs(&log_dir);
    assert!(logs.contains("\"event\":\"http_request\""));
    assert!(logs.contains("\"device_id\":\"pg-device-1\""));
    assert!(logs.contains(&format!("\"vault_id\":\"{}\"", encode_id_hex(&vault_id))));
    for secret in [
        access.as_str(),
        refresh.as_str(),
        refreshed.access_token.as_str(),
        refreshed.refresh_token.as_str(),
        grace.access_token.as_str(),
        grace.refresh_token.as_str(),
        registered.setup_token.as_str(),
        "correct horse battery staple",
        "secret",
    ] {
        assert!(!logs.contains(secret), "log leaked sensitive value: {secret}");
    }

    drop(client);
    backend.close().await;
    db_pool.close().await;

    // Reconnect with the same OPAQUE server setup and verify persisted state.
    let backend_restarted = connect_backend(&db.url, &log_dir, &setup).await;
    let client_restarted = Client::new(build_router(&backend_restarted));
    let (login_b, _) =
        login_http(&client_restarted, "Alice", PASSWORD, SlotType::Master, "pg-device-2").await;
    let auth_b = [bearer(&login_b.access_token)];
    let fetched_b: EncryptedRecord = client_restarted
        .json(Method::GET, &put_uri, &auth_b, None)
        .await;
    assert_eq!(
        fetched_b.open(&dek).expect("open after restart").as_slice(),
        plaintext
    );
    let summary_b: VaultSummary = client_restarted
        .json(Method::GET, "/v1/vault", &auth_b, None)
        .await;
    assert_eq!(summary_b.current_revision, 3);
    let replay_headers_b = [bearer(&login_b.access_token), idempotency(mutation_id)];
    let (replay_status_b, _, replay_body_b) = client_restarted
        .send(
            Method::PUT,
            &put_uri,
            &replay_headers_b,
            Some(put_body.clone()),
        )
        .await;
    assert_eq!(replay_status_b, StatusCode::OK);
    assert_eq!(replay_body_b, first_body);

    drop(client_restarted);
    backend_restarted.close().await;

    // A tampered or missing migration checksum must refuse startup.
    let verify_pool = PgPool::connect(&db.url)
        .await
        .expect("connect checksum verification pool");
    sqlx::query("UPDATE pnb_schema_migrations SET checksum = $1 WHERE version = 1")
        .bind([0u8; 32].as_slice())
        .execute(&verify_pool)
        .await
        .expect("tamper schema checksum");
    let err = PostgresBackend::connect(
        &db.url,
        ServerConfig::default(),
        ServerLogger::new(&*log_dir).expect("logger"),
        deserialize_setup(&setup),
    )
    .await
    .err()
    .expect("tampered checksum must refuse startup");
    assert!(
        matches!(err, ServerError::Io(ref message) if message.contains("checksum mismatch or missing")),
        "unexpected checksum error: {err:?}"
    );
    sqlx::query("ALTER TABLE pnb_schema_migrations DROP COLUMN checksum")
        .execute(&verify_pool)
        .await
        .expect("drop schema checksum column");
    let err = PostgresBackend::connect(
        &db.url,
        ServerConfig::default(),
        ServerLogger::new(&*log_dir).expect("logger"),
        deserialize_setup(&setup),
    )
    .await
    .err()
    .expect("missing checksum must refuse startup");
    assert!(
        matches!(err, ServerError::Io(ref message) if message.contains("checksum mismatch or missing")),
        "unexpected checksum error: {err:?}"
    );
    verify_pool.close().await;

    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_refresh_reauth_and_migration_activation() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("migration");
    let setup = setup_bytes();
    let config = ServerConfig {
        max_batch_records: 2,
        migration_lease_seconds: 3,
        ..ServerConfig::default()
    };
    let backend = connect_backend_with_config(&db.url, &log_dir, &setup, config).await;
    let client = Client::new(build_router(&backend));

    let registered = register_credentials(&client, "Bob").await;
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let setup_finished: SetupFinishResponse = client
        .json(
            Method::POST,
            &format!("/v1/setup/{}/finish", registered.setup_id),
            &[bearer(&registered.setup_token)],
            Some(
                serde_json::to_vec(&SetupFinishRequest {
                    mode: SetupMode::Migration,
                    vault_id,
                    slots: vec![
                        make_slot(
                            &registered.master_export,
                            vault_id,
                            SlotType::Master,
                            &dek,
                        ),
                        make_slot(
                            &registered.recovery_export,
                            vault_id,
                            SlotType::Recovery,
                            &dek,
                        ),
                    ],
                    initial_manifest: None,
                })
                .expect("serialize migration setup"),
            ),
        )
        .await;
    assert_eq!(setup_finished.vault.state, VaultState::Provisioning);
    assert_eq!(setup_finished.vault.current_revision, 0);
    let setup_maintenance_token = setup_finished
        .maintenance_token
        .clone()
        .expect("migration setup maintenance token");

    // Login and use the maintenance token issued by setup/finish directly.
    let (login, _) =
        login_http(&client, "Bob", PASSWORD, SlotType::Master, "pg-migrate-1").await;
    let access = login.access_token.clone();
    let auth = [bearer(&access)];

    // A reauth maintenance token is bound to the session that issued it.
    let (other_login, _) =
        login_http(&client, "Bob", PASSWORD, SlotType::Master, "pg-migrate-2").await;
    let bound = reauth_maintenance(&client, &access, MaintenancePurpose::Migration).await;
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{}/migration/start", encode_id_hex(&vault_id)),
            &[
                bearer(&other_login.access_token),
                maintenance(&bound.maintenance_token),
            ],
            Some(b"{}".to_vec()),
            401,
            "maintenance_token_invalid",
        )
        .await;

    let maint = maintenance(&setup_maintenance_token);
    let migration_headers = [bearer(&access), maint];
    let started: MigrationStartResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/migration/start", encode_id_hex(&vault_id)),
            &migration_headers,
            None,
        )
        .await;
    assert_eq!(started.state, MaintenanceOperationState::Uploading);
    assert_eq!(started.expected_revision, 0);
    assert_eq!(started.vault_id, vault_id);
    let operation_segment = encode_id_hex(&started.operation_id);

    // Abort and restart keeps the vault provisioning and issues a new operation.
    client
        .json::<EmptyResponse>(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/abort",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            None,
        )
        .await;
    let aborted_summary: VaultSummary = client
        .json(Method::GET, "/v1/vault", &auth, None)
        .await;
    assert_eq!(aborted_summary.state, VaultState::Provisioning);
    assert_eq!(aborted_summary.current_revision, 0);
    let restarted: MigrationStartResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/migration/start", encode_id_hex(&vault_id)),
            &migration_headers,
            None,
        )
        .await;
    assert_ne!(restarted.operation_id, started.operation_id);
    let operation_segment = encode_id_hex(&restarted.operation_id);

    let heartbeat: MigrationHeartbeatResponse = client
        .json(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/heartbeat",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            None,
        )
        .await;
    assert!(heartbeat.lease_expires_at > 0);

    let manifest = make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        random_array::<16>().expect("manifest mutation"),
        1,
        &dek,
        b"{\"categories\":[],\"tags\":[]}",
    );
    let entry_1 = random_array::<16>().expect("entry 1");
    let entry_2 = random_array::<16>().expect("entry 2");
    let entry_3 = random_array::<16>().expect("entry 3");
    let chunk_0 = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![
            manifest,
            make_record(
                vault_id,
                entry_1,
                RecordKind::Entry,
                Operation::Upsert,
                random_array::<16>().expect("entry 1 mutation"),
                1,
                &dek,
                b"migrated-1",
            ),
        ],
    })
    .expect("serialize chunk 0");
    let chunk_1 = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![
            make_record(
                vault_id,
                entry_2,
                RecordKind::Entry,
                Operation::Upsert,
                random_array::<16>().expect("entry 2 mutation"),
                1,
                &dek,
                b"migrated-2",
            ),
            make_record(
                vault_id,
                entry_3,
                RecordKind::Entry,
                Operation::Upsert,
                random_array::<16>().expect("entry 3 mutation"),
                1,
                &dek,
                b"migrated-3",
            ),
        ],
    })
    .expect("serialize chunk 1");
    client
        .json::<MigrationHeartbeatResponse>(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/heartbeat",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            None,
        )
        .await;
    let upload_0: MigrationChunkResponse = client
        .json(
            Method::PUT,
            &format!(
                "/v1/vault/{}/migration/{}/chunks/0",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            Some(chunk_0.clone()),
        )
        .await;
    assert_eq!(upload_0.sequence, 0);
    assert_eq!(upload_0.received_chunks, 1);
    let upload_0_replay: MigrationChunkResponse = client
        .json(
            Method::PUT,
            &format!(
                "/v1/vault/{}/migration/{}/chunks/0",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            Some(chunk_0),
        )
        .await;
    assert_eq!(upload_0_replay.chunk_hash, upload_0.chunk_hash);
    assert_eq!(upload_0_replay.received_chunks, 1);
    client
        .json::<MigrationHeartbeatResponse>(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/heartbeat",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            None,
        )
        .await;
    let conflicting_chunk_0 = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![make_record(
            vault_id,
            entry_3,
            RecordKind::Entry,
            Operation::Upsert,
            random_array::<16>().expect("conflicting mutation"),
            1,
            &dek,
            b"conflicting-chunk",
        )],
    })
    .expect("serialize conflicting chunk 0");
    client
        .error(
            Method::PUT,
            &format!(
                "/v1/vault/{}/migration/{}/chunks/0",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            Some(conflicting_chunk_0),
            409,
            "chunk_hash_mismatch",
        )
        .await;

    // Let the short lease expire and take over with a fresh maintenance session.
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let reauth_two =
        reauth_maintenance(&client, &access, MaintenancePurpose::Migration).await;
    let maint_two = maintenance(&reauth_two.maintenance_token);
    let second_headers = [bearer(&access), maint_two];
    let taken: MigrationStatusResponse = client
        .json(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/takeover",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            None,
        )
        .await;
    assert_eq!(taken.received_chunks.len(), 1);
    assert_eq!(taken.received_chunks[0].chunk_hash, upload_0.chunk_hash);
    assert_eq!(taken.next_sequence, 1);
    client
        .json::<MigrationHeartbeatResponse>(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/heartbeat",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            None,
        )
        .await;
    client
        .error(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/abort",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            None,
            409,
            "operation_state_conflict",
        )
        .await;
    client
        .error(
            Method::PUT,
            &format!(
                "/v1/vault/{}/migration/{}/chunks/1",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &migration_headers,
            Some(chunk_1.clone()),
            409,
            "operation_state_conflict",
        )
        .await;
    client
        .json::<MigrationHeartbeatResponse>(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/heartbeat",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            None,
        )
        .await;
    let upload_1: MigrationChunkResponse = client
        .json(
            Method::PUT,
            &format!(
                "/v1/vault/{}/migration/{}/chunks/1",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            Some(chunk_1),
        )
        .await;
    assert_eq!(upload_1.received_chunks, 2);

    let status: MigrationStatusResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/migration/{}",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            None,
        )
        .await;
    assert_eq!(status.received_chunks.len(), 2);
    assert_eq!(status.next_sequence, 2);
    assert!(status.missing_sequences.is_empty());
    client
        .json::<MigrationHeartbeatResponse>(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/heartbeat",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            None,
        )
        .await;

    let activate_uri = format!(
        "/v1/vault/{}/migration/{}/activate",
        encode_id_hex(&vault_id),
        operation_segment
    );
    let (activated, activated_concurrent) = tokio::join!(
        client.json::<MigrationActivateResponse>(
            Method::POST,
            &activate_uri,
            &second_headers,
            None
        ),
        client.json::<MigrationActivateResponse>(
            Method::POST,
            &activate_uri,
            &second_headers,
            None
        ),
    );
    for response in [&activated, &activated_concurrent] {
        assert_eq!(response.vault.state, VaultState::Active);
        assert_eq!(response.final_revision, 3);
        assert_eq!(response.revisions_written, 3);
        assert_eq!(response.records_written, 4);
    }
    client
        .error(
            Method::POST,
            &format!(
                "/v1/vault/{}/migration/{}/abort",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            None,
            409,
            "operation_state_conflict",
        )
        .await;
    let completed: MigrationStatusResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/migration/{}",
                encode_id_hex(&vault_id),
                operation_segment
            ),
            &second_headers,
            None,
        )
        .await;
    assert_eq!(completed.state, MaintenanceOperationState::Completed);
    assert_eq!(completed.final_revision, Some(3));

    let fetched: EncryptedRecord = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/{}",
                encode_id_hex(&vault_id),
                encode_id_hex(&entry_1)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(
        fetched.open(&dek).expect("open migrated entry").as_slice(),
        b"migrated-1"
    );
    let snapshot: SnapshotResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=3&limit=10",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(snapshot.records.len(), 4);
    assert!(!snapshot.has_more);
    let delta: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since=0&limit=100",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(delta.next_cursor, 3);
    assert_eq!(delta.records.len(), 4);
    assert_eq!(delta.records.iter().filter(|r| r.change_revision == 1).count(), 1);
    assert_eq!(delta.records.iter().filter(|r| r.change_revision == 2).count(), 2);
    assert_eq!(delta.records.iter().filter(|r| r.change_revision == 3).count(), 1);
    let entry_3_fetched: EncryptedRecord = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/{}",
                encode_id_hex(&vault_id),
                encode_id_hex(&entry_3)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(
        entry_3_fetched
            .open(&dek)
            .expect("open entry 3")
            .as_slice(),
        b"migrated-3"
    );

    drop(client);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

fn record_uri(vault_id: [u8; 16], record_id: [u8; 16]) -> String {
    format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault_id),
        encode_id_hex(&record_id)
    )
}

fn make_entry(
    vault_id: [u8; 16],
    record_id: [u8; 16],
    record_version: u64,
    mutation_id: [u8; 16],
    dek: &[u8; 32],
    plaintext: &[u8],
) -> EncryptedRecord {
    make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        record_version,
        dek,
        plaintext,
    )
}

async fn put_ok(
    client: &Client,
    access_token: &str,
    vault_id: [u8; 16],
    request: &PutRecordRequest,
) -> PutRecordResponse {
    client
        .json(
            Method::PUT,
            &record_uri(vault_id, request.record.record_id),
            &[
                bearer(access_token),
                idempotency(request.record.mutation_id),
            ],
            Some(serde_json::to_vec(request).expect("serialize put request")),
        )
        .await
}

#[tokio::test]
async fn postgres_history_tombstones_idempotency_and_concurrent_cas() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("history");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let client = Client::new(build_router(&backend));
    let vault = create_empty_vault(&client, "Carol").await;
    let access = vault.access_token.clone();
    let vault_id = vault.vault_id;
    let dek = vault.dek;
    let auth = [bearer(&access)];

    let id_a = random_array::<16>().expect("id a");
    let id_b = random_array::<16>().expect("id b");
    let id_c = random_array::<16>().expect("id c");
    let id_d = random_array::<16>().expect("id d");
    for (index, (id, plaintext)) in [
        (id_a, b"a-v1".as_slice()),
        (id_b, b"b-v1".as_slice()),
        (id_c, b"c-v1".as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        let mutation = random_array::<16>().expect("create mutation");
        let record = make_entry(vault_id, id, 1, mutation, &dek, plaintext);
        let response = put_ok(
            &client,
            &access,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record,
            },
        )
        .await;
        assert_eq!(response.vault_revision, 2 + index as u64);
    }

    // A batch updating A and B shares revision 5.
    let batch_mutation = random_array::<16>().expect("batch mutation");
    let batch = BatchWriteRequest {
        mutation_id: batch_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: id_a,
                base_version: 1,
                record: make_entry(vault_id, id_a, 2, batch_mutation, &dek, b"a-v2"),
            },
            BatchChange {
                record_id: id_b,
                base_version: 1,
                record: make_entry(vault_id, id_b, 2, batch_mutation, &dek, b"b-v2"),
            },
        ],
    };
    let batch_response: BatchWriteResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/batches", encode_id_hex(&vault_id)),
            &[bearer(&access), idempotency(batch_mutation)],
            Some(serde_json::to_vec(&batch).expect("serialize batch")),
        )
        .await;
    assert_eq!(batch_response.vault_revision, 5);
    assert_eq!(batch_response.results.len(), 2);

    // A batch with one stale change is rejected atomically and cached as 409.
    let failed_mutation = random_array::<16>().expect("failed mutation");
    let failed_batch = BatchWriteRequest {
        mutation_id: failed_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: id_a,
                base_version: 1,
                record: make_entry(
                    vault_id,
                    id_a,
                    2,
                    failed_mutation,
                    &dek,
                    b"stale-must-not-commit",
                ),
            },
            BatchChange {
                record_id: id_c,
                base_version: 0,
                record: make_entry(
                    vault_id,
                    id_c,
                    1,
                    failed_mutation,
                    &dek,
                    b"c-candidate-must-not-commit",
                ),
            },
        ],
    };
    let failed_headers = [bearer(&access), idempotency(failed_mutation)];
    let failed_body = serde_json::to_vec(&failed_batch).expect("serialize failed batch");
    let batch_uri = format!("/v1/vault/{}/batches", encode_id_hex(&vault_id));
    let (failed_status, _, failed_reply) = client
        .send(
            Method::POST,
            &batch_uri,
            &failed_headers,
            Some(failed_body.clone()),
        )
        .await;
    assert_eq!(failed_status, StatusCode::CONFLICT);
    let conflict: ErrorResponse =
        serde_json::from_slice(&failed_reply).expect("parse failed batch conflict");
    assert_eq!(conflict.code, "version_conflict");
    let conflict_detail = conflict.conflict.expect("conflict detail");
    assert_eq!(conflict_detail.record_id, id_a);
    assert_eq!(conflict_detail.current_version, 2);
    assert_eq!(conflict_detail.current_revision, 5);
    let (replay_status, _, replay_reply) = client
        .send(
            Method::POST,
            &batch_uri,
            &failed_headers,
            Some(failed_body),
        )
        .await;
    assert_eq!(replay_status, StatusCode::CONFLICT);
    assert_eq!(replay_reply, failed_reply);

    let mut altered_batch = failed_batch;
    altered_batch.changes[0].record =
        make_entry(vault_id, id_a, 2, failed_mutation, &dek, b"altered bytes");
    client
        .error(
            Method::POST,
            &batch_uri,
            &failed_headers,
            Some(serde_json::to_vec(&altered_batch).expect("serialize altered batch")),
            409,
            "idempotency_key_reused",
        )
        .await;

    let fetched_a: EncryptedRecord = client
        .json(Method::GET, &record_uri(vault_id, id_a), &auth, None)
        .await;
    assert_eq!(
        fetched_a.open(&dek).expect("open A after failed batch").as_slice(),
        b"a-v2"
    );
    let fetched_c: EncryptedRecord = client
        .json(Method::GET, &record_uri(vault_id, id_c), &auth, None)
        .await;
    assert_eq!(
        fetched_c.open(&dek).expect("open C after failed batch").as_slice(),
        b"c-v1"
    );

    // A validation failure is not cached, so the same key succeeds once fixed.
    let validation_mutation = random_array::<16>().expect("validation mutation");
    let bad_request = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault_id, id_d, 2, validation_mutation, &dek, b"bad-version"),
    };
    client
        .error(
            Method::PUT,
            &record_uri(vault_id, id_d),
            &[bearer(&access), idempotency(validation_mutation)],
            Some(serde_json::to_vec(&bad_request).expect("serialize bad request")),
            400,
            "invalid_record_version",
        )
        .await;
    let fixed = put_ok(
        &client,
        &access,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: make_entry(vault_id, id_d, 1, validation_mutation, &dek, b"d-v1"),
        },
    )
    .await;
    assert_eq!(fixed.vault_revision, 6);

    // Purge A at revision 7 and update B to version 3 at revision 8.
    let purge_mutation = random_array::<16>().expect("purge mutation");
    let purge = make_record(
        vault_id,
        id_a,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        purge_mutation,
        3,
        &dek,
        b"{}",
    );
    let purge_response = put_ok(
        &client,
        &access,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 2,
            record: purge,
        },
    )
    .await;
    assert_eq!(purge_response.vault_revision, 7);
    let b_v3_mutation = random_array::<16>().expect("b v3 mutation");
    let b_v3 = put_ok(
        &client,
        &access,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 2,
            record: make_entry(vault_id, id_b, 3, b_v3_mutation, &dek, b"b-v3"),
        },
    )
    .await;
    assert_eq!(b_v3.vault_revision, 8);
    let head = 8u64;

    // A purged record can never be resurrected.
    let resurrect_mutation = random_array::<16>().expect("resurrect mutation");
    client
        .error(
            Method::PUT,
            &record_uri(vault_id, id_a),
            &[bearer(&access), idempotency(resurrect_mutation)],
            Some(
                serde_json::to_vec(&PutRecordRequest {
                    base_manifest_version: 1,
                    base_version: 3,
                    record: make_entry(
                        vault_id,
                        id_a,
                        4,
                        resurrect_mutation,
                        &dek,
                        b"resurrected",
                    ),
                })
                .expect("serialize resurrect"),
            ),
            409,
            "record_purged",
        )
        .await;

    let manifest_mutation = random_array::<16>().expect("manifest conflict mutation");
    let manifest_conflict = client
        .error(
            Method::PUT,
            &record_uri(vault_id, MANIFEST_RECORD_ID),
            &[bearer(&access), idempotency(manifest_mutation)],
            Some(
                serde_json::to_vec(&PutRecordRequest {
                    base_manifest_version: 0,
                    base_version: 0,
                    record: make_record(
                        vault_id,
                        MANIFEST_RECORD_ID,
                        RecordKind::Manifest,
                        Operation::ManifestUpdate,
                        manifest_mutation,
                        1,
                        &dek,
                        b"{\"categories\":[\"x\"],\"tags\":[]}",
                    ),
                })
                .expect("serialize manifest conflict"),
            ),
            409,
            "manifest_conflict",
        )
        .await;
    let manifest_detail = manifest_conflict
        .conflict
        .expect("manifest conflict detail");
    assert_eq!(manifest_detail.current_version, 1);
    assert_eq!(manifest_detail.current_revision, head);

    // Snapshot at R=3 sees A/B v1 and excludes C and later revisions.
    let mut seen_r3 = Vec::new();
    let mut after = None;
    let mut pages = 0usize;
    loop {
        let uri = match after {
            Some(record_id) => format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=3&after_record_id={}&limit=1",
                encode_id_hex(&vault_id),
                encode_id_hex(&record_id)
            ),
            None => format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=3&limit=1",
                encode_id_hex(&vault_id)
            ),
        };
        let page: SnapshotResponse = client.json(Method::GET, &uri, &auth, None).await;
        assert_eq!(page.snapshot_revision, 3);
        let next = page.next_after_record_id;
        let has_more = page.has_more;
        seen_r3.extend(page.records);
        pages += 1;
        if !has_more {
            break;
        }
        after = next;
        assert!(pages < 10);
    }
    assert_eq!(seen_r3.len(), 3);
    let a_at_3 = seen_r3
        .iter()
        .find(|record| record.record_id == id_a)
        .expect("A at R=3");
    assert_eq!(a_at_3.record_version, 1);
    assert_eq!(
        a_at_3.open(&dek).expect("open A at R=3").as_slice(),
        b"a-v1"
    );
    let b_at_3 = seen_r3
        .iter()
        .find(|record| record.record_id == id_b)
        .expect("B at R=3");
    assert_eq!(b_at_3.record_version, 1);

    let snapshot_r5: SnapshotResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=5&limit=10",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(snapshot_r5.records.len(), 4);
    let a_at_5 = snapshot_r5
        .records
        .iter()
        .find(|record| record.record_id == id_a)
        .expect("A at R=5");
    assert_eq!(a_at_5.record_version, 2);
    assert_eq!(
        a_at_5.open(&dek).expect("open A at R=5").as_slice(),
        b"a-v2"
    );

    let mut head_records = Vec::new();
    let mut after = None;
    let mut pages = 0usize;
    loop {
        let uri = match after {
            Some(record_id) => format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision={head}&after_record_id={}&limit=2",
                encode_id_hex(&vault_id),
                encode_id_hex(&record_id)
            ),
            None => format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision={head}&limit=2",
                encode_id_hex(&vault_id)
            ),
        };
        let page: SnapshotResponse = client.json(Method::GET, &uri, &auth, None).await;
        let next = page.next_after_record_id;
        let has_more = page.has_more;
        head_records.extend(page.records);
        pages += 1;
        if !has_more {
            break;
        }
        after = next;
        assert!(pages < 10);
    }
    assert_eq!(head_records.len(), 5);
    let a_at_head = head_records
        .iter()
        .find(|record| record.record_id == id_a)
        .expect("A at head");
    assert_eq!(a_at_head.record_kind, RecordKind::PurgeTombstone);
    assert_eq!(a_at_head.record_version, 3);
    let b_at_head = head_records
        .iter()
        .find(|record| record.record_id == id_b)
        .expect("B at head");
    assert_eq!(b_at_head.record_version, 3);
    assert_eq!(
        b_at_head.open(&dek).expect("open B at head").as_slice(),
        b"b-v3"
    );
    let d_at_head = head_records
        .iter()
        .find(|record| record.record_id == id_d)
        .expect("D at head");
    assert_eq!(d_at_head.record_version, 1);

    client
        .error(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision={}&limit=10",
                encode_id_hex(&vault_id),
                head + 1
            ),
            &auth,
            None,
            409,
            "snapshot_required",
        )
        .await;
    client
        .error(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision={head}&limit=0",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
            400,
            "invalid_input",
        )
        .await;

    // Delta pages never split one revision even when limit is smaller.
    let delta_one: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since=2&limit=1",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(delta_one.next_cursor, 3);
    assert!(delta_one.has_more);
    assert_eq!(delta_one.records.len(), 1);
    assert_eq!(delta_one.records[0].change_revision, 3);
    let delta_batch: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since=4&limit=1",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(delta_batch.next_cursor, 5);
    assert!(delta_batch.has_more);
    assert_eq!(delta_batch.records.len(), 2);
    assert!(
        delta_batch
            .records
            .iter()
            .all(|record| record.change_revision == 5)
    );
    let delta_head: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since={head}",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert!(delta_head.records.is_empty());
    assert!(!delta_head.has_more);
    assert!(!delta_head.snapshot_required);
    let delta_beyond: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since={}",
                encode_id_hex(&vault_id),
                head + 1
            ),
            &auth,
            None,
        )
        .await;
    assert!(delta_beyond.snapshot_required);
    assert!(delta_beyond.records.is_empty());

    // Two concurrent writers with the same base version: exactly one wins.
    let race_id = random_array::<16>().expect("race id");
    let race_one = random_array::<16>().expect("race one");
    let race_two = random_array::<16>().expect("race two");
    let race_body_one = serde_json::to_vec(&PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault_id, race_id, 1, race_one, &dek, b"race-one"),
    })
    .expect("serialize race one");
    let race_body_two = serde_json::to_vec(&PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault_id, race_id, 1, race_two, &dek, b"race-two"),
    })
    .expect("serialize race two");
    let race_headers_one = [bearer(&access), idempotency(race_one)];
    let race_headers_two = [bearer(&access), idempotency(race_two)];
    let race_uri = record_uri(vault_id, race_id);
    let (race_response_one, race_response_two) = tokio::join!(
        client.send(
            Method::PUT,
            &race_uri,
            &race_headers_one,
            Some(race_body_one)
        ),
        client.send(
            Method::PUT,
            &race_uri,
            &race_headers_two,
            Some(race_body_two)
        ),
    );
    let (status_one, _, bytes_one) = race_response_one;
    let (status_two, _, bytes_two) = race_response_two;
    assert_ne!(status_one, status_two);
    let (winner_bytes, loser_bytes) = if status_one == StatusCode::OK {
        assert_eq!(status_two, StatusCode::CONFLICT);
        (bytes_one, bytes_two)
    } else {
        assert_eq!(status_one, StatusCode::CONFLICT);
        assert_eq!(status_two, StatusCode::OK);
        (bytes_two, bytes_one)
    };
    let winner: PutRecordResponse =
        serde_json::from_slice(&winner_bytes).expect("parse race winner");
    assert_eq!(winner.vault_revision, 9);
    let loser: ErrorResponse =
        serde_json::from_slice(&loser_bytes).expect("parse race loser");
    assert_eq!(loser.code, "version_conflict");
    assert_eq!(
        loser.conflict.expect("race conflict detail").record_id,
        race_id
    );

    let db_pool = PgPool::connect(&db.url)
        .await
        .expect("connect direct verification pool");
    sqlx::query("UPDATE vaults SET min_retained_revision = 3 WHERE id = $1")
        .bind(vault_id.as_slice())
        .execute(&db_pool)
        .await
        .expect("lower retained revision window");
    client
        .error(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=2",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
            409,
            "snapshot_required",
        )
        .await;
    let delta_retained: DeltaResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since=2",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
        )
        .await;
    assert!(delta_retained.snapshot_required);
    assert!(delta_retained.records.is_empty());
    let revisions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM record_revisions WHERE vault_id = $1",
    )
    .bind(vault_id.as_slice())
    .fetch_one(&db_pool)
    .await
    .expect("record revisions count");
    assert_eq!(revisions, 10);
    let outbox_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE vault_id = $1")
            .bind(vault_id.as_slice())
            .fetch_one(&db_pool)
            .await
            .expect("outbox count");
    assert_eq!(outbox_count, 9);
    let tombstone_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM record_tombstones WHERE vault_id = $1 AND record_id = $2",
    )
    .bind(vault_id.as_slice())
    .bind(id_a.as_slice())
    .fetch_one(&db_pool)
    .await
    .expect("tombstone count");
    assert_eq!(tombstone_count, 1);
    let race_revisions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM record_revisions WHERE vault_id = $1 AND record_id = $2",
    )
    .bind(vault_id.as_slice())
    .bind(race_id.as_slice())
    .fetch_one(&db_pool)
    .await
    .expect("race revisions count");
    assert_eq!(race_revisions, 1);
    db_pool.close().await;

    drop(client);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_setup_token_ttl_and_expired_cleanup() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("setup-ttl");
    let setup = setup_bytes();
    let config = ServerConfig {
        setup_ttl_seconds: 2,
        ..ServerConfig::default()
    };
    let backend = connect_backend_with_config(&db.url, &log_dir, &setup, config).await;
    let client = Client::new(build_router(&backend));

    let (_pending, request) = registration_start(PASSWORD).expect("registration start");
    let started: RegisterStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/register/start",
            &[],
            Some(
                serde_json::to_vec(&RegisterStartRequest {
                    username: "TempUser".into(),
                    slot_type: SlotType::Master,
                    request,
                    setup_id: None,
                })
                .expect("serialize register start"),
            ),
        )
        .await;
    let setup_token = started.setup_token.clone().expect("setup token");
    let status: SetupStatusResponse = client
        .json(
            Method::GET,
            &format!("/v1/setup/{}", started.setup_id),
            &[bearer(&setup_token)],
            None,
        )
        .await;
    assert_eq!(status.state, SetupState::Provisioning);
    assert!(!status.has_master_credential);
    client
        .error(
            Method::GET,
            &format!("/v1/setup/{}", started.setup_id),
            &[bearer("wrong-setup-token")],
            None,
            401,
            "invalid_credentials",
        )
        .await;

    tokio::time::sleep(Duration::from_millis(2100)).await;
    client
        .error(
            Method::GET,
            &format!("/v1/setup/{}", started.setup_id),
            &[bearer(&setup_token)],
            None,
            409,
            "registration_not_started",
        )
        .await;
    client
        .error(
            Method::POST,
            &format!("/v1/setup/{}/abort", started.setup_id),
            &[bearer(&setup_token)],
            None,
            409,
            "registration_not_started",
        )
        .await;

    let db_pool = PgPool::connect(&db.url)
        .await
        .expect("connect direct verification pool");
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM setup_operations")
        .fetch_one(&db_pool)
        .await
        .expect("setup operation count");
    assert_eq!(remaining, 0);
    db_pool.close().await;

    drop(client);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_refresh_reuse_outside_grace_revokes_session_family() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("refresh-reuse");
    let setup = setup_bytes();
    let config = ServerConfig {
        refresh_grace_seconds: 0,
        ..ServerConfig::default()
    };
    let backend = connect_backend_with_config(&db.url, &log_dir, &setup, config).await;
    let client = Client::new(build_router(&backend));
    let vault = create_empty_vault(&client, "Dave").await;
    let auth = [bearer(&vault.access_token)];

    let rotated: RefreshResponse = client
        .json(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: vault.refresh_token.clone(),
                })
                .expect("serialize refresh"),
            ),
        )
        .await;
    assert_ne!(rotated.access_token, vault.access_token);
    assert_ne!(rotated.refresh_token, vault.refresh_token);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: vault.refresh_token.clone(),
                })
                .expect("serialize reused refresh"),
            ),
            401,
            "session_revoked",
        )
        .await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&rotated.access_token)],
            None,
            401,
            "session_revoked",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: rotated.refresh_token.clone(),
                })
                .expect("serialize rotated refresh"),
            ),
            401,
            "session_revoked",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/logout",
            &auth,
            None,
            401,
            "unauthorized",
        )
        .await;

    let db_pool = PgPool::connect(&db.url)
        .await
        .expect("connect direct verification pool");
    let revoked_reason: Option<String> = sqlx::query_scalar(
        "SELECT revoked_reason FROM sessions WHERE revoked_at IS NOT NULL LIMIT 1",
    )
    .fetch_one(&db_pool)
    .await
    .expect("revoked session reason");
    assert_eq!(revoked_reason.as_deref(), Some("refresh_token_reuse"));
    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL",
    )
    .fetch_one(&db_pool)
    .await
    .expect("active sessions count");
    assert_eq!(active_sessions, 0);
    db_pool.close().await;

    drop(client);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_refresh_grace_retries_keep_fixed_deadline() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("grace-fixed");
    let setup = setup_bytes();
    let config = ServerConfig {
        refresh_grace_seconds: 2,
        ..ServerConfig::default()
    };
    let backend = connect_backend_with_config(&db.url, &log_dir, &setup, config).await;
    let client = Client::new(build_router(&backend));
    let vault = create_empty_vault(&client, "Grace").await;
    let db_pool = PgPool::connect(&db.url)
        .await
        .expect("connect direct verification pool");

    let initial = vault.refresh_token.clone();
    let first: RefreshResponse = client
        .json(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: initial.clone(),
                })
                .expect("serialize refresh"),
            ),
        )
        .await;
    let deadline: i64 = sqlx::query_scalar("SELECT refresh_grace_until FROM sessions LIMIT 1")
        .fetch_one(&db_pool)
        .await
        .expect("grace deadline");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let grace_one: RefreshResponse = client
        .json(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: initial.clone(),
                })
                .expect("serialize grace refresh"),
            ),
        )
        .await;
    let (deadline_one, previous): (i64, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT refresh_grace_until, previous_refresh_token_hash FROM sessions LIMIT 1",
    )
    .fetch_one(&db_pool)
    .await
    .expect("grace deadline after retry");
    assert_eq!(deadline_one, deadline);
    assert!(previous.is_none(), "grace retry must consume previous token");
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: initial,
                })
                .expect("serialize replayed refresh"),
            ),
            401,
            "invalid_token",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: first.refresh_token,
                })
                .expect("serialize first rotation replay"),
            ),
            401,
            "invalid_token",
        )
        .await;
    client
        .json::<VaultSummary>(
            Method::GET,
            "/v1/vault",
            &[bearer(&grace_one.access_token)],
            None,
        )
        .await;
    let rotated: RefreshResponse = client
        .json(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: grace_one.refresh_token,
                })
                .expect("serialize rotated refresh"),
            ),
        )
        .await;
    client
        .json::<VaultSummary>(
            Method::GET,
            "/v1/vault",
            &[bearer(&rotated.access_token)],
            None,
        )
        .await;

    db_pool.close().await;
    drop(client);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_duplicate_vault_id_and_delete_provisioning_account() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("delete-account");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let client = Client::new(router);

    let registered = register_credentials(&client, "Eve").await;
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let setup_finished: SetupFinishResponse = client
        .json(
            Method::POST,
            &format!("/v1/setup/{}/finish", registered.setup_id),
            &[bearer(&registered.setup_token)],
            Some(
                serde_json::to_vec(&SetupFinishRequest {
                    mode: SetupMode::Migration,
                    vault_id,
                    slots: vec![
                        make_slot(
                            &registered.master_export,
                            vault_id,
                            SlotType::Master,
                            &dek,
                        ),
                        make_slot(
                            &registered.recovery_export,
                            vault_id,
                            SlotType::Recovery,
                            &dek,
                        ),
                    ],
                    initial_manifest: None,
                })
                .expect("serialize migration setup"),
            ),
        )
        .await;
    let setup_maintenance = setup_finished
        .maintenance_token
        .clone()
        .expect("setup maintenance token");
    let (login, _) = login_http(&client, "Eve", PASSWORD, SlotType::Master, "pg-delete-1").await;
    let access = login.access_token.clone();
    let refresh = login.refresh_token.clone();
    let auth = [bearer(&access)];

    let other = register_credentials(&client, "Frank").await;
    client
        .error(
            Method::POST,
            &format!("/v1/setup/{}/finish", other.setup_id),
            &[bearer(&other.setup_token)],
            Some(
                serde_json::to_vec(&SetupFinishRequest {
                    mode: SetupMode::Migration,
                    vault_id,
                    slots: vec![
                        make_slot(&other.master_export, vault_id, SlotType::Master, &dek),
                        make_slot(&other.recovery_export, vault_id, SlotType::Recovery, &dek),
                    ],
                    initial_manifest: None,
                })
                .expect("serialize duplicate vault setup"),
            ),
            409,
            "vault_id_taken",
        )
        .await;
    let summary: VaultSummary = client.json(Method::GET, "/v1/vault", &auth, None).await;
    assert_eq!(summary.vault_id, vault_id);
    assert_eq!(summary.state, VaultState::Provisioning);
    let ws_ticket: WsTicketResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/ws-ticket", encode_id_hex(&vault_id)),
            &auth,
            None,
        )
        .await;
    assert!(!ws_ticket.ticket.is_empty());
    let mut ws = connect_ws_pg(server.addr, vault_id, &ws_ticket.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);
    let verify_pool = PgPool::connect(&db.url)
        .await
        .expect("connect cascade verification pool");
    let before_delete: (i64, i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM ws_tickets WHERE vault_id = $1),
            (SELECT COUNT(*) FROM vault_state_events WHERE vault_id = $1),
            (SELECT COUNT(*) FROM outbox WHERE vault_id = $1)",
    )
    .bind(vault_id.as_slice())
    .fetch_one(&verify_pool)
    .await
    .expect("cascade rows before delete");
    assert_eq!(before_delete.0, 1);
    assert!(before_delete.1 >= 1);
    assert_eq!(before_delete.2, 0);

    client
        .error(
            Method::DELETE,
            "/v1/account",
            &[bearer(&access), maintenance(&setup_maintenance)],
            Some(
                serde_json::to_vec(&DeleteAccountRequest { confirm: false })
                    .expect("serialize declined deletion"),
            ),
            400,
            "invalid_input",
        )
        .await;
    client
        .error(
            Method::DELETE,
            "/v1/account",
            &auth,
            Some(
                serde_json::to_vec(&DeleteAccountRequest { confirm: true })
                    .expect("serialize unauthenticated deletion"),
            ),
            401,
            "maintenance_token_invalid",
        )
        .await;
    client
        .json::<EmptyResponse>(
            Method::DELETE,
            "/v1/account",
            &[bearer(&access), maintenance(&setup_maintenance)],
            Some(
                serde_json::to_vec(&DeleteAccountRequest { confirm: true })
                    .expect("serialize confirmed deletion"),
            ),
        )
        .await;
    expect_ws_close_pg(&mut ws, 1008, "session_revoked").await;
    wait_for_hub_disconnect(&backend).await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &auth,
            None,
            401,
            "unauthorized",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: refresh,
                })
                .expect("serialize deleted account refresh"),
            ),
            401,
            "invalid_token",
        )
        .await;
    let after_delete: (i64, i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM ws_tickets WHERE vault_id = $1),
            (SELECT COUNT(*) FROM vault_state_events WHERE vault_id = $1),
            (SELECT COUNT(*) FROM outbox WHERE vault_id = $1)",
    )
    .bind(vault_id.as_slice())
    .fetch_one(&verify_pool)
    .await
    .expect("cascade rows after delete");
    assert_eq!(after_delete, (0, 0, 0));
    verify_pool.close().await;

    // The username is released for a new account.
    let recreated = create_empty_vault(&client, "Eve").await;
    assert_eq!(recreated.vault_id.len(), 16);
    let active_maintenance =
        reauth_maintenance(&client, &recreated.access_token, MaintenancePurpose::Import).await;
    client
        .error(
            Method::DELETE,
            "/v1/account",
            &[
                bearer(&recreated.access_token),
                maintenance(&active_maintenance.maintenance_token),
            ],
            Some(
                serde_json::to_vec(&DeleteAccountRequest { confirm: true })
                    .expect("serialize active deletion"),
            ),
            400,
            "invalid_input",
        )
        .await;

    drop(ws);
    drop(client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_snapshot_isolation_and_cross_account_rejection() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("snapshot-isolation");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let client = Client::new(build_router(&backend));
    let alice = create_empty_vault(&client, "Alice").await;
    let bob = create_empty_vault(&client, "Bob").await;
    let alice_auth = [bearer(&alice.access_token)];
    let bob_auth = [bearer(&bob.access_token)];
    let vault_id = alice.vault_id;
    let dek = alice.dek;
    let mut ids = Vec::new();
    for index in 0..4u8 {
        let id = random_array::<16>().expect("entry id");
        ids.push(id);
        let mutation = random_array::<16>().expect("create mutation");
        let plaintext = format!("entry-{index}-v1");
        let response = put_ok(
            &client,
            &alice.access_token,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: make_entry(
                    vault_id,
                    id,
                    1,
                    mutation,
                    &dek,
                    plaintext.as_bytes(),
                ),
            },
        )
        .await;
        assert_eq!(response.vault_revision, 2 + u64::from(index));
    }

    let snapshot_uri = format!(
        "/v1/vault/{}/records/snapshot",
        encode_id_hex(&vault_id)
    );
    let first_page: SnapshotResponse = client
        .json(
            Method::GET,
            &format!("{snapshot_uri}?snapshot_revision=5&limit=2"),
            &alice_auth,
            None,
        )
        .await;
    assert_eq!(first_page.records.len(), 2);
    assert!(first_page.has_more);
    let cursor = first_page
        .next_after_record_id
        .expect("first snapshot cursor");
    let target_index = ids
        .iter()
        .position(|id| first_page.records.iter().all(|record| record.record_id != *id))
        .expect("target outside first page");
    let target = ids[target_index];
    let target_plaintext_v1 = format!("entry-{target_index}-v1");
    let update_mutation = random_array::<16>().expect("update mutation");
    let updated = put_ok(
        &client,
        &alice.access_token,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 1,
            record: make_entry(vault_id, target, 2, update_mutation, &dek, b"target-v2"),
        },
    )
    .await;
    assert_eq!(updated.vault_revision, 6);

    let second_page: SnapshotResponse = client
        .json(
            Method::GET,
            &format!(
                "{snapshot_uri}?snapshot_revision=5&after_record_id={}&limit=10",
                encode_id_hex(&cursor)
            ),
            &alice_auth,
            None,
        )
        .await;
    assert_eq!(second_page.records.len(), 3);
    assert!(!second_page.has_more);
    let target_at_5 = second_page
        .records
        .iter()
        .find(|record| record.record_id == target)
        .expect("target in R5 snapshot");
    assert_eq!(target_at_5.record_version, 1);
    assert_eq!(
        target_at_5.open(&dek).expect("open R5 target").as_slice(),
        target_plaintext_v1.as_bytes()
    );
    let snapshot_at_6: SnapshotResponse = client
        .json(
            Method::GET,
            &format!("{snapshot_uri}?snapshot_revision=6&limit=10"),
            &alice_auth,
            None,
        )
        .await;
    assert_eq!(snapshot_at_6.records.len(), 5);
    let target_at_6 = snapshot_at_6
        .records
        .iter()
        .find(|record| record.record_id == target)
        .expect("target in R6 snapshot");
    assert_eq!(target_at_6.record_version, 2);
    assert_eq!(
        target_at_6.open(&dek).expect("open R6 target").as_slice(),
        b"target-v2"
    );

    let alice_vault_segment = encode_id_hex(&vault_id);
    let target_uri = format!(
        "/v1/vault/{}/records/{}",
        alice_vault_segment,
        encode_id_hex(&target)
    );
    client
        .error(
            Method::GET,
            &format!("/v1/vault/{alice_vault_segment}"),
            &bob_auth,
            None,
            404,
            "vault_not_found",
        )
        .await;
    client
        .error(
            Method::GET,
            &format!("/v1/vault/{alice_vault_segment}/key-slots"),
            &bob_auth,
            None,
            404,
            "vault_not_found",
        )
        .await;
    client
        .error(Method::GET, &target_uri, &bob_auth, None, 404, "vault_not_found")
        .await;
    client
        .error(
            Method::GET,
            &format!("{snapshot_uri}?snapshot_revision=5"),
            &bob_auth,
            None,
            404,
            "vault_not_found",
        )
        .await;
    client
        .error(
            Method::GET,
            &format!(
                "/v1/vault/{alice_vault_segment}/records/delta?since=0"
            ),
            &bob_auth,
            None,
            404,
            "vault_not_found",
        )
        .await;
    let cross_mutation = random_array::<16>().expect("cross mutation");
    client
        .error(
            Method::PUT,
            &target_uri,
            &[bearer(&bob.access_token), idempotency(cross_mutation)],
            Some(
                serde_json::to_vec(&PutRecordRequest {
                    base_manifest_version: 1,
                    base_version: 2,
                    record: make_entry(
                        vault_id,
                        target,
                        3,
                        cross_mutation,
                        &dek,
                        b"cross-account",
                    ),
                })
                .expect("serialize cross-account put"),
            ),
            404,
            "vault_not_found",
        )
        .await;
    let bob_summary: VaultSummary = client
        .json(Method::GET, "/v1/vault", &bob_auth, None)
        .await;
    assert_eq!(bob_summary.vault_id, bob.vault_id);
    assert_eq!(bob_summary.current_revision, 1);

    drop(client);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_credential_rotation_and_devices() {
    const NEW_MASTER: &[u8] = b"rotated postgres master password";
    const NEW_RECOVERY: &[u8] = b"rotated postgres recovery code";
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("rotation-devices");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let client = Client::new(build_router(&backend));
    let vault = create_empty_vault(&client, "Alice").await;

    let maint = reauth_maintenance_with_password(
        &client,
        &vault.access_token,
        PASSWORD,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let (pending, request) = registration_start(NEW_MASTER).expect("rotation registration start");
    let started: RotateStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/master/rotate/start",
            &[bearer(&vault.access_token), maintenance(&maint.maintenance_token)],
            Some(
                serde_json::to_vec(&RotateStartRequest { request })
                    .expect("serialize rotate start"),
            ),
        )
        .await;
    client
        .error(
            Method::GET,
            &format!(
                "/v1/auth/opaque/credentials/master/rotate/{}",
                encode_id_hex(&started.rotation_id)
            ),
            &[bearer(&vault.access_token)],
            None,
            409,
            "operation_state_conflict",
        )
        .await;
    let registered = registration_finish(pending, NEW_MASTER, &started.message)
        .expect("rotation registration finish");
    let new_master_slot = KeySlot::seal_dek(
        &registered.export_key,
        vault.vault_id,
        SlotType::Master,
        2,
        1,
        2,
        &vault.dek,
    )
    .expect("seal rotated master slot");
    let rotated: RotateFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/master/rotate/finish",
            &[bearer(&vault.access_token), maintenance(&maint.maintenance_token)],
            Some(
                serde_json::to_vec(&RotateFinishRequest {
                    rotation_id: started.rotation_id,
                    upload: registered.upload,
                    slot: new_master_slot.clone(),
                    expected_credential_generation: 1,
                    expected_slot_generation: 1,
                    expected_key_version: 1,
                })
                .expect("serialize rotate finish"),
            ),
        )
        .await;
    assert_eq!(rotated.vault.password_generation, 2);
    assert_eq!(rotated.vault.recovery_generation, 1);
    assert_eq!(rotated.slot.credential_generation, 2);
    assert_eq!(rotated.slot.slot_generation, 2);

    client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&vault.access_token)],
            None,
            401,
            "session_revoked",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: vault.refresh_token.clone(),
                })
                .expect("serialize revoked refresh"),
            ),
            401,
            "session_revoked",
        )
        .await;
    let (old_pending, old_request) = login_start(PASSWORD).expect("old password login start");
    let old_started: LoginStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/start",
            &[],
            Some(
                serde_json::to_vec(&LoginStartRequest {
                    username: "Alice".into(),
                    slot_type: SlotType::Master,
                    request: old_request,
                })
                .expect("serialize old login start"),
            ),
        )
        .await;
    if let Ok(old_finished) = login_finish(old_pending, PASSWORD, &old_started.message) {
        client
            .error(
                Method::POST,
                "/v1/auth/opaque/login/finish",
                &[],
                Some(
                    serde_json::to_vec(&LoginFinishRequest {
                        login_id: old_started.login_id,
                        finalization: old_finished.finalization,
                        device_id: Some("pg-old-master".into()),
                        device_name: Some("Old Master".into()),
                    })
                    .expect("serialize old login finish"),
                ),
                401,
                "invalid_credentials",
            )
            .await;
    }

    let (new_master, new_master_export) = login_http_with_name(
        &client,
        "Alice",
        NEW_MASTER,
        SlotType::Master,
        "pg-rotated-master",
        "Rotated Master",
    )
    .await;
    assert_eq!(
        rotated
            .slot
            .open_dek(&new_master_export)
            .expect("open rotated master slot")
            .as_slice(),
        vault.dek
    );
    let status: RotateFinishResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/auth/opaque/credentials/master/rotate/{}",
                encode_id_hex(&rotated.rotation_id)
            ),
            &[bearer(&new_master.access_token)],
            None,
        )
        .await;
    assert_eq!(status, rotated);

    let (old_recovery_session, _) = login_http_with_name(
        &client,
        "Alice",
        RECOVERY,
        SlotType::Recovery,
        "pg-old-recovery",
        "Old Recovery",
    )
    .await;
    let rec_maint = reauth_maintenance_with_password(
        &client,
        &new_master.access_token,
        NEW_MASTER,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let (rec_pending, rec_request) =
        registration_start(NEW_RECOVERY).expect("recovery rotation registration start");
    let rec_started: RotateStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/recovery/rotate/start",
            &[
                bearer(&new_master.access_token),
                maintenance(&rec_maint.maintenance_token),
            ],
            Some(
                serde_json::to_vec(&RotateStartRequest {
                    request: rec_request,
                })
                .expect("serialize recovery rotate start"),
            ),
        )
        .await;
    let rec_registered = registration_finish(rec_pending, NEW_RECOVERY, &rec_started.message)
        .expect("recovery rotation registration finish");
    let new_recovery_slot = KeySlot::seal_dek(
        &rec_registered.export_key,
        vault.vault_id,
        SlotType::Recovery,
        2,
        1,
        2,
        &vault.dek,
    )
    .expect("seal rotated recovery slot");
    let rec_upload = rec_registered.upload.clone();
    let rec_slot = new_recovery_slot.clone();
    let (pending_master_login, pending_login_request) =
        login_start(NEW_MASTER).expect("pending master login start");
    let pending_login_started: LoginStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/start",
            &[],
            Some(
                serde_json::to_vec(&LoginStartRequest {
                    username: "Alice".into(),
                    slot_type: SlotType::Master,
                    request: pending_login_request,
                })
                .expect("serialize pending login start"),
            ),
        )
        .await;
    let (pending_master_reauth, pending_reauth_request) =
        login_start(NEW_MASTER).expect("pending master reauth start");
    let pending_reauth_started: ReauthStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/reauth/start",
            &[bearer(&new_master.access_token)],
            Some(
                serde_json::to_vec(&ReauthStartRequest {
                    slot_type: SlotType::Master,
                    request: pending_reauth_request,
                    purpose: MaintenancePurpose::CredentialRotation,
                })
                .expect("serialize pending reauth start"),
            ),
        )
        .await;
    let rec_rotated: RotateFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/recovery/rotate/finish",
            &[
                bearer(&new_master.access_token),
                maintenance(&rec_maint.maintenance_token),
            ],
            Some(
                serde_json::to_vec(&RotateFinishRequest {
                    rotation_id: rec_started.rotation_id,
                    upload: rec_upload.clone(),
                    slot: rec_slot.clone(),
                    expected_credential_generation: 1,
                    expected_slot_generation: 1,
                    expected_key_version: 1,
                })
                .expect("serialize recovery rotate finish"),
            ),
        )
        .await;
    assert_eq!(rec_rotated.vault.password_generation, 2);
    assert_eq!(rec_rotated.vault.recovery_generation, 2);
    client
        .error(
            Method::POST,
            "/v1/auth/opaque/credentials/recovery/rotate/finish",
            &[
                bearer(&new_master.access_token),
                maintenance(&rec_maint.maintenance_token),
            ],
            Some(
                serde_json::to_vec(&RotateFinishRequest {
                    rotation_id: rec_started.rotation_id,
                    upload: rec_upload,
                    slot: rec_slot,
                    expected_credential_generation: 99,
                    expected_slot_generation: 1,
                    expected_key_version: 1,
                })
                .expect("serialize mismatched recovery rotate finish"),
            ),
            409,
            "operation_state_conflict",
        )
        .await;
    let pending_login_finished = login_finish(
        pending_master_login,
        NEW_MASTER,
        &pending_login_started.message,
    )
    .expect("pending master login client finish");
    let pending_session: LoginFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/finish",
            &[],
            Some(
                serde_json::to_vec(&LoginFinishRequest {
                    login_id: pending_login_started.login_id,
                    finalization: pending_login_finished.finalization,
                    device_id: Some("pg-pending-master".into()),
                    device_name: Some("Pending Master".into()),
                })
                .expect("serialize pending login finish"),
            ),
        )
        .await;
    let pending_reauth_finished = login_finish(
        pending_master_reauth,
        NEW_MASTER,
        &pending_reauth_started.message,
    )
    .expect("pending master reauth client finish");
    let _: ReauthFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/reauth/finish",
            &[bearer(&new_master.access_token)],
            Some(
                serde_json::to_vec(&ReauthFinishRequest {
                    login_id: pending_reauth_started.login_id,
                    finalization: pending_reauth_finished.finalization,
                })
                .expect("serialize pending reauth finish"),
            ),
        )
        .await;
    let summary: VaultSummary = client
        .json(
            Method::GET,
            "/v1/vault",
            &[bearer(&new_master.access_token)],
            None,
        )
        .await;
    assert_eq!(summary.recovery_generation, 2);
    client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&old_recovery_session.access_token)],
            None,
            401,
            "session_revoked",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: old_recovery_session.refresh_token.clone(),
                })
                .expect("serialize old recovery refresh"),
            ),
            401,
            "session_revoked",
        )
        .await;
    let (new_recovery, new_recovery_export) = login_http_with_name(
        &client,
        "Alice",
        NEW_RECOVERY,
        SlotType::Recovery,
        "pg-rotated-recovery",
        "Rotated Recovery",
    )
    .await;
    assert_eq!(
        rec_rotated
            .slot
            .open_dek(&new_recovery_export)
            .expect("open rotated recovery slot")
            .as_slice(),
        vault.dek
    );

    let (second_device, _) = login_http_with_name(
        &client,
        "Alice",
        NEW_MASTER,
        SlotType::Master,
        "pg-second-device",
        "Second Device",
    )
    .await;
    let devices: DevicesResponse = client
        .json(
            Method::GET,
            "/v1/devices",
            &[bearer(&new_master.access_token)],
            None,
        )
        .await;
    assert_eq!(devices.devices.len(), 4);
    assert_eq!(
        devices
            .devices
            .iter()
            .filter(|device| device.current)
            .map(|device| device.session_id)
            .collect::<Vec<_>>(),
        vec![new_master.session_id]
    );
    assert!(devices.devices.iter().any(|device| {
        device.session_id == second_device.session_id
            && device.device_id == "pg-second-device"
            && device.device_name == "Second Device"
    }));
    assert!(devices.devices.iter().any(|device| {
        device.session_id == new_recovery.session_id && device.slot_type == SlotType::Recovery
    }));
    assert!(devices.devices.iter().any(|device| {
        device.session_id == pending_session.session_id
            && device.device_id == "pg-pending-master"
    }));
    client
        .json::<EmptyResponse>(
            Method::DELETE,
            &format!("/v1/devices/{}", encode_id_hex(&second_device.session_id)),
            &[bearer(&new_master.access_token)],
            None,
        )
        .await;
    client
        .json::<EmptyResponse>(
            Method::DELETE,
            &format!("/v1/devices/{}", encode_id_hex(&second_device.session_id)),
            &[bearer(&new_master.access_token)],
            None,
        )
        .await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&second_device.access_token)],
            None,
            401,
            "session_revoked",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: second_device.refresh_token.clone(),
                })
                .expect("serialize removed device refresh"),
            ),
            401,
            "session_revoked",
        )
        .await;
    let bob = create_empty_vault(&client, "Bob").await;
    client
        .error(
            Method::DELETE,
            &format!("/v1/devices/{}", encode_id_hex(&new_recovery.session_id)),
            &[bearer(&bob.access_token)],
            None,
            404,
            "session_not_found",
        )
        .await;

    let verify_pool = PgPool::connect(&db.url)
        .await
        .expect("connect verification pool");
    let rotation_state: String = sqlx::query_scalar(
        "SELECT state FROM credential_rotations WHERE id = $1",
    )
    .bind(rotated.rotation_id.as_slice())
    .fetch_one(&verify_pool)
    .await
    .expect("rotation state");
    assert_eq!(rotation_state, "active");
    let stored_result: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT result FROM credential_rotations WHERE id = $1",
    )
    .bind(rotated.rotation_id.as_slice())
    .fetch_one(&verify_pool)
    .await
    .expect("rotation result");
    assert!(stored_result.is_some());
    let slot_generations: Vec<i64> = sqlx::query_scalar(
        "SELECT slot_generation FROM key_slots WHERE vault_id = $1 ORDER BY slot_type",
    )
    .bind(vault.vault_id.as_slice())
    .fetch_all(&verify_pool)
    .await
    .expect("slot generations");
    assert_eq!(slot_generations, vec![2, 2]);
    let (active_credentials, revoked_credentials): (i64, i64) = sqlx::query_as(
        "SELECT
            COUNT(*) FILTER (WHERE c.status = 'active'),
            COUNT(*) FILTER (WHERE c.status = 'revoked')
         FROM auth_credentials c
         JOIN accounts a ON a.id = c.account_id
         WHERE a.username_normalized = 'alice'",
    )
    .fetch_one(&verify_pool)
    .await
    .expect("credential counts");
    assert_eq!((active_credentials, revoked_credentials), (2, 2));
    verify_pool.close().await;

    drop(client);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}



async fn issue_ticket_pg(
    client: &Client,
    access: &str,
    vault_id: [u8; 16],
) -> WsTicketResponse {
    client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/ws-ticket", encode_id_hex(&vault_id)),
            &[bearer(access)],
            None,
        )
        .await
}

fn assert_ws_rejected(result: Result<WsConnect, common::WsConnectError>, status: u16, code: &str) {
    match result.expect("WebSocket connect result") {
        WsConnect::Rejected(rejection) => {
            assert_eq!(
                rejection.status,
                status,
                "unexpected rejection body: {}",
                String::from_utf8_lossy(&rejection.body)
            );
            let error = rejection.json();
            assert_eq!(error.code, code);
        }
        WsConnect::Connected(_) => panic!("expected WebSocket rejection {status} {code}"),
    }
}

async fn connect_ws_pg(addr: std::net::SocketAddr, vault_id: [u8; 16], ticket: &str) -> WsClient {
    match ws_connect(
        addr,
        &format!("/v1/vault/{}/ws", encode_id_hex(&vault_id)),
        &[bearer(ticket)],
        Duration::from_secs(5),
    )
    .await
    .expect("WebSocket connect request")
    {
        WsConnect::Connected(client) => client,
        WsConnect::Rejected(rejection) => panic!(
            "unexpected WebSocket rejection {}: {}",
            rejection.status,
            String::from_utf8_lossy(&rejection.body)
        ),
    }
}

async fn next_notification_pg(ws: &mut WsClient) -> (String, VaultNotification) {
    let text = ws
        .next_text(Duration::from_secs(5))
        .await
        .expect("WebSocket notification");
    let parsed = serde_json::from_str(&text).expect("notification JSON");
    (text, parsed)
}

async fn expect_no_ws_message(ws: &mut WsClient, wait: Duration) {
    match ws.next_text(wait).await {
        Err(WsReadError::Timeout) => {}
        Ok(text) => panic!("unexpected WebSocket message: {text}"),
        Err(other) => panic!("unexpected WebSocket read error: {other}"),
    }
}

async fn wait_for_hub_connection_count(backend: &PostgresBackend, expected: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if backend.notification_hub().connection_count() == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "WebSocket connection count {}, expected {expected}",
            backend.notification_hub().connection_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_hub_disconnect(backend: &PostgresBackend) {
    wait_for_hub_connection_count(backend, 0).await;
}

async fn expect_ws_close_pg(ws: &mut WsClient, expected_code: u16, expected_reason: &str) {
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        ws.next_close(Duration::from_secs(5)),
    )
    .await
    .expect("websocket close timeout");
    match outcome {
        Ok((code, reason)) => {
            assert_eq!(code, expected_code, "unexpected close code");
            assert_eq!(reason, expected_reason, "unexpected close reason");
        }
        Err(other) => panic!(
            "expected close {expected_code}/{expected_reason}, got {other:?}"
        ),
    }
}

async fn put_entry_pg(
    client: &Client,
    access_token: &str,
    vault_id: [u8; 16],
    dek: &[u8; 32],
    plaintext: &[u8],
) -> PutRecordResponse {
    let record_id = random_array::<16>().expect("record id");
    let mutation_id = random_array::<16>().expect("mutation id");
    let put = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault_id, record_id, 1, mutation_id, dek, plaintext),
    };
    put_ok(client, access_token, vault_id, &put).await
}

async fn expect_changed_pg(ws: &mut WsClient, vault_id: [u8; 16], revision: u64) {
    let (_, notification) = next_notification_pg(ws).await;
    match notification {
        VaultNotification::VaultChanged {
            vault_id: notified_vault,
            latest_revision,
            ..
        } => {
            assert_eq!(notified_vault, vault_id);
            assert_eq!(latest_revision, revision);
        }
        other => panic!("unexpected notification: {other:?}"),
    }
}

async fn wait_for_pending_events_drained(pool: &PgPool, vault_id: [u8; 16]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let pending: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM outbox WHERE vault_id = $1 AND published_at IS NULL)
                  + (SELECT COUNT(*) FROM vault_state_events
                     WHERE vault_id = $1 AND published_at IS NULL)",
        )
        .bind(vault_id.as_slice())
        .fetch_one(pool)
        .await
        .expect("pending notification count");
        if pending == 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pending notifications were not published in time"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn postgres_ws_tickets_notifications_reconnect_and_validation() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("ws-notify");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let client = Client::new(router);
    let pool = PgPool::connect(&db.url)
        .await
        .expect("connect verification pool");

    let vault = create_empty_vault(&client, "WsPg").await;
    let vault_hex = encode_id_hex(&vault.vault_id);
    wait_for_pending_events_drained(&pool, vault.vault_id).await;
    let summary: VaultSummary = client
        .json(
            Method::GET,
            &format!("/v1/vault/{vault_hex}"),
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    assert_eq!(summary.state, VaultState::Active);
    assert_eq!(summary.current_revision, 1);
    let restore_epoch = summary.restore_epoch;

    // Ticket endpoint validation: missing auth, invalid token, strict body,
    // forbidden query, and cross-vault rejection.
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket"),
            &[],
            None,
            401,
            "unauthorized",
        )
        .await;
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket"),
            &[bearer("not-a-real-token")],
            None,
            401,
            "unauthorized",
        )
        .await;
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket"),
            &[bearer(&vault.access_token)],
            Some(b"{\"unexpected\":true}".to_vec()),
            400,
            "invalid_input",
        )
        .await;
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket?ticket=ignored"),
            &[bearer(&vault.access_token)],
            None,
            400,
            "invalid_input",
        )
        .await;
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket?"),
            &[bearer(&vault.access_token)],
            None,
            400,
            "invalid_input",
        )
        .await;
    let other_vault = create_empty_vault(&client, "WsPgOther").await;
    client
        .error(
            Method::POST,
            &format!(
                "/v1/vault/{}/ws-ticket",
                encode_id_hex(&other_vault.vault_id)
            ),
            &[bearer(&vault.access_token)],
            None,
            404,
            "vault_not_found",
        )
        .await;
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket"),
            &[bearer(&other_vault.access_token)],
            None,
            404,
            "vault_not_found",
        )
        .await;

    let first = issue_ticket_pg(&client, &vault.access_token, vault.vault_id).await;
    let first_text = first.ticket.clone();
    assert!(!first.ticket.is_empty());
    assert_ne!(first.ticket, vault.access_token);
    assert_ne!(first.ticket, other_vault.access_token);
    assert!(first.expires_at > 0);
    let stored_ticket_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ws_tickets WHERE encode(token_hash, 'hex') = $1",
    )
    .bind(&first.ticket)
    .fetch_one(&pool)
    .await
    .expect("ticket plaintext lookup");
    assert_eq!(stored_ticket_rows, 0);

    let ws_rejected = ws_connect(
        server.addr,
        &format!("/v1/vault/{vault_hex}/ws?ticket={first_text}"),
        &[bearer(&first_text)],
        Duration::from_secs(2),
    )
    .await;
    assert_ws_rejected(ws_rejected, 400, "invalid_input");
    let ws_bare_query = ws_connect(
        server.addr,
        &format!("/v1/vault/{vault_hex}/ws?"),
        &[bearer(&first_text)],
        Duration::from_secs(2),
    )
    .await;
    assert_ws_rejected(ws_bare_query, 400, "invalid_input");
    for headers in [
        vec![],
        vec![bearer(&first_text), bearer(&first_text)],
        vec![bearer("unknown-ws-ticket")],
    ] {
        let rejected = ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &headers,
            Duration::from_secs(2),
        )
        .await;
        assert_ws_rejected(rejected, 401, "ws_ticket_invalid");
    }
    let cross_vault = ws_connect(
        server.addr,
        &format!("/v1/vault/{}/ws", encode_id_hex(&other_vault.vault_id)),
        &[bearer(&first_text)],
        Duration::from_secs(2),
    )
    .await;
    assert_ws_rejected(cross_vault, 401, "ws_ticket_invalid");

    // The ticket survives rejected attempts and is consumed exactly once.
    let mut ws = connect_ws_pg(server.addr, vault.vault_id, &first_text).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);
    assert_eq!(
        backend.notification_hub().vault_connection_count(vault.vault_id),
        1
    );
    let replay = ws_connect(
        server.addr,
        &format!("/v1/vault/{vault_hex}/ws"),
        &[bearer(&first_text)],
        Duration::from_secs(2),
    )
    .await;
    assert_ws_rejected(replay, 401, "ws_ticket_invalid");

    // A committed record write is published from the PostgreSQL outbox.
    let record_a = random_array::<16>().expect("record a");
    let mutation_a = random_array::<16>().expect("mutation a");
    let put_a = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault.vault_id, record_a, 1, mutation_a, &vault.dek, b"record-a"),
    };
    let put_a_response = put_ok(&client, &vault.access_token, vault.vault_id, &put_a).await;
    assert_eq!(put_a_response.vault_revision, 2);
    let (text, notification) = next_notification_pg(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultChanged {
            vault_id: vault.vault_id,
            latest_revision: 2,
            restore_epoch,
        }
    );
    let value: Value = serde_json::from_str(&text).expect("notification json");
    assert_eq!(value["type"], "vault_changed");
    assert_eq!(value["latest_revision"], 2);
    assert_eq!(value["vault_id"].as_str().map(str::len), Some(24));
    assert_eq!(value.as_object().expect("object").len(), 4);
    assert!(!text.contains("record-a"));
    assert!(!text.contains(&encode_id_hex(&mutation_a)));

    let replay_a = put_ok(&client, &vault.access_token, vault.vault_id, &put_a).await;
    assert_eq!(replay_a.vault_revision, 2);
    expect_no_ws_message(&mut ws, Duration::from_millis(350)).await;

    let now_i64 = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("timestamp");

    // State events broadcast the restore epoch recorded on the event row, not
    // the current vault row; a later restore-epoch change must not rewrite an
    // older unpublished event's notification.
    let stale_event_epoch = [0x77u8; 16];
    assert_ne!(stale_event_epoch, restore_epoch);
    sqlx::query(
        "INSERT INTO vault_state_events
         (vault_id, state, latest_revision, restore_epoch, published_at, created_at)
         VALUES ($1, 'restoring', 2, $2, NULL, $3)",
    )
    .bind(vault.vault_id.as_slice())
    .bind(stale_event_epoch.as_slice())
    .bind(now_i64)
    .execute(&pool)
    .await
    .expect("insert stale-epoch state event");
    let (_, notification) = next_notification_pg(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultStateChanged {
            vault_id: vault.vault_id,
            state: VaultState::Restoring,
            latest_revision: 2,
            restore_epoch: stale_event_epoch,
        }
    );

    // Uncommitted outbox and state events must not be published early.
    let mut hidden_tx = pool.begin().await.expect("begin hidden event tx");
    sqlx::query(
        "INSERT INTO outbox (vault_id, revision, published_at, created_at)
         VALUES ($1, 3, NULL, $2)",
    )
    .bind(vault.vault_id.as_slice())
    .bind(now_i64)
    .execute(&mut *hidden_tx)
    .await
    .expect("insert uncommitted outbox row");
    sqlx::query(
        "INSERT INTO vault_state_events
         (vault_id, state, latest_revision, restore_epoch, published_at, created_at)
         VALUES ($1, 'active', 2, $2, NULL, $3)",
    )
    .bind(vault.vault_id.as_slice())
    .bind(restore_epoch.as_slice())
    .bind(now_i64)
    .execute(&mut *hidden_tx)
    .await
    .expect("insert uncommitted state event");
    expect_no_ws_message(&mut ws, Duration::from_millis(350)).await;
    hidden_tx.rollback().await.expect("rollback hidden events");
    expect_no_ws_message(&mut ws, Duration::from_millis(200)).await;

    let record_b = random_array::<16>().expect("record b");
    let mutation_b = random_array::<16>().expect("mutation b");
    let put_b = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault.vault_id, record_b, 1, mutation_b, &vault.dek, b"record-b"),
    };
    let put_b_response = put_ok(&client, &vault.access_token, vault.vault_id, &put_b).await;
    assert_eq!(put_b_response.vault_revision, 3);
    let (_, notification) = next_notification_pg(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultChanged {
            vault_id: vault.vault_id,
            latest_revision: 3,
            restore_epoch,
        }
    );

    // Disconnect, write while offline, compensate with delta polling, then
    // reconnect using a fresh one-time ticket.
    drop(ws);
    wait_for_hub_disconnect(&backend).await;
    assert_eq!(backend.notification_hub().channel_count(), 0);

    let record_c = random_array::<16>().expect("record c");
    let mutation_c = random_array::<16>().expect("mutation c");
    let put_c = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault.vault_id, record_c, 1, mutation_c, &vault.dek, b"record-c"),
    };
    let put_c_response = put_ok(&client, &vault.access_token, vault.vault_id, &put_c).await;
    assert_eq!(put_c_response.vault_revision, 4);
    let delta: DeltaResponse = client
        .json(
            Method::GET,
            &format!("/v1/vault/{vault_hex}/records/delta?since=3&limit=10"),
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    assert!(!delta.snapshot_required);
    assert_eq!(delta.next_cursor, 4);
    assert!(delta.records.iter().any(|entry| {
        entry.change_revision == 4 && entry.record.record_id == record_c
    }));
    wait_for_pending_events_drained(&pool, vault.vault_id).await;

    let second = issue_ticket_pg(&client, &vault.access_token, vault.vault_id).await;
    let second_text = second.ticket.clone();
    let mut ws2 = connect_ws_pg(server.addr, vault.vault_id, &second_text).await;
    let record_d = random_array::<16>().expect("record d");
    let mutation_d = random_array::<16>().expect("mutation d");
    let put_d = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: make_entry(vault.vault_id, record_d, 1, mutation_d, &vault.dek, b"record-d"),
    };
    let put_d_response = put_ok(&client, &vault.access_token, vault.vault_id, &put_d).await;
    assert_eq!(put_d_response.vault_revision, 5);
    let (_, notification) = next_notification_pg(&mut ws2).await;
    assert_eq!(
        notification,
        VaultNotification::VaultChanged {
            vault_id: vault.vault_id,
            latest_revision: 5,
            restore_epoch,
        }
    );
    let unpublished_events: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM outbox WHERE vault_id = $1 AND published_at IS NULL)
              + (SELECT COUNT(*) FROM vault_state_events
                 WHERE vault_id = $1 AND published_at IS NULL)",
    )
    .bind(vault.vault_id.as_slice())
    .fetch_one(&pool)
    .await
    .expect("unpublished notification count");
    assert_eq!(unpublished_events, 0);
    let active_state_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_state_events WHERE vault_id = $1 AND state = 'active'",
    )
    .bind(vault.vault_id.as_slice())
    .fetch_one(&pool)
    .await
    .expect("setup state event count");
    assert!(active_state_events >= 1);

    // Ticket consumption revalidates session epoch, credential generation and
    // the key slot generation/key version, returning stable error codes.
    let slot_ticket = issue_ticket_pg(&client, &vault.access_token, vault.vault_id).await;
    let cred_ticket = issue_ticket_pg(&client, &vault.access_token, vault.vault_id).await;
    let epoch_ticket = issue_ticket_pg(&client, &vault.access_token, vault.vault_id).await;
    let account_id: Vec<u8> =
        sqlx::query_scalar("SELECT id FROM accounts WHERE username_normalized = 'wspg'")
            .fetch_one(&pool)
            .await
            .expect("account id");
    let other_account_id: Vec<u8> =
        sqlx::query_scalar("SELECT id FROM accounts WHERE username_normalized = 'wspgother'")
            .fetch_one(&pool)
            .await
            .expect("other account id");
    let session_id: Vec<u8> = sqlx::query_scalar(
        "SELECT id FROM sessions WHERE account_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&account_id)
    .fetch_one(&pool)
    .await
    .expect("session id");

    let trigger_error = sqlx::query(
        "INSERT INTO ws_tickets
         (token_hash, account_id, vault_id, session_id, created_at, expires_at, consumed_at)
         VALUES ($1, $2, $3, $4, $5, $6, NULL)",
    )
    .bind([0x5au8; 32].as_slice())
    .bind(other_account_id.as_slice())
    .bind(vault.vault_id.as_slice())
    .bind(session_id.as_slice())
    .bind(now_i64)
    .bind(now_i64 + 60)
    .execute(&pool)
    .await
    .expect_err("trigger must reject inconsistent ws ticket");
    assert!(
        trigger_error.to_string().contains("inconsistent"),
        "unexpected trigger error: {trigger_error}"
    );

    sqlx::query("UPDATE vaults SET key_version = key_version + 1 WHERE id = $1")
        .bind(vault.vault_id.as_slice())
        .execute(&pool)
        .await
        .expect("bump vault key version");
    let rejected = ws_connect(
        server.addr,
        &format!("/v1/vault/{vault_hex}/ws"),
        &[bearer(&slot_ticket.ticket)],
        Duration::from_secs(2),
    )
    .await;
    assert_ws_rejected(rejected, 401, "credential_generation_changed");
    sqlx::query("UPDATE vaults SET key_version = key_version - 1 WHERE id = $1")
        .bind(vault.vault_id.as_slice())
        .execute(&pool)
        .await
        .expect("restore vault key version");

    sqlx::query(
        "UPDATE sessions SET credential_generation = credential_generation + 1 WHERE id = $1",
    )
    .bind(&session_id)
    .execute(&pool)
    .await
    .expect("bump session credential generation");
    let rejected = ws_connect(
        server.addr,
        &format!("/v1/vault/{vault_hex}/ws"),
        &[bearer(&cred_ticket.ticket)],
        Duration::from_secs(2),
    )
    .await;
    assert_ws_rejected(rejected, 401, "credential_generation_changed");

    sqlx::query("UPDATE accounts SET session_epoch = session_epoch + 1 WHERE id = $1")
        .bind(&account_id)
        .execute(&pool)
        .await
        .expect("bump account session epoch");
    let rejected = ws_connect(
        server.addr,
        &format!("/v1/vault/{vault_hex}/ws"),
        &[bearer(&epoch_ticket.ticket)],
        Duration::from_secs(2),
    )
    .await;
    assert_ws_rejected(rejected, 401, "session_revoked");

    // Concurrent PostgreSQL ticket issuance must enforce the per-account cap
    // atomically across connections (bypasses HTTP rate limiting).
    let mut issue_tasks = tokio::task::JoinSet::new();
    for _ in 0..70 {
        let backend = Arc::clone(&backend);
        let access = other_vault.access_token.clone();
        let vault_id = other_vault.vault_id;
        issue_tasks.spawn(async move {
            ServerBackend::issue_ws_ticket(backend.as_ref(), &access, vault_id).await
        });
    }
    let mut concurrent_tickets = Vec::new();
    let mut concurrent_limited = 0usize;
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(joined) = issue_tasks.join_next().await {
            match joined.expect("ticket issue task") {
                Ok(ticket) => concurrent_tickets.push(ticket.ticket),
                Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                }) => concurrent_limited += 1,
                Err(other) => panic!("unexpected concurrent ticket error: {other:?}"),
            }
        }
    })
    .await
    .expect("concurrent ticket issue timeout");
    assert_eq!(concurrent_tickets.len(), 64);
    assert_eq!(concurrent_limited, 6);
    let stored_other_tickets: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ws_tickets WHERE vault_id = $1")
            .bind(other_vault.vault_id.as_slice())
            .fetch_one(&pool)
            .await
            .expect("other vault ticket count");
    assert_eq!(stored_other_tickets, 64);

    // Access logs never query sessions for the WS upgrade and never leak
    // tickets, tokens, passwords, or recovery codes.
    let logs = read_logs(&log_dir);
    for secret in [
        first_text.as_str(),
        second_text.as_str(),
        slot_ticket.ticket.as_str(),
        cred_ticket.ticket.as_str(),
        epoch_ticket.ticket.as_str(),
        vault.access_token.as_str(),
        vault.refresh_token.as_str(),
        other_vault.access_token.as_str(),
        "correct horse battery staple",
        "recovery-code-for-tests-only",
    ] {
        assert!(!logs.contains(secret), "log leaked secret: {secret}");
    }
    for ticket in &concurrent_tickets {
        assert!(
            !logs.contains(ticket),
            "log leaked concurrent WebSocket ticket"
        );
    }
    let ws_log_line = logs
        .lines()
        .find(|line| {
            line.contains("\"event\":\"http_request\"")
                && line.contains(&format!("\"path\":\"/v1/vault/{vault_hex}/ws\""))
                && line.contains("\"status\":101")
        })
        .expect("ws connection access log");
    assert!(!ws_log_line.contains("\"account_id\""));
    assert!(!ws_log_line.contains("\"vault_id\""));
    assert!(!ws_log_line.contains("\"device_id\""));
    let ticket_log_line = logs
        .lines()
        .find(|line| {
            line.contains("\"event\":\"ws_ticket_issue\"")
                && line.contains("\"outcome\":\"ok\"")
        })
        .expect("ws ticket issue log");
    assert!(ticket_log_line.contains("\"account_id\""));
    assert!(ticket_log_line.contains("\"device_id\""));
    assert!(!ticket_log_line.contains(&first_text));
    assert!(!ticket_log_line.contains(&vault.access_token));

    // A newly started backend's periodic cleanup removes expired tickets and
    // published notification rows older than the retention window.
    let old_published = now_i64 - 25 * 60 * 60;
    sqlx::query(
        "INSERT INTO outbox (vault_id, revision, published_at, created_at)
         VALUES ($1, 6, $2, $2)",
    )
    .bind(vault.vault_id.as_slice())
    .bind(old_published)
    .execute(&pool)
    .await
    .expect("insert old published outbox row");
    sqlx::query(
        "INSERT INTO vault_state_events
         (vault_id, state, latest_revision, restore_epoch, published_at, created_at)
         VALUES ($1, 'restoring', 5, $2, $3, $3)",
    )
    .bind(vault.vault_id.as_slice())
    .bind(restore_epoch.as_slice())
    .bind(old_published)
    .execute(&pool)
    .await
    .expect("insert old published state event");
    let stale_ticket_hash = [0xabu8; 32];
    sqlx::query(
        "INSERT INTO ws_tickets
         (token_hash, account_id, vault_id, session_id, created_at, expires_at, consumed_at)
         VALUES ($1, $2, $3, $4, $5, $6, NULL)",
    )
    .bind(stale_ticket_hash.as_slice())
    .bind(&account_id)
    .bind(vault.vault_id.as_slice())
    .bind(&session_id)
    .bind(now_i64 - 120)
    .bind(now_i64 - 1)
    .execute(&pool)
    .await
    .expect("insert expired ws ticket");
    let cleanup_logger = ServerLogger::new(&*log_dir).expect("cleanup logger");
    let cleanup_backend = PostgresBackend::connect(
        &db.url,
        ServerConfig::default(),
        cleanup_logger,
        deserialize_setup(&setup),
    )
    .await
    .expect("connect cleanup verification backend");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining: i64 = sqlx::query_scalar(
            "SELECT
                (SELECT COUNT(*) FROM outbox
                 WHERE vault_id = $1 AND revision = 6 AND published_at = $2)
              + (SELECT COUNT(*) FROM vault_state_events
                 WHERE vault_id = $1 AND state = 'restoring' AND published_at = $2)
              + (SELECT COUNT(*) FROM ws_tickets WHERE token_hash = $3)",
        )
        .bind(vault.vault_id.as_slice())
        .bind(old_published)
        .bind(stale_ticket_hash.as_slice())
        .fetch_one(&pool)
        .await
        .expect("remaining cleanup rows");
        if remaining == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expired ticket or old published events were not cleaned up"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cleanup_backend.close().await;

    drop(ws2);
    wait_for_hub_disconnect(&backend).await;
    pool.close().await;
    drop(client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_ws_migration_state_notifications() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("ws-migration");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let client = Client::new(router);
    let pool = PgPool::connect(&db.url)
        .await
        .expect("connect verification pool");

    let registered = register_credentials(&client, "WsMig").await;
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let setup_finished: SetupFinishResponse = client
        .json(
            Method::POST,
            &format!("/v1/setup/{}/finish", registered.setup_id),
            &[bearer(&registered.setup_token)],
            Some(
                serde_json::to_vec(&SetupFinishRequest {
                    mode: SetupMode::Migration,
                    vault_id,
                    slots: vec![
                        make_slot(
                            &registered.master_export,
                            vault_id,
                            SlotType::Master,
                            &dek,
                        ),
                        make_slot(
                            &registered.recovery_export,
                            vault_id,
                            SlotType::Recovery,
                            &dek,
                        ),
                    ],
                    initial_manifest: None,
                })
                .expect("serialize migration setup"),
            ),
        )
        .await;
    assert_eq!(setup_finished.vault.state, VaultState::Provisioning);
    assert_eq!(setup_finished.vault.current_revision, 0);
    let restore_epoch = setup_finished.vault.restore_epoch;
    let maintenance_token = setup_finished
        .maintenance_token
        .clone()
        .expect("migration maintenance token");
    let setup_state_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_state_events
         WHERE vault_id = $1 AND state = 'provisioning' AND latest_revision = 0",
    )
    .bind(vault_id.as_slice())
    .fetch_one(&pool)
    .await
    .expect("setup state event count");
    assert!(setup_state_events >= 1);
    wait_for_pending_events_drained(&pool, vault_id).await;

    let (login, _) = login_http(&client, "WsMig", PASSWORD, SlotType::Master, "ws-mig-device").await;
    let access = login.access_token.clone();
    let migration_headers = [bearer(&access), maintenance(&maintenance_token)];
    let ticket = issue_ticket_pg(&client, &access, vault_id).await;
    let mut ws = connect_ws_pg(server.addr, vault_id, &ticket.ticket).await;

    let vault_hex = encode_id_hex(&vault_id);
    let started: MigrationStartResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/start"),
            &migration_headers,
            None,
        )
        .await;
    let (_, notification) = next_notification_pg(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultStateChanged {
            vault_id,
            state: VaultState::Migrating,
            latest_revision: 0,
            restore_epoch,
        }
    );
    let operation = encode_id_hex(&started.operation_id);
    client
        .json::<EmptyResponse>(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/{operation}/abort"),
            &migration_headers,
            None,
        )
        .await;
    let (_, notification) = next_notification_pg(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultStateChanged {
            vault_id,
            state: VaultState::Provisioning,
            latest_revision: 0,
            restore_epoch,
        }
    );

    let restarted: MigrationStartResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/start"),
            &migration_headers,
            None,
        )
        .await;
    let (_, notification) = next_notification_pg(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultStateChanged {
            vault_id,
            state: VaultState::Migrating,
            latest_revision: 0,
            restore_epoch,
        }
    );
    let operation = encode_id_hex(&restarted.operation_id);
    let manifest = make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        random_array::<16>().expect("manifest mutation"),
        1,
        &dek,
        b"{\"categories\":[],\"tags\":[]}",
    );
    let entry = make_record(
        vault_id,
        random_array::<16>().expect("entry id"),
        RecordKind::Entry,
        Operation::Upsert,
        random_array::<16>().expect("entry mutation"),
        1,
        &dek,
        b"migrated",
    );
    let chunk = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![manifest, entry],
    })
    .expect("serialize chunk");
    client
        .json::<MigrationChunkResponse>(
            Method::PUT,
            &format!("/v1/vault/{vault_hex}/migration/{operation}/chunks/0"),
            &migration_headers,
            Some(chunk),
        )
        .await;
    expect_no_ws_message(&mut ws, Duration::from_millis(250)).await;

    let activated: MigrationActivateResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/{operation}/activate"),
            &migration_headers,
            None,
        )
        .await;
    assert_eq!(activated.vault.state, VaultState::Active);
    assert_eq!(activated.final_revision, 2);
    let mut changed_revisions = Vec::new();
    loop {
        let (_, notification) = next_notification_pg(&mut ws).await;
        match notification {
            VaultNotification::VaultChanged {
                vault_id: notified_vault,
                latest_revision,
                restore_epoch: notified_epoch,
            } => {
                assert_eq!(notified_vault, vault_id);
                assert_eq!(notified_epoch, restore_epoch);
                changed_revisions.push(latest_revision);
            }
            VaultNotification::VaultStateChanged {
                vault_id: notified_vault,
                state,
                latest_revision,
                restore_epoch: notified_epoch,
            } => {
                assert_eq!(notified_vault, vault_id);
                assert_eq!(state, VaultState::Active);
                assert_eq!(latest_revision, 2);
                assert_eq!(notified_epoch, restore_epoch);
                break;
            }
        }
    }
    assert_eq!(changed_revisions, vec![1, 2]);

    let replay: MigrationActivateResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/{operation}/activate"),
            &migration_headers,
            None,
        )
        .await;
    assert_eq!(replay.final_revision, 2);
    expect_no_ws_message(&mut ws, Duration::from_millis(350)).await;

    let unpublished_events: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM outbox WHERE vault_id = $1 AND published_at IS NULL)
              + (SELECT COUNT(*) FROM vault_state_events
                 WHERE vault_id = $1 AND published_at IS NULL)",
    )
    .bind(vault_id.as_slice())
    .fetch_one(&pool)
    .await
    .expect("unpublished notification count");
    assert_eq!(unpublished_events, 0);
    let state_events: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM vault_state_events WHERE vault_id = $1 ORDER BY id",
    )
    .bind(vault_id.as_slice())
    .fetch_all(&pool)
    .await
    .expect("state event rows");
    assert_eq!(
        state_events,
        vec!["provisioning", "migrating", "provisioning", "migrating", "active"]
    );

    let logs = read_logs(&log_dir);
    for secret in [
        ticket.ticket.as_str(),
        access.as_str(),
        login.refresh_token.as_str(),
        maintenance_token.as_str(),
        "correct horse battery staple",
        "recovery-code-for-tests-only",
    ] {
        assert!(!logs.contains(secret), "log leaked secret: {secret}");
    }

    drop(ws);
    wait_for_hub_disconnect(&backend).await;
    pool.close().await;
    drop(client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

async fn count_session_ws_tickets(pool: &PgPool, session_id: [u8; 16]) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM ws_tickets WHERE session_id = $1")
        .bind(session_id.as_slice())
        .fetch_one(pool)
        .await
        .expect("session ws ticket count")
}

#[tokio::test]
async fn postgres_ws_session_revocation_closes_connections_and_cleans_tickets() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("ws-revocation");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let client = Client::new(router);
    let pool = PgPool::connect(&db.url)
        .await
        .expect("connect verification pool");

    let vault = create_empty_vault(&client, "WsRevoke").await;
    let vault_hex = encode_id_hex(&vault.vault_id);
    wait_for_pending_events_drained(&pool, vault.vault_id).await;
    let (device_b, _) =
        login_http(&client, "WsRevoke", PASSWORD, SlotType::Master, "pg-ws-b").await;
    let (device_c, _) =
        login_http(&client, "WsRevoke", PASSWORD, SlotType::Master, "pg-ws-c").await;

    let ticket_a = issue_ticket_pg(&client, &vault.access_token, vault.vault_id).await;
    let ticket_b = issue_ticket_pg(&client, &device_b.access_token, vault.vault_id).await;
    let ticket_c = issue_ticket_pg(&client, &device_c.access_token, vault.vault_id).await;
    let mut ws_a = connect_ws_pg(server.addr, vault.vault_id, &ticket_a.ticket).await;
    let mut ws_b = connect_ws_pg(server.addr, vault.vault_id, &ticket_b.ticket).await;
    let mut ws_c = connect_ws_pg(server.addr, vault.vault_id, &ticket_c.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 3);

    let unused_a = issue_ticket_pg(&client, &vault.access_token, vault.vault_id).await;
    let unused_b = issue_ticket_pg(&client, &device_b.access_token, vault.vault_id).await;
    client
        .json::<EmptyResponse>(
            Method::POST,
            "/v1/auth/logout",
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    expect_ws_close_pg(&mut ws_a, 1008, "session_revoked").await;
    wait_for_hub_connection_count(&backend, 2).await;
    assert_eq!(
        count_session_ws_tickets(&pool, vault.session_id).await,
        0
    );
    assert_ws_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&unused_a.ticket)],
            Duration::from_secs(2),
        )
        .await,
        401,
        "ws_ticket_invalid",
    );

    let write_one = put_entry_pg(
        &client,
        &device_b.access_token,
        vault.vault_id,
        &vault.dek,
        b"pg-first",
    )
    .await;
    assert_eq!(write_one.vault_revision, 2);
    expect_changed_pg(&mut ws_b, vault.vault_id, 2).await;
    expect_changed_pg(&mut ws_c, vault.vault_id, 2).await;

    // A failed delete (unknown target) must not disturb live connections.
    let missing = random_array::<16>().expect("missing session");
    client
        .error(
            Method::DELETE,
            &format!("/v1/devices/{}", encode_id_hex(&missing)),
            &[bearer(&device_c.access_token)],
            None,
            404,
            "session_not_found",
        )
        .await;
    assert_eq!(backend.notification_hub().connection_count(), 2);

    let delete_b = format!("/v1/devices/{}", encode_id_hex(&device_b.session_id));
    client
        .json::<EmptyResponse>(
            Method::DELETE,
            &delete_b,
            &[bearer(&device_c.access_token)],
            None,
        )
        .await;
    expect_ws_close_pg(&mut ws_b, 1008, "session_revoked").await;
    wait_for_hub_connection_count(&backend, 1).await;
    assert_eq!(
        count_session_ws_tickets(&pool, device_b.session_id).await,
        0
    );
    assert_ws_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&unused_b.ticket)],
            Duration::from_secs(2),
        )
        .await,
        401,
        "ws_ticket_invalid",
    );
    client
        .json::<EmptyResponse>(
            Method::DELETE,
            &delete_b,
            &[bearer(&device_c.access_token)],
            None,
        )
        .await;
    let write_two = put_entry_pg(
        &client,
        &device_c.access_token,
        vault.vault_id,
        &vault.dek,
        b"pg-second",
    )
    .await;
    assert_eq!(write_two.vault_revision, 3);
    expect_changed_pg(&mut ws_c, vault.vault_id, 3).await;

    // Master rotation closes every session (master and recovery alike).
    let (device_d, _) =
        login_http(&client, "WsRevoke", PASSWORD, SlotType::Master, "pg-ws-d").await;
    let (recovery_session, _) = login_http(
        &client,
        "WsRevoke",
        RECOVERY,
        SlotType::Recovery,
        "pg-ws-recovery",
    )
    .await;
    let ticket_d = issue_ticket_pg(&client, &device_d.access_token, vault.vault_id).await;
    let ticket_r = issue_ticket_pg(
        &client,
        &recovery_session.access_token,
        vault.vault_id,
    )
    .await;
    let mut ws_d = connect_ws_pg(server.addr, vault.vault_id, &ticket_d.ticket).await;
    let mut ws_r = connect_ws_pg(server.addr, vault.vault_id, &ticket_r.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 3);
    let unused_d = issue_ticket_pg(&client, &device_d.access_token, vault.vault_id).await;

    const NEW_MASTER: &[u8] = b"rotated postgres websocket master";
    const NEW_RECOVERY: &[u8] = b"rotated postgres websocket recovery";
    let maint = reauth_maintenance_with_password(
        &client,
        &device_c.access_token,
        PASSWORD,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let rotate_headers = [
        bearer(&device_c.access_token),
        maintenance(&maint.maintenance_token),
    ];
    let (pending, request) = registration_start(NEW_MASTER).expect("master rotation start");
    let started: RotateStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/master/rotate/start",
            &rotate_headers,
            Some(
                serde_json::to_vec(&RotateStartRequest { request })
                    .expect("serialize master rotate start"),
            ),
        )
        .await;
    let registered = registration_finish(pending, NEW_MASTER, &started.message)
        .expect("master rotation finish");
    let new_master_slot = KeySlot::seal_dek(
        &registered.export_key,
        vault.vault_id,
        SlotType::Master,
        2,
        1,
        2,
        &vault.dek,
    )
    .expect("seal rotated master slot");
    let finish_body = |expected: u64| {
        serde_json::to_vec(&RotateFinishRequest {
            rotation_id: started.rotation_id,
            upload: registered.upload.clone(),
            slot: new_master_slot.clone(),
            expected_credential_generation: expected,
            expected_slot_generation: 1,
            expected_key_version: 1,
        })
        .expect("serialize master rotate finish")
    };
    client
        .error(
            Method::POST,
            "/v1/auth/opaque/credentials/master/rotate/finish",
            &rotate_headers,
            Some(finish_body(99)),
            409,
            "operation_state_conflict",
        )
        .await;
    assert_eq!(backend.notification_hub().connection_count(), 3);
    expect_no_ws_message(&mut ws_c, Duration::from_millis(200)).await;
    let rotated: RotateFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/master/rotate/finish",
            &rotate_headers,
            Some(finish_body(1)),
        )
        .await;
    assert_eq!(rotated.vault.password_generation, 2);
    expect_ws_close_pg(&mut ws_c, 1008, "credential_generation_changed").await;
    expect_ws_close_pg(&mut ws_d, 1008, "credential_generation_changed").await;
    expect_ws_close_pg(&mut ws_r, 1008, "credential_generation_changed").await;
    wait_for_hub_disconnect(&backend).await;
    let account_tickets: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ws_tickets WHERE account_id = $1")
            .bind(vault.account_id.as_slice())
            .fetch_one(&pool)
            .await
            .expect("account ws ticket count");
    assert_eq!(account_tickets, 0);
    assert_ws_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&unused_d.ticket)],
            Duration::from_secs(2),
        )
        .await,
        401,
        "ws_ticket_invalid",
    );

    // Recovery rotation revokes only recovery-slot sessions and their tickets.
    let (master_f, _) =
        login_http(&client, "WsRevoke", NEW_MASTER, SlotType::Master, "pg-ws-f").await;
    let (recovery_g, _) = login_http(
        &client,
        "WsRevoke",
        RECOVERY,
        SlotType::Recovery,
        "pg-ws-g",
    )
    .await;
    let ticket_f = issue_ticket_pg(&client, &master_f.access_token, vault.vault_id).await;
    let ticket_g = issue_ticket_pg(&client, &recovery_g.access_token, vault.vault_id).await;
    let mut ws_f = connect_ws_pg(server.addr, vault.vault_id, &ticket_f.ticket).await;
    let mut ws_g = connect_ws_pg(server.addr, vault.vault_id, &ticket_g.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 2);
    let unused_f = issue_ticket_pg(&client, &master_f.access_token, vault.vault_id).await;
    let unused_g = issue_ticket_pg(&client, &recovery_g.access_token, vault.vault_id).await;
    assert_eq!(
        count_session_ws_tickets(&pool, master_f.session_id).await,
        2
    );
    assert_eq!(
        count_session_ws_tickets(&pool, recovery_g.session_id).await,
        2
    );

    let rec_maint = reauth_maintenance_with_password(
        &client,
        &master_f.access_token,
        NEW_MASTER,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let rec_headers = [
        bearer(&master_f.access_token),
        maintenance(&rec_maint.maintenance_token),
    ];
    let (rec_pending, rec_request) =
        registration_start(NEW_RECOVERY).expect("recovery rotation start");
    let rec_started: RotateStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/recovery/rotate/start",
            &rec_headers,
            Some(
                serde_json::to_vec(&RotateStartRequest {
                    request: rec_request,
                })
                .expect("serialize recovery rotate start"),
            ),
        )
        .await;
    let rec_registered = registration_finish(rec_pending, NEW_RECOVERY, &rec_started.message)
        .expect("recovery rotation finish");
    let new_recovery_slot = KeySlot::seal_dek(
        &rec_registered.export_key,
        vault.vault_id,
        SlotType::Recovery,
        2,
        1,
        2,
        &vault.dek,
    )
    .expect("seal rotated recovery slot");
    let rec_rotated: RotateFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/recovery/rotate/finish",
            &rec_headers,
            Some(
                serde_json::to_vec(&RotateFinishRequest {
                    rotation_id: rec_started.rotation_id,
                    upload: rec_registered.upload,
                    slot: new_recovery_slot,
                    expected_credential_generation: 1,
                    expected_slot_generation: 1,
                    expected_key_version: 1,
                })
                .expect("serialize recovery rotate finish"),
            ),
        )
        .await;
    assert_eq!(rec_rotated.vault.password_generation, 2);
    assert_eq!(rec_rotated.vault.recovery_generation, 2);
    expect_ws_close_pg(&mut ws_g, 1008, "credential_generation_changed").await;
    wait_for_hub_connection_count(&backend, 1).await;
    assert_eq!(
        count_session_ws_tickets(&pool, recovery_g.session_id).await,
        0
    );
    assert_eq!(
        count_session_ws_tickets(&pool, master_f.session_id).await,
        2
    );
    assert_ws_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&unused_g.ticket)],
            Duration::from_secs(2),
        )
        .await,
        401,
        "ws_ticket_invalid",
    );
    let mut ws_f_two = connect_ws_pg(server.addr, vault.vault_id, &unused_f.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 2);
    let write_three = put_entry_pg(
        &client,
        &master_f.access_token,
        vault.vault_id,
        &vault.dek,
        b"pg-third",
    )
    .await;
    assert_eq!(write_three.vault_revision, 4);
    expect_changed_pg(&mut ws_f, vault.vault_id, 4).await;
    expect_changed_pg(&mut ws_f_two, vault.vault_id, 4).await;

    let logs = read_logs(&log_dir);
    for secret in [
        vault.access_token.as_str(),
        device_b.refresh_token.as_str(),
        unused_f.ticket.as_str(),
        unused_g.ticket.as_str(),
        "rotated postgres websocket master",
        "rotated postgres websocket recovery",
        "correct horse battery staple",
        "recovery-code-for-tests-only",
    ] {
        assert!(!logs.contains(secret), "log leaked secret: {secret}");
    }

    drop(ws_a);
    drop(ws_b);
    drop(ws_c);
    drop(ws_d);
    drop(ws_r);
    drop(ws_g);
    drop(ws_f);
    drop(ws_f_two);
    wait_for_hub_disconnect(&backend).await;
    pool.close().await;
    drop(client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

fn pg_loopback_config() -> TransportConfig {
    TransportConfig {
        connect_timeout: Duration::from_secs(1),
        request_timeout: Duration::from_secs(10),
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

async fn pg_setup_empty(
    client: &RemoteClient,
    username: &str,
    password: &[u8],
    recovery_code: &[u8],
) -> ([u8; 16], [u8; 32]) {
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let manifest = make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        random_array::<16>().expect("manifest mutation"),
        1,
        &dek,
        b"{\"categories\":[],\"tags\":[]}",
    );
    let staged = begin_setup(client, username, password, recovery_code)
        .await
        .expect("begin setup against PostgreSQL");
    let finished = staged
        .finish(client, SetupMode::Empty, vault_id, &dek, Some(manifest))
        .await
        .expect("finish empty setup against PostgreSQL");
    assert_eq!(finished.vault().state, VaultState::Active);
    assert_eq!(finished.vault().vault_id, vault_id);
    assert_eq!(finished.vault().current_revision, 1);
    (vault_id, dek)
}

fn memory_cached_payload(store: &MemorySecretStore) -> Vec<u8> {
    store
        .load()
        .expect("load cached payload")
        .expect("cached payload present")
        .to_vec()
}

fn assert_master_cache_binding(
    cache: &SecretCache,
    origin: &str,
    info: &SessionInfo,
    recovery_generation: u64,
) {
    assert_eq!(cache.origin(), origin);
    assert_eq!(cache.account_id(), info.account_id);
    assert_eq!(cache.vault_id(), info.vault_id);
    assert_eq!(cache.device_id(), info.device_id);
    assert_eq!(cache.session_id(), info.session_id);
    assert_eq!(cache.slot_type(), SlotType::Master);
    assert_eq!(cache.credential_generation(), 1);
    assert_eq!(cache.slot_generation(), 1);
    assert_eq!(cache.key_version(), 1);
    assert_eq!(cache.password_generation(), 1);
    assert_eq!(cache.recovery_generation(), recovery_generation);
    let expected = cache.expected_key_slot();
    assert_eq!(expected.vault_id, info.vault_id);
    assert_eq!(expected.slot_type, SlotType::Master);
    assert_eq!(expected.credential_generation, 1);
    assert_eq!(expected.key_version, 1);
    assert_eq!(expected.slot_generation, 1);
}

#[tokio::test]
async fn postgres_session_cache_unlock_and_recovery_rotation() {
    const NEW_RECOVERY: &[u8] = b"postgres session rotated recovery code";
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("session-cache-rotation");
    let setup = setup_bytes();
    let config = ServerConfig {
        refresh_grace_seconds: 0,
        ..ServerConfig::default()
    };
    let backend = connect_backend_with_config(&db.url, &log_dir, &setup, config).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let raw_client = Client::new(router);
    let client = RemoteClient::from_url(
        &format!("http://{}", server.addr),
        pg_loopback_config(),
    )
    .expect("remote client for the PostgreSQL test server");
    let origin = client.endpoint().origin().to_owned();
    let username = "PgSessionCacheRotationUser";
    let (vault_id, dek) = pg_setup_empty(&client, username, PASSWORD, RECOVERY).await;

    let store: Arc<MemorySecretStore> = Arc::new(MemorySecretStore::new());
    let secret_store: Arc<dyn SecretStore> = store.clone();
    let manager = SessionManager::new(client.clone(), Some(secret_store), true);

    manager
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "pg-session-cache-device",
            "PG Session Cache Device",
        )
        .await
        .expect("master login against PostgreSQL");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert!(manager.last_lock_reason().is_none());
    let info = manager.info().expect("session info after login");
    assert_eq!(info.vault_id, vault_id);
    assert_eq!(info.slot_type, SlotType::Master);
    assert_eq!(info.credential_generation, 1);
    assert_eq!(info.slot_generation, 1);
    assert_eq!(info.key_version, 1);
    assert_eq!(info.password_generation, 1);
    assert_eq!(info.recovery_generation, 1);
    assert_eq!(info.device_id, "pg-session-cache-device");
    assert_eq!(manager.copy_dek().expect("dek after login").as_ref(), &dek);
    let first_access = manager
        .access_token()
        .expect("access token after login")
        .expose_secret()
        .to_owned();
    assert!(!first_access.is_empty());

    let initial_payload = memory_cached_payload(&store);
    let initial_cache = SecretCache::decode(&initial_payload).expect("decode initial cache");
    assert_master_cache_binding(&initial_cache, &origin, &info, 1);

    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::Manual));
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert_eq!(memory_cached_payload(&store), initial_payload);

    manager
        .unlock_with_cached_secret()
        .await
        .expect("cached unlock refresh against PostgreSQL");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert!(manager.last_lock_reason().is_none());
    assert_eq!(
        manager.copy_dek().expect("dek after cached unlock").as_ref(),
        &dek
    );
    let restored = manager.info().expect("session info after cached unlock");
    assert_eq!(restored.account_id, info.account_id);
    assert_eq!(restored.session_id, info.session_id);
    assert_eq!(restored.device_id, info.device_id);
    assert_eq!(restored.vault_id, vault_id);
    assert_eq!(restored.slot_type, SlotType::Master);
    assert_eq!(restored.credential_generation, 1);
    assert_eq!(restored.slot_generation, 1);
    assert_eq!(restored.password_generation, 1);
    assert_eq!(restored.recovery_generation, 1);
    let first_refreshed_access = manager
        .access_token()
        .expect("refreshed access token")
        .expose_secret()
        .to_owned();
    assert_ne!(first_refreshed_access, first_access);
    let first_refresh_payload = memory_cached_payload(&store);
    assert_ne!(first_refresh_payload, initial_payload);
    let refreshed_cache =
        SecretCache::decode(&first_refresh_payload).expect("decode refreshed cache");
    assert_master_cache_binding(&refreshed_cache, &origin, &restored, 1);

    // With zero refresh grace, a cache that kept the pre-refresh token would
    // hit family revocation on this second online unlock. Success proves the
    // first cached unlock rewrote the refresh token in the protected cache.
    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(memory_cached_payload(&store), first_refresh_payload);
    manager
        .unlock_with_cached_secret()
        .await
        .expect("second cached unlock uses the rotated refresh token");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(
        manager
            .copy_dek()
            .expect("dek after second cached unlock")
            .as_ref(),
        &dek
    );
    let second_restored = manager.info().expect("info after second cached unlock");
    assert_eq!(second_restored.session_id, info.session_id);
    let second_refresh_payload = memory_cached_payload(&store);
    assert_ne!(second_refresh_payload, first_refresh_payload);
    let second_cache =
        SecretCache::decode(&second_refresh_payload).expect("decode second refreshed cache");
    assert_master_cache_binding(&second_cache, &origin, &second_restored, 1);
    let manager_access = manager
        .access_token()
        .expect("access before recovery rotation")
        .expose_secret()
        .to_owned();

    // Cross-slot recovery rotation driven from the manager's own master
    // session: rebuild master keys from the real PostgreSQL metadata and
    // cached DEK, reauth with the master password, then rotate the recovery
    // credential.
    let generation_before_rotation = manager.generation();
    let current_summary = client
        .get_current_vault(&manager_access)
        .await
        .expect("current vault summary before rotation");
    let current_slots = client
        .get_key_slots(&manager_access, vault_id)
        .await
        .expect("current key slots before rotation");
    let expected_master = KeySlotExpectation {
        vault_id,
        slot_type: SlotType::Master,
        credential_generation: second_restored.credential_generation,
        key_version: second_restored.key_version,
        slot_generation: second_restored.slot_generation,
    };
    let master_keys = VaultKeys::from_cached_dek(
        &current_summary,
        &current_slots,
        SlotType::Master,
        &expected_master,
        manager.copy_dek().expect("dek before rotation"),
    )
    .expect("master keys from real PostgreSQL metadata");
    let reauth = reauth_with_secret(
        &client,
        &manager_access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("reauth with master password against PostgreSQL");
    let pending = begin_rotation(
        &client,
        &manager_access,
        reauth.maintenance_token(),
        &master_keys,
        SlotType::Recovery,
        NEW_RECOVERY,
    )
    .await
    .expect("begin recovery rotation");
    assert_eq!(pending.slot_type(), SlotType::Recovery);
    assert_eq!(pending.expected_credential_generation(), 1);
    assert_eq!(pending.expected_slot_generation(), 1);
    let prepared = pending
        .prepare_finish(&master_keys, NEW_RECOVERY)
        .expect("prepare recovery rotation finish");
    assert_eq!(prepared.expected_credential_generation(), 1);
    assert_eq!(prepared.expected_slot_generation(), 1);
    let completed = prepared
        .submit(&client, &manager_access, reauth.maintenance_token())
        .await
        .expect("submit recovery rotation against PostgreSQL");
    assert_eq!(completed.slot_type(), SlotType::Recovery);
    assert_eq!(completed.vault().recovery_generation, 2);
    assert_eq!(completed.vault().password_generation, 1);
    assert_eq!(completed.slot().credential_generation, 2);
    assert_eq!(completed.slot().slot_generation, 2);

    manager
        .apply_rotation(completed)
        .expect("recovery rotation keeps the master session");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(
        manager
            .access_token()
            .expect("access after rotation")
            .expose_secret(),
        manager_access
    );
    assert_eq!(
        manager.copy_dek().expect("dek after rotation").as_ref(),
        &dek
    );
    assert!(manager.generation() > generation_before_rotation);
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
    let rotated_payload = memory_cached_payload(&store);
    assert_ne!(rotated_payload, second_refresh_payload);
    let rotated_cache = SecretCache::decode(&rotated_payload).expect("decode rotated cache");
    assert_master_cache_binding(&rotated_cache, &origin, &updated, 2);
    raw_client
        .json::<VaultSummary>(
            Method::GET,
            "/v1/vault",
            &[bearer(&manager_access)],
            None,
        )
        .await;

    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(memory_cached_payload(&store), rotated_payload);
    manager
        .unlock_with_cached_secret()
        .await
        .expect("cached unlock after recovery rotation");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(
        manager
            .copy_dek()
            .expect("dek after post-rotation cached unlock")
            .as_ref(),
        &dek
    );
    let restored_after_rotation = manager.info().expect("info after post-rotation unlock");
    assert_eq!(restored_after_rotation.account_id, info.account_id);
    assert_eq!(restored_after_rotation.session_id, info.session_id);
    assert_eq!(restored_after_rotation.device_id, info.device_id);
    assert_eq!(restored_after_rotation.vault_id, vault_id);
    assert_eq!(restored_after_rotation.slot_type, SlotType::Master);
    assert_eq!(restored_after_rotation.credential_generation, 1);
    assert_eq!(restored_after_rotation.slot_generation, 1);
    assert_eq!(restored_after_rotation.password_generation, 1);
    assert_eq!(restored_after_rotation.recovery_generation, 2);
    assert_eq!(manager.slot_generation_for(SlotType::Master), Some(1));
    assert_eq!(manager.slot_generation_for(SlotType::Recovery), Some(2));
    let post_rotation_access = manager
        .access_token()
        .expect("access after post-rotation cached unlock")
        .expose_secret()
        .to_owned();
    assert_ne!(post_rotation_access, manager_access);
    let post_rotation_payload = memory_cached_payload(&store);
    assert_ne!(post_rotation_payload, rotated_payload);
    let post_rotation_cache =
        SecretCache::decode(&post_rotation_payload).expect("decode post-rotation cache");
    assert_master_cache_binding(&post_rotation_cache, &origin, &restored_after_rotation, 2);

    // The new recovery credential logs in to the same vault and DEK; the old
    // recovery code is rejected by the real PostgreSQL credential state.
    let new_recovery_login = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        NEW_RECOVERY,
        "pg-new-recovery-device",
        "PG New Recovery Device",
    )
    .await
    .expect("new recovery code login after rotation");
    assert_eq!(new_recovery_login.vault_id(), vault_id);
    assert_eq!(
        new_recovery_login.keys().copy_dek().as_ref(),
        &dek
    );
    assert_eq!(
        new_recovery_login.keys().credential_generation(),
        2
    );
    assert_eq!(new_recovery_login.keys().slot_generation(), 2);
    client
        .logout(new_recovery_login.session().access_token())
        .await
        .expect("logout the new recovery probe session");
    let old_recovery_login = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "pg-old-recovery-device",
        "PG Old Recovery Device",
    )
    .await;
    assert!(
        old_recovery_login.is_err(),
        "the old recovery code must not log in after rotation"
    );

    // Real PostgreSQL session revocation: delete the manager's own device
    // session, then a manual lock preserves the cache but the next online
    // cached unlock fails closed and clears the cache plus all in-memory
    // secrets.
    let current = manager.info().expect("info before session revocation");
    let current_access = manager
        .access_token()
        .expect("access before session revocation")
        .expose_secret()
        .to_owned();
    raw_client
        .json::<EmptyResponse>(
            Method::DELETE,
            &format!("/v1/devices/{}", encode_id_hex(&current.session_id)),
            &[bearer(&current_access)],
            None,
        )
        .await;
    raw_client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&current_access)],
            None,
            401,
            "session_revoked",
        )
        .await;
    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(memory_cached_payload(&store), post_rotation_payload);
    let cached_unlock_error = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("revoked session must fail cached unlock");
    assert!(
        cached_unlock_error.is_session_revoked(),
        "unexpected cached unlock error: {cached_unlock_error:?}"
    );
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::RefreshFailure)
    );
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load cache after revocation").is_none());

    manager.logout().await.expect("logout after revocation");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert_eq!(manager.last_lock_reason(), Some(LockReason::Logout));
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load cache after logout").is_none());
    let after_logout = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("cache must stay cleared after logout");
    assert!(
        matches!(after_logout, ClientError::CacheUnavailable(_)),
        "unexpected post-logout error: {after_logout:?}"
    );
    assert_eq!(manager.status(), SessionStatus::SignedOut);

    drop(manager);
    drop(store);
    drop(client);
    drop(raw_client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

fn assert_cache_matches_session(cache: &SecretCache, origin: &str, info: &SessionInfo) {
    assert_eq!(cache.origin(), origin);
    assert_eq!(cache.account_id(), info.account_id);
    assert_eq!(cache.vault_id(), info.vault_id);
    assert_eq!(cache.device_id(), info.device_id);
    assert_eq!(cache.session_id(), info.session_id);
    assert_eq!(cache.slot_type(), info.slot_type);
    assert_eq!(cache.credential_generation(), info.credential_generation);
    assert_eq!(cache.slot_generation(), info.slot_generation);
    assert_eq!(cache.key_version(), info.key_version);
    assert_eq!(cache.password_generation(), info.password_generation);
    assert_eq!(cache.recovery_generation(), info.recovery_generation);
    let expected = cache.expected_key_slot();
    assert_eq!(expected.vault_id, info.vault_id);
    assert_eq!(expected.slot_type, info.slot_type);
    assert_eq!(expected.credential_generation, info.credential_generation);
    assert_eq!(expected.key_version, info.key_version);
    assert_eq!(expected.slot_generation, info.slot_generation);
}

#[derive(Clone)]
struct RefreshGate {
    refresh_requests: Arc<AtomicUsize>,
    first_started: Arc<tokio::sync::Semaphore>,
    release_first: Arc<tokio::sync::Semaphore>,
}

impl RefreshGate {
    fn new() -> Self {
        Self {
            refresh_requests: Arc::new(AtomicUsize::new(0)),
            first_started: Arc::new(tokio::sync::Semaphore::new(0)),
            release_first: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }

    fn refresh_count(&self) -> usize {
        self.refresh_requests.load(Ordering::SeqCst)
    }
}

async fn refresh_gate_middleware(
    axum::extract::State(gate): axum::extract::State<RefreshGate>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if request.method() == Method::POST && request.uri().path() == "/v1/auth/refresh" {
        let index = gate.refresh_requests.fetch_add(1, Ordering::SeqCst);
        if index == 0 {
            gate.first_started.add_permits(1);
            if let Ok(permit) = gate.release_first.acquire().await {
                permit.forget();
            }
        }
    }
    next.run(request).await
}

#[tokio::test]
async fn postgres_session_master_rotation_revokes_and_relogs() {
    const NEW_MASTER: &[u8] = b"postgres session rotated master password";
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("session-master-rotation");
    let setup = setup_bytes();
    let config = ServerConfig {
        refresh_grace_seconds: 0,
        ..ServerConfig::default()
    };
    let backend = connect_backend_with_config(&db.url, &log_dir, &setup, config).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let raw_client = Client::new(router);
    let client = RemoteClient::from_url(
        &format!("http://{}", server.addr),
        pg_loopback_config(),
    )
    .expect("remote client for the PostgreSQL master rotation test");
    let origin = client.endpoint().origin().to_owned();
    let username = "PgSessionMasterRotationUser";
    let (vault_id, dek) = pg_setup_empty(&client, username, PASSWORD, RECOVERY).await;

    let store: Arc<MemorySecretStore> = Arc::new(MemorySecretStore::new());
    let secret_store: Arc<dyn SecretStore> = store.clone();
    let manager = SessionManager::new(client.clone(), Some(secret_store), true);
    manager
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "pg-master-rotation-device",
            "PG Master Rotation Device",
        )
        .await
        .expect("master login against PostgreSQL");
    let info = manager.info().expect("session info before master rotation");
    assert_eq!(info.vault_id, vault_id);
    assert_eq!(info.slot_type, SlotType::Master);
    assert_eq!(info.password_generation, 1);
    assert_eq!(info.recovery_generation, 1);
    let old_access = manager
        .access_token()
        .expect("access token before master rotation")
        .expose_secret()
        .to_owned();
    let old_cache_payload = memory_cached_payload(&store);
    let old_cache = SecretCache::decode(&old_cache_payload).expect("decode initial cache");
    assert_cache_matches_session(&old_cache, &origin, &info);
    let generation_before = manager.generation();

    // Complete a real master-slot credential rotation with the manager's
    // session, then apply the activated rotation locally.
    let current_summary = client
        .get_current_vault(&old_access)
        .await
        .expect("current vault summary before master rotation");
    let current_slots = client
        .get_key_slots(&old_access, vault_id)
        .await
        .expect("current key slots before master rotation");
    let expected_master = KeySlotExpectation {
        vault_id,
        slot_type: SlotType::Master,
        credential_generation: info.credential_generation,
        key_version: info.key_version,
        slot_generation: info.slot_generation,
    };
    let master_keys = VaultKeys::from_cached_dek(
        &current_summary,
        &current_slots,
        SlotType::Master,
        &expected_master,
        manager.copy_dek().expect("dek before master rotation"),
    )
    .expect("master keys from real PostgreSQL metadata");
    let reauth = reauth_with_secret(
        &client,
        &old_access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("master reauth against PostgreSQL");
    let pending = begin_rotation(
        &client,
        &old_access,
        reauth.maintenance_token(),
        &master_keys,
        SlotType::Master,
        NEW_MASTER,
    )
    .await
    .expect("begin master rotation against PostgreSQL");
    assert_eq!(pending.slot_type(), SlotType::Master);
    let prepared = pending
        .prepare_finish(&master_keys, NEW_MASTER)
        .expect("prepare master rotation finish");
    let completed = prepared
        .submit(&client, &old_access, reauth.maintenance_token())
        .await
        .expect("submit master rotation against PostgreSQL");
    assert_eq!(completed.slot_type(), SlotType::Master);
    assert_eq!(completed.vault().password_generation, 2);
    assert_eq!(completed.vault().recovery_generation, 1);
    assert_eq!(completed.slot().credential_generation, 2);
    assert_eq!(completed.slot().slot_generation, 2);

    manager
        .apply_rotation(completed)
        .expect("master rotation revokes the current master session");
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::CredentialGenerationChanged)
    );
    assert!(manager.info().is_none());
    assert!(manager.access_token().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(manager.vault_id().is_none());
    assert!(store.load().expect("load cache after master rotation").is_none());
    assert!(manager.generation() > generation_before);

    // The old access token is rejected by the real server state.
    raw_client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&old_access)],
            None,
            401,
            "session_revoked",
        )
        .await;

    // The cache was cleared, and even a stale pre-rotation cache payload can
    // no longer unlock (real refresh rejects the revoked session).
    let no_cache = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("cleared cache must not unlock after master rotation");
    assert!(
        matches!(no_cache, ClientError::CacheUnavailable(_)),
        "unexpected unlocked-cache error: {no_cache:?}"
    );
    assert_eq!(manager.status(), SessionStatus::Locked);
    store
        .store(&old_cache_payload)
        .expect("seed stale pre-rotation cache copy");
    let stale_error = manager
        .unlock_with_cached_secret()
        .await
        .expect_err("stale pre-rotation cache must fail closed");
    assert!(
        stale_error.is_session_revoked(),
        "unexpected stale cache error: {stale_error:?}"
    );
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(
        manager.last_lock_reason(),
        Some(LockReason::RefreshFailure)
    );
    assert!(manager.info().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(store.load().expect("load cache after stale unlock").is_none());

    // The old master password is no longer accepted; the new master password
    // logs in again and unlocks the same vault DEK from the new slot.
    let old_login = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "pg-old-master-after-rotation",
        "PG Old Master After Rotation",
    )
    .await;
    assert!(old_login.is_err(), "old master password must not log in");
    manager
        .login_with_password(
            username,
            SlotType::Master,
            NEW_MASTER,
            "pg-rotated-master-device",
            "PG Rotated Master Device",
        )
        .await
        .expect("login with rotated master password");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    let restored = manager.info().expect("session info after rotated login");
    assert_eq!(restored.account_id, info.account_id);
    assert_ne!(restored.session_id, info.session_id);
    assert_eq!(restored.device_id, "pg-rotated-master-device");
    assert_eq!(restored.vault_id, vault_id);
    assert_eq!(restored.slot_type, SlotType::Master);
    assert_eq!(restored.credential_generation, 2);
    assert_eq!(restored.slot_generation, 2);
    assert_eq!(restored.key_version, 1);
    assert_eq!(restored.password_generation, 2);
    assert_eq!(restored.recovery_generation, 1);
    assert_eq!(manager.copy_dek().expect("dek after rotated login").as_ref(), &dek);
    let new_access = manager
        .access_token()
        .expect("access token after rotated login")
        .expose_secret()
        .to_owned();
    assert_ne!(new_access, old_access);
    let new_cache_payload = memory_cached_payload(&store);
    assert_ne!(new_cache_payload, old_cache_payload);
    let new_cache = SecretCache::decode(&new_cache_payload).expect("decode new cache");
    assert_cache_matches_session(&new_cache, &origin, &restored);

    manager.logout().await.expect("logout rotated master session");
    assert_eq!(manager.status(), SessionStatus::SignedOut);

    drop(manager);
    drop(store);
    drop(client);
    drop(raw_client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_session_single_flight_refresh() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("session-single-flight-refresh");
    let setup = setup_bytes();
    let config = ServerConfig {
        refresh_grace_seconds: 0,
        ..ServerConfig::default()
    };
    let backend = connect_backend_with_config(&db.url, &log_dir, &setup, config).await;
    let gate = RefreshGate::new();
    let router = build_router(&backend).layer(axum::middleware::from_fn_with_state(
        gate.clone(),
        refresh_gate_middleware,
    ));
    let server = TestServer::start(router.clone()).await;
    let raw_client = Client::new(router);
    let client = RemoteClient::from_url(
        &format!("http://{}", server.addr),
        pg_loopback_config(),
    )
    .expect("remote client for the PostgreSQL single-flight refresh test");
    let origin = client.endpoint().origin().to_owned();
    let username = "PgSessionSingleFlightUser";
    let (vault_id, dek) = pg_setup_empty(&client, username, PASSWORD, RECOVERY).await;

    let store: Arc<MemorySecretStore> = Arc::new(MemorySecretStore::new());
    let secret_store: Arc<dyn SecretStore> = store.clone();
    let manager = SessionManager::new(client.clone(), Some(secret_store), true);
    manager
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "pg-single-flight-device",
            "PG Single Flight Device",
        )
        .await
        .expect("master login against PostgreSQL");
    let info = manager.info().expect("session info before single-flight refresh");
    assert_eq!(info.vault_id, vault_id);
    let failed_access = manager
        .access_token()
        .expect("access token before refresh")
        .expose_secret()
        .to_owned();
    let initial_payload = memory_cached_payload(&store);
    let initial_cache = SecretCache::decode(&initial_payload).expect("decode initial cache");
    assert_cache_matches_session(&initial_cache, &origin, &info);
    let generation_before = manager.generation();
    assert_eq!(gate.refresh_count(), 0);

    // Hold the first real refresh at the loopback router until all callers
    // have entered refresh_after_token_expired, then release it.
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let manager = manager.clone();
        let failed_access = failed_access.clone();
        let started_tx = started_tx.clone();
        handles.push(tokio::spawn(async move {
            let _ = started_tx.send(());
            manager.refresh_after_token_expired(&failed_access).await
        }));
    }
    drop(started_tx);
    for _ in 0..8 {
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .expect("refresh tasks should start")
            .expect("refresh task start signal");
    }
    let first_started = tokio::time::timeout(Duration::from_secs(2), gate.first_started.acquire())
        .await
        .expect("refresh request should reach the PostgreSQL server")
        .expect("first refresh start signal");
    first_started.forget();
    gate.release_first.add_permits(1);

    let mut refreshed = Vec::new();
    for handle in handles {
        let token = handle
            .await
            .expect("refresh task join")
            .expect("single-flight refresh result");
        refreshed.push(token.expose_secret().to_owned());
    }
    assert_eq!(gate.refresh_count(), 1);
    let new_access = refreshed[0].clone();
    assert_ne!(new_access, failed_access);
    for token in &refreshed {
        assert_eq!(token, &new_access);
    }
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.generation(), generation_before);
    assert_eq!(
        manager.access_token().expect("current access").expose_secret(),
        new_access
    );
    assert_eq!(manager.copy_dek().expect("dek after refresh").as_ref(), &dek);
    let after_single = manager.info().expect("info after single-flight refresh");
    assert_eq!(after_single.session_id, info.session_id);
    assert_eq!(after_single.vault_id, vault_id);
    let after_single_payload = memory_cached_payload(&store);
    assert_ne!(after_single_payload, initial_payload);
    let single_cache =
        SecretCache::decode(&after_single_payload).expect("decode single-flight cache");
    assert_cache_matches_session(&single_cache, &origin, &after_single);

    // Repeating the call with the old failed token returns the current token
    // without issuing another refresh request.
    let current = manager
        .refresh_after_token_expired(&failed_access)
        .await
        .expect("current token returned without refresh");
    assert_eq!(current.expose_secret(), new_access);
    assert_eq!(gate.refresh_count(), 1);

    // With zero refresh grace, cached unlock succeeding proves the cache now
    // carries the rotated refresh token (the old one would revoke the family).
    manager.lock(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::Locked);
    assert_eq!(memory_cached_payload(&store), after_single_payload);
    manager
        .unlock_with_cached_secret()
        .await
        .expect("cached unlock with zero grace uses the refreshed cache token");
    assert_eq!(gate.refresh_count(), 2);
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek after cached unlock").as_ref(), &dek);
    let cached_info = manager.info().expect("info after cached unlock");
    assert_eq!(cached_info.session_id, info.session_id);
    assert_eq!(cached_info.vault_id, vault_id);
    assert_eq!(cached_info.device_id, info.device_id);
    let cached_access = manager
        .access_token()
        .expect("access after cached unlock")
        .expose_secret()
        .to_owned();
    assert_ne!(cached_access, new_access);
    let after_cached_payload = memory_cached_payload(&store);
    assert_ne!(after_cached_payload, after_single_payload);
    let cached_cache =
        SecretCache::decode(&after_cached_payload).expect("decode post-cached-unlock cache");
    assert_cache_matches_session(&cached_cache, &origin, &cached_info);
    let generation_after_unlock = manager.generation();

    // A subsequent token-expired refresh on the current token rotates the
    // already-rotated refresh token again through real PostgreSQL state.
    let next = manager
        .refresh_after_token_expired(&cached_access)
        .await
        .expect("second expired refresh against PostgreSQL");
    assert_eq!(gate.refresh_count(), 3);
    let next_access = next.expose_secret().to_owned();
    assert_ne!(next_access, cached_access);
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.generation(), generation_after_unlock);
    assert_eq!(
        manager.access_token().expect("final access").expose_secret(),
        next_access
    );
    assert_eq!(manager.copy_dek().expect("final dek").as_ref(), &dek);

    manager.logout().await.expect("logout after single-flight refresh");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert!(store.load().expect("load cache after logout").is_none());

    drop(manager);
    drop(store);
    drop(client);
    drop(raw_client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

fn pg_sync_engine_config(page_limit: u32) -> SyncEngineConfig {
    SyncEngineConfig {
        page_limit,
        ws_poll_timeout: Duration::from_secs(20),
        fallback_poll_interval: Duration::from_secs(45),
        reconnect_base_delay: Duration::from_millis(250),
        reconnect_max_delay: Duration::from_secs(5),
        websocket_enabled: false,
    }
}

fn pg_sync_checkpoint(store: &MemorySyncStateStore) -> Option<SyncCheckpoint> {
    store
        .load()
        .expect("load sync checkpoint")
        .map(|bytes| SyncCheckpoint::decode(bytes.as_slice()).expect("decode sync checkpoint"))
}

fn pg_sync_store_bytes(store: &MemorySyncStateStore) -> Vec<u8> {
    store
        .load()
        .expect("load sync checkpoint")
        .expect("sync checkpoint is present")
        .to_vec()
}

/// Encrypted record wrapper whose Debug never prints ciphertext or nonce.
#[derive(Clone, PartialEq)]
struct PgSyncRedactedRecord(EncryptedRecord);

impl std::fmt::Debug for PgSyncRedactedRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedRecord")
            .field("record_id", &self.0.record_id)
            .field("record_kind", &self.0.record_kind)
            .field("record_version", &self.0.record_version)
            .field("ciphertext_len", &self.0.ciphertext.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq)]
struct PgSyncManifestFingerprint {
    version: u64,
    categories: Vec<String>,
    tags: Vec<String>,
    bin_retention_days: i64,
    record: PgSyncRedactedRecord,
}

#[derive(Debug, Clone, PartialEq)]
struct PgSyncEntryFingerprint {
    id: [u8; ID_LEN],
    version: u64,
    title: String,
    record: PgSyncRedactedRecord,
}

#[derive(Debug, Clone, PartialEq)]
struct PgSyncTombstoneFingerprint {
    id: [u8; ID_LEN],
    version: u64,
    record: PgSyncRedactedRecord,
}

#[derive(Debug, Clone, PartialEq)]
struct PgSyncFingerprint {
    applied_revision: u64,
    restore_epoch: [u8; ID_LEN],
    min_retained_revision: u64,
    manifest: Option<PgSyncManifestFingerprint>,
    entries: Vec<PgSyncEntryFingerprint>,
    tombstones: Vec<PgSyncTombstoneFingerprint>,
}

fn pg_sync_fingerprint(engine: &SyncEngine) -> PgSyncFingerprint {
    engine
        .with_vault(|vault| {
            let manifest = match (vault.manifest_record(), vault.manifest_payload()) {
                (Some(record), Some(payload)) => Some(PgSyncManifestFingerprint {
                    version: record.record_version,
                    categories: payload.categories.clone(),
                    tags: payload.tags.clone(),
                    bin_retention_days: payload.settings.bin_retention_days,
                    record: PgSyncRedactedRecord(record.clone()),
                }),
                (None, None) => None,
                _ => panic!("manifest record and payload must be present together"),
            };
            let mut entries: Vec<_> = vault
                .entries()
                .map(|(id, entry)| PgSyncEntryFingerprint {
                    id: *id,
                    version: entry.record_version(),
                    title: entry.payload().title.clone(),
                    record: PgSyncRedactedRecord(entry.record().clone()),
                })
                .collect();
            entries.sort_by_key(|entry| entry.id);
            let mut tombstones: Vec<_> = vault
                .tombstones()
                .map(|(id, tombstone)| PgSyncTombstoneFingerprint {
                    id: *id,
                    version: tombstone.record_version(),
                    record: PgSyncRedactedRecord(tombstone.record().clone()),
                })
                .collect();
            tombstones.sort_by_key(|tombstone| tombstone.id);
            PgSyncFingerprint {
                applied_revision: vault.applied_revision(),
                restore_epoch: vault.restore_epoch(),
                min_retained_revision: vault.min_retained_revision(),
                manifest,
                entries,
                tombstones,
            }
        })
        .expect("loaded sync vault for the document fingerprint")
}

fn pg_sync_manifest_record(vault_id: [u8; ID_LEN], dek: &[u8; KEY_LEN]) -> EncryptedRecord {
    let payload = ManifestPayload::new(Vec::new(), Vec::new(), SharedSettings::default())
        .expect("strict v1 manifest payload");
    let plaintext = serde_json::to_vec(&payload).expect("serialize strict v1 manifest");
    EncryptedRecord::seal(
        dek,
        RecordMeta {
            vault_id,
            record_id: MANIFEST_RECORD_ID,
            record_kind: RecordKind::Manifest,
            operation: Operation::ManifestUpdate,
            mutation_id: random_array::<ID_LEN>().expect("manifest mutation id"),
            key_version: 1,
            record_version: 1,
        },
        &plaintext,
    )
    .expect("seal strict v1 manifest")
}

async fn pg_sync_setup_empty(client: &RemoteClient, username: &str) -> [u8; ID_LEN] {
    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = random_array::<KEY_LEN>().expect("dek");
    let manifest = pg_sync_manifest_record(vault_id, &dek);
    let staged = begin_setup(client, username, PASSWORD, RECOVERY)
        .await
        .expect("begin strict v1 setup against PostgreSQL");
    let finished = staged
        .finish(client, SetupMode::Empty, vault_id, &dek, Some(manifest))
        .await
        .expect("finish strict v1 setup against PostgreSQL");
    assert_eq!(finished.vault().state, VaultState::Active);
    assert_eq!(finished.vault().vault_id, vault_id);
    assert_eq!(finished.vault().current_revision, 1);
    vault_id
}

fn pg_sync_entry_payload(id: [u8; ID_LEN], title: &str) -> EntryPayload {
    EntryPayload {
        schema_version: SCHEMA_VERSION,
        record_kind: RecordKind::Entry,
        id: encode_id_hex(&id),
        title: title.to_owned(),
        username: "pg-sync-user".to_owned(),
        password: Zeroizing::new("pg-sync-entry-password".to_owned()),
        url: "https://sync.example.test".to_owned(),
        api_key: Zeroizing::new("pg-sync-api-key".to_owned()),
        api_endpoint: "https://api.sync.example.test".to_owned(),
        notes: "pg sync notes".to_owned(),
        category: "Work".to_owned(),
        tags: vec!["Tag".to_owned()],
        favorite: false,
        created: 100,
        updated: 200,
        deleted: None,
    }
}

async fn pg_sync_write_entry(
    client: &RemoteClient,
    access_token: &str,
    keys: &VaultKeys,
    id: [u8; ID_LEN],
    title: &str,
    base_version: u64,
) -> PutRecordResponse {
    let payload = pg_sync_entry_payload(id, title);
    let prepared = PreparedMutation::prepare_entry(keys, &payload, base_version, 1)
        .expect("prepare entry mutation");
    match prepared
        .submit(client, access_token)
        .await
        .expect("submit entry mutation against PostgreSQL")
    {
        WriteOutcome::Applied(MutationResult::Single(response)) => response,
        other => panic!("entry mutation was not applied: {other:?}"),
    }
}

#[tokio::test]
async fn postgres_sync_engine_snapshot_delta_and_conflict_recovery() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("sync-engine-snapshot-delta");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let client = RemoteClient::from_url(
        &format!("http://{}", server.addr),
        pg_loopback_config(),
    )
    .expect("remote client for the PostgreSQL sync engine test");
    let username = "PgSyncSnapshotDeltaUser";
    let vault_id = pg_sync_setup_empty(&client, username).await;

    let manager = SessionManager::new(client.clone(), None, false);
    manager
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "pg-sync-snapshot-delta-device",
            "PG Sync Snapshot Delta Device",
        )
        .await
        .expect("master login against PostgreSQL");
    assert_eq!(
        manager.info().expect("session info after login").vault_id,
        vault_id
    );
    let token = manager
        .access_token()
        .expect("access token after login")
        .expose_secret()
        .to_owned();
    let keys = manager.copy_vault_keys().expect("vault keys after login");

    let store: Arc<MemorySyncStateStore> = Arc::new(MemorySyncStateStore::new());
    let engine = SyncEngine::new(manager.clone(), store.clone(), pg_sync_engine_config(2))
        .expect("sync engine for the snapshot delta test");

    // Empty vault baseline: only the Manifest at revision 1.
    let report = engine.full_sync().await.expect("initial full sync");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, 1);
    assert_eq!(report.records, 1);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert!(
        engine
            .with_vault(|v| v.manifest_version() == Some(1) && v.applied_revision() == 1)
            .expect("loaded vault after the initial full sync")
    );
    let checkpoint = pg_sync_checkpoint(&store).expect("checkpoint after the initial full sync");
    assert_eq!(checkpoint.applied_revision(), 1);
    assert_eq!(checkpoint.record_count(), 1);
    assert_eq!(checkpoint.record_version(MANIFEST_RECORD_ID), Some(1));

    // Five new entries at revisions 2..=6.
    let entry_ids = [
        random_array::<ID_LEN>().expect("entry id 0"),
        random_array::<ID_LEN>().expect("entry id 1"),
        random_array::<ID_LEN>().expect("entry id 2"),
        random_array::<ID_LEN>().expect("entry id 3"),
        random_array::<ID_LEN>().expect("entry id 4"),
    ];
    for (index, id) in entry_ids.iter().enumerate() {
        let response = pg_sync_write_entry(
            &client,
            &token,
            &keys,
            *id,
            &format!("entry-{index}"),
            0,
        )
        .await;
        assert_eq!(response.record_id, *id);
        assert_eq!(response.record_version, 1);
        assert_eq!(response.vault_revision, 2 + index as u64);
    }

    // page_limit=2 over six records must take three snapshot pages.
    let report = engine
        .full_sync()
        .await
        .expect("full sync with five entries");
    assert!(report.full_sync);
    assert!(
        report.pages >= 3,
        "page_limit=2 over six records must take at least three pages"
    );
    assert_eq!(report.records, 6);
    assert_eq!(report.applied_revision, 6);
    assert!(
        engine
            .with_vault(|v| {
                v.entry_count() == 5
                    && entry_ids
                        .iter()
                        .all(|id| v.entry(id).is_some_and(|entry| entry.record_version() == 1))
            })
            .expect("loaded vault after the entry full sync")
    );
    let checkpoint = pg_sync_checkpoint(&store).expect("checkpoint after the entry full sync");
    assert_eq!(checkpoint.applied_revision(), 6);
    assert_eq!(checkpoint.record_count(), 6);

    // A second engine keeps the revision 6 document until the end of the
    // conflict flow; one later delta must apply consecutive A versions.
    let stale_store: Arc<MemorySyncStateStore> = Arc::new(MemorySyncStateStore::new());
    let stale_engine = SyncEngine::new(
        manager.clone(),
        stale_store.clone(),
        pg_sync_engine_config(10),
    )
    .expect("stale sync engine for the catch-up delta");
    let stale_report = stale_engine
        .full_sync()
        .await
        .expect("stale engine full sync at revision 6");
    assert_eq!(stale_report.applied_revision, 6);

    // Incremental writes: F created, A updated to v2, B purged.
    let id_a = entry_ids[0];
    let id_b = entry_ids[1];
    let id_f = random_array::<ID_LEN>().expect("entry id f");
    let added = pg_sync_write_entry(&client, &token, &keys, id_f, "entry-f", 0).await;
    assert_eq!(added.record_version, 1);
    assert_eq!(added.vault_revision, 7);
    let updated = pg_sync_write_entry(&client, &token, &keys, id_a, "entry-a-v2", 1).await;
    assert_eq!(updated.record_version, 2);
    assert_eq!(updated.vault_revision, 8);
    let purge =
        PreparedMutation::prepare_purge(&keys, id_b, 1, 1).expect("prepare purge mutation");
    let purged = match purge
        .submit(&client, &token)
        .await
        .expect("submit purge mutation against PostgreSQL")
    {
        WriteOutcome::Applied(MutationResult::Single(response)) => response,
        other => panic!("purge mutation was not applied: {other:?}"),
    };
    assert_eq!(purged.record_version, 2);
    assert_eq!(purged.vault_revision, 9);

    // Conflict before the first incremental sync. Both engines still hold A
    // at version 1 while the writer update (the entry-a-v2 write above)
    // already advanced the real PostgreSQL record to version 2.
    let checkpoint_before_conflict = pg_sync_store_bytes(&store);
    let stale_payload = pg_sync_entry_payload(id_a, "entry-a-stale-v3");
    let stale =
        PreparedMutation::prepare_entry(&keys, &stale_payload, 1, 1)
            .expect("prepare stale entry mutation");
    let conflict = match stale
        .submit(&client, &token)
        .await
        .expect("stale entry mutation must return a typed conflict")
    {
        WriteOutcome::Conflict(conflict) => conflict,
        other => panic!("stale entry mutation did not conflict: {other:?}"),
    };
    assert_eq!(conflict.kind(), ConflictKind::Version);
    assert_eq!(conflict.status(), 409);
    assert_eq!(conflict.code(), "version_conflict");
    assert!(
        conflict.conflicts().iter().any(|detail| {
            detail.record_id == id_a
                && detail.current_version == updated.record_version
                && detail.current_revision == purged.vault_revision
        }),
        "conflict detail must carry the real current version and revision"
    );
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.revision(), Some(6));
    assert!(
        engine
            .with_vault(|v| {
                v.record_version(id_a) == Some(1)
                    && v.entry(&id_a)
                        .is_some_and(|entry| entry.payload().title == "entry-0")
            })
            .expect("loaded vault after the conflict")
    );
    assert_eq!(
        pg_sync_store_bytes(&store).as_slice(),
        checkpoint_before_conflict.as_slice()
    );

    // Re-read the authoritative record and rebuild the edit on version 2.
    let (current_record, decoded) = read_current_record(&client, &token, &keys, id_a)
        .await
        .expect("re-read the current record after the conflict");
    assert_eq!(current_record.record_version, updated.record_version);
    let mut reread_payload = match decoded {
        DecodedRecord::Entry(payload) => payload,
        other => panic!("re-read record is not an entry: {other:?}"),
    };
    assert_eq!(reread_payload.title, "entry-a-v2");
    assert_eq!(reread_payload.id, encode_id_hex(&id_a));

    // The first incremental sync still lands on revision 9 and applies the
    // writer's A v2 plus F and the B purge.
    let report = engine
        .sync_incremental()
        .await
        .expect("incremental sync after F, the A update and the B purge");
    assert!(!report.full_sync);
    assert_eq!(report.applied_revision, 9);
    assert_eq!(report.deduplicated, 0);
    assert_eq!(report.records, 3);
    assert!(
        engine
            .with_vault(|v| {
                v.applied_revision() == 9
                    && v.entry(&id_f).is_some_and(|entry| entry.record_version() == 1)
                    && v.entry(&id_a).is_some_and(|entry| {
                        entry.record_version() == 2 && entry.payload().title == "entry-a-v2"
                    })
                    && v.entry(&id_b).is_none()
                    && v.tombstone(&id_b)
                        .is_some_and(|tombstone| tombstone.record_version() == 2)
            })
            .expect("loaded vault after the incremental sync")
    );
    let checkpoint = pg_sync_checkpoint(&store).expect("checkpoint after the incremental sync");
    assert_eq!(checkpoint.applied_revision(), 9);
    assert_eq!(checkpoint.record_version(MANIFEST_RECORD_ID), Some(1));
    assert_eq!(checkpoint.record_version(id_a), Some(2));
    assert_eq!(checkpoint.record_version(id_b), Some(2));
    assert_eq!(checkpoint.record_version(id_f), Some(1));

    // Retry the re-read payload from version 2 to version 3.
    reread_payload.title = "entry-a-reread-v3".to_owned();
    reread_payload.updated = 300;
    let retried = PreparedMutation::prepare_entry(
        &keys,
        &reread_payload,
        current_record.record_version,
        1,
    )
    .expect("prepare re-read entry mutation");
    let retried = match retried
        .submit(&client, &token)
        .await
        .expect("submit re-read entry mutation against PostgreSQL")
    {
        WriteOutcome::Applied(MutationResult::Single(response)) => response,
        other => panic!("re-read entry mutation was not applied: {other:?}"),
    };
    assert_eq!(retried.record_version, current_record.record_version + 1);
    assert_eq!(retried.vault_revision, purged.vault_revision + 1);

    let report = engine
        .sync_incremental()
        .await
        .expect("incremental sync after the re-read rewrite");
    assert!(!report.full_sync);
    assert_eq!(report.applied_revision, retried.vault_revision);
    assert_eq!(report.deduplicated, 0);
    assert_eq!(report.records, 1);
    assert!(
        engine
            .with_vault(|v| {
                v.record_version(id_a) == Some(3)
                    && v.entry(&id_a)
                        .is_some_and(|entry| entry.payload().title == "entry-a-reread-v3")
                    && v.tombstone(&id_b).is_some()
                    && v.entry(&id_f).is_some()
            })
            .expect("loaded vault after the re-read rewrite")
    );
    let checkpoint = pg_sync_checkpoint(&store).expect("checkpoint after the re-read rewrite");
    assert_eq!(checkpoint.applied_revision(), retried.vault_revision);
    assert_eq!(checkpoint.record_version(id_a), Some(3));
    assert_eq!(checkpoint.record_version(id_b), Some(2));

    // The stale engine applies the writer's A v2 and the re-read A v3 in one
    // delta stream from revision 6, exercising consecutive record versions.
    let stale_report = stale_engine
        .sync_incremental()
        .await
        .expect("stale engine catches up in one delta");
    assert!(!stale_report.full_sync);
    assert_eq!(stale_report.applied_revision, retried.vault_revision);
    assert_eq!(stale_report.records, 4);
    assert_eq!(stale_report.deduplicated, 0);
    assert_eq!(stale_report.pages, 1);
    assert!(
        stale_engine
            .with_vault(|v| {
                v.record_version(id_a) == Some(3)
                    && v.entry(&id_a)
                        .is_some_and(|entry| entry.payload().title == "entry-a-reread-v3")
                    && v.tombstone(&id_b)
                        .is_some_and(|tombstone| tombstone.record_version() == 2)
                    && v.entry(&id_f).is_some()
            })
            .expect("loaded vault after the stale catch-up")
    );

    // A fresh engine sees the final server state and must match the live
    // engine byte-for-byte: same Manifest, every entry, every tombstone and
    // the complete checkpoint version map.
    let summary = client
        .get_current_vault(&token)
        .await
        .expect("final vault summary");
    let fresh_store: Arc<MemorySyncStateStore> = Arc::new(MemorySyncStateStore::new());
    let fresh = SyncEngine::new(
        manager.clone(),
        fresh_store.clone(),
        pg_sync_engine_config(3),
    )
    .expect("fresh sync engine");
    let report = fresh
        .full_sync()
        .await
        .expect("fresh engine full snapshot sync");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, summary.current_revision);
    assert_eq!(engine.revision(), Some(summary.current_revision));
    assert!(
        fresh
            .with_vault(|v| {
                v.entry_count() == 5
                    && v.tombstone_count() == 1
                    && v.entry(&id_a).is_some_and(|entry| {
                        entry.record_version() == 3 && entry.payload().title == "entry-a-reread-v3"
                    })
                    && v.entry(&id_b).is_none()
                    && v.tombstone(&id_b)
                        .is_some_and(|tombstone| tombstone.record_version() == 2)
                    && v.entry(&id_f).is_some()
            })
            .expect("loaded vault from the fresh engine")
    );
    let fresh_fingerprint = pg_sync_fingerprint(&fresh);
    assert_eq!(fresh_fingerprint, pg_sync_fingerprint(&engine));
    assert_eq!(fresh_fingerprint, pg_sync_fingerprint(&stale_engine));
    assert_eq!(fresh_fingerprint.entries.len(), 5);
    assert_eq!(fresh_fingerprint.tombstones.len(), 1);
    assert_eq!(
        fresh_fingerprint
            .entries
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>(),
        {
            let mut expected = entry_ids
                .iter()
                .copied()
                .filter(|id| *id != id_b)
                .collect::<Vec<_>>();
            expected.push(id_f);
            expected.sort_unstable();
            expected
        }
    );
    let engine_checkpoint = pg_sync_checkpoint(&store).expect("live engine checkpoint");
    let fresh_checkpoint = pg_sync_checkpoint(&fresh_store).expect("fresh engine checkpoint");
    assert_eq!(fresh_checkpoint, engine_checkpoint);
    assert_eq!(fresh_checkpoint.applied_revision(), summary.current_revision);
    assert_eq!(fresh_checkpoint.record_count(), 7);
    assert_eq!(fresh_checkpoint.record_version(MANIFEST_RECORD_ID), Some(1));
    assert_eq!(fresh_checkpoint.record_version(id_a), Some(3));
    assert_eq!(fresh_checkpoint.record_version(id_b), Some(2));
    assert_eq!(fresh_checkpoint.record_version(id_f), Some(1));

    drop(fresh);
    drop(stale_engine);
    drop(engine);
    drop(manager);
    drop(keys);
    drop(client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_sync_engine_restore_and_snapshot_required_fallback() {
    let Some(db) = create_test_database().await else {
        return;
    };
    let log_dir = temp_log_dir("sync-engine-restore");
    let setup = setup_bytes();
    let backend = connect_backend(&db.url, &log_dir, &setup).await;
    let router = build_router(&backend);
    let server = TestServer::start(router.clone()).await;
    let client = RemoteClient::from_url(
        &format!("http://{}", server.addr),
        pg_loopback_config(),
    )
    .expect("remote client for the PostgreSQL restore test");
    let pool = PgPool::connect(&db.url)
        .await
        .expect("connect verification pool for the restore test");
    let username = "PgSyncRestoreUser";
    let vault_id = pg_sync_setup_empty(&client, username).await;

    let manager = SessionManager::new(client.clone(), None, false);
    manager
        .login_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "pg-sync-restore-device",
            "PG Sync Restore Device",
        )
        .await
        .expect("master login against PostgreSQL");
    let token = manager
        .access_token()
        .expect("access token after login")
        .expose_secret()
        .to_owned();
    let keys = manager.copy_vault_keys().expect("vault keys after login");

    // Two entries land at revisions 2 and 3.
    let id_a = random_array::<ID_LEN>().expect("entry id a");
    let id_b = random_array::<ID_LEN>().expect("entry id b");
    let first = pg_sync_write_entry(&client, &token, &keys, id_a, "entry-a", 0).await;
    assert_eq!(first.vault_revision, 2);
    let second = pg_sync_write_entry(&client, &token, &keys, id_b, "entry-b", 0).await;
    assert_eq!(second.vault_revision, 3);

    let store: Arc<MemorySyncStateStore> = Arc::new(MemorySyncStateStore::new());
    let engine = SyncEngine::new(manager.clone(), store.clone(), pg_sync_engine_config(10))
        .expect("sync engine for the restore test");
    let report = engine.full_sync().await.expect("initial full sync");
    assert!(report.full_sync);
    assert_eq!(report.applied_revision, 3);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert!(engine.with_vault(|v| v.entry_count() == 2).unwrap());
    let baseline = pg_sync_store_bytes(&store);
    let baseline_checkpoint = pg_sync_checkpoint(&store).expect("baseline checkpoint");
    assert_eq!(baseline_checkpoint.applied_revision(), 3);
    assert_eq!(baseline_checkpoint.record_count(), 3);
    let baseline_fingerprint = pg_sync_fingerprint(&engine);
    assert_eq!(baseline_fingerprint.entries.len(), 2);
    assert!(baseline_fingerprint.tombstones.is_empty());
    assert_eq!(
        baseline_fingerprint.manifest.as_ref().map(|m| m.version),
        Some(1)
    );

    // A server-side restore epoch change must require explicit confirmation.
    let old_epoch = engine.restore_epoch().expect("restore epoch after full sync");
    let new_epoch = random_array::<ID_LEN>().expect("new restore epoch");
    assert_ne!(old_epoch, new_epoch);
    sqlx::query("UPDATE vaults SET restore_epoch = $1 WHERE id = $2")
        .bind(new_epoch.as_slice())
        .bind(vault_id.as_slice())
        .execute(&pool)
        .await
        .expect("rotate the real restore epoch");

    assert!(matches!(
        engine.sync_incremental().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    let requirement = engine
        .restore_requirement()
        .expect("restore requirement after the epoch change");
    assert_eq!(requirement.reason, RestoreReason::RestoreEpochChanged);
    assert_eq!(requirement.stored_restore_epoch, old_epoch);
    assert_eq!(requirement.observed_restore_epoch, new_epoch);
    assert_eq!(requirement.stored_applied_revision, 3);
    assert_eq!(requirement.observed_revision, 3);
    assert_eq!(
        pg_sync_fingerprint(&engine),
        baseline_fingerprint,
        "RestoreRequired must not change any part of the in-memory document"
    );
    assert_eq!(pg_sync_store_bytes(&store).as_slice(), baseline.as_slice());

    // A full sync while RestoreRequired is rejected without auto-accepting.
    assert!(matches!(
        engine.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(engine.status(), SyncStatus::RestoreRequired);
    assert!(engine.restore_requirement().is_some());
    assert_eq!(pg_sync_fingerprint(&engine), baseline_fingerprint);
    assert_eq!(pg_sync_store_bytes(&store).as_slice(), baseline.as_slice());

    let accepted = engine
        .accept_restore_snapshot()
        .await
        .expect("accept the restore snapshot");
    assert!(accepted.full_sync);
    assert_eq!(accepted.applied_revision, 3);
    assert_eq!(engine.status(), SyncStatus::Ready);
    assert_eq!(engine.restore_epoch(), Some(new_epoch));
    assert!(engine.restore_requirement().is_none());
    assert!(engine.with_vault(|v| v.entry_count() == 2).unwrap());
    let accepted_fingerprint = pg_sync_fingerprint(&engine);
    let expected_after_accept = PgSyncFingerprint {
        applied_revision: baseline_fingerprint.applied_revision,
        restore_epoch: new_epoch,
        min_retained_revision: baseline_fingerprint.min_retained_revision,
        manifest: baseline_fingerprint.manifest.clone(),
        entries: baseline_fingerprint.entries.clone(),
        tombstones: baseline_fingerprint.tombstones.clone(),
    };
    assert_eq!(
        accepted_fingerprint, expected_after_accept,
        "accepted restore must rebuild exactly the same records under the new epoch"
    );
    let accepted_checkpoint = pg_sync_checkpoint(&store).expect("accepted checkpoint");
    assert_eq!(accepted_checkpoint.restore_epoch(), new_epoch);
    assert_eq!(accepted_checkpoint.applied_revision(), 3);

    // A same-binding checkpoint beyond the observed head requires a restore.
    let info = engine.session().info().expect("session info for the checkpoint");
    let highwater = SyncCheckpoint::new(
        accepted_checkpoint.origin().to_owned(),
        info.account_id,
        info.vault_id,
        info.key_version,
        info.password_generation,
        info.recovery_generation,
        accepted_checkpoint.restore_epoch(),
        accepted_checkpoint.applied_revision() + 10,
        accepted_checkpoint.record_versions().clone(),
    )
    .expect("high-water checkpoint variant");
    let highwater_bytes = highwater.encode().expect("encode high-water checkpoint").to_vec();
    let rollback_store: Arc<MemorySyncStateStore> = Arc::new(MemorySyncStateStore::new());
    rollback_store
        .store(highwater_bytes.as_slice())
        .expect("store high-water checkpoint");
    let rollback = SyncEngine::new(
        manager.clone(),
        rollback_store.clone(),
        pg_sync_engine_config(10),
    )
    .expect("rollback sync engine");
    assert!(matches!(
        rollback.full_sync().await,
        Err(SyncError::RestoreRequired)
    ));
    assert_eq!(rollback.status(), SyncStatus::RestoreRequired);
    let requirement = rollback
        .restore_requirement()
        .expect("high-water restore requirement");
    assert_eq!(requirement.reason, RestoreReason::RevisionRegression);
    assert_eq!(
        requirement.stored_applied_revision,
        highwater.applied_revision()
    );
    assert_eq!(requirement.observed_revision, 3);
    assert!(requirement.stored_applied_revision > requirement.observed_revision);
    assert_eq!(
        rollback_store
            .load()
            .expect("load high-water checkpoint")
            .expect("high-water checkpoint is present")
            .as_slice(),
        highwater_bytes.as_slice()
    );
    let recovered = rollback
        .accept_restore_snapshot()
        .await
        .expect("accept the high-water restore");
    assert!(recovered.full_sync);
    assert_eq!(recovered.applied_revision, 3);
    assert_eq!(rollback.status(), SyncStatus::Ready);
    let restored_fingerprint = pg_sync_fingerprint(&rollback);

    // The server retention floor forces a snapshot fallback.
    let id_c = random_array::<ID_LEN>().expect("entry id c");
    let third = pg_sync_write_entry(&client, &token, &keys, id_c, "entry-c", 0).await;
    assert_eq!(third.vault_revision, 4);
    sqlx::query("UPDATE vaults SET min_retained_revision = $1 WHERE id = $2")
        .bind(4_i64)
        .bind(vault_id.as_slice())
        .execute(&pool)
        .await
        .expect("advance the real retention floor");
    let before_snapshot = pg_sync_store_bytes(&rollback_store);

    assert!(matches!(
        rollback.sync_incremental().await,
        Err(SyncError::SnapshotRequired)
    ));
    assert_eq!(rollback.status(), SyncStatus::SnapshotRequired);
    assert_eq!(
        pg_sync_fingerprint(&rollback),
        restored_fingerprint,
        "SnapshotRequired must not change any part of the in-memory document"
    );
    assert_eq!(
        pg_sync_store_bytes(&rollback_store).as_slice(),
        before_snapshot.as_slice()
    );
    assert_eq!(
        pg_sync_checkpoint(&rollback_store)
            .expect("checkpoint after the snapshot-required delta")
            .applied_revision(),
        3
    );

    let snapshot_report = rollback
        .sync_once()
        .await
        .expect("sync_once rebuilds from a full snapshot");
    assert!(snapshot_report.full_sync);
    assert_eq!(snapshot_report.applied_revision, 4);
    assert_eq!(rollback.status(), SyncStatus::Ready);
    assert!(
        rollback
            .with_vault(|v| v.applied_revision() == 4 && v.entry_count() == 3)
            .expect("loaded vault after the snapshot fallback")
    );
    let fallback_fingerprint = pg_sync_fingerprint(&rollback);
    assert_eq!(fallback_fingerprint.applied_revision, 4);
    assert_eq!(fallback_fingerprint.entries.len(), 3);
    assert_eq!(fallback_fingerprint.tombstones, restored_fingerprint.tombstones);
    for restored_entry in &restored_fingerprint.entries {
        assert!(
            fallback_fingerprint
                .entries
                .iter()
                .any(|entry| entry == restored_entry),
            "snapshot fallback must preserve every previously synchronized entry"
        );
    }
    assert!(
        fallback_fingerprint
            .entries
            .iter()
            .any(|entry| entry.id == id_c && entry.version == 1 && entry.title == "entry-c")
    );
    let final_checkpoint =
        pg_sync_checkpoint(&rollback_store).expect("checkpoint after the snapshot fallback");
    assert_eq!(final_checkpoint.applied_revision(), 4);
    assert_eq!(final_checkpoint.record_count(), 4);
    assert_eq!(final_checkpoint.record_version(MANIFEST_RECORD_ID), Some(1));
    assert_eq!(final_checkpoint.record_version(id_c), Some(1));

    // Accepting a restore is rejected once the engine is Ready again.
    assert!(matches!(
        rollback.accept_restore_snapshot().await,
        Err(SyncError::State(_))
    ));

    pool.close().await;
    drop(rollback);
    drop(engine);
    drop(manager);
    drop(keys);
    drop(client);
    drop(server);
    backend.close().await;
    let _ = std::fs::remove_dir_all(&log_dir);
    db.cleanup().await;
}
