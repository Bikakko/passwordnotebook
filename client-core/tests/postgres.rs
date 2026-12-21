use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use opaque_ke::ServerSetup;
use pnb_client_core::{
    login_finish, login_start, registration_finish, registration_start,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::opaque::PnbOpaqueSuite;
use pnb_protocol::random_array;
use pnb_server::backend::ServerBackend;
use pnb_server::db::PostgresBackend;
use pnb_server::http::router_with_backend;
use pnb_server::{ServerConfig, ServerError, ServerLogger};
use serde::de::DeserializeOwned;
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
        migration_lease_seconds: 1,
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
    tokio::time::sleep(Duration::from_millis(1100)).await;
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
    let client = Client::new(build_router(&backend));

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

    drop(client);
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

