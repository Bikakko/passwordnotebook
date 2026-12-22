mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use common::TestServer;
use pnb_client_core::{
    ClientError, MAX_SECRET_CACHE_BYTES, MemorySecretStore, RemoteClient, RetryConfig,
    RotationCompleted, SECRET_CACHE_VERSION, SecretCache, SecretStore, TransportConfig,
    begin_rotation, begin_setup, codes, login_and_unlock, reauth_with_secret,
    registration_finish, registration_start,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::{ID_LEN, KEY_LEN, ProtocolError, random_array};
use pnb_server::backend::MemoryBackend;
use pnb_server::http::router_with_backend;
use pnb_server::{ServerConfig, ServerCore, ServerLogger};
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"flows-test-master-password";
const RECOVERY: &[u8] = b"flows-test-recovery-code-only";
const NEW_MASTER: &[u8] = b"flows-test-rotated-master-password";
const NEW_RECOVERY: &[u8] = b"flows-test-rotated-recovery-code";
const STALE_MASTER: &[u8] = b"flows-test-stale-master-password";
const STALE_RECOVERY: &[u8] = b"flows-test-stale-recovery-code";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-flows-test-{name}-{}-{nanos}",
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

async fn start_memory_server(name: &str) -> (TestServer, PathBuf) {
    let log_dir = temp_log_dir(name);
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let core = ServerCore::with_config_and_logger(ServerConfig::default(), logger)
        .expect("server core");
    let backend = Arc::new(MemoryBackend::new(core));
    let router = router_with_backend(backend);
    let server = TestServer::start(router).await;
    (server, log_dir)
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

fn make_slot(
    export_key: &[u8],
    vault_id: [u8; ID_LEN],
    slot_type: SlotType,
    credential_generation: u64,
    key_version: u64,
    slot_generation: u64,
    dek: &[u8; KEY_LEN],
) -> KeySlot {
    KeySlot::seal_dek(
        export_key,
        vault_id,
        slot_type,
        credential_generation,
        key_version,
        slot_generation,
        dek,
    )
    .expect("wrap dek")
}

async fn register_full(
    client: &RemoteClient,
    username: &str,
    password: &[u8],
    recovery: &[u8],
) -> (String, String, Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    let (pending, request) = registration_start(password).expect("master registration start");
    let started = client
        .register_start(
            &RegisterStartRequest {
                username: username.into(),
                slot_type: SlotType::Master,
                request,
                setup_id: None,
            },
            None,
        )
        .await
        .expect("initial register start");
    let setup_id = started.setup_id().to_owned();
    let setup_token = started
        .setup_token()
        .expect("initial setup token")
        .to_owned();
    let finished_master = registration_finish(pending, password, started.message())
        .expect("master registration finish");
    client
        .register_finish(
            &RegisterFinishRequest {
                setup_id: setup_id.clone(),
                slot_type: SlotType::Master,
                upload: finished_master.upload,
            },
            &setup_token,
        )
        .await
        .expect("register master finish");

    let (pending, request) = registration_start(recovery).expect("recovery registration start");
    let started = client
        .register_start(
            &RegisterStartRequest {
                username: username.into(),
                slot_type: SlotType::Recovery,
                request,
                setup_id: Some(setup_id.clone()),
            },
            Some(&setup_token),
        )
        .await
        .expect("recovery register start");
    let finished_recovery = registration_finish(pending, recovery, started.message())
        .expect("recovery registration finish");
    client
        .register_finish(
            &RegisterFinishRequest {
                setup_id: setup_id.clone(),
                slot_type: SlotType::Recovery,
                upload: finished_recovery.upload,
            },
            &setup_token,
        )
        .await
        .expect("register recovery finish");
    (
        setup_id,
        setup_token,
        finished_master.export_key,
        finished_recovery.export_key,
    )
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

fn assert_api_code(error: &ClientError, expected_status: u16, expected_code: &str) {
    let api = error
        .api()
        .unwrap_or_else(|| panic!("expected API error, got {error:?}"));
    assert_eq!(api.status, expected_status, "unexpected status: {error}");
    assert_eq!(api.code, expected_code, "unexpected code: {error}");
}

fn assert_login_rejected(error: &ClientError) {
    match error {
        ClientError::Protocol(ProtocolError::Opaque(_)) => {}
        ClientError::Api(api) if api.status == 401 && api.code == codes::INVALID_CREDENTIALS => {}
        other => panic!("expected rejected credential, got {other:?}"),
    }
}

fn assert_rotation_matches(actual: &RotationCompleted, expected: &RotationCompleted) {
    assert_eq!(actual.rotation_id(), expected.rotation_id());
    assert_eq!(actual.slot_type(), expected.slot_type());
    assert_eq!(actual.vault(), expected.vault());
    assert_eq!(actual.slot(), expected.slot());
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

#[derive(Clone, Default)]
struct SetupFailureInjector {
    register_starts: Arc<Mutex<usize>>,
    captured: Arc<Mutex<Option<(String, String)>>>,
}

async fn fail_second_register_start(
    State(state): State<SetupFailureInjector>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().path() == "/v1/auth/opaque/register/start" {
        let should_fail = {
            let mut calls = state
                .register_starts
                .lock()
                .expect("register start counter");
            *calls += 1;
            *calls == 2
        };
        if should_fail {
            let token = request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .map(str::to_owned);
            let parsed = axum::body::to_bytes(request.into_body(), 64 * 1024)
                .await
                .ok()
                .and_then(|bytes| serde_json::from_slice::<RegisterStartRequest>(&bytes).ok());
            if let Some(parsed) = parsed
                && let Some(token) = token
                && let Some(setup_id) = parsed.setup_id
            {
                *state.captured.lock().expect("captured setup") = Some((setup_id, token));
            }
            return (StatusCode::BAD_REQUEST, "injected setup staging failure").into_response();
        }
    }
    next.run(request).await
}

#[tokio::test]
async fn begin_setup_aborts_staged_setup_after_partial_failure() {
    let log_dir = temp_log_dir("setup-cleanup");
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let core = ServerCore::with_config_and_logger(ServerConfig::default(), logger)
        .expect("server core");
    let backend = Arc::new(MemoryBackend::new(core));
    let injector = SetupFailureInjector::default();
    let router = router_with_backend(backend).layer(middleware::from_fn_with_state(
        injector.clone(),
        fail_second_register_start,
    ));
    let server = TestServer::start(router).await;
    let client = client_for(&server);

    let error = begin_setup(&client, "FlowSetupCleanupUser", PASSWORD, RECOVERY)
        .await
        .expect_err("injected recovery registration failure");
    assert_api_code(&error, 400, codes::HTTP_ERROR);

    let (setup_id, setup_token) = injector
        .captured
        .lock()
        .expect("captured setup")
        .clone()
        .expect("setup identifier and token captured before the injected failure");

    let status = client
        .setup_status(&setup_id, &setup_token)
        .await
        .expect("setup remains queryable after cleanup");
    assert_eq!(status.state, SetupState::Aborted);
    assert!(status.vault_id.is_none());
    assert!(status.vault.is_none());
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn setup_empty_status_retry_abort_and_validation() {
    let (server, log_dir) = start_memory_server("setup").await;
    let client = client_for(&server);
    let username = "FlowEmptyUser";

    let staged = begin_setup(&client, username, PASSWORD, RECOVERY)
        .await
        .expect("begin setup");
    let setup_id = staged.setup_id().to_owned();
    let setup_token = staged.setup_token().to_owned();
    assert_eq!(setup_id.len(), 32);
    assert!(!setup_token.is_empty());
    let rendered = format!("{staged:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(&setup_token));
    assert!(!rendered.contains(std::str::from_utf8(RECOVERY).expect("utf8 recovery")));

    let status = staged.setup_status(&client).await.expect("setup status");
    assert_eq!(status.setup_id, setup_id);
    assert_eq!(status.state, SetupState::Provisioning);
    assert!(status.has_master_credential);
    assert!(status.has_recovery_credential);
    assert!(status.vault_id.is_none());
    assert!(status.vault.is_none());

    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = random_array::<KEY_LEN>().expect("dek");
    let manifest = make_manifest(vault_id, &dek);

    let missing = staged
        .finish(&client, SetupMode::Empty, vault_id, &dek, None)
        .await
        .expect_err("empty setup requires an initial manifest");
    assert!(matches!(missing, ClientError::InvalidInput(_)));
    let unexpected_manifest = staged
        .finish(
            &client,
            SetupMode::Migration,
            vault_id,
            &dek,
            Some(manifest.clone()),
        )
        .await
        .expect_err("migration setup must not include a manifest");
    assert!(matches!(unexpected_manifest, ClientError::InvalidInput(_)));
    let still = staged.setup_status(&client).await.expect("still provisioning");
    assert_eq!(still.state, SetupState::Provisioning);

    let completed = staged
        .finish(
            &client,
            SetupMode::Empty,
            vault_id,
            &dek,
            Some(manifest.clone()),
        )
        .await
        .expect("finish empty setup");
    let vault = completed.vault();
    assert_eq!(vault.vault_id, vault_id);
    assert_eq!(vault.state, VaultState::Active);
    assert_eq!(vault.current_revision, 1);
    assert_eq!(vault.key_version, 1);
    assert_eq!(vault.password_generation, 1);
    assert_eq!(vault.recovery_generation, 1);
    assert!(completed.maintenance_token().is_none());
    assert!(completed.maintenance_token_secret().is_none());
    assert!(completed.maintenance_expires_at().is_none());
    let rendered = format!("{completed:?}");
    assert!(rendered.contains("SetupCompleted"));
    assert!(!rendered.contains(std::str::from_utf8(RECOVERY).expect("utf8 recovery")));

    let retried = staged
        .finish(&client, SetupMode::Empty, vault_id, &dek, Some(manifest))
        .await
        .expect("idempotent setup finish retry");
    assert_eq!(retried.vault(), completed.vault());
    assert!(retried.maintenance_token().is_none());

    let done = staged.setup_status(&client).await.expect("completed status");
    assert_eq!(done.state, SetupState::Completed);
    assert_eq!(done.vault_id, Some(vault_id));
    assert_eq!(done.vault.as_ref(), Some(completed.vault()));

    let abort_err = staged
        .abort(&client)
        .await
        .expect_err("completed setup cannot be aborted");
    assert_api_code(&abort_err, 409, codes::SETUP_ALREADY_COMPLETED);

    // A second setup operation can be aborted idempotently and cannot finish.
    let abort_staged = begin_setup(&client, "FlowAbortUser", PASSWORD, RECOVERY)
        .await
        .expect("begin abort setup");
    let aborted_id = abort_staged.setup_id().to_owned();
    let abort_token = abort_staged.setup_token().to_owned();
    assert!(!format!("{abort_staged:?}").contains(&abort_token));
    abort_staged.abort(&client).await.expect("abort setup");
    let aborted = abort_staged
        .setup_status(&client)
        .await
        .expect("aborted setup status");
    assert_eq!(aborted.setup_id, aborted_id);
    assert_eq!(aborted.state, SetupState::Aborted);
    assert!(aborted.vault_id.is_none());
    assert!(aborted.vault.is_none());
    abort_staged
        .abort(&client)
        .await
        .expect("abort is idempotent");

    let aborted_vault = random_array::<ID_LEN>().expect("vault id");
    let aborted_dek = random_array::<KEY_LEN>().expect("dek");
    let finish_err = abort_staged
        .finish(
            &client,
            SetupMode::Empty,
            aborted_vault,
            &aborted_dek,
            Some(make_manifest(aborted_vault, &aborted_dek)),
        )
        .await
        .expect_err("aborted setup cannot finish");
    assert_api_code(&finish_err, 409, codes::SETUP_ABORTED);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn setup_migration_returns_maintenance_token_and_validates_mode() {
    let (server, log_dir) = start_memory_server("migration").await;
    let client = client_for(&server);
    let username = "FlowMigrationUser";

    let staged = begin_setup(&client, username, PASSWORD, RECOVERY)
        .await
        .expect("begin migration setup");
    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = random_array::<KEY_LEN>().expect("dek");
    let manifest = make_manifest(vault_id, &dek);

    let with_manifest = staged
        .finish(
            &client,
            SetupMode::Migration,
            vault_id,
            &dek,
            Some(manifest),
        )
        .await
        .expect_err("migration setup with initial manifest must fail");
    assert!(matches!(with_manifest, ClientError::InvalidInput(_)));
    let without_manifest = staged
        .finish(&client, SetupMode::Empty, vault_id, &dek, None)
        .await
        .expect_err("empty setup without initial manifest must fail");
    assert!(matches!(without_manifest, ClientError::InvalidInput(_)));

    let completed = staged
        .finish(&client, SetupMode::Migration, vault_id, &dek, None)
        .await
        .expect("finish migration setup");
    let vault = completed.vault();
    assert_eq!(vault.vault_id, vault_id);
    assert_eq!(vault.state, VaultState::Provisioning);
    assert_eq!(vault.current_revision, 0);
    assert_eq!(vault.key_version, 1);
    assert_eq!(vault.password_generation, 1);
    assert_eq!(vault.recovery_generation, 1);

    let maintenance_token = completed
        .maintenance_token()
        .expect("migration maintenance token")
        .to_owned();
    assert!(!maintenance_token.is_empty());
    assert!(completed.maintenance_expires_at().is_some());
    let rendered = format!("{completed:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(&maintenance_token));
    assert!(!rendered.contains(std::str::from_utf8(RECOVERY).expect("utf8 recovery")));
    let secret = completed
        .maintenance_token_secret()
        .expect("maintenance token secret");
    assert!(format!("{secret:?}").contains("<redacted>"));
    assert!(!format!("{secret:?}").contains(&maintenance_token));

    let status = staged
        .setup_status(&client)
        .await
        .expect("migration setup status");
    assert_eq!(status.state, SetupState::Completed);
    assert_eq!(status.vault_id, Some(vault_id));
    assert_eq!(
        status.vault.as_ref().map(|summary| summary.state),
        Some(VaultState::Provisioning)
    );

    let abort_err = staged
        .abort(&client)
        .await
        .expect_err("completed migration setup cannot be aborted");
    assert_api_code(&abort_err, 409, codes::SETUP_ALREADY_COMPLETED);

    let retried = staged
        .finish(&client, SetupMode::Migration, vault_id, &dek, None)
        .await
        .expect("idempotent migration finish retry");
    assert_eq!(retried.vault(), completed.vault());
    assert!(retried.maintenance_token().is_none());
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn login_unlock_master_recovery_wrong_password_and_cache_roundtrip() {
    let (server, log_dir) = start_memory_server("login-cache").await;
    let client = client_for(&server);
    let username = "FlowLoginUser";
    let (vault_id, dek) = setup_empty(&client, username).await;

    let master = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-master",
        "Master Device",
    )
    .await
    .expect("master login and unlock");
    let master_keys = master.keys();
    assert_eq!(master.vault_id(), vault_id);
    assert_eq!(master_keys.vault_id(), vault_id);
    assert_eq!(master_keys.slot_type(), SlotType::Master);
    assert_eq!(master_keys.credential_generation(), 1);
    assert_eq!(master_keys.slot_generation(), 1);
    assert_eq!(master_keys.key_version(), 1);
    assert_eq!(master_keys.password_generation(), 1);
    assert_eq!(master_keys.recovery_generation(), 1);
    assert_eq!(master_keys.copy_dek().as_ref(), &dek);
    assert_eq!(master.session().device_id(), "device-master");
    let rendered = format!("{master:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(master.session().access_token()));
    assert!(!rendered.contains(master.session().refresh_token()));

    let recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery",
        "Recovery Device",
    )
    .await
    .expect("recovery login and unlock");
    assert_eq!(recovery.vault_id(), vault_id);
    assert_eq!(recovery.keys().slot_type(), SlotType::Recovery);
    assert_eq!(recovery.keys().credential_generation(), 1);
    assert_eq!(recovery.keys().slot_generation(), 1);
    assert_eq!(recovery.keys().key_version(), 1);
    assert_eq!(recovery.keys().password_generation(), 1);
    assert_eq!(recovery.keys().recovery_generation(), 1);
    assert_eq!(recovery.keys().copy_dek().as_ref(), &dek);

    let origin = format!("http://{}", server.addr);
    let cache = SecretCache::from_unlocked_login(&origin, &master)
        .expect("build cache from unlocked login");
    assert_eq!(cache.origin(), origin);
    assert_eq!(cache.account_id(), master.session().account_id());
    assert_eq!(cache.vault_id(), vault_id);
    assert_eq!(cache.device_id(), "device-master");
    assert_eq!(cache.session_id(), master.session().session_id());
    assert_eq!(cache.slot_type(), SlotType::Master);
    assert_eq!(cache.credential_generation(), 1);
    assert_eq!(cache.slot_generation(), 1);
    assert_eq!(cache.key_version(), 1);
    assert_eq!(cache.password_generation(), 1);
    assert_eq!(cache.recovery_generation(), 1);
    assert_eq!(
        cache.refresh_expires_at(),
        master.session().refresh_expires_at()
    );
    assert!(cache.matches_vault_keys(master_keys));
    assert_eq!(cache.expected_key_slot(), master_keys.expected_key_slot());

    let rendered = format!("{cache:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(master.session().access_token()));
    assert!(!rendered.contains(master.session().refresh_token()));

    let encoded = cache.encode().expect("encode cache");
    assert!(encoded.len() <= MAX_SECRET_CACHE_BYTES);
    assert!(!contains_bytes(
        &encoded,
        master.session().access_token().as_bytes()
    ));
    assert!(!contains_bytes(&encoded, PASSWORD));
    assert!(!contains_bytes(&encoded, RECOVERY));

    let decoded = SecretCache::decode(&encoded).expect("decode cache");
    assert_eq!(decoded.origin(), origin);
    assert_eq!(decoded.account_id(), master.session().account_id());
    assert_eq!(decoded.vault_id(), vault_id);
    assert_eq!(decoded.device_id(), "device-master");
    assert_eq!(decoded.session_id(), master.session().session_id());
    assert_eq!(decoded.slot_type(), SlotType::Master);
    assert_eq!(decoded.credential_generation(), 1);
    assert_eq!(decoded.slot_generation(), 1);
    assert_eq!(decoded.key_version(), 1);
    assert_eq!(decoded.password_generation(), 1);
    assert_eq!(decoded.recovery_generation(), 1);
    assert_eq!(
        decoded.refresh_expires_at(),
        master.session().refresh_expires_at()
    );
    assert!(decoded.matches_vault_keys(master_keys));
    assert_eq!(decoded.expected_key_slot(), master_keys.expected_key_slot());

    let access = master.session().access_token();
    let summary = client
        .get_current_vault(access)
        .await
        .expect("current vault");
    let key_slots = client
        .get_key_slots(access, vault_id)
        .await
        .expect("key slots");
    let restored = decoded
        .restore_vault_keys(&summary, &key_slots)
        .expect("restore cached keys");
    assert_eq!(restored.copy_dek().as_ref(), master_keys.copy_dek().as_ref());
    assert_eq!(restored.expected_key_slot(), master_keys.expected_key_slot());
    assert_eq!(restored.vault_summary(), summary);

    let recovery_cache =
        SecretCache::from_unlocked_login(&origin, &recovery).expect("recovery cache");
    assert_eq!(recovery_cache.slot_type(), SlotType::Recovery);
    assert_eq!(recovery_cache.credential_generation(), 1);
    assert_eq!(recovery_cache.password_generation(), 1);
    assert_eq!(recovery_cache.recovery_generation(), 1);
    assert!(recovery_cache.matches_vault_keys(recovery.keys()));
    let recovery_encoded = recovery_cache.encode().expect("encode recovery cache");
    let recovery_decoded = SecretCache::decode(&recovery_encoded).expect("decode recovery cache");
    let recovery_restored = recovery_decoded
        .restore_vault_keys(&summary, &key_slots)
        .expect("restore recovery cached keys");
    assert_eq!(
        recovery_restored.expected_key_slot(),
        recovery.keys().expected_key_slot()
    );
    assert_eq!(
        recovery_restored.copy_dek().as_ref(),
        recovery.keys().copy_dek().as_ref()
    );

    let mut stale_summary = summary.clone();
    stale_summary.password_generation += 1;
    let mismatch = decoded
        .restore_vault_keys(&stale_summary, &key_slots)
        .expect_err("stale summary must be rejected");
    assert!(matches!(
        mismatch,
        ClientError::Protocol(ProtocolError::InvalidKeySlot)
    ));

    let mut tampered = encoded.to_vec();
    tampered[4..6].copy_from_slice(&(SECRET_CACHE_VERSION + 1).to_le_bytes());
    assert!(matches!(
        SecretCache::decode(&tampered),
        Err(ClientError::InvalidCache(_))
    ));
    assert!(matches!(
        SecretCache::decode(&encoded[..encoded.len() - 1]),
        Err(ClientError::InvalidCache(_))
    ));

    let store = MemorySecretStore::new();
    assert!(store.load().expect("empty load").is_none());
    store.store(&encoded).expect("store cache");
    let loaded = store.load().expect("load cache").expect("stored payload");
    assert_eq!(loaded.as_slice(), encoded.as_slice());
    assert!(format!("{store:?}").contains("loaded: true"));
    let object: &dyn SecretStore = &store;
    object.clear().expect("clear cache");
    assert!(object.load().expect("cleared load").is_none());
    assert!(format!("{store:?}").contains("loaded: false"));

    let invalid_origin = SecretCache::from_unlocked_login("http://example.com", &master)
        .expect_err("non-loopback HTTP origin must be rejected");
    assert!(matches!(invalid_origin, ClientError::InvalidInput(_)));

    let wrong_password = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        b"definitely wrong password",
        "device-bad",
        "Bad Device",
    )
    .await
    .expect_err("wrong password must fail");
    assert_login_rejected(&wrong_password);

    let devices = client.list_devices(access).await.expect("list devices");
    assert_eq!(devices.devices.len(), 2);
    assert!(
        devices
            .devices
            .iter()
            .any(|device| device.device_id == "device-master")
    );
    assert!(
        devices
            .devices
            .iter()
            .any(|device| device.device_id == "device-recovery")
    );
    assert!(
        !devices
            .devices
            .iter()
            .any(|device| device.device_id == "device-bad")
    );
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn failed_unlock_after_login_logs_out_and_returns_no_secrets() {
    let (server, log_dir) = start_memory_server("failed-unlock").await;
    let client = client_for(&server);
    let username = "FlowFailedUnlockUser";
    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = random_array::<KEY_LEN>().expect("dek");

    let (setup_id, setup_token, master_export, recovery_export) =
        register_full(&client, username, PASSWORD, RECOVERY).await;
    let mut corrupted_master_export = master_export.to_vec();
    corrupted_master_export[0] ^= 0x5a;

    let finished = client
        .setup_finish(
            &setup_id,
            &setup_token,
            &SetupFinishRequest {
                mode: SetupMode::Empty,
                vault_id,
                slots: vec![
                    make_slot(
                        &corrupted_master_export,
                        vault_id,
                        SlotType::Master,
                        1,
                        1,
                        1,
                        &dek,
                    ),
                    make_slot(
                        &recovery_export,
                        vault_id,
                        SlotType::Recovery,
                        1,
                        1,
                        1,
                        &dek,
                    ),
                ],
                initial_manifest: Some(make_manifest(vault_id, &dek)),
            },
        )
        .await
        .expect("corrupted-slot setup finish");
    assert_eq!(finished.vault().state, VaultState::Active);

    let failed = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-failed",
        "Failed Device",
    )
    .await
    .expect_err("slot sealed with the wrong export key cannot unlock");
    assert!(matches!(
        failed,
        ClientError::Protocol(ProtocolError::Authentication)
    ));

    let recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery",
        "Recovery Device",
    )
    .await
    .expect("recovery slot still unlocks");
    assert_eq!(recovery.keys().copy_dek().as_ref(), &dek);

    let devices = client
        .list_devices(recovery.session().access_token())
        .await
        .expect("list devices after failed unlock");
    assert_eq!(
        devices.devices.len(),
        1,
        "failed unlock must log out its fresh session"
    );
    assert_eq!(devices.devices[0].device_id, "device-recovery");
    assert!(devices.devices[0].current);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn reauth_with_secret_returns_redacted_maintenance_token() {
    let (server, log_dir) = start_memory_server("reauth").await;
    let client = client_for(&server);
    let username = "FlowReauthUser";
    let (_vault_id, _dek) = setup_empty(&client, username).await;

    let master = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-master",
        "Master Device",
    )
    .await
    .expect("master unlock");
    let access = master.session().access_token();

    let reauth = reauth_with_secret(
        &client,
        access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("master reauth");
    let maintenance_token = reauth.maintenance_token().to_owned();
    assert!(!maintenance_token.is_empty());
    assert!(reauth.expires_at() > 0);
    let rendered = format!("{reauth:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(&maintenance_token));
    let secret = reauth.maintenance_token_secret();
    assert!(format!("{secret:?}").contains("<redacted>"));
    assert!(!format!("{secret:?}").contains(&maintenance_token));

    let wrong = reauth_with_secret(
        &client,
        access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        b"wrong reauth password",
    )
    .await
    .expect_err("reauth with wrong password must fail");
    assert_login_rejected(&wrong);

    let recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery",
        "Recovery Device",
    )
    .await
    .expect("recovery unlock");
    let recovery_reauth = reauth_with_secret(
        &client,
        recovery.session().access_token(),
        SlotType::Recovery,
        MaintenancePurpose::CredentialRotation,
        RECOVERY,
    )
    .await
    .expect("recovery reauth");
    assert!(!recovery_reauth.maintenance_token().is_empty());
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn master_rotation_completes_revokes_and_replays_idempotently() {
    let (server, log_dir) = start_memory_server("master-rotation").await;
    let client = client_for(&server);
    let username = "FlowMasterRotationUser";
    let (vault_id, _dek) = setup_empty(&client, username).await;

    let first = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-first",
        "First Device",
    )
    .await
    .expect("first master unlock");
    let second = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-second",
        "Second Device",
    )
    .await
    .expect("second master unlock");
    let keys1 = first.keys();
    let access1 = first.session().access_token();
    let access2 = second.session().access_token();

    let reauth = reauth_with_secret(
        &client,
        access1,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("master reauth");
    let maintenance = reauth.maintenance_token().to_owned();

    let master_expectation = keys1.expectation_for_slot(SlotType::Master);
    assert_eq!(master_expectation, keys1.expected_key_slot());
    assert_eq!(keys1.slot_generation_for(SlotType::Master), 1);
    let recovery_expectation = keys1.expectation_for_slot(SlotType::Recovery);
    assert_eq!(
        recovery_expectation,
        KeySlotExpectation {
            vault_id,
            slot_type: SlotType::Recovery,
            credential_generation: keys1.recovery_generation(),
            key_version: keys1.key_version(),
            slot_generation: 1,
        }
    );
    assert_eq!(keys1.slot_generation_for(SlotType::Recovery), 1);

    let pending = begin_rotation(
        &client,
        access1,
        &maintenance,
        keys1,
        SlotType::Master,
        NEW_MASTER,
    )
    .await
    .expect("begin master rotation");
    let rotation_id = pending.rotation_id();
    assert_eq!(pending.slot_type(), SlotType::Master);
    assert_eq!(pending.expected_credential_generation(), 1);
    assert_eq!(pending.expected_slot_generation(), 1);
    assert_eq!(pending.expected_key_version(), 1);
    let rendered = format!("{pending:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(&maintenance));
    assert!(!rendered.contains(std::str::from_utf8(NEW_MASTER).expect("utf8 master")));

    let prepared = pending
        .prepare_finish(keys1, NEW_MASTER)
        .expect("prepare master rotation finish");
    assert_eq!(prepared.rotation_id(), rotation_id);
    assert_eq!(prepared.slot_type(), SlotType::Master);
    assert_eq!(prepared.expected_credential_generation(), 1);
    assert_eq!(prepared.expected_slot_generation(), 1);
    assert_eq!(prepared.expected_key_version(), 1);
    assert_eq!(prepared.prepared_slot().vault_id, vault_id);
    assert_eq!(prepared.prepared_slot().slot_type, SlotType::Master);
    assert_eq!(prepared.prepared_slot().credential_generation, 2);
    assert_eq!(prepared.prepared_slot().slot_generation, 2);
    assert_eq!(prepared.prepared_slot().key_version, 1);
    let rendered = format!("{prepared:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(std::str::from_utf8(NEW_MASTER).expect("utf8 master")));

    let staged_status = prepared
        .query_status(&client, access1)
        .await
        .expect_err("staged rotation status conflicts");
    assert_api_code(&staged_status, 409, codes::OPERATION_STATE_CONFLICT);

    let completed = prepared
        .submit(&client, access1, &maintenance)
        .await
        .expect("activate master rotation");
    assert_eq!(completed.rotation_id(), rotation_id);
    assert_eq!(completed.slot_type(), SlotType::Master);
    assert_eq!(completed.vault().vault_id, vault_id);
    assert_eq!(completed.vault().state, VaultState::Active);
    assert_eq!(completed.vault().key_version, 1);
    assert_eq!(completed.vault().password_generation, 2);
    assert_eq!(completed.vault().recovery_generation, 1);
    assert_eq!(completed.slot().credential_generation, 2);
    assert_eq!(completed.slot().slot_generation, 2);
    assert_eq!(completed.slot().key_version, 1);
    let rendered = format!("{completed:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(std::str::from_utf8(NEW_MASTER).expect("utf8 master")));

    let revoked1 = client
        .get_current_vault(access1)
        .await
        .expect_err("old access token revoked by master rotation");
    assert!(revoked1.is_session_revoked());
    assert!(revoked1.is_session_fatal());
    assert_api_code(&revoked1, 401, codes::SESSION_REVOKED);
    let revoked2 = client
        .get_current_vault(access2)
        .await
        .expect_err("other master session revoked by master rotation");
    assert!(revoked2.is_session_revoked());

    let old_password = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-old",
        "Old Device",
    )
    .await
    .expect_err("old master password cannot log in");
    assert_login_rejected(&old_password);

    let new_login = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        NEW_MASTER,
        "device-new",
        "New Device",
    )
    .await
    .expect("new master login after rotation");
    let keys2 = new_login.keys();
    let access_new = new_login.session().access_token();
    assert_eq!(keys2.vault_id(), vault_id);
    assert_eq!(keys2.slot_type(), SlotType::Master);
    assert_eq!(keys2.credential_generation(), 2);
    assert_eq!(keys2.slot_generation(), 2);
    assert_eq!(keys2.key_version(), 1);
    assert_eq!(keys2.password_generation(), 2);
    assert_eq!(keys2.recovery_generation(), 1);
    assert_eq!(keys2.copy_dek().as_ref(), keys1.copy_dek().as_ref());

    let devices = client
        .list_devices(access_new)
        .await
        .expect("devices after master rotation");
    assert_eq!(devices.devices.len(), 1);
    assert_eq!(devices.devices[0].device_id, "device-new");
    assert!(devices.devices[0].current);

    let status = prepared
        .query_status(&client, access_new)
        .await
        .expect("idempotent rotation status after re-login");
    assert_rotation_matches(&status, &completed);

    let new_reauth = reauth_with_secret(
        &client,
        access_new,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        NEW_MASTER,
    )
    .await
    .expect("reauth with rotated master password");
    let replay = prepared
        .submit(&client, access_new, new_reauth.maintenance_token())
        .await
        .expect("idempotent rotate finish replay");
    assert_rotation_matches(&replay, &completed);
    let status_again = prepared
        .query_status(&client, access_new)
        .await
        .expect("status after replay");
    assert_rotation_matches(&status_again, &completed);

    // A rotation staged with stale keys must be rejected client-side when
    // preparing with the current keys, and server-side when submitted with
    // stale expected generations.
    let stale_pending = begin_rotation(
        &client,
        access_new,
        new_reauth.maintenance_token(),
        keys1,
        SlotType::Master,
        STALE_MASTER,
    )
    .await
    .expect("start stale rotation");
    assert_eq!(stale_pending.expected_credential_generation(), 1);
    assert_eq!(stale_pending.expected_slot_generation(), 1);
    let mismatch = stale_pending
        .prepare_finish(keys2, STALE_MASTER)
        .expect_err("current keys reject stale pending rotation");
    assert!(matches!(
        mismatch,
        ClientError::Protocol(ProtocolError::InvalidKeySlot)
    ));

    let stale_pending = begin_rotation(
        &client,
        access_new,
        new_reauth.maintenance_token(),
        keys1,
        SlotType::Master,
        STALE_MASTER,
    )
    .await
    .expect("start second stale rotation");
    let stale_prepared = stale_pending
        .prepare_finish(keys1, STALE_MASTER)
        .expect("stale rotation prepared with stale keys");
    let stale_submit = stale_prepared
        .submit(&client, access_new, new_reauth.maintenance_token())
        .await
        .expect_err("server rejects stale expected generations");
    assert_api_code(&stale_submit, 409, codes::OPERATION_STATE_CONFLICT);
    let vault_after = client
        .get_current_vault(access_new)
        .await
        .expect("vault after rejected stale rotation");
    assert_eq!(vault_after.password_generation, 2);
    assert_eq!(vault_after.recovery_generation, 1);
    assert_rotation_matches(
        &prepared
            .query_status(&client, access_new)
            .await
            .expect("active rotation remains queryable"),
        &completed,
    );

    let recovery_login = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery",
        "Recovery Device",
    )
    .await
    .expect("recovery credential still unlocks after master rotation");
    assert_eq!(recovery_login.keys().slot_type(), SlotType::Recovery);
    assert_eq!(recovery_login.keys().credential_generation(), 1);
    assert_eq!(recovery_login.keys().slot_generation(), 1);
    assert_eq!(recovery_login.keys().key_version(), 1);
    assert_eq!(recovery_login.keys().password_generation(), 2);
    assert_eq!(recovery_login.keys().recovery_generation(), 1);
    assert_eq!(
        recovery_login.keys().copy_dek().as_ref(),
        keys1.copy_dek().as_ref()
    );
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn recovery_rotation_preserves_master_session_and_rotates_recovery() {
    let (server, log_dir) = start_memory_server("recovery-rotation").await;
    let client = client_for(&server);
    let username = "FlowRecoveryRotationUser";
    let (vault_id, dek) = setup_empty(&client, username).await;

    let master = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-master",
        "Master Device",
    )
    .await
    .expect("master unlock");
    let recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery",
        "Recovery Device",
    )
    .await
    .expect("recovery unlock");
    let master_access = master.session().access_token();
    let recovery_access = recovery.session().access_token();
    let keys_master = master.keys();
    let keys_recovery = recovery.keys();
    assert_eq!(
        keys_recovery.expectation_for_slot(SlotType::Master),
        keys_master.expectation_for_slot(SlotType::Master)
    );
    assert_eq!(
        keys_recovery.expectation_for_slot(SlotType::Recovery),
        keys_master.expectation_for_slot(SlotType::Recovery)
    );

    let reauth = reauth_with_secret(
        &client,
        master_access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("master reauth");
    let maintenance = reauth.maintenance_token().to_owned();

    let pending = begin_rotation(
        &client,
        master_access,
        &maintenance,
        keys_master,
        SlotType::Recovery,
        NEW_RECOVERY,
    )
    .await
    .expect("begin recovery rotation from master-unlocked keys");
    assert_eq!(pending.slot_type(), SlotType::Recovery);
    assert_eq!(pending.expected_credential_generation(), 1);
    assert_eq!(pending.expected_slot_generation(), 1);
    assert_eq!(pending.expected_key_version(), 1);
    assert_eq!(
        pending.expected_key_slot(),
        keys_master.expectation_for_slot(SlotType::Recovery)
    );
    let prepared = pending
        .prepare_finish(keys_master, NEW_RECOVERY)
        .expect("prepare recovery rotation finish from master keys");
    assert_eq!(prepared.slot_type(), SlotType::Recovery);
    assert_eq!(prepared.prepared_slot().vault_id, vault_id);
    assert_eq!(prepared.prepared_slot().slot_type, SlotType::Recovery);
    assert_eq!(prepared.prepared_slot().credential_generation, 2);
    assert_eq!(prepared.prepared_slot().slot_generation, 2);
    assert_eq!(prepared.prepared_slot().key_version, 1);
    let rendered = format!("{prepared:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(std::str::from_utf8(NEW_RECOVERY).expect("utf8 recovery")));

    let completed = prepared
        .submit(&client, master_access, &maintenance)
        .await
        .expect("activate recovery rotation");
    assert_eq!(completed.slot_type(), SlotType::Recovery);
    assert_eq!(completed.vault().vault_id, vault_id);
    assert_eq!(completed.vault().state, VaultState::Active);
    assert_eq!(completed.vault().key_version, 1);
    assert_eq!(completed.vault().password_generation, 1);
    assert_eq!(completed.vault().recovery_generation, 2);
    assert_eq!(completed.slot().credential_generation, 2);
    assert_eq!(completed.slot().slot_generation, 2);
    assert_eq!(completed.slot().key_version, 1);
    assert_eq!(completed.slot().slot_type, SlotType::Recovery);
    let rendered = format!("{completed:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(std::str::from_utf8(NEW_RECOVERY).expect("utf8 recovery")));

    let current = client
        .get_current_vault(master_access)
        .await
        .expect("master session preserved after recovery rotation");
    assert_eq!(current.vault_id, vault_id);
    assert_eq!(current.password_generation, 1);
    assert_eq!(current.recovery_generation, 2);
    let devices = client
        .list_devices(master_access)
        .await
        .expect("devices after recovery rotation");
    assert!(
        devices
            .devices
            .iter()
            .any(|device| device.device_id == "device-master" && device.current)
    );
    assert!(
        !devices
            .devices
            .iter()
            .any(|device| device.device_id == "device-recovery")
    );

    let revoked = client
        .get_current_vault(recovery_access)
        .await
        .expect_err("recovery session revoked by recovery rotation");
    assert!(revoked.is_session_revoked());
    assert_api_code(&revoked, 401, codes::SESSION_REVOKED);

    let status = prepared
        .query_status(&client, master_access)
        .await
        .expect("recovery rotation status via preserved master session");
    assert_rotation_matches(&status, &completed);
    let replay = prepared
        .submit(&client, master_access, &maintenance)
        .await
        .expect("recovery rotate finish replay");
    assert_rotation_matches(&replay, &completed);

    let old_recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-old-recovery",
        "Old Recovery Device",
    )
    .await
    .expect_err("old recovery code cannot log in");
    assert_login_rejected(&old_recovery);

    let new_recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        NEW_RECOVERY,
        "device-new-recovery",
        "New Recovery Device",
    )
    .await
    .expect("new recovery code unlocks");
    assert_eq!(new_recovery.keys().slot_type(), SlotType::Recovery);
    assert_eq!(new_recovery.keys().credential_generation(), 2);
    assert_eq!(new_recovery.keys().slot_generation(), 2);
    assert_eq!(new_recovery.keys().key_version(), 1);
    assert_eq!(new_recovery.keys().password_generation(), 1);
    assert_eq!(new_recovery.keys().recovery_generation(), 2);
    assert_eq!(new_recovery.keys().copy_dek().as_ref(), &dek);
    assert_eq!(
        new_recovery.keys().copy_dek().as_ref(),
        keys_master.copy_dek().as_ref()
    );
    assert_eq!(
        new_recovery.keys().expected_key_slot(),
        completed.slot().expectation()
    );

    // A rotation snapshotted against the old target slot must be rejected
    // client-side when prepared with keys that already saw the new generation.
    let stale_pending = begin_rotation(
        &client,
        master_access,
        &maintenance,
        keys_master,
        SlotType::Recovery,
        STALE_RECOVERY,
    )
    .await
    .expect("start stale recovery rotation from the old snapshot");
    assert_eq!(stale_pending.expected_credential_generation(), 1);
    assert_eq!(stale_pending.expected_slot_generation(), 1);
    let mismatch = stale_pending
        .prepare_finish(new_recovery.keys(), STALE_RECOVERY)
        .expect_err("current recovery keys reject the stale target snapshot");
    assert!(matches!(
        mismatch,
        ClientError::Protocol(ProtocolError::InvalidKeySlot)
    ));
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn master_rotation_can_start_from_recovery_unlocked_keys() {
    let (server, log_dir) = start_memory_server("cross-slot-master-rotation").await;
    let client = client_for(&server);
    let username = "FlowCrossSlotMasterUser";
    let (vault_id, dek) = setup_empty(&client, username).await;

    let recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery",
        "Recovery Device",
    )
    .await
    .expect("recovery unlock");
    let keys = recovery.keys();
    let access = recovery.session().access_token();
    assert_eq!(keys.slot_type(), SlotType::Recovery);

    let reauth = reauth_with_secret(
        &client,
        access,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
        PASSWORD,
    )
    .await
    .expect("master reauth from a recovery-unlocked session");
    let maintenance = reauth.maintenance_token().to_owned();

    let pending = begin_rotation(
        &client,
        access,
        &maintenance,
        keys,
        SlotType::Master,
        NEW_MASTER,
    )
    .await
    .expect("begin master rotation from recovery-unlocked keys");
    assert_eq!(pending.slot_type(), SlotType::Master);
    assert_eq!(
        pending.expected_key_slot(),
        keys.expectation_for_slot(SlotType::Master)
    );
    assert_eq!(pending.expected_credential_generation(), 1);
    assert_eq!(pending.expected_slot_generation(), 1);
    assert_eq!(pending.expected_key_version(), 1);

    let prepared = pending
        .prepare_finish(keys, NEW_MASTER)
        .expect("prepare master rotation finish from recovery keys");
    assert_eq!(prepared.slot_type(), SlotType::Master);
    assert_eq!(prepared.prepared_slot().vault_id, vault_id);
    assert_eq!(prepared.prepared_slot().slot_type, SlotType::Master);
    assert_eq!(prepared.prepared_slot().credential_generation, 2);
    assert_eq!(prepared.prepared_slot().slot_generation, 2);
    assert_eq!(prepared.prepared_slot().key_version, 1);

    let completed = prepared
        .submit(&client, access, &maintenance)
        .await
        .expect("activate master rotation with a recovery-slot session");
    assert_eq!(completed.slot_type(), SlotType::Master);
    assert_eq!(completed.vault().vault_id, vault_id);
    assert_eq!(completed.vault().state, VaultState::Active);
    assert_eq!(completed.vault().password_generation, 2);
    assert_eq!(completed.vault().recovery_generation, 1);
    assert_eq!(completed.slot().credential_generation, 2);
    assert_eq!(completed.slot().slot_generation, 2);

    let revoked = client
        .get_current_vault(access)
        .await
        .expect_err("master rotation revokes the recovery session used to start it");
    assert!(revoked.is_session_revoked());
    assert_api_code(&revoked, 401, codes::SESSION_REVOKED);

    let old_master = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-old-master",
        "Old Master Device",
    )
    .await
    .expect_err("old master password cannot log in");
    assert_login_rejected(&old_master);

    let new_master = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        NEW_MASTER,
        "device-new-master",
        "New Master Device",
    )
    .await
    .expect("new master password unlocks after cross-slot rotation");
    assert_eq!(new_master.keys().vault_id(), vault_id);
    assert_eq!(new_master.keys().slot_type(), SlotType::Master);
    assert_eq!(new_master.keys().credential_generation(), 2);
    assert_eq!(new_master.keys().slot_generation(), 2);
    assert_eq!(new_master.keys().password_generation(), 2);
    assert_eq!(new_master.keys().recovery_generation(), 1);
    assert_eq!(new_master.keys().copy_dek().as_ref(), &dek);
    assert_eq!(
        new_master.keys().copy_dek().as_ref(),
        keys.copy_dek().as_ref()
    );

    let recovery_again = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery-again",
        "Recovery Device Again",
    )
    .await
    .expect("recovery credential remains valid after master rotation");
    assert_eq!(recovery_again.keys().credential_generation(), 1);
    assert_eq!(recovery_again.keys().slot_generation(), 1);
    assert_eq!(recovery_again.keys().copy_dek().as_ref(), &dek);
    cleanup_dir(&log_dir);
}
