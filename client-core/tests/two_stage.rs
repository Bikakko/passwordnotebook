mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::TestServer;
use pnb_client_core::{
    LockReason, ManifestPayload, MemorySecretStore, MemorySyncStateStore, RemoteClient,
    RemoteVaultService, RetryConfig, SecretCache, SecretStore, ServiceError, ServiceStatus,
    SessionManager, SessionStatus, SharedSettings, SyncCheckpoint, SyncEngineConfig,
    SyncStateStore, TransportConfig, begin_setup, login_and_unlock,
    reset_account_password_with_recovery,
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

const PASSWORD: &[u8] = b"two-stage-master-password";
const RECOVERY: &[u8] = b"two-stage-recovery-code";
const NEW_MASTER: &[u8] = b"two-stage-new-master-password";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-two-stage-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp log dir");
    dir
}

fn cleanup_dir(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

fn client_for(server: &TestServer) -> RemoteClient {
    let config = TransportConfig {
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
    };
    RemoteClient::from_url(&format!("http://{}", server.addr), config)
        .expect("remote client for loopback server")
}

async fn start_server(name: &str) -> (TestServer, PathBuf) {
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
    let payload = ManifestPayload::new(vec![], vec![], SharedSettings::default())
        .expect("empty manifest payload");
    let plaintext = serde_json::to_vec(&payload).expect("serialize manifest");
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
    .expect("seal manifest")
}

async fn setup_empty(client: &RemoteClient, username: &str) -> ([u8; ID_LEN], [u8; KEY_LEN]) {
    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = random_array::<KEY_LEN>().expect("dek");
    let manifest = make_manifest(vault_id, &dek);
    let staged = begin_setup(client, username, PASSWORD, RECOVERY)
        .await
        .expect("begin setup");
    staged
        .finish(client, SetupMode::Empty, vault_id, &dek, Some(manifest))
        .await
        .expect("finish empty setup");
    (vault_id, dek)
}

fn manager_with(client: &RemoteClient, store: &Arc<MemorySecretStore>) -> SessionManager {
    let store: Arc<dyn SecretStore> = store.clone();
    SessionManager::new(client.clone(), Some(store), true)
}

fn decode_cache(store: &MemorySecretStore) -> SecretCache {
    let payload = store
        .load()
        .expect("load cache")
        .expect("cache payload present");
    SecretCache::decode(&payload).expect("decode cache")
}

#[tokio::test]
async fn two_stage_login_setup_lock_unlock_and_logout() {
    let (server, log_dir) = start_server("flow").await;
    let client = client_for(&server);
    let username = "TwoStageFlowUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = Arc::new(MemorySecretStore::new());
    let manager = manager_with(&client, &store);

    manager
        .authenticate_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "device-two-stage",
            "Two Stage Device",
            true,
        )
        .await
        .expect("stage one auth");
    assert_eq!(manager.status(), SessionStatus::VaultLocked);
    assert!(manager.is_vault_locked());
    assert!(!manager.is_unlocked());
    assert!(manager.info().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(manager.copy_vault_keys().is_none());
    assert!(manager.has_pending_export_key());
    assert_eq!(manager.pending_vault_summary().expect("summary").vault_id, vault_id);
    assert!(store.load().expect("load").is_none(), "cache waits for vault unlock");

    let generation = manager.generation();
    let keys = manager
        .derive_pending_vault_keys()
        .await
        .expect("derive keys for new device");
    assert_eq!(keys.vault_id(), vault_id);
    assert_eq!(keys.copy_dek().as_ref(), &dek);
    manager
        .install_unlocked_keys(keys, generation)
        .expect("install unlocked keys");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);
    assert_eq!(manager.info().expect("info").vault_id, vault_id);
    assert!(!manager.has_pending_export_key());
    let cache = decode_cache(&store);
    assert_eq!(cache.vault_id(), vault_id);
    assert_eq!(cache.account_id(), manager.info().expect("info").account_id);

    manager.lock_vault(LockReason::Manual);
    assert_eq!(manager.status(), SessionStatus::VaultLocked);
    assert!(manager.info().is_none());
    assert!(manager.copy_dek().is_none());
    assert!(!manager.has_pending_export_key());
    assert_eq!(manager.pending_vault_summary().expect("summary").vault_id, vault_id);
    assert!(store.load().expect("load").is_some(), "auto-login cache survives vault lock");

    manager
        .unlock_vault_with_dek(Zeroizing::new(dek), vault_id, 1)
        .await
        .expect("unlock with local dek");
    assert_eq!(manager.status(), SessionStatus::Unlocked);
    assert_eq!(manager.copy_dek().expect("dek").as_ref(), &dek);

    manager.logout().await.expect("logout");
    assert_eq!(manager.status(), SessionStatus::SignedOut);
    assert!(manager.pending_vault_summary().is_none());
    assert!(store.load().expect("load").is_none());

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn cached_account_restore_stops_at_vault_locked() {
    let (server, log_dir) = start_server("cache").await;
    let client = client_for(&server);
    let username = "TwoStageCacheUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let store = Arc::new(MemorySecretStore::new());
    let first = manager_with(&client, &store);
    first
        .authenticate_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "device-cache",
            "Cache Device",
            true,
        )
        .await
        .expect("auth");
    let generation = first.generation();
    let keys = first.derive_pending_vault_keys().await.expect("derive");
    first.install_unlocked_keys(keys, generation).expect("install");
    let cached_token = decode_cache(&store).vault_id();
    assert_eq!(cached_token, vault_id);
    drop(first);

    let restored = manager_with(&client, &store);
    restored
        .restore_account_from_cache()
        .await
        .expect("restore account cache");
    assert_eq!(restored.status(), SessionStatus::VaultLocked);
    assert!(!restored.is_unlocked());
    assert!(restored.copy_dek().is_none());
    assert!(restored.info().is_none());
    assert!(!restored.has_pending_export_key());
    assert_eq!(restored.pending_vault_summary().expect("summary").vault_id, vault_id);
    assert!(store.load().expect("load").is_some());

    let wrong_version = restored
        .unlock_vault_with_dek(Zeroizing::new(dek), vault_id, 2)
        .await;
    assert!(wrong_version.is_err());
    assert_eq!(restored.status(), SessionStatus::VaultLocked);

    restored
        .unlock_vault_with_dek(Zeroizing::new(dek), vault_id, 1)
        .await
        .expect("unlock with local dek");
    assert_eq!(restored.status(), SessionStatus::Unlocked);
    assert_eq!(restored.copy_dek().expect("dek").as_ref(), &dek);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn auto_login_disabled_clears_cache() {
    let (server, log_dir) = start_server("no-cache").await;
    let client = client_for(&server);
    let username = "TwoStageNoCacheUser";
    setup_empty(&client, username).await;
    let store = Arc::new(MemorySecretStore::new());
    let manager = manager_with(&client, &store);
    manager
        .authenticate_with_password(
            username,
            SlotType::Master,
            PASSWORD,
            "device-no-cache",
            "No Cache Device",
            false,
        )
        .await
        .expect("auth");
    let generation = manager.generation();
    let keys = manager.derive_pending_vault_keys().await.expect("derive");
    manager.install_unlocked_keys(keys, generation).expect("install");
    assert!(store.load().expect("load").is_none());

    let restored = manager_with(&client, &store);
    let error = restored
        .restore_account_from_cache()
        .await
        .expect_err("no cache to restore");
    assert!(error.to_string().contains("cache") || matches!(error, pnb_client_core::ClientError::CacheUnavailable(_)));
    assert_eq!(restored.status(), SessionStatus::Locked);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn recovery_reset_rotates_master_and_preserves_dek() {
    let (server, log_dir) = start_server("recovery-reset").await;
    let client = client_for(&server);
    let username = "TwoStageRecoveryUser";
    let (vault_id, dek) = setup_empty(&client, username).await;

    let outcome = reset_account_password_with_recovery(
        &client,
        username,
        RECOVERY,
        NEW_MASTER,
        "device-recovery-reset",
        "Recovery Reset Device",
    )
    .await
    .expect("reset with recovery");
    assert_eq!(outcome.vault_id(), vault_id);
    assert_eq!(outcome.key_version(), 1);
    assert_eq!(outcome.password_generation(), 2);
    assert_eq!(outcome.master_credential_generation(), 2);
    assert_eq!(outcome.master_slot_generation(), 2);
    assert_eq!(outcome.copy_dek().as_ref(), &dek);
    assert!(!format!("{outcome:?}").contains(&format!("{dek:?}")));

    let old = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        PASSWORD,
        "device-old",
        "Old",
    )
    .await;
    assert!(old.is_err(), "old master password must stop working");
    let fresh = login_and_unlock(
        &client,
        username,
        SlotType::Master,
        NEW_MASTER,
        "device-new",
        "New",
    )
    .await
    .expect("new master login");
    assert_eq!(fresh.keys().vault_id(), vault_id);
    assert_eq!(fresh.keys().copy_dek().as_ref(), &dek);
    assert_eq!(fresh.keys().password_generation(), 2);
    let recovery = login_and_unlock(
        &client,
        username,
        SlotType::Recovery,
        RECOVERY,
        "device-recovery",
        "Recovery",
    )
    .await
    .expect("recovery still logs in");
    assert_eq!(recovery.keys().copy_dek().as_ref(), &dek);

    drop(server);
    cleanup_dir(&log_dir);
}

#[tokio::test]
async fn local_unlock_restore_required_stays_unlocked_until_accepted() {
    let (server, log_dir) = start_server("restore").await;
    let client = client_for(&server);
    let username = "TwoStageRestoreUser";
    let (vault_id, dek) = setup_empty(&client, username).await;
    let secret_store = Arc::new(MemorySecretStore::new());
    let sync_store = Arc::new(MemorySyncStateStore::new());
    let service = RemoteVaultService::new(
        client.clone(),
        Some(secret_store as Arc<dyn SecretStore>),
        sync_store.clone(),
        SyncEngineConfig::default(),
    )
    .expect("service");
    service
        .authenticate_account(
            username,
            SlotType::Master,
            PASSWORD,
            "device-restore",
            "Restore Device",
            true,
        )
        .await
        .expect("stage one");
    let generation = service.session().generation();
    let keys = service.derive_pending_vault_keys().await.expect("derive");
    service
        .install_pending_vault_keys(keys, generation)
        .await
        .expect("install and sync");
    assert_eq!(service.status(), ServiceStatus::Ready);
    let baseline = sync_store
        .load()
        .expect("load checkpoint")
        .expect("checkpoint present");
    let baseline =
        SyncCheckpoint::decode(baseline.as_slice()).expect("decode checkpoint");
    let tampered = SyncCheckpoint::new(
        baseline.origin().to_owned(),
        baseline.account_id(),
        baseline.vault_id(),
        baseline.key_version(),
        baseline.password_generation(),
        baseline.recovery_generation(),
        [0x5a; ID_LEN],
        baseline.applied_revision(),
        baseline.record_versions().clone(),
    )
    .expect("tampered checkpoint");
    sync_store
        .store(tampered.encode().expect("encode").as_slice())
        .expect("store tampered checkpoint");

    service.lock_vault(LockReason::Manual);
    assert_eq!(service.status(), ServiceStatus::VaultLocked);
    let error = service
        .unlock_vault_with_dek(Zeroizing::new(dek), vault_id, 1)
        .await
        .expect_err("restore requirement must be surfaced");
    assert!(
        matches!(error, ServiceError::RestoreRequired(_)),
        "unexpected error: {error:?}"
    );
    assert!(
        service.session().is_unlocked(),
        "restore requirement must keep the unlocked session until confirmed"
    );
    assert!(matches!(
        service.status(),
        ServiceStatus::RestoreRequired(_)
    ));
    let accepted = service
        .accept_restore_snapshot()
        .await
        .expect("accept restore snapshot");
    assert!(accepted.full_sync);
    assert_eq!(service.status(), ServiceStatus::Ready);
    assert_eq!(service.revision(), Some(accepted.applied_revision));

    drop(server);
    cleanup_dir(&log_dir);
}
