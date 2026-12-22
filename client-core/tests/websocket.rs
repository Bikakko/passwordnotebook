mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use common::{
    TestServer, WsClient, WsConnect, WsReadError, ws_connect,
};
use pnb_client_core::{login_finish, login_start, registration_finish, registration_start};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, SlotType};
use pnb_protocol::random_array;
use pnb_server::backend::{MemoryBackend, ServerBackend};
use pnb_server::http::router_with_backend;
use pnb_server::notify::NotificationHub;
use pnb_server::{ServerConfig, ServerCore, ServerError, ServerLogger};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tower::ServiceExt;
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY: &[u8] = b"recovery-code-for-tests-only";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-ws-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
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

struct Client {
    router: Router,
}

impl Client {
    async fn send_from(
        &self,
        peer: Option<IpAddr>,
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
        let mut request = builder
            .body(body.map_or_else(Body::empty, Body::from))
            .expect("request");
        if let Some(ip) = peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip, 40000)));
        }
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

    async fn send(
        &self,
        method: Method,
        uri: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.send_from(None, method, uri, headers, body).await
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
    device_id: &str,
) -> LoginFinishResponse {
    login_http_slot(client, username, password, SlotType::Master, device_id).await
}

async fn login_http_slot(
    client: &Client,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
    device_id: &str,
) -> LoginFinishResponse {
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
    client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/finish",
            &[],
            Some(
                serde_json::to_vec(&LoginFinishRequest {
                    login_id: login_started.login_id,
                    finalization: finished.finalization,
                    device_id: Some(device_id.into()),
                    device_name: Some("WS Memory Test".into()),
                })
                .expect("serialize login finish"),
            ),
        )
        .await
}

async fn reauth_with_password(
    client: &Client,
    access: &str,
    password: &[u8],
    slot_type: SlotType,
    purpose: MaintenancePurpose,
) -> ReauthFinishResponse {
    let auth = [bearer(access)];
    let (pending, request) = login_start(password).expect("reauth start");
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
    let finished = login_finish(pending, password, &started.message).expect("reauth finish");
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

fn bearer(token: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {token}"))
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
    let login = login_http(client, username, PASSWORD, "ws-mem-device").await;
    EmptyVault {
        account_id: login.account_id,
        session_id: login.session_id,
        access_token: login.access_token,
        refresh_token: login.refresh_token,
        vault_id,
        dek,
    }
}

async fn issue_ticket(client: &Client, access: &str, vault_id: [u8; 16]) -> WsTicketResponse {
    client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/ws-ticket", encode_id_hex(&vault_id)),
            &[bearer(access)],
            None,
        )
        .await
}

fn assert_rejected(result: WsConnect, expected_status: u16, expected_code: &str) {
    match result {
        WsConnect::Rejected(rejection) => {
            assert_eq!(rejection.status, expected_status);
            let error = rejection.json();
            assert_eq!(error.code, expected_code);
        }
        WsConnect::Connected(_) => panic!("WebSocket upgrade unexpectedly succeeded"),
    }
}

async fn connect_ws(
    addr: SocketAddr,
    vault_id: [u8; 16],
    ticket: &str,
) -> WsClient {
    let result = ws_connect(
        addr,
        &format!("/v1/vault/{}/ws", encode_id_hex(&vault_id)),
        &[bearer(ticket)],
        Duration::from_secs(2),
    )
    .await
    .expect("ws connect");
    match result {
        WsConnect::Connected(client) => client,
        WsConnect::Rejected(rejection) => panic!(
            "websocket rejected: {} {}",
            rejection.status,
            String::from_utf8_lossy(&rejection.body)
        ),
    }
}

async fn next_notification(ws: &mut WsClient) -> (String, VaultNotification) {
    let text = tokio::time::timeout(Duration::from_secs(2), ws.next_text(Duration::from_secs(2)))
        .await
        .expect("notification timeout")
        .expect("notification");
    let parsed: VaultNotification =
        serde_json::from_str(&text).expect("parse strict notification");
    (text, parsed)
}

async fn expect_no_message(ws: &mut WsClient) {
    let result = ws.next_text(Duration::from_millis(200)).await;
    assert!(
        matches!(result, Err(WsReadError::Timeout)),
        "unexpected websocket message: {result:?}"
    );
}

async fn wait_for_hub_connection_count(backend: &MemoryBackend, expected: usize) {
    for _ in 0..100 {
        if backend.notification_hub().connection_count() == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "websocket connection count {}, expected {expected}",
        backend.notification_hub().connection_count()
    );
}

async fn wait_for_disconnect(backend: &MemoryBackend) {
    wait_for_hub_connection_count(backend, 0).await;
}

async fn expect_ws_close(ws: &mut WsClient, expected_code: u16, expected_reason: &str) {
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        ws.next_close(Duration::from_secs(2)),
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

async fn expect_changed(ws: &mut WsClient, vault_id: [u8; 16], revision: u64) {
    let (_, notification) = next_notification(ws).await;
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

async fn put_entry(
    client: &Client,
    access: &str,
    vault_id: [u8; 16],
    dek: &[u8; 32],
    plaintext: &[u8],
) -> PutRecordResponse {
    let record_id = random_array::<16>().expect("record id");
    let mutation_id = random_array::<16>().expect("mutation id");
    let record = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        1,
        dek,
        plaintext,
    );
    let body = serde_json::to_vec(&PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record,
    })
    .expect("serialize put");
    client
        .json(
            Method::PUT,
            &format!(
                "/v1/vault/{}/records/{}",
                encode_id_hex(&vault_id),
                encode_id_hex(&record_id)
            ),
            &[
                bearer(access),
                ("idempotency-key", encode_id_hex(&mutation_id)),
            ],
            Some(body),
        )
        .await
}

async fn setup_memory_backend(
    log_dir: &Path,
    config: ServerConfig,
) -> (Arc<MemoryBackend>, Client, TestServer) {
    let logger = ServerLogger::new(log_dir).expect("logger");
    let core = ServerCore::with_config_and_logger(config, logger).expect("core");
    let backend = Arc::new(MemoryBackend::new(core));
    let router = router_with_backend(backend.clone());
    let server = TestServer::start(router.clone()).await;
    let client = Client { router };
    (backend, client, server)
}

async fn setup_memory_backend_with_limits(
    log_dir: &Path,
    config: ServerConfig,
    max_connections: usize,
    max_per_account: usize,
    max_per_vault: usize,
) -> (Arc<MemoryBackend>, Client, TestServer) {
    let logger = ServerLogger::new(log_dir).expect("logger");
    let core = ServerCore::with_config_and_logger(config, logger).expect("core");
    let hub = Arc::new(NotificationHub::with_limits(
        max_connections,
        max_per_account,
        max_per_vault,
    ));
    let backend = Arc::new(MemoryBackend::with_hub(core, hub));
    let router = router_with_backend(backend.clone());
    let server = TestServer::start(router.clone()).await;
    let client = Client { router };
    (backend, client, server)
}

#[tokio::test]
async fn memory_ws_ticket_lifecycle_cross_vault_revocation_and_logs() {
    let log_dir = temp_log_dir("lifecycle");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let vault = create_empty_vault(&client, "Alice").await;
    let vault_hex = encode_id_hex(&vault.vault_id);

    // Ticket DTO strictness, missing/invalid auth and cross-vault rejection.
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
            Some(b"{\"extra\":true}".to_vec()),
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
    let other_vault = random_array::<16>().expect("other vault");
    client
        .error(
            Method::POST,
            &format!("/v1/vault/{}/ws-ticket", encode_id_hex(&other_vault)),
            &[bearer(&vault.access_token)],
            None,
            404,
            "vault_not_found",
        )
        .await;

    let ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    assert!(!ticket.ticket.is_empty());
    assert_ne!(ticket.ticket, vault.access_token);
    assert!(ticket.expires_at > 0);
    let issued_text = ticket.ticket.clone();

    // Query parameters (including a bare `?`) are rejected and must not
    // consume the ticket.
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws?ticket={issued_text}"),
            &[bearer(&issued_text)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws query connect"),
        400,
        "invalid_input",
    );
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws?"),
            &[bearer(&issued_text)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws bare query connect"),
        400,
        "invalid_input",
    );
    // Missing/malformed/duplicate ticket headers use the stable ticket error.
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[],
            Duration::from_secs(2),
        )
        .await
        .expect("ws no auth connect"),
        401,
        "ws_ticket_invalid",
    );
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[
                bearer(&issued_text),
                ("authorization", format!("Bearer {issued_text}")),
            ],
            Duration::from_secs(2),
        )
        .await
        .expect("ws duplicate auth connect"),
        401,
        "ws_ticket_invalid",
    );
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{}/ws", encode_id_hex(&other_vault)),
            &[bearer(&issued_text)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws cross vault connect"),
        401,
        "ws_ticket_invalid",
    );
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer("unknown-ticket")],
            Duration::from_secs(2),
        )
        .await
        .expect("ws unknown ticket connect"),
        401,
        "ws_ticket_invalid",
    );

    // The ticket survived the rejected attempts and is consumed exactly once.
    let ws = connect_ws(server.addr, vault.vault_id, &issued_text).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);
    assert_eq!(
        backend.notification_hub().vault_connection_count(vault.vault_id),
        1
    );
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&issued_text)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws replay connect"),
        401,
        "ws_ticket_invalid",
    );
    drop(ws);
    wait_for_disconnect(&backend).await;
    assert_eq!(backend.notification_hub().channel_count(), 0);

    // A ticket issued before logout is cleaned up with the revoked session.
    let revoked_ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    client
        .json::<EmptyResponse>(
            Method::POST,
            "/v1/auth/logout",
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&revoked_ticket.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws revoked connect"),
        401,
        "ws_ticket_invalid",
    );

    let logs = read_logs(&log_dir);
    for secret in [
        issued_text.as_str(),
        revoked_ticket.ticket.as_str(),
        vault.access_token.as_str(),
        vault.refresh_token.as_str(),
        "correct horse battery staple",
        "recovery-code-for-tests-only",
    ] {
        assert!(
            !logs.contains(secret),
            "log leaked sensitive value: {secret}"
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
    assert!(!ticket_log_line.contains(&issued_text));
    assert!(!ticket_log_line.contains(&vault.access_token));

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_ticket_expiry_is_rejected() {
    let log_dir = temp_log_dir("expiry");
    let config = ServerConfig {
        ws_ticket_ttl_seconds: 1,
        ..ServerConfig::default()
    };
    let (_backend, client, server) = setup_memory_backend(&log_dir, config).await;
    let vault = create_empty_vault(&client, "Expiry").await;
    let vault_hex = encode_id_hex(&vault.vault_id);

    let expiring = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    tokio::time::timeout(Duration::from_secs(2), tokio::time::sleep(Duration::from_millis(1100)))
        .await
        .expect("short ticket ttl sleep");
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&expiring.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws expired connect"),
        401,
        "ws_ticket_invalid",
    );

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_ticket_capacity_and_rate_limit() {
    let log_dir = temp_log_dir("capacity");
    let (_backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let vault = create_empty_vault(&client, "Capacity").await;
    let vault_hex = encode_id_hex(&vault.vault_id);

    // The same peer hits the HTTP rate limit after 60 requests in 60 seconds.
    let same_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    for index in 0..60 {
        let (status, _, bytes) = client
            .send_from(
                Some(same_peer),
                Method::POST,
                &format!("/v1/vault/{vault_hex}/ws-ticket"),
                &[bearer(&vault.access_token)],
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "ticket {index}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let (status, headers, bytes) = client
        .send_from(
            Some(same_peer),
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket"),
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    let error: ErrorResponse = serde_json::from_slice(&bytes).expect("parse rate error");
    assert_eq!(error.code, "rate_limited");

    // Fill the per-account ticket cap from distinct peers, then verify the 65th
    // active ticket is rejected with the cap's retry-after value.
    for index in 0..4u8 {
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, index + 1));
        let (status, _, bytes) = client
            .send_from(
                Some(peer),
                Method::POST,
                &format!("/v1/vault/{vault_hex}/ws-ticket"),
                &[bearer(&vault.access_token)],
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "extra ticket {index}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let (status, headers, bytes) = client
        .send_from(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
            Method::POST,
            &format!("/v1/vault/{vault_hex}/ws-ticket"),
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    let error: ErrorResponse = serde_json::from_slice(&bytes).expect("parse cap error");
    assert_eq!(error.code, "rate_limited");
    assert_eq!(error.retry_after_seconds, Some(60));

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_oversized_inbound_frame_disconnects() {
    let log_dir = temp_log_dir("oversize");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let vault = create_empty_vault(&client, "Oversize").await;
    let ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let mut ws = connect_ws(server.addr, vault.vault_id, &ticket.ticket).await;

    let oversized = "x".repeat(pnb_server::notify::WS_MAX_FRAME_BYTES + 1);
    ws.send_text(&oversized)
        .await
        .expect("send oversized text frame");
    let outcome = ws.next_text(Duration::from_secs(2)).await;
    assert!(
        matches!(outcome, Err(WsReadError::Closed) | Err(WsReadError::Io(_))),
        "oversized frame must close the connection: {outcome:?}"
    );
    wait_for_disconnect(&backend).await;
    assert_eq!(backend.notification_hub().channel_count(), 0);

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_unexpected_data_frames_disconnect_and_ping_stays_connected() {
    let log_dir = temp_log_dir("unexpected-frame");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let vault = create_empty_vault(&client, "FrameWatch").await;
    let ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let mut ws = connect_ws(server.addr, vault.vault_id, &ticket.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);

    // Ping is a control frame answered automatically by the WebSocket layer;
    // it must not disconnect the connection.
    ws.send_ping(b"hb").await.expect("send ping");
    expect_no_message(&mut ws).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);

    ws.send_text("not a protocol message")
        .await
        .expect("send small text frame");
    expect_ws_close(&mut ws, 1008, "unexpected_data_frame").await;
    wait_for_disconnect(&backend).await;
    assert_eq!(backend.notification_hub().channel_count(), 0);

    let ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let mut ws = connect_ws(server.addr, vault.vault_id, &ticket.ticket).await;
    ws.send_binary(b"binary data")
        .await
        .expect("send small binary frame");
    expect_ws_close(&mut ws, 1008, "unexpected_data_frame").await;
    wait_for_disconnect(&backend).await;
    assert_eq!(backend.notification_hub().channel_count(), 0);

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_connection_limit_consumes_ticket_and_retry_uses_fresh_ticket() {
    let log_dir = temp_log_dir("conn-limit");
    let (backend, client, server) =
        setup_memory_backend_with_limits(&log_dir, ServerConfig::default(), 1, 1, 1).await;
    let vault = create_empty_vault(&client, "ConnLimit").await;
    let vault_hex = encode_id_hex(&vault.vault_id);
    let first = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let first_ws = connect_ws(server.addr, vault.vault_id, &first.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);

    let rejected_ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let rejected = ws_connect(
        server.addr,
        &format!("/v1/vault/{vault_hex}/ws"),
        &[bearer(&rejected_ticket.ticket)],
        Duration::from_secs(2),
    )
    .await
    .expect("ws over-cap connect");
    match rejected {
        WsConnect::Rejected(rejection) => {
            assert_eq!(rejection.status, 429);
            assert_eq!(rejection.retry_after.as_deref(), Some("5"));
            let error = rejection.json();
            assert_eq!(error.code, "rate_limited");
            assert_eq!(error.retry_after_seconds, Some(5));
        }
        WsConnect::Connected(_) => panic!("over-cap WebSocket upgrade unexpectedly succeeded"),
    }
    // The rejected upgrade left no half connection or extra subscription and
    // consumed the one-time ticket; replaying it fails.
    assert_eq!(backend.notification_hub().connection_count(), 1);
    assert_eq!(
        backend.notification_hub().vault_connection_count(vault.vault_id),
        1
    );
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&rejected_ticket.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws rejected ticket replay"),
        401,
        "ws_ticket_invalid",
    );

    drop(first_ws);
    wait_for_disconnect(&backend).await;
    let fresh = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let fresh_ws = connect_ws(server.addr, vault.vault_id, &fresh.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);
    drop(fresh_ws);
    wait_for_disconnect(&backend).await;
    assert_eq!(backend.notification_hub().channel_count(), 0);

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_notifications_follow_committed_record_writes() {
    let log_dir = temp_log_dir("records");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let vault = create_empty_vault(&client, "Writer").await;
    let summary: VaultSummary = client
        .json(
            Method::GET,
            &format!("/v1/vault/{}", encode_id_hex(&vault.vault_id)),
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    assert_eq!(summary.current_revision, 1);

    let ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let mut ws = connect_ws(server.addr, vault.vault_id, &ticket.ticket).await;

    let record_id = random_array::<16>().expect("record id");
    let mutation_id = random_array::<16>().expect("mutation id");
    let record = make_record(
        vault.vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        1,
        &vault.dek,
        b"{\"title\":\"GitHub\",\"password\":\"secret\"}",
    );
    let put_body = serde_json::to_vec(&PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record,
    })
    .expect("serialize put");
    let put_uri = format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault.vault_id),
        encode_id_hex(&record_id)
    );
    let put_headers = [
        bearer(&vault.access_token),
        ("idempotency-key", encode_id_hex(&mutation_id)),
    ];
    let (status, _, bytes) = client
        .send(Method::PUT, &put_uri, &put_headers, Some(put_body.clone()))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "put failed: {}",
        String::from_utf8_lossy(&bytes)
    );
    let (text, notification) = next_notification(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultChanged {
            vault_id: vault.vault_id,
            latest_revision: 2,
            restore_epoch: summary.restore_epoch,
        }
    );
    let value: Value = serde_json::from_str(&text).expect("notification json");
    assert_eq!(value["type"], "vault_changed");
    assert_eq!(value["latest_revision"], 2);
    assert_eq!(value.as_object().expect("object").len(), 4);
    assert!(!text.contains("GitHub"));
    assert!(!text.contains("password"));
    assert!(!text.contains("secret"));
    assert!(!text.contains(&encode_id_hex(&mutation_id)));

    // Idempotent replay and rejected writes never emit duplicate notifications.
    let (replay_status, _, replay_bytes) = client
        .send(Method::PUT, &put_uri, &put_headers, Some(put_body))
        .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<PutRecordResponse>(&replay_bytes)
            .expect("parse replay")
            .vault_revision,
        2
    );
    expect_no_message(&mut ws).await;

    let conflict_mutation = random_array::<16>().expect("conflict mutation");
    let conflict_record = make_record(
        vault.vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        conflict_mutation,
        1,
        &vault.dek,
        b"stale",
    );
    client
        .error(
            Method::PUT,
            &put_uri,
            &[
                bearer(&vault.access_token),
                ("idempotency-key", encode_id_hex(&conflict_mutation)),
            ],
            Some(
                serde_json::to_vec(&PutRecordRequest {
                    base_manifest_version: 1,
                    base_version: 0,
                    record: conflict_record,
                })
                .expect("serialize conflict"),
            ),
            409,
            "version_conflict",
        )
        .await;
    expect_no_message(&mut ws).await;

    let batch_mutation = random_array::<16>().expect("batch mutation");
    let batch_a = random_array::<16>().expect("batch a");
    let batch_b = random_array::<16>().expect("batch b");
    let batch_body = serde_json::to_vec(&BatchWriteRequest {
        mutation_id: batch_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: batch_a,
                base_version: 0,
                record: make_record(
                    vault.vault_id,
                    batch_a,
                    RecordKind::Entry,
                    Operation::Upsert,
                    batch_mutation,
                    1,
                    &vault.dek,
                    b"batch-a",
                ),
            },
            BatchChange {
                record_id: batch_b,
                base_version: 0,
                record: make_record(
                    vault.vault_id,
                    batch_b,
                    RecordKind::Entry,
                    Operation::Upsert,
                    batch_mutation,
                    1,
                    &vault.dek,
                    b"batch-b",
                ),
            },
        ],
    })
    .expect("serialize batch");
    let batch: BatchWriteResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/batches", encode_id_hex(&vault.vault_id)),
            &[
                bearer(&vault.access_token),
                ("idempotency-key", encode_id_hex(&batch_mutation)),
            ],
            Some(batch_body),
        )
        .await;
    assert_eq!(batch.vault_revision, 3);
    let (_, notification) = next_notification(&mut ws).await;
    assert_eq!(
        notification,
        VaultNotification::VaultChanged {
            vault_id: vault.vault_id,
            latest_revision: 3,
            restore_epoch: summary.restore_epoch,
        }
    );
    expect_no_message(&mut ws).await;

    drop(ws);
    wait_for_disconnect(&backend).await;
    let logs = read_logs(&log_dir);
    assert!(!logs.contains(&ticket.ticket));
    assert!(!logs.contains(&vault.access_token));
    assert!(!logs.contains(&vault.refresh_token));
    assert!(!logs.contains("correct horse battery staple"));

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_migration_state_notifications() {
    let log_dir = temp_log_dir("migration");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;

    let registered = register_credentials(&client, "Mover").await;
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
    let login = login_http(&client, "Mover", PASSWORD, "ws-migrate-device").await;
    let access = login.access_token;
    let ticket = issue_ticket(&client, &access, vault_id).await;
    let mut ws = connect_ws(server.addr, vault_id, &ticket.ticket).await;

    let vault_hex = encode_id_hex(&vault_id);
    let migration_headers = [
        bearer(&access),
        ("x-maintenance-token", maintenance_token.clone()),
    ];
    let summary: VaultSummary = client
        .json(
            Method::GET,
            &format!("/v1/vault/{vault_hex}"),
            &[bearer(&access)],
            None,
        )
        .await;
    assert_eq!(summary.state, VaultState::Provisioning);
    assert_eq!(summary.restore_epoch, restore_epoch);

    let started: MigrationStartResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/start"),
            &migration_headers,
            None,
        )
        .await;
    let (_, notification) = next_notification(&mut ws).await;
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
    let (_, notification) = next_notification(&mut ws).await;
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
    let (_, notification) = next_notification(&mut ws).await;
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
    let upload: MigrationChunkResponse = client
        .json(
            Method::PUT,
            &format!("/v1/vault/{vault_hex}/migration/{operation}/chunks/0"),
            &migration_headers,
            Some(chunk),
        )
        .await;
    assert_eq!(upload.received_chunks, 1);
    expect_no_message(&mut ws).await;

    let activated: MigrationActivateResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/{operation}/activate"),
            &migration_headers,
            None,
        )
        .await;
    assert_eq!(activated.final_revision, 2);
    assert_eq!(activated.vault.state, VaultState::Active);
    let mut changed_revisions = Vec::new();
    loop {
        let (_, notification) = next_notification(&mut ws).await;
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

    // Repeated activation is idempotent and does not emit new notifications.
    let replay: MigrationActivateResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{vault_hex}/migration/{operation}/activate"),
            &migration_headers,
            None,
        )
        .await;
    assert_eq!(replay.final_revision, 2);
    expect_no_message(&mut ws).await;

    drop(ws);
    wait_for_disconnect(&backend).await;
    let logs = read_logs(&log_dir);
    for secret in [
        ticket.ticket.as_str(),
        access.as_str(),
        login.refresh_token.as_str(),
        maintenance_token.as_str(),
    ] {
        assert!(!logs.contains(secret), "log leaked secret: {secret}");
    }

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_logout_delete_device_and_master_rotation_close_bound_sessions() {
    let log_dir = temp_log_dir("session-revocation");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let vault = create_empty_vault(&client, "Closer").await;
    let vault_hex = encode_id_hex(&vault.vault_id);
    let device_b =
        login_http_slot(&client, "Closer", PASSWORD, SlotType::Master, "ws-mem-b").await;
    let device_c =
        login_http_slot(&client, "Closer", PASSWORD, SlotType::Master, "ws-mem-c").await;

    let ticket_a = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let ticket_b = issue_ticket(&client, &device_b.access_token, vault.vault_id).await;
    let ticket_c = issue_ticket(&client, &device_c.access_token, vault.vault_id).await;
    let mut ws_a = connect_ws(server.addr, vault.vault_id, &ticket_a.ticket).await;
    let mut ws_b = connect_ws(server.addr, vault.vault_id, &ticket_b.ticket).await;
    let mut ws_c = connect_ws(server.addr, vault.vault_id, &ticket_c.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 3);

    // An unused ticket and a ticket consumed just before logout simulate the
    // handshake race between ticket consumption and hub subscription.
    let unused_a = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let race_ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let race_context = ServerBackend::consume_ws_ticket(
        backend.as_ref(),
        &race_ticket.ticket,
        vault.vault_id,
    )
    .await
    .expect("consume ticket before revoke");
    assert_eq!(race_context.session_id, vault.session_id);

    client
        .json::<EmptyResponse>(
            Method::POST,
            "/v1/auth/logout",
            &[bearer(&vault.access_token)],
            None,
        )
        .await;
    expect_ws_close(&mut ws_a, 1008, "session_revoked").await;
    wait_for_hub_connection_count(&backend, 2).await;
    assert!(matches!(
        backend.notification_hub().subscribe(
            vault.account_id,
            vault.vault_id,
            vault.session_id
        ),
        Err(ServerError::SessionRevoked)
    ));
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&unused_a.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws logout unused ticket connect"),
        401,
        "ws_ticket_invalid",
    );

    let write_one = put_entry(
        &client,
        &device_b.access_token,
        vault.vault_id,
        &vault.dek,
        b"first",
    )
    .await;
    assert_eq!(write_one.vault_revision, 2);
    expect_changed(&mut ws_b, vault.vault_id, 2).await;
    expect_changed(&mut ws_c, vault.vault_id, 2).await;

    // A new login after logout can open a fresh WebSocket.
    let device_d =
        login_http_slot(&client, "Closer", PASSWORD, SlotType::Master, "ws-mem-d").await;
    let ticket_d = issue_ticket(&client, &device_d.access_token, vault.vault_id).await;
    let mut ws_d = connect_ws(server.addr, vault.vault_id, &ticket_d.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 3);
    let write_two = put_entry(
        &client,
        &device_d.access_token,
        vault.vault_id,
        &vault.dek,
        b"second",
    )
    .await;
    assert_eq!(write_two.vault_revision, 3);
    expect_changed(&mut ws_b, vault.vault_id, 3).await;
    expect_changed(&mut ws_c, vault.vault_id, 3).await;
    expect_changed(&mut ws_d, vault.vault_id, 3).await;

    // A failed delete does not disturb any live connection.
    let missing_session = random_array::<16>().expect("missing session");
    client
        .error(
            Method::DELETE,
            &format!("/v1/devices/{}", encode_id_hex(&missing_session)),
            &[bearer(&device_c.access_token)],
            None,
            404,
            "session_not_found",
        )
        .await;
    assert_eq!(backend.notification_hub().connection_count(), 3);

    let unused_b = issue_ticket(&client, &device_b.access_token, vault.vault_id).await;
    let delete_b = format!("/v1/devices/{}", encode_id_hex(&device_b.session_id));
    client
        .json::<EmptyResponse>(
            Method::DELETE,
            &delete_b,
            &[bearer(&device_c.access_token)],
            None,
        )
        .await;
    expect_ws_close(&mut ws_b, 1008, "session_revoked").await;
    wait_for_hub_connection_count(&backend, 2).await;
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&unused_b.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws deleted device unused ticket connect"),
        401,
        "ws_ticket_invalid",
    );
    // Repeating delete_device is idempotent and leaves other devices alive.
    client
        .json::<EmptyResponse>(
            Method::DELETE,
            &delete_b,
            &[bearer(&device_c.access_token)],
            None,
        )
        .await;
    let write_three = put_entry(
        &client,
        &device_c.access_token,
        vault.vault_id,
        &vault.dek,
        b"third",
    )
    .await;
    assert_eq!(write_three.vault_revision, 4);
    expect_changed(&mut ws_c, vault.vault_id, 4).await;
    expect_changed(&mut ws_d, vault.vault_id, 4).await;

    // Master rotation revokes every session: master and recovery alike.
    let device_e = login_http_slot(
        &client,
        "Closer",
        RECOVERY,
        SlotType::Recovery,
        "ws-mem-e",
    )
    .await;
    let ticket_e = issue_ticket(&client, &device_e.access_token, vault.vault_id).await;
    let mut ws_e = connect_ws(server.addr, vault.vault_id, &ticket_e.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 3);
    let unused_d = issue_ticket(&client, &device_d.access_token, vault.vault_id).await;

    let new_master: &[u8] = b"rotated memory websocket master";
    let maint = reauth_with_password(
        &client,
        &device_c.access_token,
        PASSWORD,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let rotate_headers = [
        bearer(&device_c.access_token),
        ("x-maintenance-token", maint.maintenance_token.clone()),
    ];
    let (pending, request) = registration_start(new_master).expect("rotation start");
    let started: RotateStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/master/rotate/start",
            &rotate_headers,
            Some(
                serde_json::to_vec(&RotateStartRequest { request })
                    .expect("serialize rotate start"),
            ),
        )
        .await;
    let registered = registration_finish(pending, new_master, &started.message)
        .expect("rotation finish");
    let new_slot = KeySlot::seal_dek(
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
            slot: new_slot.clone(),
            expected_credential_generation: expected,
            expected_slot_generation: 1,
            expected_key_version: 1,
        })
        .expect("serialize rotate finish")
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
    expect_no_message(&mut ws_c).await;
    assert_eq!(backend.notification_hub().connection_count(), 3);
    let rotated: RotateFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/master/rotate/finish",
            &rotate_headers,
            Some(finish_body(1)),
        )
        .await;
    assert_eq!(rotated.slot.credential_generation, 2);
    assert_eq!(rotated.vault.password_generation, 2);
    expect_ws_close(&mut ws_c, 1008, "credential_generation_changed").await;
    expect_ws_close(&mut ws_d, 1008, "credential_generation_changed").await;
    expect_ws_close(&mut ws_e, 1008, "credential_generation_changed").await;
    wait_for_disconnect(&backend).await;
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{vault_hex}/ws"),
            &[bearer(&unused_d.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws rotated unused ticket connect"),
        401,
        "ws_ticket_invalid",
    );

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_recovery_rotation_closes_only_recovery_sessions() {
    let log_dir = temp_log_dir("recovery-rotation");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let vault = create_empty_vault(&client, "RecoveryRotate").await;
    let recovery_session = login_http_slot(
        &client,
        "RecoveryRotate",
        RECOVERY,
        SlotType::Recovery,
        "ws-mem-recovery",
    )
    .await;
    let master_ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let recovery_ticket =
        issue_ticket(&client, &recovery_session.access_token, vault.vault_id).await;
    let mut master_ws = connect_ws(server.addr, vault.vault_id, &master_ticket.ticket).await;
    let mut recovery_ws =
        connect_ws(server.addr, vault.vault_id, &recovery_ticket.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 2);

    let unused_master = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let unused_recovery =
        issue_ticket(&client, &recovery_session.access_token, vault.vault_id).await;

    let new_recovery: &[u8] = b"rotated memory websocket recovery";
    let maint = reauth_with_password(
        &client,
        &vault.access_token,
        PASSWORD,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let rotate_headers = [
        bearer(&vault.access_token),
        ("x-maintenance-token", maint.maintenance_token.clone()),
    ];
    let (pending, request) = registration_start(new_recovery).expect("rotation start");
    let started: RotateStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/recovery/rotate/start",
            &rotate_headers,
            Some(
                serde_json::to_vec(&RotateStartRequest { request })
                    .expect("serialize rotate start"),
            ),
        )
        .await;
    let registered = registration_finish(pending, new_recovery, &started.message)
        .expect("rotation finish");
    let new_slot = KeySlot::seal_dek(
        &registered.export_key,
        vault.vault_id,
        SlotType::Recovery,
        2,
        1,
        2,
        &vault.dek,
    )
    .expect("seal rotated recovery slot");
    let rotated: RotateFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/credentials/recovery/rotate/finish",
            &rotate_headers,
            Some(
                serde_json::to_vec(&RotateFinishRequest {
                    rotation_id: started.rotation_id,
                    upload: registered.upload,
                    slot: new_slot,
                    expected_credential_generation: 1,
                    expected_slot_generation: 1,
                    expected_key_version: 1,
                })
                .expect("serialize rotate finish"),
            ),
        )
        .await;
    assert_eq!(rotated.vault.password_generation, 1);
    assert_eq!(rotated.vault.recovery_generation, 2);
    expect_ws_close(&mut recovery_ws, 1008, "credential_generation_changed").await;
    wait_for_hub_connection_count(&backend, 1).await;
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{}/ws", encode_id_hex(&vault.vault_id)),
            &[bearer(&unused_recovery.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws rotated recovery unused ticket connect"),
        401,
        "ws_ticket_invalid",
    );
    let mut master_ws_two = connect_ws(server.addr, vault.vault_id, &unused_master.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 2);
    let written = put_entry(
        &client,
        &vault.access_token,
        vault.vault_id,
        &vault.dek,
        b"master stays live",
    )
    .await;
    assert_eq!(written.vault_revision, 2);
    expect_changed(&mut master_ws, vault.vault_id, 2).await;
    expect_changed(&mut master_ws_two, vault.vault_id, 2).await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&recovery_session.access_token)],
            None,
            401,
            "session_revoked",
        )
        .await;

    drop(master_ws);
    drop(master_ws_two);
    drop(recovery_ws);
    wait_for_disconnect(&backend).await;
    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_refresh_reuse_revokes_family_and_closes_connection() {
    let log_dir = temp_log_dir("refresh-reuse");
    let config = ServerConfig {
        refresh_grace_seconds: 0,
        ..ServerConfig::default()
    };
    let (backend, client, server) = setup_memory_backend(&log_dir, config).await;
    let vault = create_empty_vault(&client, "Reuse").await;
    let ticket = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let unused = issue_ticket(&client, &vault.access_token, vault.vault_id).await;
    let mut ws = connect_ws(server.addr, vault.vault_id, &ticket.ticket).await;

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
    expect_ws_close(&mut ws, 1008, "session_revoked").await;
    wait_for_disconnect(&backend).await;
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
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{}/ws", encode_id_hex(&vault.vault_id)),
            &[bearer(&unused.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws revoked refresh unused ticket connect"),
        401,
        "ws_ticket_invalid",
    );

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn memory_ws_delete_account_closes_connections_and_cleans_tickets() {
    let log_dir = temp_log_dir("delete-account");
    let (backend, client, server) =
        setup_memory_backend(&log_dir, ServerConfig::default()).await;
    let registered = register_credentials(&client, "Disposable").await;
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
    let maintenance_token = setup_finished
        .maintenance_token
        .clone()
        .expect("setup maintenance token");
    let login = login_http(&client, "Disposable", PASSWORD, "ws-mem-delete").await;
    let ticket = issue_ticket(&client, &login.access_token, vault_id).await;
    let unused = issue_ticket(&client, &login.access_token, vault_id).await;
    let mut ws = connect_ws(server.addr, vault_id, &ticket.ticket).await;
    assert_eq!(backend.notification_hub().connection_count(), 1);

    client
        .json::<EmptyResponse>(
            Method::DELETE,
            "/v1/account",
            &[
                bearer(&login.access_token),
                ("x-maintenance-token", maintenance_token),
            ],
            Some(
                serde_json::to_vec(&DeleteAccountRequest { confirm: true })
                    .expect("serialize delete account"),
            ),
        )
        .await;
    expect_ws_close(&mut ws, 1008, "session_revoked").await;
    wait_for_disconnect(&backend).await;
    assert_rejected(
        ws_connect(
            server.addr,
            &format!("/v1/vault/{}/ws", encode_id_hex(&vault_id)),
            &[bearer(&unused.ticket)],
            Duration::from_secs(2),
        )
        .await
        .expect("ws deleted account unused ticket connect"),
        401,
        "ws_ticket_invalid",
    );
    client
        .error(
            Method::GET,
            "/v1/vault",
            &[bearer(&login.access_token)],
            None,
            401,
            "unauthorized",
        )
        .await;

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

