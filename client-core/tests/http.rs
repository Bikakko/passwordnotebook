use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use pnb_client_core::{
    login_finish, login_start, registration_finish, registration_start,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, SlotType};
use pnb_protocol::random_array;
use pnb_server::core::ServerCore;
use pnb_server::http::router;
use pnb_server::{ServerConfig, ServerLogger};
use serde::de::DeserializeOwned;
use tower::ServiceExt;

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY: &[u8] = b"recovery-code-for-tests-only";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-http-test-{name}-{}-{nanos}",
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

fn make_slot(export_key: &[u8], vault_id: [u8; 16], slot_type: SlotType, dek: &[u8; 32]) -> KeySlot {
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

#[tokio::test]
async fn oversized_body_returns_json_error() {
    let log_dir = temp_log_dir("body-limit");
    let logger = ServerLogger::new(&log_dir).expect("logger");
    let config = ServerConfig {
        max_batch_body_bytes: 1024,
        ..ServerConfig::default()
    };
    let core = ServerCore::with_config_and_logger(config, logger).expect("core");
    let client = Client { router: router(core) };

    let (status, headers, bytes) = client
        .send(
            Method::POST,
            "/v1/auth/opaque/login/start",
            &[],
            Some(vec![b'x'; 70 * 1024]),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(headers.contains_key("x-request-id"));
    let error: ErrorResponse = serde_json::from_slice(&bytes).expect("json error body");
    assert_eq!(error.code, "payload_too_large");

    let params: PublicProtocolParams = client
        .json(Method::GET, "/v1/protocol/params", &[], None)
        .await;
    assert_eq!(params.params.protocol_version, 1);

    drop(client);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn auth_rate_limit_returns_json_retry_after() {
    let log_dir = temp_log_dir("rate-limit");
    let logger = ServerLogger::new(&log_dir).expect("logger");
    let core = ServerCore::with_logger(logger).expect("core");
    let client = Client { router: router(core) };

    for _ in 0..60 {
        let (status, _, _) = client
            .send(
                Method::POST,
                "/v1/auth/opaque/login/start",
                &[],
                Some(b"{}".to_vec()),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, headers, bytes) = client
        .send(
            Method::POST,
            "/v1/auth/opaque/login/start",
            &[],
            Some(b"{}".to_vec()),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    assert_eq!(
        headers.get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let error: ErrorResponse = serde_json::from_slice(&bytes).expect("json 429 body");
    assert_eq!(error.code, "rate_limited");
    assert!(error.retry_after_seconds.is_some());

    let (status, _, _) = client
        .send(Method::GET, "/v1/protocol/params", &[], None)
        .await;
    assert_eq!(status, StatusCode::OK);

    drop(client);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn http_errors_are_json_and_responses_are_not_cacheable() {
    let log_dir = temp_log_dir("errors");
    let logger = ServerLogger::new(&log_dir).expect("logger");
    let core = ServerCore::with_logger(logger).expect("core");
    let client = Client { router: router(core) };

    let (status, headers, bytes) = client
        .send(Method::POST, "/v1/protocol/params", &[], None)
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(headers.contains_key("x-request-id"));
    assert_eq!(
        headers.get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let error: ErrorResponse = serde_json::from_slice(&bytes).expect("json 405 body");
    assert_eq!(error.code, "method_not_allowed");

    let (status, headers, _) = client
        .send(Method::GET, "/v1/protocol/params", &[], None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    drop(client);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[tokio::test]
async fn http_vertical_slice_setup_login_sync_refresh_and_logs() {
    let log_dir = temp_log_dir("vertical");
    let logger = ServerLogger::new(&log_dir).expect("logger");
    let core = ServerCore::with_logger(logger).expect("core");
    let client = Client { router: router(core) };

    let params: PublicProtocolParams = client
        .json(Method::GET, "/v1/protocol/params", &[], None)
        .await;
    assert_eq!(params.params.protocol_version, 1);
    assert_eq!(params.params.suite_id, 1);
    assert!(!params.min_client_version.is_empty());

    // Registration/setup over HTTP.
    let (pending, request) = registration_start(PASSWORD).expect("registration start");
    let register_start: RegisterStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/register/start",
            &[],
            Some(
                serde_json::to_vec(&RegisterStartRequest {
                    username: "Alice".into(),
                    slot_type: SlotType::Master,
                    request,
                    setup_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    let setup_id = register_start.setup_id.clone();
    let setup_token = register_start.setup_token.clone().expect("setup token");
    let registered = registration_finish(pending, PASSWORD, &register_start.message)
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
                    upload: registered.upload,
                })
                .unwrap(),
            ),
        )
        .await;

    let (pending, request) = registration_start(RECOVERY).expect("recovery start");
    let recovery_start: RegisterStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/register/start",
            &auth_setup,
            Some(
                serde_json::to_vec(&RegisterStartRequest {
                    username: "Alice".into(),
                    slot_type: SlotType::Recovery,
                    request,
                    setup_id: Some(setup_id.clone()),
                })
                .unwrap(),
            ),
        )
        .await;
    assert!(recovery_start.setup_token.is_none());
    let recovery_registered = registration_finish(pending, RECOVERY, &recovery_start.message)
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
                    upload: recovery_registered.upload,
                })
                .unwrap(),
            ),
        )
        .await;

    let status: SetupStatusResponse = client
        .json(
            Method::GET,
            &format!("/v1/setup/{setup_id}"),
            &auth_setup,
            None,
        )
        .await;
    assert_eq!(status.state, SetupState::Provisioning);
    assert!(status.has_master_credential && status.has_recovery_credential);
    assert!(status.vault_id.is_none());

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
    let setup_request = SetupFinishRequest {
        mode: SetupMode::Empty,
        vault_id,
        slots: vec![
            make_slot(&registered.export_key, vault_id, SlotType::Master, &dek),
            make_slot(&recovery_registered.export_key, vault_id, SlotType::Recovery, &dek),
        ],
        initial_manifest: Some(manifest),
    };
    let setup_finished: SetupFinishResponse = client
        .json(
            Method::POST,
            &format!("/v1/setup/{setup_id}/finish"),
            &auth_setup,
            Some(serde_json::to_vec(&setup_request).unwrap()),
        )
        .await;
    assert_eq!(setup_finished.vault.state, VaultState::Active);
    assert_eq!(setup_finished.vault.current_revision, 1);

    // Login over HTTP.
    let (pending, request) = login_start(PASSWORD).expect("login start");
    let login_started: LoginStartResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/start",
            &[],
            Some(
                serde_json::to_vec(&LoginStartRequest {
                    username: "Alice".into(),
                    slot_type: SlotType::Master,
                    request,
                })
                .unwrap(),
            ),
        )
        .await;
    let login_finished = login_finish(pending, PASSWORD, &login_started.message)
        .expect("login client finish");
    let login: LoginFinishResponse = client
        .json(
            Method::POST,
            "/v1/auth/opaque/login/finish",
            &[],
            Some(
                serde_json::to_vec(&LoginFinishRequest {
                    login_id: login_started.login_id,
                    finalization: login_finished.finalization,
                    device_id: Some("device-http-1".into()),
                    device_name: Some("HTTP Test".into()),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(login.device_id, "device-http-1");
    let access = login.access_token.clone();
    let refresh = login.refresh_token.clone();
    let auth = [("authorization", format!("Bearer {access}"))];

    let summary: VaultSummary = client
        .json(Method::GET, "/v1/vault", &auth, None)
        .await;
    assert_eq!(summary.vault_id, vault_id);
    assert_eq!(summary.state, VaultState::Active);
    let slots: KeySlotsResponse = client
        .json(
            Method::GET,
            &format!("/v1/vault/{}/key-slots", encode_id_hex(&vault_id)),
            &auth,
            None,
        )
        .await;
    assert_eq!(slots.slots.len(), 2);

    // Record write, idempotent replay, read and conflict.
    let record_id = random_array::<16>().expect("record id");
    let mutation_id = random_array::<16>().expect("mutation id");
    let entry_plaintext = b"{\"title\":\"GitHub\",\"password\":\"secret\"}";
    let entry = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        1,
        &dek,
        entry_plaintext,
    );
    let put_body = serde_json::to_vec(&PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: entry.clone(),
    })
    .unwrap();
    let put_headers = [
        ("authorization", format!("Bearer {access}")),
        ("idempotency-key", encode_id_hex(&mutation_id)),
    ];
    let put_uri = format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault_id),
        encode_id_hex(&record_id)
    );
    let (put_status, _, put_response_bytes) = client
        .send(Method::PUT, &put_uri, &put_headers, Some(put_body.clone()))
        .await;
    assert_eq!(
        put_status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&put_response_bytes)
    );
    let put_response: PutRecordResponse =
        serde_json::from_slice(&put_response_bytes).unwrap();
    assert_eq!(put_response.vault_revision, 2);
    let (replay_status, _, replay_bytes) = client
        .send(Method::PUT, &put_uri, &put_headers, Some(put_body))
        .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay_bytes, put_response_bytes);

    let fetched: EncryptedRecord = client.json(Method::GET, &put_uri, &auth, None).await;
    assert_eq!(
        fetched.open(&dek).expect("open fetched").as_slice(),
        entry_plaintext
    );

    // Batch with two new entries at revision 3.
    let batch_mutation = random_array::<16>().expect("batch mutation");
    let batch_id_b = random_array::<16>().expect("batch id b");
    let batch_id_c = random_array::<16>().expect("batch id c");
    let batch_record_b = make_record(
        vault_id,
        batch_id_b,
        RecordKind::Entry,
        Operation::Upsert,
        batch_mutation,
        1,
        &dek,
        b"batch-b",
    );
    let batch_record_c = make_record(
        vault_id,
        batch_id_c,
        RecordKind::Entry,
        Operation::Upsert,
        batch_mutation,
        1,
        &dek,
        b"batch-c",
    );
    let batch_body = serde_json::to_vec(&BatchWriteRequest {
        mutation_id: batch_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: batch_id_b,
                base_version: 0,
                record: batch_record_b,
            },
            BatchChange {
                record_id: batch_id_c,
                base_version: 0,
                record: batch_record_c,
            },
        ],
    })
    .unwrap();
    let batch_headers = [
        ("authorization", format!("Bearer {access}")),
        ("idempotency-key", encode_id_hex(&batch_mutation)),
    ];
    let batch_response: BatchWriteResponse = client
        .json(
            Method::POST,
            &format!("/v1/vault/{}/batches", encode_id_hex(&vault_id)),
            &batch_headers,
            Some(batch_body),
        )
        .await;
    assert_eq!(batch_response.vault_revision, 3);
    assert_eq!(batch_response.results.len(), 2);

    // Snapshot pagination and delta complete-revision pagination over HTTP.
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
    assert_eq!(snapshot_page.snapshot_revision, 3);
    assert_eq!(snapshot_page.records.len(), 1);
    assert!(snapshot_page.has_more);
    let after_id = snapshot_page.next_after_record_id.expect("next after");
    let snapshot_page_2: SnapshotResponse = client
        .json(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/snapshot?snapshot_revision=3&after_record_id={}&limit=1",
                encode_id_hex(&vault_id),
                encode_id_hex(&after_id)
            ),
            &auth,
            None,
        )
        .await;
    assert_eq!(snapshot_page_2.snapshot_revision, 3);
    assert_ne!(snapshot_page_2.records[0].record_id, snapshot_page.records[0].record_id);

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

    // Error handling and strict query parsing.
    client
        .error(
            Method::GET,
            "/v1/vault",
            &[],
            None,
            401,
            "unauthorized",
        )
        .await;
    client
        .error(
            Method::GET,
            "/v1/vault/not-an-id",
            &auth,
            None,
            400,
            "invalid_input",
        )
        .await;
    client
        .error(
            Method::GET,
            &format!(
                "/v1/vault/{}/records/delta?since=1&bogus=1",
                encode_id_hex(&vault_id)
            ),
            &auth,
            None,
            400,
            "invalid_input",
        )
        .await;
    client
        .error(
            Method::PUT,
            &put_uri,
            &[("authorization", format!("Bearer {access}"))],
            Some(b"{}".to_vec()),
            400,
            "invalid_input",
        )
        .await;
    client
        .error(
            Method::POST,
            "/v1/auth/opaque/login/start",
            &[],
            Some(b"not json".to_vec()),
            400,
            "invalid_input",
        )
        .await;

    // Refresh rotates tokens; the old access token is no longer accepted.
    let refreshed: RefreshResponse = client
        .json(
            Method::POST,
            "/v1/auth/refresh",
            &[],
            Some(
                serde_json::to_vec(&RefreshRequest {
                    refresh_token: refresh.clone(),
                })
                .unwrap(),
            ),
        )
        .await;
    client
        .json::<VaultSummary>(
            Method::GET,
            "/v1/vault",
            &[("authorization", format!("Bearer {}", refreshed.access_token))],
            None,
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

    // Path validation failures under rotation routes also skip token lookup in logs.
    client
        .error(
            Method::POST,
            "/v1/auth/opaque/credentials/invalid/rotate/start",
            &[
                ("authorization", format!("Bearer {}", refreshed.access_token)),
                ("x-maintenance-token", "fake".into()),
            ],
            None,
            400,
            "invalid_input",
        )
        .await;

    // Percent-encoded paths are rejected before authentication and must not resolve tokens in logs.
    client
        .error(
            Method::GET,
            &format!("/v1/vault%2F{}", encode_id_hex(&vault_id)),
            &[("authorization", format!("Bearer {}", refreshed.access_token))],
            None,
            400,
            "invalid_input",
        )
        .await;

    // Logout revokes the session.
    client
        .json::<EmptyResponse>(
            Method::POST,
            "/v1/auth/logout",
            &[("authorization", format!("Bearer {}", refreshed.access_token))],
            None,
        )
        .await;
    client
        .error(
            Method::GET,
            "/v1/vault",
            &[("authorization", format!("Bearer {}", refreshed.access_token))],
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
                    refresh_token: refreshed.refresh_token.clone(),
                })
                .unwrap(),
            ),
            401,
            "session_revoked",
        )
        .await;

    drop(client);
    let logs = read_logs(&log_dir);
    assert!(logs.contains("\"event\":\"http_request\""));
    assert!(logs.contains("\"request_id\":"));
    assert!(logs.contains("\"latency_ms\":"));
    assert!(logs.contains("\"status\":200"));
    assert!(logs.contains("\"device_id\":\"device-http-1\""));
    let percent_log = logs
        .lines()
        .find(|line| line.contains("\"event\":\"http_request\"") && line.contains("%2F"))
        .expect("percent-encoded request log");
    assert!(!percent_log.contains("\"account_id\""));
    assert!(!percent_log.contains("\"device_id\""));
    let invalid_rotation_log = logs
        .lines()
        .find(|line| {
            line.contains("\"event\":\"http_request\"")
                && line.contains("/rotate/start")
                && line.contains("\"status\":400")
        })
        .expect("invalid rotation request log");
    assert!(!invalid_rotation_log.contains("\"account_id\""));
    assert!(!invalid_rotation_log.contains("\"device_id\""));
    for secret in [
        access.as_str(),
        refresh.as_str(),
        refreshed.access_token.as_str(),
        refreshed.refresh_token.as_str(),
        setup_token.as_str(),
        "correct horse battery staple",
        "secret",
        "ciphertext",
        "wrapped_dek",
    ] {
        assert!(
            !logs.contains(secret),
            "log leaked sensitive value: {secret}"
        );
    }
    let _ = std::fs::remove_dir_all(&log_dir);
}
