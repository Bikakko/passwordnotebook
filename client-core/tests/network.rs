mod common;

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::extract::ws::{CloseFrame as AxumCloseFrame, Message as AxumMessage, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, Method as AxumMethod, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use common::TestServer;
use pnb_client_core::{
    ClientError, HttpTransport, LoginSession, Method, RemoteClient, RequestOptions, RetryConfig,
    RetryMode, SetupFinish, TransportConfig, WsTicket, codes, login_finish, login_start,
    registration_finish, registration_start,
};
use pnb_client_core::ws::MAX_WS_MESSAGE_BYTES;
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, SlotType};
use pnb_protocol::{ID_LEN, ProtocolError, ProtocolParams, random_array};
use pnb_server::backend::MemoryBackend;
use pnb_server::http::router_with_backend;
use pnb_server::notify::NotificationEvent;
use pnb_server::{ServerConfig, ServerCore, ServerLogger};
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY: &[u8] = b"recovery-code-for-tests-only";
const SECRET_TOKEN: &str = "secret-access-token-value";
const SECRET_TICKET: &str = "secret-ticket-value";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-network-test-{name}-{}-{nanos}",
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
        request_timeout: Duration::from_secs(3),
        ws_handshake_timeout: Duration::from_secs(2),
        max_response_bytes: 64 * 1024,
        retry: RetryConfig {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(4),
            max_retry_after: Duration::from_millis(50),
            max_total_delay: Duration::from_millis(100),
        },
        allow_loopback_http: true,
    }
}

fn make_transport(base_url: &str, config: TransportConfig) -> HttpTransport {
    HttpTransport::from_url(base_url, config).expect("transport")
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
struct MockResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Duration,
}

impl MockResponse {
    fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        Self::new(
            status,
            serde_json::to_vec(value).expect("serialize mock response"),
        )
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn html(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "text/html".into())],
            body: body.as_bytes().to_vec(),
            delay: Duration::ZERO,
        }
    }
}

struct MockState {
    responses: Mutex<VecDeque<MockResponse>>,
    requests: Mutex<Vec<RecordedRequest>>,
}

impl MockState {
    fn next_response(&self) -> MockResponse {
        let mut responses = self
            .responses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if responses.len() > 1 {
            responses.pop_front().expect("queued response")
        } else {
            responses.front().cloned().unwrap_or_else(|| {
                MockResponse::json(200, &EmptyResponse::default())
            })
        }
    }

    fn record(&self, method: &str, uri: &Uri, headers: &HeaderMap, body: &[u8]) {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(RecordedRequest {
                method: method.to_owned(),
                path: uri.path().to_owned(),
                query: uri.query().map(str::to_owned),
                headers: headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.as_str().to_owned(),
                            value.to_str().unwrap_or("").to_owned(),
                        )
                    })
                    .collect(),
                body: body.to_vec(),
            });
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

async fn mock_handler(
    State(state): State<Arc<MockState>>,
    method: AxumMethod,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.record(method.as_str(), &uri, &headers, &body);
    let response = state.next_response();
    if !response.delay.is_zero() {
        tokio::time::sleep(response.delay).await;
    }
    let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    for (name, value) in response.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(response.body))
        .expect("build mock response")
}

struct MockServer {
    server: TestServer,
    state: Arc<MockState>,
}

impl MockServer {
    async fn start(responses: Vec<MockResponse>) -> Self {
        let state = Arc::new(MockState {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        });
        let router = Router::new()
            .fallback(mock_handler)
            .with_state(state.clone());
        let server = TestServer::start(router).await;
        Self { server, state }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.server.addr)
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.requests()
    }
}

fn error_json(code: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&ErrorResponse::new(code, message)).expect("serialize error response")
}

fn error_json_with_retry(code: &str, message: &str, retry_after: u64) -> Vec<u8> {
    let mut response = ErrorResponse::new(code, message);
    response.retry_after_seconds = Some(retry_after);
    serde_json::to_vec(&response).expect("serialize error response")
}

#[tokio::test]
async fn safe_get_retries_on_503_and_429_with_bounded_attempts() {
    let mock = MockServer::start(vec![
        MockResponse::new(503, error_json("internal_error", "try later")),
        MockResponse::new(429, error_json_with_retry("rate_limited", "slow down", 0))
            .header("retry-after", "0"),
        MockResponse::json(200, &DevicesResponse { devices: Vec::new() }),
    ])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let options = RequestOptions::new().bearer(SECRET_TOKEN);
    let devices: DevicesResponse = transport
        .send_no_body(Method::GET, "/v1/devices", options)
        .await
        .expect("retry eventually succeeds");
    assert!(devices.devices.is_empty());

    let requests = mock.requests();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/v1/devices");
        assert_eq!(request.query, None);
        assert_eq!(request.header_values("authorization"), vec!["Bearer secret-access-token-value"]);
        assert_eq!(request.header("accept"), Some("application/json"));
        assert!(request.body.is_empty());
    }
}

#[tokio::test]
async fn retry_stops_at_max_attempts_and_returns_last_api_error() {
    let mock = MockServer::start(vec![MockResponse::new(
        503,
        error_json("internal_error", "try later"),
    )])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .send_no_body::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new().bearer(SECRET_TOKEN),
        )
        .await
        .expect_err("503 should surface after retries");
    assert_eq!(mock.requests().len(), 3);
    let api = error.api().expect("api error");
    assert_eq!(api.status, 503);
    assert_eq!(api.code, "internal_error");
    assert!(error.is_retryable());
}

#[tokio::test]
async fn non_retryable_statuses_are_not_retried() {
    for (status, code) in [
        (400, "invalid_input"),
        (401, "unauthorized"),
        (403, "forbidden"),
        (404, "vault_not_found"),
        (409, "version_conflict"),
        (423, "maintenance_in_progress"),
    ] {
        let mock = MockServer::start(vec![MockResponse::new(
            status,
            error_json(code, "stop now"),
        )])
        .await;
        let transport = make_transport(&mock.base_url(), loopback_config());
        let error = transport
            .send_no_body::<Value>(
                Method::GET,
                "/v1/devices",
                RequestOptions::new().bearer(SECRET_TOKEN),
            )
            .await
            .expect_err("non-retryable status must fail");
        assert_eq!(mock.requests().len(), 1, "status {status} must not retry");
        let api = error.api().expect("api error");
        assert_eq!(api.status, status);
        assert_eq!(api.code, code);
        assert!(!error.is_retryable(), "status {status} must not be retryable");
    }
}

#[tokio::test]
async fn stateful_post_is_not_retried_even_with_safe_only_default() {
    let mock = MockServer::start(vec![MockResponse::new(
        503,
        error_json("internal_error", "try later"),
    )])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let body = LoginStartRequest {
        username: "alice".into(),
        slot_type: SlotType::Master,
        request: vec![1, 2, 3],
    };
    let error = transport
        .send_json::<_, Value>(
            Method::POST,
            "/v1/auth/opaque/login/start",
            RequestOptions::new(),
            &body,
        )
        .await
        .expect_err("post must not retry by default");
    assert_eq!(mock.requests().len(), 1);
    assert_eq!(error.api().expect("api error").status, 503);
}

#[tokio::test]
async fn idempotent_marked_request_replays_identical_bytes_and_key() {
    let mock = MockServer::start(vec![
        MockResponse::new(503, error_json("internal_error", "try later")),
        MockResponse::json(
            200,
            &PutRecordResponse {
                mutation_id: [9; ID_LEN],
                vault_revision: 2,
                record_id: [8; ID_LEN],
                record_version: 1,
            },
        ),
    ])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let mutation_id = [9; ID_LEN];
    let idempotency_key = encode_id_hex(&mutation_id);
    let vault_id = [7; ID_LEN];
    let record_id = [8; ID_LEN];
    let request = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: EncryptedRecord::seal(
            &[0x55; 32],
            RecordMeta {
                vault_id,
                record_id,
                record_kind: RecordKind::Entry,
                operation: Operation::Upsert,
                mutation_id,
                key_version: 1,
                record_version: 1,
            },
            b"hello",
        )
        .expect("seal record"),
    };
    let expected_bytes = serde_json::to_vec(&request).expect("serialize put");
    let options = RequestOptions::new()
        .bearer(SECRET_TOKEN)
        .idempotency_key(&idempotency_key)
        .retry_mode(RetryMode::Idempotent);
    let path = format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault_id),
        encode_id_hex(&record_id)
    );
    let response: PutRecordResponse = transport
        .send_json(Method::PUT, &path, options, &request)
        .await
        .expect("idempotent retry succeeds");
    assert_eq!(response.vault_revision, 2);

    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].body, expected_bytes);
    assert_eq!(requests[1].body, expected_bytes);
    assert_eq!(requests[0].header("idempotency-key"), Some(idempotency_key.as_str()));
    assert_eq!(requests[1].header("idempotency-key"), Some(idempotency_key.as_str()));
    assert_eq!(requests[0].header_values("authorization").len(), 1);
    assert_eq!(requests[1].header_values("authorization").len(), 1);
    assert_eq!(requests[0].header("authorization"), requests[1].header("authorization"));
    assert_eq!(requests[0].header("content-type"), Some("application/json"));
}

#[tokio::test]
async fn retry_after_above_limit_returns_without_sleeping() {
    let mock = MockServer::start(vec![MockResponse::new(
        429,
        error_json_with_retry("rate_limited", "slow down", 30),
    )
    .header("retry-after", "60")
    .header("x-request-id", "req-retry-after")])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let started = Instant::now();
    let error = transport
        .send_no_body::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new().bearer(SECRET_TOKEN),
        )
        .await
        .expect_err("large retry-after must return");
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(mock.requests().len(), 1);
    let api = error.api().expect("api error");
    assert_eq!(api.status, 429);
    assert_eq!(api.code, "rate_limited");
    assert_eq!(api.retry_after_seconds, Some(60));
    assert_eq!(api.retry_after_header.as_deref(), Some("60"));
    assert_eq!(api.request_id.as_deref(), Some("req-retry-after"));
    assert_eq!(error.retry_after(), Some(Duration::from_secs(60)));
    assert!(error.is_rate_limited());
}

#[tokio::test]
async fn retry_after_body_value_is_honored_without_header() {
    let mock = MockServer::start(vec![MockResponse::new(
        429,
        error_json_with_retry("rate_limited", "slow down", 9),
    )])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let started = Instant::now();
    let error = transport
        .send_no_body::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new().bearer(SECRET_TOKEN),
        )
        .await
        .expect_err("retry-after above limit must return");
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(mock.requests().len(), 1);
    let api = error.api().expect("api error");
    assert_eq!(api.retry_after_seconds, Some(9));
    assert_eq!(api.retry_after_header, None);
}

#[tokio::test]
async fn total_wait_budget_stops_retry_loop() {
    let mock = MockServer::start(vec![MockResponse::new(
        503,
        error_json("internal_error", "try later"),
    )])
    .await;
    let mut config = loopback_config();
    config.retry.max_total_delay = Duration::ZERO;
    config.retry.base_delay = Duration::from_millis(1);
    config.retry.max_delay = Duration::from_millis(1);
    let transport = make_transport(&mock.base_url(), config);
    let error = transport
        .send_no_body::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new(),
        )
        .await
        .expect_err("wait budget exhausted");
    assert_eq!(mock.requests().len(), 1);
    assert_eq!(error.api().expect("api error").status, 503);
}

#[tokio::test]
async fn redirect_is_blocked_and_never_followed() {
    let mock = MockServer::start(vec![
        MockResponse::new(302, Vec::new()).header("location", "/v1/redirect-target"),
        MockResponse::json(200, &DevicesResponse { devices: Vec::new() }),
    ])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .send_no_body::<DevicesResponse>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new().bearer(SECRET_TOKEN),
        )
        .await
        .expect_err("redirect must be blocked");
    assert!(matches!(error, ClientError::RedirectBlocked { status: 302 }));
    assert_eq!(mock.requests().len(), 1);
    assert!(!error.is_retryable());
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(SECRET_TOKEN));
}

#[tokio::test]
async fn malformed_error_json_uses_safe_fallback_headers_and_request_id() {
    let mock = MockServer::start(vec![MockResponse::html(
        400,
        "<html>secret-error-body-content</html>",
    )
    .header("retry-after", "3")
    .header("x-request-id", "req-fallback")])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .send_no_body::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new().bearer(SECRET_TOKEN),
        )
        .await
        .expect_err("fallback error");
    assert_eq!(mock.requests().len(), 1);
    let api = error.api().expect("api error");
    assert_eq!(api.status, 400);
    assert_eq!(api.code, codes::HTTP_ERROR);
    assert_eq!(api.message, "HTTP status 400");
    assert_eq!(api.retry_after_seconds, Some(3));
    assert_eq!(api.retry_after_header.as_deref(), Some("3"));
    assert_eq!(api.request_id.as_deref(), Some("req-fallback"));
    assert!(!error.is_retryable());
    let rendered = format!("{error} {error:?} {api:?}");
    assert!(!rendered.contains("secret-error-body-content"));
    assert!(!rendered.contains(SECRET_TOKEN));
}

#[tokio::test]
async fn empty_204_response_and_invalid_success_json_are_handled() {
    let mock = MockServer::start(vec![
        MockResponse::new(204, Vec::new()),
        MockResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: b"secret-malformed-success-body".to_vec(),
            delay: Duration::ZERO,
        },
    ])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let empty: EmptyResponse = transport
        .send_no_body(Method::POST, "/v1/auth/logout", RequestOptions::new())
        .await
        .expect("204 empty body succeeds for EmptyResponse");
    assert_eq!(empty, EmptyResponse {});
    let error = transport
        .send_no_body::<EmptyResponse>(Method::GET, "/v1/devices", RequestOptions::new())
        .await
        .expect_err("malformed success body");
    assert!(matches!(error, ClientError::InvalidResponse(_)));
    assert!(!error.is_retryable());
    assert!(!format!("{error} {error:?}").contains("secret-malformed-success-body"));
    assert_eq!(mock.requests().len(), 2);
}

#[tokio::test]
async fn structured_conflict_error_is_parsed_without_retry() {
    let body = serde_json::to_vec(&ErrorResponse {
        code: "version_conflict".into(),
        message: "record version conflict".into(),
        retry_after_seconds: None,
        conflict: Some(ConflictDetail {
            record_id: [4; ID_LEN],
            current_version: 5,
            current_revision: 6,
        }),
        conflicts: None,
    })
    .expect("serialize conflict");
    let mock = MockServer::start(vec![MockResponse::new(409, body)]).await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .send_no_body::<Value>(
            Method::GET,
            "/v1/vault/x",
            RequestOptions::new().bearer(SECRET_TOKEN),
        )
        .await
        .expect_err("conflict");
    assert_eq!(mock.requests().len(), 1);
    let api = error.api().expect("api error");
    assert_eq!(api.status, 409);
    assert_eq!(api.code, "version_conflict");
    let conflict = api.conflict.as_ref().expect("conflict detail");
    assert_eq!(conflict.record_id, [4; ID_LEN]);
    assert_eq!(conflict.current_version, 5);
    assert_eq!(conflict.current_revision, 6);
    assert!(!error.is_retryable());
}

#[tokio::test]
async fn invalid_headers_are_rejected_before_any_network_request() {
    let mock = MockServer::start(vec![MockResponse::json(
        200,
        &EmptyResponse::default(),
    )])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let invalid_tokens = [
        "",
        "contains space",
        "line\nbreak",
        "cr\rX-Evil: 1",
        "tab\t",
        "del\u{7f}",
        "nonascii\u{80}",
    ];
    for token in invalid_tokens {
        let error = transport
            .send_no_body_once::<EmptyResponse>(
                Method::GET,
                "/v1/devices",
                RequestOptions::new().bearer(token),
            )
            .await
            .expect_err("invalid bearer token");
        assert!(matches!(error, ClientError::InvalidHeader(_)));
        let rendered = format!("{error} {error:?}");
        if !token.is_empty() {
            assert!(!rendered.contains(token.trim()));
        }
    }
    let valid_key = encode_id_hex(&[1; ID_LEN]);
    let error = transport
        .send_no_body_once::<EmptyResponse>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new()
                .bearer(SECRET_TOKEN)
                .maintenance("bad\r\nmaintenance"),
        )
        .await
        .expect_err("invalid maintenance token");
    assert!(matches!(error, ClientError::InvalidHeader(_)));
    let error = transport
        .send_no_body_once::<EmptyResponse>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new()
                .bearer(SECRET_TOKEN)
                .idempotency_key("not-a-valid-key"),
        )
        .await
        .expect_err("invalid idempotency key");
    assert!(matches!(error, ClientError::InvalidHeader(_)));
    assert!(!format!("{error:?}").contains(&valid_key));
    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn secret_tokens_are_redacted_from_transport_errors() {
    // Connect failure: bind then drop a loopback listener so the port is closed.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind ephemeral listener");
    let closed_addr = listener.local_addr().expect("listener addr");
    drop(listener);
    let mut config = loopback_config();
    config.connect_timeout = Duration::from_millis(200);
    config.request_timeout = Duration::from_millis(200);
    let transport = make_transport(&format!("http://{closed_addr}"), config);
    let error = transport
        .send_no_body_once::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new()
                .bearer(SECRET_TOKEN)
                .maintenance(SECRET_TICKET)
                .retry_mode(RetryMode::Never),
        )
        .await
        .expect_err("closed port must fail");
    assert!(matches!(error, ClientError::Transport(_)));
    assert!(error.is_retryable());
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(SECRET_TOKEN));
    assert!(!rendered.contains(SECRET_TICKET));
}

#[tokio::test]
async fn request_timeout_is_classified_and_redacted() {
    let addr = start_delayed_tcp_server(Duration::from_millis(300)).await;
    let mut config = loopback_config();
    config.request_timeout = Duration::from_millis(40);
    let transport = make_transport(&format!("http://{addr}"), config);
    let started = Instant::now();
    let error = transport
        .send_no_body_once::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new()
                .bearer(SECRET_TOKEN)
                .retry_mode(RetryMode::Never),
        )
        .await
        .expect_err("delayed server must time out");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(error.is_timeout());
    assert!(error.is_retryable());
    assert!(matches!(error, ClientError::Transport(_)));
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(SECRET_TOKEN));
}

#[tokio::test]
async fn streamed_response_without_content_length_hits_body_cap() {
    let addr = start_chunked_body_server().await;
    let mut config = loopback_config();
    config.max_response_bytes = 10;
    config.retry.max_attempts = 1;
    let transport = make_transport(&format!("http://{addr}"), config);
    let error = transport
        .send_no_body_once::<Value>(
            Method::GET,
            "/v1/devices",
            RequestOptions::new().retry_mode(RetryMode::Never),
        )
        .await
        .expect_err("streamed body exceeds cap");
    assert!(matches!(error, ClientError::ResponseTooLarge { limit: 10 }));
    assert!(!error.is_retryable());
}

#[tokio::test]
async fn concurrent_requests_share_transport_safely() {
    let mock = MockServer::start(vec![MockResponse::json(
        200,
        &DevicesResponse { devices: Vec::new() },
    )])
    .await;
    let transport = Arc::new(make_transport(&mock.base_url(), loopback_config()));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let transport = transport.clone();
        tasks.push(tokio::spawn(async move {
            transport
                .send_no_body::<DevicesResponse>(
                    Method::GET,
                    "/v1/devices",
                    RequestOptions::new().bearer(SECRET_TOKEN),
                )
                .await
                .map(|_| ())
        }));
    }
    for task in tasks {
        task.await.expect("join task").expect("request ok");
    }
    let requests = mock.requests();
    assert_eq!(requests.len(), 8);
    for request in requests {
        assert_eq!(request.header_values("authorization"), vec!["Bearer secret-access-token-value"]);
    }
}

#[tokio::test]
async fn api_request_headers_and_anonymous_rules() {
    let mock = MockServer::start(vec![
        MockResponse::json(
            200,
            &LoginStartResponse {
                login_id: "login-1".into(),
                message: vec![1, 2, 3],
            },
        ),
        MockResponse::json(
            200,
            &WsTicketResponse {
                ticket: SECRET_TICKET.into(),
                expires_at: 123,
            },
        ),
        MockResponse::json(200, &EmptyResponse::default()),
    ])
    .await;
    let client = RemoteClient::from_url(&mock.base_url(), loopback_config()).expect("client");
    let login_request = LoginStartRequest {
        username: "alice".into(),
        slot_type: SlotType::Master,
        request: vec![4, 5],
    };
    let started = client
        .login_start(&login_request)
        .await
        .expect("anonymous login start");
    assert_eq!(started.login_id, "login-1");

    let ticket: WsTicket = client
        .ws_ticket(SECRET_TOKEN, [0xab; ID_LEN])
        .await
        .expect("ws ticket");
    assert_eq!(ticket.ticket(), SECRET_TICKET);
    assert_eq!(ticket.expires_at(), 123);
    assert!(!format!("{ticket:?}").contains(SECRET_TICKET));

    client
        .delete_account(
            SECRET_TOKEN,
            "secret-maintenance",
            &DeleteAccountRequest { confirm: true },
        )
        .await
        .expect("delete account response");

    let requests = mock.requests();
    assert_eq!(requests.len(), 3);

    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/v1/auth/opaque/login/start");
    assert!(requests[0].header_values("authorization").is_empty());
    assert_eq!(requests[0].header("content-type"), Some("application/json"));
    let parsed: LoginStartRequest =
        serde_json::from_slice(&requests[0].body).expect("login request json");
    assert_eq!(parsed, login_request);

    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].path, format!("/v1/vault/{}/ws-ticket", encode_id_hex(&[0xab; ID_LEN])));
    assert_eq!(requests[1].query, None);
    assert_eq!(requests[1].header_values("authorization"), vec!["Bearer secret-access-token-value"]);
    assert_eq!(requests[1].header("content-type"), Some("application/json"));
    assert_eq!(requests[1].body, b"{}");

    assert_eq!(requests[2].method, "DELETE");
    assert_eq!(requests[2].path, "/v1/account");
    assert_eq!(requests[2].header_values("authorization").len(), 1);
    assert_eq!(requests[2].header("x-maintenance-token"), Some("secret-maintenance"));
    let parsed: DeleteAccountRequest =
        serde_json::from_slice(&requests[2].body).expect("delete account json");
    assert!(parsed.confirm);
}

#[tokio::test]
async fn api_input_validation_rejects_bad_tokens_and_paths_locally() {
    let mock = MockServer::start(vec![MockResponse::json(200, &Value::Null)]).await;
    let client = RemoteClient::from_url(&mock.base_url(), loopback_config()).expect("client");
    let (pending, request) = registration_start(b"pw").expect("opaque start");
    drop(pending);
    let first = RegisterStartRequest {
        username: "alice".into(),
        slot_type: SlotType::Master,
        request,
        setup_id: None,
    };
    let error = client
        .register_start(&first, Some("unexpected-token"))
        .await
        .expect_err("initial registration must not carry a token");
    assert!(matches!(error, ClientError::InvalidInput(_)));
    let continued = RegisterStartRequest {
        setup_id: Some("0".repeat(32)),
        ..first
    };
    let error = client
        .register_start(&continued, None)
        .await
        .expect_err("joined registration requires token");
    assert!(matches!(error, ClientError::InvalidInput(_)));
    let error = client
        .setup_status("not-hex", "setup-token")
        .await
        .expect_err("bad setup id");
    assert!(matches!(error, ClientError::InvalidInput(_)));
    let error = client
        .setup_finish("not-hex", "setup-token", &SetupFinishRequest {
            mode: SetupMode::Empty,
            vault_id: [0; ID_LEN],
            slots: Vec::new(),
            initial_manifest: None,
        })
        .await
        .expect_err("bad setup id");
    assert!(matches!(error, ClientError::InvalidInput(_)));
    let error = client
        .connect_ws([0; ID_LEN], "bad\r\nticket")
        .await
        .err()
        .expect("invalid ticket must be rejected");
    assert!(matches!(error, ClientError::InvalidHeader(_)));
    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn protocol_params_rejects_downgraded_server_baseline() {
    let mut params = ProtocolParams::v0_0_0();
    params.suite_id = 2;
    let mock = MockServer::start(vec![MockResponse::json(
        200,
        &PublicProtocolParams {
            params,
            min_client_version: "0.0.0".into(),
        },
    )])
    .await;
    let client = RemoteClient::from_url(&mock.base_url(), loopback_config()).expect("client");
    let error = client
        .protocol_params()
        .await
        .expect_err("downgraded params must fail");
    assert!(matches!(error, ClientError::Protocol(ProtocolError::InvalidParams)));

    let mock = MockServer::start(vec![MockResponse::json(
        200,
        &PublicProtocolParams {
            params: ProtocolParams::v0_0_0(),
            min_client_version: "99.0.0".into(),
        },
    )])
    .await;
    let client = RemoteClient::from_url(&mock.base_url(), loopback_config()).expect("client");
    let error = client
        .protocol_params()
        .await
        .expect_err("newer minimum version must fail");
    assert!(matches!(error, ClientError::Protocol(ProtocolError::InvalidVersion)));
}

// ---------------------------------------------------------------------------
// WebSocket mock tests
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum WsScript {
    Texts(Vec<String>),
    Close {
        code: u16,
        reason: &'static str,
    },
    CloseExpectReply {
        code: u16,
        reason: &'static str,
        reply_seen: Arc<AtomicBool>,
    },
    PingThenText {
        text: String,
    },
    OversizedText,
    InvalidText(String),
    Binary,
    Disconnect,
}

struct WsMockState {
    script: WsScript,
    requests: Mutex<Vec<RecordedRequest>>,
}

impl WsMockState {
    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

async fn ws_mock_handler(
    State(state): State<Arc<WsMockState>>,
    uri: Uri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    state
        .requests
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(RecordedRequest {
            method: "GET".into(),
            path: uri.path().to_owned(),
            query: uri.query().map(str::to_owned),
            headers: headers
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_owned(),
                        value.to_str().unwrap_or("").to_owned(),
                    )
                })
                .collect(),
            body: Vec::new(),
        });
    let script = state.script.clone();
    ws.on_upgrade(move |socket| run_ws_script(socket, script))
}

async fn run_ws_script(mut socket: WebSocket, script: WsScript) {
    match script {
        WsScript::Texts(texts) => {
            for text in texts {
                if socket.send(AxumMessage::Text(text.into())).await.is_err() {
                    return;
                }
            }
            let _ = socket
                .send(AxumMessage::Close(Some(AxumCloseFrame {
                    code: 1000,
                    reason: "done".into(),
                })))
                .await;
        }
        WsScript::Close { code, reason } => {
            let _ = socket
                .send(AxumMessage::Close(Some(AxumCloseFrame {
                    code,
                    reason: reason.into(),
                })))
                .await;
        }
        WsScript::CloseExpectReply {
            code,
            reason,
            reply_seen,
        } => {
            let sent = tokio::time::timeout(
                Duration::from_secs(2),
                socket.send(AxumMessage::Close(Some(AxumCloseFrame {
                    code,
                    reason: reason.into(),
                }))),
            )
            .await;
            if !matches!(sent, Ok(Ok(()))) {
                return;
            }
            let reply = tokio::time::timeout(Duration::from_secs(2), socket.recv()).await;
            if let Ok(Some(Ok(AxumMessage::Close(_)))) = reply {
                reply_seen.store(true, Ordering::SeqCst);
            }
        }
        WsScript::PingThenText { text } => {
            let sent = tokio::time::timeout(
                Duration::from_secs(2),
                socket.send(AxumMessage::Ping(b"keepalive".to_vec().into())),
            )
            .await;
            if !matches!(sent, Ok(Ok(()))) {
                return;
            }
            let pong = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match socket.recv().await {
                        Some(Ok(AxumMessage::Pong(payload))) => return Some(payload),
                        Some(Ok(_)) => {}
                        _ => return None,
                    }
                }
            })
            .await;
            let got_pong = matches!(
                pong,
                Ok(Some(payload)) if payload[..] == b"keepalive"[..]
            );
            if got_pong {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    socket.send(AxumMessage::Text(text.into())),
                )
                .await;
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                socket.send(AxumMessage::Close(Some(AxumCloseFrame {
                    code: 1000,
                    reason: "done".into(),
                }))),
            )
            .await;
        }
        WsScript::OversizedText => {
            let oversized = "x".repeat(MAX_WS_MESSAGE_BYTES + 16);
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                socket.send(AxumMessage::Text(oversized.into())),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        WsScript::InvalidText(text) => {
            let _ = socket.send(AxumMessage::Text(text.into())).await;
            let _ = socket
                .send(AxumMessage::Close(Some(AxumCloseFrame {
                    code: 1000,
                    reason: "done".into(),
                })))
                .await;
        }
        WsScript::Binary => {
            let _ = socket.send(AxumMessage::Binary(vec![1, 2, 3].into())).await;
            let _ = socket
                .send(AxumMessage::Close(Some(AxumCloseFrame {
                    code: 1000,
                    reason: "done".into(),
                })))
                .await;
        }
        WsScript::Disconnect => {}
    }
}

async fn start_ws_mock(script: WsScript) -> (TestServer, Arc<WsMockState>) {
    let state = Arc::new(WsMockState {
        script,
        requests: Mutex::new(Vec::new()),
    });
    let router = Router::new()
        .route("/v1/vault/{vault_id}/ws", get(ws_mock_handler))
        .with_state(state.clone());
    let server = TestServer::start(router).await;
    (server, state)
}

fn ws_transport(server: &TestServer) -> HttpTransport {
    make_transport(&format!("http://{}", server.addr), loopback_config())
}

#[tokio::test]
async fn ws_handshake_uses_header_ticket_without_query() {
    let (server, state) = start_ws_mock(WsScript::Close {
        code: 1008,
        reason: "unexpected_data_frame",
    })
    .await;
    let transport = ws_transport(&server);
    let vault_id = [0x33; ID_LEN];
    let mut ws = transport
        .connect_ws(vault_id, "header-ticket")
        .await
        .expect("handshake succeeds");
    let error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("unexpected_data_frame close");
    match error {
        ClientError::WebSocket(pnb_client_core::WsError::Closed { code, reason }) => {
            assert_eq!(code, Some(1008));
            assert_eq!(reason, pnb_client_core::WsCloseReason::UnexpectedDataFrame);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(!error.is_session_fatal());
    assert!(error.is_ws_reconnectable());

    let requests = state.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].path,
        format!("/v1/vault/{}/ws", encode_id_hex(&vault_id))
    );
    assert_eq!(requests[0].query, None);
    assert_eq!(requests[0].header_values("authorization"), vec!["Bearer header-ticket"]);
}

#[tokio::test]
async fn ws_close_reasons_and_notifications_are_classified() {
    // Session-revoked close.
    let (server, _state) = start_ws_mock(WsScript::Close {
        code: 1008,
        reason: "session_revoked",
    })
    .await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("session revoked");
    assert!(matches!(error, ClientError::SessionRevoked));
    assert!(error.is_session_revoked());
    assert!(error.is_session_fatal());

    // Credential-generation-changed close.
    let (server, _state) = start_ws_mock(WsScript::Close {
        code: 1008,
        reason: "credential_generation_changed",
    })
    .await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("credential generation changed");
    assert!(matches!(error, ClientError::CredentialGenerationChanged));
    assert!(error.is_credential_generation_changed());
    assert!(error.is_session_fatal());

    // Valid strict notifications.
    let texts = vec![
        serde_json::to_string(&VaultNotification::VaultChanged {
            vault_id: [0x11; ID_LEN],
            latest_revision: 42,
            restore_epoch: [0x22; ID_LEN],
        })
        .expect("serialize changed"),
        serde_json::to_string(&VaultNotification::VaultStateChanged {
            vault_id: [0x11; ID_LEN],
            state: VaultState::Migrating,
            latest_revision: 0,
            restore_epoch: [0x22; ID_LEN],
        })
        .expect("serialize state changed"),
    ];
    let (server, _state) = start_ws_mock(WsScript::Texts(texts)).await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    match ws.next_notification(Duration::from_secs(2)).await.expect("changed") {
        VaultNotification::VaultChanged {
            vault_id,
            latest_revision,
            restore_epoch,
        } => {
            assert_eq!(vault_id, [0x11; ID_LEN]);
            assert_eq!(latest_revision, 42);
            assert_eq!(restore_epoch, [0x22; ID_LEN]);
        }
        other => panic!("unexpected notification: {other:?}"),
    }
    match ws.next_notification(Duration::from_secs(2)).await.expect("state changed") {
        VaultNotification::VaultStateChanged {
            vault_id,
            state,
            latest_revision,
            ..
        } => {
            assert_eq!(vault_id, [0x11; ID_LEN]);
            assert_eq!(state, VaultState::Migrating);
            assert_eq!(latest_revision, 0);
        }
        other => panic!("unexpected notification: {other:?}"),
    }
    let error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("server closed after texts");
    assert!(error.is_ws_reconnectable());

    // Strict unknown-field rejection.
    let mut invalid = serde_json::to_value(VaultNotification::VaultChanged {
        vault_id: [0x11; ID_LEN],
        latest_revision: 1,
        restore_epoch: [0x22; ID_LEN],
    })
    .expect("serialize notification");
    invalid
        .as_object_mut()
        .expect("notification object")
        .insert("extra".into(), Value::Bool(true));
    let (server, _state) =
        start_ws_mock(WsScript::InvalidText(serde_json::to_string(&invalid).expect("invalid json")))
            .await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("unknown field must fail");
    assert!(matches!(
        error,
        ClientError::WebSocket(pnb_client_core::WsError::InvalidMessage(_))
    ));
    assert!(!error.is_session_fatal());
    assert!(error.is_ws_reconnectable());

    // Binary frames are never valid server notifications.
    let (server, _state) = start_ws_mock(WsScript::Binary).await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("binary frame must fail");
    assert!(matches!(
        error,
        ClientError::WebSocket(pnb_client_core::WsError::InvalidMessage(_))
    ));

    // Abrupt TCP disconnect is a reconnectable, non-session-fatal error.
    let (server, _state) = start_ws_mock(WsScript::Disconnect).await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let error = ws
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("disconnect");
    assert!(!error.is_session_fatal());
    assert!(error.is_ws_reconnectable());
}

#[tokio::test]
async fn ws_oversized_inbound_text_frame_is_rejected_without_crash() {
    let (server, _state) = start_ws_mock(WsScript::OversizedText).await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let error = ws
        .next_notification(Duration::from_secs(3))
        .await
        .expect_err("oversized frame must be rejected");
    assert!(matches!(
        error,
        ClientError::WebSocket(pnb_client_core::WsError::InvalidMessage(_))
    ));
    assert!(!error.is_session_fatal());
    assert!(error.is_ws_reconnectable());
}

#[tokio::test]
async fn ws_queued_pong_is_flushed_while_polling_notifications() {
    let expected = VaultNotification::VaultChanged {
        vault_id: [0x11; ID_LEN],
        latest_revision: 7,
        restore_epoch: [0x22; ID_LEN],
    };
    let text = serde_json::to_string(&expected).expect("serialize notification");
    let (server, _state) = start_ws_mock(WsScript::PingThenText { text }).await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let notification = ws
        .next_notification(Duration::from_secs(3))
        .await
        .expect("server only sends notification after receiving automatic Pong");
    match notification {
        VaultNotification::VaultChanged {
            vault_id,
            latest_revision,
            restore_epoch,
        } => {
            assert_eq!(vault_id, [0x11; ID_LEN]);
            assert_eq!(latest_revision, 7);
            assert_eq!(restore_epoch, [0x22; ID_LEN]);
        }
        other => panic!("unexpected notification: {other:?}"),
    }
}

#[tokio::test]
async fn ws_close_reply_is_flushed_before_returning_mapped_error() {
    let reply_seen = Arc::new(AtomicBool::new(false));
    let (server, _state) = start_ws_mock(WsScript::CloseExpectReply {
        code: 1008,
        reason: "session_revoked",
        reply_seen: reply_seen.clone(),
    })
    .await;
    let mut ws = ws_transport(&server)
        .connect_ws([1; ID_LEN], "ticket")
        .await
        .expect("connect");
    let error = ws
        .next_notification(Duration::from_secs(3))
        .await
        .expect_err("session revoked");
    assert!(matches!(error, ClientError::SessionRevoked));
    assert!(error.is_session_fatal());
    let deadline = Instant::now() + Duration::from_secs(2);
    while !reply_seen.load(Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        reply_seen.load(Ordering::SeqCst),
        "client must flush the queued Close reply before returning"
    );
}

#[tokio::test]
async fn ws_handshake_rejections_and_timeout_are_mapped() {
    let vault_id = [0x44; ID_LEN];
    let ws_path = format!("/v1/vault/{}/ws", encode_id_hex(&vault_id));

    // 429 rate-limit response body is parsed and the ticket is never retried.
    let mock = MockServer::start(vec![MockResponse::new(
        429,
        error_json_with_retry("rate_limited", "slow down", 5),
    )
    .header("retry-after", "5")])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .connect_ws(vault_id, SECRET_TICKET)
        .await
        .err()
        .expect("429 must reject handshake");
    let api = error.api().expect("api error");
    assert_eq!(api.status, 429);
    assert_eq!(api.code, "rate_limited");
    assert_eq!(api.retry_after_seconds, Some(5));
    assert_eq!(error.retry_after(), Some(Duration::from_secs(5)));
    let requests = mock.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].path, ws_path);
    assert_eq!(requests[0].query, None);
    assert_eq!(requests[0].header_values("authorization"), vec!["Bearer secret-ticket-value"]);
    assert!(!format!("{error} {error:?}").contains(SECRET_TICKET));

    // 401 invalid/consumed ticket body maps to the stable server code.
    let mock = MockServer::start(vec![MockResponse::new(
        401,
        error_json("ws_ticket_invalid", "invalid or expired WebSocket ticket"),
    )])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .connect_ws(vault_id, "stale-ticket")
        .await
        .err()
        .expect("401 must reject handshake");
    let api = error.api().expect("api error");
    assert_eq!(api.status, 401);
    assert_eq!(api.code, "ws_ticket_invalid");
    assert_eq!(mock.requests().len(), 1);
    assert!(!format!("{error} {error:?}").contains("stale-ticket"));

    // Redirect responses are rejected, not followed.
    let mock = MockServer::start(vec![
        MockResponse::new(302, Vec::new()).header("location", "/elsewhere"),
        MockResponse::new(200, Vec::new()),
    ])
    .await;
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .connect_ws(vault_id, SECRET_TICKET)
        .await
        .err()
        .expect("redirect must reject handshake");
    assert!(matches!(error, ClientError::RedirectBlocked { status: 302 }));
    assert_eq!(mock.requests().len(), 1);

    // Invalid ticket value is rejected locally without a handshake.
    let transport = make_transport(&mock.base_url(), loopback_config());
    let error = transport
        .connect_ws(vault_id, "bad\r\nticket")
        .await
        .err()
        .expect("invalid ticket rejected locally");
    assert!(matches!(error, ClientError::InvalidHeader(_)));
    assert_eq!(mock.requests().len(), 1);

    // Handshake timeout.
    let addr = start_delayed_tcp_server(Duration::from_millis(300)).await;
    let mut config = loopback_config();
    config.ws_handshake_timeout = Duration::from_millis(40);
    let transport = make_transport(&format!("http://{addr}"), config);
    let started = Instant::now();
    let error = transport
        .connect_ws(vault_id, SECRET_TICKET)
        .await
        .err()
        .expect("silent server must time out");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(error.is_timeout());
    assert!(!error.is_session_fatal());
    assert!(error.is_ws_reconnectable());
    assert!(!format!("{error} {error:?}").contains(SECRET_TICKET));
}

#[tokio::test]
async fn ws_non_101_oversized_handshake_headers_are_bounded() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind raw handshake listener");
    let addr = listener.local_addr().expect("raw handshake listener addr");
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 1024];
            let mut request = Vec::new();
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => request.extend_from_slice(&buffer[..read]),
                }
            }
            let mut response = Vec::with_capacity(70 * 1024);
            response.extend_from_slice(
                b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nX-Fill: ",
            );
            response.resize(response.len() + 70 * 1024, b'a');
            response.extend_from_slice(b"\r\n\r\n");
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });
    let transport = make_transport(&format!("http://{addr}"), loopback_config());
    let started = Instant::now();
    let error = transport
        .connect_ws([0x55; ID_LEN], SECRET_TICKET)
        .await
        .err()
        .expect("oversized non-101 handshake headers must fail");
    assert!(
        matches!(
            error,
            ClientError::WebSocket(pnb_client_core::WsError::Handshake(_))
        ),
        "{error:?}"
    );
    assert!(!error.is_session_fatal());
    assert!(!error.is_retryable());
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!format!("{error} {error:?}").contains(SECRET_TICKET));
    server.abort();
}

async fn start_delayed_tcp_server(delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind raw tcp listener");
    let addr = listener.local_addr().expect("raw listener addr");
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer).await;
            tokio::time::sleep(delay).await;
        }
    });
    addr
}

async fn start_chunked_body_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind raw body listener");
    let addr = listener.local_addr().expect("body listener addr");
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer).await;
            let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
            let body = br#"{"devices":[]}"#;
            let _ = stream.write_all(head).await;
            let _ = stream.write_all(&body[..8]).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = stream.write_all(&body[8..]).await;
            let _ = stream.flush().await;
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Real in-memory server integration
// ---------------------------------------------------------------------------

fn make_slot(
    export_key: &[u8],
    vault_id: [u8; ID_LEN],
    slot_type: SlotType,
    credential_generation: u64,
    slot_generation: u64,
    dek: &[u8; 32],
) -> KeySlot {
    KeySlot::seal_dek(
        export_key,
        vault_id,
        slot_type,
        credential_generation,
        1,
        slot_generation,
        dek,
    )
    .expect("wrap dek")
}

fn make_manifest(vault_id: [u8; ID_LEN], dek: &[u8; 32]) -> EncryptedRecord {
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

async fn start_memory_server(name: &str) -> (Arc<MemoryBackend>, TestServer, PathBuf) {
    let log_dir = temp_log_dir(name);
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let core = ServerCore::with_config_and_logger(ServerConfig::default(), logger)
        .expect("server core");
    let backend = Arc::new(MemoryBackend::new(core));
    let router = router_with_backend(backend.clone());
    let server = TestServer::start(router).await;
    (backend, server, log_dir)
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
    assert!(!format!("{started:?}").contains(&setup_token));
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
    assert!(started.setup_token().is_none());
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

async fn login_with(
    client: &RemoteClient,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
    device_id: &str,
) -> LoginSession {
    let (pending, request) = login_start(password).expect("login start");
    let started = client
        .login_start(&LoginStartRequest {
            username: username.into(),
            slot_type,
            request,
        })
        .await
        .expect("http login start");
    let finished = login_finish(pending, password, &started.message).expect("login finish");
    client
        .login_finish(&LoginFinishRequest {
            login_id: started.login_id,
            finalization: finished.finalization,
            device_id: Some(device_id.into()),
            device_name: Some("Network Test Device".into()),
        })
        .await
        .expect("http login finish")
}

async fn reauth_with_password(
    client: &RemoteClient,
    access_token: &str,
    password: &[u8],
    slot_type: SlotType,
    purpose: MaintenancePurpose,
) -> pnb_client_core::ReauthResult {
    let (pending, request) = login_start(password).expect("reauth start");
    let started = client
        .reauth_start(
            access_token,
            &ReauthStartRequest {
                slot_type,
                request,
                purpose,
            },
        )
        .await
        .expect("http reauth start");
    let finished = login_finish(pending, password, &started.message).expect("reauth finish");
    client
        .reauth_finish(
            access_token,
            &ReauthFinishRequest {
                login_id: started.login_id,
                finalization: finished.finalization,
            },
        )
        .await
        .expect("http reauth finish")
}

#[tokio::test]
async fn memory_server_full_client_api_and_websocket_flow() {
    let (backend, server, log_dir) = start_memory_server("full-flow").await;
    let mut config = loopback_config();
    config.request_timeout = Duration::from_secs(5);
    config.retry = RetryConfig {
        max_attempts: 2,
        base_delay: Duration::from_millis(5),
        max_delay: Duration::from_millis(20),
        max_retry_after: Duration::from_millis(100),
        max_total_delay: Duration::from_millis(200),
    };
    let client = RemoteClient::from_url(&format!("http://{}", server.addr), config)
        .expect("remote client");

    let params = client.protocol_params().await.expect("protocol params");
    assert_eq!(params.params, ProtocolParams::v0_0_0());

    // Setup abort path with a second setup operation.
    let (_pending, request) = registration_start(b"aborted-password").expect("abort start");
    let abort_started = client
        .register_start(
            &RegisterStartRequest {
                username: "aborted-user".into(),
                slot_type: SlotType::Master,
                request,
                setup_id: None,
            },
            None,
        )
        .await
        .expect("abort setup start");
    let abort_id = abort_started.setup_id().to_owned();
    let abort_token = abort_started
        .setup_token()
        .expect("abort setup token")
        .to_owned();
    client
        .setup_abort(&abort_id, &abort_token)
        .await
        .expect("abort setup");
    let aborted = client
        .setup_status(&abort_id, &abort_token)
        .await
        .expect("aborted setup status");
    assert_eq!(aborted.state, SetupState::Aborted);

    let username = "NetworkUser";
    let (setup_id, setup_token, master_export, recovery_export) =
        register_full(&client, username, PASSWORD, RECOVERY).await;
    let status = client
        .setup_status(&setup_id, &setup_token)
        .await
        .expect("setup status");
    assert_eq!(status.state, SetupState::Provisioning);
    assert!(status.has_master_credential);
    assert!(status.has_recovery_credential);

    let vault_id = random_array::<ID_LEN>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let manifest = make_manifest(vault_id, &dek);
    let finished: SetupFinish = client
        .setup_finish(
            &setup_id,
            &setup_token,
            &SetupFinishRequest {
                mode: SetupMode::Empty,
                vault_id,
                slots: vec![
                    make_slot(&master_export, vault_id, SlotType::Master, 1, 1, &dek),
                    make_slot(&recovery_export, vault_id, SlotType::Recovery, 1, 1, &dek),
                ],
                initial_manifest: Some(manifest),
            },
        )
        .await
        .expect("setup finish");
    assert_eq!(finished.vault().vault_id, vault_id);
    assert_eq!(finished.vault().state, VaultState::Active);
    assert_eq!(finished.vault().current_revision, 1);
    assert!(finished.maintenance_token().is_none());

    // Login A, refresh, and read APIs.
    let session_a = login_with(&client, username, PASSWORD, SlotType::Master, "device-a").await;
    assert_eq!(session_a.device_id(), "device-a");
    assert!(!format!("{session_a:?}").contains(session_a.access_token()));
    assert!(!format!("{session_a:?}").contains(session_a.refresh_token()));
    let account_id = session_a.account_id();
    let session_a_id = session_a.session_id();
    let refreshed = client
        .refresh(&RefreshRequest {
            refresh_token: session_a.refresh_token().to_owned(),
        })
        .await
        .expect("refresh");
    assert!(!format!("{refreshed:?}").contains(refreshed.access_token()));
    assert!(!format!("{refreshed:?}").contains(refreshed.refresh_token()));
    let access_a = refreshed.access_token().to_owned();

    let current = client
        .get_current_vault(&access_a)
        .await
        .expect("current vault");
    assert_eq!(current.vault_id, vault_id);
    let vault = client
        .get_vault(&access_a, vault_id)
        .await
        .expect("get vault");
    assert_eq!(vault.state, VaultState::Active);
    let slots = client
        .get_key_slots(&access_a, vault_id)
        .await
        .expect("key slots");
    assert_eq!(slots.vault_id, vault_id);
    assert_eq!(slots.slots.len(), 2);

    // Login B + logout closes its WebSocket with session_revoked.
    let session_b = login_with(&client, username, PASSWORD, SlotType::Master, "device-b").await;
    let access_b = session_b.access_token().to_owned();
    let ticket_b = client
        .ws_ticket(&access_b, vault_id)
        .await
        .expect("ticket b");
    let mut ws_b = client
        .connect_ws(vault_id, ticket_b.ticket())
        .await
        .expect("connect b");
    assert!(!format!("{ticket_b:?}").contains(ticket_b.ticket()));
    client.logout(&access_b).await.expect("logout b");
    let close = ws_b
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("logout closes websocket");
    assert!(matches!(close, ClientError::SessionRevoked));
    assert!(close.is_session_fatal());
    assert!(!close.is_ws_reconnectable());
    let revoked = client
        .get_current_vault(&access_b)
        .await
        .expect_err("logged out token rejected");
    assert!(revoked.is_session_revoked());
    assert!(revoked.is_session_fatal());

    // Devices list + delete_device revokes session C.
    let session_c = login_with(&client, username, PASSWORD, SlotType::Master, "device-c").await;
    let access_c = session_c.access_token().to_owned();
    let devices = client
        .list_devices(&access_a)
        .await
        .expect("list devices");
    assert!(devices.devices.iter().any(|device| device.session_id == session_a_id && device.current));
    assert!(devices.devices.iter().any(|device| device.session_id == session_c.session_id() && !device.current));
    client
        .delete_device(&access_a, session_c.session_id())
        .await
        .expect("delete device c");
    let removed = client
        .get_current_vault(&access_c)
        .await
        .expect_err("deleted device rejected");
    assert!(removed.is_session_revoked());
    client
        .delete_device(&access_a, session_c.session_id())
        .await
        .expect("repeat delete is idempotent");

    // A's WebSocket: ticket rejection, notifications, then master rotation close.
    let invalid_ticket = client
        .connect_ws(vault_id, "not-a-real-ticket")
        .await
        .err()
        .expect("invalid ticket rejected");
    let api = invalid_ticket.api().expect("api error");
    assert_eq!(api.status, 401);
    assert_eq!(api.code, codes::WS_TICKET_INVALID);
    assert!(!format!("{invalid_ticket} {invalid_ticket:?}").contains("not-a-real-ticket"));

    let ticket_a = client.ws_ticket(&access_a, vault_id).await.expect("ticket a");
    let mut ws_a = client
        .connect_ws(vault_id, ticket_a.ticket())
        .await
        .expect("connect a");
    let consumed = client
        .connect_ws(vault_id, ticket_a.ticket())
        .await
        .err()
        .expect("consumed ticket rejected");
    assert_eq!(consumed.api().expect("api error").status, 401);
    assert_eq!(consumed.api().expect("api error").code, codes::WS_TICKET_INVALID);

    // Low-level idempotent PUT triggers vault_changed notification.
    let record_id = random_array::<ID_LEN>().expect("record id");
    let mutation_id = random_array::<ID_LEN>().expect("mutation id");
    let record = EncryptedRecord::seal(
        &dek,
        RecordMeta {
            vault_id,
            record_id,
            record_kind: RecordKind::Entry,
            operation: Operation::Upsert,
            mutation_id,
            key_version: 1,
            record_version: 1,
        },
        b"remote client network test entry",
    )
    .expect("seal entry");
    let put_request = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record,
    };
    let put_path = format!(
        "/v1/vault/{}/records/{}",
        encode_id_hex(&vault_id),
        encode_id_hex(&record_id)
    );
    let idempotency_key = encode_id_hex(&mutation_id);
    let put_options = RequestOptions::new()
        .bearer(&access_a)
        .idempotency_key(&idempotency_key)
        .retry_mode(RetryMode::Idempotent);
    let put_response: PutRecordResponse = client
        .transport()
        .send_json(Method::PUT, &put_path, put_options, &put_request)
        .await
        .expect("put record via transport");
    assert_eq!(put_response.vault_revision, 2);
    assert_eq!(put_response.record_version, 1);
    match ws_a
        .next_notification(Duration::from_secs(2))
        .await
        .expect("vault_changed notification")
    {
        VaultNotification::VaultChanged {
            vault_id: changed_vault,
            latest_revision,
            restore_epoch,
        } => {
            assert_eq!(changed_vault, vault_id);
            assert_eq!(latest_revision, 2);
            assert_eq!(restore_epoch, vault.restore_epoch);
        }
        other => panic!("unexpected notification: {other:?}"),
    }

    backend
        .notification_hub()
        .publish(NotificationEvent::vault_state_changed(
            account_id,
            vault_id,
            VaultState::Restoring,
            2,
            vault.restore_epoch,
        ));
    match ws_a
        .next_notification(Duration::from_secs(2))
        .await
        .expect("vault_state_changed notification")
    {
        VaultNotification::VaultStateChanged {
            vault_id: changed_vault,
            state,
            latest_revision,
            ..
        } => {
            assert_eq!(changed_vault, vault_id);
            assert_eq!(state, VaultState::Restoring);
            assert_eq!(latest_revision, 2);
        }
        other => panic!("unexpected notification: {other:?}"),
    }

    // Reauth + master credential rotation closes ws_a with credential_generation_changed.
    let reauth = reauth_with_password(
        &client,
        &access_a,
        PASSWORD,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let maintenance_token = reauth.maintenance_token().to_owned();
    assert!(!format!("{reauth:?}").contains(&maintenance_token));

    let new_master = b"rotated remote client master password";
    let (pending, request) = registration_start(new_master).expect("rotation start");
    let started = client
        .rotate_start(
            &access_a,
            &maintenance_token,
            SlotType::Master,
            &RotateStartRequest { request },
        )
        .await
        .expect("rotate start");
    let status_error = client
        .rotate_status(&access_a, SlotType::Master, started.rotation_id)
        .await
        .expect_err("staged rotation status conflicts");
    assert_eq!(status_error.api().expect("api error").status, 409);
    assert_eq!(
        status_error.api().expect("api error").code,
        codes::OPERATION_STATE_CONFLICT
    );
    let finished = registration_finish(pending, new_master, &started.message)
        .expect("rotation client finish");
    let new_slot = make_slot(
        &finished.export_key,
        vault_id,
        SlotType::Master,
        2,
        2,
        &dek,
    );
    let rotated = client
        .rotate_finish(
            &access_a,
            &maintenance_token,
            SlotType::Master,
            &RotateFinishRequest {
                rotation_id: started.rotation_id,
                upload: finished.upload,
                slot: new_slot,
                expected_credential_generation: 1,
                expected_slot_generation: 1,
                expected_key_version: 1,
            },
        )
        .await
        .expect("rotate finish");
    assert_eq!(rotated.slot.credential_generation, 2);
    assert_eq!(rotated.vault.password_generation, 2);
    let close = ws_a
        .next_notification(Duration::from_secs(2))
        .await
        .expect_err("rotation closes websocket");
    assert!(matches!(close, ClientError::CredentialGenerationChanged));
    assert!(close.is_credential_generation_changed());
    assert!(close.is_session_fatal());
    let old_access = client
        .get_current_vault(&access_a)
        .await
        .expect_err("old access token invalid after rotation");
    assert!(old_access.is_session_fatal());
    assert!(matches!(old_access, ClientError::Api(ref api) if api.status == 401));

    // A fresh login with the rotated master password works.
    let rotated_login =
        login_with(&client, username, new_master, SlotType::Master, "device-rotated").await;
    let updated = client
        .get_vault(rotated_login.access_token(), vault_id)
        .await
        .expect("vault after rotation");
    assert_eq!(updated.password_generation, 2);
    assert_eq!(updated.key_version, 1);

    // delete_account exists on the HTTP surface; an active vault is rejected.
    let maintenance = reauth_with_password(
        &client,
        rotated_login.access_token(),
        new_master,
        SlotType::Master,
        MaintenancePurpose::CredentialRotation,
    )
    .await;
    let delete_error = client
        .delete_account(
            rotated_login.access_token(),
            maintenance.maintenance_token(),
            &DeleteAccountRequest { confirm: true },
        )
        .await
        .expect_err("active account cannot be deleted");
    assert_eq!(delete_error.api().expect("api error").status, 400);
    assert_eq!(delete_error.api().expect("api error").code, codes::INVALID_INPUT);

    drop(ws_a);
    drop(ws_b);
    drop(client);
    drop(server);
    cleanup_dir(&log_dir);
}
