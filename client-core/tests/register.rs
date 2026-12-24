//! Client-core registration helper tests: OPAQUE setup, initial Manifest,
//! lost-finish reconciliation, retry/abort boundaries and account outcomes.

mod common;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use common::TestServer;
use pnb_client_core::{
    ClientError, RemoteClient, RetryConfig, TransportConfig, codes, login_and_unlock,
    register_new_account, RegistrationOutcome,
};
use pnb_protocol::keyslot::SlotType;
use pnb_server::ServerCore;
use pnb_server::ServerLogger;
use pnb_server::backend::MemoryBackend;
use pnb_server::http::router_with_backend;

const PASSWORD: &[u8] = b"register-test-master-password";
const RECOVERY: &[u8] = b"register-test-recovery-code";
const ERROR_BODY: &str = r#"{"code":"internal_error","message":"injected failure"}"#;

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-register-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp log dir");
    dir
}

fn cleanup_dir(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

fn client_config() -> TransportConfig {
    TransportConfig {
        connect_timeout: Duration::from_secs(1),
        request_timeout: Duration::from_secs(5),
        ws_handshake_timeout: Duration::from_secs(2),
        max_response_bytes: 256 * 1024,
        retry: RetryConfig {
            max_attempts: 1,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_retry_after: Duration::from_millis(10),
            max_total_delay: Duration::from_millis(20),
        },
        allow_loopback_http: true,
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
}

#[derive(Clone, Debug)]
enum PathMatch {
    Suffix(&'static str),
    SetupStatus,
}

#[derive(Clone, Debug)]
enum InterceptKind {
    Respond { status: u16, body: String },
    CommitThenFail { status: u16, body: String },
}

#[derive(Clone, Debug)]
struct Intercept {
    method: &'static str,
    path: PathMatch,
    kind: InterceptKind,
}

impl Intercept {
    fn matches(&self, method: &str, path: &str) -> bool {
        if self.method != method {
            return false;
        }
        match self.path {
            PathMatch::Suffix(suffix) => path.starts_with("/v1/setup/") && path.ends_with(suffix),
            PathMatch::SetupStatus => {
                path.starts_with("/v1/setup/")
                    && !path.ends_with("/finish")
                    && !path.ends_with("/abort")
            }
        }
    }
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

    fn record(&self, method: &str, path: &str) {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(RecordedRequest {
                method: method.to_owned(),
                path: path.to_owned(),
            });
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn count(&self, method: &str, needle: &str) -> usize {
        self.requests()
            .into_iter()
            .filter(|request| request.method == method && request.path.contains(needle))
            .count()
    }

    fn count_setup(&self, method: &str, suffix: &str) -> usize {
        self.requests()
            .into_iter()
            .filter(|request| {
                request.method == method
                    && request.path.starts_with("/v1/setup/")
                    && request.path.ends_with(suffix)
            })
            .count()
    }

    fn push(&self, intercept: Intercept) {
        self.intercepts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_back(intercept);
    }

    fn respond_finish(&self, status: u16) {
        self.push(Intercept {
            method: "POST",
            path: PathMatch::Suffix("/finish"),
            kind: InterceptKind::Respond {
                status,
                body: ERROR_BODY.to_owned(),
            },
        });
    }

    fn commit_then_fail_finish(&self, status: u16) {
        self.push(Intercept {
            method: "POST",
            path: PathMatch::Suffix("/finish"),
            kind: InterceptKind::CommitThenFail {
                status,
                body: ERROR_BODY.to_owned(),
            },
        });
    }

    fn respond_status(&self, status: u16) {
        self.push(Intercept {
            method: "GET",
            path: PathMatch::SetupStatus,
            kind: InterceptKind::Respond {
                status,
                body: ERROR_BODY.to_owned(),
            },
        });
    }

    fn respond_abort(&self, status: u16, body: &str) {
        self.push(Intercept {
            method: "POST",
            path: PathMatch::Suffix("/abort"),
            kind: InterceptKind::Respond {
                status,
                body: body.to_owned(),
            },
        });
    }

    fn take_intercept(&self, method: &str, path: &str) -> Option<Intercept> {
        let mut queue = self
            .intercepts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = queue
            .iter()
            .position(|intercept| intercept.matches(method, path))?;
        queue.remove(index)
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
    let bytes = to_bytes(body, 1024 * 1024).await.unwrap_or_default();
    let method = parts.method.as_str().to_owned();
    let path = parts.uri.path().to_owned();
    state.record(&method, &path);
    let intercept = state.take_intercept(&method, &path);
    let request = Request::from_parts(parts, Body::from(bytes));
    match intercept {
        Some(Intercept {
            kind: InterceptKind::Respond { status, body },
            ..
        }) => failure_response(status, &body),
        Some(Intercept {
            kind: InterceptKind::CommitThenFail { status, body },
            ..
        }) => {
            let _ = next.run(request).await;
            failure_response(status, &body)
        }
        None => next.run(request).await,
    }
}

struct Harness {
    server: TestServer,
    log_dir: PathBuf,
    state: Arc<HarnessState>,
}

impl Harness {
    async fn start(name: &str) -> Self {
        let log_dir = temp_log_dir(name);
        let logger = ServerLogger::new(&log_dir).expect("server logger");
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
            log_dir,
            state,
        }
    }

    fn client(&self) -> RemoteClient {
        RemoteClient::from_url(
            &format!("http://{}", self.server.addr),
            client_config(),
        )
        .expect("remote client for loopback server")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        cleanup_dir(&self.log_dir);
    }
}

async fn login_vault_id(client: &RemoteClient, username: &str, slot: SlotType, secret: &[u8]) -> [u8; 16] {
    let unlocked = login_and_unlock(
        client,
        username,
        slot,
        secret,
        "register-test-device",
        "Register Test Device",
    )
    .await
    .expect("login and unlock after registration");
    unlocked.vault_id()
}

#[tokio::test]
async fn invalid_input_fails_before_any_network_request() {
    let harness = Harness::start("invalid-input").await;
    let client = harness.client();

    for (username, password, recovery) in [
        ("bad name", PASSWORD, RECOVERY),
        ("valid-name", b"".as_slice(), RECOVERY),
        ("valid-name", PASSWORD, b"".as_slice()),
    ] {
        let error = register_new_account(&client, username, password, recovery)
            .await
            .expect_err("invalid input must fail locally");
        assert_eq!(error.outcome(), RegistrationOutcome::NotCreated);
        assert!(matches!(error.error(), ClientError::InvalidInput(_)));
    }
    assert!(harness.state.requests().is_empty());
}

#[tokio::test]
async fn successful_registration_creates_an_active_empty_vault_both_credentials_work() {
    let harness = Harness::start("success").await;
    let client = harness.client();
    let username = "register-success-user";

    let account = register_new_account(&client, username, PASSWORD, RECOVERY)
        .await
        .expect("registration succeeds");
    let vault_id = account.vault_id();

    let master_vault = login_vault_id(&client, username, SlotType::Master, PASSWORD).await;
    let recovery_vault = login_vault_id(&client, username, SlotType::Recovery, RECOVERY).await;
    assert_eq!(master_vault, vault_id);
    assert_eq!(recovery_vault, vault_id);
}

#[tokio::test]
async fn duplicate_username_is_not_created_and_aborts_the_setup() {
    let harness = Harness::start("duplicate").await;
    let client = harness.client();
    let username = "register-duplicate-user";

    let first = register_new_account(&client, username, PASSWORD, RECOVERY)
        .await
        .expect("first registration succeeds");
    let error = register_new_account(&client, username, PASSWORD, RECOVERY)
        .await
        .expect_err("duplicate username must fail");
    assert_eq!(error.outcome(), RegistrationOutcome::NotCreated);
    match error.error() {
        ClientError::Api(api) => assert_eq!(api.code, codes::USERNAME_TAKEN),
        other => panic!("expected username_taken API error, got {other:?}"),
    }
    assert_eq!(harness.state.count_setup("POST", "/finish"), 2);
    assert_eq!(harness.state.count_setup("POST", "/abort"), 1);
    assert_eq!(
        login_vault_id(&client, username, SlotType::Master, PASSWORD).await,
        first.vault_id(),
        "the first registration's vault remains usable"
    );
}

#[tokio::test]
async fn committed_finish_with_lost_response_is_reconciled_via_setup_status() {
    let harness = Harness::start("lost-finish").await;
    let client = harness.client();
    let username = "register-lost-finish-user";

    harness.state.commit_then_fail_finish(503);
    let account = register_new_account(&client, username, PASSWORD, RECOVERY)
        .await
        .expect("setup status must reconcile the lost finish response");
    assert_eq!(
        login_vault_id(&client, username, SlotType::Master, PASSWORD).await,
        account.vault_id()
    );
    assert_eq!(harness.state.count_setup("POST", "/finish"), 1);
    assert_eq!(harness.state.count("GET", "/v1/setup/"), 1);
    assert_eq!(harness.state.count_setup("POST", "/abort"), 0);
}

#[tokio::test]
async fn retryable_finish_failure_before_commit_is_retried_once() {
    let harness = Harness::start("retry-finish").await;
    let client = harness.client();
    let username = "register-retry-finish-user";

    harness.state.respond_finish(503);
    let account = register_new_account(&client, username, PASSWORD, RECOVERY)
        .await
        .expect("bounded finish retry succeeds");
    assert_eq!(
        login_vault_id(&client, username, SlotType::Master, PASSWORD).await,
        account.vault_id()
    );
    assert_eq!(harness.state.count_setup("POST", "/finish"), 2);
    assert_eq!(harness.state.count("GET", "/v1/setup/"), 1);
    assert_eq!(harness.state.count_setup("POST", "/abort"), 0);
}

#[tokio::test]
async fn unreachable_status_after_ambiguous_finish_is_unknown_and_never_aborts() {
    let harness = Harness::start("unknown").await;
    let client = harness.client();
    let username = "register-unknown-user";

    harness.state.commit_then_fail_finish(503);
    harness.state.respond_status(503);
    let error = register_new_account(&client, username, PASSWORD, RECOVERY)
        .await
        .expect_err("ambiguous result must be reported as unknown");
    assert_eq!(error.outcome(), RegistrationOutcome::Unknown);
    assert_eq!(harness.state.count_setup("POST", "/abort"), 0);
    // The account really was created before the lost response.
    assert!(
        login_and_unlock(
            &client,
            username,
            SlotType::Master,
            PASSWORD,
            "register-test-device",
            "Register Test Device",
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn abort_race_with_setup_already_completed_rechecks_status() {
    let harness = Harness::start("abort-race").await;
    let client = harness.client();
    let username = "register-abort-race-user";

    // Finish is rejected without commit, status says still provisioning,
    // abort is raced by a 409 already-completed response; a second status
    // query still says provisioning, so the helper must not claim success.
    harness.state.respond_finish(400);
    harness
        .state
        .respond_abort(409, r#"{"code":"setup_already_completed","message":"completed"}"#);
    let error = register_new_account(&client, username, PASSWORD, RECOVERY)
        .await
        .expect_err("unconfirmed abort race must be unknown");
    assert_eq!(error.outcome(), RegistrationOutcome::Unknown);
    assert_eq!(harness.state.count_setup("POST", "/finish"), 1);
    assert_eq!(harness.state.count("GET", "/v1/setup/"), 2);
    assert_eq!(harness.state.count_setup("POST", "/abort"), 1);
}
