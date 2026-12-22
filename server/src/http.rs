//! HTTP/JSON transport for the stage-2 server core.
//!
//! Every route maps to the transport-independent [`ServerCore`] state machine;
//! JSON DTOs live in `pnb_protocol::api`. Request bodies are capped by the
//! configured batch limit, idempotency hashes are computed over the raw body
//! bytes in the core, and access logs never include tokens or body content.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, RawQuery, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use pnb_protocol::api::*;
use pnb_protocol::keyslot::SlotType;
use pnb_protocol::random_array;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::backend::{MemoryBackend, ServerBackend};
use crate::core::{ServerCore, StoredHttpResponse};
use crate::error::ServerError;
use crate::notify::{
    WS_CLOSE_REASON_UNEXPECTED_DATA_FRAME, WS_IDLE_TIMEOUT_SECONDS, WS_MAX_FRAME_BYTES,
    WS_MAX_MESSAGE_BYTES, WS_PING_INTERVAL_SECONDS, WS_WRITE_TIMEOUT_SECONDS, WsRecvError,
    WsSubscription,
};

const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_REQUESTS: u32 = 60;
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;
const AUTH_BODY_LIMIT: usize = 64 * 1024;
const SETUP_FINISH_BODY_LIMIT: usize = 512 * 1024;
const MAX_LOGGED_PATH_CHARS: usize = 256;

#[derive(Clone)]
struct AppState {
    backend: Arc<dyn ServerBackend>,
    rate_limiter: Arc<RateLimiter>,
}

#[derive(Clone, Copy)]
struct RateBucket {
    window_start: Instant,
    count: u32,
}

#[derive(Default)]
struct RateLimiter {
    buckets: Mutex<HashMap<(IpAddr, &'static str), RateBucket>>,
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(ip), IpAddr::V4),
        IpAddr::V4(ip) => IpAddr::V4(ip),
    }
}

fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => {
            let bits = u128::from(ip);
            IpAddr::V6(Ipv6Addr::from(bits & !(u64::MAX as u128)))
        }
    }
}

fn forwarded_ip(peer: IpAddr, forwarded: Option<&str>) -> IpAddr {
    let peer = canonical_ip(peer);
    if !peer.is_loopback() {
        return peer;
    }
    forwarded
        .and_then(|value| value.rsplit(',').next())
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .map_or(peer, canonical_ip)
}

impl RateLimiter {
    fn check(&self, ip: IpAddr, class: &'static str) -> Result<(), u64> {
        let now = Instant::now();
        let key_ip = rate_limit_ip(ip);
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            buckets.retain(|_, bucket| now.duration_since(bucket.window_start) < RATE_LIMIT_WINDOW);
        }
        if buckets.len() >= MAX_RATE_LIMIT_BUCKETS
            && !buckets.contains_key(&(key_ip, class))
            && let Some(oldest) = buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.window_start)
                .map(|(key, _)| *key)
        {
            buckets.remove(&oldest);
        }
        let bucket = buckets
            .entry((key_ip, class))
            .or_insert(RateBucket {
                window_start: now,
                count: 0,
            });
        if now.duration_since(bucket.window_start) >= RATE_LIMIT_WINDOW {
            *bucket = RateBucket {
                window_start: now,
                count: 0,
            };
        }
        if bucket.count >= RATE_LIMIT_REQUESTS {
            let elapsed = now.duration_since(bucket.window_start).as_secs();
            let retry_after = RATE_LIMIT_WINDOW.as_secs().saturating_sub(elapsed).max(1);
            return Err(retry_after);
        }
        bucket.count += 1;
        Ok(())
    }
}

fn vault_ws_path_vault_id<'a>(path: &'a str, suffix: &str) -> Option<&'a str> {
    path.strip_prefix("/v1/vault/")
        .and_then(|rest| rest.strip_suffix(suffix))
}

fn is_vault_ws_ticket_path(path: &str) -> bool {
    vault_ws_path_vault_id(path, "/ws-ticket")
        .is_some_and(crate::core::is_lower_hex_id)
}

fn is_vault_ws_path(path: &str) -> bool {
    vault_ws_path_vault_id(path, "/ws").is_some_and(crate::core::is_lower_hex_id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InboundWsAction {
    Close,
    RefreshActivity,
    Ignore,
    RejectUnexpectedData,
}

fn classify_inbound_ws_message(message: &Message) -> InboundWsAction {
    match message {
        Message::Close(_) => InboundWsAction::Close,
        Message::Pong(_) => InboundWsAction::RefreshActivity,
        Message::Ping(_) => InboundWsAction::Ignore,
        Message::Text(_) | Message::Binary(_) => InboundWsAction::RejectUnexpectedData,
    }
}

fn rate_limit_class(path: &str) -> Option<&'static str> {
    if path == "/v1/auth/refresh" {
        Some("refresh")
    } else if path.starts_with("/v1/auth/opaque/") || path.starts_with("/v1/auth/reauth/") {
        Some("auth")
    } else if path == "/v1/devices" || path.starts_with("/v1/devices/") {
        Some("devices")
    } else if path.starts_with("/v1/setup/") {
        Some("setup")
    } else if is_vault_ws_ticket_path(path) {
        Some("ws_ticket")
    } else if is_vault_ws_path(path) {
        Some("ws")
    } else {
        None
    }
}

fn client_ip(request: &axum::extract::Request) -> IpAddr {
    let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return IpAddr::V4(Ipv4Addr::LOCALHOST);
    };
    let forwarded = request
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|value| value.to_str().ok());
    forwarded_ip(peer.ip(), forwarded)
}

struct ApiError(ServerError);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self.0.to_response()).unwrap_or_else(|_| {
            br#"{"code":"internal_error","message":"response serialization failed"}"#.to_vec()
        });
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(retry_after) = self.0.retry_after_seconds()
            && let Ok(value) = HeaderValue::from_str(&retry_after.to_string())
        {
            headers.insert(RETRY_AFTER, value);
        }
        (status, headers, body).into_response()
    }
}

impl From<ServerError> for ApiError {
    fn from(value: ServerError) -> Self {
        Self(value)
    }
}

pub fn router(core: ServerCore) -> Router {
    router_with_backend(Arc::new(MemoryBackend::new(core)))
}

pub fn router_with_backend(backend: Arc<dyn ServerBackend>) -> Router {
    let max_body_bytes = backend.max_body_bytes();
    let state = AppState {
        backend,
        rate_limiter: Arc::new(RateLimiter::default()),
    };
    router_with_state(state, max_body_bytes)
}

fn router_with_state(state: AppState, max_body_bytes: usize) -> Router {
    let auth_limit = || DefaultBodyLimit::max(AUTH_BODY_LIMIT);
    let setup_finish_limit = || DefaultBodyLimit::max(SETUP_FINISH_BODY_LIMIT);
    let body_limit = || DefaultBodyLimit::max(max_body_bytes);
    Router::new()
        .route("/v1/protocol/params", get(protocol_params))
        .route(
            "/v1/auth/opaque/register/start",
            post(register_start).layer(auth_limit()),
        )
        .route(
            "/v1/auth/opaque/register/finish",
            post(register_finish).layer(auth_limit()),
        )
        .route(
            "/v1/auth/opaque/login/start",
            post(login_start).layer(auth_limit()),
        )
        .route(
            "/v1/auth/opaque/login/finish",
            post(login_finish).layer(auth_limit()),
        )
        .route(
            "/v1/auth/reauth/start",
            post(reauth_start).layer(auth_limit()),
        )
        .route(
            "/v1/auth/reauth/finish",
            post(reauth_finish).layer(auth_limit()),
        )
        .route("/v1/auth/refresh", post(refresh).layer(auth_limit()))
        .route("/v1/auth/logout", post(logout).layer(auth_limit()))
        .route(
            "/v1/auth/opaque/credentials/{slot_type}/rotate/start",
            post(rotate_start).layer(auth_limit()),
        )
        .route(
            "/v1/auth/opaque/credentials/{slot_type}/rotate/finish",
            post(rotate_finish).layer(auth_limit()),
        )
        .route(
            "/v1/auth/opaque/credentials/{slot_type}/rotate/{rotation_id}",
            get(rotate_status).layer(auth_limit()),
        )
        .route("/v1/account", delete(delete_account).layer(auth_limit()))
        .route("/v1/devices", get(list_devices).layer(auth_limit()))
        .route(
            "/v1/devices/{session_id}",
            delete(delete_device).layer(auth_limit()),
        )
        .route("/v1/setup/{operation_id}", get(setup_status))
        .route(
            "/v1/setup/{operation_id}/finish",
            post(setup_finish).layer(setup_finish_limit()),
        )
        .route(
            "/v1/setup/{operation_id}/abort",
            post(setup_abort).layer(auth_limit()),
        )
        .route("/v1/vault", get(get_current_vault))
        .route("/v1/vault/{vault_id}", get(get_vault))
        .route("/v1/vault/{vault_id}/key-slots", get(get_key_slots))
        .route(
            "/v1/vault/{vault_id}/ws-ticket",
            post(ws_ticket).layer(auth_limit()),
        )
        .route("/v1/vault/{vault_id}/ws", get(ws_upgrade))
        .route(
            "/v1/vault/{vault_id}/records/snapshot",
            get(snapshot_records),
        )
        .route("/v1/vault/{vault_id}/records/delta", get(delta_records))
        .route(
            "/v1/vault/{vault_id}/records/{record_id}",
            get(get_record).put(put_record).layer(body_limit()),
        )
        .route(
            "/v1/vault/{vault_id}/batches",
            post(write_batch).layer(body_limit()),
        )
        .route(
            "/v1/vault/{vault_id}/migration/start",
            post(migration_start).layer(auth_limit()),
        )
        .route(
            "/v1/vault/{vault_id}/migration/{operation_id}",
            get(migration_status),
        )
        .route(
            "/v1/vault/{vault_id}/migration/{operation_id}/heartbeat",
            post(migration_heartbeat).layer(auth_limit()),
        )
        .route(
            "/v1/vault/{vault_id}/migration/{operation_id}/takeover",
            post(migration_takeover).layer(auth_limit()),
        )
        .route(
            "/v1/vault/{vault_id}/migration/{operation_id}/chunks/{sequence}",
            put(migration_upload_chunk).layer(body_limit()),
        )
        .route(
            "/v1/vault/{vault_id}/migration/{operation_id}/activate",
            post(migration_activate).layer(auth_limit()),
        )
        .route(
            "/v1/vault/{vault_id}/migration/{operation_id}/abort",
            post(migration_abort).layer(auth_limit()),
        )
        .method_not_allowed_fallback(method_not_allowed)
        .fallback(fallback)
        .layer(middleware::from_fn_with_state(state.clone(), access_log))
        .with_state(state)
}

fn path_may_use_access_token(path: &str) -> bool {
    !(path == "/v1/protocol/params"
        || path == "/v1/auth/refresh"
        || (path.starts_with("/v1/auth/opaque/")
            && !path.starts_with("/v1/auth/opaque/credentials/"))
        || path.starts_with("/v1/setup/")
        || is_vault_ws_path(path))
}

fn truncate_log_path(path: &str) -> String {
    if path.chars().count() <= MAX_LOGGED_PATH_CHARS {
        return path.to_owned();
    }
    let mut truncated: String = path.chars().take(MAX_LOGGED_PATH_CHARS).collect();
    truncated.push_str("...");
    truncated
}

async fn access_log(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let request_id = random_array::<8>()
        .map(|bytes| hex_bytes(&bytes))
        .unwrap_or_else(|_| "unknown".to_owned());
    let method = request.method().as_str().to_owned();
    let raw_path = request.uri().path().to_owned();
    let path = truncate_log_path(&raw_path);
    let access_token = if path_may_use_access_token(&raw_path) {
        bearer_token(request.headers()).map(str::to_owned)
    } else {
        None
    };
    let rate_result = rate_limit_class(&raw_path)
        .map_or(Ok(()), |class| state.rate_limiter.check(client_ip(&request), class));
    let percent_encoded = raw_path.contains('%');
    let started = Instant::now();
    let mut response = match rate_result {
        Err(retry_after_seconds) => ApiError(ServerError::RateLimited {
            retry_after_seconds,
        })
        .into_response(),
        Ok(()) if percent_encoded => ApiError(ServerError::InvalidInput(
            "percent-encoded path segments are not allowed".into(),
        ))
        .into_response(),
        Ok(()) => next.run(request).await,
    };
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if (response.status().is_client_error() || response.status().is_server_error())
        && !is_json_response(&response)
    {
        let status = response.status();
        response = match status {
            StatusCode::PAYLOAD_TOO_LARGE => ApiError(ServerError::PayloadTooLarge).into_response(),
            StatusCode::METHOD_NOT_ALLOWED => error_json_response(
                status,
                "method_not_allowed",
                "method not allowed",
            ),
            StatusCode::BAD_REQUEST => {
                error_json_response(status, "invalid_input", "invalid request")
            }
            _ => error_json_response(
                status,
                "http_error",
                status.canonical_reason().unwrap_or("request failed"),
            ),
        };
    }
    let status = response.status();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    let log_token = if percent_encoded
        || status == StatusCode::NOT_FOUND
        || status == StatusCode::METHOD_NOT_ALLOWED
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::PAYLOAD_TOO_LARGE
        || (status == StatusCode::BAD_REQUEST
            && raw_path.starts_with("/v1/auth/opaque/credentials/"))
    {
        None
    } else {
        access_token.as_deref()
    };
    state
        .backend
        .log_http_request(
            &request_id,
            &method,
            &path,
            status.as_u16(),
            latency_ms,
            log_token,
        )
        .await;
    response
}

async fn fallback() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(CONTENT_TYPE, "application/json")],
        br#"{"code":"not_found","message":"route not found"}"#.as_slice(),
    )
        .into_response()
}

async fn method_not_allowed() -> Response {
    error_json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "method not allowed",
    )
}

fn error_json_response(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::to_vec(&ErrorResponse::new(code, message))
        .unwrap_or_else(|_| br#"{"code":"internal_error","message":"error"}"#.to_vec());
    (status, [(CONTENT_TYPE, "application/json")], body).into_response()
}

fn json_response<T: Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => (StatusCode::OK, [(CONTENT_TYPE, "application/json")], body).into_response(),
        Err(_) => ApiError(ServerError::Io("response serialization failed".into())).into_response(),
    }
}

fn respond<T: Serialize>(result: Result<T, ServerError>) -> Response {
    match result {
        Ok(value) => json_response(&value),
        Err(err) => ApiError(err).into_response(),
    }
}

fn respond_raw(result: Result<StoredHttpResponse, ServerError>) -> Response {
    match result {
        Ok(reply) => {
            let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if status.is_client_error()
                && let Ok(error) = serde_json::from_slice::<ErrorResponse>(&reply.body)
                && let Some(retry_after) = error.retry_after_seconds
                && let Ok(value) = HeaderValue::from_str(&retry_after.to_string())
            {
                headers.insert(RETRY_AFTER, value);
            }
            (status, headers, reply.body).into_response()
        }
        Err(err) => ApiError(err).into_response(),
    }
}

fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ServerError> {
    serde_json::from_slice(body)
        .map_err(|_| ServerError::InvalidInput("invalid request json".into()))
}

fn parse_optional_json<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, ServerError> {
    if body.is_empty() {
        Ok(T::default())
    } else {
        parse_json(body)
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn valid_header_token(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f)
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = single_header(headers, AUTHORIZATION.as_str())?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || !valid_header_token(token) {
        return None;
    }
    Some(token)
}

fn require_bearer(headers: &HeaderMap) -> Result<String, ServerError> {
    bearer_token(headers)
        .map(str::to_owned)
        .ok_or(ServerError::InvalidAccessToken)
}

fn require_ws_ticket(headers: &HeaderMap) -> Result<&str, ServerError> {
    bearer_token(headers).ok_or(ServerError::InvalidWsTicket)
}

fn require_setup_token(headers: &HeaderMap) -> Result<String, ServerError> {
    bearer_token(headers)
        .map(str::to_owned)
        .ok_or(ServerError::InvalidCredentials)
}

fn require_maintenance_token(headers: &HeaderMap) -> Result<String, ServerError> {
    let value = single_header(headers, "x-maintenance-token")
        .filter(|value| valid_header_token(value))
        .ok_or(ServerError::InvalidMaintenanceToken)?;
    Ok(value.to_owned())
}

fn idempotency_key(headers: &HeaderMap) -> Result<&str, ServerError> {
    let value = single_header(headers, "idempotency-key")
        .ok_or_else(|| ServerError::InvalidInput("missing Idempotency-Key header".into()))?;
    if !valid_header_token(value) {
        return Err(ServerError::InvalidInput(
            "invalid Idempotency-Key header".into(),
        ));
    }
    Ok(value)
}

fn parse_id(value: &str) -> Result<[u8; 16], ServerError> {
    decode_id_hex(value)
        .map_err(|_| ServerError::InvalidInput("invalid identifier".into()))
}

fn parse_u64(value: &str, name: &str) -> Result<u64, ServerError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ServerError::InvalidInput(format!("invalid {name}")));
    }
    value
        .parse::<u64>()
        .map_err(|_| ServerError::InvalidInput(format!("invalid {name}")))
}

fn parse_optional_usize(
    params: &HashMap<String, String>,
    name: &str,
) -> Result<Option<usize>, ServerError> {
    let Some(value) = params.get(name) else {
        return Ok(None);
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ServerError::InvalidInput(format!("invalid {name}")));
    }
    let parsed = value
        .parse::<usize>()
        .map_err(|_| ServerError::InvalidInput(format!("invalid {name}")))?;
    if parsed == 0 {
        return Err(ServerError::InvalidInput(format!("invalid {name}")));
    }
    Ok(Some(parsed))
}

fn parse_query(query: Option<&str>) -> Result<HashMap<String, String>, ServerError> {
    let mut params = HashMap::new();
    let Some(query) = query else {
        return Ok(params);
    };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key.is_empty() || params.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(ServerError::InvalidInput("invalid query string".into()));
        }
    }
    Ok(params)
}

fn ensure_query_keys(params: &HashMap<String, String>, allowed: &[&str]) -> Result<(), ServerError> {
    if params.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(ServerError::InvalidInput("unknown query parameter".into()));
    }
    Ok(())
}

fn is_json_response(response: &Response) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"))
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

async fn protocol_params(State(state): State<AppState>) -> Response {
    respond(Ok(state.backend.public_protocol_params()))
}

async fn register_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request: RegisterStartRequest = parse_json(&body)?;
        let setup_token = if request.setup_id.is_some() {
            Some(require_setup_token(&headers)?)
        } else {
            if headers.contains_key(AUTHORIZATION) {
                return Err(ServerError::InvalidInput(
                    "setup token is only valid with setup_id".into(),
                ));
            }
            None
        };
        state.backend.register_start(
            &request.username,
            request.slot_type,
            request.setup_id.as_deref(),
            setup_token.as_deref(),
            &request.request,
        )
        .await
    }
    .await;
    respond(result)
}

async fn register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_setup_token(&headers)?;
        let request: RegisterFinishRequest = parse_json(&body)?;
        state.backend.register_finish(&request.setup_id, request.slot_type, &token, &request.upload)
        .await
    }
    .await;
    respond(result.map(|_| EmptyResponse {}))
}

async fn setup_status(
    State(state): State<AppState>,
    Path(operation_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_setup_token(&headers)?;
        state.backend.setup_status(&operation_id, &token)
        .await
    }
    .await;
    respond(result)
}

async fn setup_finish(
    State(state): State<AppState>,
    Path(operation_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_setup_token(&headers)?;
        let request: SetupFinishRequest = parse_json(&body)?;
        state.backend.setup_finish(&operation_id, &token, request)
        .await
    }
    .await;
    respond(result)
}

async fn setup_abort(
    State(state): State<AppState>,
    Path(operation_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_setup_token(&headers)?;
        state.backend.abort_setup(&operation_id, &token)
        .await
    }
    .await;
    respond(result.map(|_| EmptyResponse {}))
}

async fn login_start(State(state): State<AppState>, body: Bytes) -> Response {
    let result = async {
        let request: LoginStartRequest = parse_json(&body)?;
        state.backend.login_start(&request.username, request.slot_type, &request.request)
        .await
    }
    .await;
    respond(result)
}

async fn login_finish(State(state): State<AppState>, body: Bytes) -> Response {
    let result = async {
        let request: LoginFinishRequest = parse_json(&body)?;
        state.backend.login_finish_with_device(
            &request.login_id,
            &request.finalization,
            request.device_id.as_deref(),
            request.device_name.as_deref(),
        )
        .await
    }
    .await;
    respond(result)
}

async fn refresh(State(state): State<AppState>, body: Bytes) -> Response {
    let result = async {
        let request: RefreshRequest = parse_json(&body)?;
        state.backend.refresh(&request.refresh_token)
        .await
    }
    .await;
    respond(result)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        state.backend.logout(&token)
        .await
    }
    .await;
    respond(result.map(|_| EmptyResponse {}))
}

async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let request: DeleteAccountRequest = parse_json(&body)?;
        state.backend.delete_account(&token, &maintenance, request).await
    }
    .await;
    respond(result)
}

async fn reauth_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let request: ReauthStartRequest = parse_json(&body)?;
        state.backend.reauth_start(&token, request)
        .await
    }
    .await;
    respond(result)
}

async fn reauth_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let request: ReauthFinishRequest = parse_json(&body)?;
        state.backend.reauth_finish(&token, request)
        .await
    }
    .await;
    respond(result)
}

fn parse_path_slot_type(value: &str) -> Result<SlotType, ServerError> {
    match value {
        "master" => Ok(SlotType::Master),
        "recovery" => Ok(SlotType::Recovery),
        _ => Err(ServerError::InvalidInput("invalid slot type".into())),
    }
}

async fn rotate_start(
    State(state): State<AppState>,
    Path(slot_type): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let slot_type = parse_path_slot_type(&slot_type)?;
        let request: RotateStartRequest = parse_json(&body)?;
        state
            .backend
            .rotate_start(&token, &maintenance, slot_type, &request.request)
            .await
    }
    .await;
    respond(result)
}

async fn rotate_finish(
    State(state): State<AppState>,
    Path(slot_type): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let slot_type = parse_path_slot_type(&slot_type)?;
        let request: RotateFinishRequest = parse_json(&body)?;
        state
            .backend
            .rotate_finish(&token, &maintenance, slot_type, request)
            .await
    }
    .await;
    respond(result)
}

async fn rotate_status(
    State(state): State<AppState>,
    Path((slot_type, rotation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let slot_type = parse_path_slot_type(&slot_type)?;
        let rotation_id = parse_id(&rotation_id)?;
        state
            .backend
            .rotate_status(&token, slot_type, rotation_id)
            .await
    }
    .await;
    respond(result)
}

async fn list_devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        state.backend.list_devices(&token).await
    }
    .await;
    respond(result)
}

async fn delete_device(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let session_id = parse_id(&session_id)?;
        state.backend.delete_device(&token, session_id).await
    }
    .await;
    respond(result.map(|_| EmptyResponse {}))
}

async fn get_current_vault(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        state.backend.get_current_vault(&token)
        .await
    }
    .await;
    respond(result)
}

async fn get_vault(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        state.backend.get_vault(&token, vault_id)
        .await
    }
    .await;
    respond(result)
}

async fn get_key_slots(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        state.backend.get_key_slots(&token, vault_id)
        .await
    }
    .await;
    respond(result)
}

async fn get_record(
    State(state): State<AppState>,
    Path((vault_id, record_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let record_id = parse_id(&record_id)?;
        state.backend.get_record(&token, vault_id, record_id)
        .await
    }
    .await;
    respond(result)
}

async fn put_record(
    State(state): State<AppState>,
    Path((vault_id, record_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let record_id = parse_id(&record_id)?;
        let idempotency_key = idempotency_key(&headers)?;
        state.backend.put_record(&token, vault_id, record_id, idempotency_key, &body)
        .await
    }
    .await;
    respond_raw(result)
}

async fn write_batch(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let idempotency_key = idempotency_key(&headers)?;
        state.backend.write_batch(&token, vault_id, idempotency_key, &body)
        .await
    }
    .await;
    respond_raw(result)
}

async fn snapshot_records(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let params = parse_query(query.as_deref())?;
        ensure_query_keys(
            &params,
            &["snapshot_revision", "after_record_id", "limit"],
        )?;
        let snapshot_revision = params
            .get("snapshot_revision")
            .ok_or_else(|| ServerError::InvalidInput("missing snapshot_revision".into()))
            .and_then(|value| parse_u64(value, "snapshot_revision"))?;
        let after_record_id = params
            .get("after_record_id")
            .map(|value| parse_id(value))
            .transpose()?;
        let limit = parse_optional_usize(&params, "limit")?;
        state.backend.snapshot(&token, vault_id, snapshot_revision, after_record_id, limit)
        .await
    }
    .await;
    respond(result)
}

async fn delta_records(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let params = parse_query(query.as_deref())?;
        ensure_query_keys(&params, &["since", "limit"])?;
        let since = params
            .get("since")
            .ok_or_else(|| ServerError::InvalidInput("missing since".into()))
            .and_then(|value| parse_u64(value, "since"))?;
        let limit = parse_optional_usize(&params, "limit")?;
        state.backend.delta(&token, vault_id, since, limit)
        .await
    }
    .await;
    respond(result)
}

async fn migration_start(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let request: MigrationStartRequest = parse_optional_json(&body)?;
        state.backend.migration_start(&token, &maintenance, vault_id, request)
        .await
    }
    .await;
    respond(result)
}

async fn migration_status(
    State(state): State<AppState>,
    Path((vault_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let operation_id = parse_id(&operation_id)?;
        state.backend.migration_status(&token, &maintenance, vault_id, operation_id)
        .await
    }
    .await;
    respond(result)
}

async fn migration_heartbeat(
    State(state): State<AppState>,
    Path((vault_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let operation_id = parse_id(&operation_id)?;
        state.backend.migration_heartbeat(&token, &maintenance, vault_id, operation_id)
        .await
    }
    .await;
    respond(result)
}

async fn migration_takeover(
    State(state): State<AppState>,
    Path((vault_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let operation_id = parse_id(&operation_id)?;
        state.backend.migration_takeover(&token, &maintenance, vault_id, operation_id)
        .await
    }
    .await;
    respond(result)
}

async fn migration_upload_chunk(
    State(state): State<AppState>,
    Path((vault_id, operation_id, sequence)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let operation_id = parse_id(&operation_id)?;
        let sequence = parse_u64(&sequence, "sequence")?;
        state.backend.migration_upload_chunk(
            &token,
            &maintenance,
            vault_id,
            operation_id,
            sequence,
            &body,
        )
        .await
    }
    .await;
    respond(result)
}

async fn migration_activate(
    State(state): State<AppState>,
    Path((vault_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let operation_id = parse_id(&operation_id)?;
        state.backend.migration_activate(&token, &maintenance, vault_id, operation_id)
        .await
    }
    .await;
    respond(result)
}

async fn migration_abort(
    State(state): State<AppState>,
    Path((vault_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let token = require_bearer(&headers)?;
        let maintenance = require_maintenance_token(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let operation_id = parse_id(&operation_id)?;
        state.backend.migration_abort(&token, &maintenance, vault_id, operation_id)
        .await
    }
    .await;
    respond(result)
}

async fn ws_ticket(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        if query.is_some() {
            return Err(ServerError::InvalidInput(
                "query parameters are not supported on the WebSocket ticket endpoint".into(),
            ));
        }
        let token = require_bearer(&headers)?;
        let vault_id = parse_id(&vault_id)?;
        let _request: WsTicketRequest = parse_optional_json(&body)?;
        state.backend.issue_ws_ticket(&token, vault_id).await
    }
    .await;
    respond(result)
}

async fn ws_upgrade(
    State(state): State<AppState>,
    Path(vault_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let result: Result<Response, ServerError> = async {
        let vault_id = parse_id(&vault_id)?;
        if query.is_some() {
            return Err(ServerError::InvalidInput(
                "query parameters are not supported on the WebSocket endpoint".into(),
            ));
        }
        let ticket = require_ws_ticket(&headers)?;
        let ws = ws
            .map_err(|_| ServerError::InvalidInput("invalid WebSocket upgrade request".into()))?
            .max_message_size(WS_MAX_MESSAGE_BYTES)
            .max_frame_size(WS_MAX_FRAME_BYTES);
        let context = state.backend.consume_ws_ticket(ticket, vault_id).await?;
        let subscription = state.backend.notification_hub().subscribe(
            context.account_id,
            context.vault_id,
            context.session_id,
        )?;
        Ok(ws.on_upgrade(move |socket| handle_socket(socket, subscription)))
    }
    .await;
    match result {
        Ok(response) => response,
        Err(err) => ApiError(err).into_response(),
    }
}

async fn handle_socket(socket: WebSocket, mut subscription: WsSubscription) {
    let (mut sender, mut receiver) = socket.split();
    let write_timeout = Duration::from_secs(WS_WRITE_TIMEOUT_SECONDS);
    let mut ping_timer = tokio::time::interval(Duration::from_secs(WS_PING_INTERVAL_SECONDS));
    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ping_timer.tick().await;
    let mut last_seen = tokio::time::Instant::now();
    let mut close_reason: Option<(u16, &'static str)> = None;
    loop {
        tokio::select! {
            notification = subscription.recv() => {
                match notification {
                    Ok(message) => {
                        let Ok(text) = serde_json::to_string(&message) else {
                            break;
                        };
                        let send = sender.send(Message::Text(text.into()));
                        if !matches!(tokio::time::timeout(write_timeout, send).await, Ok(Ok(()))) {
                            close_reason = Some((close_code::AGAIN, "write timed out"));
                            break;
                        }
                    }
                    Err(WsRecvError::Lagged) => {
                        close_reason = Some((close_code::AGAIN, "slow consumer"));
                        break;
                    }
                    Err(WsRecvError::Closed) => break,
                    Err(WsRecvError::ClosedWith(reason)) => {
                        close_reason = Some((reason.close_code(), reason.code()));
                        break;
                    }
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(message)) => match classify_inbound_ws_message(&message) {
                        InboundWsAction::Close => break,
                        InboundWsAction::RefreshActivity => {
                            last_seen = tokio::time::Instant::now();
                        }
                        InboundWsAction::Ignore => {
                            // The underlying WebSocket implementation queues
                            // the reply Pong automatically; Ping is not
                            // client activity for idle-timeout purposes.
                        }
                        InboundWsAction::RejectUnexpectedData => {
                            close_reason = Some((
                                close_code::POLICY,
                                WS_CLOSE_REASON_UNEXPECTED_DATA_FRAME,
                            ));
                            break;
                        }
                    },
                    Some(Err(_)) | None => break,
                }
            }
            _ = ping_timer.tick() => {
                if last_seen.elapsed() >= Duration::from_secs(WS_IDLE_TIMEOUT_SECONDS) {
                    break;
                }
                let ping = sender.send(Message::Ping(Bytes::new()));
                if !matches!(tokio::time::timeout(write_timeout, ping).await, Ok(Ok(()))) {
                    break;
                }
            }
        }
    }
    drop(subscription);
    if let Some((code, reason)) = close_reason {
        let frame = Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }));
        let _ = tokio::time::timeout(write_timeout, sender.send(frame)).await;
    }
    let _ = tokio::time::timeout(write_timeout, sender.close()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_ip_groups_ipv6_by_64_prefix() {
        let first: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("ip");
        let second: IpAddr = "2001:db8:1:2:bbbb::2".parse().expect("ip");
        let other: IpAddr = "2001:db8:1:3::1".parse().expect("ip");
        assert_eq!(rate_limit_ip(first), rate_limit_ip(second));
        assert_ne!(rate_limit_ip(first), rate_limit_ip(other));
    }

    #[test]
    fn forwarded_ip_uses_rightmost_entry_from_loopback_only() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let forwarded = forwarded_ip(loopback, Some("198.51.100.7, 203.0.113.9"));
        assert_eq!(forwarded, "203.0.113.9".parse::<IpAddr>().expect("ip"));
        let mapped_loopback = "::ffff:127.0.0.1".parse::<IpAddr>().expect("ip");
        assert_eq!(
            forwarded_ip(mapped_loopback, Some("203.0.113.9")),
            "203.0.113.9".parse::<IpAddr>().expect("ip")
        );
        let public_peer = "198.51.100.1".parse::<IpAddr>().expect("ip");
        assert_eq!(
            forwarded_ip(public_peer, Some("203.0.113.9")),
            public_peer
        );
    }

    #[test]
    fn ipv4_mapped_addresses_are_not_collapsed() {
        let plain: IpAddr = "203.0.113.9".parse().expect("ip");
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().expect("ip");
        let other_mapped: IpAddr = "::ffff:203.0.113.10".parse().expect("ip");
        assert_eq!(rate_limit_ip(plain), rate_limit_ip(mapped));
        assert_ne!(rate_limit_ip(mapped), rate_limit_ip(other_mapped));
    }

    #[test]
    fn rate_limiter_bucket_map_is_hard_bounded() {
        let limiter = RateLimiter::default();
        for index in 0..(MAX_RATE_LIMIT_BUCKETS + 128) {
            let ip = IpAddr::V4(Ipv4Addr::from(1 + index as u32));
            let _ = limiter.check(ip, "auth");
        }
        let buckets = limiter
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(buckets.len() <= MAX_RATE_LIMIT_BUCKETS);
    }

    #[test]
    fn strict_headers_and_query_numbers() {
        let mut headers = HeaderMap::new();
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer def"));
        assert_eq!(bearer_token(&headers), None);
        assert!(matches!(
            require_ws_ticket(&headers),
            Err(ServerError::InvalidWsTicket)
        ));
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer abc\t"));
        assert_eq!(bearer_token(&headers), None);
        assert!(matches!(
            require_ws_ticket(&headers),
            Err(ServerError::InvalidWsTicket)
        ));
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
        assert_eq!(bearer_token(&headers), Some("abc"));
        assert_eq!(require_ws_ticket(&headers), Ok("abc"));
        assert!(parse_u64("+1", "value").is_err());
        assert!(parse_u64("1", "value").is_ok());
        let mut params = HashMap::new();
        params.insert("limit".to_owned(), "0".to_owned());
        assert!(parse_optional_usize(&params, "limit").is_err());
        params.insert("limit".to_owned(), "+1".to_owned());
        assert!(parse_optional_usize(&params, "limit").is_err());
        let mut headers = HeaderMap::new();
        headers.insert("x-maintenance-token", HeaderValue::from_static("abc\t"));
        assert!(require_maintenance_token(&headers).is_err());
        headers.insert("x-maintenance-token", HeaderValue::from_static("abc"));
        assert!(require_maintenance_token(&headers).is_ok());
        headers.insert("idempotency-key", HeaderValue::from_static("abc def"));
        assert!(matches!(
            idempotency_key(&headers),
            Err(ServerError::InvalidInput(message)) if message.contains("invalid Idempotency-Key")
        ));
    }

    #[test]
    fn ws_rate_limit_classes_and_access_log_rules() {
        let vault = "00112233445566778899aabbccddeeff";
        let ws_ticket = format!("/v1/vault/{vault}/ws-ticket");
        let ws = format!("/v1/vault/{vault}/ws");
        assert_eq!(rate_limit_class(&ws_ticket), Some("ws_ticket"));
        assert_eq!(rate_limit_class(&ws), Some("ws"));
        assert_eq!(
            rate_limit_class(&format!("/v1/vault/{vault}/key-slots")),
            None
        );
        assert_eq!(rate_limit_class("/v1/vault"), None);
        assert!(!path_may_use_access_token(&ws));
        assert!(path_may_use_access_token(&ws_ticket));
        assert!(path_may_use_access_token(&format!("/v1/vault/{vault}")));

        // Strict path recognition rejects extra segments, malformed ids and
        // uppercase hex so unrelated paths do not get ws buckets or skip
        // session lookup.
        for invalid in [
            "/v1/vault/a/b/ws".to_owned(),
            format!("/v1/vault/{vault}/ws/extra"),
            format!("/v1/vault/{vault}/ws-ticket/extra"),
            format!("/v1/vault/{}/ws", &vault[..31]),
            format!("/v1/vault/{vault}0/ws"),
            format!("/v1/vault/{}/ws", vault.to_ascii_uppercase()),
            format!("/v1/vault/{}/ws-ticket", vault.to_ascii_uppercase()),
            format!("/v1/vault/{vault}/ws-other"),
            format!("/v1/vault/{vault}/extra/ws"),
            format!("/v1/vault/{vault}"),
        ] {
            assert_eq!(rate_limit_class(&invalid), None, "unexpected bucket: {invalid}");
            assert!(
                path_may_use_access_token(&invalid),
                "unexpected access-token skip: {invalid}"
            );
        }
        let invalid_id = "zz112233445566778899aabbccddeeff";
        assert_eq!(rate_limit_class(&format!("/v1/vault/{invalid_id}/ws")), None);
        assert_eq!(
            rate_limit_class(&format!("/v1/vault/{invalid_id}/ws-ticket")),
            None
        );
    }

    #[test]
    fn ws_inbound_messages_only_pong_refreshes_idle_activity() {
        assert_eq!(
            classify_inbound_ws_message(&Message::Pong(Bytes::new())),
            InboundWsAction::RefreshActivity
        );
        assert_eq!(
            classify_inbound_ws_message(&Message::Ping(Bytes::new())),
            InboundWsAction::Ignore
        );
        assert_eq!(
            classify_inbound_ws_message(&Message::Close(None)),
            InboundWsAction::Close
        );
        assert_eq!(
            classify_inbound_ws_message(&Message::Text("hello".into())),
            InboundWsAction::RejectUnexpectedData
        );
        assert_eq!(
            classify_inbound_ws_message(&Message::Binary(Bytes::new())),
            InboundWsAction::RejectUnexpectedData
        );
    }
}
