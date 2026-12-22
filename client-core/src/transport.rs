//! HTTP transport for the remote client: enforced HTTPS, loopback test
//! exception, bounded streaming response reads, stable error mapping and a
//! retry engine limited to safe idempotent operations.

use std::fmt;
use std::time::Duration;

use pnb_protocol::ID_LEN;
use pnb_protocol::api::{MAX_PAGE_BODY_BYTES, encode_id_hex, parse_idempotency_key};
use rand::TryRng as _;
use rand::rngs::SysRng;
use reqwest::Url;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue,
};
pub use reqwest::Method;
use reqwest::redirect;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::error::{
    ApiError, ClientError, TransportError, TransportStage,
};
use crate::ws::{self, WsClient};

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Covers the server's 16 MiB page limit plus one MiB of JSON framing margin.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = MAX_PAGE_BODY_BYTES + 1024 * 1024;
pub const DEFAULT_RETRY_MAX_ATTEMPTS: u32 = 3;
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(250);
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(4);
pub const DEFAULT_RETRY_MAX_RETRY_AFTER: Duration = Duration::from_secs(4);
pub const DEFAULT_RETRY_MAX_TOTAL_DELAY: Duration = Duration::from_secs(10);

const MAX_PATH_BYTES: usize = 4096;
const X_MAINTENANCE_TOKEN: HeaderName = HeaderName::from_static("x-maintenance-token");
const IDEMPOTENCY_KEY: HeaderName = HeaderName::from_static("idempotency-key");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndpointScheme {
    Https,
    LoopbackHttp,
}

/// A validated API base URL. HTTPS is mandatory except for explicitly allowed
/// loopback HTTP used by local tests/development.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEndpoint {
    scheme: EndpointScheme,
    origin: String,
}

impl RemoteEndpoint {
    /// Parses `base_url`. Only `https://host[:port]` is accepted by default.
    /// `http://` is accepted only when `allow_loopback_http` is true and the
    /// host is exactly `127.0.0.1`, `[::1]` or `localhost`.
    pub fn parse(base_url: &str, allow_loopback_http: bool) -> Result<Self, ClientError> {
        if base_url.is_empty()
            || base_url
                .bytes()
                .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'\\')
        {
            return Err(ClientError::InvalidEndpoint(
                "URL is empty or contains whitespace, control characters or backslashes",
            ));
        }
        if base_url.contains('?') || base_url.contains('#') {
            return Err(ClientError::InvalidEndpoint(
                "query strings and fragments are not allowed",
            ));
        }
        let (raw_scheme, after_scheme) = base_url
            .split_once("://")
            .ok_or(ClientError::InvalidEndpoint("URL must include scheme://"))?;
        if !raw_scheme.eq_ignore_ascii_case("https") && !raw_scheme.eq_ignore_ascii_case("http") {
            return Err(ClientError::InvalidEndpoint(
                "only https:// URLs are supported",
            ));
        }
        if after_scheme.is_empty() {
            return Err(ClientError::InvalidEndpoint("missing host"));
        }
        let (authority_raw, path_raw) = match after_scheme.find('/') {
            Some(index) => (&after_scheme[..index], &after_scheme[index..]),
            None => (after_scheme, ""),
        };
        if authority_raw.is_empty() {
            return Err(ClientError::InvalidEndpoint("missing host"));
        }
        if authority_raw.contains('@') {
            return Err(ClientError::InvalidEndpoint("userinfo is not allowed"));
        }
        if !path_raw.is_empty() && path_raw != "/" {
            return Err(ClientError::InvalidEndpoint(
                "base path must be empty or /",
            ));
        }

        let url = Url::parse(base_url)
            .map_err(|_| ClientError::InvalidEndpoint("malformed URL"))?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err(ClientError::InvalidEndpoint("unsupported URL components"));
        }
        if url.port() == Some(0) {
            return Err(ClientError::InvalidEndpoint("port zero is not allowed"));
        }
        let host = url
            .host_str()
            .ok_or(ClientError::InvalidEndpoint("missing host"))?;
        let scheme = match url.scheme() {
            "https" => EndpointScheme::Https,
            "http" => {
                if !allow_loopback_http {
                    return Err(ClientError::InsecureEndpoint);
                }
                let is_loopback = host.eq_ignore_ascii_case("localhost")
                    || host == "127.0.0.1"
                    || host == "[::1]";
                if !is_loopback {
                    return Err(ClientError::InsecureEndpoint);
                }
                EndpointScheme::LoopbackHttp
            }
            _ => return Err(ClientError::InvalidEndpoint("unsupported scheme")),
        };
        let origin = url.origin().ascii_serialization();
        Ok(Self { scheme, origin })
    }

    #[must_use]
    pub fn is_https(&self) -> bool {
        self.scheme == EndpointScheme::Https
    }

    #[must_use]
    pub fn is_loopback_http(&self) -> bool {
        self.scheme == EndpointScheme::LoopbackHttp
    }

    /// Normalized origin such as `https://example.com:8443` (no trailing slash).
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    fn ws_origin(&self) -> String {
        match self.scheme {
            EndpointScheme::Https => self
                .origin
                .strip_prefix("https://")
                .map_or_else(|| self.origin.clone(), |rest| format!("wss://{rest}")),
            EndpointScheme::LoopbackHttp => self
                .origin
                .strip_prefix("http://")
                .map_or_else(|| self.origin.clone(), |rest| format!("ws://{rest}")),
        }
    }

    /// Full WebSocket URL with no query string. The one-time ticket is never
    /// placed in the URL.
    #[must_use]
    pub fn ws_url(&self, vault_id: &[u8; ID_LEN]) -> String {
        format!(
            "{}/v1/vault/{}/ws",
            self.ws_origin(),
            encode_id_hex(vault_id)
        )
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.origin, path)
    }
}

/// Automatic retry policy for a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RetryMode {
    /// Retry nothing (used for stateful authentication/setup/rotation flows).
    Never,
    /// Retry only safe idempotent methods (`GET`).
    #[default]
    SafeOnly,
    /// Retry any method; the caller guarantees the exact same serialized body
    /// bytes and `Idempotency-Key` are replayed.
    Idempotent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryConfig {
    /// Total attempts including the initial request. Must be at least 1.
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// Largest server-requested `Retry-After` wait that may be slept
    /// automatically. Longer values return the `ApiError` immediately.
    pub max_retry_after: Duration,
    /// Total automatic sleep budget across one call.
    pub max_total_delay: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_RETRY_MAX_ATTEMPTS,
            base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_delay: DEFAULT_RETRY_MAX_DELAY,
            max_retry_after: DEFAULT_RETRY_MAX_RETRY_AFTER,
            max_total_delay: DEFAULT_RETRY_MAX_TOTAL_DELAY,
        }
    }
}

impl RetryConfig {
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.max_attempts == 0 {
            return Err(ClientError::InvalidConfig(
                "retry max_attempts must be at least 1",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub ws_handshake_timeout: Duration,
    pub max_response_bytes: usize,
    pub retry: RetryConfig,
    /// Production default is false. Only loopback HTTP (`127.0.0.1`, `::1`,
    /// `localhost`) may opt in for local tests/development.
    pub allow_loopback_http: bool,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            ws_handshake_timeout: DEFAULT_WS_HANDSHAKE_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            retry: RetryConfig::default(),
            allow_loopback_http: false,
        }
    }
}

impl TransportConfig {
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.connect_timeout.is_zero() {
            return Err(ClientError::InvalidConfig(
                "connect_timeout must be positive",
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(ClientError::InvalidConfig(
                "request_timeout must be positive",
            ));
        }
        if self.ws_handshake_timeout.is_zero() {
            return Err(ClientError::InvalidConfig(
                "ws_handshake_timeout must be positive",
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(ClientError::InvalidConfig(
                "max_response_bytes must be positive",
            ));
        }
        self.retry.validate()
    }
}

/// Per-request headers and retry mode. Token fields are redacted from Debug.
#[derive(Clone, Copy)]
pub struct RequestOptions<'a> {
    pub bearer_token: Option<&'a str>,
    pub maintenance_token: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    pub retry: RetryMode,
}

impl<'a> RequestOptions<'a> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bearer_token: None,
            maintenance_token: None,
            idempotency_key: None,
            retry: RetryMode::SafeOnly,
        }
    }

    #[must_use]
    pub fn bearer(mut self, token: &'a str) -> Self {
        self.bearer_token = Some(token);
        self
    }

    #[must_use]
    pub fn maintenance(mut self, token: &'a str) -> Self {
        self.maintenance_token = Some(token);
        self
    }

    #[must_use]
    pub fn idempotency_key(mut self, key: &'a str) -> Self {
        self.idempotency_key = Some(key);
        self
    }

    #[must_use]
    pub fn retry_mode(mut self, mode: RetryMode) -> Self {
        self.retry = mode;
        self
    }
}

impl Default for RequestOptions<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RequestOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestOptions")
            .field(
                "bearer_token",
                &self.bearer_token.map(|_| "<redacted>"),
            )
            .field(
                "maintenance_token",
                &self.maintenance_token.map(|_| "<redacted>"),
            )
            .field(
                "idempotency_key",
                &self.idempotency_key.map(|_| "<redacted>"),
            )
            .field("retry", &self.retry)
            .finish()
    }
}

/// Fixed typed query string for the record snapshot/delta endpoints.
///
/// This is crate-private on purpose: there is no public arbitrary query or
/// raw-URL API. Parameter names are fixed and order is deterministic; values
/// are typed (`u64` decimal, 32-character lowercase hex ID, positive `limit`).
/// Query strings never contain tokens or secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataQuery {
    Snapshot {
        snapshot_revision: u64,
        after_record_id: Option<[u8; ID_LEN]>,
        limit: u32,
    },
    Delta {
        since: u64,
        limit: u32,
    },
}

impl DataQuery {
    pub(crate) fn encode(&self) -> Result<String, ClientError> {
        match self {
            Self::Snapshot {
                snapshot_revision,
                after_record_id,
                limit,
            } => {
                if *limit == 0 {
                    return Err(ClientError::InvalidInput(
                        "limit must be a positive integer",
                    ));
                }
                let mut encoded = format!("snapshot_revision={snapshot_revision}");
                if let Some(after_record_id) = after_record_id {
                    encoded.push_str("&after_record_id=");
                    encoded.push_str(&encode_id_hex(after_record_id));
                }
                encoded.push_str("&limit=");
                encoded.push_str(&limit.to_string());
                Ok(encoded)
            }
            Self::Delta { since, limit } => {
                if *limit == 0 {
                    return Err(ClientError::InvalidInput(
                        "limit must be a positive integer",
                    ));
                }
                Ok(format!("since={since}&limit={limit}"))
            }
        }
    }
}

/// HTTP client used by [`crate::api::RemoteClient`].
#[derive(Clone)]
pub struct HttpTransport {
    endpoint: RemoteEndpoint,
    client: reqwest::Client,
    config: TransportConfig,
}

impl HttpTransport {
    pub fn new(endpoint: RemoteEndpoint, config: TransportConfig) -> Result<Self, ClientError> {
        config.validate()?;
        let client = reqwest::Client::builder()
            .redirect(redirect::Policy::none())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .no_proxy()
            .build()
            .map_err(|_| ClientError::InvalidConfig("failed to build HTTP client"))?;
        Ok(Self {
            endpoint,
            client,
            config,
        })
    }

    /// Parses the base URL with `config.allow_loopback_http` and builds a
    /// transport.
    pub fn from_url(base_url: &str, config: TransportConfig) -> Result<Self, ClientError> {
        config.validate()?;
        let endpoint = RemoteEndpoint::parse(base_url, config.allow_loopback_http)?;
        Self::new(endpoint, config)
    }

    #[must_use]
    pub fn endpoint(&self) -> &RemoteEndpoint {
        &self.endpoint
    }

    #[must_use]
    pub fn config(&self) -> &TransportConfig {
        &self.config
    }

    /// Sends a JSON request and decodes a JSON response, retrying according to
    /// `options.retry` and the configured [`RetryConfig`]. The request JSON is
    /// serialized once and reused byte-for-byte on every attempt.
    pub async fn send_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions<'_>,
        body: &B,
    ) -> Result<R, ClientError> {
        self.send_json_internal(method, path, options, Some(body), false)
            .await
    }

    /// Same as [`Self::send_json`] but performs exactly one attempt.
    pub async fn send_json_once<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions<'_>,
        body: &B,
    ) -> Result<R, ClientError> {
        self.send_json_internal(method, path, options, Some(body), true)
            .await
    }

    /// Sends a request without a request body and decodes a JSON response,
    /// retrying according to `options.retry`.
    pub async fn send_no_body<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions<'_>,
    ) -> Result<R, ClientError> {
        self.send_json_internal::<(), R>(method, path, options, None, false)
            .await
    }

    /// Same as [`Self::send_no_body`] but performs exactly one attempt.
    pub async fn send_no_body_once<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions<'_>,
    ) -> Result<R, ClientError> {
        self.send_json_internal::<(), R>(method, path, options, None, true)
            .await
    }

    /// Crate-internal entry for write requests whose JSON bytes were already
    /// validated and serialized exactly once into a zeroizing buffer. The
    /// exact bytes (and the caller-supplied `Idempotency-Key`) are replayed on
    /// every automatic retry; this method never validates or logs the body.
    pub(crate) async fn send_encoded_json<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions<'_>,
        encoded_body: &[u8],
    ) -> Result<R, ClientError> {
        validate_path(path)?;
        self.send_serialized_internal(method, path, options, Some(encoded_body), false)
            .await
    }

    /// Crate-internal safe GET with a fixed typed query. The path is still
    /// validated by [`validate_path`]; only [`DataQuery`] can append a query
    /// string (never arbitrary parameters or secrets).
    pub(crate) async fn send_get_data<R: DeserializeOwned>(
        &self,
        path: &str,
        query: &DataQuery,
        options: RequestOptions<'_>,
    ) -> Result<R, ClientError> {
        validate_path(path)?;
        let encoded_query = query.encode()?;
        let target = format!("{path}?{encoded_query}");
        self.send_serialized_internal(Method::GET, &target, options, None, false)
            .await
    }

    /// Opens the authenticated WebSocket for `vault_id`.
    pub async fn connect_ws(
        &self,
        vault_id: [u8; ID_LEN],
        ticket: &str,
    ) -> Result<WsClient, ClientError> {
        ws::connect_ws(&self.endpoint, &self.config, vault_id, ticket).await
    }

    async fn send_json_internal<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions<'_>,
        body: Option<&B>,
        force_once: bool,
    ) -> Result<R, ClientError> {
        validate_path(path)?;
        let serialized: Option<Zeroizing<Vec<u8>>> = match body {
            Some(value) => {
                let mut buffer = Zeroizing::new(Vec::new());
                serde_json::to_writer(&mut *buffer, value)
                    .map_err(|_| ClientError::InvalidInput("failed to serialize JSON request"))?;
                Some(buffer)
            }
            None => None,
        };
        let body_bytes = serialized.as_deref().map(Vec::as_slice);
        self.send_serialized_internal(method, path, options, body_bytes, force_once)
            .await
    }

    async fn send_serialized_internal<R: DeserializeOwned>(
        &self,
        method: Method,
        target: &str,
        options: RequestOptions<'_>,
        body: Option<&[u8]>,
        force_once: bool,
    ) -> Result<R, ClientError> {
        let headers = build_headers(&options, body.is_some())?;

        let can_retry = !force_once
            && match options.retry {
                RetryMode::Never => false,
                RetryMode::SafeOnly => method == Method::GET,
                RetryMode::Idempotent => true,
            };
        let max_attempts = if can_retry {
            self.config.retry.max_attempts
        } else {
            1
        };

        let mut failed_attempts: u32 = 0;
        let mut total_waited = Duration::ZERO;
        loop {
            match self
                .execute_once(&method, target, &headers, body)
                .await
            {
                Ok(response_body) => return parse_success::<R>(&response_body),
                Err(error) => {
                    failed_attempts += 1;
                    if !can_retry
                        || !error.is_retryable()
                        || failed_attempts >= max_attempts
                    {
                        return Err(error);
                    }
                    let backoff = retry_backoff(&self.config.retry, failed_attempts - 1);
                    let retry_after = error.retry_after();
                    if let Some(requested) = retry_after
                        && requested > self.config.retry.max_retry_after
                    {
                        return Err(error);
                    }
                    let wait = retry_after.map_or(backoff, |requested| requested.max(backoff));
                    let Some(next_total) = total_waited.checked_add(wait) else {
                        return Err(error);
                    };
                    if next_total > self.config.retry.max_total_delay {
                        return Err(error);
                    }
                    total_waited = next_total;
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
            }
        }
    }

    async fn execute_once(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        let url = self.endpoint.url(path);
        let attempt = async {
            let mut builder = self
                .client
                .request(method.clone(), &url)
                .headers(headers.clone());
            if let Some(bytes) = body {
                // The serialized JSON buffer is Zeroizing, but reqwest takes an
                // owned body copy and the HTTP/TLS stack may copy it again;
                // those library-owned copies are outside this crate's zeroize
                // guarantee (design boundary documented in §12.2).
                builder = builder.body(bytes.to_vec());
            }
            let response = builder
                .send()
                .await
                .map_err(|err| ClientError::Transport(TransportError::from_reqwest(err, TransportStage::Request)))?;
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                return Err(ClientError::RedirectBlocked { status });
            }
            let response_headers = response.headers().clone();
            let response_body =
                read_body_limited(response, self.config.max_response_bytes).await?;
            if (200..300).contains(&status) {
                return Ok(response_body);
            }
            Err(ClientError::Api(Box::new(ApiError::from_http_response(
                status,
                &response_headers,
                &response_body,
            ))))
        };

        match tokio::time::timeout(self.config.request_timeout, attempt).await {
            Ok(result) => result,
            Err(_) => Err(ClientError::Transport(TransportError::timeout())),
        }
    }
}

impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport")
            .field("endpoint", &self.endpoint)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

pub(crate) fn validate_header_token(value: &str) -> Result<(), ClientError> {
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| byte <= 0x20 || byte >= 0x7f)
    {
        return Err(ClientError::InvalidHeader(
            "token must be non-empty visible ASCII without whitespace or control characters",
        ));
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), ClientError> {
    if !path.starts_with('/')
        || path.len() > MAX_PATH_BYTES
        || path.bytes().any(|byte| {
            byte <= 0x20
                || byte >= 0x7f
                || byte == b'#'
                || byte == b'?'
                || byte == b'\\'
        })
    {
        return Err(ClientError::InvalidInput("invalid request path"));
    }
    if path.contains("://") || path.contains("..") {
        return Err(ClientError::InvalidInput("invalid request path"));
    }
    Ok(())
}

fn insert_single_header(
    headers: &mut HeaderMap,
    name: HeaderName,
    value: &str,
) -> Result<(), ClientError> {
    if headers.contains_key(name.as_str()) {
        return Err(ClientError::InvalidHeader(
            "duplicate request header is not allowed",
        ));
    }
    let value = HeaderValue::from_str(value)
        .map_err(|_| ClientError::InvalidHeader("invalid request header value"))?;
    headers.insert(name, value);
    Ok(())
}

fn insert_bearer_header(headers: &mut HeaderMap, token: &str) -> Result<(), ClientError> {
    validate_header_token(token)?;
    if headers.contains_key(AUTHORIZATION.as_str()) {
        return Err(ClientError::InvalidHeader(
            "duplicate Authorization header is not allowed",
        ));
    }
    let value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| ClientError::InvalidHeader("invalid Authorization header value"))?;
    headers.insert(AUTHORIZATION, value);
    Ok(())
}

fn build_headers(
    options: &RequestOptions<'_>,
    has_body: bool,
) -> Result<HeaderMap, ClientError> {
    let mut headers = HeaderMap::new();
    insert_single_header(&mut headers, ACCEPT, "application/json")?;
    if has_body {
        insert_single_header(&mut headers, CONTENT_TYPE, "application/json")?;
    }
    if let Some(token) = options.bearer_token {
        insert_bearer_header(&mut headers, token)?;
    }
    if let Some(token) = options.maintenance_token {
        validate_header_token(token)?;
        insert_single_header(&mut headers, X_MAINTENANCE_TOKEN, token)?;
    }
    if let Some(key) = options.idempotency_key {
        validate_header_token(key)?;
        parse_idempotency_key(key).map_err(|_| {
            ClientError::InvalidHeader(
                "Idempotency-Key must be 32 lowercase hex or 22 base64url characters",
            )
        })?;
        insert_single_header(&mut headers, IDEMPOTENCY_KEY, key)?;
    }
    Ok(headers)
}

async fn read_body_limited(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    if let Some(content_length) = response.content_length()
        && content_length > limit_u64
    {
        return Err(ClientError::ResponseTooLarge { limit });
    }
    let initial_capacity = response.content_length().map_or(0, |length| {
        let capped = length.min(64 * 1024).min(limit_u64);
        usize::try_from(capped).unwrap_or(0)
    });
    let mut body = Zeroizing::new(Vec::with_capacity(initial_capacity));
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        ClientError::Transport(TransportError::from_reqwest(err, TransportStage::Body))
    })? {
        let new_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or(ClientError::ResponseTooLarge { limit })?;
        if new_len > limit {
            return Err(ClientError::ResponseTooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse_success<R: DeserializeOwned>(body: &[u8]) -> Result<R, ClientError> {
    let body = if body.is_empty() {
        b"{}".as_slice()
    } else {
        body
    };
    serde_json::from_slice(body)
        .map_err(|_| ClientError::InvalidResponse("invalid JSON response body"))
}

fn retry_backoff(config: &RetryConfig, failed_attempts: u32) -> Duration {
    let factor = 1u32
        .checked_shl(failed_attempts.min(20))
        .unwrap_or(u32::MAX);
    let ceiling = config
        .base_delay
        .saturating_mul(factor)
        .min(config.max_delay);
    let half = ceiling / 2;
    if ceiling.is_zero() {
        return Duration::ZERO;
    }
    let max_extra_ns = (ceiling - half).as_nanos();
    let extra_ns = if max_extra_ns > u128::from(u64::MAX) {
        // Unreachable for realistic durations; use the conservative ceiling.
        return ceiling;
    } else {
        let mut rng = SysRng;
        match rng.try_next_u64() {
            Ok(value) => {
                let modulus = max_extra_ns + 1;
                (u128::from(value) % modulus) as u64
            }
            // RNG failure falls back to the conservative fixed ceiling.
            Err(_) => return ceiling,
        }
    };
    half.saturating_add(Duration::from_nanos(extra_ns))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_requires_https_except_loopback() {
        assert!(RemoteEndpoint::parse("https://example.com", false).is_ok());
        assert!(RemoteEndpoint::parse("https://example.com:8443/", false).is_ok());
        assert!(matches!(
            RemoteEndpoint::parse("http://example.com", true),
            Err(ClientError::InsecureEndpoint)
        ));
        assert!(matches!(
            RemoteEndpoint::parse("http://127.0.0.1:8080", false),
            Err(ClientError::InsecureEndpoint)
        ));
        for allowed in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
            "http://localhost/",
        ] {
            let endpoint = RemoteEndpoint::parse(allowed, true).expect(allowed);
            assert!(endpoint.is_loopback_http());
            assert!(!endpoint.is_https());
        }
        for rejected in [
            "http://127.0.0.2:8080",
            "http://localhost.evil.test",
            "http://localhost.:8080",
            "http://[::2]:8080",
            "http://example.com",
        ] {
            assert!(
                matches!(
                    RemoteEndpoint::parse(rejected, true),
                    Err(ClientError::InsecureEndpoint)
                ),
                "{rejected} must be rejected"
            );
        }
    }

    #[test]
    fn endpoint_rejects_userinfo_queries_fragments_and_paths() {
        for rejected in [
            "https://user:pass@example.com",
            "https://@example.com",
            "https://example.com?x=1",
            "https://example.com?",
            "https://example.com#frag",
            "https://example.com/api",
            "https://example.com//",
            "ftp://example.com",
            "https://example.com\\@evil.test",
            "https://example.com\n",
            "https://example.com:0",
        ] {
            assert!(
                RemoteEndpoint::parse(rejected, false).is_err(),
                "{rejected} must be rejected"
            );
        }
    }

    #[test]
    fn endpoint_helpers_build_safe_urls() {
        let endpoint = RemoteEndpoint::parse("https://example.com/", false).expect("endpoint");
        assert_eq!(endpoint.origin(), "https://example.com");
        let vault_id = [0xab; ID_LEN];
        let ws_url = endpoint.ws_url(&vault_id);
        assert!(ws_url.starts_with("wss://example.com/v1/vault/"));
        assert!(ws_url.ends_with("/ws"));
        assert!(!ws_url.contains('?'));
        assert!(!ws_url.contains('#'));
        assert!(ws_url.contains(&encode_id_hex(&vault_id)));
    }

    #[test]
    fn config_validation_rejects_zero_limits() {
        let config = TransportConfig::default();
        assert!(config.validate().is_ok());
        let config = TransportConfig {
            max_response_bytes: 0,
            ..TransportConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(ClientError::InvalidConfig(_))
        ));
        let config = TransportConfig {
            request_timeout: Duration::ZERO,
            ..TransportConfig::default()
        };
        assert!(config.validate().is_err());
        let config = TransportConfig {
            retry: RetryConfig {
                max_attempts: 0,
                ..RetryConfig::default()
            },
            ..TransportConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn headers_reject_unsafe_tokens_and_duplicates() {
        for token in [
            "",
            "abc def",
            "abc\ndef",
            "abc\rX: y",
            "abc\t",
            "abc\u{7f}",
            "abc\u{80}",
        ] {
            let options = RequestOptions::new().bearer(token);
            assert!(
                matches!(build_headers(&options, false), Err(ClientError::InvalidHeader(_))),
                "token {token:?} must be rejected"
            );
        }
        let idempotency_key = encode_id_hex(&[7; ID_LEN]);
        let options = RequestOptions::new()
            .bearer("access-token")
            .maintenance("maint-token")
            .idempotency_key(&idempotency_key);
        let headers = build_headers(&options, true).expect("headers");
        assert_eq!(headers.get_all(AUTHORIZATION).iter().count(), 1);
        assert_eq!(headers.get("authorization").unwrap(), "Bearer access-token");
        assert_eq!(headers.get("x-maintenance-token").unwrap(), "maint-token");
        assert_eq!(
            headers.get("idempotency-key").unwrap(),
            idempotency_key.as_str()
        );
        assert_eq!(headers.get("content-type").unwrap(), "application/json");

        let mut headers = HeaderMap::new();
        insert_single_header(&mut headers, ACCEPT, "application/json").expect("first");
        assert!(matches!(
            insert_single_header(&mut headers, ACCEPT, "application/json"),
            Err(ClientError::InvalidHeader(_))
        ));
        let mut headers = HeaderMap::new();
        insert_bearer_header(&mut headers, "one").expect("first bearer");
        assert!(matches!(
            insert_bearer_header(&mut headers, "two"),
            Err(ClientError::InvalidHeader(_))
        ));
    }

    #[test]
    fn request_options_debug_redacts_tokens() {
        let options = RequestOptions::new()
            .bearer("secret-access")
            .maintenance("secret-maintenance")
            .idempotency_key("secret-idempotency");
        let rendered = format!("{options:?}");
        assert!(!rendered.contains("secret-access"));
        assert!(!rendered.contains("secret-maintenance"));
        assert!(!rendered.contains("secret-idempotency"));
    }

    #[test]
    fn typed_data_query_encodes_fixed_parameters_and_rejects_zero_limit() {
        let after = [0xab; ID_LEN];
        assert_eq!(
            DataQuery::Snapshot {
                snapshot_revision: 42,
                after_record_id: None,
                limit: 500,
            }
            .encode()
            .expect("snapshot query without cursor"),
            "snapshot_revision=42&limit=500"
        );
        assert_eq!(
            DataQuery::Snapshot {
                snapshot_revision: 42,
                after_record_id: Some(after),
                limit: u32::MAX,
            }
            .encode()
            .expect("snapshot query with cursor"),
            format!(
                "snapshot_revision=42&after_record_id={}&limit={}",
                encode_id_hex(&after),
                u32::MAX
            )
        );
        assert_eq!(
            DataQuery::Delta {
                since: 9,
                limit: 7,
            }
            .encode()
            .expect("delta query"),
            "since=9&limit=7"
        );
        for query in [
            DataQuery::Snapshot {
                snapshot_revision: 0,
                after_record_id: None,
                limit: 0,
            },
            DataQuery::Delta { since: 0, limit: 0 },
        ] {
            assert!(matches!(
                query.encode(),
                Err(ClientError::InvalidInput(_))
            ));
        }
        // The generic transport path still rejects arbitrary query strings.
        let encoded = DataQuery::Snapshot {
            snapshot_revision: 1,
            after_record_id: None,
            limit: 10,
        }
        .encode()
        .expect("query");
        let raw_path = format!("/v1/vault/{}/records/snapshot?{encoded}", encode_id_hex(&after));
        assert!(matches!(
            validate_path(&raw_path),
            Err(ClientError::InvalidInput(_))
        ));
    }

    #[test]
    fn validate_path_rejects_queries_fragments_and_unsafe_paths() {
        for valid in ["/", "/v1/devices", "/v1/vault/0123456789abcdef/ws"] {
            assert!(validate_path(valid).is_ok(), "{valid} must be valid");
        }
        for rejected in [
            "",
            "v1/devices",
            "/v1/devices?token=secret-token",
            "/v1/devices?",
            "/v1/devices#fragment",
            "/v1/devices/../other",
            "/v1/devices\\other",
            "/v1/devices other",
            "/v1/devices\n",
            "/v1/devices\u{7f}",
            "/v1/devices\u{80}",
            "/v1/http://evil.test",
        ] {
            assert!(
                matches!(validate_path(rejected), Err(ClientError::InvalidInput(_))),
                "{rejected:?} must be rejected"
            );
        }
    }

    #[test]
    fn backoff_stays_within_bounds_without_panicking() {
        let config = RetryConfig {
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(25),
            ..RetryConfig::default()
        };
        for attempt in 0..10 {
            let delay = retry_backoff(&config, attempt);
            let ceiling = config
                .base_delay
                .saturating_mul(1u32 << attempt.min(20))
                .min(config.max_delay);
            assert!(delay >= ceiling / 2, "attempt {attempt}");
            assert!(delay <= ceiling, "attempt {attempt}");
        }
        let zero = RetryConfig {
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..RetryConfig::default()
        };
        assert_eq!(retry_backoff(&zero, 0), Duration::ZERO);
    }
}
