//! Client-side error model with stable server error codes and redacted
//! diagnostics. No error value contains bearer tokens, tickets, passwords,
//! OPAQUE messages or ciphertext bodies.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pnb_protocol::ProtocolError;
use pnb_protocol::api::{ConflictDetail, ErrorResponse};
use reqwest::header::HeaderMap;

/// Stable machine-readable codes returned by `pnb-server`.
///
/// Keep these in sync with `server/src/error.rs` and the HTTP fallback
/// responses in `server/src/http.rs`. Helpers only match codes listed here.
pub mod codes {
    pub const PROTOCOL_ERROR: &str = "protocol_error";
    pub const USERNAME_TAKEN: &str = "username_taken";
    pub const VAULT_ID_TAKEN: &str = "vault_id_taken";
    pub const CREDENTIAL_ALREADY_EXISTS: &str = "credential_exists";
    pub const REGISTRATION_NOT_STARTED: &str = "registration_not_started";
    pub const SETUP_ALREADY_COMPLETED: &str = "setup_already_completed";
    pub const SETUP_ABORTED: &str = "setup_aborted";
    pub const INVALID_CREDENTIALS: &str = "invalid_credentials";
    pub const INVALID_LOGIN: &str = "invalid_login";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const WS_TICKET_INVALID: &str = "ws_ticket_invalid";
    pub const INVALID_TOKEN: &str = "invalid_token";
    pub const TOKEN_EXPIRED: &str = "token_expired";
    pub const SESSION_REVOKED: &str = "session_revoked";
    pub const CREDENTIAL_GENERATION_CHANGED: &str = "credential_generation_changed";
    pub const MAINTENANCE_TOKEN_INVALID: &str = "maintenance_token_invalid";
    pub const MAINTENANCE_TOKEN_EXPIRED: &str = "maintenance_token_expired";
    pub const LEASE_EXPIRED: &str = "lease_expired";
    pub const CHUNK_HASH_MISMATCH: &str = "chunk_hash_mismatch";
    pub const VAULT_NOT_FOUND: &str = "vault_not_found";
    pub const SESSION_NOT_FOUND: &str = "session_not_found";
    pub const VAULT_NOT_ACTIVE: &str = "vault_not_active";
    pub const MAINTENANCE_IN_PROGRESS: &str = "maintenance_in_progress";
    pub const RECORD_NOT_FOUND: &str = "record_not_found";
    pub const RECORD_PURGED: &str = "record_purged";
    pub const VERSION_CONFLICT: &str = "version_conflict";
    pub const MANIFEST_CONFLICT: &str = "manifest_conflict";
    pub const IDEMPOTENCY_KEY_REUSED: &str = "idempotency_key_reused";
    pub const INVALID_RECORD_VERSION: &str = "invalid_record_version";
    pub const INVALID_RECORD_STATE: &str = "invalid_record_state";
    pub const KEY_VERSION_MISMATCH: &str = "key_version_mismatch";
    pub const SNAPSHOT_REQUIRED: &str = "snapshot_required";
    pub const BATCH_TOO_LARGE: &str = "batch_too_large";
    pub const PAYLOAD_TOO_LARGE: &str = "payload_too_large";
    pub const OPERATION_NOT_FOUND: &str = "operation_not_found";
    pub const OPERATION_STATE_CONFLICT: &str = "operation_state_conflict";
    pub const RATE_LIMITED: &str = "rate_limited";
    pub const INVALID_INPUT: &str = "invalid_input";
    pub const INTERNAL_ERROR: &str = "internal_error";
    /// Transport-level fallback emitted by `server/src/http.rs`.
    pub const HTTP_ERROR: &str = "http_error";
    pub const NOT_FOUND: &str = "not_found";
    pub const METHOD_NOT_ALLOWED: &str = "method_not_allowed";
}

const MAX_ERROR_MESSAGE_CHARS: usize = 512;
const MAX_REQUEST_ID_CHARS: usize = 128;
const MAX_RETRY_AFTER_HEADER_CHARS: usize = 64;

/// Parsed API error response with safe display fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    /// HTTP status code returned by the server.
    pub status: u16,
    /// Stable machine code (`ErrorResponse.code` or a safe fallback).
    pub code: String,
    /// Safe server-provided message or a stable fallback message.
    pub message: String,
    /// Effective retry delay in seconds (maximum of body and header values).
    pub retry_after_seconds: Option<u64>,
    /// Raw `Retry-After` response header value when present and well-formed.
    pub retry_after_header: Option<String>,
    pub conflict: Option<ConflictDetail>,
    pub conflicts: Option<Vec<ConflictDetail>>,
    /// `X-Request-Id` response header when present.
    pub request_id: Option<String>,
}

impl ApiError {
    /// Builds an error from an HTTP status, response headers and a bounded
    /// body. Invalid or missing error JSON never leaks the raw body into the
    /// error value.
    #[must_use]
    pub fn from_http_response(status: u16, headers: &HeaderMap, body: &[u8]) -> Self {
        Self::from_http_response_at(status, headers, body, unix_now())
    }

    fn from_http_response_at(
        status: u16,
        headers: &HeaderMap,
        body: &[u8],
        now_unix: u64,
    ) -> Self {
        let retry_after_header = header_string(headers, "retry-after", MAX_RETRY_AFTER_HEADER_CHARS);
        let header_retry = retry_after_header
            .as_deref()
            .and_then(|value| parse_retry_after_seconds(value, now_unix));
        let request_id = header_string(headers, "x-request-id", MAX_REQUEST_ID_CHARS);

        let parsed = serde_json::from_slice::<ErrorResponse>(body).ok();
        let mut code = codes::HTTP_ERROR.to_owned();
        let mut message = format!("HTTP status {status}");
        let mut body_retry = None;
        let mut conflict = None;
        let mut conflicts = None;

        if let Some(error) = parsed
            && valid_error_code(&error.code)
        {
            code = error.code;
            if !error.message.is_empty() {
                message = truncate_chars(&error.message, MAX_ERROR_MESSAGE_CHARS);
            }
            body_retry = error.retry_after_seconds;
            conflict = error.conflict;
            conflicts = error.conflicts;
        }

        let retry_after_seconds = match (header_retry, body_retry) {
            (Some(header), Some(body)) => Some(header.max(body)),
            (Some(value), None) | (None, Some(value)) => Some(value),
            (None, None) => None,
        };

        Self {
            status,
            code,
            message,
            retry_after_seconds,
            retry_after_header,
            conflict,
            conflicts,
            request_id,
        }
    }

    /// Delay requested by the server, if any.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after_seconds.map(Duration::from_secs)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {} {}: {}", self.status, self.code, self.message)?;
        if let Some(retry_after) = self.retry_after_seconds {
            write!(f, " (retry after {retry_after}s)")?;
        }
        if let Some(request_id) = &self.request_id {
            write!(f, " [request {request_id}]")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

/// Coarse classification for failed HTTP transport operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportErrorKind {
    Connect,
    Timeout,
    Request,
    Body,
}

impl fmt::Display for TransportErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => f.write_str("connection failed"),
            Self::Timeout => f.write_str("operation timed out"),
            Self::Request => f.write_str("request failed"),
            Self::Body => f.write_str("response body read failed"),
        }
    }
}

pub(crate) enum TransportStage {
    Request,
    Body,
}

/// A network/TLS transport failure. The optional `reqwest` error is kept for
/// `Error::source` inspection only; Debug and Display never delegate to it
/// (nor to request headers or bodies).
pub struct TransportError {
    kind: TransportErrorKind,
    source: Option<Box<reqwest::Error>>,
}

impl TransportError {
    pub(crate) fn from_reqwest(err: reqwest::Error, stage: TransportStage) -> Self {
        let kind = if err.is_timeout() {
            TransportErrorKind::Timeout
        } else if err.is_connect() {
            TransportErrorKind::Connect
        } else {
            match stage {
                TransportStage::Request => TransportErrorKind::Request,
                TransportStage::Body => TransportErrorKind::Body,
            }
        };
        Self {
            kind,
            source: Some(Box::new(err)),
        }
    }

    pub(crate) fn timeout() -> Self {
        Self {
            kind: TransportErrorKind::Timeout,
            source: None,
        }
    }

    #[must_use]
    pub fn kind(&self) -> TransportErrorKind {
        self.kind
    }

    #[must_use]
    pub fn is_timeout(&self) -> bool {
        self.kind == TransportErrorKind::Timeout
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportError")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "network error: {}", self.kind)
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

/// Classification of a server Close frame that is not a session-fatal close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsCloseReason {
    UnexpectedDataFrame,
    Other,
}

/// WebSocket client failure. Session-fatal closes are lifted to
/// [`ClientError::SessionRevoked`] and
/// [`ClientError::CredentialGenerationChanged`] by the WebSocket reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsError {
    Timeout,
    Transport(TransportErrorKind),
    Handshake(&'static str),
    Closed {
        code: Option<u16>,
        reason: WsCloseReason,
    },
    InvalidMessage(&'static str),
}

impl WsError {
    /// Close code observed from the peer, when a Close frame was received.
    #[must_use]
    pub fn close_code(&self) -> Option<u16> {
        match self {
            Self::Closed { code, .. } => *code,
            _ => None,
        }
    }

    /// Whether reconnecting is the normal recovery step. Session-fatal closes
    /// never use this variant; they are represented by dedicated `ClientError`
    /// variants and must clear DEK state / lock instead.
    #[must_use]
    pub fn is_reconnectable(&self) -> bool {
        true
    }
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("websocket operation timed out"),
            Self::Transport(kind) => write!(f, "websocket transport error: {kind}"),
            Self::Handshake(reason) => write!(f, "websocket handshake failed: {reason}"),
            Self::Closed { code, reason } => {
                if let Some(code) = code {
                    match reason {
                        WsCloseReason::UnexpectedDataFrame => write!(
                            f,
                            "websocket closed with code {code} (unexpected_data_frame)"
                        ),
                        WsCloseReason::Other => write!(f, "websocket closed with code {code}"),
                    }
                } else {
                    f.write_str("websocket disconnected")
                }
            }
            Self::InvalidMessage(reason) => write!(f, "invalid websocket message: {reason}"),
        }
    }
}

impl std::error::Error for WsError {}

/// Top-level client error. Display/Debug never contain bearer tokens, setup or
/// maintenance tokens, WebSocket tickets, passwords, OPAQUE messages or
/// ciphertext.
#[derive(Debug)]
pub enum ClientError {
    Api(Box<ApiError>),
    InvalidEndpoint(&'static str),
    InsecureEndpoint,
    InvalidHeader(&'static str),
    InvalidInput(&'static str),
    InvalidConfig(&'static str),
    Transport(TransportError),
    ResponseTooLarge { limit: usize },
    InvalidResponse(&'static str),
    /// A locally protected cache payload failed version, length or binding
    /// validation. The message is a fixed safe reason and never contains
    /// protected bytes.
    InvalidCache(&'static str),
    /// The session is not currently unlocked (or no in-memory session exists).
    SessionLocked,
    /// The requested session operation is invalid for the current state. The
    /// message is a fixed safe reason and never contains secrets.
    SessionState(&'static str),
    /// The protected local session cache is missing or could not be accessed.
    /// The message is a fixed safe reason and never contains payload bytes or
    /// backend error text.
    CacheUnavailable(&'static str),
    RedirectBlocked { status: u16 },
    WebSocket(WsError),
    SessionRevoked,
    CredentialGenerationChanged,
    Protocol(ProtocolError),
}

impl ClientError {
    /// Stable API error when the failure came from an HTTP response.
    #[must_use]
    pub fn api(&self) -> Option<&ApiError> {
        match self {
            Self::Api(error) => Some(error),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_token_expired(&self) -> bool {
        matches!(self, Self::Api(error) if error.code == codes::TOKEN_EXPIRED)
    }

    #[must_use]
    pub fn is_session_revoked(&self) -> bool {
        match self {
            Self::SessionRevoked => true,
            Self::Api(error) => error.code == codes::SESSION_REVOKED,
            _ => false,
        }
    }

    #[must_use]
    pub fn is_credential_generation_changed(&self) -> bool {
        match self {
            Self::CredentialGenerationChanged => true,
            Self::Api(error) => error.code == codes::CREDENTIAL_GENERATION_CHANGED,
            _ => false,
        }
    }

    /// Session-fatal conditions require clearing the DEK and locking.
    #[must_use]
    pub fn is_session_fatal(&self) -> bool {
        self.is_session_revoked() || self.is_credential_generation_changed()
    }

    #[must_use]
    pub fn is_rate_limited(&self) -> bool {
        match self {
            Self::Api(error) => {
                error.status == 429 || error.code == codes::RATE_LIMITED
            }
            _ => false,
        }
    }

    /// Only network/timeout transport errors, HTTP 408/429 and 5xx responses
    /// are retryable. Decryption, 4xx conflicts, body-limit, invalid response,
    /// insecure endpoint and redirect failures are never retried.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Api(error) => matches!(error.status, 408 | 429 | 500..=599),
            _ => false,
        }
    }

    /// Server-requested retry delay for API errors.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Api(error) => error.retry_after(),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::Transport(error) => error.is_timeout(),
            Self::WebSocket(WsError::Timeout) => true,
            _ => false,
        }
    }

    /// True for non-session-fatal WebSocket failures that callers may recover
    /// from by reconnecting (after obtaining a fresh ticket when needed).
    #[must_use]
    pub fn is_ws_reconnectable(&self) -> bool {
        matches!(self, Self::WebSocket(error) if error.is_reconnectable())
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(error) => write!(f, "{error}"),
            Self::InvalidEndpoint(reason) => write!(f, "invalid endpoint: {reason}"),
            Self::InsecureEndpoint => f.write_str(
                "insecure endpoint: HTTPS is required (loopback HTTP must be explicitly allowed)",
            ),
            Self::InvalidHeader(reason) => write!(f, "invalid request header: {reason}"),
            Self::InvalidInput(reason) => write!(f, "invalid client input: {reason}"),
            Self::InvalidConfig(reason) => write!(f, "invalid transport configuration: {reason}"),
            Self::Transport(error) => write!(f, "{error}"),
            Self::ResponseTooLarge { limit } => {
                write!(f, "response body exceeds limit of {limit} bytes")
            }
            Self::InvalidResponse(reason) => write!(f, "invalid server response: {reason}"),
            Self::InvalidCache(reason) => write!(f, "invalid protected cache payload: {reason}"),
            Self::SessionLocked => f.write_str("session is locked"),
            Self::SessionState(reason) => write!(f, "invalid session state: {reason}"),
            Self::CacheUnavailable(reason) => {
                write!(f, "protected session cache unavailable: {reason}")
            }
            Self::RedirectBlocked { status } => {
                write!(f, "redirect blocked (HTTP {status})")
            }
            Self::WebSocket(error) => write!(f, "{error}"),
            Self::SessionRevoked => f.write_str("session revoked"),
            Self::CredentialGenerationChanged => f.write_str("credential generation changed"),
            Self::Protocol(error) => write!(f, "protocol error: {error}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Api(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::WebSocket(error) => Some(error),
            Self::Protocol(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ApiError> for ClientError {
    fn from(value: ApiError) -> Self {
        Self::Api(Box::new(value))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn header_string(headers: &HeaderMap, name: &str, max_chars: usize) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?.trim();
    // Duplicate headers are ambiguous (even with the same value); fail closed
    // and treat them as absent instead of silently taking the first value.
    if values.next().is_some() {
        return None;
    }
    if value.is_empty() || value.chars().count() > max_chars {
        return None;
    }
    if !value
        .bytes()
        .all(|byte| byte == b' ' || byte == b'\t' || (0x21..0x7f).contains(&byte))
    {
        return None;
    }
    Some(value.to_owned())
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    value.chars().take(max_chars).collect()
}

fn valid_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn parse_retry_after_seconds(value: &str, now_unix: u64) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok();
    }
    let timestamp = parse_imf_fixdate(value)?;
    Some(timestamp.saturating_sub(now_unix))
}

/// Parses an IMF-fixdate HTTP-date (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn parse_imf_fixdate(value: &str) -> Option<u64> {
    if value.len() != 29 {
        return None;
    }
    let bytes = value.as_bytes();
    if bytes[3] != b','
        || bytes[4] != b' '
        || bytes[7] != b' '
        || bytes[11] != b' '
        || bytes[16] != b' '
        || bytes[19] != b':'
        || bytes[22] != b':'
        || bytes[25] != b' '
        || &bytes[26..29] != b"GMT"
    {
        return None;
    }
    if !bytes[0..3].iter().all(u8::is_ascii_alphabetic)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..11].iter().all(u8::is_ascii_alphabetic)
        || !bytes[12..16].iter().all(u8::is_ascii_digit)
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
        || !bytes[20..22].iter().all(u8::is_ascii_digit)
        || !bytes[23..25].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let day: u32 = value[5..7].parse().ok()?;
    let month = match &value[8..11] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = value[12..16].parse().ok()?;
    let hour: u64 = value[17..19].parse().ok()?;
    let minute: u64 = value[20..22].parse().ok()?;
    let second: u64 = value[23..25].parse().ok()?;
    if hour > 23 || minute > 59 || second > 59 || day == 0 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day > days_in_month {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let days = u64::try_from(days).ok()?;
    days.checked_mul(86_400)?
        .checked_add(hour * 3_600)?
        .checked_add(minute * 60)?
        .checked_add(second)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = i64::from((month + 9) % 12);
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_error_never_includes_raw_body() {
        let body = b"<html>super-secret-access-token</html>";
        let error = ApiError::from_http_response_at(502, &HeaderMap::new(), body, 100);
        assert_eq!(error.status, 502);
        assert_eq!(error.code, codes::HTTP_ERROR);
        assert_eq!(error.message, "HTTP status 502");
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("super-secret-access-token"));
        assert!(!rendered.contains("<html>"));
    }

    #[test]
    fn malformed_error_json_uses_fallback_and_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("retry-after", "7".parse().expect("header"));
        headers.insert("x-request-id", "0123456789abcdef".parse().expect("header"));
        let error = ApiError::from_http_response_at(
            429,
            &headers,
            br#"{"code":"rate_limited","message":42}"#,
            0,
        );
        assert_eq!(error.code, codes::HTTP_ERROR);
        assert_eq!(error.retry_after_seconds, Some(7));
        assert_eq!(error.retry_after_header.as_deref(), Some("7"));
        assert_eq!(error.request_id.as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn parsed_error_takes_max_retry_after() {
        let mut headers = HeaderMap::new();
        headers.insert("retry-after", "9".parse().expect("header"));
        let body = br#"{"code":"rate_limited","message":"slow down","retry_after_seconds":3}"#;
        let error = ApiError::from_http_response_at(429, &headers, body, 0);
        assert_eq!(error.code, "rate_limited");
        assert_eq!(error.message, "slow down");
        assert_eq!(error.retry_after_seconds, Some(9));
    }

    #[test]
    fn http_date_retry_after_header_is_parsed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "retry-after",
            "Sun, 06 Nov 1994 08:49:37 GMT".parse().expect("header"),
        );
        let error = ApiError::from_http_response_at(429, &headers, b"", 784_111_700);
        assert_eq!(error.retry_after_header.as_deref(), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!(error.retry_after_seconds, Some(77));
    }

    #[test]
    fn retry_after_date_and_integers_parse() {
        assert_eq!(parse_retry_after_seconds("12", 0), Some(12));
        assert_eq!(
            parse_retry_after_seconds("Sun, 06 Nov 1994 08:49:37 GMT", 0),
            Some(784_111_777)
        );
        assert_eq!(
            parse_retry_after_seconds("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_700),
            Some(77)
        );
        assert_eq!(
            parse_retry_after_seconds("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_800),
            Some(0)
        );
        assert_eq!(
            parse_retry_after_seconds("Sun, 31 Feb 1994 08:49:37 GMT", 0),
            None
        );
        assert_eq!(parse_retry_after_seconds("-1", 0), None);
        // IMF-fixdate does not allow leap-second values; reject instead of
        // normalizing `:60` into the next minute.
        assert_eq!(
            parse_imf_fixdate("Sun, 31 Dec 2017 23:59:60 GMT"),
            None
        );
        assert_eq!(
            parse_retry_after_seconds("Sun, 31 Dec 2017 23:59:60 GMT", 0),
            None
        );
    }

    #[test]
    fn duplicate_retry_after_and_request_id_headers_fail_closed() {
        let mut headers = HeaderMap::new();
        headers.append("retry-after", "5".parse().expect("header"));
        headers.append("retry-after", "5".parse().expect("header"));
        headers.append("x-request-id", "req-one".parse().expect("header"));
        headers.append("x-request-id", "req-two".parse().expect("header"));
        let error = ApiError::from_http_response_at(429, &headers, b"", 100);
        assert_eq!(error.retry_after_seconds, None);
        assert_eq!(error.retry_after_header, None);
        assert_eq!(error.request_id, None);
    }

    #[test]
    fn error_classification_matches_stable_codes() {
        let expired = ClientError::Api(Box::new(ApiError::from_http_response_at(
            401,
            &HeaderMap::new(),
            br#"{"code":"token_expired","message":"access token expired"}"#,
            0,
        )));
        assert!(expired.is_token_expired());
        assert!(!expired.is_retryable());
        assert!(!expired.is_session_fatal());

        let revoked = ClientError::SessionRevoked;
        assert!(revoked.is_session_revoked());
        assert!(revoked.is_session_fatal());
        assert!(!revoked.is_retryable());

        let changed = ClientError::Api(Box::new(ApiError::from_http_response_at(
            401,
            &HeaderMap::new(),
            br#"{"code":"credential_generation_changed","message":"changed"}"#,
            0,
        )));
        assert!(changed.is_credential_generation_changed());
        assert!(changed.is_session_fatal());

        for status in [408, 429, 500, 503] {
            let error = ClientError::Api(Box::new(ApiError::from_http_response_at(
                status,
                &HeaderMap::new(),
                b"",
                0,
            )));
            assert!(error.is_retryable(), "status {status} should be retryable");
        }
        for status in [400, 401, 403, 404, 409, 423] {
            let error = ClientError::Api(Box::new(ApiError::from_http_response_at(
                status,
                &HeaderMap::new(),
                b"",
                0,
            )));
            assert!(!error.is_retryable(), "status {status} must not retry");
        }

        for error in [
            ClientError::SessionLocked,
            ClientError::SessionState("safe local reason"),
            ClientError::CacheUnavailable("safe local reason"),
        ] {
            assert!(!error.is_session_fatal());
            assert!(!error.is_retryable());
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.is_empty());
        }
    }
}
