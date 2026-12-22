//! WebSocket client for real-time vault notifications.
//!
//! The one-time ticket is sent only in the single `Authorization: Bearer`
//! handshake header. URLs contain no query string, redirects are refused, and
//! the client never sends Text/Binary data frames. Inbound frames and messages
//! are capped at [`MAX_WS_MESSAGE_BYTES`] (64 KiB). Session-fatal server Close
//! frames are mapped to dedicated [`ClientError`] variants.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use pnb_protocol::ID_LEN;
use pnb_protocol::api::VaultNotification;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Error as TungsteniteError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
};

use crate::error::{
    ApiError, ClientError, TransportErrorKind, WsCloseReason, WsError,
};
use crate::transport::{RemoteEndpoint, TransportConfig, validate_header_token};

/// Maximum accepted inbound WebSocket frame and message size (64 KiB).
pub const MAX_WS_MESSAGE_BYTES: usize = 64 * 1024;
const CLOSE_REPLY_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);
const WS_POLICY_VIOLATION: u16 = 1008;
const REASON_SESSION_REVOKED: &str = "session_revoked";
const REASON_CREDENTIAL_GENERATION_CHANGED: &str = "credential_generation_changed";
const REASON_UNEXPECTED_DATA_FRAME: &str = "unexpected_data_frame";

enum ReadEvent {
    Notification(VaultNotification),
    Closed(ClientError),
    Failed(ClientError),
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_WS_MESSAGE_BYTES))
}

/// Connected notification socket. Reads are driven by
/// [`Self::next_notification`]; tungstenite automatically queues Pong replies
/// to Ping frames while reading. Callers must keep polling with a wait timeout
/// shorter than the server ping/idle window so queued Pong and Close replies
/// are flushed; do not leave a connected socket unpolled.
pub struct WsClient {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl WsClient {
    /// Waits up to `timeout` for the next strict [`VaultNotification`].
    ///
    /// Close frames with code `1008` and reason `session_revoked` or
    /// `credential_generation_changed` become
    /// [`ClientError::SessionRevoked`] /
    /// [`ClientError::CredentialGenerationChanged`]. `unexpected_data_frame`
    /// and other closes are reconnectable [`WsError::Closed`] errors. Before a
    /// mapped Close error is returned, the automatic Close reply queued by the
    /// protocol stack is flushed with a bounded best-effort timeout; flush
    /// failures never change the mapped error.
    pub async fn next_notification(
        &mut self,
        timeout: Duration,
    ) -> Result<VaultNotification, ClientError> {
        let event = match tokio::time::timeout(timeout, self.read_event()).await {
            Ok(event) => event,
            Err(_) => return Err(ClientError::WebSocket(WsError::Timeout)),
        };
        match event {
            ReadEvent::Notification(notification) => Ok(notification),
            ReadEvent::Failed(error) => Err(error),
            ReadEvent::Closed(error) => {
                let _ = tokio::time::timeout(
                    CLOSE_REPLY_FLUSH_TIMEOUT,
                    self.stream.flush(),
                )
                .await;
                Err(error)
            }
        }
    }

    async fn read_event(&mut self) -> ReadEvent {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(text))) => {
                    let notification =
                        match serde_json::from_str::<VaultNotification>(text.as_str()) {
                            Ok(notification) => notification,
                            Err(_) => {
                                return ReadEvent::Failed(ClientError::WebSocket(
                                    WsError::InvalidMessage(
                                        "invalid vault notification JSON",
                                    ),
                                ));
                            }
                        };
                    return ReadEvent::Notification(notification);
                }
                Some(Ok(Message::Binary(_))) => {
                    return ReadEvent::Failed(ClientError::WebSocket(
                        WsError::InvalidMessage("unexpected binary websocket message"),
                    ));
                }
                Some(Ok(Message::Close(frame))) => {
                    return ReadEvent::Closed(map_close_frame(frame));
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                Some(Err(error)) => {
                    return ReadEvent::Failed(ClientError::WebSocket(
                        map_stream_error(error),
                    ));
                }
                None => {
                    return ReadEvent::Failed(ClientError::WebSocket(WsError::Closed {
                        code: None,
                        reason: WsCloseReason::Other,
                    }));
                }
            }
        }
    }

    /// Sends a normal Close frame (code 1000) and flushes it. Never sends
    /// Text/Binary data frames.
    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.stream
            .close(None)
            .await
            .map_err(|error| ClientError::WebSocket(map_stream_error(error)))
    }
}

pub(crate) async fn connect_ws(
    endpoint: &RemoteEndpoint,
    config: &TransportConfig,
    vault_id: [u8; ID_LEN],
    ticket: &str,
) -> Result<WsClient, ClientError> {
    validate_header_token(ticket)?;
    let url = endpoint.ws_url(&vault_id);
    let mut request = url.as_str().into_client_request().map_err(|_| {
        ClientError::InvalidEndpoint("invalid WebSocket URL")
    })?;
    if request.uri().query().is_some() || url.contains('#') {
        return Err(ClientError::InvalidInput(
            "websocket URL must not contain a query string or fragment",
        ));
    }
    if request.headers().contains_key(AUTHORIZATION) {
        return Err(ClientError::InvalidHeader(
            "duplicate Authorization header is not allowed",
        ));
    }
    let authorization = HeaderValue::from_str(&format!("Bearer {ticket}")).map_err(|_| {
        ClientError::InvalidHeader("invalid WebSocket Authorization header")
    })?;
    request.headers_mut().insert(AUTHORIZATION, authorization);

    match tokio::time::timeout(
        config.ws_handshake_timeout,
        connect_async_with_config(request, Some(ws_config()), false),
    )
    .await
    {
        Ok(Ok((stream, _response))) => Ok(WsClient { stream }),
        Ok(Err(error)) => Err(map_handshake_error(error, config.max_response_bytes)),
        Err(_) => Err(ClientError::WebSocket(WsError::Timeout)),
    }
}

fn map_close_frame(frame: Option<tokio_tungstenite::tungstenite::protocol::CloseFrame>) -> ClientError {
    let Some(frame) = frame else {
        return ClientError::WebSocket(WsError::Closed {
            code: None,
            reason: WsCloseReason::Other,
        });
    };
    let code = u16::from(frame.code);
    if code == WS_POLICY_VIOLATION {
        match frame.reason.as_str() {
            REASON_SESSION_REVOKED => return ClientError::SessionRevoked,
            REASON_CREDENTIAL_GENERATION_CHANGED => {
                return ClientError::CredentialGenerationChanged;
            }
            REASON_UNEXPECTED_DATA_FRAME => {
                return ClientError::WebSocket(WsError::Closed {
                    code: Some(code),
                    reason: WsCloseReason::UnexpectedDataFrame,
                });
            }
            _ => {}
        }
    }
    ClientError::WebSocket(WsError::Closed {
        code: Some(code),
        reason: WsCloseReason::Other,
    })
}

fn map_handshake_error(error: TungsteniteError, max_response_bytes: usize) -> ClientError {
    // tungstenite 0.29 enforces its own handshake read cap (AttackCheck:
    // 64 KiB total / at most 512 reads with 4 KiB read chunks) before parsing
    // the response head. For non-101 responses `Error::Http` carries only the
    // already-buffered bytes after the headers (the body is not drained), so
    // `max_response_bytes` below is a second check on an already bounded slice.
    match error {
        TungsteniteError::Http(response) => {
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                return ClientError::RedirectBlocked { status };
            }
            if status < 400 {
                return ClientError::WebSocket(WsError::Handshake(
                    "server did not switch protocols",
                ));
            }
            let body = response.body().as_deref().unwrap_or(&[]);
            if body.len() > max_response_bytes {
                return ClientError::ResponseTooLarge {
                    limit: max_response_bytes,
                };
            }
            ClientError::Api(Box::new(ApiError::from_http_response(
                status,
                response.headers(),
                body,
            )))
        }
        TungsteniteError::Io(_) => {
            ClientError::WebSocket(WsError::Transport(TransportErrorKind::Connect))
        }
        TungsteniteError::Tls(_) => {
            ClientError::WebSocket(WsError::Handshake("TLS handshake failed"))
        }
        TungsteniteError::Url(_) => {
            ClientError::WebSocket(WsError::Handshake("invalid WebSocket URL"))
        }
        TungsteniteError::Capacity(_) => ClientError::WebSocket(WsError::Handshake(
            "WebSocket handshake response is too large",
        )),
        TungsteniteError::Protocol(_) | TungsteniteError::Utf8(_) => {
            ClientError::WebSocket(WsError::Handshake(
                "invalid WebSocket handshake response",
            ))
        }
        TungsteniteError::ConnectionClosed | TungsteniteError::AlreadyClosed => {
            ClientError::WebSocket(WsError::Closed {
                code: None,
                reason: WsCloseReason::Other,
            })
        }
        _ => ClientError::WebSocket(WsError::Handshake("WebSocket handshake failed")),
    }
}

fn map_stream_error(error: TungsteniteError) -> WsError {
    match error {
        TungsteniteError::ConnectionClosed | TungsteniteError::AlreadyClosed => {
            WsError::Closed {
                code: None,
                reason: WsCloseReason::Other,
            }
        }
        TungsteniteError::Io(_) => WsError::Transport(TransportErrorKind::Request),
        TungsteniteError::Tls(_) => WsError::Transport(TransportErrorKind::Request),
        TungsteniteError::Capacity(_) => {
            WsError::InvalidMessage("websocket frame or message exceeds limit")
        }
        TungsteniteError::Protocol(_) => {
            WsError::InvalidMessage("websocket protocol violation")
        }
        TungsteniteError::Utf8(_) => {
            WsError::InvalidMessage("invalid UTF-8 in websocket text")
        }
        TungsteniteError::AttackAttempt => {
            WsError::InvalidMessage("websocket protocol attack rejected")
        }
        _ => WsError::Closed {
            code: None,
            reason: WsCloseReason::Other,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    fn close_frame(code: u16, reason: &'static str) -> Option<CloseFrame> {
        Some(CloseFrame {
            code: CloseCode::from(code),
            reason: reason.into(),
        })
    }

    #[test]
    fn ws_config_bounds_inbound_frames_and_messages() {
        let config = ws_config();
        assert_eq!(MAX_WS_MESSAGE_BYTES, 64 * 1024);
        assert_eq!(config.max_frame_size, Some(MAX_WS_MESSAGE_BYTES));
        assert_eq!(config.max_message_size, Some(MAX_WS_MESSAGE_BYTES));
    }

    #[test]
    fn close_frame_mapping_is_fatal_only_for_session_errors() {
        let revoked = map_close_frame(close_frame(1008, "session_revoked"));
        assert!(matches!(revoked, ClientError::SessionRevoked));
        assert!(revoked.is_session_fatal());

        let changed = map_close_frame(close_frame(1008, "credential_generation_changed"));
        assert!(matches!(changed, ClientError::CredentialGenerationChanged));
        assert!(changed.is_session_fatal());

        let data = map_close_frame(close_frame(1008, "unexpected_data_frame"));
        assert!(!data.is_session_fatal());
        assert!(data.is_ws_reconnectable());
        match data {
            ClientError::WebSocket(WsError::Closed { code, reason }) => {
                assert_eq!(code, Some(1008));
                assert_eq!(reason, WsCloseReason::UnexpectedDataFrame);
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let generic = map_close_frame(close_frame(1001, "going away"));
        assert!(!generic.is_session_fatal());
        assert!(generic.is_ws_reconnectable());
        assert!(matches!(
            generic,
            ClientError::WebSocket(WsError::Closed {
                code: Some(1001),
                reason: WsCloseReason::Other
            })
        ));
        assert!(!format!("{generic:?}").contains("going away"));

        let none = map_close_frame(None);
        assert!(matches!(
            none,
            ClientError::WebSocket(WsError::Closed { code: None, .. })
        ));
    }

    #[test]
    fn handshake_error_body_limit_is_a_second_check() {
        let make_response = |status: u16, body: Vec<u8>| {
            tokio_tungstenite::tungstenite::http::Response::builder()
                .status(status)
                .body(Some(body))
                .expect("handshake response")
        };
        let too_large = map_handshake_error(
            TungsteniteError::Http(Box::new(make_response(429, vec![b'x'; 17]))),
            16,
        );
        assert!(matches!(
            too_large,
            ClientError::ResponseTooLarge { limit: 16 }
        ));
        let parsed = map_handshake_error(
            TungsteniteError::Http(Box::new(make_response(
                429,
                br#"{"code":"rate_limited","message":"slow down"}"#.to_vec(),
            ))),
            1024,
        );
        let api = parsed.api().expect("mapped api error");
        assert_eq!(api.status, 429);
        assert_eq!(api.code, "rate_limited");
    }

    #[test]
    fn ws_error_debug_and_display_do_not_contain_arbitrary_reason() {
        let error = map_close_frame(close_frame(1008, "session_revoked"));
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("session_revoked"));
    }
}
