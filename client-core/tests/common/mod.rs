#![allow(dead_code)]

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use axum::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

pub struct TestServer {
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

impl TestServer {
    pub async fn start(router: Router) -> Self {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Self { addr, task }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Debug)]
pub enum WsConnectError {
    Io(io::Error),
    Protocol(String),
    Timeout,
}

impl fmt::Display for WsConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
            Self::Timeout => f.write_str("timed out"),
        }
    }
}

impl From<io::Error> for WsConnectError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug)]
pub struct WsRejection {
    pub status: u16,
    pub body: Vec<u8>,
    pub retry_after: Option<String>,
}

impl WsRejection {
    pub fn json(&self) -> pnb_protocol::api::ErrorResponse {
        serde_json::from_slice(&self.body).expect("json error body")
    }
}

pub enum WsConnect {
    Connected(WsClient),
    Rejected(WsRejection),
}

struct ResponseHead {
    status: u16,
    content_length: Option<usize>,
    retry_after: Option<String>,
}

fn parse_response_head(bytes: &[u8]) -> Result<ResponseHead, WsConnectError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| WsConnectError::Protocol("invalid response head".into()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| WsConnectError::Protocol("missing status line".into()))?;
    let mut parts = status_line.split_whitespace();
    let _version = parts
        .next()
        .ok_or_else(|| WsConnectError::Protocol("missing http version".into()))?;
    let status = parts
        .next()
        .ok_or_else(|| WsConnectError::Protocol("missing status code".into()))?
        .parse::<u16>()
        .map_err(|_| WsConnectError::Protocol("invalid status code".into()))?;
    let mut content_length = None;
    let mut retry_after = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| WsConnectError::Protocol("invalid content-length".into()))?,
                );
            } else if name.eq_ignore_ascii_case("retry-after") {
                retry_after = Some(value.trim().to_owned());
            }
        }
    }
    Ok(ResponseHead {
        status,
        content_length,
        retry_after,
    })
}

async fn read_head(stream: &mut TcpStream) -> Result<(ResponseHead, Vec<u8>), WsConnectError> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(index) = find_header_end(&buffer) {
            let head = parse_response_head(&buffer[..index])?;
            let leftover = buffer[index + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buffer.len() > 64 * 1024 {
            return Err(WsConnectError::Protocol("response head too large".into()));
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(WsConnectError::Protocol(
                "connection closed before response head".into(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
}

pub async fn ws_connect(
    addr: SocketAddr,
    uri: &str,
    headers: &[(&str, String)],
    timeout: Duration,
) -> Result<WsConnect, WsConnectError> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| WsConnectError::Timeout)??;
    let mut request = format!(
        "GET {uri} HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    tokio::time::timeout(timeout, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| WsConnectError::Timeout)??;
    let (head, leftover) = tokio::time::timeout(timeout, read_head(&mut stream))
        .await
        .map_err(|_| WsConnectError::Timeout)??;
    if head.status == 101 {
        return Ok(WsConnect::Connected(WsClient {
            stream,
            pending: leftover,
            close_frame: None,
        }));
    }
    let mut body = leftover;
    let expected = head.content_length.unwrap_or(0);
    while body.len() < expected {
        let mut chunk = vec![0u8; (expected - body.len()).min(4096)];
        let read = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| WsConnectError::Timeout)??;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(WsConnect::Rejected(WsRejection {
        status: head.status,
        body,
        retry_after: head.retry_after,
    }))
}

#[derive(Debug)]
pub enum WsReadError {
    Timeout,
    Closed,
    Io(String),
    Protocol(String),
}

impl fmt::Display for WsReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("timed out waiting for websocket message"),
            Self::Closed => f.write_str("websocket closed"),
            Self::Io(message) => write!(f, "io error: {message}"),
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
        }
    }
}

impl From<io::Error> for WsReadError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

pub struct WsClient {
    stream: TcpStream,
    pending: Vec<u8>,
    close_frame: Option<(u16, String)>,
}

impl WsClient {
    async fn read_exact_inner(&mut self, len: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let take = len.min(self.pending.len());
        out.extend_from_slice(&self.pending[..take]);
        self.pending.drain(..take);
        if out.len() < len {
            let mut rest = vec![0u8; len - out.len()];
            self.stream.read_exact(&mut rest).await?;
            out.extend_from_slice(&rest);
        }
        Ok(out)
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[index % 4]);
        }
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    pub async fn send_text(&mut self, text: &str) -> io::Result<()> {
        self.send_frame(0x1, text.as_bytes()).await
    }

    pub async fn send_binary(&mut self, payload: &[u8]) -> io::Result<()> {
        self.send_frame(0x2, payload).await
    }

    pub async fn send_ping(&mut self, payload: &[u8]) -> io::Result<()> {
        self.send_frame(0x9, payload).await
    }

    async fn read_frame_inner(&mut self) -> Result<(u8, bool, Vec<u8>), WsReadError> {
        let head = self.read_exact_inner(2).await?;
        let opcode = head[0] & 0x0f;
        let fin = head[0] & 0x80 != 0;
        let masked = head[1] & 0x80 != 0;
        let mut len = usize::from(head[1] & 0x7f);
        if len == 126 {
            let ext = self.read_exact_inner(2).await?;
            len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
        } else if len == 127 {
            let ext = self.read_exact_inner(8).await?;
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&ext);
            let value = u64::from_be_bytes(bytes);
            len = usize::try_from(value)
                .map_err(|_| WsReadError::Protocol("frame too large".into()))?;
        }
        if len > 1024 * 1024 {
            return Err(WsReadError::Protocol("frame exceeds test limit".into()));
        }
        let mask = if masked {
            let bytes = self.read_exact_inner(4).await?;
            let mut mask = [0u8; 4];
            mask.copy_from_slice(&bytes);
            Some(mask)
        } else {
            None
        };
        let mut payload = self.read_exact_inner(len).await?;
        if let Some(mask) = mask {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        Ok((opcode, fin, payload))
    }

    pub async fn next_text(&mut self, timeout: Duration) -> Result<String, WsReadError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut fragments = Vec::new();
        loop {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or_default();
            if remaining.is_zero() {
                return Err(WsReadError::Timeout);
            }
            let (opcode, fin, payload) = tokio::time::timeout(remaining, self.read_frame_inner())
                .await
                .map_err(|_| WsReadError::Timeout)??;
            match opcode {
                0x1 | 0x0 => {
                    fragments.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(fragments)
                            .map_err(|_| WsReadError::Protocol("invalid utf8".into()));
                    }
                }
                0x2 => {
                    fragments.clear();
                }
                0x8 => {
                    self.close_frame = Some(parse_close_payload(&payload));
                    return Err(WsReadError::Closed);
                }
                0x9 => {
                    self.send_frame(0xa, &payload).await?;
                }
                0xa => {}
                _ => {}
            }
        }
    }

    pub fn close_frame(&self) -> Option<(u16, String)> {
        self.close_frame.clone()
    }

    pub async fn next_close(&mut self, timeout: Duration) -> Result<(u16, String), WsReadError> {
        match self.next_text(timeout).await {
            Err(WsReadError::Closed) => self.close_frame.clone().ok_or_else(|| {
                WsReadError::Protocol("close frame payload was not received".into())
            }),
            Err(other) => Err(other),
            Ok(text) => Err(WsReadError::Protocol(format!(
                "unexpected websocket message before close: {text}"
            ))),
        }
    }
}

fn parse_close_payload(payload: &[u8]) -> (u16, String) {
    if payload.len() < 2 {
        return (1005, String::new());
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
    (code, reason)
}
