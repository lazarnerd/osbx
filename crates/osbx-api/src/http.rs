//! Shared HTTP/1.1 client/server helpers, NDJSON progress streaming, and `Upgrade: osbx-proto`
//! framing utilities built on `hyper` 1.x.

use crate::transport::{BoxedIo, ClientConfig, Endpoint, connect_stream, spawn_local_daemon};
use crate::types::{ApiError, ProgressEvent};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Upgrade protocol token used for raw `osbx-proto` streams (`exec`, `cp-put`, `cp-get`).
pub const UPGRADE_PROTO: &str = "osbx-proto";

/// Boxed HTTP response body used by `osbxd` and `osbx-secretsd`.
pub type ApiBody = BoxBody<Bytes, Infallible>;

/// Wrap a full byte buffer into an [`ApiBody`].
pub fn full_body(bytes: impl Into<Bytes>) -> ApiBody {
    Full::new(bytes.into()).boxed()
}

/// Build a JSON HTTP response.
pub fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response<ApiBody> {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(full_body(bytes))
            .unwrap(),
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::new("internal", e.to_string()),
        ),
    }
}

/// Build a structured JSON error response.
pub fn error_response(status: StatusCode, err: ApiError) -> Response<ApiBody> {
    let bytes = serde_json::to_vec(&err).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(full_body(bytes))
        .unwrap()
}

/// Build a `401 Unauthorized` response.
pub fn unauthorized_response() -> Response<ApiBody> {
    error_response(
        StatusCode::UNAUTHORIZED,
        ApiError::new("unauthorized", "missing or invalid bearer token"),
    )
}

/// Convert an `io::Error` into an HTTP response.
pub fn io_error_response(err: &io::Error) -> Response<ApiBody> {
    let (status, api_err) = ApiError::from_io(err);
    error_response(status, api_err)
}

/// Read and deserialize a JSON request body (bounded to `max_bytes`).
pub async fn read_json_body<T: DeserializeOwned>(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<T, (StatusCode, ApiError)> {
    let collected = req.into_body().collect().await.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            ApiError::new("invalid_input", format!("failed to read request body: {e}")),
        )
    })?;
    let bytes = collected.to_bytes();
    if bytes.len() > max_bytes {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::new("invalid_input", "request body too large"),
        ));
    }
    serde_json::from_slice(&bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            ApiError::new("invalid_input", format!("invalid JSON body: {e}")),
        )
    })
}

/// Simple `futures`-free stream wrapper over an unbounded `mpsc` channel for NDJSON responses.
struct ChannelStream {
    rx: mpsc::UnboundedReceiver<Bytes>,
}

impl hyper::body::Body for ChannelStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Build a streaming `application/x-ndjson` response fed by `rx`.
pub fn ndjson_response(rx: mpsc::UnboundedReceiver<Bytes>) -> Response<ApiBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/x-ndjson")
        .body(BoxBody::new(ChannelStream { rx }))
        .unwrap()
}

/// Helper to emit one NDJSON line into a streaming response channel.
pub fn send_ndjson_event<T: Serialize>(
    tx: &mpsc::UnboundedSender<Bytes>,
    event: &ProgressEvent<T>,
) {
    if let Ok(mut line) = serde_json::to_vec(event) {
        line.push(b'\n');
        let _ = tx.send(Bytes::from(line));
    }
}

// ---------------------------------------------------------------------------
// Client helpers
// ---------------------------------------------------------------------------

async fn connect_with_autostart(
    cfg: &ClientConfig,
    tls_client: Option<Arc<rustls::ClientConfig>>,
) -> io::Result<BoxedIo> {
    match connect_stream(cfg, tls_client.clone()).await {
        Ok(s) => Ok(s),
        Err(first_err) => {
            if let (Endpoint::LocalIpc(addr), Some(auto)) = (&cfg.endpoint, &cfg.auto_start) {
                spawn_local_daemon(addr, auto).await?;
                connect_stream(cfg, tls_client).await
            } else {
                Err(first_err)
            }
        }
    }
}

fn build_request(
    cfg: &ClientConfig,
    method: Method,
    path: &str,
    body: Bytes,
    accept: &str,
) -> io::Result<Request<Full<Bytes>>> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, cfg.endpoint.host_header())
        .header(ACCEPT, accept);
    if !body.is_empty() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    if let Some(tok) = &cfg.token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    builder
        .body(Full::new(body))
        .map_err(|e| io::Error::other(e.to_string()))
}

/// Send an HTTP/1.1 JSON request and parse the JSON response.
pub async fn send_json<Req: Serialize, Resp: DeserializeOwned>(
    cfg: &ClientConfig,
    tls_client: Option<Arc<rustls::ClientConfig>>,
    method: Method,
    path: &str,
    req_body: Option<&Req>,
) -> io::Result<Resp> {
    let stream = connect_with_autostart(cfg, tls_client).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| io::Error::other(format!("HTTP handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body = match req_body {
        Some(v) => Bytes::from(serde_json::to_vec(v).map_err(io::Error::other)?),
        None => Bytes::new(),
    };
    let req = build_request(cfg, method, path, body, "application/json")?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(format!("HTTP request failed: {e}")))?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| io::Error::other(format!("reading HTTP response failed: {e}")))?
        .to_bytes();

    if !status.is_success() {
        return Err(decode_http_error(status, &bytes));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad JSON reply: {e}")))
}

/// Send an HTTP/1.1 request accepting streaming `application/x-ndjson` progress events, invoking
/// `on_log` for each progress line as it arrives and returning the terminal `Result` payload.
pub async fn send_ndjson<Req: Serialize, Resp: DeserializeOwned>(
    cfg: &ClientConfig,
    tls_client: Option<Arc<rustls::ClientConfig>>,
    method: Method,
    path: &str,
    req_body: Option<&Req>,
    mut on_log: impl FnMut(&str),
) -> io::Result<Resp> {
    let stream = connect_with_autostart(cfg, tls_client).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| io::Error::other(format!("HTTP handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body = match req_body {
        Some(v) => Bytes::from(serde_json::to_vec(v).map_err(io::Error::other)?),
        None => Bytes::new(),
    };
    let req = build_request(cfg, method, path, body, "application/x-ndjson")?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(format!("HTTP request failed: {e}")))?;
    let status = resp.status();
    let is_ndjson = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("ndjson"));

    if !status.is_success() {
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
            .to_bytes();
        return Err(decode_http_error(status, &bytes));
    }

    if !is_ndjson {
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
            .to_bytes();
        return serde_json::from_slice(&bytes).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("bad JSON reply: {e}"))
        });
    }

    let mut body = resp.into_body();
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| io::Error::other(format!("stream read error: {e}")))?;
        if let Ok(data) = frame.into_data() {
            buf.extend_from_slice(&data);
            while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = buf.drain(..=nl).collect();
                let line = String::from_utf8_lossy(&line_bytes);
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let ev: ProgressEvent<Resp> = serde_json::from_str(trimmed).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("bad NDJSON progress event: {e}"),
                    )
                })?;
                match ev {
                    ProgressEvent::Log { message } => on_log(&message),
                    ProgressEvent::Result { data } => return Ok(data),
                    ProgressEvent::Error { code, message } => {
                        return Err(ApiError::new(code, message).into_io());
                    }
                }
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "engine closed NDJSON stream before returning a result",
    ))
}

/// Send an HTTP/1.1 `POST` with `Upgrade: osbx-proto` and return the upgraded bidirectional stream.
pub async fn upgrade_proto(
    cfg: &ClientConfig,
    tls_client: Option<Arc<rustls::ClientConfig>>,
    path: &str,
) -> io::Result<TokioIo<hyper::upgrade::Upgraded>> {
    let stream = connect_with_autostart(cfg, tls_client).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| io::Error::other(format!("HTTP handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(HOST, cfg.endpoint.host_header())
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, UPGRADE_PROTO);
    if let Some(tok) = &cfg.token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| io::Error::other(e.to_string()))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(format!("HTTP upgrade request failed: {e}")))?;

    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
            .to_bytes();
        return Err(decode_http_error(status, &bytes));
    }

    let upgraded = hyper::upgrade::on(resp)
        .await
        .map_err(|e| io::Error::other(format!("HTTP upgrade failed: {e}")))?;
    Ok(TokioIo::new(upgraded))
}

fn decode_http_error(status: StatusCode, bytes: &[u8]) -> io::Error {
    if let Ok(err) = serde_json::from_slice::<ApiError>(bytes) {
        return err.into_io();
    }
    let text = String::from_utf8_lossy(bytes).trim().to_owned();
    let msg = if text.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {text}")
    };
    let kind = match status {
        StatusCode::NOT_FOUND => io::ErrorKind::NotFound,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => io::ErrorKind::PermissionDenied,
        StatusCode::CONFLICT => io::ErrorKind::AlreadyExists,
        StatusCode::BAD_REQUEST => io::ErrorKind::InvalidInput,
        StatusCode::GATEWAY_TIMEOUT => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, msg)
}

// ---------------------------------------------------------------------------
// Async osbx-proto framing helpers (for upgraded streams over Unix/TCP/TLS)
// ---------------------------------------------------------------------------

/// Write one `osbx-proto` frame asynchronously.
pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    w: &mut W,
    ty: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > osbx_proto::MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let mut head = [0u8; 5];
    head[0] = ty;
    head[1..].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    w.flush().await
}

/// Read one `osbx-proto` frame asynchronously (`Ok(None)` on clean EOF).
pub async fn read_frame_async<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 5];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(head[1..].try_into().unwrap()) as usize;
    if len > osbx_proto::MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some((head[0], payload)))
}
