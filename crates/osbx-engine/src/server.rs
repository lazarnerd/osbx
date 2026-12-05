//! HTTP/1.1 + `Upgrade: osbx-proto` daemon router for `osbxd`.

use crate::lifecycle;
use crate::state::control_socket;
use bytes::Bytes;
use hyper::body::Incoming;
use hyper::header::{CONNECTION, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use osbx_api::SecretsClient;
use osbx_api::http::{
    ApiBody, UPGRADE_PROTO, error_response, full_body, io_error_response, json_response,
    ndjson_response, read_json_body, send_ndjson_event,
};
use osbx_api::types::{
    AddPolicyRulesReq, ApiError, ApprovePolicyReq, CreateSandboxReq, HealthResp, LogsResp, OkResp,
    ProgressEvent, PublishPortReq, PullImagesReq, RemovePolicyRuleReq, SaveTemplateReq,
    SetPolicyPresetReq, UpdateSandboxReq, WindowsBuildBaseReq, WindowsBuildReq, WindowsFetchReq,
    WindowsFetchResp, WindowsImportReq,
};
use serde::Serialize;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

const MAX_BODY: usize = 8 << 20;

/// Shared state of the running `osbxd` daemon.
pub struct EngineService {
    /// Client used to talk to `osbx-secretsd`.
    pub secrets: SecretsClient,
    /// Environment variables forwarded to detached `osbxd __supervise` children so they connect
    /// to the same `osbx-secretsd` instance.
    pub secrets_env: Vec<(String, String)>,
    /// Path to the `osbxd` binary spawned for `__supervise`.
    pub supervisor_exe: PathBuf,
    /// Daemon version string.
    pub version: String,
}

fn decode_segment(seg: &str) -> String {
    let mut out = Vec::with_capacity(seg.len());
    let b = seg.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_bool(query: Option<&str>, key: &str) -> bool {
    query.is_some_and(|q| {
        q.split('&').any(|pair| {
            pair.split_once('=')
                .is_some_and(|(k, v)| k == key && (v == "true" || v == "1"))
        })
    })
}

fn spawn_ndjson<T, F>(f: F) -> Response<ApiBody>
where
    T: Serialize + Send + 'static,
    F: FnOnce(&mut dyn FnMut(&str)) -> io::Result<T> + Send + 'static,
{
    let (tx, rx) = mpsc::unbounded_channel::<Bytes>();
    tokio::task::spawn_blocking(move || {
        let mut on_log = |msg: &str| {
            send_ndjson_event(
                &tx,
                &ProgressEvent::<T>::Log {
                    message: msg.to_owned(),
                },
            );
        };
        match f(&mut on_log) {
            Ok(data) => send_ndjson_event(&tx, &ProgressEvent::Result { data }),
            Err(e) => {
                let (_, api_err) = ApiError::from_io(&e);
                send_ndjson_event(
                    &tx,
                    &ProgressEvent::<T>::Error {
                        code: api_err.code,
                        message: api_err.message,
                    },
                );
            }
        }
    });
    ndjson_response(rx)
}

async fn handle_supervisor_upgrade(
    req: Request<Incoming>,
    sandbox_name: String,
    op: &'static str,
) -> Response<ApiBody> {
    let wants_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case(UPGRADE_PROTO));
    if !wants_upgrade {
        return error_response(
            StatusCode::UPGRADE_REQUIRED,
            ApiError::new(
                "invalid_input",
                format!("expected Upgrade: {UPGRADE_PROTO}"),
            ),
        );
    }

    let sock_path = control_socket(&sandbox_name);
    let sup_stream = match connect_supervisor_async(&sock_path, op).await {
        Ok(s) => s,
        Err(e) => {
            return error_response(
                StatusCode::CONFLICT,
                ApiError::new(
                    "not_running",
                    format!("sandbox {sandbox_name:?} is not running ({e})"),
                ),
            );
        }
    };

    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(req).await {
            let mut client = TokioIo::new(upgraded);
            let mut sup = sup_stream;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut sup).await;
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, UPGRADE_PROTO)
        .body(full_body(Bytes::new()))
        .unwrap()
}

#[cfg(unix)]
async fn connect_supervisor_async(
    sock_path: &std::path::Path,
    op: &str,
) -> io::Result<tokio::net::UnixStream> {
    let mut s = tokio::net::UnixStream::connect(sock_path).await?;
    let header = format!("{{\"op\":\"{op}\"}}\n");
    s.write_all(header.as_bytes()).await?;
    Ok(s)
}

#[cfg(windows)]
async fn connect_supervisor_async(
    sock_path: &std::path::Path,
    op: &str,
) -> io::Result<tokio::io::DuplexStream> {
    use std::io::{Read, Write};
    let mut raw = crate::sys::LocalStream::connect(sock_path)?;
    writeln!(raw, "{{\"op\":\"{op}\"}}")?;
    let mut raw_r = raw.try_clone()?;
    let (bridge_a, bridge_b) = tokio::io::duplex(64 * 1024);
    let (mut b_read, mut b_write) = tokio::io::split(bridge_b);

    // Bridge blocking uds_windows::UnixStream to an async tokio::io::DuplexStream.
    let (to_sup_tx, to_sup_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
    let (from_sup_tx, mut from_sup_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);

    std::thread::spawn(move || {
        while let Ok(chunk) = to_sup_rx.recv() {
            if raw.write_all(&chunk).is_err() {
                break;
            }
        }
        let _ = raw.shutdown(std::net::Shutdown::Write);
    });
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match raw_r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if from_sup_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match b_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if to_sup_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some(chunk) = from_sup_rx.recv().await {
            if b_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = b_write.shutdown().await;
    });
    Ok(bridge_a)
}

/// Dispatch one HTTP/1.1 request against `svc`.
pub async fn handle_request(svc: Arc<EngineService>, req: Request<Incoming>) -> Response<ApiBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    match (method, segs.as_slice()) {
        (Method::GET, ["v1", "health"]) => json_response(
            StatusCode::OK,
            &HealthResp {
                ok: true,
                service: "osbxd".into(),
                version: svc.version.clone(),
            },
        ),

        // ---- Sandboxes ----------------------------------------------------
        (Method::GET, ["v1", "sandboxes"]) => {
            match tokio::task::spawn_blocking(lifecycle::list).await {
                Ok(list) => json_response(StatusCode::OK, &list),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "sandboxes"]) => {
            let body: CreateSandboxReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let secrets = svc.secrets.clone();
            spawn_ndjson(move |on_log| lifecycle::create(&body, &secrets, on_log))
        }

        (Method::GET, ["v1", "sandboxes", raw_name]) => {
            let name = decode_segment(raw_name);
            match tokio::task::spawn_blocking(move || lifecycle::inspect(&name)).await {
                Ok(Ok(d)) => json_response(StatusCode::OK, &d),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::PATCH, ["v1", "sandboxes", raw_name]) => {
            let name = decode_segment(raw_name);
            let body: UpdateSandboxReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            match tokio::task::spawn_blocking(move || lifecycle::update(&name, &body)).await {
                Ok(Ok(resp)) => json_response(StatusCode::OK, &resp),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::DELETE, ["v1", "sandboxes", raw_name]) => {
            let name = decode_segment(raw_name);
            let force = query_bool(query.as_deref(), "force");
            match tokio::task::spawn_blocking(move || lifecycle::rm(&name, force)).await {
                Ok(Ok(())) => json_response(StatusCode::OK, &OkResp { ok: true }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "sandboxes", raw_name, "start"]) => {
            let name = decode_segment(raw_name);
            let sup_exe = svc.supervisor_exe.clone();
            let secrets_env = svc.secrets_env.clone();
            spawn_ndjson(move |on_log| {
                lifecycle::start(&name, &sup_exe, &secrets_env, on_log)?;
                Ok(OkResp { ok: true })
            })
        }

        (Method::POST, ["v1", "sandboxes", raw_name, "stop"]) => {
            let name = decode_segment(raw_name);
            match tokio::task::spawn_blocking(move || lifecycle::stop(&name)).await {
                Ok(Ok(())) => json_response(StatusCode::OK, &OkResp { ok: true }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "sandboxes", raw_name, "exec"]) => {
            handle_supervisor_upgrade(req, decode_segment(raw_name), "exec").await
        }
        (Method::POST, ["v1", "sandboxes", raw_name, "cp-put"]) => {
            handle_supervisor_upgrade(req, decode_segment(raw_name), "cp-put").await
        }
        (Method::POST, ["v1", "sandboxes", raw_name, "cp-get"]) => {
            handle_supervisor_upgrade(req, decode_segment(raw_name), "cp-get").await
        }

        (Method::GET, ["v1", "sandboxes", raw_name, "ports"]) => {
            let name = decode_segment(raw_name);
            match tokio::task::spawn_blocking(move || lifecycle::list_ports(&name)).await {
                Ok(Ok(ports)) => json_response(StatusCode::OK, &ports),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "sandboxes", raw_name, "ports"]) => {
            let name = decode_segment(raw_name);
            let body: PublishPortReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            match tokio::task::spawn_blocking(move || {
                lifecycle::publish_port(&name, &body.host, body.guest)
            })
            .await
            {
                Ok(Ok(port)) => json_response(StatusCode::OK, &port),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::GET, ["v1", "sandboxes", raw_name, "logs"]) => {
            let name = decode_segment(raw_name);
            match tokio::task::spawn_blocking(move || lifecycle::logs(&name)).await {
                Ok(Ok(console)) => json_response(StatusCode::OK, &LogsResp { console }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::GET, ["v1", "sandboxes", raw_name, "policy", "pending"]) => {
            let name = decode_segment(raw_name);
            match tokio::task::spawn_blocking(move || lifecycle::policy_pending(&name)).await {
                Ok(Ok(list)) => json_response(StatusCode::OK, &list),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "sandboxes", raw_name, "policy", "approve"]) => {
            let name = decode_segment(raw_name);
            let body: ApprovePolicyReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            match tokio::task::spawn_blocking(move || {
                lifecycle::policy_approve(&name, &body.dests, body.all_sandboxes)
            })
            .await
            {
                Ok(Ok(())) => json_response(StatusCode::OK, &OkResp { ok: true }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        // ---- Templates & Images -------------------------------------------
        (Method::GET, ["v1", "templates"]) => {
            match tokio::task::spawn_blocking(lifecycle::templates).await {
                Ok(list) => json_response(StatusCode::OK, &list),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "templates"]) => {
            let body: SaveTemplateReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            match tokio::task::spawn_blocking(move || {
                lifecycle::save(&body.sandbox, &body.template)
            })
            .await
            {
                Ok(Ok(())) => json_response(StatusCode::CREATED, &OkResp { ok: true }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "images", "pull"]) => {
            let body: PullImagesReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            spawn_ndjson(move |on_log| lifecycle::pull_images(&body, on_log))
        }

        // ---- Policy -------------------------------------------------------
        (Method::GET, ["v1", "policy"]) => {
            match tokio::task::spawn_blocking(lifecycle::policy_get).await {
                Ok(Ok(p)) => json_response(StatusCode::OK, &p),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::PUT, ["v1", "policy", "preset"]) => {
            let body: SetPolicyPresetReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            match tokio::task::spawn_blocking(move || lifecycle::policy_init(&body.preset)).await {
                Ok(Ok(())) => json_response(StatusCode::OK, &OkResp { ok: true }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, ["v1", "policy", "rules"]) => {
            let body: AddPolicyRulesReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            match tokio::task::spawn_blocking(move || {
                lifecycle::policy_add(&body.action, &body.dests, body.sandbox)
            })
            .await
            {
                Ok(Ok(())) => json_response(StatusCode::OK, &OkResp { ok: true }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::DELETE, ["v1", "policy", "rules"]) => {
            let body: RemovePolicyRuleReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            match tokio::task::spawn_blocking(move || {
                lifecycle::policy_rm(&body.dest, body.sandbox)
            })
            .await
            {
                Ok(Ok(())) => json_response(StatusCode::OK, &OkResp { ok: true }),
                Ok(Err(e)) => io_error_response(&e),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        // ---- VMM Probe & Windows Builders ---------------------------------
        (Method::GET, ["v1", "vmm", "probe"]) => {
            let run_guest = query_bool(query.as_deref(), "run_guest");
            let require_nested = query_bool(query.as_deref(), "require_nested");
            match tokio::task::spawn_blocking(move || {
                lifecycle::vmm_probe(run_guest, require_nested)
            })
            .await
            {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::GET, ["v1", "windows", "sources"]) => {
            json_response(StatusCode::OK, &lifecycle::windows_sources())
        }

        (Method::POST, ["v1", "windows", "fetch"]) => {
            let body: WindowsFetchReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            spawn_ndjson(move |_on_log| {
                let path = lifecycle::windows_fetch(&body.source, body.accept_eula)?;
                Ok(WindowsFetchResp { path })
            })
        }

        (Method::POST, ["v1", "windows", "build-base"]) => {
            let body: WindowsBuildBaseReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            spawn_ndjson(move |_on_log| {
                lifecycle::windows_build_base(&body)?;
                Ok(OkResp { ok: true })
            })
        }

        (Method::POST, ["v1", "windows", "import"]) => {
            let body: WindowsImportReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            spawn_ndjson(move |_on_log| {
                lifecycle::windows_import(&body)?;
                Ok(OkResp { ok: true })
            })
        }

        (Method::POST, ["v1", "windows", "build"]) => {
            let body: WindowsBuildReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            spawn_ndjson(move |_on_log| {
                lifecycle::windows_build(&body)?;
                Ok(OkResp { ok: true })
            })
        }

        _ => error_response(
            StatusCode::NOT_FOUND,
            ApiError::new("not_found", format!("unknown endpoint {path}")),
        ),
    }
}
