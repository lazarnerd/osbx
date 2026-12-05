//! Portable integration tests for `osbx` CLI against an in-process HTTPS + Bearer mock
//! engine server (`Upgrade: osbx-proto` exec, NDJSON progress streaming, named contexts, remote
//! workspace & compose validation). Runs on Linux, Windows, macOS, and ARM64.

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::header::{CONNECTION, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use osbx_api::http::{
    ApiBody, UPGRADE_PROTO, error_response, full_body, json_response, ndjson_response,
    read_frame_async, read_json_body, send_ndjson_event, write_frame_async,
};
use osbx_api::server::{BoundListener, ListenTarget, serve_bound};
use osbx_api::tls::{build_server_config, ensure_self_signed};
use osbx_api::types::{
    ApiError, CreateSandboxReq, CreateSandboxResp, GuestOsDto, HealthResp, LaunchDto, OkResp,
    ProgressEvent, SandboxDetail, SandboxSummary, VmmProbeResp,
};
use osbx_proto::{EXEC, EXIT, ExecRequest, STDOUT};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "osbx-cli-remote-mock-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct MockEngine {
    created: Mutex<Vec<CreateSandboxReq>>,
}

fn spawn_https_mock(
    dir: &std::path::Path,
    token: &str,
) -> (String, PathBuf, Arc<MockEngine>, oneshot::Sender<()>) {
    let cert = ensure_self_signed(&dir.join("tls"), "osbxd-mock", &[]).unwrap();
    let tls = build_server_config(&cert.cert_pem, &cert.key_pem).unwrap();
    let state = Arc::new(MockEngine {
        created: Mutex::new(Vec::new()),
    });
    let state_bg = state.clone();
    let tok = token.to_owned();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = oneshot::channel();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let bound = BoundListener::bind(ListenTarget::Tcp {
                addr: "127.0.0.1:0".into(),
                tls: Some(tls),
                token: Some(tok),
            })
            .await
            .unwrap();
            let url = bound.endpoint().to_string();
            let _ = ready_tx.send(url);
            let handler = Arc::new(move |req: Request<Incoming>| {
                let st = state_bg.clone();
                async move { handle_mock_engine(st, req).await }
            });
            let _ = serve_bound(bound, handler, Some(stop_rx)).await;
        });
    });

    let url = ready_rx.recv().unwrap();
    (url, cert.ca_path, state, stop_tx)
}

async fn handle_mock_engine(st: Arc<MockEngine>, req: Request<Incoming>) -> Response<ApiBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    match (method, segs.as_slice()) {
        (Method::GET, ["v1", "health"]) => json_response(
            StatusCode::OK,
            &HealthResp {
                ok: true,
                service: "osbxd".into(),
                version: "0.0.0-mock".into(),
            },
        ),
        (Method::GET, ["v1", "sandboxes"]) => {
            let list: Vec<SandboxSummary> = st
                .created
                .lock()
                .unwrap()
                .iter()
                .map(|r| SandboxSummary {
                    name: r.name.clone().unwrap_or_else(|| "sb".into()),
                    guest_os: GuestOsDto::Linux,
                    agent: r.agent.clone(),
                    image: r.image.clone().unwrap_or_else(|| "ubuntu:24.04".into()),
                    status: "running".into(),
                    workspace: None,
                    spec_hash: r.spec_hash.clone(),
                    created: 1,
                })
                .collect();
            json_response(StatusCode::OK, &list)
        }
        (Method::GET, ["v1", "sandboxes", name]) => {
            let found = st
                .created
                .lock()
                .unwrap()
                .iter()
                .find(|r| r.name.as_deref() == Some(*name))
                .cloned();
            match found {
                Some(r) => json_response(
                    StatusCode::OK,
                    &SandboxDetail {
                        name: (*name).to_owned(),
                        guest_os: GuestOsDto::Linux,
                        agent: r.agent,
                        image: r.image.unwrap_or_else(|| "ubuntu:24.04".into()),
                        status: "running".into(),
                        workspace: None,
                        workdir: r.workdir,
                        default_cwd: Some("/workspace".into()),
                        mem_mib: r.mem_mib,
                        cpus: r.cpus,
                        root_size_mib: r.root_size_mib,
                        launch: LaunchDto {
                            argv: vec!["/bin/sh".into()],
                            ..Default::default()
                        },
                        sbx_platform: false,
                        interactive_tail: None,
                        spec_hash: r.spec_hash,
                        ports: vec![],
                        created: 1,
                    },
                ),
                None => error_response(
                    StatusCode::NOT_FOUND,
                    ApiError::new("not_found", format!("no sandbox {name}")),
                ),
            }
        }
        (Method::POST, ["v1", "sandboxes"]) => {
            let body: CreateSandboxReq = match read_json_body(req, 1 << 20).await {
                Ok(b) => b,
                Err((s, e)) => return error_response(s, e),
            };
            let name = body.name.clone().unwrap_or_else(|| "remote-sb".into());
            st.created.lock().unwrap().push(body);
            let (tx, rx) = mpsc::unbounded_channel();
            send_ndjson_event(
                &tx,
                &ProgressEvent::<CreateSandboxResp>::Log {
                    message: format!("mock: provisioning {name} ..."),
                },
            );
            send_ndjson_event(
                &tx,
                &ProgressEvent::Result {
                    data: CreateSandboxResp { name },
                },
            );
            ndjson_response(rx)
        }
        (Method::POST, ["v1", "sandboxes", _name, "start"]) => {
            json_response(StatusCode::OK, &OkResp { ok: true })
        }
        (Method::POST, ["v1", "sandboxes", _name, "exec"]) => {
            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    let mut io = TokioIo::new(upgraded);
                    if let Ok(Some((EXEC, payload))) = read_frame_async(&mut io).await
                        && let Ok(exec_req) = serde_json::from_slice::<ExecRequest>(&payload)
                    {
                        let out = format!("remote-exec:{}\n", exec_req.argv.join(" "));
                        let _ = write_frame_async(&mut io, STDOUT, out.as_bytes()).await;
                        let _ = write_frame_async(&mut io, EXIT, &0i32.to_le_bytes()).await;
                        let _ = io.shutdown().await;
                        // Drain remaining client bytes (e.g. STDIN_EOF) until peer close so
                        // Windows does not emit TCP RST (WSAECONNRESET 10054) while the client
                        // is still reading STDOUT/EXIT.
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                            let mut drain = [0u8; 256];
                            while matches!(io.read(&mut drain).await, Ok(n) if n > 0) {}
                        })
                        .await;
                    }
                }
            });
            Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(CONNECTION, "Upgrade")
                .header(UPGRADE, UPGRADE_PROTO)
                .body(full_body(Bytes::new()))
                .unwrap()
        }
        (Method::GET, ["v1", "vmm", "probe"]) => json_response(
            StatusCode::OK,
            &VmmProbeResp {
                ok: true,
                report: "=> kvm@1 grantable        : yes\n".into(),
            },
        ),
        _ => error_response(
            StatusCode::NOT_FOUND,
            ApiError::new("not_found", format!("unexpected {path}")),
        ),
    }
}

#[test]
fn remote_https_context_create_exec_upgrade_and_auth_enforcement() {
    let dir = temp_dir("e2e");
    let cfg_dir = dir.join("config");
    let token = "super-secret-remote-token";
    let (url, ca_path, state, stop) = spawn_https_mock(&dir, token);
    let bin = env!("CARGO_BIN_EXE_osbx");

    // 1. Unauthenticated request is rejected.
    let unauth = Command::new(bin)
        .args(["--host", &url, "--tls-ca", ca_path.to_str().unwrap(), "ls"])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .output()
        .unwrap();
    assert!(!unauth.status.success());

    // 2. Save a named context and switch to it.
    let ctx_create = Command::new(bin)
        .args([
            "context",
            "create",
            "prod",
            "--host",
            &url,
            "--token",
            token,
            "--tls-ca",
            ca_path.to_str().unwrap(),
        ])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .output()
        .unwrap();
    assert!(
        ctx_create.status.success(),
        "{}",
        String::from_utf8_lossy(&ctx_create.stderr)
    );
    let ctx_use = Command::new(bin)
        .args(["context", "use", "prod"])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .output()
        .unwrap();
    assert!(ctx_use.status.success());

    // `context show` redacts the bearer token.
    let ctx_show = Command::new(bin)
        .args(["context", "show"])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .output()
        .unwrap();
    let show_out = String::from_utf8_lossy(&ctx_show.stdout);
    assert!(show_out.contains("<redacted>"), "{show_out}");
    assert!(!show_out.contains(token), "token leaked in context show!");

    // 3. `osbx vmm probe` runs remotely via the active context.
    let probe = Command::new(bin)
        .args(["vmm", "probe"])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .output()
        .unwrap();
    assert!(
        probe.status.success(),
        "{}",
        String::from_utf8_lossy(&probe.stderr)
    );
    assert!(
        String::from_utf8_lossy(&probe.stdout).contains("kvm@1 grantable"),
        "{}",
        String::from_utf8_lossy(&probe.stdout)
    );

    // 4. `osbx create --name r1 shell` defaults to mountless (`no_workspace = true`) on remote
    //    and streams NDJSON progress logs to stderr.
    let create = Command::new(bin)
        .args(["create", "--name", "r1", "shell"])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&create.stdout).trim(), "r1");
    assert!(
        String::from_utf8_lossy(&create.stderr).contains("mock: provisioning r1"),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    {
        let created = state.created.lock().unwrap();
        assert_eq!(created.len(), 1);
        assert!(created[0].no_workspace);
        assert!(created[0].workspace.is_none());
    }

    // 5. `osbx exec r1 -- echo hello world` streams over HTTPS `Upgrade: osbx-proto`.
    let exec = Command::new(bin)
        .args(["exec", "r1", "--", "echo", "hello", "world"])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        exec.status.success(),
        "{}",
        String::from_utf8_lossy(&exec.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&exec.stdout),
        "remote-exec:echo hello world\n"
    );

    // 6. Remote `compose up` rejects local bind mounts clearly before creating anything.
    let compose_file = dir.join("osbx-compose.yml");
    std::fs::write(
        &compose_file,
        "version: \"1\"\nname: rdemo\nsandboxes:\n  dev:\n    agent: shell\n    volumes:\n      - .:/workspace\n",
    )
    .unwrap();
    let bad_compose = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose_file.to_str().unwrap(),
            "up",
            "-d",
            "-y",
        ])
        .env("OSBX_CONFIG_DIR", &cfg_dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!bad_compose.status.success());
    assert!(
        String::from_utf8_lossy(&bad_compose.stderr).contains("not supported on remote engines"),
        "{}",
        String::from_utf8_lossy(&bad_compose.stderr)
    );

    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}
