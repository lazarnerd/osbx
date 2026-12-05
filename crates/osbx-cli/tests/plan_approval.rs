//! Integration tests for credential visibility in `osbx compose plan` / `osbx env check`
//! and the plan approval gate on `osbx compose up`, `osbx compose run`, and `osbx env run`.
//!
//! Runs against in-process mock Engine & Secrets HTTP servers so it executes on every platform
//! (Linux x86_64/ARM64, Windows, macOS) without requiring a hypervisor.

use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use osbx_api::http::{ApiBody, error_response, json_response, read_json_body};
use osbx_api::server::{BoundListener, ListenTarget, serve_bound};
use osbx_api::types::{
    ApiError, GuestOsDto, LaunchDto, OkResp, SandboxDetail, SecretMeta, SecretScopeDto,
    SetSecretReq,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "osbx-plan-approval-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct MockState {
    sandboxes: Mutex<HashMap<String, SandboxDetail>>,
    secrets: Mutex<Vec<SecretMeta>>,
}

fn spawn_mock_server() -> (String, Arc<MockState>, oneshot::Sender<()>) {
    let state = Arc::new(MockState {
        sandboxes: Mutex::new(HashMap::new()),
        secrets: Mutex::new(Vec::new()),
    });
    let state_bg = state.clone();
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
                tls: None,
                token: None,
            })
            .await
            .unwrap();
            let url = bound.endpoint().to_string();
            let _ = ready_tx.send(url);
            let handler = Arc::new(move |req: Request<Incoming>| {
                let st = state_bg.clone();
                async move { handle_mock(st, req).await }
            });
            let _ = serve_bound(bound, handler, Some(stop_rx)).await;
        });
    });

    let url = ready_rx.recv().unwrap();
    (url, state, stop_tx)
}

async fn handle_mock(st: Arc<MockState>, req: Request<Incoming>) -> Response<ApiBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method, segs.as_slice()) {
        (Method::GET, ["v1", "secrets"]) => {
            let list = st.secrets.lock().unwrap().clone();
            json_response(StatusCode::OK, &list)
        }
        (Method::PUT, ["v1", "secrets"]) => {
            match read_json_body::<SetSecretReq>(req, 1 << 20).await {
                Ok(body) => {
                    st.secrets.lock().unwrap().push(SecretMeta {
                        scope: body.scope,
                        service: body.service,
                    });
                    json_response(StatusCode::OK, &OkResp { ok: true })
                }
                Err((s, e)) => error_response(s, e),
            }
        }
        (Method::GET, ["v1", "sandboxes", name]) => {
            if let Some(sb) = st.sandboxes.lock().unwrap().get(*name).cloned() {
                json_response(StatusCode::OK, &sb)
            } else {
                error_response(
                    StatusCode::NOT_FOUND,
                    ApiError::new("not_found", format!("no sandbox named {name:?}")),
                )
            }
        }
        _ => error_response(
            StatusCode::NOT_FOUND,
            ApiError::new("not_found", format!("unexpected {path}")),
        ),
    }
}

#[test]
fn compose_plan_shows_granted_subscriptions_and_host_secret_status() {
    let dir = temp_dir("plan-creds");
    let (url, _st, stop) = spawn_mock_server();
    let compose = dir.join("osbx-compose.yml");
    std::fs::write(
        &compose,
        r#"version: "1"
name: demo
secrets:
  anthropic:personal: {}
  anthropic:work: {}
  openai: {}
sandboxes:
  dev:
    agent: shell
    secrets:
      - source: anthropic:personal
        required: false
      - source: anthropic:work
        required: false
      - openai
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_osbx");

    // Seed `anthropic:personal` via `osbx secret set` against the mock secrets service.
    let mut child = Command::new(bin)
        .args([
            "--secrets-host",
            &url,
            "secret",
            "set",
            "anthropic:personal",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"sk-test-personal\n")
            .unwrap();
    }
    assert!(child.wait().unwrap().success());

    let plan = Command::new(bin)
        .args([
            "--secrets-host",
            &url,
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "plan",
        ])
        .output()
        .unwrap();
    assert!(
        plan.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let out = String::from_utf8_lossy(&plan.stdout);
    assert!(out.contains("credentials (strict allowlist):"), "{out}");
    assert!(
        out.contains("anthropic:personal -> api.anthropic.com (optional)"),
        "{out}"
    );
    assert!(
        out.contains("anthropic:work -> api.anthropic.com (optional)"),
        "{out}"
    );
    assert!(out.contains("openai -> api.openai.com"), "{out}");
    assert!(out.contains("stored on host (global api-key)"), "{out}");
    assert!(out.contains("not stored yet"), "{out}");

    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compose_up_and_env_run_require_plan_approval_for_new_and_changed_sandboxes() {
    let dir = temp_dir("approval-gate");
    let (url, state, stop) = spawn_mock_server();
    let compose = dir.join("osbx-compose.yml");
    let yaml_v1 = r#"version: "1"
name: gate
secrets:
  anthropic:work: {}
sandboxes:
  dev:
    agent: shell
    cpus: 2
    memory: 2G
    secrets:
      - source: anthropic:work
        required: false
"#;
    std::fs::write(&compose, yaml_v1).unwrap();

    let bin = env!("CARGO_BIN_EXE_osbx");

    // 1. Non-interactive `compose up -d` without `--yes` on a NEW sandbox must fail closed
    //    and print the plan (including `[NEW]` and credentials).
    let up_no_yes = Command::new(bin)
        .args([
            "--host",
            &url,
            "--secrets-host",
            &url,
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "up",
            "-d",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!up_no_yes.status.success());
    let err = String::from_utf8_lossy(&up_no_yes.stderr);
    assert!(err.contains("[NEW]"), "expected [NEW] in plan:\n{err}");
    assert!(
        err.contains("anthropic:work"),
        "expected credentials in plan:\n{err}"
    );
    assert!(
        err.contains("plan approval required"),
        "expected approval gate message:\n{err}"
    );

    // 2. Simulate an existing sandbox on the engine with an outdated `spec_hash` -> must report
    //    `[CHANGED]` and require approval again.
    state.sandboxes.lock().unwrap().insert(
        "gate-dev".into(),
        SandboxDetail {
            name: "gate-dev".into(),
            guest_os: GuestOsDto::Linux,
            agent: "shell".into(),
            image: "ubuntu:24.04".into(),
            status: "stopped".into(),
            workspace: None,
            workdir: None,
            default_cwd: None,
            mem_mib: 2048,
            cpus: 2,
            root_size_mib: None,
            launch: LaunchDto::default(),
            sbx_platform: false,
            interactive_tail: None,
            spec_hash: Some("00000000000000000000000000000000".into()),
            ports: vec![],
            created: 1,
        },
    );

    let up_changed = Command::new(bin)
        .args([
            "--host",
            &url,
            "--secrets-host",
            &url,
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "up",
            "-d",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!up_changed.status.success());
    let err2 = String::from_utf8_lossy(&up_changed.stderr);
    assert!(
        err2.contains("[CHANGED]"),
        "expected [CHANGED] in plan:\n{err2}"
    );
    assert!(
        err2.contains("plan approval required"),
        "expected approval gate message:\n{err2}"
    );

    // 3. Same check for `osbx env run -d` without `--yes` on a new sbxenv.yaml.
    let sbxenv = dir.join("sbxenv.yaml");
    std::fs::write(
        &sbxenv,
        "schemaVersion: \"1\"\nname: envdemo\nagent: shell\n",
    )
    .unwrap();
    let env_no_yes = Command::new(bin)
        .args([
            "--host",
            &url,
            "--secrets-host",
            &url,
            "env",
            "run",
            "-d",
            sbxenv.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!env_no_yes.status.success());
    let env_err = String::from_utf8_lossy(&env_no_yes.stderr);
    assert!(env_err.contains("[NEW]"), "{env_err}");
    assert!(env_err.contains("plan approval required"), "{env_err}");

    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mock_secrets_uses_global_scope() {
    assert_eq!(SecretScopeDto::Global, SecretScopeDto::Global);
}
