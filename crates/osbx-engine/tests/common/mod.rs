//! Shared test harness for `osbx-engine` integration tests: locates the workspace `osbx` CLI
//! and `osbx-secretsd` binaries and spawns isolated `osbxd` + `osbx-secretsd` child processes
//! scoped to each test's temporary `OSBX_HOME` (cleaned up on `Drop`).

#![allow(dead_code)]

use osbx_api::transport::{ClientConfig, Endpoint, default_engine_ipc, default_secrets_ipc};
use osbx_api::{EngineClient, SecretsClient};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Return the path to the `osbx` CLI binary (building `osbx-cli` once if not yet beside `osbxd`).
pub fn osbx_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let osbxd = PathBuf::from(env!("CARGO_BIN_EXE_osbxd"));
        let dir = osbxd.parent().expect("osbxd binary has parent dir");
        let name = if cfg!(windows) { "osbx.exe" } else { "osbx" };
        let path = dir.join(name);
        if !path.is_file() {
            let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
            let status = Command::new(env!("CARGO"))
                .args(["build", "--manifest-path"])
                .arg(&manifest)
                .args(["-p", "osbx-cli"])
                .status()
                .expect("build osbx-cli for engine integration tests");
            assert!(status.success(), "cargo build -p osbx-cli failed");
        }
        assert!(path.is_file(), "expected osbx binary at {}", path.display());
        path
    })
}

/// Return the path to the `osbx-secretsd` binary (building it once if not yet beside `osbxd`).
pub fn secretsd_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let osbxd = PathBuf::from(env!("CARGO_BIN_EXE_osbxd"));
        let dir = osbxd.parent().expect("osbxd binary has parent dir");
        let name = if cfg!(windows) {
            "osbx-secretsd.exe"
        } else {
            "osbx-secretsd"
        };
        let path = dir.join(name);
        if !path.is_file() {
            let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
            let status = Command::new(env!("CARGO"))
                .args(["build", "--manifest-path"])
                .arg(&manifest)
                .args(["-p", "osbx-secretsd"])
                .status()
                .expect("build osbx-secretsd for engine integration tests");
            assert!(status.success(), "cargo build -p osbx-secretsd failed");
        }
        assert!(
            path.is_file(),
            "expected osbx-secretsd binary at {}",
            path.display()
        );
        path
    })
}

/// Isolated `osbxd` + `osbx-secretsd` child daemons bound to `home`'s default local IPC endpoints.
/// Killed and reaped cleanly on `Drop`.
pub struct LocalDaemons {
    engine: Child,
    secrets: Child,
}

impl LocalDaemons {
    /// Start isolated `osbxd` and `osbx-secretsd` daemons for `home` with optional extra env vars.
    pub fn start(home: &Path, extra_env: &[(&str, &str)]) -> Self {
        std::fs::create_dir_all(home).unwrap();
        let secrets_ipc = default_secrets_ipc(home);
        let engine_ipc = default_engine_ipc(home);

        let secrets = Command::new(secretsd_bin())
            .env("OSBX_HOME", home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn osbx-secretsd");

        let sec_client = SecretsClient::new(ClientConfig {
            endpoint: Endpoint::LocalIpc(secrets_ipc),
            token: None,
            tls_ca_pem: None,
            allow_insecure_http: false,
            auto_start: None,
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if sec_client.health().is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            sec_client.health().is_ok(),
            "osbx-secretsd failed to start for {}",
            home.display()
        );

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_osbxd"));
        cmd.arg("serve")
            .env("OSBX_HOME", home)
            .env("OSBX_SECRETSD_BIN", secretsd_bin())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let engine = cmd.spawn().expect("spawn osbxd");

        let eng_client = EngineClient::new(ClientConfig {
            endpoint: Endpoint::LocalIpc(engine_ipc),
            token: None,
            tls_ca_pem: None,
            allow_insecure_http: false,
            auto_start: None,
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if eng_client.health().is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            eng_client.health().is_ok(),
            "osbxd failed to start for {}",
            home.display()
        );

        Self { engine, secrets }
    }
}

impl Drop for LocalDaemons {
    fn drop(&mut self) {
        let _ = self.engine.kill();
        let _ = self.engine.wait();
        let _ = self.secrets.kill();
        let _ = self.secrets.wait();
    }
}
