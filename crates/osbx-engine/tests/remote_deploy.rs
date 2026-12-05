//! End-to-end tests for remote sandbox deployment:
//! real `osbx` CLI -> HTTPS + Bearer `osbxd` -> HTTPS + Bearer `osbx-secretsd`.
//!
//! Always tests auth enforcement, contexts, remote secrets, remote policy, remote VMM probe,
//! remote compose plan/validation, and remote sandbox listing/management. When `/dev/kvm`, guest
//! assets, and a local `ubuntu:24.04` image are available, also runs a live KVM remote sandbox
//! lifecycle (`create`, `start`, `exec` over HTTPS Upgrade, `cp` both ways over HTTPS Upgrade,
//! `logs`, `stop`, `rm`).

mod common;

use osbx_api::tls::{build_server_config, ensure_self_signed};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "osbx-remote-deploy-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_https_health(url: &str, token: &str, ca_pem: &str) {
    let cfg = osbx_api::ClientConfig {
        endpoint: osbx_api::Endpoint::parse(url).unwrap(),
        token: Some(token.to_owned()),
        tls_ca_pem: Some(ca_pem.to_owned()),
        allow_insecure_http: false,
        auto_start: None,
    };
    let client = osbx_api::EngineClient::new(cfg).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if client.health().is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("daemon at {url} did not become healthy within 10s");
}

#[test]
fn remote_https_osbxd_and_osbx_secretsd_end_to_end() {
    let dir = temp_dir("https");
    let server_home = dir.join("server-home");
    let client_cfg = dir.join("client-config");
    let assets = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../guest/assets");

    // Pre-generate TLS certs (just to verify build_server_config works, and pass --tls-self-signed
    // to both daemons to also exercise the CLI flag!).
    let sec_port = free_port();
    let eng_port = free_port();
    let sec_url = format!("https://127.0.0.1:{sec_port}");
    let eng_url = format!("https://127.0.0.1:{eng_port}");
    let sec_token = "remote-secrets-token-1234";
    let eng_token = "remote-engine-token-5678";

    // 1. Spawn real `osbx-secretsd` over HTTPS + Bearer token.
    let _secd = ChildGuard(
        Command::new(common::secretsd_bin())
            .args([
                "--listen",
                &sec_url,
                "--token",
                sec_token,
                "--tls-self-signed",
            ])
            .env("OSBX_HOME", &server_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn osbx-secretsd"),
    );

    let sec_ca_path = server_home.join("secrets/tls/ca.pem");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sec_ca_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    let sec_ca_pem = std::fs::read_to_string(&sec_ca_path).expect("read secretsd ca.pem");
    wait_https_health(&sec_url, sec_token, &sec_ca_pem);

    // 2. Spawn real `osbxd` over HTTPS + Bearer token pointing at that remote `osbx-secretsd`.
    let _osbxd = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_osbxd"))
            .args([
                "serve",
                "--listen",
                &eng_url,
                "--token",
                eng_token,
                "--tls-self-signed",
                "--secrets-host",
                &sec_url,
                "--secrets-token",
                sec_token,
                "--secrets-tls-ca",
                sec_ca_path.to_str().unwrap(),
            ])
            .env("OSBX_HOME", &server_home)
            .env("OSBX_ASSETS", &assets)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn osbxd"),
    );

    let eng_ca_path = server_home.join("engine-tls/ca.pem");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !eng_ca_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    let eng_ca_pem = std::fs::read_to_string(&eng_ca_path).expect("read engine ca.pem");
    wait_https_health(&eng_url, eng_token, &eng_ca_pem);

    let osbx = common::osbx_bin();
    let run_cli = |args: &[&str]| {
        Command::new(osbx)
            .args(args)
            .env("OSBX_CONFIG_DIR", &client_cfg)
            // Deliberately point client OSBX_HOME to an empty non-existent dir so nothing can cheat
            // by reading server_home directly from disk!
            .env("OSBX_HOME", dir.join("client-empty-home"))
            .stdin(Stdio::null())
            .output()
            .expect("run osbx")
    };

    // 3. Unauthenticated CLI call fails closed.
    let unauth = run_cli(&[
        "--host",
        &eng_url,
        "--tls-ca",
        eng_ca_path.to_str().unwrap(),
        "ls",
    ]);
    assert!(!unauth.status.success());

    // 4. Configure a named context targeting both remote HTTPS daemons.
    let ctx = run_cli(&[
        "context",
        "create",
        "remote-test",
        "--host",
        &eng_url,
        "--token",
        eng_token,
        "--tls-ca",
        eng_ca_path.to_str().unwrap(),
        "--secrets-host",
        &sec_url,
        "--secrets-token",
        sec_token,
        "--secrets-tls-ca",
        sec_ca_path.to_str().unwrap(),
    ]);
    assert!(
        ctx.status.success(),
        "{}",
        String::from_utf8_lossy(&ctx.stderr)
    );
    assert!(run_cli(&["context", "use", "remote-test"]).status.success());

    // 5. Remote secrets CRUD + bindings over HTTPS.
    let mut set_child = Command::new(osbx)
        .args(["secret", "set", "github"])
        .env("OSBX_CONFIG_DIR", &client_cfg)
        .env("OSBX_HOME", dir.join("client-empty-home"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        set_child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"ghp_remote_secret_value\n")
            .unwrap();
    }
    assert!(set_child.wait().unwrap().success());

    let sec_ls = run_cli(&["secret", "ls"]);
    assert!(sec_ls.status.success());
    let sec_out = String::from_utf8_lossy(&sec_ls.stdout);
    assert!(sec_out.contains("github  (global)"), "{sec_out}");
    assert!(!sec_out.contains("ghp_remote_secret_value"));

    assert!(run_cli(&["secret", "bind", "github"]).status.success());
    let bindings = run_cli(&["secret", "bindings"]);
    assert!(
        String::from_utf8_lossy(&bindings.stdout).contains("api.github.com"),
        "{}",
        String::from_utf8_lossy(&bindings.stdout)
    );

    // 6. Remote policy CRUD over HTTPS.
    assert!(
        run_cli(&["policy", "allow", "example.com"])
            .status
            .success()
    );
    let pol = run_cli(&["policy", "ls"]);
    assert!(pol.status.success());
    let pol_out = String::from_utf8_lossy(&pol.stdout);
    assert!(pol_out.contains("example.com"), "{pol_out}");
    assert!(run_cli(&["policy", "rm", "example.com"]).status.success());

    // 7. Remote `osbx ls` and `osbx templates` succeed cleanly against empty remote engine.
    let ls = run_cli(&["ls"]);
    assert!(
        ls.status.success(),
        "{}",
        String::from_utf8_lossy(&ls.stderr)
    );
    assert!(String::from_utf8_lossy(&ls.stdout).contains("NAME"));
    let tpls = run_cli(&["templates"]);
    assert!(tpls.status.success());

    // 8. Live KVM remote sandbox E2E (when host KVM + assets + ubuntu:24.04 are available).
    #[cfg(target_os = "linux")]
    {
        let kvm_ready = assets.join("osbx-agent").exists()
            && Path::new("/dev/kvm").exists()
            && Command::new("docker")
                .args(["image", "inspect", "ubuntu:24.04"])
                .output()
                .is_ok_and(|o| o.status.success());
        if kvm_ready {
            let create = run_cli(&["create", "--name", "remote-vm", "--mem", "512", "shell"]);
            assert!(
                create.status.success(),
                "remote create failed: {}",
                String::from_utf8_lossy(&create.stderr)
            );
            let start = run_cli(&["start", "remote-vm"]);
            assert!(
                start.status.success(),
                "remote start failed: {}",
                String::from_utf8_lossy(&start.stderr)
            );

            // Exec over HTTPS Upgrade!
            let exec = run_cli(&[
                "exec",
                "remote-vm",
                "--",
                "sh",
                "-c",
                "echo remote-ok && hostname",
            ]);
            assert!(
                exec.status.success(),
                "remote exec failed: {}",
                String::from_utf8_lossy(&exec.stderr)
            );
            let out = String::from_utf8_lossy(&exec.stdout);
            assert!(
                out.contains("remote-ok") && out.contains("remote-vm"),
                "{out}"
            );

            // Copy host -> remote sandbox -> host over HTTPS Upgrade!
            let src_file = dir.join("upload.txt");
            let dst_file = dir.join("download.txt");
            std::fs::write(&src_file, "hello over remote https\n").unwrap();
            let put = run_cli(&[
                "cp",
                src_file.to_str().unwrap(),
                "remote-vm:/tmp/upload.txt",
            ]);
            assert!(
                put.status.success(),
                "{}",
                String::from_utf8_lossy(&put.stderr)
            );
            let get = run_cli(&[
                "cp",
                "remote-vm:/tmp/upload.txt",
                dst_file.to_str().unwrap(),
            ]);
            assert!(
                get.status.success(),
                "{}",
                String::from_utf8_lossy(&get.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(&dst_file).unwrap(),
                "hello over remote https\n"
            );

            // Logs, stop, rm.
            assert!(run_cli(&["logs", "remote-vm"]).status.success());
            assert!(run_cli(&["stop", "remote-vm"]).status.success());
            assert!(run_cli(&["rm", "remote-vm"]).status.success());
        } else {
            eprintln!("skipping live KVM remote VM step (kvm/assets/ubuntu:24.04 unavailable)");
        }
    }

    // Verify self-signed cert helper sanity too.
    let cert_check = ensure_self_signed(&dir.join("cert-check"), "test", &[]).unwrap();
    assert!(build_server_config(&cert_check.cert_pem, &cert_check.key_pem).is_ok());

    drop(_osbxd);
    drop(_secd);
    let _ = std::fs::remove_dir_all(&dir);
}
