//! Integration tests for `osbx compose pull` and `pull_policy` enforcement against a real local
//! mock OCI v2 registry.

#![cfg(any(target_os = "linux", windows))]

mod common;

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::thread;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "osbx-compose-pull-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

type RouteMap = Arc<RwLock<HashMap<String, (String, Vec<u8>)>>>;

struct MockRegistry {
    addr: std::net::SocketAddr,
    routes: RouteMap,
}

impl MockRegistry {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let routes: RouteMap = Arc::new(RwLock::new(HashMap::new()));
        let routes_bg = routes.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let routes = routes_bg.clone();
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut buf) else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let guard = routes.read().unwrap();
                    if let Some((ct, body)) = guard.get(path) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(body);
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                        );
                    }
                    let _ = stream.flush();
                });
            }
        });
        Self { addr, routes }
    }

    /// Publish a single-layer OCI image under `repo:tag` and return its 16-hex short config ID.
    fn publish(&self, repo: &str, tag: &str, env_marker: &str) -> String {
        let mut layer_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut layer_tar);
            let content = env_marker.as_bytes();
            let mut h = tar::Header::new_ustar();
            h.set_size(content.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "marker.txt", content).unwrap();
            b.finish().unwrap();
        }
        let layer_digest = sha256_digest(&layer_tar);

        let config = format!(
            r#"{{"config":{{"Entrypoint":["/bin/sh"],"Env":["MARKER={env_marker}"],"User":"agent","WorkingDir":"/workspace"}}}}"#
        )
        .into_bytes();
        let config_digest = sha256_digest(&config);

        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer_digest}","size":{}}}]}}"#,
            config.len(),
            layer_tar.len()
        )
        .into_bytes();
        let manifest_digest = sha256_digest(&manifest);

        let mut map = self.routes.write().unwrap();
        map.insert(
            format!("/v2/{repo}/blobs/{config_digest}"),
            ("application/octet-stream".into(), config),
        );
        map.insert(
            format!("/v2/{repo}/blobs/{layer_digest}"),
            ("application/octet-stream".into(), layer_tar),
        );
        map.insert(
            format!("/v2/{repo}/manifests/{tag}"),
            (
                "application/vnd.oci.image.manifest.v1+json".into(),
                manifest.clone(),
            ),
        );
        map.insert(
            format!("/v2/{repo}/manifests/{manifest_digest}"),
            (
                "application/vnd.oci.image.manifest.v1+json".into(),
                manifest,
            ),
        );

        config_digest
            .trim_start_matches("sha256:")
            .chars()
            .take(16)
            .collect()
    }
}

#[test]
fn compose_pull_refreshes_cached_oci_kits_and_honors_pull_policy() {
    let reg = MockRegistry::start();
    let v1_relay = reg.publish("kits/relay", "latest", "relay-v1");
    let v1_gh = reg.publish("kits/gh", "latest", "gh-v1");

    let dir = temp_dir("oci-refresh");
    let home = dir.join("home");
    let compose = dir.join("osbx-compose.yml");
    let relay_ref = format!("{}/kits/relay:latest", reg.addr);
    let gh_ref = format!("{}/kits/gh:latest", reg.addr);

    std::fs::write(
        &compose,
        format!(
            r#"version: "1"
name: pulltest
sandboxes:
  dev:
    agent: relay
    kits:
      - source: "{relay_ref}"
      - source: "{gh_ref}"
  offline:
    profiles: [offline]
    agent: shell
    image: "{}/kits/missing:latest"
    pull_policy: never
"#,
            reg.addr
        ),
    )
    .unwrap();

    let _daemons = common::LocalDaemons::start(&home, &[("OSBX_BUILDER", "native")]);
    let bin = common::osbx_bin();

    // 1. First `osbx compose pull` pulls both kits and caches their blobs & refs.
    let first = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "pull",
        ])
        .env("OSBX_HOME", &home)
        .env("OSBX_BUILDER", "native")
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let out1 = String::from_utf8_lossy(&first.stdout);
    assert!(
        out1.contains(&format!("pulled {relay_ref} ({v1_relay})")),
        "{out1}"
    );
    assert!(
        out1.contains(&format!("pulled {gh_ref} ({v1_gh})")),
        "{out1}"
    );

    // 2. Second `osbx compose pull` without upstream changes reports `up to date`.
    let second = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "pull",
        ])
        .env("OSBX_HOME", &home)
        .env("OSBX_BUILDER", "native")
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let out2 = String::from_utf8_lossy(&second.stdout);
    assert!(
        out2.contains(&format!("up to date {relay_ref} ({v1_relay})")),
        "{out2}"
    );
    assert!(
        out2.contains(&format!("up to date {gh_ref} ({v1_gh})")),
        "{out2}"
    );

    // 3. Publish a new `relay:latest` digest upstream -> `osbx compose pull` refreshes it!
    let v2_relay = reg.publish("kits/relay", "latest", "relay-v2-uid1000");
    assert_ne!(v1_relay, v2_relay);

    let third = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "pull",
        ])
        .env("OSBX_HOME", &home)
        .env("OSBX_BUILDER", "native")
        .output()
        .unwrap();
    assert!(
        third.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&third.stderr)
    );
    let out3 = String::from_utf8_lossy(&third.stdout);
    assert!(
        out3.contains(&format!("updated {relay_ref} ({v1_relay} -> {v2_relay})")),
        "{out3}"
    );
    assert!(
        out3.contains(&format!("up to date {gh_ref} ({v1_gh})")),
        "{out3}"
    );

    // 4. `pull_policy: never` on an uncached image refuses clearly before trying the network.
    let never = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "--profile",
            "offline",
            "up",
            "-d",
            "-y",
            "offline",
        ])
        .env("OSBX_HOME", &home)
        .env("OSBX_BUILDER", "native")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!never.status.success());
    let err_never = String::from_utf8_lossy(&never.stderr);
    assert!(
        err_never.contains("pull_policy is \"never\""),
        "expected pull_policy=never refusal, got:\n{err_never}"
    );

    // 5. `compose pull --ignore-pull-failures` on an unreachable/404 image exits 0 with a warning.
    let ignore = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "--profile",
            "offline",
            "pull",
            "--ignore-pull-failures",
            "offline",
        ])
        .env("OSBX_HOME", &home)
        .env("OSBX_BUILDER", "native")
        .output()
        .unwrap();
    assert!(
        ignore.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ignore.stderr)
    );
    let err_ignore = String::from_utf8_lossy(&ignore.stderr);
    assert!(
        err_ignore.contains("warning: failed to pull"),
        "expected warning on stderr:\n{err_ignore}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
