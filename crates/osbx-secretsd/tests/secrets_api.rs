//! Integration tests for `osbx-secretsd` over both local IPC and HTTPS + Bearer authentication.

use osbx_api::SecretsClient;
use osbx_api::server::{BoundListener, ListenTarget, serve_bound};
use osbx_api::tls::{build_server_config, ensure_self_signed};
use osbx_api::transport::{ClientConfig, default_secrets_ipc};
use osbx_api::types::{OAuthTokensDto, SecretScopeDto};
use osbx_secrets::{Refresh, Scope, Source, Stored};
use osbx_secretsd::{SecretsService, handle_request};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::oneshot;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "osbx-secretsd-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn spawn_https_secretsd(
    dir: &std::path::Path,
    token: &str,
) -> (osbx_api::Endpoint, String, oneshot::Sender<()>) {
    let cert = ensure_self_signed(&dir.join("tls"), "osbx-secretsd-test", &[]).unwrap();
    let tls = build_server_config(&cert.cert_pem, &cert.key_pem).unwrap();
    let svc = Arc::new(SecretsService::open(dir.join("secrets"), "0.0.0-test").unwrap());

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = oneshot::channel();
    let tok = token.to_owned();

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
            let ep = bound.endpoint();
            let _ = ready_tx.send(ep);
            let handler = Arc::new(move |req| {
                let svc = svc.clone();
                async move { handle_request(svc, req).await }
            });
            let _ = serve_bound(bound, handler, Some(stop_rx)).await;
        });
    });

    let ep = ready_rx.recv().unwrap();
    (ep, cert.ca_pem, stop_tx)
}

#[test]
fn https_bearer_auth_and_full_secret_lifecycle() {
    let dir = temp_dir("https");
    let token = "test-bearer-secret-token";
    let (ep, ca_pem, stop) = spawn_https_secretsd(&dir, token);

    // Unauthenticated client is rejected with PermissionDenied (401).
    let unauth = SecretsClient::new(ClientConfig {
        endpoint: ep.clone(),
        token: None,
        tls_ca_pem: Some(ca_pem.clone()),
        allow_insecure_http: false,
        auto_start: None,
    })
    .unwrap();
    let err = unauth.list().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

    // Wrong token is rejected.
    let wrong = SecretsClient::new(ClientConfig {
        endpoint: ep.clone(),
        token: Some("wrong-token".into()),
        tls_ca_pem: Some(ca_pem.clone()),
        allow_insecure_http: false,
        auto_start: None,
    })
    .unwrap();
    assert_eq!(
        wrong.list().unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    // Authenticated client succeeds.
    let client = SecretsClient::new(ClientConfig {
        endpoint: ep,
        token: Some(token.into()),
        tls_ca_pem: Some(ca_pem),
        allow_insecure_http: false,
        auto_start: None,
    })
    .unwrap();
    let health = client.health().unwrap();
    assert!(health.ok);
    assert_eq!(health.service, "osbx-secretsd");

    // Set global + sandbox-scoped secrets.
    client
        .set(
            Scope::Global,
            "anthropic",
            Stored {
                source: Source::Value("sk-global".into()),
                refresh: Refresh::Default,
            },
        )
        .unwrap();
    client
        .set(
            Scope::Sandbox("box-a".into()),
            "anthropic",
            Stored {
                source: Source::Value("sk-box-a".into()),
                refresh: Refresh::Default,
            },
        )
        .unwrap();

    // List returns metadata only.
    let list = client.list().unwrap();
    assert_eq!(list.len(), 2);
    assert!(
        list.iter()
            .any(|m| m.scope == SecretScopeDto::Global && m.service == "anthropic")
    );
    assert!(
        list.iter()
            .any(|m| m.scope == SecretScopeDto::Sandbox("box-a".into()) && m.service == "anthropic")
    );

    // Probe checks presence without exposing values.
    let present = client
        .probe("box-a", vec!["anthropic".into(), "missing".into()])
        .unwrap();
    assert_eq!(present, vec!["anthropic"]);

    // Resolve respects sandbox precedence.
    assert_eq!(
        client.resolve("box-a", "anthropic").unwrap().as_deref(),
        Some("sk-box-a")
    );
    assert_eq!(
        client.resolve("box-b", "anthropic").unwrap().as_deref(),
        Some("sk-global")
    );

    // OAuth save + get (unscoped and per-account).
    let tok = OAuthTokensDto {
        access_token: "at-1".into(),
        refresh_token: Some("rt-1".into()),
        expires_at_ms: Some(1_900_000_000_000),
        scopes: vec!["user:inference".into()],
    };
    client
        .oauth_save("anthropic", Some("work"), tok.clone())
        .unwrap();
    assert_eq!(
        client.oauth_get("anthropic", Some("work")).unwrap(),
        Some(tok)
    );
    assert_eq!(client.oauth_get("anthropic", None).unwrap(), None);

    // Bindings lifecycle.
    assert!(!client.get_bindings().unwrap().active);
    client.bind("anthropic", "api-key", &[]).unwrap();
    let b = client.get_bindings().unwrap();
    assert!(b.active);
    assert_eq!(b.entries.len(), 1);
    assert!(
        b.entries[0]
            .domains
            .contains(&"api.anthropic.com".to_owned())
    );
    assert!(client.load_bindings().unwrap().is_some());
    client.unbind("anthropic", None).unwrap();
    assert!(client.get_bindings().unwrap().entries.is_empty());

    // Remove sandbox override -> resolves back to global.
    assert!(
        client
            .remove(Scope::Sandbox("box-a".into()), "anthropic")
            .unwrap()
    );
    assert_eq!(
        client.resolve("box-a", "anthropic").unwrap().as_deref(),
        Some("sk-global")
    );

    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_ipc_works_and_is_safe_from_inside_tokio_runtime() {
    let dir = temp_dir("local-ipc");
    let ipc = default_secrets_ipc(&dir);
    let svc = Arc::new(SecretsService::open(dir.join("secrets"), "0.0.0-test").unwrap());

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = oneshot::channel();
    let ipc_clone = ipc.clone();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let bound = BoundListener::bind(ListenTarget::LocalIpc {
                addr: ipc_clone,
                token: None,
            })
            .await
            .unwrap();
            let _ = ready_tx.send(());
            let handler = Arc::new(move |req| {
                let svc = svc.clone();
                async move { handle_request(svc, req).await }
            });
            let _ = serve_bound(bound, handler, Some(stop_rx)).await;
        });
    });
    ready_rx.recv().unwrap();

    let client = SecretsClient::new(ClientConfig {
        endpoint: osbx_api::Endpoint::LocalIpc(ipc),
        token: None,
        tls_ca_pem: None,
        allow_insecure_http: false,
        auto_start: None,
    })
    .unwrap();
    client
        .set(
            Scope::Global,
            "github",
            Stored {
                source: Source::Value("ghp_test".into()),
                refresh: Refresh::Default,
            },
        )
        .unwrap();

    // Verify calling SecretsClient synchronously from INSIDE a tokio runtime worker thread
    // (exactly how `osbx_proxy::Credentials` invokes it) never panics!
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let val = rt.block_on(async { client.resolve("sb1", "github").unwrap() });
    assert_eq!(val.as_deref(), Some("ghp_test"));

    let _ = stop_tx.send(());
    let _ = std::fs::remove_dir_all(&dir);
}
