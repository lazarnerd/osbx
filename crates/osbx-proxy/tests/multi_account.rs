//! Integration tests for multi-account `Proxy-Authorization` credential routing and
//! host-owned per-subscription OAuth token isolation in `osbx-proxy`.

use osbx_policy::{PolicySet, Preset};
use osbx_proxy::{
    Ca, ConnectFuture, Credentials, OAuthSpec, OAuthTokens, ProxyConfig, Upstream, serve,
};
use osbx_secrets::InjectRule;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct LocalUpstream(SocketAddr);
impl Upstream for LocalUpstream {
    fn connect<'a>(&'a self, _host: &'a str, _port: u16) -> ConnectFuture<'a> {
        let addr = self.0;
        Box::pin(async move { TcpStream::connect(addr).await })
    }
}

struct MultiAccountCreds {
    api_keys: BTreeMap<String, String>,
    allowed: Vec<String>,
    oauth: Mutex<BTreeMap<String, OAuthTokens>>,
}

impl MultiAccountCreds {
    fn is_allowed(&self, service: &str, account: Option<&str>) -> bool {
        match account {
            Some(a) => self.allowed.iter().any(|g| g == &format!("{service}:{a}")),
            None => self.allowed.iter().any(|g| g == service),
        }
    }
}

impl Credentials for MultiAccountCreds {
    fn for_host(&self, host: &str) -> Option<(Vec<InjectRule>, String)> {
        self.for_host_account(host, None)
    }

    fn for_host_account(
        &self,
        host: &str,
        account: Option<&str>,
    ) -> Option<(Vec<InjectRule>, String)> {
        if host != "api.anthropic.com" || !self.is_allowed("anthropic", account) {
            return None;
        }
        let key = match account {
            Some(a) => format!("anthropic:{a}"),
            None => "anthropic".into(),
        };
        let secret = self.api_keys.get(&key)?.clone();
        Some((
            vec![InjectRule {
                domain: "api.anthropic.com".into(),
                header: "x-api-key".into(),
                format: "%s".into(),
                basic_user: None,
            }],
            secret,
        ))
    }

    fn oauth_for_host(&self, host: &str) -> Option<OAuthSpec> {
        self.oauth_for_host_account(host, None)
    }

    fn oauth_for_host_account(&self, host: &str, account: Option<&str>) -> Option<OAuthSpec> {
        if !self.is_allowed("anthropic", account) {
            return None;
        }
        if host == "platform.claude.com" || host == "api.anthropic.com" {
            Some(OAuthSpec {
                service: "anthropic".into(),
                token_host: "platform.claude.com".into(),
                token_path: "/v1/oauth/token".into(),
                resource_hosts: vec!["api.anthropic.com".into()],
                access_sentinel: "proxy-managed-access".into(),
                refresh_sentinel: "proxy-managed-refresh".into(),
            })
        } else {
            None
        }
    }

    fn oauth_tokens_account(&self, service: &str, account: Option<&str>) -> Option<OAuthTokens> {
        if !self.is_allowed(service, account) {
            return None;
        }
        let key = match account {
            Some(a) => format!("{service}:{a}"),
            None => service.to_owned(),
        };
        self.oauth.lock().unwrap().get(&key).cloned()
    }

    fn oauth_save_account(&self, service: &str, account: Option<&str>, tokens: &OAuthTokens) {
        if !self.is_allowed(service, account) {
            return;
        }
        let key = match account {
            Some(a) => format!("{service}:{a}"),
            None => service.to_owned(),
        };
        self.oauth.lock().unwrap().insert(key, tokens.clone());
    }
}

fn client_tls_trusting(ca: &Ca) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert_der()).unwrap();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

fn encode_basic(user: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let src = format!("{user}:");
    let b = src.as_bytes();
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let n0 = chunk[0];
        let n1 = chunk.get(1).copied().unwrap_or(0);
        let n2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(n0 >> 2) as usize] as char);
        out.push(TABLE[(((n0 & 0x03) << 4) | (n1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((n1 & 0x0f) << 2) | (n2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

async fn https_via_proxy(
    proxy_addr: SocketAddr,
    ca: &Ca,
    host: &str,
    account: Option<&str>,
    raw_http_req: &str,
) -> String {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let auth_hdr = account
        .map(|a| format!("Proxy-Authorization: Basic {}\r\n", encode_basic(a)))
        .unwrap_or_default();
    let connect = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{auth_hdr}\r\n");
    stream.write_all(connect.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&buf[..n])
    );
    let connector = TlsConnector::from(client_tls_trusting(ca));
    let mut tls = connector
        .connect(host.to_owned().try_into().unwrap(), stream)
        .await
        .unwrap();
    tls.write_all(raw_http_req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await;
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test]
async fn proxy_routes_multiple_subscriptions_and_blocks_ungranted_account() {
    let (up_cert, up_key) = Ca::generate_pem("fake-upstream-ca").unwrap();
    let up_ca = Arc::new(Ca::from_pem(&up_cert, &up_key).unwrap());
    let (sb_cert, sb_key) = Ca::generate_pem("sandbox-ca").unwrap();
    let sb_ca = Arc::new(Ca::from_pem(&sb_cert, &sb_key).unwrap());

    // Fake upstream HTTPS server that handles both OAuth token issuance and API header echoing.
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_ca_clone = up_ca.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = up_listener.accept().await else {
                break;
            };
            let up_ca = up_ca_clone.clone();
            tokio::spawn(async move {
                // Determine server cert via SNI? Simplify: generate cert with both SANs via Ca.
                let acceptor = TlsAcceptor::from(up_ca.server_config("api.anthropic.com").unwrap());
                // Use single-host cert for api.anthropic.com; token exchange tested on a second server below.
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut req_buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut req_buf).await else {
                    return;
                };
                let req_str = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    req_str.len(),
                    req_str
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let creds = Arc::new(MultiAccountCreds {
        api_keys: BTreeMap::from([
            ("anthropic:personal".into(), "REAL_KEY_PERSONAL".into()),
            ("anthropic:work".into(), "REAL_KEY_WORK".into()),
            ("anthropic:secret-admin".into(), "REAL_KEY_FORBIDDEN".into()),
        ]),
        // Only `personal` and `work` are granted to this sandbox; `secret-admin` is NOT granted!
        allowed: vec!["anthropic:personal".into(), "anthropic:work".into()],
        oauth: Mutex::new(BTreeMap::from([
            (
                "anthropic:personal".into(),
                OAuthTokens {
                    access_token: "REAL_OAUTH_PERSONAL".into(),
                    refresh_token: Some("REF_PERSONAL".into()),
                    expires_at_ms: None,
                    scopes: vec![],
                },
            ),
            (
                "anthropic:work".into(),
                OAuthTokens {
                    access_token: "REAL_OAUTH_WORK".into(),
                    refresh_token: Some("REF_WORK".into()),
                    expires_at_ms: None,
                    scopes: vec![],
                },
            ),
        ])),
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let cfg = Arc::new(ProxyConfig {
        sandbox: "relay".into(),
        policy: Arc::new(RwLock::new(PolicySet::new(Preset::Balanced))),
        credentials: creds,
        upstream: Arc::new(LocalUpstream(up_addr)),
        ca: sb_ca.clone(),
        client_tls: client_tls_trusting(&up_ca),
        approve: None,
        events: None,
    });
    tokio::spawn(async move {
        let _ = serve(proxy_listener, cfg).await;
    });

    let api_req = "GET /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: proxy-managed\r\nAuthorization: Bearer proxy-managed-access\r\nConnection: close\r\n\r\n";

    // 1. Account `personal` receives REAL_KEY_PERSONAL and REAL_OAUTH_PERSONAL.
    let resp_personal = https_via_proxy(
        proxy_addr,
        &sb_ca,
        "api.anthropic.com",
        Some("personal"),
        api_req,
    )
    .await;
    assert!(
        resp_personal.contains("REAL_KEY_PERSONAL"),
        "{resp_personal}"
    );
    assert!(
        resp_personal.contains("REAL_OAUTH_PERSONAL"),
        "{resp_personal}"
    );
    assert!(!resp_personal.contains("REAL_KEY_WORK"));
    assert!(!resp_personal.contains("REAL_OAUTH_WORK"));

    // 2. Account `work` receives REAL_KEY_WORK and REAL_OAUTH_WORK.
    let resp_work = https_via_proxy(
        proxy_addr,
        &sb_ca,
        "api.anthropic.com",
        Some("work"),
        api_req,
    )
    .await;
    assert!(resp_work.contains("REAL_KEY_WORK"), "{resp_work}");
    assert!(resp_work.contains("REAL_OAUTH_WORK"), "{resp_work}");
    assert!(!resp_work.contains("REAL_KEY_PERSONAL"));

    // 3. Ungranted account `secret-admin` is NOT intercepted for credentials and never receives REAL_KEY_FORBIDDEN.
    let resp_denied = https_via_proxy(
        proxy_addr,
        &up_ca,
        "api.anthropic.com",
        Some("secret-admin"),
        api_req,
    )
    .await;
    assert!(!resp_denied.contains("REAL_KEY_FORBIDDEN"), "{resp_denied}");
    assert!(resp_denied.contains("proxy-managed"), "{resp_denied}");
}

#[tokio::test]
async fn proxy_captures_oauth_tokens_per_account_and_returns_sentinels() {
    let (up_cert, up_key) = Ca::generate_pem("fake-oauth-upstream-ca").unwrap();
    let up_ca = Arc::new(Ca::from_pem(&up_cert, &up_key).unwrap());
    let (sb_cert, sb_key) = Ca::generate_pem("sandbox-oauth-ca").unwrap();
    let sb_ca = Arc::new(Ca::from_pem(&sb_cert, &sb_key).unwrap());

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_ca_clone = up_ca.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = up_listener.accept().await else {
                break;
            };
            let up_ca = up_ca_clone.clone();
            tokio::spawn(async move {
                let acceptor =
                    TlsAcceptor::from(up_ca.server_config("platform.claude.com").unwrap());
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut req_buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut req_buf).await else {
                    return;
                };
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let tag = if req_str.contains("code=code-work") {
                    "WORK"
                } else if req_str.contains("code=code-admin") {
                    "ADMIN"
                } else {
                    "PERSONAL"
                };
                let body = format!(
                    r#"{{"access_token":"REAL_AT_{tag}","refresh_token":"REAL_RT_{tag}","expires_in":3600}}"#
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let creds = Arc::new(MultiAccountCreds {
        api_keys: BTreeMap::new(),
        allowed: vec!["anthropic:personal".into(), "anthropic:work".into()],
        oauth: Mutex::new(BTreeMap::new()),
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let cfg = Arc::new(ProxyConfig {
        sandbox: "relay".into(),
        policy: Arc::new(RwLock::new(PolicySet::new(Preset::Balanced))),
        credentials: creds.clone(),
        upstream: Arc::new(LocalUpstream(up_addr)),
        ca: sb_ca.clone(),
        client_tls: client_tls_trusting(&up_ca),
        approve: None,
        events: None,
    });
    tokio::spawn(async move {
        let _ = serve(proxy_listener, cfg).await;
    });

    let make_req = |code: &str| {
        let body = format!("grant_type=authorization_code&code={code}");
        format!(
            "POST /v1/oauth/token HTTP/1.1\r\nHost: platform.claude.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    };

    // 1. Login for `personal` stores real tokens on host and returns sentinels to the guest.
    let resp_personal = https_via_proxy(
        proxy_addr,
        &sb_ca,
        "platform.claude.com",
        Some("personal"),
        &make_req("code-personal"),
    )
    .await;
    assert!(
        resp_personal.contains("proxy-managed-access"),
        "{resp_personal}"
    );
    assert!(
        resp_personal.contains("proxy-managed-refresh"),
        "{resp_personal}"
    );
    assert!(
        !resp_personal.contains("REAL_AT_PERSONAL"),
        "{resp_personal}"
    );
    assert!(
        !resp_personal.contains("REAL_RT_PERSONAL"),
        "{resp_personal}"
    );

    // 2. Login for `work` stores into its own `anthropic:work` slot without touching `personal`.
    let resp_work = https_via_proxy(
        proxy_addr,
        &sb_ca,
        "platform.claude.com",
        Some("work"),
        &make_req("code-work"),
    )
    .await;
    assert!(resp_work.contains("proxy-managed-access"), "{resp_work}");
    assert!(!resp_work.contains("REAL_AT_WORK"), "{resp_work}");

    // 3. Ungranted `secret-admin` is never saved into host storage.
    let _resp_admin = https_via_proxy(
        proxy_addr,
        &up_ca,
        "platform.claude.com",
        Some("secret-admin"),
        &make_req("code-admin"),
    )
    .await;

    let stored = creds.oauth.lock().unwrap();
    assert_eq!(
        stored
            .get("anthropic:personal")
            .map(|t| t.access_token.as_str()),
        Some("REAL_AT_PERSONAL")
    );
    assert_eq!(
        stored
            .get("anthropic:work")
            .map(|t| t.access_token.as_str()),
        Some("REAL_AT_WORK")
    );
    assert!(
        !stored.contains_key("anthropic:secret-admin"),
        "ungranted account must not write to host credential store"
    );
}
