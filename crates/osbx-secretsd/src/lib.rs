//! Standalone `osbx-secretsd` HTTP/1.1 service library wrapping `osbx-secrets`.
//!
//! Holds the persistent [`osbx_secrets::SecretStore`], dynamic [`osbx_secrets::Resolver`] (with
//! 55-minute TTL cache), and `credentials.yaml` [`osbx_secrets::Bindings`], exposing them over
//! local IPC (`AF_UNIX` / Named Pipes) and HTTPS + Bearer authentication.

use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use osbx_api::http::{ApiBody, error_response, io_error_response, json_response, read_json_body};
use osbx_api::tls::write_private;
use osbx_api::types::{
    ApiError, BindReq, BindingEntryDto, BindingsResp, HealthResp, OAuthGetReq, OAuthGetResp,
    OAuthSaveReq, OAuthTokensDto, OkResp, ProbeSecretsReq, ProbeSecretsResp, RemoveSecretReq,
    RemoveSecretResp, ResolveSecretReq, ResolveSecretResp, SecretMeta, SecretScopeDto,
    SetSecretReq, UnbindReq,
};
use osbx_secrets::{
    Bindings, FileStore, Mechanism, Refresh, Resolver, Scope, SecretStore, Source, StoreError,
    Stored,
};
use serde_json::{Value, json};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const MAX_BODY: usize = 4 << 20;

/// Thin wrapper so `Arc<dyn SecretStore>` can be shared between [`Resolver`] and direct CRUD.
#[derive(Clone)]
struct SharedStore(Arc<dyn SecretStore>);

impl SecretStore for SharedStore {
    fn get(&self, scope: &Scope, service: &str) -> Result<Option<Stored>, StoreError> {
        self.0.get(scope, service)
    }
    fn set(&self, scope: &Scope, service: &str, entry: Stored) -> Result<(), StoreError> {
        self.0.set(scope, service, entry)
    }
    fn remove(&self, scope: &Scope, service: &str) -> Result<bool, StoreError> {
        self.0.remove(scope, service)
    }
    fn list(&self) -> Result<Vec<(Scope, String)>, StoreError> {
        self.0.list()
    }
    fn clear(&self) -> Result<(), StoreError> {
        self.0.clear()
    }
}

/// Core state of the `osbx-secretsd` service.
pub struct SecretsService {
    store: SharedStore,
    resolver: Resolver<SharedStore>,
    bindings_path: PathBuf,
    bindings_lock: Mutex<()>,
    version: String,
}

impl SecretsService {
    /// Open a file-backed secrets service rooted at `data_dir` (`secrets.json` +
    /// `credentials.yaml`).
    pub fn open(data_dir: impl Into<PathBuf>, version: impl Into<String>) -> io::Result<Self> {
        let dir = data_dir.into();
        let store = FileStore::open(&dir).map_err(|e| io::Error::other(e.to_string()))?;
        let bindings_path = dir.join("credentials.yaml");
        Ok(Self::with_store(Arc::new(store), bindings_path, version))
    }

    /// Construct a service with an arbitrary [`SecretStore`] implementation (useful for tests).
    pub fn with_store(
        store: Arc<dyn SecretStore>,
        bindings_path: PathBuf,
        version: impl Into<String>,
    ) -> Self {
        let shared = SharedStore(store);
        let resolver = Resolver::new(shared.clone());
        Self {
            store: shared,
            resolver,
            bindings_path,
            bindings_lock: Mutex::new(()),
            version: version.into(),
        }
    }

    fn load_bindings_unlocked(&self) -> io::Result<Option<(String, Bindings)>> {
        match std::fs::read_to_string(&self.bindings_path) {
            Ok(yaml) => {
                let b = Bindings::from_yaml(&yaml).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}: {e}", self.bindings_path.display()),
                    )
                })?;
                Ok(Some((yaml, b)))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

fn oauth_key(service: &str, account: Option<&str>) -> String {
    match account.map(str::trim).filter(|a| !a.is_empty()) {
        Some(acc) => format!("oauth/{service}:{acc}"),
        None => format!("oauth/{service}"),
    }
}

fn parse_mechanism(s: &str) -> io::Result<Mechanism> {
    match s {
        "api-key" | "apiKey" => Ok(Mechanism::ApiKey),
        "oauth" => Ok(Mechanism::Oauth),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown mechanism {other:?} (api-key | oauth)"),
        )),
    }
}

/// Dispatch one HTTP/1.1 request against `svc`.
pub async fn handle_request(svc: Arc<SecretsService>, req: Request<Incoming>) -> Response<ApiBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    match (method, path.as_str()) {
        (Method::GET, "/v1/health") => json_response(
            StatusCode::OK,
            &HealthResp {
                ok: true,
                service: "osbx-secretsd".into(),
                version: svc.version.clone(),
            },
        ),

        (Method::GET, "/v1/secrets") => match svc.store.list() {
            Ok(mut entries) => {
                entries.sort();
                let list: Vec<SecretMeta> = entries
                    .into_iter()
                    .map(|(scope, service)| SecretMeta {
                        scope: SecretScopeDto::from(scope),
                        service,
                    })
                    .collect();
                json_response(StatusCode::OK, &list)
            }
            Err(e) => error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiError::new("internal", e.to_string()),
            ),
        },

        (Method::PUT, "/v1/secrets") => {
            let body: SetSecretReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let scope = Scope::from(body.scope);
            match svc.store.set(&scope, &body.service, body.entry) {
                Ok(()) => {
                    svc.resolver.invalidate();
                    json_response(StatusCode::OK, &OkResp { ok: true })
                }
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::DELETE, "/v1/secrets") => {
            let body: RemoveSecretReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let scope = Scope::from(body.scope);
            match svc.store.remove(&scope, &body.service) {
                Ok(removed) => {
                    svc.resolver.invalidate();
                    json_response(StatusCode::OK, &RemoveSecretResp { removed })
                }
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, "/v1/secrets/probe") => {
            let body: ProbeSecretsReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let svc_bg = svc.clone();
            let res = tokio::task::spawn_blocking(move || {
                let mut present = Vec::new();
                for k in body.keys {
                    if matches!(svc_bg.resolver.resolve(&body.sandbox, &k), Ok(Some(_))) {
                        present.push(k);
                    }
                }
                ProbeSecretsResp { present }
            })
            .await;
            match res {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, "/v1/secrets/resolve") => {
            let body: ResolveSecretReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let svc_bg = svc.clone();
            let res = tokio::task::spawn_blocking(move || {
                svc_bg.resolver.resolve(&body.sandbox, &body.service)
            })
            .await;
            match res {
                Ok(Ok(value)) => json_response(StatusCode::OK, &ResolveSecretResp { value }),
                Ok(Err(e)) => error_response(
                    StatusCode::BAD_GATEWAY,
                    ApiError::new("resolve_failed", e.to_string()),
                ),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::POST, "/v1/secrets/oauth/get") => {
            let body: OAuthGetReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let key = oauth_key(&body.service, body.account.as_deref());
            let tokens = svc
                .store
                .get(&Scope::Global, &key)
                .ok()
                .flatten()
                .and_then(|entry| match entry.source {
                    Source::Value(raw) => serde_json::from_str::<Value>(&raw).ok(),
                    _ => None,
                })
                .and_then(|v| {
                    Some(OAuthTokensDto {
                        access_token: v["access_token"].as_str()?.to_owned(),
                        refresh_token: v["refresh_token"].as_str().map(str::to_owned),
                        expires_at_ms: v["expires_at_ms"].as_u64(),
                        scopes: v["scopes"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|s| s.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                });
            json_response(StatusCode::OK, &OAuthGetResp { tokens })
        }

        (Method::POST, "/v1/secrets/oauth/save") => {
            let body: OAuthSaveReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let key = oauth_key(&body.service, body.account.as_deref());
            let payload = json!({
                "access_token": body.tokens.access_token,
                "refresh_token": body.tokens.refresh_token,
                "expires_at_ms": body.tokens.expires_at_ms,
                "scopes": body.tokens.scopes,
            });
            let entry = Stored {
                source: Source::Value(payload.to_string()),
                refresh: Refresh::Default,
            };
            match svc.store.set(&Scope::Global, &key, entry) {
                Ok(()) => json_response(StatusCode::OK, &OkResp { ok: true }),
                Err(e) => error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", e.to_string()),
                ),
            }
        }

        (Method::GET, "/v1/bindings") => {
            let _g = svc.bindings_lock.lock().unwrap();
            match svc.load_bindings_unlocked() {
                Ok(None) => json_response(
                    StatusCode::OK,
                    &BindingsResp {
                        active: false,
                        yaml: None,
                        entries: Vec::new(),
                    },
                ),
                Ok(Some((yaml, b))) => {
                    let entries = b
                        .entries()
                        .into_iter()
                        .map(|(service, mech, domains)| BindingEntryDto {
                            service,
                            mechanism: match mech {
                                Mechanism::ApiKey => "api-key".into(),
                                Mechanism::Oauth => "oauth".into(),
                            },
                            domains,
                        })
                        .collect();
                    json_response(
                        StatusCode::OK,
                        &BindingsResp {
                            active: true,
                            yaml: Some(yaml),
                            entries,
                        },
                    )
                }
                Err(e) => io_error_response(&e),
            }
        }

        (Method::POST, "/v1/bindings") => {
            let body: BindReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let mech = match parse_mechanism(&body.mechanism) {
                Ok(m) => m,
                Err(e) => return io_error_response(&e),
            };
            let doms: Vec<String> = if body.domains.is_empty() && mech == Mechanism::ApiKey {
                match osbx_secrets::find_service(&body.service) {
                    Some(s) => s.inject_rules().into_iter().map(|r| r.domain).collect(),
                    None => {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            ApiError::new(
                                "invalid_input",
                                format!(
                                    "service {:?} is not built-in: pass at least one --domain",
                                    body.service
                                ),
                            ),
                        );
                    }
                }
            } else if body.domains.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    ApiError::new("invalid_input", "pass at least one --domain"),
                );
            } else {
                body.domains
            };
            for d in &doms {
                if let Err(e) = d.parse::<osbx_policy::Destination>() {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        ApiError::new("invalid_input", format!("domain {d:?}: {e}")),
                    );
                }
            }
            let _g = svc.bindings_lock.lock().unwrap();
            let mut bindings = match svc.load_bindings_unlocked() {
                Ok(Some((_, b))) => b,
                Ok(None) => Bindings::default(),
                Err(e) => return io_error_response(&e),
            };
            let refs: Vec<&str> = doms.iter().map(String::as_str).collect();
            bindings.approve(&body.service, mech, &refs);
            if let Err(e) = write_private(&svc.bindings_path, bindings.to_yaml().as_bytes()) {
                return io_error_response(&e);
            }
            json_response(StatusCode::OK, &OkResp { ok: true })
        }

        (Method::DELETE, "/v1/bindings") => {
            let body: UnbindReq = match read_json_body(req, MAX_BODY).await {
                Ok(b) => b,
                Err((st, e)) => return error_response(st, e),
            };
            let mech = match body.mechanism.as_deref().map(parse_mechanism).transpose() {
                Ok(m) => m,
                Err(e) => return io_error_response(&e),
            };
            let _g = svc.bindings_lock.lock().unwrap();
            let mut bindings = match svc.load_bindings_unlocked() {
                Ok(Some((_, b))) => b,
                Ok(None) => Bindings::default(),
                Err(e) => return io_error_response(&e),
            };
            if !bindings.revoke(&body.service, mech) {
                return error_response(
                    StatusCode::NOT_FOUND,
                    ApiError::new(
                        "not_found",
                        format!("no binding for service {:?}", body.service),
                    ),
                );
            }
            if let Err(e) = write_private(&svc.bindings_path, bindings.to_yaml().as_bytes()) {
                return io_error_response(&e);
            }
            json_response(StatusCode::OK, &OkResp { ok: true })
        }

        _ => error_response(
            StatusCode::NOT_FOUND,
            ApiError::new("not_found", format!("unknown endpoint {path}")),
        ),
    }
}
