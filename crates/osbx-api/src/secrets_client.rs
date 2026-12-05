//! Typed client for the standalone `osbx-secretsd` service.
//!
//! Uses a dedicated background worker thread with its own single-thread tokio runtime so callers
//! can safely invoke every method both from synchronous CLI code AND from inside `osbx-proxy`'s
//! async tokio worker threads (via the synchronous `osbx_proxy::Credentials` trait) without
//! nested-runtime panics.

use crate::http::send_json;
use crate::tls::build_client_config;
use crate::transport::{ClientConfig, Endpoint};
use crate::types::{
    BindReq, BindingsResp, HealthResp, OAuthGetReq, OAuthGetResp, OAuthSaveReq, OAuthTokensDto,
    OkResp, ProbeSecretsReq, ProbeSecretsResp, RemoveSecretReq, RemoveSecretResp, ResolveSecretReq,
    ResolveSecretResp, SecretMeta, SecretScopeDto, SetSecretReq, UnbindReq,
};
use hyper::Method;
use std::io;
use std::sync::{Arc, mpsc};

type BoxFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Thread-safe client for `osbx-secretsd`.
#[derive(Clone)]
pub struct SecretsClient {
    cfg: Arc<ClientConfig>,
    tls_client: Option<Arc<rustls::ClientConfig>>,
    tx: tokio::sync::mpsc::UnboundedSender<BoxFuture>,
}

impl SecretsClient {
    /// Create a new secrets client targeting `cfg`.
    pub fn new(cfg: ClientConfig) -> io::Result<Self> {
        cfg.validate()?;
        let tls_client = match &cfg.endpoint {
            Endpoint::Http { tls: true, .. } => {
                Some(build_client_config(cfg.tls_ca_pem.as_deref())?)
            }
            _ => None,
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<BoxFuture>();
        std::thread::Builder::new()
            .name("osbx-secrets-client".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    while let Some(fut) = rx.recv().await {
                        tokio::spawn(fut);
                    }
                });
            })?;
        Ok(Self {
            cfg: Arc::new(cfg),
            tls_client,
            tx,
        })
    }

    /// Configured endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.cfg.endpoint
    }

    fn run<T: Send + 'static>(
        &self,
        f: impl std::future::Future<Output = io::Result<T>> + Send + 'static,
    ) -> io::Result<T> {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let fut: BoxFuture = Box::pin(async move {
            let _ = done_tx.send(f.await);
        });
        self.tx
            .send(fut)
            .map_err(|_| io::Error::other("secrets client worker stopped"))?;
        done_rx
            .recv()
            .map_err(|_| io::Error::other("secrets client worker dropped reply"))?
    }

    /// `GET /v1/health`.
    pub fn health(&self) -> io::Result<HealthResp> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        self.run(
            async move { send_json::<(), _>(&cfg, tls, Method::GET, "/v1/health", None).await },
        )
    }

    /// `GET /v1/secrets` (metadata only; never returns secret values).
    pub fn list(&self) -> io::Result<Vec<SecretMeta>> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        self.run(
            async move { send_json::<(), _>(&cfg, tls, Method::GET, "/v1/secrets", None).await },
        )
    }

    /// `PUT /v1/secrets`.
    pub fn set(
        &self,
        scope: osbx_secrets::Scope,
        service: &str,
        entry: osbx_secrets::Stored,
    ) -> io::Result<()> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = SetSecretReq {
            scope: SecretScopeDto::from(scope),
            service: service.to_owned(),
            entry,
        };
        let _: OkResp =
            self.run(
                async move { send_json(&cfg, tls, Method::PUT, "/v1/secrets", Some(&req)).await },
            )?;
        Ok(())
    }

    /// `DELETE /v1/secrets`.
    pub fn remove(&self, scope: osbx_secrets::Scope, service: &str) -> io::Result<bool> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = RemoveSecretReq {
            scope: SecretScopeDto::from(scope),
            service: service.to_owned(),
        };
        let resp: RemoveSecretResp = self.run(async move {
            send_json(&cfg, tls, Method::DELETE, "/v1/secrets", Some(&req)).await
        })?;
        Ok(resp.removed)
    }

    /// `POST /v1/secrets/probe`: check which keys resolve for `sandbox` without fetching values.
    pub fn probe(&self, sandbox: &str, keys: Vec<String>) -> io::Result<Vec<String>> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = ProbeSecretsReq {
            sandbox: sandbox.to_owned(),
            keys,
        };
        let resp: ProbeSecretsResp = self.run(async move {
            send_json(&cfg, tls, Method::POST, "/v1/secrets/probe", Some(&req)).await
        })?;
        Ok(resp.present)
    }

    /// `POST /v1/secrets/resolve`: resolve the real secret value for `(sandbox, service)`.
    pub fn resolve(&self, sandbox: &str, service: &str) -> io::Result<Option<String>> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = ResolveSecretReq {
            sandbox: sandbox.to_owned(),
            service: service.to_owned(),
        };
        let resp: ResolveSecretResp = self.run(async move {
            send_json(&cfg, tls, Method::POST, "/v1/secrets/resolve", Some(&req)).await
        })?;
        Ok(resp.value)
    }

    /// `POST /v1/secrets/oauth/get`: load stored OAuth tokens.
    pub fn oauth_get(
        &self,
        service: &str,
        account: Option<&str>,
    ) -> io::Result<Option<OAuthTokensDto>> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = OAuthGetReq {
            service: service.to_owned(),
            account: account.map(str::to_owned),
        };
        let resp: OAuthGetResp = self.run(async move {
            send_json(&cfg, tls, Method::POST, "/v1/secrets/oauth/get", Some(&req)).await
        })?;
        Ok(resp.tokens)
    }

    /// `POST /v1/secrets/oauth/save`: persist captured OAuth tokens.
    pub fn oauth_save(
        &self,
        service: &str,
        account: Option<&str>,
        tokens: OAuthTokensDto,
    ) -> io::Result<()> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = OAuthSaveReq {
            service: service.to_owned(),
            account: account.map(str::to_owned),
            tokens,
        };
        let _: OkResp = self.run(async move {
            send_json(
                &cfg,
                tls,
                Method::POST,
                "/v1/secrets/oauth/save",
                Some(&req),
            )
            .await
        })?;
        Ok(())
    }

    /// `GET /v1/bindings`.
    pub fn get_bindings(&self) -> io::Result<BindingsResp> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        self.run(
            async move { send_json::<(), _>(&cfg, tls, Method::GET, "/v1/bindings", None).await },
        )
    }

    /// Fetch and parse [`osbx_secrets::Bindings`] if `credentials.yaml` is active.
    pub fn load_bindings(&self) -> io::Result<Option<osbx_secrets::Bindings>> {
        let resp = self.get_bindings()?;
        if !resp.active {
            return Ok(None);
        }
        let yaml = resp.yaml.unwrap_or_default();
        osbx_secrets::Bindings::from_yaml(&yaml)
            .map(Some)
            .map_err(|e| io::Error::other(format!("bindings YAML from secrets service: {e}")))
    }

    /// `POST /v1/bindings`.
    pub fn bind(&self, service: &str, mechanism: &str, domains: &[String]) -> io::Result<()> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = BindReq {
            service: service.to_owned(),
            mechanism: mechanism.to_owned(),
            domains: domains.to_vec(),
        };
        let _: OkResp = self.run(async move {
            send_json(&cfg, tls, Method::POST, "/v1/bindings", Some(&req)).await
        })?;
        Ok(())
    }

    /// `DELETE /v1/bindings`.
    pub fn unbind(&self, service: &str, mechanism: Option<&str>) -> io::Result<()> {
        let (cfg, tls) = (self.cfg.clone(), self.tls_client.clone());
        let req = UnbindReq {
            service: service.to_owned(),
            mechanism: mechanism.map(str::to_owned),
        };
        let _: OkResp = self.run(async move {
            send_json(&cfg, tls, Method::DELETE, "/v1/bindings", Some(&req)).await
        })?;
        Ok(())
    }
}
