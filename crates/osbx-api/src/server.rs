//! Shared multi-listener HTTP/1.1 + Upgrade server helper for `osbxd` and `osbx-secretsd`.

use crate::http::{ApiBody, unauthorized_response};
use crate::tls::{build_server_config, check_bearer_auth};
use crate::transport::{Endpoint, LocalAddr, LocalListener};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

/// One listener specification for a daemon.
#[derive(Clone)]
pub enum ListenTarget {
    /// Local IPC (`AF_UNIX` on Unix, Named Pipe on Windows).
    LocalIpc {
        /// IPC address.
        addr: LocalAddr,
        /// Optional bearer token (normally `None` for local user-private IPC).
        token: Option<String>,
    },
    /// TCP listener (plaintext or TLS).
    Tcp {
        /// Bind address (`0.0.0.0:7443`, `127.0.0.1:0`, etc.).
        addr: String,
        /// Optional TLS server config (`Some` for HTTPS, `None` for plaintext HTTP).
        tls: Option<Arc<rustls::ServerConfig>>,
        /// Required bearer token for non-local listeners.
        token: Option<String>,
    },
}

/// Bound listener ready to serve connections.
pub enum BoundListener {
    /// Local IPC listener.
    LocalIpc {
        /// Display address.
        addr: LocalAddr,
        /// Underlying listener.
        listener: LocalListener,
        /// Optional bearer token.
        token: Option<String>,
    },
    /// Bound TCP listener.
    Tcp {
        /// Actual bound socket address (resolves port `0`).
        local_addr: SocketAddr,
        /// Underlying TCP listener.
        listener: TcpListener,
        /// Optional TLS acceptor.
        tls: Option<TlsAcceptor>,
        /// Optional bearer token.
        token: Option<String>,
    },
}

impl BoundListener {
    /// Actual bound [`Endpoint`] (useful in tests binding port `0`).
    pub fn endpoint(&self) -> Endpoint {
        match self {
            Self::LocalIpc { addr, .. } => Endpoint::LocalIpc(addr.clone()),
            Self::Tcp {
                local_addr, tls, ..
            } => Endpoint::Http {
                addr: local_addr.to_string(),
                host: local_addr.ip().to_string(),
                tls: tls.is_some(),
            },
        }
    }

    /// Bind a [`ListenTarget`].
    pub async fn bind(target: ListenTarget) -> io::Result<Self> {
        match target {
            ListenTarget::LocalIpc { addr, token } => {
                let listener = LocalListener::bind(&addr)?;
                Ok(Self::LocalIpc {
                    addr,
                    listener,
                    token,
                })
            }
            ListenTarget::Tcp { addr, tls, token } => {
                let listener = TcpListener::bind(&addr).await?;
                let local_addr = listener.local_addr()?;
                let tls = tls.map(TlsAcceptor::from);
                Ok(Self::Tcp {
                    local_addr,
                    listener,
                    tls,
                    token,
                })
            }
        }
    }
}

/// Build a [`ListenTarget`] from a CLI `--listen` URL (`unix://`, `npipe://`, `https://`, `http://`),
/// enforcing fail-closed TLS + Bearer token requirements on network listeners.
pub fn parse_listen_target(
    raw: &str,
    token: Option<String>,
    tls_pem: Option<(&str, &str)>,
    allow_insecure_http: bool,
) -> io::Result<ListenTarget> {
    let ep = Endpoint::parse(raw)?;
    match ep {
        Endpoint::LocalIpc(addr) => Ok(ListenTarget::LocalIpc { addr, token: None }),
        Endpoint::Http { ref addr, tls, .. } => {
            if !tls && !ep.is_loopback_or_local() && !allow_insecure_http {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing plaintext http:// listener on non-loopback {raw:?} (use https:// or pass --allow-insecure-http)"
                    ),
                ));
            }
            if token.as_deref().is_none_or(str::is_empty) && (!ep.is_loopback_or_local() || tls) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "network listener {raw:?} requires a bearer token (--token, --token-file, or --generate-token)"
                    ),
                ));
            }
            let tls_cfg = if tls {
                let (cert, key) = tls_pem.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "https:// listener {raw:?} requires TLS credentials (--tls-cert/--tls-key or --tls-self-signed)"
                        ),
                    )
                })?;
                Some(build_server_config(cert, key)?)
            } else {
                None
            };
            Ok(ListenTarget::Tcp {
                addr: addr.clone(),
                tls: tls_cfg,
                token,
            })
        }
    }
}

/// Serve one [`BoundListener`] until `shutdown` resolves (or forever if `shutdown` is `None`).
pub async fn serve_bound<F, Fut>(
    listener: BoundListener,
    handler: Arc<F>,
    shutdown: Option<oneshot::Receiver<()>>,
) -> io::Result<()>
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<ApiBody>> + Send + 'static,
{
    match listener {
        BoundListener::LocalIpc {
            mut listener,
            token,
            ..
        } => {
            let token = Arc::new(token);
            let mut shutdown = shutdown;
            loop {
                let stream = match shutdown.as_mut() {
                    Some(rx) => tokio::select! {
                        _ = rx => return Ok(()),
                        res = listener.accept() => res?,
                    },
                    None => listener.accept().await?,
                };
                let handler = handler.clone();
                let token = token.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let handler = handler.clone();
                        let token = token.clone();
                        async move {
                            if !check_bearer_auth(req.headers(), token.as_deref()) {
                                return Ok::<_, Infallible>(unauthorized_response());
                            }
                            Ok::<_, Infallible>((handler)(req).await)
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades()
                        .await;
                });
            }
        }
        BoundListener::Tcp {
            listener,
            tls,
            token,
            ..
        } => {
            let token = Arc::new(token);
            let mut shutdown = shutdown;
            loop {
                let (tcp, _) = match shutdown.as_mut() {
                    Some(rx) => tokio::select! {
                        _ = rx => return Ok(()),
                        res = listener.accept() => res?,
                    },
                    None => listener.accept().await?,
                };
                let _ = tcp.set_nodelay(true);
                let handler = handler.clone();
                let token = token.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let handler = handler.clone();
                        let token = token.clone();
                        async move {
                            if !check_bearer_auth(req.headers(), token.as_deref()) {
                                return Ok::<_, Infallible>(unauthorized_response());
                            }
                            Ok::<_, Infallible>((handler)(req).await)
                        }
                    });
                    if let Some(acceptor) = tls {
                        if let Ok(tls_stream) = acceptor.accept(tcp).await {
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(tls_stream), svc)
                                .with_upgrades()
                                .await;
                        }
                    } else {
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tcp), svc)
                            .with_upgrades()
                            .await;
                    }
                });
            }
        }
    }
}
