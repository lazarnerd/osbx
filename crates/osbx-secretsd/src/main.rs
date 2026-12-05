//! `osbx-secretsd` — standalone secrets service daemon for osbx.

use clap::Parser;
use osbx_api::server::{BoundListener, parse_listen_target, serve_bound};
use osbx_api::tls::{ensure_self_signed, load_or_generate_token};
use osbx_api::transport::{default_secrets_ipc, osbx_home};
use osbx_secretsd::{SecretsService, handle_request};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "osbx-secretsd",
    version = env!("OSBX_BUILD_VERSION"),
    about = "Standalone secrets service daemon for osbx"
)]
struct Args {
    /// Directory storing secrets.json and credentials.yaml (default: $OSBX_HOME/secrets)
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Endpoint(s) to listen on (unix://, npipe://, https://host:port, http://127.0.0.1:port).
    /// Defaults to the per-user local IPC endpoint.
    #[arg(long = "listen")]
    listen: Vec<String>,

    /// Bearer token required on network listeners (or OSBX_SECRETS_TOKEN env var)
    #[arg(long)]
    token: Option<String>,

    /// Read bearer token from this file
    #[arg(long)]
    token_file: Option<PathBuf>,

    /// Generate (or reuse) a random 0600 bearer token at <data-dir>/secrets.token
    #[arg(long)]
    generate_token: bool,

    /// TLS certificate PEM path (for https:// listeners)
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// TLS private key PEM path (for https:// listeners)
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Generate (or reuse) a self-signed TLS certificate in <data-dir>/tls/
    #[arg(long)]
    tls_self_signed: bool,

    /// Additional DNS name or IP SAN for --tls-self-signed (repeatable)
    #[arg(long = "tls-san")]
    tls_san: Vec<String>,

    /// Allow plaintext http:// on non-loopback addresses (unsafe; development only)
    #[arg(long)]
    allow_insecure_http: bool,
}

fn resolve_token(args: &Args, data_dir: &std::path::Path) -> io::Result<Option<String>> {
    if let Some(t) = args
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Some(t.to_owned()));
    }
    if let Ok(t) = std::env::var("OSBX_SECRETS_TOKEN") {
        let t = t.trim().to_owned();
        if !t.is_empty() {
            return Ok(Some(t));
        }
    }
    if let Some(p) = &args.token_file {
        let raw = std::fs::read_to_string(p)?;
        let t = raw.trim().to_owned();
        if t.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("token file {} is empty", p.display()),
            ));
        }
        return Ok(Some(t));
    }
    if args.generate_token {
        let path = data_dir.join("secrets.token");
        let t = load_or_generate_token(&path)?;
        eprintln!("osbx-secretsd: bearer token stored at {}", path.display());
        return Ok(Some(t));
    }
    Ok(None)
}

fn resolve_tls(args: &Args, data_dir: &std::path::Path) -> io::Result<Option<(String, String)>> {
    match (&args.tls_cert, &args.tls_key) {
        (Some(c), Some(k)) => Ok(Some((
            std::fs::read_to_string(c)?,
            std::fs::read_to_string(k)?,
        ))),
        (Some(_), None) | (None, Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-cert and --tls-key must be supplied together",
        )),
        (None, None) if args.tls_self_signed => {
            let cert = ensure_self_signed(&data_dir.join("tls"), "osbx-secretsd", &args.tls_san)?;
            eprintln!(
                "osbx-secretsd: TLS CA {} (sha256: {})",
                cert.ca_path.display(),
                cert.fingerprint_sha256
            );
            Ok(Some((cert.cert_pem, cert.key_pem)))
        }
        (None, None) => Ok(None),
    }
}

fn run(args: Args) -> io::Result<()> {
    let home = osbx_home();
    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(|| home.join("secrets"));
    let svc = Arc::new(SecretsService::open(&data_dir, env!("OSBX_BUILD_VERSION"))?);

    let listens = if args.listen.is_empty() {
        vec![default_secrets_ipc(&home).to_string()]
    } else {
        args.listen.clone()
    };

    let token = resolve_token(&args, &data_dir)?;
    let tls_pair = resolve_tls(&args, &data_dir)?;
    let tls_ref = tls_pair.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));

    let mut targets = Vec::with_capacity(listens.len());
    for l in &listens {
        targets.push(parse_listen_target(
            l,
            token.clone(),
            tls_ref,
            args.allow_insecure_http,
        )?);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let mut handles = Vec::new();
        for target in targets {
            let bound = BoundListener::bind(target).await?;
            eprintln!("osbx-secretsd: listening on {}", bound.endpoint());
            let svc = svc.clone();
            let handler = Arc::new(move |req| {
                let svc = svc.clone();
                async move { handle_request(svc, req).await }
            });
            handles.push(tokio::spawn(async move {
                if let Err(e) = serve_bound(bound, handler, None).await {
                    eprintln!("osbx-secretsd: listener error: {e}");
                }
            }));
        }

        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .map_err(io::Error::other)?;
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        for h in handles {
            h.abort();
        }
        Ok(())
    })
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
