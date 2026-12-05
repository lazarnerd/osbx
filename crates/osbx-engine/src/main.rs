//! `osbxd` — osbx sandbox engine daemon and per-sandbox supervisor.

use clap::{Args, Parser, Subcommand};
use osbx_api::SecretsClient;
use osbx_api::server::{BoundListener, parse_listen_target, serve_bound};
use osbx_api::tls::{ensure_self_signed, load_or_generate_token};
use osbx_api::transport::{ClientConfig, Endpoint, default_engine_ipc, osbx_home};
use osbx_engine::{EngineService, handle_request, supervisor};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "osbxd",
    version = env!("OSBX_BUILD_VERSION"),
    about = "osbx sandbox engine daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Args, Clone, Debug, Default)]
struct ServeArgs {
    /// Endpoint(s) to listen on (unix://, npipe://, https://host:port, http://127.0.0.1:port).
    /// Defaults to the per-user local IPC endpoint.
    #[arg(long = "listen")]
    listen: Vec<String>,

    /// Bearer token required on network listeners (or OSBX_ENGINE_TOKEN env var)
    #[arg(long)]
    token: Option<String>,

    /// Read bearer token from this file
    #[arg(long)]
    token_file: Option<PathBuf>,

    /// Generate (or reuse) a random 0600 bearer token at $OSBX_HOME/engine.token
    #[arg(long)]
    generate_token: bool,

    /// TLS certificate PEM path (for https:// listeners)
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// TLS private key PEM path (for https:// listeners)
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Generate (or reuse) a self-signed TLS CA + server cert in $OSBX_HOME/engine-tls/
    #[arg(long)]
    tls_self_signed: bool,

    /// Additional DNS name or IP SAN for --tls-self-signed (repeatable)
    #[arg(long = "tls-san")]
    tls_san: Vec<String>,

    /// Allow plaintext http:// on non-loopback addresses (unsafe; development only)
    #[arg(long)]
    allow_insecure_http: bool,

    /// Standalone osbx-secretsd endpoint URL (default: local IPC with auto-start; or OSBX_SECRETS_HOST)
    #[arg(long)]
    secrets_host: Option<String>,

    /// Bearer token for remote osbx-secretsd (or OSBX_SECRETS_TOKEN)
    #[arg(long)]
    secrets_token: Option<String>,

    /// Custom CA PEM path for remote osbx-secretsd (or OSBX_SECRETS_TLS_CA)
    #[arg(long)]
    secrets_tls_ca: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the engine API daemon (default)
    Serve(ServeArgs),
    /// Internal: run the per-sandbox supervisor
    #[command(name = "__supervise", hide = true)]
    Supervise {
        /// Sandbox name
        name: String,
    },
    /// Low-level VMM debug tools
    Vmm {
        #[command(subcommand)]
        command: VmmCmd,
    },
}

#[derive(Subcommand)]
enum VmmCmd {
    /// Boot a Linux kernel in a fresh microVM on this host
    Boot {
        /// bzImage kernel
        #[arg(long)]
        kernel: PathBuf,
        /// initramfs (cpio, optionally gzip)
        #[arg(long)]
        initrd: Option<PathBuf>,
        /// Extra kernel arguments
        #[arg(long, default_value = "")]
        append: String,
        /// Guest RAM in MiB
        #[arg(long, default_value_t = 256)]
        mem: usize,
        /// Kill the guest after this many seconds (0 = never)
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        /// Interactive: forward stdin to the guest console (adds osbx.mode=shell)
        #[arg(long)]
        interactive: bool,
    },
}

fn resolve_engine_token(args: &ServeArgs, home: &Path) -> io::Result<Option<String>> {
    if let Some(t) = args
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Some(t.to_owned()));
    }
    if let Ok(t) = std::env::var("OSBX_ENGINE_TOKEN") {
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
        let path = home.join("engine.token");
        let t = load_or_generate_token(&path)?;
        eprintln!("osbxd: bearer token stored at {}", path.display());
        return Ok(Some(t));
    }
    Ok(None)
}

fn resolve_tls(args: &ServeArgs, home: &Path) -> io::Result<Option<(String, String)>> {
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
            let cert = ensure_self_signed(&home.join("engine-tls"), "osbxd", &args.tls_san)?;
            eprintln!(
                "osbxd: TLS CA {} (sha256: {})",
                cert.ca_path.display(),
                cert.fingerprint_sha256
            );
            Ok(Some((cert.cert_pem, cert.key_pem)))
        }
        (None, None) => Ok(None),
    }
}

fn resolve_secrets_client(
    host_opt: Option<&str>,
    token_opt: Option<&str>,
    ca_path_opt: Option<&Path>,
    home: &Path,
) -> io::Result<(SecretsClient, Vec<(String, String)>)> {
    let host = host_opt
        .map(str::to_owned)
        .or_else(|| std::env::var("OSBX_SECRETS_HOST").ok())
        .filter(|s| !s.trim().is_empty());
    let token = token_opt
        .map(str::to_owned)
        .or_else(|| std::env::var("OSBX_SECRETS_TOKEN").ok())
        .filter(|s| !s.trim().is_empty());
    let ca_path = ca_path_opt
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("OSBX_SECRETS_TLS_CA").map(PathBuf::from))
        .filter(|p| !p.as_os_str().is_empty());

    let mut env = vec![("OSBX_HOME".into(), home.to_string_lossy().into_owned())];
    if let Some(a) = std::env::var_os("OSBX_ASSETS") {
        env.push(("OSBX_ASSETS".into(), a.to_string_lossy().into_owned()));
    }
    if let Some(b) = std::env::var_os("OSBX_SECRETSD_BIN") {
        env.push(("OSBX_SECRETSD_BIN".into(), b.to_string_lossy().into_owned()));
    }

    let cfg = if let Some(h) = host {
        let tls_ca_pem = ca_path.as_ref().map(std::fs::read_to_string).transpose()?;
        env.push(("OSBX_SECRETS_HOST".into(), h.clone()));
        if let Some(t) = &token {
            env.push(("OSBX_SECRETS_TOKEN".into(), t.clone()));
        }
        if let Some(p) = &ca_path {
            env.push((
                "OSBX_SECRETS_TLS_CA".into(),
                p.to_string_lossy().into_owned(),
            ));
        }
        ClientConfig {
            endpoint: Endpoint::parse(&h)?,
            token,
            tls_ca_pem,
            allow_insecure_http: false,
            auto_start: None,
        }
    } else {
        ClientConfig::local_secrets(home)
    };

    Ok((SecretsClient::new(cfg)?, env))
}

fn run_serve(args: ServeArgs) -> io::Result<()> {
    let home = osbx_home();
    let (secrets, secrets_env) = resolve_secrets_client(
        args.secrets_host.as_deref(),
        args.secrets_token.as_deref(),
        args.secrets_tls_ca.as_deref(),
        &home,
    )?;
    let supervisor_exe = std::env::current_exe()?;
    let svc = Arc::new(EngineService {
        secrets,
        secrets_env,
        supervisor_exe,
        version: env!("OSBX_BUILD_VERSION").to_owned(),
    });

    let listens = if args.listen.is_empty() {
        vec![default_engine_ipc(&home).to_string()]
    } else {
        args.listen.clone()
    };

    let token = resolve_engine_token(&args, &home)?;
    let tls_pair = resolve_tls(&args, &home)?;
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
            eprintln!("osbxd: listening on {}", bound.endpoint());
            let svc = svc.clone();
            let handler = Arc::new(move |req| {
                let svc = svc.clone();
                async move { handle_request(svc, req).await }
            });
            handles.push(tokio::spawn(async move {
                if let Err(e) = serve_bound(bound, handler, None).await {
                    eprintln!("osbxd: listener error: {e}");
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

fn vmm_boot(
    kernel: PathBuf,
    initrd: Option<PathBuf>,
    append: &str,
    mem: usize,
    timeout: u64,
    interactive: bool,
) -> ExitCode {
    let mut cmdline = String::from(
        "console=ttyS0 earlyprintk=serial,ttyS0 reboot=k panic=1 acpi=off pci=off nokaslr tsc=reliable i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd",
    );
    if interactive {
        cmdline += " osbx.mode=shell";
    }
    if !append.is_empty() {
        cmdline.push(' ');
        cmdline.push_str(append);
    }
    let cfg = osbx_vmm::BootConfig {
        kernel,
        initrd,
        cmdline,
        mem_mib: mem,
        cpus: 1,
        timeout: (timeout > 0).then(|| std::time::Duration::from_secs(timeout)),
        echo: true,
        stdin: interactive,
        disks: vec![],
        vsock_cid: None,
        shares: vec![],
    };
    match osbx_vmm::boot_linux(&cfg) {
        Ok(out) => {
            eprintln!("\n[osbxd] guest ended: {:?}", out.exit);
            if out.exit == osbx_vmm::ExitReason::GuestReset {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli
        .command
        .unwrap_or_else(|| Cmd::Serve(ServeArgs::default()))
    {
        Cmd::Serve(args) => run_serve(args),
        Cmd::Supervise { name } => {
            let home = osbx_home();
            resolve_secrets_client(None, None, None, &home)
                .and_then(|(secrets, _)| supervisor::supervise(&name, &secrets))
        }
        Cmd::Vmm {
            command:
                VmmCmd::Boot {
                    kernel,
                    initrd,
                    append,
                    mem,
                    timeout,
                    interactive,
                },
        } => return vmm_boot(kernel, initrd, &append, mem, timeout, interactive),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
