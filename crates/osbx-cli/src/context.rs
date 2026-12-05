//! Named remote/local contexts (`osbx context`) and global connection resolution for `osbx-cli`.

use clap::Args;
use osbx_api::tls::write_private;
use osbx_api::transport::{ClientConfig, Endpoint, osbx_home};
use osbx_api::{EngineClient, SecretsClient};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Global connection flags accepted on any `osbx` command.
#[derive(Args, Clone, Debug, Default)]
pub struct ConnectionArgs {
    /// Named context from contexts.json (or OSBX_CONTEXT)
    #[arg(id = "osbx_context", long = "context", global = true)]
    pub context: Option<String>,
    /// Engine daemon URL: unix://..., npipe://..., https://host:port (or OSBX_HOST)
    #[arg(id = "osbx_host", long = "host", global = true)]
    pub host: Option<String>,
    /// Bearer token for remote engine (or OSBX_TOKEN)
    #[arg(id = "osbx_token", long = "token", global = true)]
    pub token: Option<String>,
    /// Custom CA PEM bundle for verifying a remote engine's TLS cert (or OSBX_TLS_CA)
    #[arg(id = "osbx_tls_ca", long = "tls-ca", global = true)]
    pub tls_ca: Option<PathBuf>,
    /// Standalone secrets daemon URL (or OSBX_SECRETS_HOST)
    #[arg(id = "osbx_secrets_host", long = "secrets-host", global = true)]
    pub secrets_host: Option<String>,
    /// Bearer token for remote osbx-secretsd (or OSBX_SECRETS_TOKEN)
    #[arg(id = "osbx_secrets_token", long = "secrets-token", global = true)]
    pub secrets_token: Option<String>,
    /// Custom CA PEM bundle for remote osbx-secretsd (or OSBX_SECRETS_TLS_CA)
    #[arg(id = "osbx_secrets_tls_ca", long = "secrets-tls-ca", global = true)]
    pub secrets_tls_ca: Option<PathBuf>,
    /// Allow plaintext http:// to non-loopback hosts (unsafe; development only)
    #[arg(
        id = "osbx_allow_insecure_http",
        long = "allow-insecure-http",
        global = true
    )]
    pub allow_insecure_http: bool,
}

/// One saved connection context.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEntry {
    /// Engine endpoint URL.
    pub host: String,
    /// Optional bearer token for the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Optional CA PEM file path for the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<String>,
    /// Optional standalone secrets service URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_host: Option<String>,
    /// Optional bearer token for the secrets service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_token: Option<String>,
    /// Optional CA PEM file path for the secrets service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_tls_ca: Option<String>,
    /// Allow plaintext http:// to non-loopback hosts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_http: bool,
}

/// Persisted `$OSBX_CONFIG_DIR/contexts.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextStore {
    /// Active context name (`None` or `"local"` means default local IPC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    /// Named contexts.
    #[serde(default)]
    pub contexts: BTreeMap<String, ContextEntry>,
}

/// Directory storing CLI config files (`$OSBX_CONFIG_DIR`, `$XDG_CONFIG_HOME/osbx`,
/// `%APPDATA%\osbx`, or `~/.config/osbx`).
pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("OSBX_CONFIG_DIR")
        && !d.is_empty()
    {
        return PathBuf::from(d);
    }
    #[cfg(windows)]
    if let Some(d) = std::env::var_os("APPDATA") {
        return PathBuf::from(d).join("osbx");
    }
    if let Some(d) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(d).join("osbx");
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".config").join("osbx")
}

/// Path to `contexts.json`.
pub fn contexts_path() -> PathBuf {
    config_dir().join("contexts.json")
}

impl ContextStore {
    /// Load `contexts.json` (empty store when absent).
    pub fn load() -> io::Result<Self> {
        let p = contexts_path();
        match std::fs::read(&p) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", p.display()))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Persist `contexts.json` with mode `0600` (may hold bearer tokens).
    pub fn save(&self) -> io::Result<()> {
        let data = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        write_private(&contexts_path(), &data)
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn read_ca_pem(path: Option<&Path>) -> io::Result<Option<String>> {
    path.map(|p| {
        std::fs::read_to_string(p)
            .map_err(|e| io::Error::new(e.kind(), format!("reading TLS CA {}: {e}", p.display())))
    })
    .transpose()
}

fn active_entry(args: &ConnectionArgs) -> io::Result<Option<ContextEntry>> {
    let store = ContextStore::load()?;
    let selected = args
        .context
        .as_deref()
        .map(str::to_owned)
        .or_else(|| non_empty_env("OSBX_CONTEXT"))
        .or(store.current);
    match selected.as_deref() {
        None | Some("") | Some("local") => Ok(None),
        Some(name) => store.contexts.get(name).cloned().map(Some).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown context {name:?} (list contexts with `osbx context ls`)"),
            )
        }),
    }
}

/// Build an [`EngineClient`] from CLI flags -> env vars -> active context -> local IPC default.
pub fn resolve_engine_client(args: &ConnectionArgs) -> io::Result<EngineClient> {
    let ctx = active_entry(args)?;
    let host = args
        .host
        .clone()
        .or_else(|| non_empty_env("OSBX_HOST"))
        .or_else(|| ctx.as_ref().map(|c| c.host.clone()));
    let token = args
        .token
        .clone()
        .or_else(|| non_empty_env("OSBX_TOKEN"))
        .or_else(|| ctx.as_ref().and_then(|c| c.token.clone()));
    let tls_ca = args
        .tls_ca
        .clone()
        .or_else(|| non_empty_env("OSBX_TLS_CA").map(PathBuf::from))
        .or_else(|| {
            ctx.as_ref()
                .and_then(|c| c.tls_ca.as_ref().map(PathBuf::from))
        });
    let allow_insecure_http =
        args.allow_insecure_http || ctx.as_ref().is_some_and(|c| c.allow_insecure_http);

    let cfg = if let Some(h) = host {
        let ep = Endpoint::parse(&h)?;
        let tls_ca_pem = read_ca_pem(tls_ca.as_deref())?;
        ClientConfig {
            endpoint: ep,
            token,
            tls_ca_pem,
            allow_insecure_http,
            auto_start: None,
        }
    } else {
        ClientConfig::local_engine(&osbx_home())
    };
    EngineClient::new(cfg)
}

/// Build a [`SecretsClient`] from CLI flags -> env vars -> active context -> local IPC default.
pub fn resolve_secrets_client(args: &ConnectionArgs) -> io::Result<SecretsClient> {
    let ctx = active_entry(args)?;
    let host = args
        .secrets_host
        .clone()
        .or_else(|| non_empty_env("OSBX_SECRETS_HOST"))
        .or_else(|| ctx.as_ref().and_then(|c| c.secrets_host.clone()));
    let token = args
        .secrets_token
        .clone()
        .or_else(|| non_empty_env("OSBX_SECRETS_TOKEN"))
        .or_else(|| ctx.as_ref().and_then(|c| c.secrets_token.clone()));
    let tls_ca = args
        .secrets_tls_ca
        .clone()
        .or_else(|| non_empty_env("OSBX_SECRETS_TLS_CA").map(PathBuf::from))
        .or_else(|| {
            ctx.as_ref()
                .and_then(|c| c.secrets_tls_ca.as_ref().map(PathBuf::from))
        });
    let allow_insecure_http =
        args.allow_insecure_http || ctx.as_ref().is_some_and(|c| c.allow_insecure_http);

    let cfg = if let Some(h) = host {
        let ep = Endpoint::parse(&h)?;
        let tls_ca_pem = read_ca_pem(tls_ca.as_deref())?;
        ClientConfig {
            endpoint: ep,
            token,
            tls_ca_pem,
            allow_insecure_http,
            auto_start: None,
        }
    } else {
        ClientConfig::local_secrets(&osbx_home())
    };
    SecretsClient::new(cfg)
}

/// `osbx context ls`.
pub fn list() -> io::Result<()> {
    let store = ContextStore::load()?;
    let active = store.current.as_deref().unwrap_or("local");
    println!("{:<2} {:<18} {:<34} SECRETS", "", "NAME", "ENGINE");
    let local_mark = if active == "local" { "*" } else { "" };
    println!(
        "{:<2} {:<18} {:<34} local",
        local_mark, "local", "local (auto-start osbxd)"
    );
    for (name, entry) in &store.contexts {
        let mark = if active == name { "*" } else { "" };
        let sec = entry
            .secrets_host
            .as_deref()
            .unwrap_or("local (auto-start osbx-secretsd)");
        println!("{:<2} {:<18} {:<34} {sec}", mark, name, entry.host);
    }
    Ok(())
}

/// `osbx context create`.
#[allow(clippy::too_many_arguments)]
pub fn create(
    name: &str,
    host: &str,
    token: Option<String>,
    token_stdin: bool,
    tls_ca: Option<PathBuf>,
    secrets_host: Option<String>,
    secrets_token: Option<String>,
    secrets_tls_ca: Option<PathBuf>,
    allow_insecure_http: bool,
) -> io::Result<()> {
    if name.is_empty() || name == "local" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid context name {name:?} (\"local\" is reserved)"),
        ));
    }
    Endpoint::parse(host)?;
    if let Some(sh) = &secrets_host {
        Endpoint::parse(sh)?;
    }
    let token = if token_stdin {
        let mut s = String::new();
        io::stdin().read_to_string(&mut s)?;
        let t = s.trim().to_owned();
        if t.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty token from stdin",
            ));
        }
        Some(t)
    } else {
        token
    };
    let mut store = ContextStore::load()?;
    store.contexts.insert(
        name.to_owned(),
        ContextEntry {
            host: host.to_owned(),
            token,
            tls_ca: tls_ca.map(|p| p.to_string_lossy().into_owned()),
            secrets_host,
            secrets_token,
            secrets_tls_ca: secrets_tls_ca.map(|p| p.to_string_lossy().into_owned()),
            allow_insecure_http,
        },
    );
    store.save()?;
    println!("saved context {name}");
    Ok(())
}

/// `osbx context use <NAME>`.
pub fn use_context(name: &str) -> io::Result<()> {
    let mut store = ContextStore::load()?;
    if name == "local" {
        store.current = None;
    } else {
        if !store.contexts.contains_key(name) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown context {name:?}"),
            ));
        }
        store.current = Some(name.to_owned());
    }
    store.save()?;
    println!("current context: {name}");
    Ok(())
}

/// `osbx context rm <NAME>`.
pub fn remove(name: &str) -> io::Result<()> {
    if name == "local" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot remove built-in \"local\" context",
        ));
    }
    let mut store = ContextStore::load()?;
    if store.contexts.remove(name).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown context {name:?}"),
        ));
    }
    if store.current.as_deref() == Some(name) {
        store.current = None;
    }
    store.save()?;
    println!("removed context {name}");
    Ok(())
}

/// `osbx context show [NAME]`.
pub fn show(name: Option<&str>) -> io::Result<()> {
    let store = ContextStore::load()?;
    let target = name.or(store.current.as_deref()).unwrap_or("local");
    if target == "local" {
        println!("context: local");
        println!(
            "engine:  {}",
            osbx_api::transport::default_engine_ipc(&osbx_home())
        );
        println!(
            "secrets: {}",
            osbx_api::transport::default_secrets_ipc(&osbx_home())
        );
        return Ok(());
    }
    let entry = store.contexts.get(target).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown context {target:?}"),
        )
    })?;
    println!("context: {target}");
    println!("engine:  {}", entry.host);
    println!(
        "token:   {}",
        if entry.token.is_some() {
            "<redacted>"
        } else {
            "<none>"
        }
    );
    if let Some(ca) = &entry.tls_ca {
        println!("tls_ca:  {ca}");
    }
    if let Some(sh) = &entry.secrets_host {
        println!("secrets: {sh}");
    }
    if entry.secrets_token.is_some() {
        println!("secrets_token: <redacted>");
    }
    if let Some(ca) = &entry.secrets_tls_ca {
        println!("secrets_tls_ca: {ca}");
    }
    Ok(())
}
