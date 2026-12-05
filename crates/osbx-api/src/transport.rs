//! Transport layer for `osbx-api`: cross-platform local IPC (`AF_UNIX` on Unix, Named Pipes on
//! Windows), TCP/TLS (`tokio-rustls`) remote connections, endpoint URL parsing, and transparent
//! local daemon auto-start.

use crate::tls::build_client_config;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Trait alias for a boxed asynchronous bidirectional byte stream.
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncIo for T {}

/// Type-erased async stream (`UnixStream`, `NamedPipe*`, `TcpStream`, or `TlsStream`).
pub type BoxedIo = Pin<Box<dyn AsyncIo>>;

/// Root of local osbx state (`$OSBX_HOME`, `%LOCALAPPDATA%\osbx`, `$XDG_DATA_HOME/osbx`, or
/// `~/.local/share/osbx`).
pub fn osbx_home() -> PathBuf {
    if let Some(h) = std::env::var_os("OSBX_HOME") {
        return PathBuf::from(h);
    }
    #[cfg(windows)]
    if let Some(x) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(x).join("osbx");
    }
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(x).join("osbx");
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/share/osbx")
}

/// FNV-1a 64-bit hash of a path string, used to namespace local IPC endpoints per `OSBX_HOME`.
pub fn hash_path(p: &Path) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in p.to_string_lossy().bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Platform-specific local IPC address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAddr {
    /// Unix domain socket path (Linux/macOS).
    Unix(PathBuf),
    /// Windows Named Pipe name (`\\.\pipe\...`).
    NamedPipe(String),
}

impl std::fmt::Display for LocalAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unix(p) => write!(f, "unix://{}", p.display()),
            Self::NamedPipe(name) => write!(f, "npipe://{name}"),
        }
    }
}

/// Default local IPC address for `osbxd` (`role = "engine"`) or `osbx-secretsd`
/// (`role = "secrets"`), scoped to `home`.
pub fn default_local_ipc(home: &Path, role: &str) -> LocalAddr {
    #[cfg(unix)]
    {
        let direct = home.join(format!("{role}.sock"));
        if direct.as_os_str().len() < 100 {
            return LocalAddr::Unix(direct);
        }
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let h = hash_path(home);
        LocalAddr::Unix(
            base.join(format!("osbx-{h:016x}"))
                .join(format!("{role}.sock")),
        )
    }
    #[cfg(windows)]
    {
        let h = hash_path(home);
        LocalAddr::NamedPipe(format!(r"\\.\pipe\osbx-{role}-{h:016x}"))
    }
}

/// Default local IPC address for `osbxd`.
pub fn default_engine_ipc(home: &Path) -> LocalAddr {
    default_local_ipc(home, "engine")
}

/// Default local IPC address for `osbx-secretsd`.
pub fn default_secrets_ipc(home: &Path) -> LocalAddr {
    default_local_ipc(home, "secrets")
}

/// A daemon endpoint (local IPC or network HTTP/HTTPS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Local Unix socket or Windows Named Pipe.
    LocalIpc(LocalAddr),
    /// Network HTTP/1.1 endpoint (TLS when `tls == true`).
    Http {
        /// `host:port` TCP dial address.
        addr: String,
        /// Hostname / IP for HTTP `Host` header and TLS SNI verification.
        host: String,
        /// Whether to wrap the connection in TLS.
        tls: bool,
    },
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalIpc(a) => write!(f, "{a}"),
            Self::Http { addr, tls, .. } => {
                let scheme = if *tls { "https" } else { "http" };
                write!(f, "{scheme}://{addr}")
            }
        }
    }
}

impl Endpoint {
    /// Parse an endpoint URL (`unix:///path`, `npipe://\\.\pipe\...`, `https://host[:port]`,
    /// `http://host[:port]`).
    pub fn parse(raw: &str) -> io::Result<Self> {
        let s = raw.trim().trim_end_matches('/');
        if let Some(path) = s.strip_prefix("unix://") {
            if path.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unix:// endpoint requires a socket path",
                ));
            }
            return Ok(Self::LocalIpc(LocalAddr::Unix(PathBuf::from(path))));
        }
        if let Some(pipe) = s.strip_prefix("npipe://") {
            if pipe.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "npipe:// endpoint requires a pipe name",
                ));
            }
            return Ok(Self::LocalIpc(LocalAddr::NamedPipe(pipe.to_owned())));
        }
        let (tls, rest, default_port) = if let Some(r) = s.strip_prefix("https://") {
            (true, r, 7443u16)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r, 7443u16)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unsupported endpoint URL {raw:?} (expected unix://, npipe://, https://, or http://)"
                ),
            ));
        };
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("endpoint URL {raw:?} is missing host"),
            ));
        }
        let (host, port) = split_host_port(authority, default_port)?;
        let addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self::Http { addr, host, tls })
    }

    /// True if this endpoint targets a network host rather than local IPC.
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Http { .. })
    }

    /// True if this endpoint is local IPC or a loopback TCP address (`127.0.0.1`, `::1`, `localhost`).
    pub fn is_loopback_or_local(&self) -> bool {
        match self {
            Self::LocalIpc(_) => true,
            Self::Http { host, .. } => {
                host.eq_ignore_ascii_case("localhost")
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            }
        }
    }

    /// HTTP `Host` header value for requests to this endpoint.
    pub fn host_header(&self) -> String {
        match self {
            Self::LocalIpc(_) => "localhost".into(),
            Self::Http { addr, .. } => addr.clone(),
        }
    }
}

fn split_host_port(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid IPv6 host in {authority:?}"),
            )
        })?;
        let port = match after {
            "" => default_port,
            s if s.starts_with(':') => s[1..].parse::<u16>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid port in {authority:?}"),
                )
            })?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid authority {authority:?}"),
                ));
            }
        };
        return Ok((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => {
            let port = p.parse::<u16>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid port in {authority:?}"),
                )
            })?;
            Ok((h.to_owned(), port))
        }
        _ => Ok((authority.to_owned(), default_port)),
    }
}

/// Configuration for transparently auto-starting a local sibling daemon (`osbxd` or
/// `osbx-secretsd`) when connecting to its local IPC socket fails.
#[derive(Debug, Clone)]
pub struct AutoStartConfig {
    /// Binary basename (`"osbxd"` or `"osbx-secretsd"`).
    pub binary_name: String,
    /// Environment variable override for the binary path (`"OSBXD_BIN"` or `"OSBX_SECRETSD_BIN"`).
    pub bin_env_var: String,
    /// Extra CLI arguments passed to the spawned daemon.
    pub args: Vec<String>,
    /// Extra environment variables passed to the spawned daemon.
    pub env: Vec<(String, String)>,
}

/// Connection configuration for [`crate::EngineClient`] or [`crate::SecretsClient`].
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Target endpoint.
    pub endpoint: Endpoint,
    /// Optional Bearer token (`Authorization: Bearer <token>`).
    pub token: Option<String>,
    /// Optional custom CA PEM bundle for TLS server verification.
    pub tls_ca_pem: Option<String>,
    /// Allow plaintext `http://` to non-loopback hosts (false by default: fail closed).
    pub allow_insecure_http: bool,
    /// Optional local daemon auto-start configuration (only used for `Endpoint::LocalIpc`).
    pub auto_start: Option<AutoStartConfig>,
}

impl ClientConfig {
    /// Default local configuration for `osbxd` with automatic sibling daemon startup.
    pub fn local_engine(home: &Path) -> Self {
        Self {
            endpoint: Endpoint::LocalIpc(default_engine_ipc(home)),
            token: None,
            tls_ca_pem: None,
            allow_insecure_http: false,
            auto_start: Some(AutoStartConfig {
                binary_name: "osbxd".into(),
                bin_env_var: "OSBXD_BIN".into(),
                args: vec!["serve".into()],
                env: vec![("OSBX_HOME".into(), home.to_string_lossy().into_owned())],
            }),
        }
    }

    /// Default local configuration for `osbx-secretsd` with automatic sibling daemon startup.
    pub fn local_secrets(home: &Path) -> Self {
        Self {
            endpoint: Endpoint::LocalIpc(default_secrets_ipc(home)),
            token: None,
            tls_ca_pem: None,
            allow_insecure_http: false,
            auto_start: Some(AutoStartConfig {
                binary_name: "osbx-secretsd".into(),
                bin_env_var: "OSBX_SECRETSD_BIN".into(),
                args: Vec::new(),
                env: vec![("OSBX_HOME".into(), home.to_string_lossy().into_owned())],
            }),
        }
    }

    /// Validate security policy before dialing (refuses non-loopback plaintext HTTP unless
    /// explicitly opted in).
    pub fn validate(&self) -> io::Result<()> {
        if let Endpoint::Http { tls: false, .. } = &self.endpoint
            && !self.endpoint.is_loopback_or_local()
            && !self.allow_insecure_http
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing plaintext HTTP to non-loopback endpoint {} (use https:// or pass --allow-insecure-http)",
                    self.endpoint
                ),
            ));
        }
        Ok(())
    }
}

/// Connect to a local IPC endpoint.
pub async fn connect_local(addr: &LocalAddr) -> io::Result<BoxedIo> {
    match addr {
        #[cfg(unix)]
        LocalAddr::Unix(path) => {
            let s = tokio::net::UnixStream::connect(path).await?;
            Ok(Box::pin(s))
        }
        #[cfg(not(unix))]
        LocalAddr::Unix(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unix:// endpoints are only supported on Unix hosts",
        )),
        #[cfg(windows)]
        LocalAddr::NamedPipe(name) => {
            use tokio::net::windows::named_pipe::ClientOptions;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match ClientOptions::new().open(name) {
                    Ok(client) => return Ok(Box::pin(client)),
                    // ERROR_PIPE_BUSY = 231
                    Err(e) if e.raw_os_error() == Some(231) && Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        #[cfg(not(windows))]
        LocalAddr::NamedPipe(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "npipe:// endpoints are only supported on Windows hosts",
        )),
    }
}

/// Connect to the configured endpoint (IPC, TCP, or TLS).
pub async fn connect_stream(
    cfg: &ClientConfig,
    tls_client: Option<Arc<rustls::ClientConfig>>,
) -> io::Result<BoxedIo> {
    cfg.validate()?;
    match &cfg.endpoint {
        Endpoint::LocalIpc(addr) => connect_local(addr).await,
        Endpoint::Http {
            addr,
            host,
            tls: false,
        } => {
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            let _ = host;
            Ok(Box::pin(tcp))
        }
        Endpoint::Http {
            addr,
            host,
            tls: true,
        } => {
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            let tls_cfg = match tls_client {
                Some(c) => c,
                None => build_client_config(cfg.tls_ca_pem.as_deref())?,
            };
            let server_name =
                rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid TLS server name {host:?}"),
                    )
                })?;
            let connector = TlsConnector::from(tls_cfg);
            let stream = connector.connect(server_name, tcp).await?;
            Ok(Box::pin(stream))
        }
    }
}

/// Cross-platform async local IPC listener (`AF_UNIX` on Unix, Named Pipe on Windows).
pub struct LocalListener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    next: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl LocalListener {
    /// Bind a local IPC listener at `addr`.
    pub fn bind(addr: &LocalAddr) -> io::Result<Self> {
        match addr {
            #[cfg(unix)]
            LocalAddr::Unix(path) => {
                if let Some(parent) = path.parent() {
                    crate::tls::create_private_dir(parent)?;
                }
                let _ = std::fs::remove_file(path);
                let inner = tokio::net::UnixListener::bind(path)?;
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
                Ok(Self {
                    inner,
                    path: path.clone(),
                })
            }
            #[cfg(not(unix))]
            LocalAddr::Unix(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unix:// listeners are only supported on Unix hosts",
            )),
            #[cfg(windows)]
            LocalAddr::NamedPipe(name) => {
                use tokio::net::windows::named_pipe::ServerOptions;
                let next = ServerOptions::new()
                    .first_pipe_instance(true)
                    .create(name)?;
                Ok(Self {
                    pipe_name: name.clone(),
                    next,
                })
            }
            #[cfg(not(windows))]
            LocalAddr::NamedPipe(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "npipe:// listeners are only supported on Windows hosts",
            )),
        }
    }

    /// Accept the next local client connection.
    pub async fn accept(&mut self) -> io::Result<BoxedIo> {
        #[cfg(unix)]
        {
            let (stream, _) = self.inner.accept().await?;
            Ok(Box::pin(stream))
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            self.next.connect().await?;
            let replacement = ServerOptions::new().create(&self.pipe_name)?;
            let connected = std::mem::replace(&mut self.next, replacement);
            Ok(Box::pin(connected))
        }
    }
}

#[cfg(unix)]
impl Drop for LocalListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Locate a sibling daemon binary (`ENV_VAR` -> next to `current_exe()` -> `PATH`).
pub fn find_daemon_binary(bin_env_var: &str, binary_name: &str) -> PathBuf {
    if let Some(p) = std::env::var_os(bin_env_var)
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    let exe_name = if cfg!(windows) {
        format!("{binary_name}.exe")
    } else {
        binary_name.to_owned()
    };
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join(&exe_name);
        if sibling.is_file() {
            return sibling;
        }
        // Integration tests execute from `target/debug/deps/<test>`, where workspace binaries live
        // one directory up in `target/debug/`.
        if let Some(parent) = dir.parent() {
            let up = parent.join(&exe_name);
            if up.is_file() {
                return up;
            }
        }
    }
    PathBuf::from(exe_name)
}

/// Spawn a local daemon detached from this terminal and wait until its IPC endpoint accepts
/// connections.
pub async fn spawn_local_daemon(addr: &LocalAddr, auto: &AutoStartConfig) -> io::Result<()> {
    let bin = find_daemon_binary(&auto.bin_env_var, &auto.binary_name);
    let mut cmd = Command::new(&bin);
    cmd.args(&auto.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in &auto.env {
        cmd.env(k, v);
    }
    detach_daemon(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to auto-start {} ({}): {e}",
                auto.binary_name,
                bin.display()
            ),
        )
    })?;

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if connect_local(addr).await.is_ok() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            // Another concurrent client may have raced and started the daemon first.
            if connect_local(addr).await.is_ok() {
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "{} exited during startup ({status})",
                auto.binary_name
            )));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("timed out waiting for {} at {addr}", auto.binary_name),
    ))
}

fn detach_daemon(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        no_inherit_std_handles();
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn no_inherit_std_handles() {
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: changes only the inheritance flag of this process's own standard handles so a
        // detached auto-started daemon cannot inherit piped stdout/stderr handles from callers.
        unsafe {
            let h = GetStdHandle(which);
            if !h.is_null() {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_endpoints() {
        assert_eq!(
            Endpoint::parse("unix:///tmp/osbx.sock").unwrap(),
            Endpoint::LocalIpc(LocalAddr::Unix(PathBuf::from("/tmp/osbx.sock")))
        );
        assert_eq!(
            Endpoint::parse("https://vm.example.com").unwrap(),
            Endpoint::Http {
                addr: "vm.example.com:7443".into(),
                host: "vm.example.com".into(),
                tls: true,
            }
        );
        assert_eq!(
            Endpoint::parse("https://[::1]:8443/").unwrap(),
            Endpoint::Http {
                addr: "[::1]:8443".into(),
                host: "::1".into(),
                tls: true,
            }
        );
        assert!(
            Endpoint::parse("http://127.0.0.1:7443")
                .unwrap()
                .is_loopback_or_local()
        );
        assert!(
            !Endpoint::parse("http://10.0.0.5:7443")
                .unwrap()
                .is_loopback_or_local()
        );
    }

    #[test]
    fn refuses_plaintext_http_to_non_loopback_by_default() {
        let cfg = ClientConfig {
            endpoint: Endpoint::parse("http://10.0.0.5:7443").unwrap(),
            token: None,
            tls_ca_pem: None,
            allow_insecure_http: false,
            auto_start: None,
        };
        assert!(cfg.validate().is_err());
    }
}
