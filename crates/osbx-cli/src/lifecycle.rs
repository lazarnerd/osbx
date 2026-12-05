//! Thin-client sandbox, policy, secret, Windows, and compose/env orchestration over
//! [`osbx_api::EngineClient`] and [`osbx_api::SecretsClient`].

use crate::client::{self, Attach};
use osbx_api::types::{
    CreateSandboxReq, GuestOsDto, NamedVolumeMountDto, PullImageItem, PullImagesReq, SandboxDetail,
    SecretMeta, SecretScopeDto, ShareDto, UpdateSandboxReq, WindowsBuildBaseReq, WindowsBuildReq,
    WindowsImportReq, WindowsInstallerDto, WorkspaceModeDto,
};
use osbx_api::{EngineClient, SecretsClient};
use osbx_proto::ExecRequest;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The persistent environment file an `sbx@1` agent's bash sources (`BASH_ENV`).
pub const SBX_ENV_FILE: &str = "/etc/sandbox-persistent.sh";

/// Map an agent name to an image. A value with `/` or `:` is taken as an image reference.
pub fn image_for(agent: &str) -> String {
    if agent.contains('/') || agent.contains(':') {
        return agent.to_owned();
    }
    match agent {
        "shell" => "ubuntu:24.04".into(),
        other => format!("docker.io/sbx/{other}:latest"),
    }
}

/// Derive a default sandbox name from `agent` and an optional workspace path.
pub fn default_name(agent: &str, ws: Option<&Path>) -> String {
    let base = agent
        .rsplit('/')
        .next()
        .unwrap_or(agent)
        .split(':')
        .next()
        .unwrap_or(agent)
        .to_owned();
    let raw = match ws.and_then(|w| w.file_name()) {
        Some(n) => format!("{base}-{}", n.to_string_lossy()),
        None => base,
    };
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_start_matches(['-', '.', '_'])
        .to_owned()
}

/// Client-side options for `create`/`run`.
#[derive(Debug, Clone, Default)]
pub struct CreateOpts {
    /// Agent or image.
    pub agent: String,
    /// Explicit image override.
    pub image: Option<String>,
    /// Sandbox name.
    pub name: Option<String>,
    /// Workspace directory (None with `no_workspace`).
    pub workspace: Option<PathBuf>,
    /// Do not mount a workspace.
    pub no_workspace: bool,
    /// Clone mode.
    pub clone: bool,
    /// Extra env `K=V`.
    pub env: Vec<String>,
    /// Guest RAM in MiB.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
    /// Kit sources.
    pub kits: Vec<String>,
    /// Kit args.
    pub kit_args: Vec<String>,
    /// Grant `kvm@1`.
    pub kvm: bool,
    /// Run Docker Engine inside the sandbox.
    pub docker: bool,
    /// Saved template name.
    pub template: Option<String>,
    /// Root disk size in MiB.
    pub root_size_mib: Option<u64>,
    /// Explicit guest OS override.
    pub guest_os: Option<GuestOsDto>,
    /// Host directories for kit host-mount paths (guest path -> host dir).
    pub mounts: BTreeMap<String, String>,
    /// Explicit guest working directory.
    pub workdir: Option<String>,
    /// Extra host bind shares.
    pub extra_shares: Vec<ShareDto>,
    /// Engine-managed named volumes.
    pub named_volumes: Vec<NamedVolumeMountDto>,
    /// Optional per-sandbox egress firewall.
    pub firewall: Option<osbx_spec::FirewallSpec>,
    /// Attach vTPM 2.0.
    pub vtpm: bool,
    /// Windows file-sharing backend for primary workspace.
    pub share_backend: osbx_spec::ShareBackend,
    /// Optional explicit credential allowlist.
    pub allowed_secrets: Option<Vec<String>>,
    /// Deterministic compiled spec hash.
    pub spec_hash: Option<String>,
    /// Optional pull policy.
    pub pull_policy: Option<osbx_spec::PullPolicy>,
}

fn build_create_req(o: &CreateOpts, is_remote: bool) -> io::Result<(String, CreateSandboxReq)> {
    let (no_workspace, ws_path) = if o.no_workspace {
        (true, None)
    } else if is_remote {
        // Remote engines default to mountless unless the caller explicitly passed a remote path.
        match &o.workspace {
            Some(p) => (false, Some(p.clone())),
            None => (true, None),
        }
    } else {
        let raw = match &o.workspace {
            Some(p) => p.clone(),
            None => std::env::current_dir()?,
        };
        let canon =
            crate::sys::plain_path(&std::fs::canonicalize(&raw).map_err(|e| {
                io::Error::new(e.kind(), format!("workspace {}: {e}", raw.display()))
            })?);
        (false, Some(canon))
    };

    let name = o
        .name
        .clone()
        .unwrap_or_else(|| default_name(&o.agent, ws_path.as_deref()));

    let req = CreateSandboxReq {
        agent: o.agent.clone(),
        image: o.image.clone(),
        name: Some(name.clone()),
        workspace: ws_path.map(|p| p.to_string_lossy().into_owned()),
        no_workspace,
        clone: o.clone,
        env: o.env.clone(),
        mem_mib: o.mem_mib,
        cpus: o.cpus,
        kits: o.kits.clone(),
        kit_args: o.kit_args.clone(),
        kvm: o.kvm,
        docker: o.docker,
        template: o.template.clone(),
        root_size_mib: o.root_size_mib,
        guest_os: o.guest_os,
        mounts: o.mounts.clone(),
        workdir: o.workdir.clone(),
        extra_shares: o.extra_shares.clone(),
        named_volumes: o.named_volumes.clone(),
        firewall: o.firewall.clone(),
        vtpm: o.vtpm,
        share_backend: o.share_backend,
        allowed_secrets: o.allowed_secrets.clone(),
        spec_hash: o.spec_hash.clone(),
        pull_policy: o.pull_policy,
    };
    Ok((name, req))
}

/// Build the [`ExecRequest`] used by `run` / `compose up` / `env run` to attach to a sandbox.
pub fn agent_request(detail: &SandboxDetail, extra: &[String], is_tty: bool) -> ExecRequest {
    let argv = if extra.is_empty() {
        let mut a = detail.launch.argv.clone();
        if is_tty && let Some(tail) = &detail.interactive_tail {
            a.extend(tail.iter().cloned());
        }
        a
    } else {
        extra.to_vec()
    };
    let cwd = detail.default_cwd.clone();
    let (argv, env) = if detail.sbx_platform {
        let mut wrapped = vec![
            "/bin/bash".to_owned(),
            "-c".to_owned(),
            "exec \"$@\"".to_owned(),
            "osbx-launch".to_owned(),
        ];
        wrapped.extend(argv);
        (
            wrapped,
            BTreeMap::from([("BASH_ENV".to_owned(), SBX_ENV_FILE.to_owned())]),
        )
    } else {
        (argv, BTreeMap::new())
    };
    ExecRequest {
        argv,
        env,
        user: (!detail.launch.user.is_empty()).then(|| detail.launch.user.clone()),
        cwd,
        ..Default::default()
    }
}

/// `osbx create`.
pub fn create(engine: &EngineClient, o: &CreateOpts) -> io::Result<String> {
    let (_, req) = build_create_req(o, engine.is_remote())?;
    let resp = engine.create_sandbox(&req, |line| eprintln!("{line}"))?;
    Ok(resp.name)
}

/// `osbx start`.
pub fn start(engine: &EngineClient, name: &str) -> io::Result<()> {
    engine.start_sandbox(name, |line| eprintln!("{line}"))
}

/// `osbx stop`.
pub fn stop(engine: &EngineClient, name: &str) -> io::Result<()> {
    engine.stop_sandbox(name)
}

/// `osbx rm`.
pub fn rm(engine: &EngineClient, name: &str, force: bool) -> io::Result<()> {
    engine.remove_sandbox(name, force)
}

/// `osbx run`: create if needed, start if needed, attach to the agent.
pub fn run(engine: &EngineClient, o: &CreateOpts, args: &[String]) -> io::Result<i32> {
    let (name, req) = build_create_req(o, engine.is_remote())?;
    if engine.get_sandbox(&name)?.is_none() {
        engine.create_sandbox(&req, |line| eprintln!("{line}"))?;
    }
    start(engine, &name)?;
    let detail = engine.get_sandbox(&name)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no sandbox named {name:?}"),
        )
    })?;
    let tty = client::is_tty(0) && client::is_tty(1);
    client::exec(
        engine,
        &name,
        agent_request(&detail, args, client::is_tty(0)),
        Attach { stdin: true, tty },
    )
}

/// `osbx ls`.
pub fn ls(engine: &EngineClient) -> io::Result<()> {
    println!("{:<24} {:<10} {:<8} WORKSPACE", "NAME", "AGENT", "STATUS");
    for r in engine.list_sandboxes()? {
        let ws = r.workspace.as_ref().map_or("-".to_owned(), |w| {
            let mode = match w.mode {
                WorkspaceModeDto::Direct => "direct",
                WorkspaceModeDto::Clone => "clone",
            };
            format!("{} ({mode})", w.host)
        });
        println!("{:<24} {:<10} {:<8} {}", r.name, r.agent, r.status, ws);
    }
    Ok(())
}

/// `osbx ports NAME [--publish SPEC]`.
pub fn ports(engine: &EngineClient, name: &str, publish: Option<&str>) -> io::Result<()> {
    if let Some(spec) = publish {
        let parts: Vec<&str> = spec.split(':').collect();
        let (host, guest) = match parts.as_slice() {
            [g] => ("127.0.0.1:0".to_owned(), *g),
            [h, g] => (format!("127.0.0.1:{h}"), *g),
            [ip, h, g] => (format!("{ip}:{h}"), *g),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "port spec: [IP:]HOST:GUEST or GUEST",
                ));
            }
        };
        let guest: u16 = guest.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "guest port must be a number")
        })?;
        let p = engine.publish_port(name, &host, guest)?;
        println!("{} -> sandbox port {}", p.host, p.guest);
        return Ok(());
    }
    for p in engine.list_ports(name)? {
        println!("{} -> sandbox port {}", p.host, p.guest);
    }
    Ok(())
}

/// `osbx logs NAME`.
pub fn logs(engine: &EngineClient, name: &str) -> io::Result<()> {
    print!("{}", engine.logs(name)?);
    Ok(())
}

/// `osbx save NAME TEMPLATE`.
pub fn save(engine: &EngineClient, name: &str, template: &str) -> io::Result<()> {
    engine.save_template(name, template)
}

/// `osbx templates`.
pub fn templates(engine: &EngineClient) -> io::Result<()> {
    for t in engine.list_templates()? {
        let kind = if t.imported {
            " [imported]".to_owned()
        } else if t.derived {
            format!(" [kits on {}]", t.parent.as_deref().unwrap_or("?"))
        } else if let Some(p) = &t.parent {
            format!(" [built on {p}]")
        } else {
            String::new()
        };
        println!("{:<24} from {} ({}){kind}", t.name, t.from, t.image);
    }
    Ok(())
}

// ---- Policy ----------------------------------------------------------------------------

/// `osbx policy ls`.
pub fn policy_ls(engine: &EngineClient) -> io::Result<()> {
    let p = engine.policy_get()?;
    println!("preset: {}", p.preset);
    for r in &p.rules {
        println!(
            "{:<6} {}{}",
            r.action,
            r.dest,
            r.sandbox
                .as_deref()
                .map(|s| format!("  (sandbox {s})"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

/// `osbx policy init PRESET`.
pub fn policy_init(engine: &EngineClient, preset: &str) -> io::Result<()> {
    engine.policy_init(preset)
}

/// `osbx policy allow|deny DEST...`.
pub fn policy_add(
    engine: &EngineClient,
    action: &str,
    dests: &[String],
    sandbox: Option<String>,
) -> io::Result<()> {
    engine.policy_add(action, dests, sandbox)
}

/// `osbx policy pending NAME`.
pub fn policy_pending(engine: &EngineClient, name: &str) -> io::Result<()> {
    let list = engine.policy_pending(name)?;
    if list.is_empty() {
        println!("no pending destinations");
    }
    for p in list {
        println!("{:<40} {} attempt(s)", p.dest, p.attempts);
    }
    Ok(())
}

/// `osbx policy approve NAME DEST...`.
pub fn policy_approve(
    engine: &EngineClient,
    name: &str,
    dests: &[String],
    all_sandboxes: bool,
) -> io::Result<()> {
    engine.policy_approve(name, dests, all_sandboxes)
}

/// `osbx policy rm DEST`.
pub fn policy_rm(engine: &EngineClient, dest: &str, sandbox: Option<String>) -> io::Result<()> {
    engine.policy_rm(dest, sandbox)
}

// ---- Secrets (`osbx-secretsd`) ---------------------------------------------------------

/// `osbx secret set`.
pub fn secret_set(
    secrets: &SecretsClient,
    service: &str,
    sandbox: Option<String>,
    command: Option<String>,
    reference: Option<String>,
) -> io::Result<()> {
    use osbx_secrets::{Refresh, Scope, Source, Stored};
    let base_service = service.split_once(':').map_or(service, |(s, _)| s);
    if osbx_secrets::find_service(base_service).is_none() {
        eprintln!(
            "note: {service:?} is not a built-in service; it is stored but only kits can use it"
        );
    }
    let source = match (command, reference) {
        (Some(c), None) => Source::Command(c),
        (None, Some(r)) => Source::Ref(r),
        (None, None) => {
            if client::is_tty(0) {
                eprintln!("enter the secret for {service} and press Ctrl-D:");
            }
            let mut v = String::new();
            io::stdin().read_to_string(&mut v)?;
            let v = v.trim_end_matches(['\r', '\n']).to_owned();
            if v.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty secret"));
            }
            Source::Value(v)
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use only one of --command and --ref",
            ));
        }
    };
    let scope = sandbox.map_or(Scope::Global, Scope::Sandbox);
    secrets.set(
        scope,
        service,
        Stored {
            source,
            refresh: Refresh::Default,
        },
    )
}

/// `osbx secret ls`.
pub fn secret_ls(secrets: &SecretsClient) -> io::Result<()> {
    for item in secrets.list()? {
        match item.scope {
            SecretScopeDto::Global => println!("{}  (global)", item.service),
            SecretScopeDto::Sandbox(s) => println!("{}  (sandbox {s})", item.service),
        }
    }
    Ok(())
}

/// `osbx secret rm`.
pub fn secret_rm(
    secrets: &SecretsClient,
    service: &str,
    sandbox: Option<String>,
) -> io::Result<()> {
    let scope = sandbox.map_or(osbx_secrets::Scope::Global, osbx_secrets::Scope::Sandbox);
    if !secrets.remove(scope, service)? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no secret {service:?} in that scope"),
        ));
    }
    Ok(())
}

/// `osbx secret bind`.
pub fn secret_bind(
    secrets: &SecretsClient,
    service: &str,
    mechanism: &str,
    domains: &[String],
) -> io::Result<()> {
    secrets.bind(service, mechanism, domains)
}

/// `osbx secret unbind`.
pub fn secret_unbind(
    secrets: &SecretsClient,
    service: &str,
    mechanism: Option<&str>,
) -> io::Result<()> {
    secrets.unbind(service, mechanism)
}

/// `osbx secret bindings`.
pub fn secret_bindings(secrets: &SecretsClient) -> io::Result<()> {
    let b = secrets.get_bindings()?;
    if !b.active {
        println!(
            "no credentials.yaml (all stored secrets allowed; run `osbx secret bind` to enforce bindings)"
        );
        return Ok(());
    }
    if b.entries.is_empty() {
        println!("no approved bindings (credentials.yaml is active: all injections withheld)");
    }
    for e in b.entries {
        println!(
            "{:<16} {:<8} {}",
            e.service,
            e.mechanism,
            e.domains.join(", ")
        );
    }
    Ok(())
}

// ---- VMM Probe & Windows Tools ---------------------------------------------------------

/// `osbx vmm probe`.
pub fn vmm_probe(engine: &EngineClient, run_guest: bool, require_nested: bool) -> io::Result<bool> {
    let resp = engine.vmm_probe(run_guest, require_nested)?;
    print!("{}", resp.report);
    Ok(resp.ok)
}

/// `osbx windows sources`.
pub fn windows_sources(engine: &EngineClient) -> io::Result<()> {
    for s in engine.windows_sources()? {
        println!("{:<18} {}", s.id, s.title);
    }
    Ok(())
}

fn confirm_windows_eula(
    engine: &EngineClient,
    source_id: &str,
    accept_eula: bool,
) -> io::Result<bool> {
    if accept_eula {
        return Ok(true);
    }
    let sources = engine.windows_sources()?;
    let Some(src) = sources.into_iter().find(|s| s.id == source_id) else {
        return Ok(false);
    };
    let Some(terms) = src.terms else {
        return Ok(true);
    };
    if !client::is_tty(0) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is subject to Microsoft's license terms ({terms}); re-run with --accept-eula",
                src.id
            ),
        ));
    }
    eprintln!("{} — {}", src.id, src.title);
    eprintln!("License terms: {terms}");
    eprint!("Accept license terms and download? [y/N]: ");
    let _ = io::stderr().flush();
    let mut ans = String::new();
    io::stdin().read_line(&mut ans)?;
    let t = ans.trim();
    if t.eq_ignore_ascii_case("y") || t.eq_ignore_ascii_case("yes") {
        Ok(true)
    } else {
        Err(io::Error::other("aborted: license terms were not accepted"))
    }
}

/// `osbx windows fetch`.
pub fn windows_fetch(engine: &EngineClient, source: &str, accept_eula: bool) -> io::Result<()> {
    let accepted = confirm_windows_eula(engine, source, accept_eula)?;
    let path = engine.windows_fetch(source, accepted, |l| eprintln!("{l}"))?;
    println!("{path}");
    Ok(())
}

/// `osbx windows build-base`.
pub fn windows_build_base(engine: &EngineClient, mut req: WindowsBuildBaseReq) -> io::Result<()> {
    if let WindowsInstallerDto::Source {
        ref id,
        ref mut accept_eula,
    } = req.installer
    {
        *accept_eula = confirm_windows_eula(engine, id, *accept_eula)?;
    }
    engine.windows_build_base(&req, |l| eprintln!("{l}"))
}

/// `osbx windows import`.
pub fn windows_import(engine: &EngineClient, req: &WindowsImportReq) -> io::Result<()> {
    engine.windows_import(req, |l| eprintln!("{l}"))
}

/// `osbx windows build`.
pub fn windows_build(engine: &EngineClient, req: &WindowsBuildReq) -> io::Result<()> {
    engine.windows_build(req, |l| eprintln!("{l}"))
}

// ---- Compiled spec runner (shared by `osbx env` and `osbx compose`) --------------------

fn resolve_host_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn run_host_hooks(hooks: &[osbx_spec::HostCommandSpec], default_dir: &Path) -> io::Result<()> {
    for h in hooks {
        let label = h.name.as_deref().unwrap_or(&h.command);
        let workdir = h
            .workdir
            .as_deref()
            .map(|w| resolve_host_path(default_dir, w))
            .unwrap_or_else(|| default_dir.to_path_buf());
        eprintln!("hook: {label}");
        let status = if cfg!(windows) {
            Command::new("cmd")
                .args(["/C", &h.command])
                .current_dir(&workdir)
                .status()?
        } else {
            Command::new("sh")
                .args(["-c", &h.command])
                .current_dir(&workdir)
                .status()?
        };
        if !status.success() {
            return Err(io::Error::other(format!(
                "host hook {label:?} failed ({status})"
            )));
        }
    }
    Ok(())
}

fn spec_to_create_opts(
    project: &osbx_spec::ProjectSpec,
    key: &str,
    spec: &osbx_spec::SandboxSpec,
    base_dir: &Path,
    explicit_runtime_name: Option<String>,
    is_remote: bool,
) -> io::Result<(String, CreateOpts)> {
    if is_remote {
        crate::compose::validate_remote_spec(key, spec)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let kit_sources: Vec<String> = spec
        .kits
        .iter()
        .map(|k| match k.kind {
            osbx_spec::KitSourceKind::Local => resolve_host_path(base_dir, &k.source)
                .to_string_lossy()
                .into_owned(),
            osbx_spec::KitSourceKind::Git | osbx_spec::KitSourceKind::Oci => k.source.clone(),
        })
        .collect();
    if let Some(k) = spec
        .kits
        .iter()
        .find(|k| k.kind == osbx_spec::KitSourceKind::Git)
    {
        return Err(io::Error::other(format!(
            "git kit sources are not supported yet: {}",
            k.source
        )));
    }
    let mut kit_args = Vec::new();
    for k in &spec.kits {
        for (arg, val) in &k.args {
            kit_args.push(format!("{}.{arg}={val}", k.handle));
        }
    }

    let (mut ws, mut clone, mut ws_backend) = match &spec.workspace {
        None => (None, false, osbx_spec::ShareBackend::Auto),
        Some(w) => (
            Some(resolve_host_path(base_dir, &w.host_path)),
            w.mode == osbx_spec::WorkspaceMode::Clone,
            w.backend,
        ),
    };

    let mut mounts = BTreeMap::new();
    let mut extra_shares = Vec::new();
    let mut named_volumes = Vec::new();
    let project_prefix = project.name.as_deref().unwrap_or("default");

    for k in &spec.kits {
        for (guest, host) in &k.mounts {
            mounts.insert(
                guest.clone(),
                resolve_host_path(base_dir, host)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }

    for m in &spec.mounts {
        match m.kind {
            osbx_spec::MountKind::KitMount => {
                mounts.insert(
                    m.target.clone(),
                    resolve_host_path(base_dir, &m.source)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
            osbx_spec::MountKind::Bind => {
                let host_dir = resolve_host_path(base_dir, &m.source)
                    .to_string_lossy()
                    .into_owned();
                mounts
                    .entry(m.target.clone())
                    .or_insert_with(|| host_dir.clone());
                extra_shares.push(ShareDto {
                    host_dir,
                    guest_path: m.target.clone(),
                    read_only: m.read_only,
                    backend: m.backend,
                });
            }
            osbx_spec::MountKind::Volume => {
                match project.volumes.get(&m.source).map(|v| &v.driver) {
                    Some(osbx_spec::VolumeDriver::Host { path }) => {
                        if is_remote {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "sandbox {key:?}: host-path volume {:?} is not supported on remote engines",
                                    m.source
                                ),
                            ));
                        }
                        extra_shares.push(ShareDto {
                            host_dir: resolve_host_path(base_dir, path)
                                .to_string_lossy()
                                .into_owned(),
                            guest_path: m.target.clone(),
                            read_only: m.read_only,
                            backend: m.backend,
                        });
                    }
                    _ => {
                        named_volumes.push(NamedVolumeMountDto {
                            volume_key: format!("{project_prefix}_{}", m.source),
                            guest_path: m.target.clone(),
                            read_only: m.read_only,
                            backend: m.backend,
                        });
                    }
                }
            }
            osbx_spec::MountKind::Clone => {
                let host_dir = resolve_host_path(base_dir, &m.source);
                if ws.is_none() {
                    ws = Some(host_dir);
                    clone = true;
                    ws_backend = m.backend;
                } else {
                    return Err(io::Error::other(format!(
                        "sandbox {key:?}: only one :clone repository per sandbox is currently supported"
                    )));
                }
            }
        }
    }

    let mem_mib = spec
        .resources
        .memory_mib
        .and_then(|m| usize::try_from(m).ok())
        .unwrap_or(2048);
    let cpus = spec
        .resources
        .cpus
        .filter(|c| *c > 0)
        .map_or(2, |c| u8::try_from(c.min(32)).unwrap_or(32));
    let kvm = spec.capabilities.kvm.is_some_and(|c| c.enabled);
    let docker = spec.capabilities.docker.is_some_and(|c| c.enabled);
    let firewall = (spec.firewall.default.is_some() || !spec.firewall.rules.is_empty())
        .then(|| spec.firewall.clone());

    let opts = CreateOpts {
        agent: spec.agent.clone(),
        image: spec.image.clone(),
        name: explicit_runtime_name.or_else(|| spec.name.clone()),
        no_workspace: ws.is_none(),
        workspace: ws,
        clone,
        env: spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        mem_mib,
        cpus,
        kits: kit_sources,
        kit_args,
        kvm,
        docker,
        template: spec.template.clone(),
        guest_os: None,
        root_size_mib: spec.resources.disks.root_mib,
        mounts,
        workdir: spec.workdir.clone(),
        extra_shares,
        named_volumes,
        firewall,
        vtpm: false,
        share_backend: ws_backend,
        allowed_secrets: (!spec.secrets.is_empty()).then(|| spec.secrets.keys().cloned().collect()),
        spec_hash: Some(crate::compose::spec_hash(spec)),
        pull_policy: spec.pull_policy,
    };

    let name = opts
        .name
        .clone()
        .unwrap_or_else(|| default_name(&opts.agent, opts.workspace.as_deref()));
    Ok((name, opts))
}

fn ensure_started_spec(
    engine: &EngineClient,
    project: &osbx_spec::ProjectSpec,
    key: &str,
    spec: &osbx_spec::SandboxSpec,
    base_dir: &Path,
    explicit_runtime_name: Option<String>,
) -> io::Result<String> {
    run_host_hooks(&spec.hooks.initialize, base_dir)?;
    let (name, opts) = spec_to_create_opts(
        project,
        key,
        spec,
        base_dir,
        explicit_runtime_name,
        engine.is_remote(),
    )?;
    let existing = engine.get_sandbox(&name)?;
    if existing.is_none() {
        create(
            engine,
            &CreateOpts {
                name: Some(name.clone()),
                ..opts
            },
        )?;
        run_host_hooks(&spec.hooks.post_create, base_dir)?;
    } else {
        let upd = UpdateSandboxReq {
            mem_mib: spec.resources.memory_mib.map(|_| opts.mem_mib),
            cpus: spec.resources.cpus.map(|_| opts.cpus),
            root_size_mib: opts.root_size_mib,
            firewall: opts.firewall.clone(),
            allowed_secrets: Some(opts.allowed_secrets.clone()),
            spec_hash: opts.spec_hash.clone(),
        };
        let resp = engine.update_sandbox(&name, &upd)?;
        if resp.runtime_changed && resp.running {
            eprintln!(
                "note: resources/firewall/credentials changed (memory {} MiB, {} vCPUs, disk {}); they apply after `osbx stop {name}`",
                resp.mem_mib,
                resp.cpus,
                resp.root_size_mib
                    .map_or("unchanged".into(), |m| format!("{m} MiB"))
            );
        }
    }
    start(engine, &name)?;
    for p in &spec.ports {
        let host = format!("{}:{}", p.host_ip, p.host);
        match engine.publish_port(&name, &host, p.target) {
            Ok(pubp) => eprintln!("published {} -> sandbox port {}", pubp.host, pubp.guest),
            Err(err) => eprintln!("warning: port {}: {err}", p.target),
        }
    }
    Ok(name)
}

fn attach_spec(
    engine: &EngineClient,
    name: &str,
    spec: &osbx_spec::SandboxSpec,
    override_cmd: &[String],
) -> io::Result<i32> {
    let detail = engine.get_sandbox(name)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no sandbox named {name:?}"),
        )
    })?;
    let tty = client::is_tty(0) && client::is_tty(1);
    let cmd = if !override_cmd.is_empty() {
        override_cmd.to_vec()
    } else {
        spec.command.clone().unwrap_or_default()
    };
    let mut req = agent_request(&detail, &cmd, client::is_tty(0));
    if override_cmd.is_empty()
        && let Some(ep) = &spec.entrypoint
    {
        req.argv = ep
            .iter()
            .cloned()
            .chain(req.argv.into_iter().skip(detail.launch.argv.len().min(1)))
            .collect();
    }
    client::exec(engine, name, req, Attach { stdin: true, tty })
}

fn approve_plan_if_needed(
    engine: &EngineClient,
    secrets: Option<&[SecretMeta]>,
    project: &osbx_spec::ProjectSpec,
    profiles: &[String],
    selected: &[(&str, &osbx_spec::SandboxSpec)],
    is_compose: bool,
    auto_approve: bool,
) -> io::Result<()> {
    use crate::compose::PlanChange;

    let mut changes = BTreeMap::new();
    let mut needs_approval = false;
    for (key, spec) in selected {
        let rname = if is_compose {
            crate::compose::runtime_name(project.name.as_deref(), key, spec)
        } else {
            spec.name.clone().unwrap_or_else(|| (*key).to_owned())
        };
        let new_hash = crate::compose::spec_hash(spec);
        let state = match engine.get_sandbox(&rname)? {
            None => {
                needs_approval = true;
                PlanChange::New
            }
            Some(rec) if rec.spec_hash.as_deref() == Some(new_hash.as_str()) => {
                PlanChange::Unchanged
            }
            Some(_) => {
                needs_approval = true;
                PlanChange::Changed
            }
        };
        changes.insert((*key).to_owned(), state);
    }

    if !needs_approval {
        return Ok(());
    }

    let plan = crate::compose::format_plan_with_changes(project, profiles, &changes, secrets);
    eprintln!("{plan}");
    if auto_approve {
        eprintln!("plan approved (--yes)");
        return Ok(());
    }
    if !client::is_tty(0) {
        let hint = if is_compose {
            "osbx compose plan"
        } else {
            "osbx env check"
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "plan approval required for new or changed sandbox(es); review with `{hint}` and re-run with --yes"
            ),
        ));
    }
    eprint!("Approve plan and continue? [y/N]: ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let ans = answer.trim();
    if ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(io::Error::other("aborted: plan was not approved"))
    }
}

/// `osbx env run [FILE]`.
pub fn env_run(
    engine: &EngineClient,
    secrets: &SecretsClient,
    file: &Path,
    env_args: &[String],
    detach: bool,
    auto_approve: bool,
) -> io::Result<i32> {
    let text = std::fs::read_to_string(file)?;
    let dir = crate::sys::plain_path(&std::fs::canonicalize(
        file.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?);
    let args = crate::compose::parse_kv_args(env_args, "--env-arg").map_err(io::Error::other)?;
    let ctx = osbx_env::Context {
        project_dir: dir.to_string_lossy().into(),
        file_dir: dir.to_string_lossy().into(),
        args,
    };
    let project = osbx_env::compile(&[&text], &ctx).map_err(|e| io::Error::other(e.to_string()))?;
    let (key, spec) = project
        .sandboxes
        .iter()
        .next()
        .ok_or_else(|| io::Error::other("sbxenv.yaml produced no sandbox"))?;
    let stored = secrets.list().ok();
    approve_plan_if_needed(
        engine,
        stored.as_deref(),
        &project,
        &[],
        &[(key.as_str(), spec)],
        false,
        auto_approve,
    )?;
    let name = ensure_started_spec(engine, &project, key, spec, &dir, spec.name.clone())?;
    if detach {
        return Ok(0);
    }
    attach_spec(engine, &name, spec, &[])
}

/// `osbx compose up`.
#[allow(clippy::too_many_arguments)]
pub fn compose_up(
    engine: &EngineClient,
    secrets: &SecretsClient,
    files: &[PathBuf],
    profiles: &[String],
    cli_args: &[String],
    no_user_base: bool,
    detach: bool,
    auto_approve: bool,
    requested: &[String],
) -> io::Result<i32> {
    let loaded = crate::compose::load(files, cli_args, no_user_base).map_err(io::Error::other)?;
    let selected = crate::compose::select_sandboxes(&loaded.project, profiles, requested)
        .map_err(io::Error::other)?;
    if engine.is_remote() {
        for (key, spec) in &selected {
            crate::compose::validate_remote_spec(key, spec)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        }
    }
    let stored = secrets.list().ok();
    approve_plan_if_needed(
        engine,
        stored.as_deref(),
        &loaded.project,
        profiles,
        &selected,
        true,
        auto_approve,
    )?;
    let mut started = Vec::with_capacity(selected.len());
    for (key, spec) in &selected {
        let rname = crate::compose::runtime_name(loaded.project.name.as_deref(), key, spec);
        let name =
            ensure_started_spec(engine, &loaded.project, key, spec, &loaded.dir, Some(rname))?;
        started.push((name, *spec));
    }
    if detach || started.len() != 1 {
        for (name, _) in &started {
            println!("{name}");
        }
        return Ok(0);
    }
    let (name, spec) = &started[0];
    attach_spec(engine, name, spec, &[])
}

/// `osbx compose run`.
#[allow(clippy::too_many_arguments)]
pub fn compose_run(
    engine: &EngineClient,
    secrets: &SecretsClient,
    files: &[PathBuf],
    profiles: &[String],
    cli_args: &[String],
    no_user_base: bool,
    auto_approve: bool,
    sandbox: Option<&str>,
    command: &[String],
) -> io::Result<i32> {
    let loaded = crate::compose::load(files, cli_args, no_user_base).map_err(io::Error::other)?;
    let req: Vec<String> = sandbox.map(|s| vec![s.to_owned()]).unwrap_or_default();
    let selected = crate::compose::select_sandboxes(&loaded.project, profiles, &req)
        .map_err(io::Error::other)?;
    if selected.len() != 1 {
        let keys: Vec<&str> = selected.iter().map(|(k, _)| *k).collect();
        return Err(io::Error::other(format!(
            "compose run requires a single sandbox; specify one of: {}",
            keys.join(", ")
        )));
    }
    if engine.is_remote() {
        let (key, spec) = selected[0];
        crate::compose::validate_remote_spec(key, spec)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let stored = secrets.list().ok();
    approve_plan_if_needed(
        engine,
        stored.as_deref(),
        &loaded.project,
        profiles,
        &selected,
        true,
        auto_approve,
    )?;
    let (key, spec) = selected[0];
    let rname = crate::compose::runtime_name(loaded.project.name.as_deref(), key, spec);
    let name = ensure_started_spec(engine, &loaded.project, key, spec, &loaded.dir, Some(rname))?;
    attach_spec(engine, &name, spec, command)
}

fn collect_compose_images(
    engine: &EngineClient,
    selected: &[(&str, &osbx_spec::SandboxSpec)],
) -> Vec<PullImageItem> {
    let templates = engine.list_templates().unwrap_or_default();
    let is_win_tpl = |name: &str| {
        templates
            .iter()
            .any(|t| t.name == name && t.guest_os == GuestOsDto::Windows)
    };
    let mut out: Vec<PullImageItem> = Vec::new();
    let mut push_unique = |image: String, windows: bool| {
        if !out.iter().any(|i| i.image == image && i.windows == windows) {
            out.push(PullImageItem { image, windows });
        }
    };
    for (_, spec) in selected {
        if let Some(t) = &spec.template {
            if is_win_tpl(t) {
                for k in &spec.kits {
                    if k.kind == osbx_spec::KitSourceKind::Oci {
                        push_unique(k.source.clone(), true);
                    }
                }
            }
            continue;
        }
        if let Some(img) = &spec.image {
            push_unique(img.clone(), false);
        }
        let mut has_oci_kit = false;
        for k in &spec.kits {
            if k.kind == osbx_spec::KitSourceKind::Oci {
                has_oci_kit = true;
                push_unique(k.source.clone(), false);
            }
        }
        if spec.image.is_none() && !has_oci_kit {
            push_unique(image_for(&spec.agent), false);
        }
    }
    out
}

/// `osbx compose pull`.
pub fn compose_pull(
    engine: &EngineClient,
    files: &[PathBuf],
    profiles: &[String],
    cli_args: &[String],
    no_user_base: bool,
    ignore_pull_failures: bool,
    requested: &[String],
) -> io::Result<()> {
    let loaded = crate::compose::load(files, cli_args, no_user_base).map_err(io::Error::other)?;
    let selected = crate::compose::select_sandboxes(&loaded.project, profiles, requested)
        .map_err(io::Error::other)?;
    let images = collect_compose_images(engine, &selected);
    if images.is_empty() {
        println!("no OCI images or kits to pull");
        return Ok(());
    }
    let resp = engine.pull_images(
        &PullImagesReq {
            images,
            ignore_failures: ignore_pull_failures,
        },
        |line| eprintln!("{line}"),
    )?;
    let mut any_updated = false;
    for r in resp.results {
        if let Some(err) = r.error {
            eprintln!("warning: failed to pull {}: {err}", r.image);
            continue;
        }
        let new_id = r.new_id.as_deref().unwrap_or("?");
        match r.old_id.as_deref() {
            None => println!("pulled {} ({new_id})", r.image),
            Some(old) if old != new_id => {
                any_updated = true;
                println!("updated {} ({old} -> {new_id})", r.image);
            }
            Some(_) => println!("up to date {} ({new_id})", r.image),
        }
    }
    if any_updated {
        eprintln!(
            "note: existing sandboxes keep their current rootfs until recreated (`osbx compose down --rm && osbx compose up`)"
        );
    }
    Ok(())
}

/// `osbx compose down`.
pub fn compose_down(
    engine: &EngineClient,
    files: &[PathBuf],
    profiles: &[String],
    cli_args: &[String],
    no_user_base: bool,
    remove: bool,
    requested: &[String],
) -> io::Result<()> {
    let loaded = crate::compose::load(files, cli_args, no_user_base).map_err(io::Error::other)?;
    let selected = crate::compose::select_sandboxes(&loaded.project, profiles, requested)
        .map_err(io::Error::other)?;
    for (key, spec) in selected {
        let name = crate::compose::runtime_name(loaded.project.name.as_deref(), key, spec);
        if engine.get_sandbox(&name)?.is_none() {
            continue;
        }
        if remove {
            run_host_hooks(&spec.hooks.pre_remove, &loaded.dir)?;
            rm(engine, &name, true)?;
            eprintln!("removed {name}");
        } else {
            stop(engine, &name)?;
            eprintln!("stopped {name}");
        }
    }
    Ok(())
}

/// `osbx compose ps`.
pub fn compose_ps(
    engine: &EngineClient,
    files: &[PathBuf],
    profiles: &[String],
    cli_args: &[String],
    no_user_base: bool,
) -> io::Result<()> {
    let loaded = crate::compose::load(files, cli_args, no_user_base).map_err(io::Error::other)?;
    let active: std::collections::BTreeSet<&str> = loaded
        .project
        .active_sandboxes(profiles)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let existing: BTreeMap<String, String> = engine
        .list_sandboxes()?
        .into_iter()
        .map(|s| (s.name, s.status))
        .collect();
    println!(
        "{:<18} {:<24} {:<10} {:<10} PROFILE",
        "SANDBOX", "NAME", "AGENT", "STATUS"
    );
    for (key, spec) in &loaded.project.sandboxes {
        let name = crate::compose::runtime_name(loaded.project.name.as_deref(), key, spec);
        let status = existing
            .get(&name)
            .map(String::as_str)
            .unwrap_or("not created");
        let prof = if spec.profiles.is_empty() {
            "-".to_owned()
        } else if active.contains(key.as_str()) {
            format!("{} (active)", spec.profiles.join(","))
        } else {
            spec.profiles.join(",")
        };
        println!(
            "{:<18} {:<24} {:<10} {:<10} {}",
            key, name, spec.agent, status, prof
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use osbx_api::types::LaunchDto;

    #[test]
    fn names_and_images() {
        assert_eq!(
            default_name("shell", Some(Path::new("/home/me/my proj"))),
            "shell-my-proj"
        );
        assert_eq!(default_name("docker.io/sbx/claude:1.0", None), "claude");
        assert_eq!(image_for("shell"), "ubuntu:24.04");
        assert_eq!(image_for("debian:12"), "debian:12");
        assert_eq!(image_for("claude"), "docker.io/sbx/claude:latest");
    }

    #[test]
    fn agent_request_prefers_default_cwd_and_image_user() {
        let detail = SandboxDetail {
            name: "n".into(),
            guest_os: GuestOsDto::Linux,
            agent: "shell".into(),
            image: "i".into(),
            status: "running".into(),
            workspace: None,
            workdir: None,
            default_cwd: Some("/w".into()),
            mem_mib: 512,
            cpus: 1,
            root_size_mib: None,
            launch: LaunchDto {
                argv: vec!["claude".into()],
                env: vec![],
                user: "agent".into(),
                workdir: "/home/agent".into(),
            },
            sbx_platform: false,
            interactive_tail: None,
            spec_hash: None,
            ports: vec![],
            created: 0,
        };
        let r = agent_request(&detail, &[], false);
        assert_eq!(
            (r.argv, r.cwd.as_deref(), r.user.as_deref()),
            (vec!["claude".to_owned()], Some("/w"), Some("agent"))
        );
        let r = agent_request(&detail, &["bash".into()], false);
        assert_eq!(r.argv, ["bash"]);

        let mut win = detail;
        win.guest_os = GuestOsDto::Windows;
        win.default_cwd = None;
        assert_eq!(agent_request(&win, &[], false).cwd, None);
    }
}
