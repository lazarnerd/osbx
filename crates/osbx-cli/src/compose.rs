//! Shared `osbx compose` loading, default file discovery, and offline `check`/`config`/`plan`
//! helpers (platform-independent: works on Linux, Windows, and macOS).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Default filenames checked in the current directory when `-f` is omitted.
pub const DEFAULT_FILES: &[&str] = &["osbx-compose.yml", "osbx-compose.yaml"];
const OVERRIDE_FILES: &[&str] = &["osbx-compose.override.yml", "osbx-compose.override.yaml"];
const USER_BASE_FILES: &[&str] = &[".osbx-compose.yml", ".osbx-compose.yaml"];

/// Loaded compose project together with its primary file directory.
pub struct LoadedCompose {
    /// Compiled canonical internal specification IR.
    pub project: osbx_spec::ProjectSpec,
    /// Canonicalized directory of the primary compose file.
    pub dir: PathBuf,
}

/// Discover the ordered list of compose files (lowest priority first):
/// optional `~/.osbx-compose.yml|yaml` (unless `no_user_base`), then explicit `-f` files
/// (or auto-discovered `osbx-compose.yml|yaml` + optional `osbx-compose.override.yml|yaml`).
pub fn resolve_files(explicit: &[PathBuf], no_user_base: bool) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    if !no_user_base
        && let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        for name in USER_BASE_FILES {
            let p = Path::new(&home).join(name);
            if p.is_file() {
                paths.push(p);
                break;
            }
        }
    }
    if explicit.is_empty() {
        let primary = DEFAULT_FILES
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .ok_or_else(|| {
                "no osbx-compose.yml or osbx-compose.yaml found in current directory (pass -f FILE)"
                    .to_owned()
            })?;
        paths.push(primary);
        for name in OVERRIDE_FILES {
            let p = PathBuf::from(name);
            if p.is_file() {
                paths.push(p);
                break;
            }
        }
    } else {
        paths.extend(explicit.iter().cloned());
    }
    Ok(paths)
}

/// Parse `--arg name=value` flags into a map.
pub fn parse_kv_args(raw: &[String], flag: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for item in raw {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| format!("{flag} {item:?}: expected name=value"))?;
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}

/// Load and compile compose files into the canonical [`osbx_spec::ProjectSpec`].
pub fn load(
    explicit_files: &[PathBuf],
    cli_args: &[String],
    no_user_base: bool,
) -> Result<LoadedCompose, String> {
    let paths = resolve_files(explicit_files, no_user_base)?;
    let primary = paths
        .last()
        .ok_or_else(|| "no compose files to load".to_owned())?;
    let parent = primary
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = crate::sys::plain_path(
        &std::fs::canonicalize(parent).map_err(|e| format!("{}: {e}", parent.display()))?,
    );
    let dir_str = dir.to_string_lossy().into_owned();
    let args = parse_kv_args(cli_args, "--arg")?;
    let vars: BTreeMap<String, String> = std::env::vars().collect();
    let ctx = osbx_compose::Context {
        project_dir: dir_str.clone(),
        file_dir: dir_str,
        args,
        vars,
        env_files: BTreeMap::new(),
    };
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let project = osbx_compose::compile_files(&refs, &ctx).map_err(|e| e.to_string())?;
    Ok(LoadedCompose { project, dir })
}

/// Select the target sandboxes from `project`, respecting `--profile` and optional explicit names.
pub fn select_sandboxes<'a>(
    project: &'a osbx_spec::ProjectSpec,
    profiles: &[String],
    requested: &[String],
) -> Result<Vec<(&'a str, &'a osbx_spec::SandboxSpec)>, String> {
    if requested.is_empty() {
        let active = project.active_sandboxes(profiles);
        if active.is_empty() {
            return Err(
                "no active sandboxes (all declared sandboxes require --profile)".to_owned(),
            );
        }
        return Ok(active);
    }
    let mut out = Vec::with_capacity(requested.len());
    for name in requested {
        let Some((k, sb)) = project.sandboxes.get_key_value(name) else {
            let known: Vec<&str> = project.sandboxes.keys().map(String::as_str).collect();
            return Err(format!(
                "unknown sandbox {name:?} (declared: {})",
                known.join(", ")
            ));
        };
        out.push((k.as_str(), sb));
    }
    Ok(out)
}

/// Resolve the runtime sandbox name for a compose sandbox entry.
pub fn runtime_name(
    project_name: Option<&str>,
    key: &str,
    spec: &osbx_spec::SandboxSpec,
) -> String {
    if let Some(explicit) = &spec.name {
        return explicit.clone();
    }
    match project_name {
        Some(p) if !p.is_empty() && p != key => format!("{p}-{key}"),
        _ => key.to_owned(),
    }
}

/// Whether a declared sandbox in a plan is new, modified, or unchanged compared to its stored
/// `sandbox.json` fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanChange {
    /// Sandbox does not exist on disk yet.
    New,
    /// Sandbox exists, but its compiled specification changed since last approval.
    Changed,
    /// Sandbox exists and matches the compiled specification.
    Unchanged,
}

/// Compute a deterministic 128-bit fingerprint of a compiled [`osbx_spec::SandboxSpec`].
/// Used to detect spec changes between `compose up` / `env run` invocations.
pub fn spec_hash(spec: &osbx_spec::SandboxSpec) -> String {
    let bytes = serde_json::to_vec(spec).unwrap_or_default();
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in &bytes {
        h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        h2 = (h2.wrapping_mul(0x0000_0100_0000_01b3)) ^ u64::from(b).wrapping_mul(0x9e37_79b9);
    }
    format!("{h1:016x}{h2:016x}")
}

fn secret_status(
    stored: Option<&[osbx_api::types::SecretMeta]>,
    sandbox_name: &str,
    key: &str,
    sec: &osbx_spec::SecretSpec,
) -> String {
    if let Some(val) = &sec.value {
        return match &val.source {
            osbx_spec::SecretSource::Value(_) => "inline literal (WARNING)".into(),
            osbx_spec::SecretSource::Ref(r) => format!("from ref {r}"),
            osbx_spec::SecretSource::Command(_) => "from host command".into(),
        };
    }
    let Some(list) = stored else {
        return "secrets service unavailable".into();
    };
    use osbx_api::types::SecretScopeDto;
    let has_sb = list
        .iter()
        .any(|m| m.scope == SecretScopeDto::Sandbox(sandbox_name.to_owned()) && m.service == key);
    let has_global = list
        .iter()
        .any(|m| m.scope == SecretScopeDto::Global && m.service == key);
    let oauth_key = format!("oauth/{key}");
    let has_oauth = list
        .iter()
        .any(|m| m.scope == SecretScopeDto::Global && m.service == oauth_key);
    match (has_sb, has_global, has_oauth) {
        (true, _, true) => "stored on host (sandbox api-key + oauth)".into(),
        (true, _, false) => "stored on host (sandbox api-key)".into(),
        (false, true, true) => "stored on host (global api-key + oauth)".into(),
        (false, true, false) => "stored on host (global api-key)".into(),
        (false, false, true) => "stored on host (oauth)".into(),
        (false, false, false) => "not stored yet (sign in in sandbox or `osbx secret set`)".into(),
    }
}

fn secret_domains(key: &str, sec: &osbx_spec::SecretSpec) -> Vec<String> {
    let mut domains = Vec::new();
    if let Some(inj) = &sec.inject {
        for r in &inj.rules {
            if !domains.contains(&r.domain) {
                domains.push(r.domain.clone());
            }
        }
    }
    for d in sec
        .bindings
        .api_key_domains
        .iter()
        .chain(sec.bindings.oauth_domains.iter())
    {
        if !domains.contains(d) {
            domains.push(d.clone());
        }
    }
    if domains.is_empty() {
        let base_service = key.split_once(':').map_or(key, |(s, _)| s);
        if let Some(svc) = osbx_secrets::find_service(base_service) {
            for r in svc.inject_rules() {
                if !domains.contains(&r.domain) {
                    domains.push(r.domain);
                }
            }
        }
    }
    domains
}

/// Validate that `spec` can be deployed to a remote engine (no local host mounts or local kit
/// directories that only exist on the client machine).
pub fn validate_remote_spec(key: &str, spec: &osbx_spec::SandboxSpec) -> Result<(), String> {
    if spec.workspace.is_some() {
        return Err(format!(
            "sandbox {key:?}: local workspace mounts are not supported on remote engines (remove `workspace:` or use named volumes + `osbx cp`)"
        ));
    }
    for k in &spec.kits {
        if k.kind == osbx_spec::KitSourceKind::Local {
            return Err(format!(
                "sandbox {key:?}: local kit directory {:?} cannot be deployed to a remote engine (publish it as an OCI kit image first)",
                k.source
            ));
        }
        if !k.mounts.is_empty() {
            return Err(format!(
                "sandbox {key:?}: kit {:?} declares local host mounts, which are not supported on remote engines",
                k.handle
            ));
        }
    }
    for m in &spec.mounts {
        if matches!(
            m.kind,
            osbx_spec::MountKind::Bind
                | osbx_spec::MountKind::KitMount
                | osbx_spec::MountKind::Clone
        ) {
            return Err(format!(
                "sandbox {key:?}: local {:?} mount {:?} -> {:?} is not supported on remote engines (use named volumes or `osbx cp`)",
                m.kind, m.source, m.target
            ));
        }
    }
    Ok(())
}

/// Render a human-readable plan/check summary for a compiled [`osbx_spec::ProjectSpec`].
pub fn format_plan(
    project: &osbx_spec::ProjectSpec,
    profiles: &[String],
    stored_secrets: Option<&[osbx_api::types::SecretMeta]>,
) -> String {
    format_plan_with_changes(project, profiles, &BTreeMap::new(), stored_secrets)
}

/// Render a plan summary annotated with per-sandbox [`PlanChange`] badges (`[NEW]`, `[CHANGED]`,
/// `[unchanged]`) and detailed credential/subscription visibility.
pub fn format_plan_with_changes(
    project: &osbx_spec::ProjectSpec,
    profiles: &[String],
    changes: &BTreeMap<String, PlanChange>,
    stored_secrets: Option<&[osbx_api::types::SecretMeta]>,
) -> String {
    let mut out = String::new();
    if let Some(name) = &project.name {
        out += &format!("project: {name}\n");
    }
    if !project.volumes.is_empty() {
        let names: Vec<&str> = project.volumes.keys().map(String::as_str).collect();
        out += &format!("volumes: {}\n", names.join(", "));
    }
    let active: std::collections::BTreeSet<&str> = project
        .active_sandboxes(profiles)
        .into_iter()
        .map(|(k, _)| k)
        .collect();

    for (key, sb) in &project.sandboxes {
        let rname = runtime_name(project.name.as_deref(), key, sb);
        let status = match changes.get(key) {
            Some(PlanChange::New) => "NEW",
            Some(PlanChange::Changed) => "CHANGED",
            Some(PlanChange::Unchanged) => "unchanged",
            None if active.contains(key.as_str()) => "active",
            None => "inactive (profile)",
        };
        out += &format!(
            "\nsandbox {key} -> {rname} [{status}]\n  agent: {}\n",
            sb.agent
        );
        if let Some(img) = &sb.image {
            out += &format!("  image: {img}\n");
        }
        if let Some(tpl) = &sb.template {
            out += &format!("  template: {tpl}\n");
        }
        if let Some(wd) = &sb.workdir {
            out += &format!("  workspace (cwd): {wd}\n");
        }
        if let Some(ws) = &sb.workspace {
            out += &format!("  workspace: {} ({:?})\n", ws.host_path, ws.mode);
        }
        if sb.resources.cpus.is_some()
            || sb.resources.memory_mib.is_some()
            || sb.resources.disks.root_mib.is_some()
        {
            out += &format!(
                "  resources: cpus={} mem={}MiB root={}MiB\n",
                sb.resources
                    .cpus
                    .map_or("default".into(), |c| c.to_string()),
                sb.resources
                    .memory_mib
                    .map_or("default".into(), |m| m.to_string()),
                sb.resources
                    .disks
                    .root_mib
                    .map_or("default".into(), |d| d.to_string()),
            );
        }
        for m in &sb.mounts {
            let ro = if m.read_only { " (ro)" } else { "" };
            out += &format!("  mount [{:?}]: {} -> {}{ro}\n", m.kind, m.source, m.target);
        }
        for k in &sb.kits {
            out += &format!(
                "  kit: {} -> handle {:?} ({:?})\n",
                k.source, k.handle, k.kind
            );
            for (guest, host) in &k.mounts {
                out += &format!("    kit mount: {host} -> {guest}\n");
            }
        }
        for p in &sb.ports {
            out += &format!(
                "  port: {}:{} -> {} ({:?})\n",
                p.host_ip, p.host, p.target, p.protocol
            );
        }
        if sb.capabilities.kvm.is_some_and(|c| c.enabled) {
            out += "  capability: kvm@1\n";
        }
        if sb.capabilities.docker.is_some_and(|c| c.enabled) {
            out += "  capability: dockerd@1\n";
        }
        if sb.firewall.default.is_some() || !sb.firewall.rules.is_empty() {
            out += &format!(
                "  firewall: default={:?}, {} rule(s)\n",
                sb.firewall.default,
                sb.firewall.rules.len()
            );
        }
        if sb.secrets.is_empty() {
            out += "  credentials: (none explicitly restricted; host global/kit secrets apply)\n";
        } else {
            out += "  credentials (strict allowlist):\n";
            for (sname, sec) in &sb.secrets {
                let doms = secret_domains(sname, sec);
                let dom_str = if doms.is_empty() {
                    String::new()
                } else {
                    format!(" -> {}", doms.join(", "))
                };
                let opt = if sec.required { "" } else { " (optional)" };
                let st = secret_status(stored_secrets, &rname, sname, sec);
                out += &format!("    - {sname}{dom_str}{opt} [{st}]\n");
                if sec.is_literal() {
                    out += &format!(
                        "      WARNING: secret {sname:?} embeds a literal value; use ref: or command:\n"
                    );
                }
            }
        }
        if sb.hooks.has_host_hooks() {
            out += "  NOTE: host lifecycle hooks run on the host with your privileges\n";
        }
    }
    out
}

/// Serialize a compiled [`osbx_spec::ProjectSpec`] as canonical YAML or JSON.
pub fn format_config(project: &osbx_spec::ProjectSpec, json: bool) -> Result<String, String> {
    if json {
        serde_json::to_string_pretty(project).map_err(|e| e.to_string())
    } else {
        serde_yaml_ng::to_string(project).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_name_rules() {
        let p = osbx_compose::compile(
            &["name: demo\nsandboxes:\n  dev:\n    agent: shell\n  demo:\n    agent: shell\n  custom:\n    sandbox_name: exact\n    agent: shell\n"],
            &osbx_compose::Context::default(),
        )
        .unwrap();
        assert_eq!(
            runtime_name(p.name.as_deref(), "dev", &p.sandboxes["dev"]),
            "demo-dev"
        );
        assert_eq!(
            runtime_name(p.name.as_deref(), "demo", &p.sandboxes["demo"]),
            "demo"
        );
        assert_eq!(
            runtime_name(p.name.as_deref(), "custom", &p.sandboxes["custom"]),
            "exact"
        );
    }

    #[test]
    fn config_outputs_valid_yaml_and_json() {
        let p = osbx_compose::compile(
            &["sandboxes:\n  s:\n    agent: claude\n    cpus: 4\n    memory: 4G\n"],
            &osbx_compose::Context::default(),
        )
        .unwrap();
        let yaml = format_config(&p, false).unwrap();
        let back: osbx_spec::ProjectSpec = serde_yaml_ng::from_str(&yaml).unwrap();
        assert_eq!(back, p);
        let json = format_config(&p, true).unwrap();
        let back_json: osbx_spec::ProjectSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back_json, p);
    }
}
