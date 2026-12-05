//! Engine-side sandbox lifecycle, template, image, policy, VMM probe, and Windows build operations.

use crate::state::{
    GuestOs, Launch, Record, StoredPolicy, StoredRule, StoredShare, Workspace, WorkspaceMode,
    assets_dir, check_name, home, sandbox_dir,
};
use crate::supervisor;
use osbx_api::SecretsClient;
use osbx_api::types::{
    CreateSandboxReq, CreateSandboxResp, GuestOsDto, LaunchDto, PendingDestDto, PublishedPort,
    PullImageResult, PullImagesReq, PullImagesResp, SandboxDetail, SandboxSummary, ShareDto,
    StoredPolicyDto, StoredRuleDto, TemplateInfo, UpdateSandboxReq, UpdateSandboxResp,
    VmmProbeResp, WindowsBuildBaseReq, WindowsBuildReq, WindowsImportReq, WindowsInstallerDto,
    WindowsSourceInfo, WorkspaceDto, WorkspaceModeDto,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

fn guest_os_from_dto(g: GuestOsDto) -> GuestOs {
    match g {
        GuestOsDto::Linux => GuestOs::Linux,
        GuestOsDto::Windows => GuestOs::Windows,
    }
}

fn guest_os_to_dto(g: GuestOs) -> GuestOsDto {
    match g {
        GuestOs::Linux => GuestOsDto::Linux,
        GuestOs::Windows => GuestOsDto::Windows,
    }
}

fn workspace_to_dto(w: &Workspace) -> WorkspaceDto {
    WorkspaceDto {
        host: w.host.to_string_lossy().into_owned(),
        mode: match w.mode {
            WorkspaceMode::Direct => WorkspaceModeDto::Direct,
            WorkspaceMode::Clone => WorkspaceModeDto::Clone,
        },
        backend: w.backend,
    }
}

fn launch_to_dto(l: &Launch) -> LaunchDto {
    LaunchDto {
        argv: l.argv.clone(),
        env: l.env.clone(),
        user: l.user.clone(),
        workdir: l.workdir.clone(),
    }
}

fn file_stamp(p: &Path) -> io::Result<String> {
    let m = std::fs::metadata(p)?;
    let t = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Ok(format!("{}-{t}", m.len()))
}

/// Build (or reuse) the read-only base root filesystem for `image` with kit content `overlays`.
fn base_rootfs(
    image: &str,
    overlays: &[String],
    on_log: &mut dyn FnMut(&str),
) -> io::Result<PathBuf> {
    let mut key = crate::images::image_id(image)?;
    for o in overlays {
        key.push('+');
        key.push_str(&crate::images::image_id(o)?);
    }
    let agent = assets_dir().join("osbx-agent");
    if !agent.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{} missing (run guest/build-assets.sh --with-osbx, set OSBX_ASSETS)",
                agent.display()
            ),
        ));
    }
    let probe = assets_dir().join("osbx-probe");
    let mut stamp = file_stamp(&agent)?;
    if probe.exists() {
        stamp.push('-');
        stamp.push_str(&file_stamp(&probe)?);
    }
    let key = format!("{key}-{stamp}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    let dir = home().join("images");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{h:016x}.img"));
    if path.exists() {
        return Ok(path);
    }
    on_log(&format!(
        "building root filesystem from {image}{} ...",
        if overlays.is_empty() {
            String::new()
        } else {
            format!(" + {} kit layer(s)", overlays.len())
        }
    ));
    let tmp = path.with_extension("building");
    let extra: Vec<&Path> = if probe.exists() {
        vec![probe.as_path()]
    } else {
        vec![]
    };
    crate::images::build_base(image, overlays, &tmp, &agent, &extra)?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

fn template_dir() -> PathBuf {
    home().join("templates")
}

/// Save a stopped sandbox's root disk and launch settings as a reusable template.
pub fn save(name: &str, template: &str) -> io::Result<()> {
    check_name(template).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let rec = Record::load(name)?;
    if supervisor::is_running(name) {
        return Err(io::Error::other(format!(
            "stop {name} first: a template is taken from a consistent disk"
        )));
    }
    let dir = template_dir();
    std::fs::create_dir_all(&dir)?;
    osbx_vmm::disk::copy_sparse(
        &sandbox_dir(name).join("root.img"),
        &dir.join(format!("{template}.img")),
    )
    .map_err(|e| io::Error::new(e.kind(), format!("copying the disk failed: {e}")))?;
    let meta = json!({"from": name, "image": rec.image, "launch": rec.launch});
    crate::state::write_atomic(
        &dir.join(format!("{template}.json")),
        meta.to_string().as_bytes(),
    )
}

/// List saved templates.
pub fn templates() -> Vec<TemplateInfo> {
    let mut names: Vec<String> = std::fs::read_dir(template_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_suffix(".json")
                .map(str::to_owned)
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let meta: Value = std::fs::read(template_dir().join(format!("{name}.json")))
                .ok()
                .and_then(|d| serde_json::from_slice(&d).ok())
                .unwrap_or_default();
            let guest_os = match meta["guest_os"].as_str() {
                Some("windows") => GuestOsDto::Windows,
                _ => GuestOsDto::Linux,
            };
            TemplateInfo {
                name,
                from: meta["from"].as_str().unwrap_or("?").to_owned(),
                image: meta["image"].as_str().unwrap_or("?").to_owned(),
                guest_os,
                imported: meta["imported"].as_bool() == Some(true),
                derived: meta["derived"].as_bool() == Some(true),
                parent: meta["parent"].as_str().map(str::to_owned),
            }
        })
        .collect()
}

/// Grow an (unattached) ext4 disk image to `mib` MiB.
pub fn grow_disk(img: &Path, mib: u64) -> io::Result<bool> {
    let want = mib << 20;
    let have = std::fs::metadata(img)?.len();
    if want <= have {
        if want < have {
            eprintln!(
                "note: disk is {} MiB, larger than the requested {mib} MiB; disks are never shrunk",
                have >> 20
            );
        }
        return Ok(false);
    }
    eprintln!("growing root disk {} -> {mib} MiB ...", have >> 20);
    osbx_vmm::disk::grow_sparse(img, want)?;
    let fsck = match Command::new("e2fsck").args(["-f", "-p"]).arg(img).output() {
        Ok(o) => o,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    if fsck.status.code().is_none_or(|c| c > 1) {
        return Err(io::Error::other(format!(
            "e2fsck failed before resizing: {}",
            String::from_utf8_lossy(&fsck.stdout).trim()
        )));
    }
    let rs = Command::new("resize2fs").arg(img).output()?;
    if !rs.status.success() {
        return Err(io::Error::other(format!(
            "resize2fs failed: {}",
            String::from_utf8_lossy(&rs.stderr).trim()
        )));
    }
    Ok(true)
}

/// Derive a default sandbox name from `agent` and an optional workspace directory.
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

fn is_local_kit_path(source: &str) -> bool {
    source.starts_with('.')
        || source.starts_with('/')
        || Path::new(source).is_absolute()
        || Path::new(source).is_dir()
}

fn apply_pull_policy_for_create(
    req: &CreateSandboxReq,
    windows: bool,
    on_log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    let policy = req.pull_policy.unwrap_or(osbx_spec::PullPolicy::Missing);
    if matches!(policy, osbx_spec::PullPolicy::Missing) {
        return Ok(());
    }
    let mut items: Vec<(String, bool)> = Vec::new();
    let mut push_unique = |img: String, win: bool| {
        if !items.iter().any(|(i, w)| i == &img && *w == win) {
            items.push((img, win));
        }
    };
    if req.template.is_some() {
        if windows {
            for k in &req.kits {
                if !is_local_kit_path(k) {
                    push_unique(k.clone(), true);
                }
            }
        }
    } else {
        if let Some(img) = &req.image {
            push_unique(img.clone(), false);
        }
        let mut has_oci_kit = false;
        for k in &req.kits {
            if !is_local_kit_path(k) {
                has_oci_kit = true;
                push_unique(k.clone(), false);
            }
        }
        if req.image.is_none() && !has_oci_kit {
            push_unique(image_for(&req.agent), false);
        }
    }

    match policy {
        osbx_spec::PullPolicy::Missing => Ok(()),
        osbx_spec::PullPolicy::Always => {
            for (img, win) in items {
                on_log(&format!("pulling {img} ..."));
                let out = if win {
                    crate::images::pull_windows(&img)?
                } else {
                    crate::images::pull(&img)?
                };
                if out.updated() {
                    on_log(&format!(
                        "  updated {img} ({} -> {})",
                        out.old_id.as_deref().unwrap_or("?"),
                        out.new_id
                    ));
                }
            }
            Ok(())
        }
        osbx_spec::PullPolicy::Never => {
            for (img, win) in items {
                if !win && !crate::images::is_cached(&img) {
                    return Err(io::Error::other(format!(
                        "image {img:?} is not cached locally and pull_policy is \"never\"; run `osbx compose pull` first"
                    )));
                }
            }
            Ok(())
        }
    }
}

/// Create a sandbox on this engine (does not start it).
pub fn create(
    o: &CreateSandboxReq,
    secrets: &SecretsClient,
    on_log: &mut dyn FnMut(&str),
) -> io::Result<CreateSandboxResp> {
    let ws = if o.no_workspace {
        None
    } else if let Some(raw) = &o.workspace {
        let p = Path::new(raw);
        Some(crate::state::plain_path(
            &std::fs::canonicalize(p)
                .map_err(|e| io::Error::new(e.kind(), format!("workspace {}: {e}", p.display())))?,
        ))
    } else {
        None
    };
    if o.clone && ws.as_ref().is_none_or(|w| !w.join(".git").exists()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--clone needs a workspace that is a git repository",
        ));
    }
    let name = o
        .name
        .clone()
        .unwrap_or_else(|| default_name(&o.agent, ws.as_deref()));
    check_name(&name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if sandbox_dir(&name).join("sandbox.json").exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("sandbox {name:?} already exists"),
        ));
    }

    let req_guest_os = o.guest_os.map(guest_os_from_dto);
    let windows = match req_guest_os {
        Some(g) => g == GuestOs::Windows,
        None => o
            .template
            .as_deref()
            .is_some_and(|t| crate::wintpl::Template::load(t).is_ok_and(|t| t.is_windows())),
    };

    apply_pull_policy_for_create(o, windows, on_log)?;

    let supplied_args = crate::kits::SuppliedKitArgs::parse(&o.kit_args)?;
    let mut kits = Vec::with_capacity(o.kits.len());
    let mut used_unscoped = std::collections::BTreeSet::new();
    for k in &o.kits {
        let (rec, used) = crate::kits::load_for(k, &supplied_args, windows)?;
        used_unscoped.extend(used);
        kits.push(rec);
    }
    if o.kvm {
        kits.push(crate::kits::KitRecord {
            source: "--kvm".into(),
            handle: "osbx-kvm".into(),
            kind: "mixin".into(),
            descriptor: "schemaVersion: \"3\"\nkind: mixin\ncapabilities:\n  - type: com.docker.sandbox/kvm@1\n".into(),
            image: None,
            granted: vec![],
            skipped: vec![],
            env: BTreeMap::new(),
            platform: None,
            recipe: None,
        });
    }
    if o.image.is_none()
        && o.template.is_none()
        && !windows
        && !kits.iter().any(|k| k.kind == "workload")
        && let Some((w, used)) =
            crate::kits::workload_for_image(&image_for(&o.agent), &supplied_args)?
    {
        used_unscoped.extend(used);
        kits.insert(0, w);
    }
    for handle in supplied_args.by_kit.keys() {
        if !kits.iter().any(|k| &k.handle == handle) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--kit-arg: no kit with handle {handle:?} in this sandbox"),
            ));
        }
    }
    for arg_name in supplied_args.unscoped.keys() {
        if !used_unscoped.contains(arg_name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--kit-arg {arg_name:?}: no kit declares this argument"),
            ));
        }
    }
    let kvm_available = osbx_vmm::probe().nested_ready();
    let ssh_agent_available = crate::kits::host_ssh_auth_sock().is_some();
    crate::kits::plan(&mut kits, kvm_available, ssh_agent_available)?;
    if let Some(bindings) = secrets.load_bindings()? {
        crate::kits::check_credential_bindings(&kits, &bindings).map_err(io::Error::other)?;
    }
    let base_mem = if o.mem_mib == 0 { 2048 } else { o.mem_mib };
    let base_cpus = if o.cpus == 0 { 2 } else { o.cpus };
    let kit_res = crate::kits::resources(&kits);
    let mem_mib = kit_res.mem_mib.map_or(base_mem, |m| base_mem.max(m));
    let cpus = kit_res.cpus.map_or(base_cpus, |c| base_cpus.max(c));
    for k in &kits {
        on_log(&format!("kit {}", crate::kits::describe(k)));
    }

    let template = if windows {
        let t = windows_kit_template(o.template.as_deref(), &kits, mem_mib, cpus, on_log)?;
        Some(t)
    } else {
        o.template.clone()
    };

    let workload_image = kits
        .iter()
        .find(|k| k.kind == "workload")
        .and_then(|k| k.image.clone());
    let image = o
        .image
        .clone()
        .or(workload_image)
        .unwrap_or_else(|| image_for(&o.agent));
    let overlays: Vec<String> = kits
        .iter()
        .filter(|k| k.kind == "mixin")
        .filter_map(|k| k.image.clone())
        .collect();
    let mut disk_bus = None;
    let (image, base, launch, guest_os, template_vars, is_qcow2_tpl, template_vtpm) =
        match &template {
            Some(t) => {
                let meta: Value = serde_json::from_slice(
                    &std::fs::read(template_dir().join(format!("{t}.json"))).map_err(|e| {
                        io::Error::new(e.kind(), format!("no template {t:?} ({e})"))
                    })?,
                )
                .map_err(io::Error::other)?;
                if !overlays.is_empty() && !windows {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--template cannot be combined with kits that add content",
                    ));
                }
                disk_bus = meta["disk_bus"].as_str().map(str::to_owned);
                let tpl_os = match meta["guest_os"].as_str() {
                    Some("windows") => GuestOs::Windows,
                    _ => GuestOs::Linux,
                };
                let guest_os = req_guest_os.unwrap_or(tpl_os);
                let is_qcow2 = meta["disk_format"].as_str() == Some("qcow2")
                    || template_dir().join(format!("{t}.qcow2")).exists();
                let disk = if is_qcow2 {
                    template_dir().join(format!("{t}.qcow2"))
                } else {
                    template_dir().join(format!("{t}.img"))
                };
                let vars = template_dir().join(format!("{t}.vars.fd"));
                let launch: Launch =
                    serde_json::from_value(meta["launch"].clone()).map_err(io::Error::other)?;
                let tpl_vtpm = meta["vtpm"].as_bool().unwrap_or(false);
                (
                    meta["image"].as_str().unwrap_or(&image).to_owned(),
                    disk,
                    launch,
                    guest_os,
                    vars.exists().then_some(vars),
                    is_qcow2,
                    tpl_vtpm,
                )
            }
            None => {
                if req_guest_os == Some(GuestOs::Windows) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Windows sandboxes require --template <name> (build one with `osbx windows build-base`)",
                    ));
                }
                let base = base_rootfs(&image, &overlays, on_log)?;
                let launch = crate::images::launch_of(&image)?;
                (image, base, launch, GuestOs::Linux, None, false, false)
            }
        };

    let dir = sandbox_dir(&name);
    std::fs::create_dir_all(&dir)?;
    if is_qcow2_tpl {
        osbx_vmm::qcow2::create_overlay(&dir.join("root.qcow2"), &base).map_err(|e| {
            io::Error::new(e.kind(), format!("creating CoW disk overlay failed: {e}"))
        })?;
    } else {
        osbx_vmm::disk::copy_sparse(&base, &dir.join("root.img")).map_err(|e| {
            io::Error::new(e.kind(), format!("copying the root filesystem failed: {e}"))
        })?;
        if let Some(mib) = o.root_size_mib {
            grow_disk(&dir.join("root.img"), mib)?;
        }
    }
    if guest_os == GuestOs::Windows {
        let vars_dst = dir.join("ovmf_vars.fd");
        if let Some(vars_src) = template_vars {
            std::fs::copy(&vars_src, &vars_dst)?;
        } else {
            let (_, default_vars) = crate::windows::find_ovmf(None, None)?;
            std::fs::copy(&default_vars, &vars_dst)?;
        }
    }
    let mem_mib = if guest_os == GuestOs::Windows && mem_mib < 4096 {
        4096
    } else {
        mem_mib
    };
    if o.clone
        && let Some(repo) = &ws
    {
        make_clone(&name, repo)?;
    }
    let (cert, key) = osbx_proxy::Ca::generate_pem(&format!("osbx sandbox {name}"))
        .map_err(|e| io::Error::other(e.to_string()))?;
    std::fs::write(dir.join("ca.pem"), cert)?;
    crate::sys::write_private(&dir.join("ca.key"), key.as_bytes())?;
    let env: BTreeMap<String, String> = o
        .env
        .iter()
        .map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("-e {kv:?}: expected KEY=VALUE"),
                    )
                })
        })
        .collect::<io::Result<_>>()?;

    let mounts: BTreeMap<String, PathBuf> = o
        .mounts
        .iter()
        .map(|(k, v)| (k.clone(), PathBuf::from(v)))
        .collect();

    let mut extra_shares: Vec<StoredShare> = o
        .extra_shares
        .iter()
        .map(|s: &ShareDto| StoredShare {
            host_dir: PathBuf::from(&s.host_dir),
            guest_path: s.guest_path.clone(),
            read_only: s.read_only,
            backend: s.backend,
        })
        .collect();
    for nv in &o.named_volumes {
        let host_dir = home().join("volumes").join(&nv.volume_key);
        extra_shares.push(StoredShare {
            host_dir,
            guest_path: nv.guest_path.clone(),
            read_only: nv.read_only,
            backend: nv.backend,
        });
    }

    Record {
        name: name.clone(),
        guest_os,
        agent: o.agent.clone(),
        image,
        workspace: ws.map(|host| Workspace {
            host,
            mode: if o.clone {
                WorkspaceMode::Clone
            } else {
                WorkspaceMode::Direct
            },
            backend: o.share_backend,
        }),
        env,
        mem_mib,
        cpus,
        root_size_mib: o.root_size_mib,
        kits,
        docker: o.docker,
        mounts,
        workdir: o.workdir.clone(),
        extra_shares,
        firewall: o.firewall.clone(),
        vtpm: o.vtpm || template_vtpm,
        disk_bus,
        allowed_secrets: o.allowed_secrets.clone(),
        spec_hash: o.spec_hash.clone(),
        launch,
        created: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    }
    .save()?;
    Ok(CreateSandboxResp { name })
}

/// Update mutable runtime settings on an existing sandbox.
pub fn update(name: &str, req: &UpdateSandboxReq) -> io::Result<UpdateSandboxResp> {
    let mut rec = Record::load(name)?;
    let before = (
        rec.mem_mib,
        rec.cpus,
        rec.root_size_mib,
        rec.firewall.clone(),
        rec.allowed_secrets.clone(),
    );
    let hash_changed = req
        .spec_hash
        .as_ref()
        .is_some_and(|h| rec.spec_hash.as_deref() != Some(h.as_str()));
    if let Some(m) = req.mem_mib {
        rec.mem_mib = m;
    }
    if let Some(c) = req.cpus {
        rec.cpus = c;
    }
    if let Some(d) = req.root_size_mib {
        rec.root_size_mib = Some(d);
    }
    if let Some(fw) = &req.firewall {
        rec.firewall = Some(fw.clone());
    }
    if let Some(allowed) = &req.allowed_secrets {
        rec.allowed_secrets = allowed.clone();
    }
    if let Some(h) = &req.spec_hash {
        rec.spec_hash = Some(h.clone());
    }
    let runtime_changed = (
        rec.mem_mib,
        rec.cpus,
        rec.root_size_mib,
        rec.firewall.clone(),
        rec.allowed_secrets.clone(),
    ) != before;
    if runtime_changed || hash_changed {
        rec.save()?;
    }
    Ok(UpdateSandboxResp {
        runtime_changed,
        running: supervisor::is_running(name),
        mem_mib: rec.mem_mib,
        cpus: rec.cpus,
        root_size_mib: rec.root_size_mib,
    })
}

fn windows_kit_template(
    template: Option<&str>,
    kits: &[crate::kits::KitRecord],
    mem_mib: usize,
    cpus: u8,
    on_log: &mut dyn FnMut(&str),
) -> io::Result<String> {
    let workload = kits.iter().find(|k| k.kind == "workload");
    let mut base = match workload.and_then(|k| k.recipe.as_deref()) {
        Some(recipe) => {
            let k = workload.unwrap();
            build_kit_recipe(k, Path::new(recipe), template, kits, mem_mib, cpus, on_log)?
        }
        None => template.map(str::to_owned).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows sandboxes require --template <name> (build one with `osbx windows build-base`, import your own with `osbx windows import`) or a Windows workload kit with a Dockerfile recipe",
            )
        })?,
    };
    let mut images: Vec<String> = Vec::new();
    for k in kits.iter().filter(|k| k.kind == "workload") {
        images.extend(k.image.clone());
    }
    for k in kits.iter().filter(|k| k.kind == "mixin") {
        images.extend(k.image.clone());
    }
    if !images.is_empty() {
        base = crate::wintpl::with_kit_layers(&base, &images)?;
    }
    Ok(base)
}

fn build_kit_recipe(
    kit: &crate::kits::KitRecord,
    dockerfile: &Path,
    base: Option<&str>,
    kits: &[crate::kits::KitRecord],
    mem_mib: usize,
    cpus: u8,
    on_log: &mut dyn FnMut(&str),
) -> io::Result<String> {
    let context = match std::fs::canonicalize(&kit.source) {
        Ok(d) if d.is_dir() => d,
        _ => dockerfile.parent().unwrap_or(Path::new(".")).to_path_buf(),
    };
    let mut fp = vec![kit.source.clone(), base.unwrap_or("").to_owned()];
    fp.push(std::fs::read_to_string(dockerfile)?);
    let mut stack = vec![context.clone()];
    while let Some(d) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&d)?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                stack.push(e.path());
            } else {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                fp.push(format!("{}:{}:{mtime}", e.path().display(), m.len()));
            }
        }
    }
    if let Some(b) = base {
        fp.push(crate::wintpl::Template::load(b)?.stamp()?);
    }
    let refs: Vec<&str> = fp.iter().map(String::as_str).collect();
    let key = crate::wintpl::digest(&refs);
    let name = format!("kit-{}-{key}", kit.handle);
    if crate::wintpl::Template::exists(&name) {
        on_log(&format!(
            "kit {}: template {name} is up to date",
            kit.handle
        ));
        return Ok(name);
    }
    let mut rules = Vec::new();
    for r in crate::kits::network_rules(kits) {
        if r.phase == "install" || r.phase == "runtime" {
            let action = if r.allow {
                osbx_policy::Action::Allow
            } else {
                osbx_policy::Action::Deny
            };
            let mut rule =
                osbx_policy::Rule::new(action, &r.dest, osbx_policy::Origin::Kit(r.kit.clone()))
                    .map_err(|e| io::Error::other(format!("kit {}: {}: {e}", r.kit, r.dest)))?;
            rule.http = r.http;
            rules.push(rule);
        }
    }
    on_log(&format!(
        "kit {}: building its Windows template from {}",
        kit.handle,
        dockerfile.display()
    ));
    let mut meta = serde_json::Map::new();
    meta.insert("kit".into(), Value::String(kit.source.clone()));
    crate::winbuild::build(&crate::winbuild::BuildOpts {
        dockerfile: dockerfile.to_path_buf(),
        context,
        name: name.clone(),
        base: base.map(str::to_owned),
        rules,
        mem_mib: mem_mib.max(4096),
        cpus,
        meta,
        ..Default::default()
    })?;
    Ok(name)
}

fn make_clone(name: &str, repo: &Path) -> io::Result<()> {
    let clone = sandbox_dir(name).join("clone");
    let git = |args: &[&std::ffi::OsStr]| -> io::Result<()> {
        let out = Command::new("git").args(args).output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "git {:?}: {}",
                args,
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    };
    std::fs::create_dir_all(sandbox_dir(name))?;
    git(&[
        "clone".as_ref(),
        "-q".as_ref(),
        "--no-hardlinks".as_ref(),
        repo.as_os_str(),
        clone.as_os_str(),
    ])?;
    let remote = format!("sandbox-{name}");
    let _ = git(&[
        "-C".as_ref(),
        repo.as_os_str(),
        "remote".as_ref(),
        "remove".as_ref(),
        remote.as_ref(),
    ]);
    git(&[
        "-C".as_ref(),
        repo.as_os_str(),
        "remote".as_ref(),
        "add".as_ref(),
        remote.as_ref(),
        clone.as_os_str(),
    ])
}

/// Start the detached supervisor (`osbxd __supervise <name>`) and wait until ready.
pub fn start(
    name: &str,
    supervisor_exe: &Path,
    secrets_env: &[(String, String)],
    on_log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    Record::load(name)?;
    if supervisor::is_running(name) {
        return Ok(());
    }
    on_log(&format!("starting sandbox {name} ..."));
    let dir = sandbox_dir(name);
    let log = std::fs::File::create(dir.join("supervisor.log"))?;
    let mut child = {
        let mut cmd = Command::new(supervisor_exe);
        cmd.arg("__supervise")
            .arg(name)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        for (k, v) in secrets_env {
            cmd.env(k, v);
        }
        crate::sys::detach(&mut cmd);
        cmd.spawn()?
    };
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if supervisor::is_running(name) {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            let log = std::fs::read_to_string(dir.join("supervisor.log")).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(25).collect();
            return Err(io::Error::other(format!(
                "sandbox {name} failed to start ({status}):\n{}",
                tail.into_iter().rev().collect::<Vec<_>>().join("\n")
            )));
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("sandbox {name} did not become ready"),
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Stop a running sandbox (disk and state are kept).
pub fn stop(name: &str) -> io::Result<()> {
    Record::load(name)?;
    if !supervisor::is_running(name) {
        return Ok(());
    }
    supervisor::request(name, json!({"op": "stop"}))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while crate::state::control_socket(name).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Remove a sandbox and its directory.
pub fn rm(name: &str, force: bool) -> io::Result<()> {
    let rec = Record::load(name)?;
    if supervisor::is_running(name) {
        if !force {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("sandbox {name} is running (stop it or use --force)"),
            ));
        }
        stop(name)?;
    }
    if let Some(ws) = rec.workspace.filter(|w| w.mode == WorkspaceMode::Clone) {
        let _ = Command::new("git")
            .arg("-C")
            .arg(&ws.host)
            .args(["remote", "remove", &format!("sandbox-{name}")])
            .output();
    }
    std::fs::remove_dir_all(sandbox_dir(name))
}

/// List all sandboxes on this engine.
pub fn list() -> Vec<SandboxSummary> {
    Record::all()
        .into_iter()
        .map(|r| {
            let status = if supervisor::is_running(&r.name) {
                "running"
            } else {
                "stopped"
            };
            SandboxSummary {
                name: r.name,
                guest_os: guest_os_to_dto(r.guest_os),
                agent: r.agent,
                image: r.image,
                status: status.into(),
                workspace: r.workspace.as_ref().map(workspace_to_dto),
                spec_hash: r.spec_hash,
                created: r.created,
            }
        })
        .collect()
}

/// Inspect one sandbox in detail.
pub fn inspect(name: &str) -> io::Result<SandboxDetail> {
    let r = Record::load(name)?;
    let (status, ports) = match supervisor::request(name, json!({"op": "status"})) {
        Ok(v) => {
            let ports = v["ports"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| {
                    Some(PublishedPort {
                        host: p["host"].as_str()?.to_owned(),
                        guest: u16::try_from(p["guest"].as_u64()?).ok()?,
                    })
                })
                .collect();
            ("running".to_owned(), ports)
        }
        Err(_) => ("stopped".to_owned(), Vec::new()),
    };
    let default_cwd = r.default_cwd();
    let sbx_platform = crate::kits::sbx_platform(&r.kits);
    let interactive_tail = crate::kits::interactive_tail(&r.kits);
    Ok(SandboxDetail {
        name: r.name,
        guest_os: guest_os_to_dto(r.guest_os),
        agent: r.agent,
        image: r.image,
        status,
        workspace: r.workspace.as_ref().map(workspace_to_dto),
        workdir: r.workdir,
        default_cwd,
        mem_mib: r.mem_mib,
        cpus: r.cpus,
        root_size_mib: r.root_size_mib,
        launch: launch_to_dto(&r.launch),
        sbx_platform,
        interactive_tail,
        spec_hash: r.spec_hash,
        ports,
        created: r.created,
    })
}

/// List published ports of a running sandbox.
pub fn list_ports(name: &str) -> io::Result<Vec<PublishedPort>> {
    let v = supervisor::request(name, json!({"op": "status"}))?;
    Ok(v["ports"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some(PublishedPort {
                host: p["host"].as_str()?.to_owned(),
                guest: u16::try_from(p["guest"].as_u64()?).ok()?,
            })
        })
        .collect())
}

/// Publish a TCP port on a running sandbox.
pub fn publish_port(name: &str, host: &str, guest: u16) -> io::Result<PublishedPort> {
    let v = supervisor::request(name, json!({"op": "publish", "host": host, "guest": guest}))?;
    Ok(PublishedPort {
        host: v["host"].as_str().unwrap_or("?").to_owned(),
        guest,
    })
}

/// Read live or saved console output for a sandbox.
pub fn logs(name: &str) -> io::Result<String> {
    Record::load(name)?;
    let text = match supervisor::request(name, json!({"op": "console"})) {
        Ok(v) => v["console"].as_str().unwrap_or("").to_owned(),
        Err(_) => {
            std::fs::read_to_string(sandbox_dir(name).join("console.log")).unwrap_or_default()
        }
    };
    Ok(text)
}

/// Pull a batch of OCI images / Windows kit images on this engine.
pub fn pull_images(
    req: &PullImagesReq,
    on_log: &mut dyn FnMut(&str),
) -> io::Result<PullImagesResp> {
    let mut results = Vec::with_capacity(req.images.len());
    for item in &req.images {
        on_log(&format!("pulling {} ...", item.image));
        let res = if item.windows {
            crate::images::pull_windows(&item.image)
        } else {
            crate::images::pull(&item.image)
        };
        match res {
            Ok(out) => results.push(PullImageResult {
                image: item.image.clone(),
                old_id: out.old_id,
                new_id: Some(out.new_id),
                error: None,
            }),
            Err(e) if req.ignore_failures => results.push(PullImageResult {
                image: item.image.clone(),
                old_id: None,
                new_id: None,
                error: Some(e.to_string()),
            }),
            Err(e) => return Err(e),
        }
    }
    Ok(PullImagesResp { results })
}

// ---- persistent policy -----------------------------------------------------------------

fn reload_all() {
    for r in Record::all() {
        if supervisor::is_running(&r.name)
            && let Err(e) = supervisor::request(&r.name, json!({"op": "reload-policy"}))
        {
            eprintln!("warning: {}: policy not reloaded: {e}", r.name);
        }
    }
}

/// Read stored policy.
pub fn policy_get() -> io::Result<StoredPolicyDto> {
    let p = StoredPolicy::load()?;
    Ok(StoredPolicyDto {
        preset: p.preset,
        rules: p
            .rules
            .into_iter()
            .map(|r| StoredRuleDto {
                action: r.action,
                dest: r.dest,
                sandbox: r.sandbox,
            })
            .collect(),
    })
}

/// Set policy preset and reload running supervisors.
pub fn policy_init(preset: &str) -> io::Result<()> {
    preset
        .parse::<osbx_policy::Preset>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut p = StoredPolicy::load()?;
    p.preset = preset.to_owned();
    p.save()?;
    reload_all();
    Ok(())
}

/// Add allow/deny rules and reload running supervisors.
pub fn policy_add(action: &str, dests: &[String], sandbox: Option<String>) -> io::Result<()> {
    if action != "allow" && action != "deny" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid action {action:?} (expected allow or deny)"),
        ));
    }
    let mut p = StoredPolicy::load()?;
    for d in dests
        .iter()
        .flat_map(|d| d.split(','))
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        d.parse::<osbx_policy::Destination>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{d}: {e}")))?;
        let rule = StoredRule {
            action: action.to_owned(),
            dest: d.to_owned(),
            sandbox: sandbox.clone(),
        };
        if !p.rules.contains(&rule) {
            p.rules.push(rule);
        }
    }
    p.save()?;
    reload_all();
    Ok(())
}

/// Remove a stored rule and reload running supervisors.
pub fn policy_rm(dest: &str, sandbox: Option<String>) -> io::Result<()> {
    let mut p = StoredPolicy::load()?;
    let before = p.rules.len();
    p.rules
        .retain(|r| !(r.dest == dest && r.sandbox == sandbox));
    if p.rules.len() == before {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no rule for {dest}"),
        ));
    }
    p.save()?;
    reload_all();
    Ok(())
}

/// Pending destinations for a running sandbox.
pub fn policy_pending(name: &str) -> io::Result<Vec<PendingDestDto>> {
    let v = supervisor::request(name, json!({"op": "pending"}))?;
    Ok(v["pending"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some(PendingDestDto {
                dest: p["dest"].as_str()?.to_owned(),
                attempts: p["attempts"].as_u64()?,
            })
        })
        .collect())
}

/// Approve pending destinations for a sandbox (or globally).
pub fn policy_approve(name: &str, dests: &[String], all_sandboxes: bool) -> io::Result<()> {
    Record::load(name)?;
    let dests: Vec<String> = dests
        .iter()
        .map(|d| d.strip_suffix(":443").unwrap_or(d).to_owned())
        .collect();
    policy_add("allow", &dests, (!all_sandboxes).then(|| name.to_owned()))
}

// ---- VMM probe & Windows builders -------------------------------------------------------

/// Probe this engine host's hypervisor and format the report.
pub fn vmm_probe(run_guest: bool, require_nested: bool) -> VmmProbeResp {
    let p = osbx_vmm::probe();
    let yn = |b: bool| if b { "yes" } else { "NO" };
    let opt = |o: Option<bool>| o.map_or("unknown", |b| if b { "yes" } else { "NO" });
    let mut report = String::new();
    if p.hypervisor == "whp" {
        report += "hypervisor                : Windows Hypervisor Platform\n";
        report += &format!("WHP present               : {}\n", yn(p.kvm.opens));
        report += &format!("partition runs            : {}\n", yn(p.kvm.create_vm));
        report += &format!(
            "nested virtualization     : {}\n",
            opt(p.kvm.nested_enabled)
        );
    } else {
        report += &format!("/dev/kvm opens read-write : {}\n", yn(p.kvm.opens));
        report += &format!(
            "KVM_GET_API_VERSION       : {}\n",
            p.kvm.api_version.map_or("n/a".into(), |v| format!(
                "{v} (need {})",
                osbx_vmm::REQUIRED_KVM_API_VERSION
            ))
        );
        report += &format!("KVM_CREATE_VM             : {}\n", yn(p.kvm.create_vm));
        report += &format!("/dev/vhost-vsock usable   : {}\n", yn(p.vsock_usable()));
        report += &format!(
            "host nested virtualization: {}\n",
            opt(p.kvm.nested_enabled)
        );
    }
    report += &format!(
        "guest CPU can carry VMX/SVM: {}\n",
        opt(p.kvm.guest_virt_exposed)
    );
    let mut ok = p.grantable();
    report += &format!("=> kvm@1 grantable        : {}\n", yn(ok));
    report += &format!("=> sandbox can run own KVM: {}\n", yn(p.nested_ready()));
    if run_guest {
        match osbx_vmm::run_hello_guest() {
            Ok(out) => {
                report += &format!(
                    "guest boot test           : ok (guest printed {:?})\n",
                    out.trim_end()
                );
            }
            Err(e) => {
                ok = false;
                report += &format!("guest boot test           : FAILED: {e}\n");
            }
        }
    }
    for prob in &p.problems {
        report += &format!("problem: {prob}\n");
    }
    VmmProbeResp {
        ok: ok && (!require_nested || p.nested_ready()),
        report,
    }
}

/// List built-in downloadable Windows ISOs and drivers.
pub fn windows_sources() -> Vec<WindowsSourceInfo> {
    crate::winiso::SOURCES
        .iter()
        .map(|s| WindowsSourceInfo {
            id: s.id.to_owned(),
            title: s.title.to_owned(),
            eval_days: s.eval_days,
            terms: s.terms_url().map(str::to_owned),
        })
        .collect()
}

/// Fetch one built-in Windows ISO/driver source on this engine.
pub fn windows_fetch(source: &str, accept_eula: bool) -> io::Result<String> {
    let src = crate::winiso::source(source)?;
    let path = crate::winiso::fetch(src, accept_eula)?;
    Ok(path.to_string_lossy().into_owned())
}

/// Build an unattended Windows base template on this engine.
pub fn windows_build_base(req: &WindowsBuildBaseReq) -> io::Result<()> {
    let installer = match &req.installer {
        WindowsInstallerDto::File { path } => crate::windows::Installer::File(PathBuf::from(path)),
        WindowsInstallerDto::Url { url, sha256 } => crate::windows::Installer::Url {
            url: url.clone(),
            sha256: sha256.clone(),
        },
        WindowsInstallerDto::Source { id, accept_eula } => crate::windows::Installer::Source {
            id: id.clone(),
            accept_eula: *accept_eula,
        },
    };
    crate::windows::build_base(&crate::windows::BuildBaseOpts {
        installer,
        virtio_win: req.virtio_win.as_ref().map(PathBuf::from),
        force: req.force,
        name: req.name.clone(),
        profile: req.profile.clone(),
        image_index: req.image_index,
        disk_gib: req.disk_gib,
        mem_mib: req.mem_mib,
        cpus: req.cpus,
        firmware_code: req.firmware_code.as_ref().map(PathBuf::from),
        firmware_vars: req.firmware_vars.as_ref().map(PathBuf::from),
        agent_exe: req.agent_exe.as_ref().map(PathBuf::from),
        winfsp_msi: req.winfsp_msi.as_ref().map(PathBuf::from),
        dokany_msi: req.dokany_msi.as_ref().map(PathBuf::from),
        vtpm: req.vtpm,
        product_key: req.product_key.clone(),
        timeout_mins: req.timeout_mins,
    })
}

/// Import a Windows disk on this engine as a template.
pub fn windows_import(req: &WindowsImportReq) -> io::Result<()> {
    crate::wintpl::import(&crate::wintpl::ImportOpts {
        disk: PathBuf::from(&req.disk),
        name: req.name.clone(),
        virtio_win: req.virtio_win.as_ref().map(PathBuf::from),
        agent_exe: req.agent_exe.as_ref().map(PathBuf::from),
        winfsp_msi: req.winfsp_msi.as_ref().map(PathBuf::from),
        vtpm: req.vtpm,
        mem_mib: req.mem_mib,
        cpus: req.cpus,
        timeout_mins: req.timeout_mins,
        ahci: req.ahci,
        force: req.force,
    })
}

/// Build a Windows Dockerfile template on this engine.
pub fn windows_build(req: &WindowsBuildReq) -> io::Result<()> {
    crate::winbuild::build(&crate::winbuild::BuildOpts {
        dockerfile: PathBuf::from(&req.dockerfile),
        context: PathBuf::from(&req.context),
        name: req.name.clone(),
        build_args: req.build_args.clone(),
        base: req.base.clone(),
        allow: req.allow.clone(),
        no_cache: req.no_cache,
        mem_mib: req.mem_mib,
        cpus: req.cpus,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
