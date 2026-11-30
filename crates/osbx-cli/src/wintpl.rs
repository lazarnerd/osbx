//! Windows templates beyond `osbx windows build-base`:
//!
//! * [`import`] (`osbx windows import`): a user-supplied Windows disk whose only preparation is
//!   `osbx-agent.exe --install-service`. osbx boots it from an AHCI port (inbox `storahci.sys`)
//!   with the `virtio-win` medium attached; the agent installs the vsock/virtio drivers itself
//!   (see the agent's `win_provision`), after which the host finishes the setup over vsock and
//!   checks the disk boots from virtio-blk.
//! * [`with_kit_layers`]: Windows mixin kits. Their `windows/amd64` OCI layers are applied onto a
//!   template in a build VM (whiteouts through `RM`, content through `CP_PUT`) and the result is
//!   cached as a derived template, a QCOW2 overlay on the base: one kit combination is layered
//!   once, every sandbox from it is an instant CoW overlay again.
//! * [`BuildVm`]: the template build VM both of these and [`crate::winbuild`] drive.

use crate::state::{Launch, assets_dir, home};
use osbx_policy::{Decision, PolicySet};
use osbx_proto::{ExecRequest, RemoveRequest};
use osbx_sandbox::{Sandbox, UefiSandboxConfig};
use osbx_vmm::qcow2::{self, LiveDisk};
use osbx_vmm::{DiskBus, DiskConfig};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Bump when the way derived templates are produced changes (invalidates their cache).
const LAYERING_VERSION: &str = "1";

/// `$OSBX_HOME/templates`.
pub fn template_dir() -> PathBuf {
    home().join("templates")
}

/// A saved template.
#[derive(Debug, Clone)]
pub struct Template {
    /// Name (`templates/<name>.*`).
    pub name: String,
    /// `<name>.json`.
    pub meta: Value,
    /// The root disk (`.qcow2` or `.img`).
    pub disk: PathBuf,
    /// UEFI variables (`.vars.fd`), if saved.
    pub vars: Option<PathBuf>,
}

impl Template {
    /// Load `templates/<name>.json`.
    pub fn load(name: &str) -> io::Result<Self> {
        let dir = template_dir();
        let meta: Value = serde_json::from_slice(
            &std::fs::read(dir.join(format!("{name}.json")))
                .map_err(|e| io::Error::new(e.kind(), format!("no template {name:?} ({e})")))?,
        )
        .map_err(io::Error::other)?;
        let qcow = dir.join(format!("{name}.qcow2"));
        let disk = if meta["disk_format"].as_str() == Some("qcow2") || qcow.exists() {
            qcow
        } else {
            dir.join(format!("{name}.img"))
        };
        let vars = dir.join(format!("{name}.vars.fd"));
        Ok(Self {
            name: name.to_owned(),
            meta,
            disk,
            vars: vars.exists().then_some(vars),
        })
    }

    /// Whether a template of this name exists.
    pub fn exists(name: &str) -> bool {
        crate::state::check_name(name).is_ok()
            && template_dir().join(format!("{name}.json")).exists()
    }

    /// A Windows guest template?
    pub fn is_windows(&self) -> bool {
        self.meta["guest_os"].as_str() == Some("windows")
    }

    /// Needs the emulated vTPM.
    pub fn vtpm(&self) -> bool {
        self.meta["vtpm"].as_bool().unwrap_or(false)
    }

    /// The root disk boots from the AHCI port (no `viostor.sys`).
    pub fn ahci(&self) -> bool {
        self.meta["disk_bus"].as_str() == Some("ahci")
    }

    /// How sandboxes from it start their agent.
    pub fn launch(&self) -> Launch {
        serde_json::from_value(self.meta["launch"].clone()).unwrap_or_default()
    }

    /// A stamp of the disk that changes when the template is rebuilt (for cache keys).
    pub fn stamp(&self) -> io::Result<String> {
        let m = std::fs::metadata(&self.disk)?;
        let t = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        Ok(format!("{}:{}:{t}", self.name, m.len()))
    }
}

/// Write a template's metadata atomically.
pub fn write_meta(name: &str, meta: &Value) -> io::Result<()> {
    crate::state::write_atomic(
        &template_dir().join(format!("{name}.json")),
        serde_json::to_vec_pretty(meta)
            .map_err(io::Error::other)?
            .as_slice(),
    )
}

/// Short hex digest of `parts`.
pub fn digest(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    h.finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// How to boot a [`BuildVm`].
pub struct BuildVmOpts {
    /// Name used in logs and policy scoping.
    pub name: String,
    /// The writable top layer (a QCOW2, usually an overlay on a template disk).
    pub disk: PathBuf,
    /// Writable UEFI variables (a copy).
    pub vars: PathBuf,
    /// vTPM state file, if the template needs one.
    pub vtpm: Option<PathBuf>,
    /// Boot disk on the AHCI port instead of virtio-blk.
    pub ahci: bool,
    /// ISO images to attach (AHCI CD-ROMs).
    pub cdroms: Vec<PathBuf>,
    /// Extra virtio-blk disks (e.g. a scratch disk that makes `viostor.sys` bind).
    pub extra_disks: Vec<PathBuf>,
    /// Guest RAM.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
    /// Egress policy for the build.
    pub policy: PolicySet,
}

/// A Windows VM booted from a template disk to change it.
pub struct BuildVm {
    sb: Sandbox,
    live: Arc<LiveDisk>,
    blocked: Arc<Mutex<BTreeSet<String>>>,
}

impl BuildVm {
    /// Boot. Call [`BuildVm::wait_ready`] next.
    pub fn boot(o: BuildVmOpts) -> io::Result<Self> {
        let (fw_code, _) = crate::windows::find_ovmf(None, None)?;
        let live = LiveDisk::open(&o.disk)?;
        let mut disks = vec![DiskConfig {
            path: o.disk.clone(),
            read_only: false,
            bus: if o.ahci {
                DiskBus::Ahci
            } else {
                DiskBus::Virtio
            },
            live: Some(live.clone()),
        }];
        for d in &o.extra_disks {
            disks.push(DiskConfig {
                path: d.clone(),
                ..Default::default()
            });
        }
        let (cert, key) = osbx_proxy::Ca::generate_pem(&format!("osbx build {}", o.name))
            .map_err(|e| io::Error::other(e.to_string()))?;
        let ca =
            osbx_proxy::Ca::from_pem(&cert, &key).map_err(|e| io::Error::other(e.to_string()))?;
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<osbx_proxy::Event>();
        let blocked: Arc<Mutex<BTreeSet<String>>> = Arc::default();
        {
            let blocked = blocked.clone();
            std::thread::spawn(move || {
                while let Some(e) = ev_rx.blocking_recv() {
                    if !matches!(e.decision, Decision::Allow(_)) {
                        let d = format!("{}:{}", e.host, e.port);
                        if blocked.lock().unwrap().insert(d.clone()) {
                            eprintln!("  egress blocked: {d} (allow it with --allow {})", e.host);
                        }
                    }
                }
            });
        }
        let sb = Sandbox::start_uefi(UefiSandboxConfig {
            name: o.name,
            firmware_code: fw_code,
            firmware_vars: o.vars,
            disks,
            cdroms: o.cdroms,
            shares: vec![],
            file_sync_shares: vec![],
            mem_mib: o.mem_mib.max(2048),
            cpus: o.cpus,
            policy: Arc::new(RwLock::new(o.policy)),
            credentials: Arc::new(osbx_proxy::NoCredentials),
            ca: Arc::new(ca),
            env: Default::default(),
            upstream: None,
            client_tls: None,
            events: Some(ev_tx),
            ssh_agent: None,
            vtpm: o.vtpm,
        })?;
        Ok(Self { sb, live, blocked })
    }

    /// Wait until the guest agent answers.
    pub fn wait_ready(&self, timeout: Duration) -> io::Result<()> {
        self.sb.wait_ready(timeout)
    }

    /// Run a command, streaming its output to stderr. Returns its exit status.
    pub fn run(&self, req: ExecRequest) -> io::Result<i32> {
        let mut err = io::stderr();
        let mut out = io::stderr();
        self.sb.exec_streaming(req, None, &mut out, &mut err)
    }

    /// Run `cmd.exe /d /s /c <line>` (the line verbatim) as SYSTEM, quietly; returns `(status, stdout+stderr)`.
    pub fn cmd(&self, line: &str) -> io::Result<(i32, String)> {
        let o = self.sb.exec_request(
            ExecRequest {
                argv: vec![
                    "cmd.exe".into(),
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    line.into(),
                ],
                user: Some("SYSTEM".into()),
                raw_tail: true,
                ..Default::default()
            },
            None,
        )?;
        let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&o.stderr));
        Ok((o.code, text))
    }

    /// Extract the tar file `tar` into the guest directory `dir`.
    pub fn put_tar_file(&self, dir: &str, tar: &Path) -> io::Result<()> {
        match self.sb.put_tar(dir, std::fs::File::open(tar)?) {
            Err(e) if is_legacy(&e) => legacy_put_tar(&self.sb, dir, std::fs::read(tar)?),
            r => r,
        }
    }

    /// Extract an in-memory tar into the guest directory `dir`.
    pub fn put_tar_bytes(&self, dir: &str, tar: Vec<u8>) -> io::Result<()> {
        put_tar_compat(&self.sb, dir, tar)
    }

    /// Delete guest paths (falls back to `cmd.exe` on agents without `RM`).
    pub fn remove(&self, paths: &[String], contents_only: bool) -> io::Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let req = RemoveRequest {
            paths: paths.to_vec(),
            contents_only,
        };
        if self.sb.remove(&req)? {
            return Ok(());
        }
        // agents without RM also predate `raw_tail`: PowerShell with single-quoted paths
        // survives their argument quoting
        for p in paths {
            let lit = ps_quote(p);
            let target = if contents_only {
                format!("(Join-Path {lit} '*')")
            } else {
                lit
            };
            powershell(
                &self.sb,
                &format!(
                    "Remove-Item -Path {target} -Recurse -Force -ErrorAction SilentlyContinue; exit 0"
                ),
            )?;
        }
        Ok(())
    }

    /// Freeze the disk as it is now: flush the guest file systems, then stack a new top layer
    /// at `next` and return the frozen layer.
    pub fn checkpoint(&self, next: &Path) -> io::Result<PathBuf> {
        match self.sb.sync_fs() {
            Ok(true) => {}
            Ok(false) => eprintln!(
                "  note: the template's agent predates SYNC; build snapshots are only crash-consistent"
            ),
            Err(e) => eprintln!("  note: flushing guest file systems failed: {e}"),
        }
        self.live.rotate(next)
    }

    /// The layer guest writes currently go to.
    pub fn top(&self) -> PathBuf {
        self.live.path()
    }

    /// Destinations the policy blocked so far.
    pub fn blocked(&self) -> Vec<String> {
        self.blocked.lock().unwrap().iter().cloned().collect()
    }

    /// Power off cleanly (Windows shutdown), waiting up to `grace`; an error if it does not.
    pub fn shutdown(self, grace: Duration) -> io::Result<()> {
        if let Ok(mut s) = self.sb.agent_connection() {
            let _ = osbx_proto::write_frame(&mut s, osbx_proto::POWEROFF, &[]);
        }
        let deadline = Instant::now() + grace;
        while !self.sb.finished() {
            if Instant::now() > deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Windows did not shut down in time; the disk was not saved",
                ));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Ok(())
    }
}

fn is_legacy(e: &io::Error) -> bool {
    e.to_string().contains("unexpected frame")
}

/// `CP_PUT` with a fallback for agents that predate it (templates built by older osbx): the
/// tar goes to the guest's own `tar.exe` over exec stdin.
pub fn put_tar_compat(sb: &Sandbox, dir: &str, tar: Vec<u8>) -> io::Result<()> {
    match sb.put_tar(dir, io::Cursor::new(tar.clone())) {
        Err(e) if is_legacy(&e) => legacy_put_tar(sb, dir, tar),
        r => r,
    }
}

/// A PowerShell single-quoted string literal.
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Run a PowerShell command as SYSTEM; its exit status.
pub fn powershell(sb: &Sandbox, script: &str) -> io::Result<i32> {
    Ok(sb
        .exec_request(
            ExecRequest {
                argv: [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    script,
                ]
                .map(str::to_owned)
                .to_vec(),
                user: Some("SYSTEM".into()),
                ..Default::default()
            },
            None,
        )?
        .code)
}

fn legacy_put_tar(sb: &Sandbox, dir: &str, tar: Vec<u8>) -> io::Result<()> {
    let system = |argv: Vec<String>, stdin: Option<Vec<u8>>| {
        sb.exec_request(
            ExecRequest {
                argv,
                user: Some("SYSTEM".into()),
                ..Default::default()
            },
            stdin,
        )
    };
    let dir = dir.trim_end_matches('\\');
    let dir = if dir.ends_with(':') {
        format!("{dir}\\")
    } else {
        dir.to_owned()
    };
    powershell(
        sb,
        &format!(
            "New-Item -ItemType Directory -Force -Path {} | Out-Null",
            ps_quote(&dir)
        ),
    )?;
    let o = system(
        vec![
            r"C:\Windows\System32\tar.exe".into(),
            "-xf".into(),
            "-".into(),
            "-C".into(),
            dir.clone(),
        ],
        Some(tar),
    )?;
    if o.code != 0 {
        return Err(io::Error::other(format!(
            "extracting into {dir} (tar.exe, the guest agent predates CP_PUT) failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )));
    }
    Ok(())
}

/// A policy that only allows what the user's stored policy plus `allow` allow.
pub fn build_policy(allow: &[String], extra: Vec<osbx_policy::Rule>) -> io::Result<PolicySet> {
    let mut p = crate::state::StoredPolicy::load()?
        .to_policy()
        .map_err(io::Error::other)?;
    for a in allow {
        p.rules.push(
            osbx_policy::Rule::new(osbx_policy::Action::Allow, a, osbx_policy::Origin::Local)
                .map_err(|e| io::Error::other(format!("--allow {a}: {e}")))?,
        );
    }
    p.rules.extend(extra);
    Ok(p)
}

/// Make a writable copy of a template's UEFI variables (or OVMF's defaults) at `dst`.
pub fn copy_vars(t: Option<&Template>, dst: &Path) -> io::Result<()> {
    match t.and_then(|t| t.vars.as_ref()) {
        Some(v) => std::fs::copy(v, dst)?,
        None => {
            let (_, default_vars) = crate::windows::find_ovmf(None, None)?;
            std::fs::copy(default_vars, dst)?
        }
    };
    Ok(())
}

/// Boot a VM on a fresh overlay of `t` at `top`.
pub fn boot_template(
    t: &Template,
    top: &Path,
    work: &Path,
    policy: PolicySet,
    mem_mib: usize,
    cpus: u8,
) -> io::Result<BuildVm> {
    if !top.exists() {
        qcow2::create_overlay(top, &t.disk)?;
    }
    let vars = work.join("vars.fd");
    if !vars.exists() {
        copy_vars(Some(t), &vars)?;
    }
    BuildVm::boot(BuildVmOpts {
        name: format!("build-{}", t.name),
        disk: top.to_path_buf(),
        vars,
        vtpm: t.vtpm().then(|| work.join("tpm.state")),
        ahci: t.ahci(),
        cdroms: vec![],
        extra_disks: vec![],
        mem_mib,
        cpus,
        policy,
    })
}

/// The cached rewrite of a Windows layer blob: `(tar to extract at C:\, deletions)`.
fn prepared_layer(
    blob: &Path,
    media_type: &str,
    digest: &str,
) -> io::Result<(PathBuf, osbx_image::wcow::WindowsLayer)> {
    let dir = home().join("oci").join("wcow");
    std::fs::create_dir_all(&dir)?;
    let hex = digest.trim_start_matches("sha256:");
    let tar = dir.join(format!("{hex}.tar"));
    let meta = dir.join(format!("{hex}.json"));
    if tar.exists()
        && let Ok(m) = std::fs::read(&meta)
        && let Ok(v) = serde_json::from_slice::<Value>(&m)
    {
        let strs = |k: &str| -> Vec<String> {
            v[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        return Ok((
            tar,
            osbx_image::wcow::WindowsLayer {
                remove: strs("remove"),
                opaque: strs("opaque"),
                skipped_hives: strs("skipped_hives"),
                entries: v["entries"].as_u64().unwrap_or(0) as usize,
            },
        ));
    }
    let tmp = tar.with_extension("tmp");
    let l = osbx_image::wcow::prepare_layer(blob, media_type, &tmp)?;
    std::fs::rename(&tmp, &tar)?;
    std::fs::write(
        &meta,
        json!({"remove": l.remove, "opaque": l.opaque, "skipped_hives": l.skipped_hives, "entries": l.entries})
            .to_string(),
    )?;
    Ok((tar, l))
}

/// Apply every layer of the windows/amd64 `image` onto the running VM's `C:\`.
pub fn apply_image(vm: &BuildVm, image: &str) -> io::Result<()> {
    let layers = crate::images::windows_layers(image)?;
    for (i, (blob, mt, digest)) in layers.iter().enumerate() {
        let (tar, l) = prepared_layer(blob, mt, digest)?;
        eprintln!(
            "  {image}: layer {}/{} ({} entries{})",
            i + 1,
            layers.len(),
            l.entries,
            if l.remove.is_empty() && l.opaque.is_empty() {
                String::new()
            } else {
                format!(", {} deletions", l.remove.len() + l.opaque.len())
            }
        );
        if !l.skipped_hives.is_empty() {
            eprintln!(
                "  warning: {image}: registry hive deltas are not applied ({}); set registry values from a lifecycle@1 install hook",
                l.skipped_hives.join(", ")
            );
        }
        vm.remove(&l.remove, false)?;
        vm.remove(&l.opaque, true)?;
        if l.entries > 0 {
            vm.put_tar_file("C:\\", &tar)?;
        }
    }
    Ok(())
}

/// The template that is `base` plus the content of the windows/amd64 kit `images` (in order),
/// building and caching it on first use. Returns its name.
pub fn with_kit_layers(base: &str, images: &[String]) -> io::Result<String> {
    if images.is_empty() {
        return Ok(base.to_owned());
    }
    let t = Template::load(base)?;
    if !t.is_windows() {
        return Err(io::Error::other(format!(
            "template {base} is not a Windows template; Windows kit content needs one"
        )));
    }
    let mut parts = vec![LAYERING_VERSION.to_owned(), t.stamp()?];
    for i in images {
        parts.push(format!("{i}={}", crate::images::windows_image_digest(i)?));
    }
    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
    let name = format!("{base}--kits-{}", digest(&refs));
    let dir = template_dir();
    if dir.join(format!("{name}.json")).exists() && dir.join(format!("{name}.qcow2")).exists() {
        return Ok(name);
    }
    eprintln!(
        "layering {} Windows kit image(s) onto template {base} (cached as {name}) ...",
        images.len()
    );
    let work = dir.join(format!(".{name}.work"));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let top = work.join("disk.qcow2");
    let started = Instant::now();
    let vm = boot_template(
        &t,
        &top,
        &work,
        PolicySet::new(osbx_policy::Preset::DenyAll),
        4096,
        2,
    )?;
    let res = vm
        .wait_ready(Duration::from_secs(600))
        .and_then(|()| images.iter().try_for_each(|i| apply_image(&vm, i)));
    if let Err(e) = res {
        drop(vm);
        let _ = std::fs::remove_dir_all(&work);
        return Err(e);
    }
    vm.shutdown(Duration::from_secs(300))?;
    std::fs::rename(&top, dir.join(format!("{name}.qcow2")))?;
    std::fs::rename(work.join("vars.fd"), dir.join(format!("{name}.vars.fd")))?;
    let mut meta = t.meta.clone();
    meta["disk_format"] = json!("qcow2");
    meta["parent"] = json!(base);
    meta["derived"] = json!(true);
    meta["kit_layers"] = json!(images);
    write_meta(&name, &meta)?;
    let _ = std::fs::remove_dir_all(&work);
    eprintln!(
        "template {name} ready in {:.0}s",
        started.elapsed().as_secs_f64()
    );
    Ok(name)
}

// ---- osbx windows import ---------------------------------------------------------------------

/// Options for `osbx windows import`.
#[derive(Debug, Clone)]
pub struct ImportOpts {
    /// The Windows disk (raw, QCOW2 v3 or fixed VHD).
    pub disk: PathBuf,
    /// Template name.
    pub name: String,
    /// `virtio-win.iso` (auto-detected if omitted).
    pub virtio_win: Option<PathBuf>,
    /// `osbx-agent.exe` to install as the template's agent (auto-detected if omitted).
    pub agent_exe: Option<PathBuf>,
    /// WinFsp MSI to install (auto-detected if omitted; optional).
    pub winfsp_msi: Option<PathBuf>,
    /// Attach a vTPM (Windows 11).
    pub vtpm: bool,
    /// Guest RAM.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
    /// Minutes to wait for each boot.
    pub timeout_mins: u64,
    /// Keep booting from AHCI (skip the switch to virtio-blk).
    pub ahci: bool,
    /// Replace an existing template of this name.
    pub force: bool,
}

/// Locate `virtio-win*.iso`, downloading it into the cache when the host has none.
pub fn find_virtio_win(over: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(p) = over {
        return Ok(p.to_path_buf());
    }
    if let Some(p) = std::env::var_os("OSBX_VIRTIO_WIN").map(PathBuf::from)
        && p.exists()
    {
        return Ok(p);
    }
    for dir in [assets_dir(), home().join("guest")] {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if n.starts_with("virtio-win") && n.ends_with(".iso") {
                    return Ok(e.path());
                }
            }
        }
    }
    crate::winiso::fetch(crate::winiso::source("virtio-win")?, false).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{e}\n(or pass --virtio-win, set OSBX_VIRTIO_WIN, or place it in $OSBX_HOME/guest)"
            ),
        )
    })
}

/// What kind of disk file `p` is: `qcow2`, `raw` or `vhd` (fixed). Refuses formats osbx cannot
/// read, with a conversion hint.
fn disk_kind(p: &Path) -> io::Result<&'static str> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(p)?;
    let len = f.metadata()?.len();
    let mut head = [0u8; 8];
    let n = f.read(&mut head)?;
    let hint = "convert it first, e.g. `qemu-img convert -O qcow2 in.vhdx out.qcow2`";
    if n >= 4 && head[..4] == qcow2::QCOW2_MAGIC {
        return Ok("qcow2");
    }
    if n == 8 && &head == b"vhdxfile" {
        return Err(io::Error::other(format!(
            "{}: VHDX is not supported; {hint}",
            p.display()
        )));
    }
    if n == 8 && &head == b"conectix" {
        return Err(io::Error::other(format!(
            "{}: dynamic VHD is not supported; {hint}",
            p.display()
        )));
    }
    if len >= 512 {
        let mut foot = [0u8; 8];
        f.seek(SeekFrom::Start(len - 512))?;
        f.read_exact(&mut foot)?;
        if &foot == b"conectix" {
            return Ok("vhd");
        }
    }
    if len < 1 << 20 || !len.is_multiple_of(512) {
        return Err(io::Error::other(format!(
            "{}: not a disk image (raw images are a multiple of 512 bytes); {hint}",
            p.display()
        )));
    }
    Ok("raw")
}

/// GPT check: osbx boots UEFI only.
fn check_gpt(disk: &Path) -> io::Result<()> {
    let b = osbx_vmm::virtio::blk::open_backend(disk, true)?;
    let mut lba1 = [0u8; 8];
    b.read_exact_at(&mut lba1, 512)?;
    if &lba1 != b"EFI PART" {
        return Err(io::Error::other(
            "the disk has no GPT partition table: osbx boots Windows with UEFI only. Convert it inside Windows with `mbr2gpt /convert /allowFullOS` (then switch the VM to UEFI) before importing",
        ));
    }
    Ok(())
}

/// Sandboxes and templates whose disk chain reads from template `name`'s disk.
pub fn users_of(name: &str) -> Vec<String> {
    let disk = template_dir().join(format!("{name}.qcow2"));
    let Ok(target) = std::fs::canonicalize(&disk) else {
        return Vec::new();
    };
    let uses = |top: &Path| {
        osbx_vmm::qcow2::chain(top).is_ok_and(|c| {
            c.iter()
                .skip(1)
                .any(|p| std::fs::canonicalize(p).is_ok_and(|p| p == target))
        })
    };
    let mut out = Vec::new();
    for e in std::fs::read_dir(template_dir())
        .into_iter()
        .flatten()
        .flatten()
    {
        let p = e.path();
        let n = e.file_name().to_string_lossy().into_owned();
        if let Some(t) = n.strip_suffix(".qcow2")
            && !t.starts_with('.')
            && t != name
            && uses(&p)
        {
            out.push(format!("template {t}"));
        }
    }
    let sbx = crate::state::home().join("sandboxes");
    for e in std::fs::read_dir(sbx).into_iter().flatten().flatten() {
        let root = e.path().join("root.qcow2");
        if root.exists() && uses(&root) {
            out.push(format!("sandbox {}", e.file_name().to_string_lossy()));
        }
    }
    out
}

/// Refuse to replace a template disk that other disks are layered on: they would read the new
/// disk's clusters as their base and silently corrupt.
pub fn check_replaceable(name: &str) -> io::Result<()> {
    let users = users_of(name);
    if users.is_empty() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "template {name:?} is the base of {}; remove those first or use another name",
        users.join(", ")
    )))
}

/// `osbx windows import`.
pub fn import(o: &ImportOpts) -> io::Result<()> {
    crate::state::check_name(&o.name).map_err(io::Error::other)?;
    let dir = template_dir();
    std::fs::create_dir_all(&dir)?;
    if Template::exists(&o.name) && !o.force {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("template {:?} exists (pass --force to replace it)", o.name),
        ));
    }
    check_replaceable(&o.name)?;
    let kind = disk_kind(&o.disk)?;
    check_gpt(&o.disk)?;
    let virtio_win = find_virtio_win(o.virtio_win.as_deref())?;
    let agent = crate::windows::find_windows_agent(o.agent_exe.as_deref())?;
    let winfsp = crate::windows::find_winfsp_msi(o.winfsp_msi.as_deref());
    let work = dir.join(format!(".{}.import", o.name));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let disk = work.join("disk.qcow2");
    let started = Instant::now();
    eprintln!("importing {} ({kind}) ...", o.disk.display());
    qcow2::convert(&o.disk, &disk, |done, total| {
        eprintln!("  copied {} / {} MiB", done >> 20, total >> 20);
    })?;
    copy_vars(None, &work.join("vars.fd"))?;
    let scratch = work.join("scratch.img");
    std::fs::File::create(&scratch)?.set_len(64 << 20)?;
    let timeout = Duration::from_secs(o.timeout_mins.max(1) * 60);
    let vm_opts = |ahci: bool, cdroms: Vec<PathBuf>, extra: Vec<PathBuf>| BuildVmOpts {
        name: format!("import-{}", o.name),
        disk: disk.clone(),
        vars: work.join("vars.fd"),
        vtpm: o.vtpm.then(|| work.join("tpm.state")),
        ahci,
        cdroms,
        extra_disks: extra,
        mem_mib: o.mem_mib,
        cpus: o.cpus,
        policy: PolicySet::new(osbx_policy::Preset::DenyAll),
    };

    // boot 1: inbox AHCI, virtio-win attached; the agent installs its own drivers
    eprintln!(
        "first boot from AHCI with {} attached: waiting for osbx-agent to install the virtio drivers and connect (up to {} min) ...",
        virtio_win.display(),
        timeout.as_secs() / 60
    );
    let vm = BuildVm::boot(vm_opts(
        true,
        vec![virtio_win.clone()],
        vec![scratch.clone()],
    ))?;
    if let Err(e) = vm.wait_ready(timeout) {
        return Err(io::Error::new(
            e.kind(),
            format!(
                "the agent never connected: is `osbx-agent.exe --install-service` (from this osbx version) installed and the disk UEFI-bootable?\n{e}"
            ),
        ));
    }
    eprintln!(
        "  agent connected after {:.0}s; finishing setup",
        started.elapsed().as_secs_f64()
    );
    finish_setup(&vm, &agent, winfsp.as_deref())?;
    vm.shutdown(Duration::from_secs(600))?;

    // boot 2: verify (virtio-blk unless told to stay on AHCI, falling back to it)
    let mut ahci = o.ahci;
    loop {
        eprintln!(
            "verification boot from {} ...",
            if ahci { "AHCI" } else { "virtio-blk" }
        );
        let vm = BuildVm::boot(vm_opts(ahci, vec![], vec![]))?;
        match vm.wait_ready(timeout) {
            Ok(()) => {
                let (code, out) = vm.cmd("ver")?;
                eprintln!("  {}", out.trim());
                if code != 0 {
                    return Err(io::Error::other(format!(
                        "verification command failed: {out}"
                    )));
                }
                vm.shutdown(Duration::from_secs(600))?;
                break;
            }
            Err(e) if !ahci => {
                drop(vm);
                eprintln!("  no agent over virtio-blk ({e}); keeping the AHCI boot disk");
                ahci = true;
            }
            Err(e) => return Err(e),
        }
    }
    let _ = std::fs::remove_file(&scratch);
    for ext in ["qcow2", "vars.fd", "json", "img"] {
        let _ = std::fs::remove_file(dir.join(format!("{}.{ext}", o.name)));
    }
    std::fs::rename(&disk, dir.join(format!("{}.qcow2", o.name)))?;
    std::fs::rename(
        work.join("vars.fd"),
        dir.join(format!("{}.vars.fd", o.name)),
    )?;
    let mut meta = json!({
        "disk_format": "qcow2",
        "from": o.disk.file_name().map(|n| n.to_string_lossy().into_owned()),
        "guest_os": "windows",
        "image": format!("windows-template:{}", o.name),
        "imported": true,
        "launch": {"argv": ["cmd.exe"], "env": [], "user": "", "workdir": ""},
        "vtpm": o.vtpm,
    });
    if ahci {
        meta["disk_bus"] = json!("ahci");
    }
    write_meta(&o.name, &meta)?;
    let _ = std::fs::remove_dir_all(&work);
    eprintln!(
        "saved Windows template {:?} in {:.0}s (use it with --template {})",
        o.name,
        started.elapsed().as_secs_f64(),
        o.name
    );
    Ok(())
}

/// After the agent connected on the first boot: install this osbx's agent, WinFsp, and the
/// settings `build-base` applies.
fn finish_setup(vm: &BuildVm, agent: &Path, winfsp: Option<&Path>) -> io::Result<()> {
    let staging = r"C:\ProgramData\osbx\staging";
    let mut files: Vec<(&str, Vec<u8>)> = vec![("osbx-agent.exe", std::fs::read(agent)?)];
    if let Some(w) = winfsp {
        files.push(("winfsp.msi", std::fs::read(w)?));
    }
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in &files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o755);
        h.set_entry_type(tar::EntryType::Regular);
        b.append_data(&mut h, name, data.as_slice())?;
    }
    vm.put_tar_bytes(staging, b.into_inner()?)?;
    let steps: Vec<(&str, String)> = vec![
        (
            "install osbx-agent",
            format!(r#""{staging}\osbx-agent.exe" --install-service --no-start"#),
        ),
        (
            "install WinFsp",
            if winfsp.is_some() {
                format!(r#"msiexec /i "{staging}\winfsp.msi" /qn /norestart"#)
            } else {
                String::new()
            },
        ),
        ("disable hibernation", "powercfg /h off".into()),
        ("disable standby", "powercfg /change standby-timeout-ac 0".into()),
        (
            "disable NLA probing",
            r#"reg add "HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet" /v EnableActiveProbing /t REG_DWORD /d 0 /f"#.into(),
        ),
        (
            "enable ProjFS (client editions)",
            "dism /online /enable-feature /featurename:Client-ProjFS /all /norestart".into(),
        ),
        ("clean up", format!(r#"rd /s /q "{staging}""#)),
    ];
    for (what, line) in steps {
        if line.is_empty() {
            continue;
        }
        let (code, out) = vm.cmd(&line)?;
        // 3010: success, reboot required (msiexec, dism)
        if code == 0 || code == 3010 {
            eprintln!("  {what}: ok");
        } else if what.starts_with("install osbx") {
            return Err(io::Error::other(format!(
                "{what} failed ({code}): {}",
                out.trim()
            )));
        } else {
            eprintln!("  {what}: exit {code} (ignored)");
        }
    }
    let (_, log) = vm.cmd(r"type C:\ProgramData\osbx\provision.log 2>nul")?;
    for l in log.lines().filter(|l| !l.trim().is_empty()) {
        eprintln!("  guest: {}", l.trim());
    }
    Ok(())
}
