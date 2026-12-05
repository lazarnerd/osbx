//! `osbx windows build`: a Dockerfile as the recipe for a Windows VM template.
//!
//! Windows container images cannot boot as VMs, but Dockerfile syntax describes VM provisioning
//! well. The final stage's `FROM` names a Windows template (or `--from` replaces it with the
//! user's own base); its instructions run in a VM booted from that template:
//!
//! | instruction | meaning |
//! |---|---|
//! | `RUN` | agent exec, through `SHELL` (default `cmd /S /C`), as `USER` (default `Administrator`) |
//! | `COPY`/`ADD` | files from the build context (or `--from` a Linux stage / image) via `CP_PUT` |
//! | `WORKDIR` | creates the directory; working directory of later steps and of the sandbox |
//! | `ENV`/`ARG` | environment of later steps; `ENV` also of every sandbox command |
//! | `USER`, `ENTRYPOINT`, `CMD` | how sandboxes start their agent |
//! | `LABEL`, `EXPOSE` | recorded |
//!
//! Earlier stages are ordinary Linux stages built with Docker (`docker build --target`) and only
//! serve as `COPY --from` sources. `VOLUME`, `ONBUILD`, `HEALTHCHECK`, `RUN --mount` and `ADD
//! <url>` are refused.
//!
//! **Cache.** Each filesystem step leaves a frozen QCOW2 layer in `$OSBX_HOME/build-cache`,
//! keyed by its parent's key, the expanded instruction and the content it copies (like Docker's
//! cache). After a step the guest flushes its volumes (`SYNC`) and the host stacks a new layer
//! on the running disk, so steps run in one boot. A rebuild boots from the last cached layer
//! (a crash-consistent snapshot) and re-runs only what changed. The finished chain plus a clean
//! shutdown is committed into one overlay on the base template: `templates/<name>.qcow2`.

use crate::dockerfile::{self, Args, Instruction};
use crate::wintpl::{BuildVm, Template, digest, template_dir, write_meta};
use osbx_proto::ExecRequest;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Bump when instruction semantics change (invalidates the cache).
const CACHE_VERSION: &str = "1";
const DEFAULT_SHELL: [&str; 3] = ["cmd", "/S", "/C"];
const DEFAULT_BUILD_USER: &str = "Administrator";

/// Options for a build.
#[derive(Debug, Clone, Default)]
pub struct BuildOpts {
    /// The Dockerfile.
    pub dockerfile: PathBuf,
    /// The build context directory.
    pub context: PathBuf,
    /// Output template name.
    pub name: String,
    /// `--build-arg K=V`.
    pub build_args: BTreeMap<String, String>,
    /// Template replacing the final stage's `FROM` (the user's own base).
    pub base: Option<String>,
    /// Extra destinations the build may reach (`--allow`).
    pub allow: Vec<String>,
    /// Extra policy rules (e.g. a kit's network-policy rules).
    pub rules: Vec<osbx_policy::Rule>,
    /// Ignore cached steps.
    pub no_cache: bool,
    /// Guest RAM.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
    /// Extra metadata merged into the template's `.json`.
    pub meta: serde_json::Map<String, serde_json::Value>,
}

/// Image configuration accumulated by the instructions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Config {
    env: Vec<(String, String)>,
    workdir: String,
    user: Option<String>,
    shell: Vec<String>,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
    labels: BTreeMap<String, String>,
    expose: Vec<String>,
    /// Stage-scoped ARG values.
    args: BTreeMap<String, String>,
}

impl Config {
    fn env_set(&mut self, k: &str, v: String) {
        self.env.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
        self.env.push((k.to_owned(), v));
    }
    /// Variables for substitution: ARGs, then ENV (ENV wins, as in Docker).
    fn vars(&self) -> BTreeMap<String, String> {
        let mut v = self.args.clone();
        for (k, val) in &self.env {
            v.insert(k.clone(), val.clone());
        }
        v
    }
    fn shell(&self) -> Vec<String> {
        if self.shell.is_empty() {
            DEFAULT_SHELL.iter().map(|s| (*s).to_owned()).collect()
        } else {
            self.shell.clone()
        }
    }
}

/// A cached step: the configuration after it and the disk layer that holds its result.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    config: Config,
    disk: PathBuf,
}

fn cache_dir() -> PathBuf {
    crate::state::home().join("build-cache")
}

fn load_record(key: &str) -> Option<Record> {
    let r: Record =
        serde_json::from_slice(&std::fs::read(cache_dir().join(format!("{key}.json"))).ok()?)
            .ok()?;
    r.disk.exists().then_some(r)
}

fn save_record(key: &str, r: &Record) -> io::Result<()> {
    crate::state::write_atomic(
        &cache_dir().join(format!("{key}.json")),
        &serde_json::to_vec(r).map_err(io::Error::other)?,
    )
}

struct Stage {
    name: Option<String>,
    index: usize,
    from: String,
    platform: Option<String>,
    insts: Vec<Instruction>,
}

fn err_at(i: &Instruction, msg: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("Dockerfile line {} ({}): {msg}", i.line, i.cmd))
}

/// Guest path for a Dockerfile path: `/x` and `\x` are on `C:`, relative paths are under `cwd`.
pub fn win_path(p: &str, cwd: &str) -> String {
    let p = p.replace('/', "\\");
    let abs = if p.len() >= 2 && p.as_bytes()[1] == b':' {
        p
    } else if let Some(rest) = p.strip_prefix('\\') {
        format!("C:\\{rest}")
    } else {
        let base = if cwd.is_empty() { "C:\\" } else { cwd };
        format!("{}\\{p}", base.trim_end_matches('\\'))
    };
    // normalize `.` and `..` components
    let mut parts: Vec<&str> = Vec::new();
    for c in abs.split('\\') {
        match c {
            "" | "." => {}
            ".." => {
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            c => parts.push(c),
        }
    }
    let drive = parts.first().copied().unwrap_or("C:").to_ascii_uppercase();
    if parts.len() <= 1 {
        format!("{drive}\\")
    } else {
        format!("{drive}\\{}", parts[1..].join("\\"))
    }
}

fn parse_stages(
    d: &dockerfile::Dockerfile,
    build_args: &BTreeMap<String, String>,
) -> io::Result<(Vec<Stage>, BTreeMap<String, String>)> {
    let mut globals = BTreeMap::new();
    let mut stages: Vec<Stage> = Vec::new();
    for i in &d.instructions {
        if i.cmd == "FROM" {
            let w = dockerfile::words(&dockerfile::expand(&i.text(), &globals, d.escape), d.escape);
            let (from, name) = match w.as_slice() {
                [f] => (f.clone(), None),
                [f, as_, n] if as_.eq_ignore_ascii_case("as") => (f.clone(), Some(n.clone())),
                _ => return Err(err_at(i, "expected FROM <base> [AS <name>]")),
            };
            stages.push(Stage {
                name,
                index: stages.len(),
                from,
                platform: i.flag("platform").map(str::to_owned),
                insts: Vec::new(),
            });
            continue;
        }
        match stages.last_mut() {
            Some(s) => s.insts.push(i.clone()),
            None if i.cmd == "ARG" => {
                for (k, v) in arg_decls(i, d.escape, &globals)? {
                    let val = build_args.get(&k).cloned().or(v).unwrap_or_default();
                    globals.insert(k, val);
                }
            }
            None => return Err(err_at(i, "only ARG may come before the first FROM")),
        }
    }
    if stages.is_empty() {
        return Err(io::Error::other("Dockerfile has no FROM"));
    }
    Ok((stages, globals))
}

/// `ARG a=1 b` -> `[(a, Some(1)), (b, None)]`.
fn arg_decls(
    i: &Instruction,
    escape: char,
    vars: &BTreeMap<String, String>,
) -> io::Result<Vec<(String, Option<String>)>> {
    Ok(dockerfile::words(&i.text(), escape)
        .into_iter()
        .map(|w| match w.split_once('=') {
            Some((k, v)) => (k.to_owned(), Some(dockerfile::expand(v, vars, escape))),
            None => (w, None),
        })
        .collect())
}

/// Simple `.dockerignore` matcher (`*`, `?`, `**`, `!` exceptions; last match wins).
struct Ignore(Vec<(bool, Vec<String>)>);

impl Ignore {
    fn load(ctx: &Path) -> Self {
        let text = std::fs::read_to_string(ctx.join(".dockerignore")).unwrap_or_default();
        Self(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| {
                    let (neg, pat) = match l.strip_prefix('!') {
                        Some(p) => (true, p),
                        None => (false, l),
                    };
                    let pat = pat
                        .trim_start_matches("./")
                        .trim_matches('/')
                        .replace('\\', "/");
                    (neg, pat.split('/').map(str::to_owned).collect())
                })
                .collect(),
        )
    }

    fn glob(p: &str, s: &str) -> bool {
        let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
        fn m(p: &[char], s: &[char]) -> bool {
            match (p.first(), s.first()) {
                (None, None) => true,
                (Some('*'), _) => m(&p[1..], s) || (!s.is_empty() && m(p, &s[1..])),
                (Some('?'), Some(_)) => m(&p[1..], &s[1..]),
                (Some(a), Some(b)) if a == b => m(&p[1..], &s[1..]),
                _ => false,
            }
        }
        m(&p, &s)
    }

    fn matches(pat: &[String], parts: &[&str]) -> bool {
        match pat.first() {
            None => true, // a matched directory covers everything below it
            Some(p) if p == "**" => {
                (0..=parts.len()).any(|k| Self::matches(&pat[1..], &parts[k..]))
            }
            Some(p) => {
                !parts.is_empty()
                    && Self::glob(p, parts[0])
                    && Self::matches(&pat[1..], &parts[1..])
            }
        }
    }

    fn ignored(&self, rel: &str) -> bool {
        let parts: Vec<&str> = rel.split('/').collect();
        let mut out = false;
        for (neg, pat) in &self.0 {
            if Self::matches(pat, &parts) {
                out = !neg;
            }
        }
        out
    }
}

/// Files to copy: `(path relative to the copied root, host path)`, sorted.
fn walk(root: &Path, ignore: Option<(&Ignore, &Path)>) -> io::Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    let mut stack = vec![(String::new(), root.to_path_buf())];
    while let Some((rel, dir)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let r = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let p = e.path();
            if let Some((ig, ctx)) = ignore
                && let Ok(cr) = p.strip_prefix(ctx)
                && ig.ignored(&cr.to_string_lossy().replace('\\', "/"))
            {
                continue;
            }
            let ft = e.file_type()?;
            if ft.is_dir() {
                out.push((format!("{r}/"), p.clone()));
                stack.push((r, p));
            } else if ft.is_file() || (ft.is_symlink() && p.is_file()) {
                out.push((r, p));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Resolve COPY sources (with `*`/`?` wildcards in the last component) below `root`.
fn sources(root: &Path, src: &str) -> io::Result<Vec<PathBuf>> {
    let rel = src.replace('\\', "/");
    let rel = rel.trim_start_matches("./").trim_start_matches('/');
    if rel.split('/').any(|c| c == "..") {
        return Err(io::Error::other(format!(
            "COPY source {src:?} leaves the build context"
        )));
    }
    let (dir, last) = rel.rsplit_once('/').unwrap_or(("", rel));
    if last.contains(['*', '?']) {
        let base = root.join(dir);
        let mut v: Vec<PathBuf> = std::fs::read_dir(&base)?
            .flatten()
            .filter(|e| Ignore::glob(last, &e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .collect();
        v.sort();
        if v.is_empty() {
            return Err(io::Error::other(format!("COPY {src:?}: no source files")));
        }
        return Ok(v);
    }
    let p = if rel.is_empty() || rel == "." {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    if !p.exists() {
        return Err(io::Error::other(format!(
            "COPY {src:?}: {} not found",
            p.display()
        )));
    }
    Ok(vec![p])
}

/// A tar (paths relative to `C:\`) to extract for one COPY/ADD, plus a content hash.
struct Payload {
    tar: Vec<u8>,
    hash: String,
}

fn is_archive(p: &Path) -> bool {
    let n = p.to_string_lossy().to_ascii_lowercase();
    n.ends_with(".tar") || n.ends_with(".tar.gz") || n.ends_with(".tgz")
}

fn build_payload(
    root: &Path,
    ignore: Option<&Ignore>,
    srcs: &[String],
    dest: &str,
    add: bool,
) -> io::Result<Payload> {
    let dest_is_dir = dest.ends_with('\\') || srcs.len() > 1;
    let dest_rel = dest
        .trim_start_matches(|c: char| c.is_ascii_alphabetic())
        .trim_start_matches(':')
        .trim_matches('\\')
        .replace('\\', "/");
    if !dest.to_ascii_uppercase().starts_with("C:") {
        return Err(io::Error::other(format!(
            "COPY destination {dest:?}: only the C: drive is supported"
        )));
    }
    let join = |a: &str, b: &str| -> String {
        match (a.is_empty(), b.is_empty()) {
            (true, _) => b.to_owned(),
            (_, true) => a.to_owned(),
            _ => format!("{a}/{b}"),
        }
    };
    let mut b = tar::Builder::new(Vec::new());
    let mut h = Sha256::new();
    let mut add_file = |b: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]| -> io::Result<()> {
        let mut hd = tar::Header::new_gnu();
        hd.set_size(data.len() as u64);
        hd.set_mode(0o644);
        hd.set_entry_type(tar::EntryType::Regular);
        h.update(name.as_bytes());
        h.update(Sha256::digest(data));
        b.append_data(&mut hd, name, data)
    };
    let ctx_ignore = ignore.map(|i| (i, root));
    for s in srcs {
        if add && (s.starts_with("http://") || s.starts_with("https://")) {
            return Err(io::Error::other(format!(
                "ADD {s}: URLs are not supported (download inside the VM with RUN curl.exe ...)"
            )));
        }
        for src in sources(root, s)? {
            if src.is_dir() {
                for (rel, p) in walk(&src, ctx_ignore)? {
                    let name = join(&dest_rel, &rel);
                    if rel.ends_with('/') {
                        let mut hd = tar::Header::new_gnu();
                        hd.set_size(0);
                        hd.set_mode(0o755);
                        hd.set_entry_type(tar::EntryType::Directory);
                        b.append_data(&mut hd, name.trim_end_matches('/'), io::empty())?;
                    } else {
                        add_file(&mut b, &name, &std::fs::read(&p)?)?;
                    }
                }
            } else if add && is_archive(&src) {
                // ADD extracts local tar archives into the destination directory
                let f = std::fs::File::open(&src)?;
                let r: Box<dyn Read> =
                    if src.to_string_lossy().to_ascii_lowercase().ends_with(".tar") {
                        Box::new(f)
                    } else {
                        Box::new(flate2::read::GzDecoder::new(f))
                    };
                let mut ar = tar::Archive::new(r);
                for e in ar.entries()? {
                    let mut e = e?;
                    if !e.header().entry_type().is_file() {
                        continue;
                    }
                    let rel = e
                        .path()?
                        .to_string_lossy()
                        .trim_start_matches("./")
                        .to_owned();
                    if rel.split('/').any(|c| c == "..") {
                        continue;
                    }
                    let mut data = Vec::new();
                    e.read_to_end(&mut data)?;
                    add_file(&mut b, &join(&dest_rel, &rel), &data)?;
                }
            } else {
                let leaf = src
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let name = if dest_is_dir {
                    join(&dest_rel, &leaf)
                } else {
                    dest_rel.clone()
                };
                if name.is_empty() {
                    return Err(io::Error::other("COPY of a file onto C:\\ itself"));
                }
                add_file(&mut b, &name, &std::fs::read(&src)?)?;
            }
        }
    }
    let tar = b.into_inner()?;
    let hash: String = h
        .finalize()
        .iter()
        .take(16)
        .map(|x| format!("{x:02x}"))
        .collect();
    Ok(Payload { tar, hash })
}

/// Build a Linux stage with Docker and export its file system (for `COPY --from`).
fn build_linux_stage(o: &BuildOpts, stage: &Stage, out: &Path) -> io::Result<()> {
    let target = stage.name.as_deref().ok_or_else(|| {
        io::Error::other(format!(
            "COPY --from={}: name the stage (FROM ... AS <name>) so Docker can build it",
            stage.index
        ))
    })?;
    eprintln!("building Linux stage {target} with Docker ...");
    let mut cmd = Command::new("docker");
    cmd.args(["build", "--target", target, "--output"])
        .arg(format!("type=local,dest={}", out.display()))
        .arg("-f")
        .arg(&o.dockerfile);
    for (k, v) in &o.build_args {
        cmd.arg("--build-arg").arg(format!("{k}={v}"));
    }
    if let Some(p) = &stage.platform {
        cmd.arg("--platform").arg(p);
    }
    cmd.arg(&o.context);
    let st = cmd.status().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("COPY --from a Linux stage needs Docker: {e}"),
        )
    })?;
    if !st.success() {
        return Err(io::Error::other(format!(
            "docker build --target {target} failed"
        )));
    }
    Ok(())
}

fn guest_env_from(vm: &BuildVm) -> io::Result<BTreeMap<String, String>> {
    let (_, out) = vm.cmd("set")?;
    Ok(out
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.trim_end_matches('\r').to_owned()))
        .collect())
}

/// The machine environment of a template (`PATH`, ...), for `${PATH}` in `ENV`. Booted once
/// and remembered in the template's metadata.
fn machine_env(t: &Template) -> io::Result<BTreeMap<String, String>> {
    if let Some(m) = t.meta["machine_env"].as_object() {
        return Ok(m
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
            .collect());
    }
    eprintln!("reading the machine environment of template {} ...", t.name);
    let work = cache_dir().join(format!(".env-{}", t.name));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let vm = crate::wintpl::boot_template(
        t,
        &work.join("disk.qcow2"),
        &work,
        osbx_policy::PolicySet::new(osbx_policy::Preset::DenyAll),
        4096,
        2,
    )?;
    vm.wait_ready(Duration::from_secs(600))?;
    let env = guest_env_from(&vm)?;
    drop(vm);
    let _ = std::fs::remove_dir_all(&work);
    let keep: BTreeMap<String, String> = env
        .into_iter()
        .filter(|(k, _)| {
            matches!(
                k.to_ascii_uppercase().as_str(),
                "PATH"
                    | "PATHEXT"
                    | "PROGRAMDATA"
                    | "PROGRAMFILES"
                    | "PROGRAMFILES(X86)"
                    | "SYSTEMROOT"
                    | "WINDIR"
                    | "PSMODULEPATH"
                    | "COMSPEC"
                    | "SYSTEMDRIVE"
            )
        })
        .collect();
    let mut meta = t.meta.clone();
    meta["machine_env"] = json!(keep);
    write_meta(&t.name, &meta)?;
    Ok(keep)
}

/// The running part of a build.
struct Session {
    vm: BuildVm,
    /// Steps whose result is in the active (not yet frozen) layer.
    pending: Vec<(String, Config)>,
}

/// `osbx windows build`.
pub fn build(o: &BuildOpts) -> io::Result<()> {
    crate::state::check_name(&o.name).map_err(io::Error::other)?;
    let src = std::fs::read_to_string(&o.dockerfile)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", o.dockerfile.display())))?;
    let d = dockerfile::parse(&src).map_err(io::Error::other)?;
    let esc = d.escape;
    let (stages, globals) = parse_stages(&d, &o.build_args)?;
    let last = stages.len() - 1;
    let base_name = o.base.clone().unwrap_or_else(|| {
        stages[last]
            .from
            .strip_prefix("template:")
            .unwrap_or(&stages[last].from)
            .to_owned()
    });
    if !Template::exists(&base_name) {
        return Err(io::Error::other(format!(
            "FROM {base_name}: no such template (import or build one first, or pass --from <template>)"
        )));
    }
    let base = Template::load(&base_name)?;
    if !base.is_windows() {
        return Err(io::Error::other(format!(
            "{base_name} is not a Windows template"
        )));
    }
    let ignore = Ignore::load(&o.context);
    std::fs::create_dir_all(cache_dir())?;
    let started = Instant::now();
    let policy = crate::wintpl::build_policy(&o.allow, o.rules.clone())?;
    let work = cache_dir().join(format!(".work-{}-{}", o.name, std::process::id()));
    std::fs::create_dir_all(&work)?;
    let stage_out: std::cell::RefCell<BTreeMap<usize, PathBuf>> = Default::default();

    // initial state: the base template's launch settings
    let launch = base.launch();
    let mut cfg = Config::default();
    for kv in &launch.env {
        if let Some((k, v)) = kv.split_once('=') {
            cfg.env_set(k, v.to_owned());
        }
    }
    cfg.workdir = launch.workdir.clone();
    let mut key = digest(&[CACHE_VERSION, "base", &base.stamp()?]);
    let mut disk = base.disk.clone();
    let mut session: Option<Session> = None;
    let mut machine: Option<BTreeMap<String, String>> = None;
    let total = stages[last].insts.len();

    let result = (|| -> io::Result<()> {
        for (n, i) in stages[last].insts.iter().enumerate() {
            let step = format!("[{}/{total}] {}", n + 1, i.cmd);
            let vars = cfg.vars();
            let x = |s: &str| dockerfile::expand(s, &vars, esc);
            let mut next = cfg.clone();
            // what the step does to the disk, if anything
            enum Fs {
                None,
                Run(ExecRequest),
                Put(String, Vec<u8>),
                Mkdir(String),
            }
            let mut fs = Fs::None;
            let mut extra = String::new();
            match i.cmd.as_str() {
                "RUN" => {
                    if let Some((f, _)) = i.flags.first() {
                        return Err(err_at(i, format!("RUN --{f} is not supported")));
                    }
                    let (argv, raw_tail) = match &i.args {
                        Args::Json(v) => (v.clone(), false),
                        Args::Text(t) => {
                            let mut a = cfg.shell();
                            a.push(t.clone());
                            (a, true)
                        }
                    };
                    let mut env: BTreeMap<String, String> = cfg.args.clone();
                    env.extend(cfg.env.iter().cloned());
                    fs = Fs::Run(ExecRequest {
                        argv,
                        env,
                        user: Some(
                            cfg.user
                                .clone()
                                .unwrap_or_else(|| DEFAULT_BUILD_USER.into()),
                        ),
                        cwd: (!cfg.workdir.is_empty()).then(|| cfg.workdir.clone()),
                        raw_tail,
                        ..Default::default()
                    });
                }
                "COPY" | "ADD" => {
                    for f in ["chown", "chmod", "link"] {
                        if i.flag(f).is_some() {
                            eprintln!(
                                "note: line {}: {} --{f} is ignored on Windows",
                                i.line, i.cmd
                            );
                        }
                    }
                    let mut w = match &i.args {
                        Args::Json(v) => v.iter().map(|s| x(s)).collect(),
                        Args::Text(t) => dockerfile::words(&x(t), esc),
                    };
                    if w.len() < 2 {
                        return Err(err_at(i, "expected <src>... <dest>"));
                    }
                    let dest_raw = w.pop().unwrap();
                    let mut dest = win_path(&dest_raw, &cfg.workdir);
                    if dest_raw.ends_with(['/', '\\']) {
                        dest.push('\\');
                    }
                    let (root, ign, from_key): (PathBuf, Option<&Ignore>, String) = match i
                        .flag("from")
                    {
                        None => (o.context.clone(), Some(&ignore), String::new()),
                        Some(f) => {
                            let idx = stages[..last]
                                .iter()
                                .find(|s| s.name.as_deref() == Some(f) || s.index.to_string() == f)
                                .map(|s| s.index);
                            match idx {
                                Some(idx) => {
                                    if !stage_out.borrow().contains_key(&idx) {
                                        let out = work.join(format!("stage-{idx}"));
                                        let _ = std::fs::remove_dir_all(&out);
                                        build_linux_stage(o, &stages[idx], &out)?;
                                        stage_out.borrow_mut().insert(idx, out);
                                    }
                                    (stage_out.borrow()[&idx].clone(), None, format!("stage:{f}"))
                                }
                                None => {
                                    // an image: extract the parents of the sources
                                    let out = work.join(format!("image-{}", digest(&[f])));
                                    if !out.exists() {
                                        for s in &w {
                                            let rel = s.replace('\\', "/");
                                            let rel = rel.trim_matches('/');
                                            let parent =
                                                rel.rsplit_once('/').map_or("", |(p, _)| p);
                                            let dst = if parent.is_empty() {
                                                out.clone()
                                            } else {
                                                out.join(parent)
                                            };
                                            crate::images::extract_tree(f, false, parent, &dst)?;
                                        }
                                    }
                                    (out, None, format!("image:{f}"))
                                }
                            }
                        }
                    };
                    let p = build_payload(&root, ign, &w, &dest, i.cmd == "ADD")
                        .map_err(|e| err_at(i, e))?;
                    extra = format!("{from_key}:{}", p.hash);
                    fs = Fs::Put(dest, p.tar);
                }
                "WORKDIR" => {
                    let wd = win_path(&x(&i.text()), &cfg.workdir);
                    next.workdir = wd.clone();
                    fs = Fs::Mkdir(wd);
                }
                "ENV" => {
                    let pairs = dockerfile::pairs(&i.text(), esc).map_err(|e| err_at(i, e))?;
                    for (k, v) in pairs {
                        let mut vars = next.vars();
                        // ${PATH} and friends come from the template's machine environment
                        let unknown = dockerfile::refs(&v, esc)
                            .into_iter()
                            .any(|r| !vars.keys().any(|k| k.eq_ignore_ascii_case(&r)));
                        if unknown {
                            if machine.is_none() {
                                machine = Some(machine_env(&base)?);
                            }
                            for (mk, mv) in machine.as_ref().unwrap() {
                                if !vars.keys().any(|k| k.eq_ignore_ascii_case(mk)) {
                                    // Windows names are case-insensitive: offer common spellings
                                    for n in [mk.clone(), mk.to_ascii_uppercase(), title(mk)] {
                                        vars.insert(n, mv.clone());
                                    }
                                }
                            }
                        }
                        let val = dockerfile::expand(&v, &vars, esc);
                        next.env_set(&k, val);
                    }
                }
                "ARG" => {
                    for (k, v) in arg_decls(i, esc, &vars)? {
                        let val = o
                            .build_args
                            .get(&k)
                            .cloned()
                            .or(v)
                            .or_else(|| globals.get(&k).cloned())
                            .unwrap_or_default();
                        next.args.insert(k, val);
                    }
                }
                "USER" => next.user = Some(x(&i.text()).trim().to_owned()),
                "SHELL" => match &i.args {
                    Args::Json(v) if !v.is_empty() => next.shell = v.clone(),
                    _ => {
                        return Err(err_at(
                            i,
                            "SHELL needs the JSON form, e.g. SHELL [\"powershell\", \"-Command\"]",
                        ));
                    }
                },
                "ENTRYPOINT" | "CMD" => {
                    let argv = match &i.args {
                        Args::Json(v) => v.clone(),
                        Args::Text(t) => {
                            let mut a = cfg.shell();
                            a.push(t.clone());
                            a
                        }
                    };
                    if i.cmd == "ENTRYPOINT" {
                        next.entrypoint = argv;
                        next.cmd.clear();
                    } else {
                        next.cmd = argv;
                    }
                }
                "LABEL" => {
                    for (k, v) in dockerfile::pairs(&x(&i.text()), esc).map_err(|e| err_at(i, e))? {
                        next.labels.insert(k, v);
                    }
                }
                "EXPOSE" => next.expose.extend(dockerfile::words(&x(&i.text()), esc)),
                "MAINTAINER" | "STOPSIGNAL" => {
                    eprintln!("note: line {}: {} is ignored", i.line, i.cmd);
                }
                other => {
                    return Err(err_at(
                        i,
                        format!("{other} is not supported for Windows VM templates"),
                    ));
                }
            }
            key = digest(&[
                &key,
                &i.canonical(),
                &extra,
                &serde_json::to_string(&cfg).unwrap_or_default(),
            ]);
            if matches!(fs, Fs::None) {
                cfg = next;
                match &mut session {
                    Some(s) => s.pending.push((key.clone(), cfg.clone())),
                    None => save_record(
                        &key,
                        &Record {
                            config: cfg.clone(),
                            disk: disk.clone(),
                        },
                    )?,
                }
                eprintln!("{step} {}", short(&i.text()));
                continue;
            }
            if session.is_none()
                && !o.no_cache
                && let Some(r) = load_record(&key)
            {
                eprintln!("{step} {} (cached)", short(&i.text()));
                cfg = r.config;
                disk = r.disk;
                continue;
            }
            let layer = cache_dir().join(format!("{key}.qcow2"));
            let _ = std::fs::remove_file(&layer);
            match &mut session {
                None => {
                    osbx_vmm::qcow2::create_overlay(&layer, &disk)?;
                    eprintln!(
                        "booting {} ...",
                        if disk == base.disk {
                            base.name.clone()
                        } else {
                            "the last cached step".into()
                        }
                    );
                    let vm = crate::wintpl::boot_template(
                        &base,
                        &layer,
                        &work,
                        policy.clone(),
                        o.mem_mib,
                        o.cpus,
                    )?;
                    vm.wait_ready(Duration::from_secs(900))?;
                    session = Some(Session {
                        vm,
                        pending: Vec::new(),
                    });
                }
                Some(s) => {
                    let frozen = s.vm.checkpoint(&layer)?;
                    for (k, c) in s.pending.drain(..) {
                        save_record(
                            &k,
                            &Record {
                                config: c,
                                disk: frozen.clone(),
                            },
                        )?;
                    }
                }
            }
            let s = session.as_mut().unwrap();
            eprintln!("{step} {}", short(&i.text()));
            let t0 = Instant::now();
            match fs {
                Fs::Run(req) => {
                    let code = s.vm.run(req)?;
                    if code != 0 {
                        let blocked = s.vm.blocked();
                        return Err(err_at(
                            i,
                            format!(
                                "exited {code}{}",
                                if blocked.is_empty() {
                                    String::new()
                                } else {
                                    format!(
                                        " (egress was blocked: {}; allow with --allow)",
                                        blocked.join(", ")
                                    )
                                }
                            ),
                        ));
                    }
                }
                Fs::Put(dest, tar) => {
                    s.vm.put_tar_bytes("C:\\", tar)
                        .map_err(|e| err_at(i, format!("{dest}: {e}")))?;
                }
                Fs::Mkdir(wd) => {
                    s.vm.put_tar_bytes(&wd, dir_tar()?)
                        .map_err(|e| err_at(i, format!("{wd}: {e}")))?;
                }
                Fs::None => unreachable!(),
            }
            eprintln!("  done in {:.1}s", t0.elapsed().as_secs_f64());
            cfg = next;
            s.pending.push((key.clone(), cfg.clone()));
            disk = layer;
        }
        Ok(())
    })();

    if let Err(e) = result {
        if let Some(s) = session.take() {
            let top = s.vm.top();
            drop(s);
            let _ = std::fs::remove_file(top);
        }
        let _ = std::fs::remove_dir_all(&work);
        return Err(e);
    }

    // the clean final state: a shutdown on top of the last step
    let final_layer = cache_dir().join(format!("{key}.final.qcow2"));
    let top = match session.take() {
        Some(s) => {
            let frozen = s.vm.checkpoint(&final_layer.with_extension("tmp"))?;
            for (k, c) in s.pending {
                save_record(
                    &k,
                    &Record {
                        config: c,
                        disk: frozen.clone(),
                    },
                )?;
            }
            eprintln!("shutting down ...");
            s.vm.shutdown(Duration::from_secs(600))?;
            let _ = std::fs::remove_file(&final_layer);
            // the tmp layer's own backing is `frozen`, so renaming it does not break the chain
            std::fs::rename(final_layer.with_extension("tmp"), &final_layer)?;
            final_layer.clone()
        }
        None if disk == base.disk => disk.clone(),
        None if final_layer.exists() && !o.no_cache => final_layer.clone(),
        None => {
            eprintln!("booting the cached result for a clean shutdown ...");
            let _ = std::fs::remove_file(&final_layer);
            osbx_vmm::qcow2::create_overlay(&final_layer, &disk)?;
            let vm = crate::wintpl::boot_template(
                &base,
                &final_layer,
                &work,
                policy.clone(),
                o.mem_mib,
                o.cpus,
            )?;
            vm.wait_ready(Duration::from_secs(900))?;
            vm.shutdown(Duration::from_secs(600))?;
            final_layer.clone()
        }
    };
    let dir = template_dir();
    let out = dir.join(format!("{}.qcow2", o.name));
    // an unchanged build leaves the template (and everything layered on it) alone
    if out.exists()
        && Template::load(&o.name).is_ok_and(|t| {
            t.meta["build_key"].as_str() == Some(key.as_str())
                && t.meta["parent"] == json!(base.name)
        })
    {
        let _ = std::fs::remove_dir_all(&work);
        eprintln!("Windows template {:?} is up to date", o.name);
        return Ok(());
    }
    crate::wintpl::check_replaceable(&o.name)?;
    let tmp_out = dir.join(format!(".{}.qcow2.tmp", o.name));
    osbx_vmm::qcow2::commit(&top, &base.disk, &tmp_out)?;
    std::fs::rename(&tmp_out, &out)?;
    let vars_dst = dir.join(format!("{}.vars.fd", o.name));
    if work.join("vars.fd").exists() {
        std::fs::copy(work.join("vars.fd"), &vars_dst)?;
    } else {
        crate::wintpl::copy_vars(Some(&base), &vars_dst)?;
    }
    let _ = std::fs::remove_dir_all(&work);
    let mut argv = cfg.entrypoint.clone();
    argv.extend(cfg.cmd.clone());
    if argv.is_empty() {
        argv = launch.argv.clone();
    }
    let mut meta = base.meta.clone();
    if let Some(m) = meta.as_object_mut() {
        m.remove("machine_env");
        m.remove("derived");
        m.remove("kit_layers");
    }
    meta["disk_format"] = json!("qcow2");
    meta["parent"] = json!(base.name);
    meta["from"] = json!(o.dockerfile.display().to_string());
    meta["image"] = json!(format!("dockerfile:{}", o.name));
    meta["launch"] = json!({
        "argv": argv,
        "env": cfg.env.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>(),
        "user": cfg.user.clone().unwrap_or_else(|| launch.user.clone()),
        "workdir": cfg.workdir,
    });
    meta["labels"] = json!(cfg.labels);
    meta["expose"] = json!(cfg.expose);
    meta["build_key"] = json!(key);
    for (k, v) in &o.meta {
        meta[k] = v.clone();
    }
    write_meta(&o.name, &meta)?;
    eprintln!(
        "built Windows template {:?} from {} in {:.0}s",
        o.name,
        o.dockerfile.display(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

/// A tar with only `.`: extracting it creates the target directory (and nothing else).
fn dir_tar() -> io::Result<Vec<u8>> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(0);
    h.set_mode(0o755);
    h.set_entry_type(tar::EntryType::Directory);
    b.append_data(&mut h, ".", io::empty())?;
    b.into_inner()
}

/// `PATH` -> `Path` (how Windows spells some variables).
fn title(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + &c.as_str().to_ascii_lowercase())
        .unwrap_or_default()
}

fn short(s: &str) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > 90 {
        format!("{}...", one.chars().take(87).collect::<String>())
    } else {
        one
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths() {
        assert_eq!(win_path("/tools", ""), r"C:\tools");
        assert_eq!(win_path(r"C:\a\b\..\c", ""), r"C:\a\c");
        assert_eq!(win_path("sub", r"C:\work"), r"C:\work\sub");
        assert_eq!(win_path("d:/x/./y", ""), r"D:\x\y");
        assert_eq!(win_path("/", ""), r"C:\");
    }

    #[test]
    fn dockerignore() {
        let dir = std::env::temp_dir().join(format!("osbx-ign-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("target/x")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".dockerignore"), "target\n**/*.log\n!keep.log\n").unwrap();
        std::fs::write(dir.join("target/x/big"), "b").unwrap();
        std::fs::write(dir.join("src/a.rs"), "a").unwrap();
        std::fs::write(dir.join("src/b.log"), "b").unwrap();
        std::fs::write(dir.join("keep.log"), "k").unwrap();
        let ig = Ignore::load(&dir);
        assert!(ig.ignored("target/x/big"));
        assert!(ig.ignored("src/b.log"));
        assert!(!ig.ignored("keep.log"));
        assert!(!ig.ignored("src/a.rs"));
        let p = build_payload(&dir, Some(&ig), &[".".into()], r"C:\app\", false).unwrap();
        let mut names = Vec::new();
        for e in tar::Archive::new(p.tar.as_slice()).entries().unwrap() {
            names.push(e.unwrap().path().unwrap().to_string_lossy().into_owned());
        }
        assert!(names.contains(&"app/src/a.rs".to_owned()), "{names:?}");
        assert!(names.contains(&"app/keep.log".to_owned()));
        assert!(
            !names
                .iter()
                .any(|n| n.contains("target") || n.ends_with("b.log"))
        );
        // a single file to a file path, and the hash follows content
        std::fs::write(dir.join("one.txt"), "1").unwrap();
        let a = build_payload(&dir, None, &["one.txt".into()], r"C:\x\renamed.txt", false).unwrap();
        let names: Vec<String> = tar::Archive::new(a.tar.as_slice())
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["x/renamed.txt"]);
        std::fs::write(dir.join("one.txt"), "2").unwrap();
        let b = build_payload(&dir, None, &["one.txt".into()], r"C:\x\renamed.txt", false).unwrap();
        assert_ne!(a.hash, b.hash);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
