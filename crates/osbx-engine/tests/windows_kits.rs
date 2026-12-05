//! Windows kits and Dockerfile-built Windows templates (`osbx windows build`, `osbx windows
//! import`, kit layering).
//!
//! * CLI-level tests always run (no VM).
//! * `windows_build_and_kits_e2e` drives the real `osbx` binary against a sealed Windows template
//!   (`$OSBX_WIN_TEMPLATE`, or `win-server-2025-core` / `win11` in the usual template dirs) when
//!   `/dev/kvm`, OVMF and a cross-built `osbx-agent.exe` are present, and skips cleanly otherwise.
//!   It refreshes the template's agent with a Dockerfile build, runs a multi-step build twice
//!   (the second must be fully cached), and starts a sandbox with a local Windows mixin kit
//!   (install hook through PowerShell, kit file). With `OSBX_E2E_WIN_KIT_IMAGE` set to a
//!   `windows/amd64` kit image that installs `C:\Program Files\e2etool\e2etool.cmd`, image layering
//!   is checked too.

mod common;

#[cfg(any(target_os = "linux", windows))]
use std::path::PathBuf;
use std::process::Command;

fn osbx_bin() -> &'static std::path::Path {
    common::osbx_bin()
}

#[cfg(any(target_os = "linux", windows))]
fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "osbx-winkits-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn windows_subcommands_are_exposed() {
    let out = Command::new(osbx_bin())
        .args(["windows", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    for sub in ["build-base", "import", "build"] {
        assert!(help.contains(sub), "missing `osbx windows {sub}`:\n{help}");
    }
    let out = Command::new(osbx_bin())
        .args(["windows", "build", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--tag",
        "--file",
        "--build-arg",
        "--from",
        "--allow",
        "--no-cache",
    ] {
        assert!(help.contains(flag), "missing {flag}:\n{help}");
    }
}

// The builder exists only where there is a hypervisor backend.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn build_refuses_a_missing_base_template_without_booting() {
    let dir = scratch("nobase");
    let home = dir.join("home");
    let _daemons = common::LocalDaemons::start(&home, &[]);
    std::fs::write(
        dir.join("Dockerfile"),
        "FROM no-such-template\nRUN echo hi\n",
    )
    .unwrap();
    let out = Command::new(osbx_bin())
        .args(["windows", "build", "-t", "x"])
        .arg(&dir)
        .env("OSBX_HOME", &home)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("no-such-template") && err.contains("no such template"),
        "{err}"
    );
    drop(_daemons);
    let _ = std::fs::remove_dir_all(&dir);
}

// The builder exists only where there is a hypervisor backend.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn build_refuses_unsupported_instructions_and_parse_errors() {
    let dir = scratch("unsupported");
    let home = dir.join("home");
    let tpl = home.join("templates");
    std::fs::create_dir_all(&tpl).unwrap();
    let _daemons = common::LocalDaemons::start(&home, &[]);
    // a fake Windows template: never booted, the Dockerfile is rejected before any VM starts
    std::fs::write(
        tpl.join("fake.json"),
        r#"{"disk_format":"qcow2","guest_os":"windows","launch":{"argv":["cmd.exe"],"env":[],"user":"","workdir":""}}"#,
    )
    .unwrap();
    std::fs::write(tpl.join("fake.qcow2"), b"").unwrap();
    std::fs::write(dir.join("Dockerfile"), "RUN echo before from\nFROM fake\n").unwrap();
    let out = Command::new(osbx_bin())
        .args(["windows", "build", "-t", "x"])
        .arg(&dir)
        .env("OSBX_HOME", &home)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("only ARG may come before the first FROM"),
        "{err}"
    );
    drop(_daemons);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use std::path::Path;
    use std::process::Output;

    struct Env {
        base: PathBuf,
        home: PathBuf,
        sandboxes: Vec<String>,
        _daemons: common::LocalDaemons,
    }

    impl Env {
        fn osbx(&self, args: &[&str]) -> Output {
            Command::new(osbx_bin())
                .args(args)
                .env("OSBX_HOME", &self.home)
                .current_dir(&self.base)
                .output()
                .unwrap()
        }

        fn ok(&self, args: &[&str]) -> String {
            let o = self.osbx(args);
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            assert!(o.status.success(), "osbx {args:?} failed:\n{text}");
            text
        }
    }

    impl Drop for Env {
        fn drop(&mut self) {
            for s in &self.sandboxes {
                let _ = self.osbx(&["rm", "-f", s]);
            }
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn sealed_template() -> Option<(PathBuf, String)> {
        if let Ok(explicit) = std::env::var("OSBX_WIN_TEMPLATE") {
            let p = PathBuf::from(&explicit);
            if p.with_extension("qcow2").exists() && p.with_extension("json").exists() {
                return Some((
                    p.parent()?.to_path_buf(),
                    p.file_stem()?.to_string_lossy().into(),
                ));
            }
        }
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        let dirs = [
            home.join(".local/share/osbx/templates"),
            home.join(".var/app/io.github.lazarnerd.osbx/data/osbx/templates"),
        ];
        // Server Core boots fastest
        for name in ["win-server-2025-core", "win11"] {
            for d in &dirs {
                if ["qcow2", "json", "vars.fd"]
                    .iter()
                    .all(|e| d.join(format!("{name}.{e}")).exists())
                {
                    return Some((d.clone(), name.to_owned()));
                }
            }
        }
        None
    }

    fn guest_assets() -> Option<PathBuf> {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        [
            home.join(".local/share/osbx/guest"),
            home.join(".var/app/io.github.lazarnerd.osbx/data/osbx/guest"),
        ]
        .into_iter()
        .find(|d| d.join("OVMF_CODE_4M.fd").exists() && d.join("OVMF_VARS_4M.fd").exists())
    }

    fn agent_exe() -> Option<PathBuf> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        [
            "target/x86_64-pc-windows-gnu/release/osbx-agent.exe",
            "target/x86_64-pc-windows-gnu/debug/osbx-agent.exe",
        ]
        .into_iter()
        .map(|r| root.join(r))
        .find(|p| p.exists())
    }

    #[test]
    fn windows_build_and_kits_e2e() {
        if !Path::new("/dev/kvm").exists() {
            eprintln!("skipping windows_build_and_kits_e2e: /dev/kvm unavailable");
            return;
        }
        let (Some((tpl_dir, tpl)), Some(assets), Some(agent)) =
            (sealed_template(), guest_assets(), agent_exe())
        else {
            eprintln!(
                "skipping windows_build_and_kits_e2e: needs a sealed Windows template, OVMF and \
                 `cargo build --release -p osbx-agent --target x86_64-pc-windows-gnu`"
            );
            return;
        };
        let base = scratch("e2e");
        let home = base.join("home");
        std::fs::create_dir_all(home.join("templates")).unwrap();
        for ext in ["json", "qcow2", "vars.fd"] {
            let f = format!("{tpl}.{ext}");
            std::os::unix::fs::symlink(tpl_dir.join(&f), home.join("templates").join(&f)).unwrap();
        }
        std::os::unix::fs::symlink(&assets, home.join("guest")).unwrap();
        let daemons = common::LocalDaemons::start(&home, &[]);
        let mut env = Env {
            base: base.clone(),
            home,
            sandboxes: Vec::new(),
            _daemons: daemons,
        };

        // 1. refresh the template's agent: the current one is needed for SYNC and raw_tail
        let ctx0 = base.join("ctx0");
        std::fs::create_dir_all(&ctx0).unwrap();
        std::fs::copy(&agent, ctx0.join("osbx-agent.exe")).unwrap();
        std::fs::write(
            ctx0.join("Dockerfile"),
            format!(
                "FROM {tpl}\nCOPY osbx-agent.exe C:/Windows/Temp/osbx-agent-new.exe\n\
                 RUN C:\\Windows\\Temp\\osbx-agent-new.exe --install-service --no-start\n"
            ),
        )
        .unwrap();
        env.ok(&["windows", "build", "-t", "it-base", "ctx0"]);

        // 2. a multi-step build, then the same again: fully cached
        let ctx1 = base.join("ctx1");
        std::fs::create_dir_all(ctx1.join("app/sub")).unwrap();
        std::fs::create_dir_all(ctx1.join("app/junk")).unwrap();
        std::fs::write(ctx1.join("app/sub/b.txt"), "deep").unwrap();
        std::fs::write(ctx1.join("app/junk/x.log"), "no").unwrap();
        std::fs::write(ctx1.join(".dockerignore"), "app/junk\n").unwrap();
        std::fs::write(
            ctx1.join("Dockerfile"),
            "# escape=`\nARG GREETING=hi\nFROM it-base\nARG GREETING\n\
             ENV TOOLS=C:\\tools PATH=\"C:\\tools;${PATH}\"\nWORKDIR C:\\work\n\
             COPY app/ C:/tools/app/\nRUN if not exist C:\\tools\\app\\sub\\b.txt exit 3\n\
             RUN if exist C:\\tools\\app\\junk exit 4\nRUN echo \"quoted %GREETING%\" > quoted.txt\n\
             SHELL [\"powershell\", \"-NoProfile\", \"-Command\"]\n\
             RUN Set-Content -Path greeting.txt -Value ($env:GREETING + ' from ' + (Get-Location))\n\
             CMD [\"cmd.exe\", \"/k\"]\n",
        )
        .unwrap();
        let first = env.ok(&[
            "windows",
            "build",
            "-t",
            "it-app",
            "--build-arg",
            "GREETING=hello",
            "ctx1",
        ]);
        assert!(
            first.contains("built Windows template \"it-app\""),
            "{first}"
        );
        let again = env.ok(&[
            "windows",
            "build",
            "-t",
            "it-app",
            "--build-arg",
            "GREETING=hello",
            "ctx1",
        ]);
        assert!(
            again.contains("(cached)") && !again.contains("booting"),
            "second build was not fully cached:\n{again}"
        );
        assert!(again.contains("is up to date"), "{again}");
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(env.home.join("templates/it-app.json")).unwrap())
                .unwrap();
        assert_eq!(meta["launch"]["workdir"], r"C:\work");
        assert_eq!(meta["launch"]["argv"], serde_json::json!(["cmd.exe", "/k"]));
        assert!(
            meta["launch"]["env"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e.as_str().unwrap().starts_with(r"PATH=C:\tools;C:\")),
            "{meta}"
        );

        // 3. a sandbox with a local Windows mixin kit (and an image kit when given)
        let kit = base.join("kits/e2ekit");
        std::fs::create_dir_all(&kit).unwrap();
        std::fs::write(
            kit.join("e2ekit.yaml"),
            "schemaVersion: \"3\"\nkind: mixin\ncapabilities:\n  - type: com.docker.sandbox/lifecycle@1\n    config:\n      install:\n        - command: \"New-Item -ItemType Directory -Force C:\\\\ProgramData\\\\e2ekit | Out-Null; Set-Content -Path C:\\\\ProgramData\\\\e2ekit\\\\hook.txt -Value ('hook-' + $PSVersionTable.PSVersion.Major)\"\n      files:\n        - path: /ProgramData/e2ekit/config.txt\n          content: from-kit-file\n",
        )
        .unwrap();
        let kit_s = kit.to_string_lossy().into_owned();
        let mut args = vec![
            "create",
            "--name",
            "it-kits",
            "--no-workspace",
            "--template",
            "it-app",
            "--kit",
            &kit_s,
        ];
        let image = std::env::var("OSBX_E2E_WIN_KIT_IMAGE").ok();
        if let Some(i) = &image {
            args.extend(["--kit", i.as_str()]);
        }
        env.sandboxes.push("it-kits".into());
        env.ok(&args);
        env.ok(&["start", "it-kits"]);
        let out = env.ok(&[
            "exec", "it-kits", "--", "cmd.exe", "/c",
            r"type C:\ProgramData\e2ekit\config.txt & type C:\ProgramData\e2ekit\hook.txt & type C:\work\greeting.txt & type C:\work\quoted.txt",
        ]);
        assert!(out.contains("from-kit-file"), "{out}");
        assert!(out.contains("hook-5"), "{out}");
        assert!(out.contains(r"hello from C:\work"), "{out}");
        assert!(out.contains("\"quoted hello\""), "{out}");
        if image.is_some() {
            let out = env.ok(&[
                "exec",
                "it-kits",
                "--",
                r"C:\Program Files\e2etool\e2etool.cmd",
            ]);
            assert!(out.contains("e2etool-ok"), "{out}");
        }

        // 4. the base of a live sandbox cannot be replaced
        std::fs::write(
            ctx1.join("Dockerfile"),
            std::fs::read_to_string(ctx1.join("Dockerfile")).unwrap() + "RUN echo changed\n",
        )
        .unwrap();
        let o = env.osbx(&["windows", "build", "-t", "it-app", "ctx1"]);
        assert!(!o.status.success());
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("is the base of"),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}
