//! Live E2E for attaching to Windows sandboxes (`osbx run` / `osbx compose up`):
//!
//! * the attach request never carries the host workspace path as the guest working directory
//!   (it used to fail with `The directory name is invalid. (os error 267)`), for both piped and
//!   ConPTY sessions;
//! * re-running `compose up` against a running sandbox re-publishes its ports without an
//!   `Address already in use` warning from the supervisor's own listener;
//! * a ConPTY attach immediately after a cold boot succeeds (the agent retries the transient
//!   `CreatePseudoConsole: 0x80070003`) — only when a freshly built `osbx-agent.exe` is present to
//!   hot-install, since templates bake in the agent they were built with.
//!
//! Needs `/dev/kvm`, OVMF and a sealed Windows template (auto-discovered like
//! `windows_backends.rs`: `$OSBX_WIN_TEMPLATE`, `~/.local/share/osbx/templates`, or the Flatpak
//! data dir); skips with a note otherwise.

#[cfg(target_os = "linux")]
mod common;

#[cfg(target_os = "linux")]
mod live {
    use super::common;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    const NAME: &str = "win-attach-e2e";

    struct WinEnv {
        base: PathBuf,
        home: PathBuf,
        assets: PathBuf,
        _daemons: common::LocalDaemons,
    }

    impl WinEnv {
        fn cmd(&self, args: &[&str]) -> Command {
            let mut c = Command::new(common::osbx_bin());
            c.args(args)
                .env("OSBX_HOME", &self.home)
                .env("OSBX_ASSETS", &self.assets)
                .stdin(Stdio::null());
            c
        }

        fn osbx(&self, args: &[&str]) -> Output {
            self.cmd(args).output().expect("run osbx")
        }

        fn ok(&self, args: &[&str]) -> Output {
            let o = self.osbx(args);
            assert!(
                o.status.success(),
                "osbx {args:?} failed ({:?}):\nstdout: {}\nstderr: {}",
                o.status.code(),
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            o
        }

        /// Runs `osbx run --name NAME -- <cmd>` under a pseudo-terminal (`script`) so the agent
        /// takes its ConPTY path. Returns (success, combined output).
        fn run_tty(&self, guest_cmd: &str) -> (bool, String) {
            let line = format!(
                "{} run --name {NAME} -- {guest_cmd}",
                common::osbx_bin().display()
            );
            let o = Command::new("script")
                .args(["-qec", &line, "/dev/null"])
                .env("OSBX_HOME", &self.home)
                .env("OSBX_ASSETS", &self.assets)
                .stdin(Stdio::null())
                .output()
                .expect("run script");
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.success(), s)
        }
    }

    impl Drop for WinEnv {
        fn drop(&mut self) {
            let _ = self.osbx(&["stop", NAME]);
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn find_template() -> Option<(PathBuf, String)> {
        let complete = |dir: &Path, name: &str| {
            ["qcow2", "vars.fd", "json"]
                .iter()
                .all(|ext| dir.join(format!("{name}.{ext}")).exists())
        };
        if let Ok(explicit) = std::env::var("OSBX_WIN_TEMPLATE") {
            let p = PathBuf::from(explicit);
            let (dir, name) = (p.parent()?, p.file_stem()?.to_string_lossy());
            if complete(dir, &name) {
                return Some((dir.to_path_buf(), name.into_owned()));
            }
        }
        let home = PathBuf::from(std::env::var_os("HOME")?);
        let dirs = [
            home.join(".local/share/osbx/templates"),
            home.join(".var/app/io.github.lazarnerd.osbx/data/osbx/templates"),
        ];
        for name in ["win11", "win-server-2025-core"] {
            for dir in &dirs {
                if complete(dir, name) {
                    return Some((dir.clone(), name.to_owned()));
                }
            }
        }
        None
    }

    fn find_assets() -> Option<PathBuf> {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        [
            home.join(".local/share/osbx/guest"),
            home.join(".var/app/io.github.lazarnerd.osbx/data/osbx/guest"),
            PathBuf::from("/usr/share/OVMF"),
        ]
        .into_iter()
        .find(|d| d.join("OVMF_CODE_4M.fd").exists() && d.join("OVMF_VARS_4M.fd").exists())
    }

    fn find_agent_exe() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("OSBX_AGENT_EXE").map(PathBuf::from) {
            return p.exists().then_some(p);
        }
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        [
            "target/x86_64-pc-windows-gnu/release/osbx-agent.exe",
            "target/x86_64-pc-windows-gnu/debug/osbx-agent.exe",
        ]
        .into_iter()
        .map(|rel| root.join(rel))
        .find(|p| p.exists())
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn windows_attach_cwd_ports_and_cold_boot_conpty() {
        if !Path::new("/dev/kvm").exists() {
            eprintln!("skipping windows_attach e2e: /dev/kvm unavailable");
            return;
        }
        let Some((tpl_dir, tpl_name)) = find_template() else {
            eprintln!("skipping windows_attach e2e: no sealed Windows template found");
            return;
        };
        let Some(assets) = find_assets() else {
            eprintln!("skipping windows_attach e2e: OVMF firmware not found");
            return;
        };
        let have_script = Command::new("script")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());

        let base = std::env::temp_dir().join(format!("osbx-win-attach-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let home = base.join("home");
        let tpl_dst = home.join("templates");
        let ws = base.join("workspace");
        std::fs::create_dir_all(&tpl_dst).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("attach-marker.txt"), "marker\n").unwrap();
        for ext in ["qcow2", "vars.fd", "json"] {
            std::os::unix::fs::symlink(
                tpl_dir.join(format!("{tpl_name}.{ext}")),
                tpl_dst.join(format!("{tpl_name}.{ext}")),
            )
            .unwrap();
        }
        let rdp_port = free_port();
        let compose = base.join("osbx-compose.yml");
        std::fs::write(
            &compose,
            format!(
                r#"version: "1"
name: win-attach-e2e
sandboxes:
  win:
    sandbox_name: {NAME}
    template: {tpl_name}
    memory: 4G
    cpus: 4
    workspace:
      path: '{ws}'
      mode: direct
    ports:
      - "127.0.0.1:{rdp_port}:3389/tcp"
"#,
                ws = ws.display()
            ),
        )
        .unwrap();
        let daemons =
            common::LocalDaemons::start(&home, &[("OSBX_ASSETS", assets.to_str().unwrap())]);
        let env = WinEnv {
            base: base.clone(),
            home,
            assets,
            _daemons: daemons,
        };
        let compose_up = || {
            env.ok(&[
                "compose",
                "--no-user-base",
                "-f",
                compose.to_str().unwrap(),
                "up",
                "-d",
                "-y",
            ])
        };

        compose_up();

        // Optional: hot-install a freshly built agent, then cold boot and attach a ConPTY at once.
        let agent_exe = find_agent_exe();
        if let Some(exe) = &agent_exe {
            env.ok(&[
                "cp",
                exe.to_str().unwrap(),
                &format!(r"{NAME}:C:\Windows\Temp\osbx-agent-new.exe"),
            ]);
            env.ok(&[
                "exec", "-u", "SYSTEM", NAME, "--", "cmd.exe", "/c",
                r#"move /y "C:\Program Files\osbx\osbx-agent.exe" "C:\Program Files\osbx\osbx-agent.old.exe" && copy /y C:\Windows\Temp\osbx-agent-new.exe "C:\Program Files\osbx\osbx-agent.exe""#,
            ]);
            env.ok(&["stop", NAME]);
            compose_up();
            if have_script {
                let (ok, out) = env.run_tty("cmd.exe /c echo cold-boot-tty-ok");
                assert!(
                    ok && out.contains("cold-boot-tty-ok"),
                    "ConPTY attach right after cold boot failed:\n{out}"
                );
            }
        } else {
            eprintln!(
                "note: no osbx-agent.exe built (set OSBX_AGENT_EXE or `cargo build --release -p osbx-agent --target x86_64-pc-windows-gnu`); cold-boot ConPTY check skipped"
            );
        }

        // Re-running compose up on the running sandbox re-publishes its port without a warning.
        let again = compose_up();
        let stderr = String::from_utf8_lossy(&again.stderr);
        assert!(
            !stderr.contains("Address already in use") && !stderr.contains("warning: port"),
            "re-publishing an identical port mapping warned:\n{stderr}"
        );
        assert!(
            stderr.contains(&format!("127.0.0.1:{rdp_port} -> sandbox port 3389")),
            "expected the port to be reported as published:\n{stderr}"
        );
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", rdp_port)).is_ok(),
            "RDP port {rdp_port} is not listening"
        );

        // Piped attach starts in the mounted workspace, not the (meaningless) host path.
        let o = env.ok(&["run", "--name", NAME, "--", "cmd.exe", "/c", "cd & dir /b"]);
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            out.to_ascii_lowercase().contains(r"c:\workspace") && out.contains("attach-marker.txt"),
            "piped attach did not start in C:\\workspace:\n{out}"
        );

        // ConPTY attach (the `compose up` interactive path) also starts there.
        if have_script {
            let (ok, out) = env.run_tty("cmd.exe /c cd");
            assert!(
                ok && out.to_ascii_lowercase().contains(r"c:\workspace"),
                "TTY attach did not start in C:\\workspace:\n{out}"
            );
        } else {
            eprintln!("note: `script` unavailable; TTY attach check skipped");
        }
    }
}
