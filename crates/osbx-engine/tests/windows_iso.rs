//! `osbx windows sources`, `fetch` and the installer options of `build-base`. Nothing here
//! downloads; the download logic itself is tested against a local server in `winiso`.

mod common;

use std::process::{Command, Output};

fn osbx(home: &str, args: &[&str]) -> Output {
    Command::new(common::osbx_bin())
        .args(args)
        .env("OSBX_HOME", home)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn build_base_needs_exactly_one_installer() {
    let none = osbx("unused", &["windows", "build-base", "--name", "x"]);
    assert_eq!(none.status.code(), Some(2), "{}", stderr(&none));
    let two = osbx(
        "unused",
        &[
            "windows",
            "build-base",
            "--name",
            "x",
            "--iso",
            "a.iso",
            "--source",
            "win11",
        ],
    );
    assert_eq!(two.status.code(), Some(2), "{}", stderr(&two));
    let sha = osbx(
        "unused",
        &[
            "windows",
            "build-base",
            "--name",
            "x",
            "--iso",
            "a.iso",
            "--iso-sha256",
            "00",
        ],
    );
    assert_eq!(sha.status.code(), Some(2), "{}", stderr(&sha));
}

// The commands themselves exist only where there is a hypervisor backend.
#[cfg(any(target_os = "linux", windows))]
mod commands {
    use super::*;
    use std::path::PathBuf;

    struct Home {
        dir: PathBuf,
        _daemons: common::LocalDaemons,
    }
    impl Home {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("osbx-winiso-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(p.join("templates")).unwrap();
            let daemons = common::LocalDaemons::start(&p, &[]);
            Self {
                dir: p,
                _daemons: daemons,
            }
        }
        fn run(&self, args: &[&str]) -> Output {
            osbx(self.dir.to_str().unwrap(), args)
        }
    }
    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn sources_are_listed() {
        let h = Home::new("list");
        let out = h.run(&["windows", "sources"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        for id in ["win11", "win11-enterprise", "server-2025", "virtio-win"] {
            assert!(text.contains(id), "{text}");
        }
    }

    #[test]
    fn microsoft_isos_need_the_terms_accepted() {
        let h = Home::new("eula");
        let out = h.run(&["windows", "fetch", "win11"]);
        assert!(!out.status.success());
        assert!(stderr(&out).contains("--accept-eula"), "{}", stderr(&out));
        assert!(!h.dir.join("iso-cache").exists());
        let out = h.run(&["windows", "fetch", "win95"]);
        assert!(
            stderr(&out).contains("available: win11"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn build_base_refuses_bad_combinations_before_downloading() {
        let h = Home::new("combos");
        let base = ["windows", "build-base", "--name", "x", "--accept-eula"];
        for (extra, want) in [
            (vec!["--source", "virtio-win"], "not a Windows installer"),
            (
                vec!["--source", "win11", "--profile", "core"],
                "does not fit",
            ),
            (vec!["--iso", "missing.iso"], "Windows ISO not found"),
        ] {
            let args: Vec<&str> = base.iter().copied().chain(extra).collect();
            let out = h.run(&args);
            assert!(!out.status.success());
            assert!(stderr(&out).contains(want), "{}", stderr(&out));
        }
        assert!(!h.dir.join("iso-cache").exists());
    }

    #[test]
    fn build_base_does_not_replace_templates_silently() {
        let h = Home::new("replace");
        for e in ["json", "qcow2", "vars.fd"] {
            std::fs::write(h.dir.join(format!("templates/t.{e}")), b"{}").unwrap();
        }
        let out = h.run(&[
            "windows",
            "build-base",
            "--name",
            "t",
            "--iso",
            "missing.iso",
        ]);
        assert!(stderr(&out).contains("pass --force"), "{}", stderr(&out));
        let out = h.run(&[
            "windows",
            "build-base",
            "--name",
            "t",
            "--force",
            "--iso",
            "missing.iso",
        ]);
        assert!(stderr(&out).contains("ISO not found"), "{}", stderr(&out));
        assert_eq!(
            std::fs::read(h.dir.join("templates/t.qcow2")).unwrap(),
            b"{}"
        );
    }
}
