//! Integration tests for release version stamping and independent `.deb` / Flatpak
//! release pipeline wiring.

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("osbx-cli lives under crates/osbx-cli")
        .to_path_buf()
}

#[test]
fn cli_reports_build_version() {
    let out = Command::new(env!("CARGO_BIN_EXE_osbx"))
        .arg("--version")
        .output()
        .expect("run osbx --version");
    assert!(
        out.status.success(),
        "osbx --version failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = format!("osbx {}", env!("OSBX_BUILD_VERSION"));
    assert_eq!(stdout.trim(), expected);
}

#[test]
fn release_workflow_triggers_on_release_and_decouples_deb_and_flatpak() {
    let root = repo_root();
    let release_yml = root.join(".github/workflows/release.yml");
    let legacy_flatpak_yml = root.join(".github/workflows/flatpak.yml");

    assert!(
        !legacy_flatpak_yml.exists(),
        "legacy flatpak.yml should be replaced by release.yml"
    );

    let raw = std::fs::read_to_string(&release_yml).expect("read .github/workflows/release.yml");
    let doc: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&raw).expect("parse release.yml as valid YAML");

    let on = doc.get("on").expect("workflow must define 'on'");
    let release_types = on
        .get("release")
        .and_then(|r| r.get("types"))
        .and_then(|t| t.as_sequence())
        .expect("on.release.types must be a sequence");
    assert!(
        release_types
            .iter()
            .any(|v| v.as_str() == Some("published")),
        "release.yml must trigger on release.types: [published]"
    );
    assert!(
        on.get("workflow_dispatch").is_some(),
        "release.yml should retain workflow_dispatch fallback"
    );
    assert!(
        on.get("push").is_none(),
        "release.yml should not double-trigger on push + release"
    );

    let jobs = doc
        .get("jobs")
        .and_then(|j| j.as_mapping())
        .expect("workflow must define jobs");

    assert!(jobs.contains_key("build"), "missing shared 'build' job");
    let deb = jobs.get("deb").expect("missing independent 'deb' job");
    let flatpak = jobs
        .get("flatpak")
        .expect("missing independent 'flatpak' job");
    let deploy_pages = jobs
        .get("deploy-pages")
        .expect("missing 'deploy-pages' job");

    let needs_of = |job: &serde_yaml_ng::Value| -> Vec<String> {
        match job.get("needs") {
            Some(serde_yaml_ng::Value::String(s)) => vec![s.clone()],
            Some(serde_yaml_ng::Value::Sequence(seq)) => seq
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    };

    let deb_needs = needs_of(deb);
    assert_eq!(deb_needs, vec!["build"]);
    assert!(
        !deb_needs.iter().any(|n| n == "flatpak"),
        "deb job must not depend on flatpak"
    );

    let flatpak_needs = needs_of(flatpak);
    assert_eq!(flatpak_needs, vec!["build"]);
    assert!(
        !flatpak_needs.iter().any(|n| n == "deb"),
        "flatpak job must not depend on deb"
    );

    let pages_needs = needs_of(deploy_pages);
    assert!(
        pages_needs.iter().any(|n| n == "flatpak"),
        "deploy-pages must depend on flatpak"
    );
    let agent = jobs
        .get("windows-agent")
        .expect("missing independent 'windows-agent' job");
    assert_eq!(needs_of(agent), vec!["build"]);
    let build = serde_yaml_ng::to_string(jobs.get("build").unwrap()).unwrap();
    assert!(
        build.contains("--with-windows-agent") && build.contains("guest/assets/osbx-agent.exe"),
        "build job must build and bundle osbx-agent.exe"
    );
    assert!(
        build.contains("target/release/osbxd") && build.contains("target/release/osbx-secretsd"),
        "build job must bundle osbxd and osbx-secretsd alongside osbx"
    );
    let agent = serde_yaml_ng::to_string(agent).unwrap();
    assert!(
        agent.contains("gh release upload") && agent.contains("osbx-agent.exe"),
        "windows-agent job must attach osbx-agent.exe to the release"
    );

    assert!(
        !pages_needs.iter().any(|n| n == "deb"),
        "deploy-pages must not depend on deb"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn build_deb_script_honors_version_override_and_rejects_invalid_version() {
    let have_dpkg_deb = Command::new("dpkg-deb")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !have_dpkg_deb {
        eprintln!("skipping build-deb.sh test: dpkg-deb not installed");
        return;
    }

    let root = repo_root();
    let script = root.join("scripts/build-deb.sh");
    let unique = format!(
        "osbx-deb-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(unique);
    let assets = tmp.join("assets");
    let target_release = tmp.join("target/release");
    let out_flag = tmp.join("out-flag");
    let out_env = tmp.join("out-env");
    std::fs::create_dir_all(&assets).unwrap();
    std::fs::create_dir_all(&target_release).unwrap();

    // Minimal dummy guest assets + executable stub binary so `--skip-build` exercises
    // the full staging and dpkg-deb packaging path without compressing a debug binary.
    std::fs::write(assets.join("vmlinuz"), b"dummy-kernel").unwrap();
    std::fs::write(assets.join("initramfs.cpio.gz"), b"dummy-initrd").unwrap();
    std::fs::write(assets.join("osbx-agent"), b"dummy-agent").unwrap();
    std::fs::write(assets.join("osbx-agent.exe"), b"dummy-windows-agent").unwrap();
    for name in ["osbx", "osbxd", "osbx-secretsd"] {
        let stub_bin = target_release.join(name);
        std::fs::write(&stub_bin, format!("#!/bin/sh\necho {name}\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let run = |extra_args: &[&str], env_version: Option<&str>| {
        let mut cmd = Command::new("bash");
        cmd.arg(&script)
            .arg("--skip-build")
            .arg("--assets-dir")
            .arg(&assets)
            .arg("--arch")
            .arg("amd64")
            .args(extra_args)
            .env("CARGO_TARGET_DIR", tmp.join("target"))
            .env_remove("OSBX_VERSION");
        if let Some(v) = env_version {
            cmd.env("OSBX_VERSION", v);
        }
        cmd.output().expect("execute scripts/build-deb.sh")
    };

    // 1. `--version v1.2.3` strips leading `v` and stamps Version: 1.2.3.
    let res = run(
        &[
            "--version",
            "v1.2.3",
            "--output",
            out_flag.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        res.status.success(),
        "build-deb.sh --version failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&res.stdout),
        String::from_utf8_lossy(&res.stderr)
    );
    let deb_flag = out_flag.join("osbx_1.2.3_amd64.deb");
    assert!(deb_flag.is_file(), "expected {}", deb_flag.display());
    let ver = Command::new("dpkg-deb")
        .args(["-f", deb_flag.to_str().unwrap(), "Version"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), "1.2.3");

    // The Windows guest agent is packaged when it was built ...
    let contents = |deb: &Path| {
        let out = Command::new("dpkg-deb")
            .arg("-c")
            .arg(deb)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let exe = "./usr/share/osbx/guest/osbx-agent.exe";
    let deb_contents = contents(&deb_flag);
    assert!(deb_contents.contains(exe));
    assert!(deb_contents.contains("./usr/bin/osbx"));
    assert!(deb_contents.contains("./usr/bin/osbxd"));
    assert!(deb_contents.contains("./usr/bin/osbx-secretsd"));
    // ... and local builds without it still work.
    std::fs::remove_file(assets.join("osbx-agent.exe")).unwrap();

    // 2. `OSBX_VERSION=v2.4.6` works without `--version`.
    let res = run(&["--output", out_env.to_str().unwrap()], Some("v2.4.6"));
    assert!(
        res.status.success(),
        "build-deb.sh OSBX_VERSION failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&res.stdout),
        String::from_utf8_lossy(&res.stderr)
    );
    let deb_env = out_env.join("osbx_2.4.6_amd64.deb");
    assert!(deb_env.is_file(), "expected {}", deb_env.display());
    let ver = Command::new("dpkg-deb")
        .args(["-f", deb_env.to_str().unwrap(), "Version"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), "2.4.6");

    assert!(!contents(&deb_env).contains(exe));

    // 3. Invalid Debian version (not starting with a digit) is rejected cleanly.
    let bad = run(
        &[
            "--version",
            "invalid-tag",
            "--output",
            out_flag.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        !bad.status.success(),
        "expected build-deb.sh to reject invalid version"
    );
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("invalid Debian package version"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
