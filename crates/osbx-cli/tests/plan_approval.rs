//! Integration tests for credential visibility in `osbx compose plan` / `osbx env check`
//! and the plan approval gate on `osbx compose up`, `osbx compose run`, and `osbx env run`.

use std::path::PathBuf;
use std::process::Command;
#[cfg(any(target_os = "linux", windows))]
use std::process::Stdio;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "osbx-plan-approval-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn compose_plan_shows_granted_subscriptions_and_host_secret_status() {
    let dir = temp_dir("plan-creds");
    let home = dir.join("home");
    let compose = dir.join("osbx-compose.yml");
    std::fs::write(
        &compose,
        r#"version: "1"
name: demo
secrets:
  anthropic:personal: {}
  anthropic:work: {}
  openai: {}
sandboxes:
  dev:
    agent: shell
    secrets:
      - source: anthropic:personal
        required: false
      - source: anthropic:work
        required: false
      - openai
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_osbx");

    // Seed `anthropic:personal` in host store (using stdin) on supported hosts.
    #[cfg(any(target_os = "linux", windows))]
    {
        let mut child = Command::new(bin)
            .args(["secret", "set", "anthropic:personal"])
            .env("OSBX_HOME", &home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"sk-test-personal\n")
            .unwrap();
        let st = child.wait().unwrap();
        assert!(st.success());
    }

    let plan = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "plan",
        ])
        .env("OSBX_HOME", &home)
        .output()
        .unwrap();
    assert!(
        plan.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let out = String::from_utf8_lossy(&plan.stdout);
    assert!(out.contains("credentials (strict allowlist):"), "{out}");
    assert!(
        out.contains("anthropic:personal -> api.anthropic.com (optional)"),
        "{out}"
    );
    assert!(
        out.contains("anthropic:work -> api.anthropic.com (optional)"),
        "{out}"
    );
    assert!(out.contains("openai -> api.openai.com"), "{out}");
    #[cfg(any(target_os = "linux", windows))]
    {
        assert!(out.contains("stored on host (global api-key)"), "{out}");
        assert!(out.contains("not stored yet"), "{out}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn compose_up_and_env_run_require_plan_approval_for_new_and_changed_sandboxes() {
    let dir = temp_dir("approval-gate");
    let home = dir.join("home");
    let compose = dir.join("osbx-compose.yml");
    let yaml_v1 = r#"version: "1"
name: gate
secrets:
  anthropic:work: {}
sandboxes:
  dev:
    agent: shell
    cpus: 2
    memory: 2G
    secrets:
      - source: anthropic:work
        required: false
"#;
    std::fs::write(&compose, yaml_v1).unwrap();

    let bin = env!("CARGO_BIN_EXE_osbx");

    // 1. Non-interactive `compose up -d` without `--yes` on a NEW sandbox must fail closed
    //    and print the plan (including `[NEW]` and credentials).
    let up_no_yes = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "up",
            "-d",
        ])
        .env("OSBX_HOME", &home)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!up_no_yes.status.success());
    let err = String::from_utf8_lossy(&up_no_yes.stderr);
    assert!(err.contains("[NEW]"), "expected [NEW] in plan:\n{err}");
    assert!(
        err.contains("anthropic:work"),
        "expected credentials in plan:\n{err}"
    );
    assert!(
        err.contains("plan approval required"),
        "expected approval gate message:\n{err}"
    );

    // 2. Simulate an existing sandbox with an outdated `spec_hash` -> must report `[CHANGED]`
    //    and require approval again!
    let sb_dir = home.join("sandboxes").join("gate-dev");
    std::fs::create_dir_all(&sb_dir).unwrap();
    std::fs::write(
        sb_dir.join("sandbox.json"),
        r#"{
  "name": "gate-dev",
  "agent": "shell",
  "image": "ubuntu:24.04",
  "workspace": null,
  "mem_mib": 2048,
  "cpus": 2,
  "spec_hash": "00000000000000000000000000000000",
  "created": 1
}"#,
    )
    .unwrap();

    let up_changed = Command::new(bin)
        .args([
            "compose",
            "--no-user-base",
            "-f",
            compose.to_str().unwrap(),
            "up",
            "-d",
        ])
        .env("OSBX_HOME", &home)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!up_changed.status.success());
    let err2 = String::from_utf8_lossy(&up_changed.stderr);
    assert!(
        err2.contains("[CHANGED]"),
        "expected [CHANGED] in plan:\n{err2}"
    );
    assert!(
        err2.contains("plan approval required"),
        "expected approval gate message:\n{err2}"
    );

    // 3. Same check for `osbx env run -d` without `--yes` on a new sbxenv.yaml.
    let sbxenv = dir.join("sbxenv.yaml");
    std::fs::write(
        &sbxenv,
        "schemaVersion: \"1\"\nname: envdemo\nagent: shell\n",
    )
    .unwrap();
    let env_no_yes = Command::new(bin)
        .args(["env", "run", "-d", sbxenv.to_str().unwrap()])
        .env("OSBX_HOME", &home)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!env_no_yes.status.success());
    let env_err = String::from_utf8_lossy(&env_no_yes.stderr);
    assert!(env_err.contains("[NEW]"), "{env_err}");
    assert!(env_err.contains("plan approval required"), "{env_err}");

    let _ = std::fs::remove_dir_all(&dir);
}
