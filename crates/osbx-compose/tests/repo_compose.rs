//! Integration tests validating the repository's root `osbx-compose.yml` development definition.

use osbx_compose::osbx_spec::{
    FirewallDefault, KitSourceKind, MountKind, VolumeDriver, WorkspaceMode,
};
use osbx_compose::{Context, compile_files};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crate lives at <repo>/crates/osbx-compose")
        .to_path_buf()
}

fn repo_ctx(args: &[(&str, &str)]) -> Context {
    let dir = repo_root().to_string_lossy().into_owned();
    Context {
        project_dir: dir.clone(),
        file_dir: dir,
        args: args
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
        ..Default::default()
    }
}

#[test]
fn repo_compose_compiles_with_defaults() {
    let root = repo_root();
    let compose_path = root.join("osbx-compose.yml");
    assert!(
        compose_path.is_file(),
        "expected {} to exist",
        compose_path.display()
    );

    let project = compile_files(&[compose_path.as_path()], &repo_ctx(&[]))
        .expect("root osbx-compose.yml should compile cleanly");

    assert_eq!(project.name.as_deref(), Some("osbx"));

    // Managed persistent cache volumes.
    for vol in ["cargo-registry", "cargo-git", "sccache"] {
        assert_eq!(
            project.volumes.get(vol).map(|v| &v.driver),
            Some(&VolumeDriver::Managed),
            "expected managed volume {vol:?}"
        );
    }

    // Only `dev` is active by default so `osbx compose up` attaches cleanly.
    let active_default: Vec<&str> = project
        .active_sandboxes(&[])
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(active_default, vec!["dev"]);

    let dev = &project.sandboxes["dev"];
    assert_eq!(dev.agent, "shell");
    assert_eq!(dev.image.as_deref(), Some("ubuntu:24.04"));
    assert_eq!(dev.resources.cpus, Some(4));
    assert_eq!(dev.resources.memory_mib, Some(8 * 1024));
    assert_eq!(dev.resources.disks.root_mib, Some(40 * 1024));
    assert_eq!(
        dev.workspace.as_ref().map(|w| w.mode),
        Some(WorkspaceMode::Direct)
    );
    assert_eq!(dev.firewall.default, Some(FirewallDefault::Balanced));
    assert!(
        dev.mounts
            .iter()
            .filter(|m| m.kind == MountKind::Volume)
            .count()
            == 3
    );
    assert!(dev.capabilities.kvm.is_some_and(|c| c.enabled));

    // `claude` & `claude-kvm` reference an existing local kit.
    let claude = &project.sandboxes["claude"];
    assert_eq!(claude.agent, "claude");
    assert_eq!(claude.profiles, vec!["claude"]);
    assert_eq!(claude.kits.len(), 1);
    assert_eq!(claude.kits[0].kind, KitSourceKind::Local);
    let kit_yaml = root
        .join(&claude.kits[0].source)
        .join(format!("{}.yaml", claude.kits[0].handle));
    assert!(
        kit_yaml.is_file(),
        "referenced local kit descriptor missing: {}",
        kit_yaml.display()
    );

    let claude_kvm = &project.sandboxes["claude-kvm"];
    assert_eq!(claude_kvm.profiles, vec!["claude-kvm"]);
    assert!(claude_kvm.capabilities.kvm.is_some_and(|c| c.enabled));

    // `windows` profile uses a template and forwards RDP on loopback.
    let windows = &project.sandboxes["windows"];
    assert_eq!(windows.profiles, vec!["windows"]);
    assert_eq!(windows.template.as_deref(), Some("win11"));
    assert_eq!(windows.ports.len(), 1);
    assert_eq!(windows.ports[0].host_ip, "127.0.0.1");
    assert_eq!(windows.ports[0].host, 3389);
    assert_eq!(windows.ports[0].target, 3389);
    assert_eq!(windows.firewall.default, Some(FirewallDefault::Balanced));
}

#[test]
fn repo_compose_supports_arg_overrides_and_rejects_bad_args() {
    let compose_path = repo_root().join("osbx-compose.yml");

    let project = compile_files(
        &[compose_path.as_path()],
        &repo_ctx(&[
            ("workspace_mode", "clone"),
            ("windows_template", "win-server-2025-core"),
            ("rdp_port", "13389"),
        ]),
    )
    .expect("overridden args should compile");

    assert_eq!(
        project.sandboxes["dev"].workspace.as_ref().map(|w| w.mode),
        Some(WorkspaceMode::Clone)
    );
    assert_eq!(
        project.sandboxes["windows"].template.as_deref(),
        Some("win-server-2025-core")
    );
    assert_eq!(project.sandboxes["windows"].ports[0].host, 13389);

    let bad_mode = compile_files(
        &[compose_path.as_path()],
        &repo_ctx(&[("workspace_mode", "readonly")]),
    );
    assert!(bad_mode.is_err(), "invalid workspace_mode enum must fail");

    let bad_port = compile_files(&[compose_path.as_path()], &repo_ctx(&[("rdp_port", "abc")]));
    assert!(bad_port.is_err(), "non-numeric rdp_port must fail");
}
