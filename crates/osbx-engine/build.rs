//! Build script for `osbx-engine` (`osbxd`) stamping `OSBX_BUILD_VERSION`.

fn main() {
    println!("cargo::rerun-if-env-changed=OSBX_VERSION");

    let version = std::env::var("OSBX_VERSION")
        .ok()
        .map(|v| v.trim().trim_start_matches('v').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());

    println!("cargo::rustc-env=OSBX_BUILD_VERSION={version}");
}
