//! Build script for `osbx-cli`.
//!
//! Resolves the embedded CLI version (`OSBX_BUILD_VERSION`) from the optional
//! `OSBX_VERSION` environment variable (stripping any leading `v` tag prefix)
//! and falls back to `CARGO_PKG_VERSION`. This lets release pipelines stamp
//! the release tag version directly into the binary without a version-bump PR.

fn main() {
    println!("cargo::rerun-if-env-changed=OSBX_VERSION");

    let version = std::env::var("OSBX_VERSION")
        .ok()
        .map(|v| v.trim().trim_start_matches('v').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());

    println!("cargo::rustc-env=OSBX_BUILD_VERSION={version}");
}
