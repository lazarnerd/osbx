---
name: osbx-release
description: >-
  Use this skill when the user asks to release a new version of osbx or publish
  a GitHub Release with Flatpak and Debian packages.
---

# Releasing `osbx`

Follow this procedure when releasing a new version of `osbx`. No separate
version-bump PR is required: the release workflow derives the version from the
GitHub Release tag (`vX.Y.Z` -> `X.Y.Z`) and stamps it into `osbx --version`,
the `.deb` package, and the Flatpak bundle at build time.

## Steps

1. **Ensure all changes are merged on `main` and verified**
   - Make sure any pending feature/fix PR has passed CI (`ubuntu-24.04`,
     `ubuntu-24.04-arm`, `windows-2022`, `macos-15`) and been merged on GitHub.
   - Before cutting a release for new behavior, run the local verification gates:
     ```bash
     cargo fmt --all -- --check
     cargo clippy --workspace --all-targets -- -D warnings
     cargo clippy -p osbx-vmm -p osbx-sandbox -p osbx-agent -p osbx-cli --target x86_64-pc-windows-gnu --all-targets -- -D warnings
     cargo test --workspace --no-fail-fast
     ```

2. **Create and publish the GitHub Release**
   - Either use GitHub's **Releases -> Draft a new release** UI (choose a new
     tag `vX.Y.Z` targeting `main` and publish), or run:
     ```bash
     gh release create vX.Y.Z --target main --generate-notes
     ```
     (Pass `--prerelease` for prereleases: assets are still attached to the
     GitHub Release while GitHub Pages deployment of the `stable` Flatpak repo
     is skipped.)
   - Publishing the release triggers `.github/workflows/release.yml`, which:
     1. Compiles `osbx` (with `OSBX_VERSION=X.Y.Z`) and guest assets once in the
        `build` job.
     2. Runs `deb` and `flatpak` packaging jobs independently in parallel, each
        attaching its own assets (`osbx_X.Y.Z_amd64.deb`, and
        `osbx-X.Y.Z-x86_64.flatpak` + `osbx.flatpakrepo`) to the GitHub Release.
     3. Deploys the Flatpak OSTree repository to GitHub Pages (`deploy-pages`,
        for non-prereleases).

3. **Watch the release workflow and verify attached assets**
   ```bash
   RUN_ID=$(gh run list --workflow release.yml --limit 5 --json databaseId,headBranch,event -q '.[] | select(.headBranch=="vX.Y.Z") | .databaseId' | head -n 1)
   gh run watch "$RUN_ID" --exit-status
   gh release view vX.Y.Z --json url,assets -q '{url: .url, assets: [.assets[].name]}'
   ```
   - If either `deb` or `flatpak` fails independently, re-run only the failed
     job (`gh run rerun "$RUN_ID" --failed`) or dispatch `release.yml` with
     `-f tag=vX.Y.Z`.
