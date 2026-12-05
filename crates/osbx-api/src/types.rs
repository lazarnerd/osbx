//! Versioned v1 wire DTOs for the Engine API (`osbxd`) and Secrets API (`osbx-secretsd`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Structured API error returned on non-2xx HTTP responses or NDJSON error events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Machine-readable error code (`not_found`, `already_exists`, `invalid_input`, `unauthorized`,
    /// `permission_denied`, `conflict`, `timeout`, `internal`).
    pub code: String,
    /// Human-readable error message.
    pub message: String,
}

impl ApiError {
    /// Create a new API error.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Map an `io::Error` into an HTTP status code and [`ApiError`].
    pub fn from_io(err: &std::io::Error) -> (hyper::StatusCode, Self) {
        use hyper::StatusCode;
        use std::io::ErrorKind;
        let (status, code) = match err.kind() {
            ErrorKind::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            ErrorKind::AlreadyExists => (StatusCode::CONFLICT, "already_exists"),
            ErrorKind::InvalidInput | ErrorKind::InvalidData => {
                (StatusCode::BAD_REQUEST, "invalid_input")
            }
            ErrorKind::PermissionDenied => (StatusCode::FORBIDDEN, "permission_denied"),
            ErrorKind::TimedOut => (StatusCode::GATEWAY_TIMEOUT, "timeout"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        (status, Self::new(code, err.to_string()))
    }

    /// Convert back into an `io::Error` preserving `ErrorKind`.
    pub fn into_io(self) -> std::io::Error {
        use std::io::ErrorKind;
        let kind = match self.code.as_str() {
            "not_found" => ErrorKind::NotFound,
            "already_exists" | "conflict" => ErrorKind::AlreadyExists,
            "invalid_input" => ErrorKind::InvalidInput,
            "permission_denied" | "unauthorized" => ErrorKind::PermissionDenied,
            "timeout" => ErrorKind::TimedOut,
            _ => ErrorKind::Other,
        };
        std::io::Error::new(kind, self.message)
    }
}

/// NDJSON streaming event used for long-running operations (`create`, `start`, `pull`, `windows/*`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProgressEvent<T> {
    /// Human-readable progress/log line (printed to stderr by the CLI).
    Log {
        /// Line text.
        message: String,
    },
    /// Terminal success result.
    Result {
        /// Response payload.
        data: T,
    },
    /// Terminal failure.
    Error {
        /// Error code.
        code: String,
        /// Error message.
        message: String,
    },
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

/// `GET /v1/health` response for both `osbxd` and `osbx-secretsd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResp {
    /// Always `true` when ready.
    pub ok: bool,
    /// Service name (`osbxd` or `osbx-secretsd`).
    pub service: String,
    /// Daemon version string.
    pub version: String,
}

/// Generic `{ "ok": true }` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResp {
    /// Always `true`.
    pub ok: bool,
}

// ---------------------------------------------------------------------------
// Engine API DTOs
// ---------------------------------------------------------------------------

/// Guest OS of a sandbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuestOsDto {
    /// Linux microVM.
    #[default]
    Linux,
    /// Windows UEFI VM.
    Windows,
}

/// Workspace mount mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceModeDto {
    /// Direct shared directory.
    Direct,
    /// Private git clone with read-only source.
    Clone,
}

/// Workspace description in sandbox summaries and details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDto {
    /// Host path on the engine machine.
    pub host: String,
    /// Workspace mode.
    pub mode: WorkspaceModeDto,
    /// Windows file-sharing backend.
    #[serde(default)]
    pub backend: osbx_spec::ShareBackend,
}

/// Extra host directory / volume share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDto {
    /// Host path on the engine machine (or named volume directory).
    pub host_dir: String,
    /// Absolute path inside the guest.
    pub guest_path: String,
    /// Read-only mount flag.
    #[serde(default)]
    pub read_only: bool,
    /// Windows file-sharing backend.
    #[serde(default)]
    pub backend: osbx_spec::ShareBackend,
}

/// Launch configuration extracted from the image/template.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchDto {
    /// Entrypoint + Cmd.
    pub argv: Vec<String>,
    /// Image environment (`K=V`).
    pub env: Vec<String>,
    /// User to run as (empty = root).
    pub user: String,
    /// Working directory.
    pub workdir: String,
}

/// Published host -> guest TCP port mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPort {
    /// Bound `ip:port` on the engine host.
    pub host: String,
    /// Target TCP port inside the guest.
    pub guest: u16,
}

/// One row returned by `GET /v1/sandboxes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSummary {
    /// Sandbox name.
    pub name: String,
    /// Guest OS.
    pub guest_os: GuestOsDto,
    /// Agent name or image reference.
    pub agent: String,
    /// Resolved image reference.
    pub image: String,
    /// `running` or `stopped`.
    pub status: String,
    /// Workspace binding, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceDto>,
    /// Compiled spec fingerprint, if created via compose/env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_hash: Option<String>,
    /// Creation timestamp (Unix seconds).
    pub created: u64,
}

/// Detailed sandbox info returned by `GET /v1/sandboxes/{name}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxDetail {
    /// Sandbox name.
    pub name: String,
    /// Guest OS.
    pub guest_os: GuestOsDto,
    /// Agent name or image reference.
    pub agent: String,
    /// Resolved image reference.
    pub image: String,
    /// `running` or `stopped`.
    pub status: String,
    /// Workspace binding, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceDto>,
    /// Explicit guest working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Default working directory to use for `exec` / `run` on this sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<String>,
    /// Guest RAM in MiB.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
    /// Root disk size in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_size_mib: Option<u64>,
    /// Launch config.
    pub launch: LaunchDto,
    /// Whether the sandbox uses the `sbx@1` platform launch wrapper (`BASH_ENV`).
    #[serde(default)]
    pub sbx_platform: bool,
    /// Optional interactive argv tail from a workload kit (appended when stdin is a TTY).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_tail: Option<Vec<String>>,
    /// Compiled spec fingerprint, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_hash: Option<String>,
    /// Published ports (when running).
    #[serde(default)]
    pub ports: Vec<PublishedPort>,
    /// Creation timestamp (Unix seconds).
    pub created: u64,
}

/// Request body for `POST /v1/sandboxes`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateSandboxReq {
    /// Agent name or image reference.
    pub agent: String,
    /// Explicit image override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Explicit sandbox name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Workspace path on the engine host (None when `no_workspace` is true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Do not mount a workspace.
    #[serde(default)]
    pub no_workspace: bool,
    /// Clone mode.
    #[serde(default)]
    pub clone: bool,
    /// Extra environment `KEY=VALUE`.
    #[serde(default)]
    pub env: Vec<String>,
    /// Guest RAM in MiB.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
    /// Kit sources (OCI refs or engine-local paths).
    #[serde(default)]
    pub kits: Vec<String>,
    /// Kit args (`KIT.NAME=VALUE` or `NAME=VALUE`).
    #[serde(default)]
    pub kit_args: Vec<String>,
    /// Grant `kvm@1`.
    #[serde(default)]
    pub kvm: bool,
    /// Enable Docker Engine inside sandbox.
    #[serde(default)]
    pub docker: bool,
    /// Saved template name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Root disk size in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_size_mib: Option<u64>,
    /// Explicit guest OS override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_os: Option<GuestOsDto>,
    /// Kit host-mount overrides (guest path -> engine host path).
    #[serde(default)]
    pub mounts: BTreeMap<String, String>,
    /// Explicit guest working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Extra host/volume shares.
    #[serde(default)]
    pub extra_shares: Vec<ShareDto>,
    /// Named engine-managed volumes (`(volume_name, guest_path, read_only, backend)`).
    #[serde(default)]
    pub named_volumes: Vec<NamedVolumeMountDto>,
    /// Optional per-sandbox egress firewall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<osbx_spec::FirewallSpec>,
    /// Attach emulated vTPM 2.0 (Windows UEFI guests).
    #[serde(default)]
    pub vtpm: bool,
    /// Windows file-sharing backend for primary workspace.
    #[serde(default)]
    pub share_backend: osbx_spec::ShareBackend,
    /// Optional explicit credential allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_secrets: Option<Vec<String>>,
    /// Deterministic spec fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_hash: Option<String>,
    /// Optional pull policy enforced by the engine prior to creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_policy: Option<osbx_spec::PullPolicy>,
}

/// Engine-managed named volume mount (resolved under the engine's `$OSBX_HOME/volumes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedVolumeMountDto {
    /// Scoped volume identifier (e.g. `<project>_<vol>`).
    pub volume_key: String,
    /// Absolute path inside the guest.
    pub guest_path: String,
    /// Read-only mount flag.
    #[serde(default)]
    pub read_only: bool,
    /// Windows file-sharing backend.
    #[serde(default)]
    pub backend: osbx_spec::ShareBackend,
}

/// Response for `POST /v1/sandboxes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSandboxResp {
    /// Resolved sandbox name.
    pub name: String,
}

/// Request body for `PATCH /v1/sandboxes/{name}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateSandboxReq {
    /// Updated guest RAM in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_mib: Option<usize>,
    /// Updated vCPU count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u8>,
    /// Updated root disk size in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_size_mib: Option<u64>,
    /// Updated firewall spec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<osbx_spec::FirewallSpec>,
    /// Updated allowed secrets list (`Some(None)` clears it, `None` leaves unchanged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_secrets: Option<Option<Vec<String>>>,
    /// Updated spec hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_hash: Option<String>,
}

/// Response for `PATCH /v1/sandboxes/{name}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSandboxResp {
    /// Whether runtime settings (memory, cpus, disk, firewall, credentials) changed.
    pub runtime_changed: bool,
    /// Whether the sandbox is currently running (restart required for runtime changes).
    pub running: bool,
    /// Current effective memory in MiB.
    pub mem_mib: usize,
    /// Current effective vCPUs.
    pub cpus: u8,
    /// Current effective root disk size in MiB.
    pub root_size_mib: Option<u64>,
}

/// Request body for `POST /v1/sandboxes/{name}/ports`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishPortReq {
    /// Bind address on the engine host (`ip:port`).
    pub host: String,
    /// Target TCP port inside the guest.
    pub guest: u16,
}

/// Response for `GET /v1/sandboxes/{name}/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsResp {
    /// Guest console log text.
    pub console: String,
}

/// Request body for `POST /v1/templates`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveTemplateReq {
    /// Source stopped sandbox name.
    pub sandbox: String,
    /// Destination template name.
    pub template: String,
}

/// Template metadata item returned by `GET /v1/templates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInfo {
    /// Template name.
    pub name: String,
    /// Source sandbox or build origin.
    pub from: String,
    /// Image reference.
    pub image: String,
    /// Guest OS (`linux` or `windows`).
    #[serde(default)]
    pub guest_os: GuestOsDto,
    /// Whether the template was imported from an external disk.
    #[serde(default)]
    pub imported: bool,
    /// Whether the template is a derived kit-layered template.
    #[serde(default)]
    pub derived: bool,
    /// Parent template name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// One image to pull in `POST /v1/images/pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullImageItem {
    /// OCI image reference.
    pub image: String,
    /// Whether to pull the `windows/amd64` variant.
    #[serde(default)]
    pub windows: bool,
}

/// Request body for `POST /v1/images/pull`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullImagesReq {
    /// Images to pull.
    pub images: Vec<PullImageItem>,
    /// Continue pulling remaining images if one fails.
    #[serde(default)]
    pub ignore_failures: bool,
}

/// Per-image pull result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullImageResult {
    /// Image reference.
    pub image: String,
    /// Previous short ID if already cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_id: Option<String>,
    /// New short ID after pulling (None if failed with `ignore_failures`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_id: Option<String>,
    /// Error message when `ignore_failures` is true and this image failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response for `POST /v1/images/pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullImagesResp {
    /// Outcome per requested image.
    pub results: Vec<PullImageResult>,
}

// ---------------------------------------------------------------------------
// Policy API DTOs
// ---------------------------------------------------------------------------

/// One persisted policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRuleDto {
    /// `allow` or `deny`.
    pub action: String,
    /// Destination pattern.
    pub dest: String,
    /// Optional sandbox scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
}

/// Stored network policy returned by `GET /v1/policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPolicyDto {
    /// `allow-all` | `balanced` | `deny-all`.
    pub preset: String,
    /// Rules.
    #[serde(default)]
    pub rules: Vec<StoredRuleDto>,
}

/// Request body for `PUT /v1/policy/preset`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetPolicyPresetReq {
    /// Preset name.
    pub preset: String,
}

/// Request body for `POST /v1/policy/rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddPolicyRulesReq {
    /// `allow` or `deny`.
    pub action: String,
    /// Destination patterns (comma-separated or individual).
    pub dests: Vec<String>,
    /// Optional sandbox scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
}

/// Request body for `DELETE /v1/policy/rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemovePolicyRuleReq {
    /// Destination pattern as stored.
    pub dest: String,
    /// Optional sandbox scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
}

/// One pending destination awaiting user approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDestDto {
    /// `host:port`.
    pub dest: String,
    /// Number of refused attempts.
    pub attempts: u64,
}

/// Request body for `POST /v1/sandboxes/{name}/policy/approve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovePolicyReq {
    /// Destinations to allow.
    pub dests: Vec<String>,
    /// Allow globally for all sandboxes instead of only this sandbox.
    #[serde(default)]
    pub all_sandboxes: bool,
}

// ---------------------------------------------------------------------------
// VMM Probe & Windows Template DTOs
// ---------------------------------------------------------------------------

/// Response for `GET /v1/vmm/probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmProbeResp {
    /// Whether the probe satisfied the requested requirements.
    pub ok: bool,
    /// Human-readable probe report text.
    pub report: String,
}

/// One downloadable Windows ISO / driver source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsSourceInfo {
    /// Source ID (e.g. `win11`, `virtio-win`).
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Evaluation period in days, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_days: Option<u32>,
    /// Terms URL, if license acceptance is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<String>,
}

/// Request body for `POST /v1/windows/fetch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsFetchReq {
    /// Source name.
    pub source: String,
    /// License terms accepted.
    #[serde(default)]
    pub accept_eula: bool,
}

/// Response for `POST /v1/windows/fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsFetchResp {
    /// Cached path on the engine host.
    pub path: String,
}

/// Windows installer source for `POST /v1/windows/build-base`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WindowsInstallerDto {
    /// File path on the engine host.
    File {
        /// ISO path.
        path: String,
    },
    /// HTTPS URL to download on the engine host.
    Url {
        /// ISO URL.
        url: String,
        /// Optional expected SHA-256 hex.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    /// Built-in source name.
    Source {
        /// Source ID.
        id: String,
        /// EULA accepted.
        #[serde(default)]
        accept_eula: bool,
    },
}

/// Request body for `POST /v1/windows/build-base`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsBuildBaseReq {
    /// Installer ISO source.
    pub installer: WindowsInstallerDto,
    /// Optional virtio-win.iso path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_win: Option<String>,
    /// Overwrite existing template.
    #[serde(default)]
    pub force: bool,
    /// Output template name.
    pub name: String,
    /// Profile (`core`, `desktop`, `win11`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// WIM image index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_index: Option<u32>,
    /// Virtual disk size in GiB.
    pub disk_gib: u64,
    /// Guest RAM in MiB.
    pub mem_mib: usize,
    /// Guest vCPUs.
    pub cpus: u8,
    /// Optional OVMF_CODE_4M.fd path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_code: Option<String>,
    /// Optional OVMF_VARS_4M.fd path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_vars: Option<String>,
    /// Optional osbx-agent.exe path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_exe: Option<String>,
    /// Optional WinFsp MSI path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winfsp_msi: Option<String>,
    /// Optional Dokany MSI path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dokany_msi: Option<String>,
    /// Attach vTPM 2.0.
    #[serde(default)]
    pub vtpm: bool,
    /// Optional product key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_key: Option<String>,
    /// Maximum minutes to wait.
    pub timeout_mins: u64,
}

/// Request body for `POST /v1/windows/import`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsImportReq {
    /// Disk path on the engine host.
    pub disk: String,
    /// Output template name.
    pub name: String,
    /// Optional virtio-win.iso path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_win: Option<String>,
    /// Optional osbx-agent.exe path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_exe: Option<String>,
    /// Optional WinFsp MSI path on engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winfsp_msi: Option<String>,
    /// Attach vTPM.
    #[serde(default)]
    pub vtpm: bool,
    /// Guest RAM in MiB.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
    /// Minutes to wait per boot.
    pub timeout_mins: u64,
    /// Keep disk on AHCI instead of switching to virtio-blk.
    #[serde(default)]
    pub ahci: bool,
    /// Overwrite existing template.
    #[serde(default)]
    pub force: bool,
}

/// Request body for `POST /v1/windows/build`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsBuildReq {
    /// Dockerfile path on the engine host.
    pub dockerfile: String,
    /// Build context directory on the engine host.
    pub context: String,
    /// Output template name.
    pub name: String,
    /// Build args (`KEY -> VALUE`).
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
    /// Base template override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Extra allowed destinations.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Ignore build cache.
    #[serde(default)]
    pub no_cache: bool,
    /// Guest RAM in MiB.
    pub mem_mib: usize,
    /// vCPUs.
    pub cpus: u8,
}

// ---------------------------------------------------------------------------
// Secrets API DTOs (`osbx-secretsd`)
// ---------------------------------------------------------------------------

/// Serializable secret scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "sandbox", rename_all = "lowercase")]
pub enum SecretScopeDto {
    /// Applies to all sandboxes.
    Global,
    /// Applies only to one sandbox.
    Sandbox(String),
}

impl From<osbx_secrets::Scope> for SecretScopeDto {
    fn from(s: osbx_secrets::Scope) -> Self {
        match s {
            osbx_secrets::Scope::Global => Self::Global,
            osbx_secrets::Scope::Sandbox(name) => Self::Sandbox(name),
        }
    }
}

impl From<SecretScopeDto> for osbx_secrets::Scope {
    fn from(s: SecretScopeDto) -> Self {
        match s {
            SecretScopeDto::Global => Self::Global,
            SecretScopeDto::Sandbox(name) => Self::Sandbox(name),
        }
    }
}

/// Metadata entry returned by `GET /v1/secrets` (never contains secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    /// Secret scope.
    pub scope: SecretScopeDto,
    /// Service name (e.g. `anthropic`, `anthropic:work`, `oauth/anthropic`).
    pub service: String,
}

/// Request body for `PUT /v1/secrets`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetSecretReq {
    /// Scope.
    pub scope: SecretScopeDto,
    /// Service name.
    pub service: String,
    /// Stored entry (`source` + `refresh`).
    pub entry: osbx_secrets::Stored,
}

/// Request body for `DELETE /v1/secrets`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveSecretReq {
    /// Scope.
    pub scope: SecretScopeDto,
    /// Service name.
    pub service: String,
}

/// Response for `DELETE /v1/secrets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveSecretResp {
    /// Whether an entry existed and was removed.
    pub removed: bool,
}

/// Request body for `POST /v1/secrets/probe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeSecretsReq {
    /// Sandbox name.
    pub sandbox: String,
    /// Candidate service keys (e.g. `anthropic`, `anthropic:work`).
    pub keys: Vec<String>,
}

/// Response for `POST /v1/secrets/probe` (presence only; never returns values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSecretsResp {
    /// Keys that resolve to a non-empty secret for `sandbox`.
    pub present: Vec<String>,
}

/// Request body for `POST /v1/secrets/resolve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveSecretReq {
    /// Sandbox name.
    pub sandbox: String,
    /// Service key.
    pub service: String,
}

/// Response for `POST /v1/secrets/resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveSecretResp {
    /// Resolved secret value, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Serializable OAuth token bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokensDto {
    /// Access token.
    pub access_token: String,
    /// Optional refresh token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Expiry timestamp (Unix milliseconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// Granted scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Request body for `POST /v1/secrets/oauth/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthGetReq {
    /// Service name.
    pub service: String,
    /// Optional account label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// Response for `POST /v1/secrets/oauth/get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthGetResp {
    /// Stored OAuth tokens, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<OAuthTokensDto>,
}

/// Request body for `POST /v1/secrets/oauth/save`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthSaveReq {
    /// Service name.
    pub service: String,
    /// Optional account label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// OAuth tokens to store.
    pub tokens: OAuthTokensDto,
}

/// One approved credential binding entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingEntryDto {
    /// Service name.
    pub service: String,
    /// `api-key` or `oauth`.
    pub mechanism: String,
    /// Approved destination domains.
    pub domains: Vec<String>,
}

/// Response for `GET /v1/bindings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingsResp {
    /// Whether `credentials.yaml` exists and enforces binding checks.
    pub active: bool,
    /// Raw YAML document when active (so consumers can reconstruct [`osbx_secrets::Bindings`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
    /// Human-readable flattened entries.
    #[serde(default)]
    pub entries: Vec<BindingEntryDto>,
}

/// Request body for `POST /v1/bindings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindReq {
    /// Service name.
    pub service: String,
    /// Mechanism (`api-key` | `oauth`).
    pub mechanism: String,
    /// Allowed domain patterns (empty defaults to built-in domains for built-in API-key services).
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Request body for `DELETE /v1/bindings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnbindReq {
    /// Service name.
    pub service: String,
    /// Optional mechanism (`api-key` | `oauth`); None removes all mechanisms for `service`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
}
