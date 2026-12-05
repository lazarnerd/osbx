//! `osbx` command-line interface: pure thin client for local and remote `osbxd` engines and
//! `osbx-secretsd` services, plus offline tools for policies, kits, `sbxenv.yaml`, and
//! `osbx-compose.yml`.

mod client;
mod compose;
mod context;
mod lifecycle;
mod sys;

use clap::{Args, Parser, Subcommand};
use osbx_api::types::{
    GuestOsDto, WindowsBuildBaseReq, WindowsBuildReq, WindowsImportReq, WindowsInstallerDto,
};
use osbx_policy::{
    Action, Decision, Destination, Origin, PolicySet, Preset, Request, Rule, balanced_baseline,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "osbx",
    version = env!("OSBX_BUILD_VERSION"),
    about = "Open sandbox runtime for coding agents"
)]
struct Cli {
    #[command(flatten)]
    conn: context::ConnectionArgs,
    #[command(subcommand)]
    command: Cmd,
}

/// Flags shared by `create` and `run`.
#[derive(Args, Clone, Debug)]
struct CreateArgs {
    /// Sandbox name (default: <agent>-<workspace dir>)
    #[arg(long)]
    name: Option<String>,
    /// Image to build the root filesystem from (default: the agent's image; shell = ubuntu:24.04)
    #[arg(long)]
    image: Option<String>,
    /// Workspace directory (default: current directory locally; omitted on remote engines)
    #[arg(long, short = 'w')]
    workspace: Option<PathBuf>,
    /// Do not mount any workspace
    #[arg(long, conflicts_with_all = ["workspace", "clone"])]
    no_workspace: bool,
    /// Mount the repository read-only and let the agent work on a private clone
    #[arg(long)]
    clone: bool,
    /// Environment variable for every command, KEY=VALUE (repeatable)
    #[arg(long = "env", short = 'e')]
    env: Vec<String>,
    /// Guest RAM in MiB
    #[arg(long, default_value_t = 2048)]
    mem: usize,
    /// Number of vCPUs (1-32)
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=32))]
    cpus: u8,
    /// Kit to compose: a local directory or an image reference (repeatable)
    #[arg(long = "kit")]
    kits: Vec<String>,
    /// Argument for a kit: `KIT.NAME=VALUE` or `NAME=VALUE` (repeatable)
    #[arg(long = "kit-arg")]
    kit_args: Vec<String>,
    /// Give the sandbox usable /dev/kvm and /dev/vhost-vsock (a kvm@1 grant; needs nested virtualization)
    #[arg(long)]
    kvm: bool,
    /// Run Docker Engine inside the sandbox (started at boot when the image has dockerd)
    #[arg(long)]
    docker: bool,
    /// Start from a template saved with `osbx save`
    #[arg(long, conflicts_with = "image")]
    template: Option<String>,
    /// Root disk size, e.g. 40g or 20480m (default: image size + headroom, at least 2 GiB)
    #[arg(long, value_parser = parse_size)]
    disk: Option<u64>,
    /// Guest OS (`linux` or `windows`; inferred automatically from Windows templates)
    #[arg(long, value_parser = ["linux", "windows"])]
    os: Option<String>,
    /// Attach an emulated CRB vTPM 2.0 device (0xFED40000, Windows UEFI guests)
    #[arg(long)]
    vtpm: bool,
    /// Windows file-sharing backend for the workspace (auto|sync|projfs|dokany|winfsp|virtiofs-native)
    #[arg(long, default_value = "auto", value_parser = ["auto", "sync", "projfs", "dokany", "winfsp", "virtiofs-native"])]
    share_backend: String,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage saved remote/local engine and secrets contexts
    Context {
        #[command(subcommand)]
        command: ContextCmd,
    },
    /// Create a sandbox (does not start it)
    Create {
        #[command(flatten)]
        args: CreateArgs,
        /// Agent (shell, claude, ...) or image reference
        #[arg(default_value = "shell")]
        agent: String,
    },
    /// Create (if needed), start (if needed) and attach to a sandbox's agent
    Run {
        #[command(flatten)]
        args: CreateArgs,
        /// Agent (shell, claude, ...) or image reference
        #[arg(default_value = "shell")]
        agent: String,
        /// Command to run instead of the agent's default
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Start a stopped sandbox
    Start {
        /// Sandbox name
        name: String,
    },
    /// Stop a running sandbox (its disk is kept)
    Stop {
        /// Sandbox name
        name: String,
    },
    /// Remove a sandbox and its disk (the host workspace is not touched)
    Rm {
        /// Stop it first if it is running
        #[arg(long, short = 'f')]
        force: bool,
        /// Sandbox names
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// List sandboxes
    Ls,
    /// Run a command in a running sandbox
    Exec {
        /// Keep stdin open and forward it
        #[arg(short = 'i', long)]
        interactive: bool,
        /// Allocate a terminal
        #[arg(short = 't', long)]
        tty: bool,
        /// Run as this user
        #[arg(short = 'u', long)]
        user: Option<String>,
        /// Working directory
        #[arg(short = 'w', long)]
        workdir: Option<String>,
        /// Environment variable, KEY=VALUE (repeatable)
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        /// Launch in the interactive desktop session (winsta0\default, Windows guests only)
        #[arg(long)]
        gui: bool,
        /// Sandbox name
        name: String,
        /// Command and arguments
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Copy files between the host and a sandbox (one side is NAME:/absolute/path)
    Cp {
        /// Source
        src: String,
        /// Destination
        dst: String,
    },
    /// List or publish ports of a running sandbox
    Ports {
        /// Sandbox name
        name: String,
        /// Publish `[IP:]HOST:GUEST` or `GUEST` (host port chosen)
        #[arg(long)]
        publish: Option<String>,
    },
    /// Save a stopped sandbox's root disk as a template (`create --template`)
    Save {
        /// Sandbox name
        name: String,
        /// Template name
        template: String,
    },
    /// List saved templates
    Templates,
    /// Show a sandbox's guest console
    Logs {
        /// Sandbox name
        name: String,
    },
    /// Manage stored credentials (injected by the proxy, never placed in the sandbox)
    Secret {
        #[command(subcommand)]
        command: SecretCmd,
    },
    /// Network policy tools
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Kit v3 tools
    Kit {
        #[command(subcommand)]
        command: KitCmd,
    },
    /// sbxenv.yaml tools
    Env {
        #[command(subcommand)]
        command: EnvCmd,
    },
    /// osbx-compose.yml tools (Docker Compose-style sandbox environments)
    Compose {
        #[command(flatten)]
        opts: ComposeGlobalArgs,
        #[command(subcommand)]
        command: ComposeCmd,
    },
    /// Hypervisor tools (runs on the target engine)
    Vmm {
        #[command(subcommand)]
        command: VmmCmd,
    },
    /// Windows-guest template and provisioning tools
    Windows {
        #[command(subcommand)]
        command: WindowsCmd,
    },
}

#[derive(Subcommand)]
enum ContextCmd {
    /// List saved contexts
    Ls,
    /// Save a named remote context (stored with mode 0600); pass --host, --token/--token-stdin,
    /// --tls-ca, --secrets-host, --secrets-token, --secrets-tls-ca
    Create {
        /// Context name (cannot be "local")
        name: String,
        /// Read the engine bearer token from stdin
        #[arg(long)]
        token_stdin: bool,
    },
    /// Switch the active context (`local` resets to the local engine)
    Use {
        /// Context name
        name: String,
    },
    /// Remove a saved context
    Rm {
        /// Context name
        name: String,
    },
    /// Show details of a context (tokens redacted)
    Show {
        /// Context name (defaults to current context)
        name: Option<String>,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum WindowsCmd {
    /// List the Windows installer ISOs and drivers osbx can download
    Sources,
    /// Download an ISO into the engine's cache and print its path
    Fetch {
        /// Source name, e.g. win11 or virtio-win
        source: String,
        /// Accept Microsoft's license terms without asking
        #[arg(long)]
        accept_eula: bool,
    },
    /// Build a reusable Windows base template unattended from an ISO on the target engine
    #[command(group(clap::ArgGroup::new("installer").required(true).args(["iso", "iso_url", "source"])))]
    BuildBase {
        /// Windows installation ISO path on the engine host
        #[arg(long)]
        iso: Option<PathBuf>,
        /// Download the installation ISO from this https URL
        #[arg(long)]
        iso_url: Option<String>,
        /// Expected SHA-256 of the --iso-url file
        #[arg(long, requires = "iso_url", conflicts_with_all = ["iso", "source"])]
        iso_sha256: Option<String>,
        /// Download an official installation ISO (see `osbx windows sources`)
        #[arg(long)]
        source: Option<String>,
        /// Accept Microsoft's license terms for --source without asking
        #[arg(long)]
        accept_eula: bool,
        /// Red Hat signed virtio-win.iso (auto-detected or downloaded if omitted)
        #[arg(long)]
        virtio_win: Option<PathBuf>,
        /// Replace an existing template of this name
        #[arg(long)]
        force: bool,
        /// Template name saved under $OSBX_HOME/templates/<name>
        #[arg(long)]
        name: String,
        /// Edition profile: core, desktop, or win11
        #[arg(long, value_parser = ["core", "desktop", "win11"])]
        profile: Option<String>,
        /// Image index inside install.wim
        #[arg(long)]
        image_index: Option<u32>,
        /// Virtual QCOW2 disk size in GiB
        #[arg(long, default_value_t = 40)]
        disk_gib: u64,
        /// Guest RAM in MiB during install
        #[arg(long, default_value_t = 4096)]
        mem: usize,
        /// vCPUs during install (1-32)
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
        cpus: u8,
        /// Path to OVMF_CODE_4M.fd on the engine host
        #[arg(long)]
        firmware_code: Option<PathBuf>,
        /// Path to OVMF_VARS_4M.fd on the engine host
        #[arg(long)]
        firmware_vars: Option<PathBuf>,
        /// Path to osbx-agent.exe on the engine host
        #[arg(long)]
        agent_exe: Option<PathBuf>,
        /// Path to WinFsp MSI installer on the engine host
        #[arg(long)]
        winfsp: Option<PathBuf>,
        /// Path to Dokany 2 MSI installer on the engine host
        #[arg(long)]
        dokany: Option<PathBuf>,
        /// Attach an emulated CRB vTPM 2.0 device during installation (Windows 11)
        #[arg(long)]
        vtpm: bool,
        /// Windows product key
        #[arg(long)]
        product_key: Option<String>,
        /// Maximum minutes to wait for unattended setup
        #[arg(long, default_value_t = 45)]
        timeout_mins: u64,
    },
    /// Turn a Windows VM disk on the engine host into a template
    Import {
        /// Disk path on the engine host (raw, QCOW2 v3, or fixed VHD)
        disk: PathBuf,
        /// Template name
        #[arg(long)]
        name: String,
        /// virtio-win.iso path on the engine host
        #[arg(long)]
        virtio_win: Option<PathBuf>,
        /// osbx-agent.exe path on the engine host
        #[arg(long)]
        agent_exe: Option<PathBuf>,
        /// WinFsp MSI path on the engine host
        #[arg(long)]
        winfsp: Option<PathBuf>,
        /// Attach a vTPM
        #[arg(long)]
        vtpm: bool,
        /// Guest RAM in MiB
        #[arg(long, default_value_t = 4096)]
        mem: usize,
        /// vCPUs (1-32)
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
        cpus: u8,
        /// Minutes to wait for each boot
        #[arg(long, default_value_t = 20)]
        timeout_mins: u64,
        /// Keep the disk on emulated SATA (AHCI)
        #[arg(long)]
        ahci: bool,
        /// Replace an existing template of this name
        #[arg(long)]
        force: bool,
    },
    /// Build a Windows template from a Dockerfile on the engine host
    Build {
        /// Build context directory
        #[arg(default_value = ".")]
        context: PathBuf,
        /// Dockerfile (default: <context>/Dockerfile)
        #[arg(short = 'f', long = "file")]
        file: Option<PathBuf>,
        /// Output template name
        #[arg(short = 't', long = "tag")]
        name: String,
        /// Build argument (KEY=VALUE, repeatable)
        #[arg(long = "build-arg")]
        build_arg: Vec<String>,
        /// Base template replacing the final stage's FROM
        #[arg(long = "from")]
        base: Option<String>,
        /// Destination the build VM may reach in addition to your policy (repeatable)
        #[arg(long)]
        allow: Vec<String>,
        /// Ignore cached steps
        #[arg(long)]
        no_cache: bool,
        /// Guest RAM in MiB
        #[arg(long, default_value_t = 4096)]
        mem: usize,
        /// vCPUs (1-32)
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
        cpus: u8,
    },
}

#[derive(Subcommand)]
enum VmmCmd {
    /// Check whether the target engine host can grant the `kvm@1` capability (exit 0 = yes)
    Probe {
        /// Additionally boot a tiny guest and check it runs
        #[arg(long)]
        run_guest: bool,
        /// Exit non-zero unless a sandbox could also run its own KVM
        #[arg(long)]
        require_nested: bool,
    },
}

#[derive(Subcommand)]
enum KitCmd {
    /// Decode (strictly) and validate Kit v3 descriptors. Exit status 1 if any has problems.
    Validate {
        /// Descriptor files
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
enum EnvCmd {
    /// Create/start the environment's sandbox and attach to its agent
    Run {
        /// Environment file
        #[arg(default_value = "sbxenv.yaml")]
        file: PathBuf,
        /// Value for a declared env arg, `name=value` (repeatable)
        #[arg(long = "env-arg")]
        env_args: Vec<String>,
        /// Start without attaching
        #[arg(long, short = 'd')]
        detach: bool,
        /// Auto-approve the plan when creating or updating a sandbox
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Parse and validate an sbxenv.yaml
    Check {
        /// Project file
        #[arg(default_value = "sbxenv.yaml")]
        file: PathBuf,
        /// Value for a declared env arg, `name=value` (repeatable)
        #[arg(long = "env-arg")]
        env_args: Vec<String>,
        /// Do not merge ~/.sbxenv.yaml
        #[arg(long)]
        no_user_base: bool,
    },
    /// Render the compiled canonical internal spec IR for an sbxenv.yaml
    Config {
        /// Project file
        #[arg(default_value = "sbxenv.yaml")]
        file: PathBuf,
        /// Value for a declared env arg, `name=value` (repeatable)
        #[arg(long = "env-arg")]
        env_args: Vec<String>,
        /// Do not merge ~/.sbxenv.yaml
        #[arg(long)]
        no_user_base: bool,
        /// Output JSON instead of YAML
        #[arg(long)]
        json: bool,
    },
}

/// Flags shared by all `osbx compose` subcommands.
#[derive(Args, Clone, Debug)]
struct ComposeGlobalArgs {
    /// Compose file(s) to load in order (default: osbx-compose.yml or osbx-compose.yaml)
    #[arg(short = 'f', long = "file")]
    files: Vec<PathBuf>,
    /// Enable optional profile(s) (repeatable)
    #[arg(long = "profile")]
    profiles: Vec<String>,
    /// Value for a declared arg, `name=value` (repeatable)
    #[arg(long = "arg")]
    args: Vec<String>,
    /// Do not merge ~/.osbx-compose.yml
    #[arg(long)]
    no_user_base: bool,
}

#[derive(Subcommand)]
enum ComposeCmd {
    /// Create and start sandboxes (attaches when a single sandbox is selected unless -d)
    Up {
        /// Start without attaching
        #[arg(long, short = 'd')]
        detach: bool,
        /// Auto-approve the plan when creating or updating sandboxes
        #[arg(long, short = 'y')]
        yes: bool,
        /// Specific sandbox key(s) to start (default: all active)
        sandboxes: Vec<String>,
    },
    /// Create/start one sandbox and attach (or run an alternate command)
    Run {
        /// Auto-approve the plan when creating or updating the sandbox
        #[arg(long, short = 'y')]
        yes: bool,
        /// Sandbox key (optional if only one active sandbox exists)
        sandbox: Option<String>,
        /// Command to run instead of the sandbox's default
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Pull the latest OCI images and kits referenced by selected sandboxes on the target engine
    Pull {
        /// Continue pulling remaining images if one fails
        #[arg(long)]
        ignore_pull_failures: bool,
        /// Specific sandbox key(s) (default: all active)
        sandboxes: Vec<String>,
    },
    /// Stop (and with --rm, remove) sandboxes defined in the compose file
    Down {
        /// Remove the sandboxes and their disks (runs pre_remove host hooks first)
        #[arg(long)]
        rm: bool,
        /// Specific sandbox key(s) (default: all active)
        sandboxes: Vec<String>,
    },
    /// Show status of sandboxes defined in the compose file
    Ps,
    /// Print a dry-run summary of sandboxes, mounts, capabilities, firewall, and hooks
    Plan,
    /// Parse and validate osbx-compose.yml offline
    Check,
    /// Render the compiled canonical internal spec IR (YAML or --json)
    Config {
        /// Output JSON instead of YAML
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SecretCmd {
    /// Store a credential (value read from stdin unless --command or --ref)
    Set {
        /// Service (anthropic, openai, github, ...)
        service: String,
        /// Only for this sandbox (overrides the global value there)
        #[arg(long)]
        sandbox: Option<String>,
        /// Host command printing the secret (resolved on secretsd, cached 55 min)
        #[arg(long)]
        command: Option<String>,
        /// Vault reference (op://... or an AWS Secrets Manager ARN)
        #[arg(long = "ref")]
        reference: Option<String>,
    },
    /// List stored credentials (names and scopes only)
    Ls,
    /// Remove a credential
    Rm {
        /// Service
        service: String,
        /// Sandbox scope
        #[arg(long)]
        sandbox: Option<String>,
    },
    /// Approve credential injection for a service and domain(s) in credentials.yaml
    Bind {
        /// Service
        service: String,
        /// Mechanism (api-key | oauth)
        #[arg(long, default_value = "api-key")]
        mechanism: String,
        /// Allowed domain pattern (repeatable)
        #[arg(long = "domain")]
        domains: Vec<String>,
    },
    /// Revoke an approved credential binding from credentials.yaml
    Unbind {
        /// Service
        service: String,
        /// Only this mechanism (api-key | oauth); omit to remove all
        #[arg(long)]
        mechanism: Option<String>,
    },
    /// List approved credential bindings in credentials.yaml
    Bindings,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Show the stored preset and rules
    Ls,
    /// Set the preset (allow-all | balanced | deny-all)
    Init {
        /// Preset
        preset: String,
    },
    /// Allow destinations (host, host:port, *.domain, IP, CIDR; comma-separated or repeated)
    Allow {
        /// Only for this sandbox
        #[arg(long)]
        sandbox: Option<String>,
        /// Destinations
        #[arg(required = true)]
        dests: Vec<String>,
    },
    /// Deny destinations (a deny always wins over an allow)
    Deny {
        /// Only for this sandbox
        #[arg(long)]
        sandbox: Option<String>,
        /// Destinations
        #[arg(required = true)]
        dests: Vec<String>,
    },
    /// List destinations a running sandbox tried to reach that no rule decides
    Pending {
        /// Sandbox name
        name: String,
    },
    /// Approve destinations for a sandbox
    Approve {
        /// Allow for all sandboxes instead of just this one
        #[arg(long)]
        all_sandboxes: bool,
        /// Sandbox name
        name: String,
        /// Destinations (as shown by `policy pending`)
        #[arg(required = true)]
        dests: Vec<String>,
    },
    /// Remove a stored rule
    Rm {
        /// Only the rule scoped to this sandbox
        #[arg(long)]
        sandbox: Option<String>,
        /// Destination as written in the rule
        dest: String,
    },
    /// List the baseline destinations of the `balanced` preset
    Baseline,
    /// Evaluate one connection against a preset plus extra rules (offline)
    Check {
        /// allow-all | balanced | deny-all
        #[arg(long, default_value = "balanced")]
        preset: String,
        /// Extra allow rule (repeatable)
        #[arg(long)]
        allow: Vec<String>,
        /// Extra deny rule (repeatable)
        #[arg(long)]
        deny: Vec<String>,
        /// Sandbox name used for sandbox-scoped rules
        #[arg(long, default_value = "default")]
        sandbox: String,
        /// Target as `host` or `host:port` (port defaults to 443)
        target: String,
    },
}

fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_lowercase();
    let (num, mult) = match t.chars().last() {
        Some('g') => (&t[..t.len() - 1], 1024),
        Some('m') => (&t[..t.len() - 1], 1),
        _ => (t.as_str(), 1),
    };
    num.parse::<u64>()
        .map(|n| n * mult)
        .map_err(|_| format!("{s:?}: expected a size like 40g or 20480m"))
}

fn done(r: std::io::Result<()>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn code(r: std::io::Result<i32>) -> ExitCode {
    match r {
        Ok(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn create_opts(a: CreateArgs, agent: String) -> lifecycle::CreateOpts {
    lifecycle::CreateOpts {
        agent,
        image: a.image,
        name: a.name,
        workspace: a.workspace,
        no_workspace: a.no_workspace,
        clone: a.clone,
        env: a.env,
        mem_mib: a.mem,
        cpus: a.cpus,
        kits: a.kits,
        kit_args: a.kit_args,
        kvm: a.kvm,
        docker: a.docker,
        template: a.template,
        root_size_mib: a.disk,
        guest_os: match a.os.as_deref() {
            Some("windows") => Some(GuestOsDto::Windows),
            Some("linux") => Some(GuestOsDto::Linux),
            _ => None,
        },
        mounts: Default::default(),
        workdir: None,
        extra_shares: Vec::new(),
        named_volumes: Vec::new(),
        firewall: None,
        vtpm: a.vtpm,
        share_backend: a
            .share_backend
            .parse()
            .unwrap_or(osbx_spec::ShareBackend::Auto),
        allowed_secrets: None,
        spec_hash: None,
        pull_policy: None,
    }
}

fn opt_path_str(p: Option<PathBuf>) -> Option<String> {
    p.map(|p| p.to_string_lossy().into_owned())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let conn = cli.conn;
    use lifecycle as l;

    match cli.command {
        // ---- Contexts (local config only) ----------------------------------
        Cmd::Context { command } => done(match command {
            ContextCmd::Ls => context::list(),
            ContextCmd::Create { name, token_stdin } => match conn.host {
                Some(host) => {
                    if token_stdin && conn.token.is_some() {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "cannot combine --token and --token-stdin",
                        ))
                    } else {
                        context::create(
                            &name,
                            &host,
                            conn.token,
                            token_stdin,
                            conn.tls_ca,
                            conn.secrets_host,
                            conn.secrets_token,
                            conn.secrets_tls_ca,
                            conn.allow_insecure_http,
                        )
                    }
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "context create requires --host <URL>",
                )),
            },
            ContextCmd::Use { name } => context::use_context(&name),
            ContextCmd::Rm { name } => context::remove(&name),
            ContextCmd::Show { name } => context::show(name.as_deref()),
        }),

        // ---- Offline tools -------------------------------------------------
        Cmd::Kit {
            command: KitCmd::Validate { files },
        } => kit_validate(&files),
        Cmd::Env {
            command:
                EnvCmd::Check {
                    file,
                    env_args,
                    no_user_base,
                },
        } => env_check(&conn, &file, &env_args, no_user_base),
        Cmd::Env {
            command:
                EnvCmd::Config {
                    file,
                    env_args,
                    no_user_base,
                    json,
                },
        } => env_config(&file, &env_args, no_user_base, json),
        Cmd::Compose {
            opts,
            command: ComposeCmd::Plan | ComposeCmd::Check,
        } => compose_plan(&conn, &opts),
        Cmd::Compose {
            opts,
            command: ComposeCmd::Config { json },
        } => compose_config(&opts, json),
        Cmd::Policy {
            command: PolicyCmd::Baseline,
        } => {
            for h in balanced_baseline() {
                println!("{h}");
            }
            ExitCode::SUCCESS
        }
        Cmd::Policy {
            command:
                PolicyCmd::Check {
                    preset,
                    allow,
                    deny,
                    sandbox,
                    target,
                },
        } => match check(&preset, &allow, &deny, &sandbox, &target) {
            Ok(c) => ExitCode::from(c),
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(64)
            }
        },

        // ---- Secrets service commands (`osbx-secretsd`) --------------------
        Cmd::Secret { command } => {
            let secrets = match context::resolve_secrets_client(&conn) {
                Ok(c) => c,
                Err(e) => return done(Err(e)),
            };
            done(match command {
                SecretCmd::Set {
                    service,
                    sandbox,
                    command,
                    reference,
                } => l::secret_set(&secrets, &service, sandbox, command, reference),
                SecretCmd::Ls => l::secret_ls(&secrets),
                SecretCmd::Rm { service, sandbox } => l::secret_rm(&secrets, &service, sandbox),
                SecretCmd::Bind {
                    service,
                    mechanism,
                    domains,
                } => l::secret_bind(&secrets, &service, &mechanism, &domains),
                SecretCmd::Unbind { service, mechanism } => {
                    l::secret_unbind(&secrets, &service, mechanism.as_deref())
                }
                SecretCmd::Bindings => l::secret_bindings(&secrets),
            })
        }

        // ---- Engine daemon commands (`osbxd`) ------------------------------
        cmd => {
            let engine = match context::resolve_engine_client(&conn) {
                Ok(c) => c,
                Err(e) => return done(Err(e)),
            };
            match cmd {
                Cmd::Create { args, agent } => {
                    match l::create(&engine, &create_opts(args, agent)) {
                        Ok(name) => {
                            println!("{name}");
                            ExitCode::SUCCESS
                        }
                        Err(e) => done(Err(e)),
                    }
                }
                Cmd::Run {
                    args,
                    agent,
                    command,
                } => code(l::run(&engine, &create_opts(args, agent), &command)),
                Cmd::Start { name } => done(l::start(&engine, &name)),
                Cmd::Stop { name } => done(l::stop(&engine, &name)),
                Cmd::Rm { force, names } => {
                    done(names.iter().try_for_each(|n| l::rm(&engine, n, force)))
                }
                Cmd::Ls => done(l::ls(&engine)),
                Cmd::Exec {
                    interactive,
                    tty,
                    user,
                    workdir,
                    env,
                    gui,
                    name,
                    command,
                } => {
                    let env = env
                        .iter()
                        .filter_map(|kv| kv.split_once('='))
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    let req = osbx_proto::ExecRequest {
                        argv: command,
                        env,
                        cwd: workdir,
                        user,
                        gui,
                        ..Default::default()
                    };
                    code(client::exec(
                        &engine,
                        &name,
                        req,
                        client::Attach {
                            stdin: interactive,
                            tty,
                        },
                    ))
                }
                Cmd::Cp { src, dst } => done(client::cp(&engine, &src, &dst)),
                Cmd::Ports { name, publish } => done(l::ports(&engine, &name, publish.as_deref())),
                Cmd::Logs { name } => done(l::logs(&engine, &name)),
                Cmd::Save { name, template } => done(l::save(&engine, &name, &template)),
                Cmd::Templates => done(l::templates(&engine)),
                Cmd::Policy { command } => done(match command {
                    PolicyCmd::Ls => l::policy_ls(&engine),
                    PolicyCmd::Init { preset } => l::policy_init(&engine, &preset),
                    PolicyCmd::Allow { sandbox, dests } => {
                        l::policy_add(&engine, "allow", &dests, sandbox)
                    }
                    PolicyCmd::Deny { sandbox, dests } => {
                        l::policy_add(&engine, "deny", &dests, sandbox)
                    }
                    PolicyCmd::Pending { name } => l::policy_pending(&engine, &name),
                    PolicyCmd::Approve {
                        all_sandboxes,
                        name,
                        dests,
                    } => l::policy_approve(&engine, &name, &dests, all_sandboxes),
                    PolicyCmd::Rm { sandbox, dest } => l::policy_rm(&engine, &dest, sandbox),
                    PolicyCmd::Baseline | PolicyCmd::Check { .. } => unreachable!(),
                }),
                Cmd::Vmm {
                    command:
                        VmmCmd::Probe {
                            run_guest,
                            require_nested,
                        },
                } => match l::vmm_probe(&engine, run_guest, require_nested) {
                    Ok(true) => ExitCode::SUCCESS,
                    Ok(false) => ExitCode::from(1),
                    Err(e) => done(Err(e)),
                },
                Cmd::Windows { command } => done(match command {
                    WindowsCmd::Sources => l::windows_sources(&engine),
                    WindowsCmd::Fetch {
                        source,
                        accept_eula,
                    } => l::windows_fetch(&engine, &source, accept_eula),
                    WindowsCmd::BuildBase {
                        iso,
                        iso_url,
                        iso_sha256,
                        source,
                        accept_eula,
                        virtio_win,
                        force,
                        name,
                        profile,
                        image_index,
                        disk_gib,
                        mem,
                        cpus,
                        firmware_code,
                        firmware_vars,
                        agent_exe,
                        winfsp,
                        dokany,
                        vtpm,
                        product_key,
                        timeout_mins,
                    } => {
                        let installer = match (iso, iso_url, source) {
                            (Some(p), ..) => WindowsInstallerDto::File {
                                path: p.to_string_lossy().into_owned(),
                            },
                            (_, Some(url), _) => WindowsInstallerDto::Url {
                                url,
                                sha256: iso_sha256,
                            },
                            (_, _, Some(id)) => WindowsInstallerDto::Source { id, accept_eula },
                            _ => unreachable!(),
                        };
                        l::windows_build_base(
                            &engine,
                            WindowsBuildBaseReq {
                                installer,
                                virtio_win: opt_path_str(virtio_win),
                                force,
                                name,
                                profile,
                                image_index,
                                disk_gib,
                                mem_mib: mem,
                                cpus,
                                firmware_code: opt_path_str(firmware_code),
                                firmware_vars: opt_path_str(firmware_vars),
                                agent_exe: opt_path_str(agent_exe),
                                winfsp_msi: opt_path_str(winfsp),
                                dokany_msi: opt_path_str(dokany),
                                vtpm,
                                product_key,
                                timeout_mins,
                            },
                        )
                    }
                    WindowsCmd::Import {
                        disk,
                        name,
                        virtio_win,
                        agent_exe,
                        winfsp,
                        vtpm,
                        mem,
                        cpus,
                        timeout_mins,
                        ahci,
                        force,
                    } => l::windows_import(
                        &engine,
                        &WindowsImportReq {
                            disk: disk.to_string_lossy().into_owned(),
                            name,
                            virtio_win: opt_path_str(virtio_win),
                            agent_exe: opt_path_str(agent_exe),
                            winfsp_msi: opt_path_str(winfsp),
                            vtpm,
                            mem_mib: mem,
                            cpus,
                            timeout_mins,
                            ahci,
                            force,
                        },
                    ),
                    WindowsCmd::Build {
                        context,
                        file,
                        name,
                        build_arg,
                        base,
                        allow,
                        no_cache,
                        mem,
                        cpus,
                    } => {
                        let mut build_args = std::collections::BTreeMap::new();
                        for a in build_arg {
                            match a.split_once('=') {
                                Some((k, v)) => build_args.insert(k.to_owned(), v.to_owned()),
                                None => match std::env::var(&a) {
                                    Ok(v) => build_args.insert(a, v),
                                    Err(_) => continue,
                                },
                            };
                        }
                        let dockerfile = file.unwrap_or_else(|| context.join("Dockerfile"));
                        let (context, dockerfile) = if !engine.is_remote() {
                            (
                                std::fs::canonicalize(&context)
                                    .map(|p| sys::plain_path(&p))
                                    .unwrap_or(context),
                                std::fs::canonicalize(&dockerfile)
                                    .map(|p| sys::plain_path(&p))
                                    .unwrap_or(dockerfile),
                            )
                        } else {
                            (context, dockerfile)
                        };
                        l::windows_build(
                            &engine,
                            &WindowsBuildReq {
                                dockerfile: dockerfile.to_string_lossy().into_owned(),
                                context: context.to_string_lossy().into_owned(),
                                name,
                                build_args,
                                base,
                                allow,
                                no_cache,
                                mem_mib: mem,
                                cpus,
                            },
                        )
                    }
                }),
                Cmd::Env {
                    command:
                        EnvCmd::Run {
                            file,
                            env_args,
                            detach,
                            yes,
                        },
                } => {
                    let secrets = match context::resolve_secrets_client(&conn) {
                        Ok(c) => c,
                        Err(e) => return done(Err(e)),
                    };
                    code(l::env_run(&engine, &secrets, &file, &env_args, detach, yes))
                }
                Cmd::Compose { opts, command } => match command {
                    ComposeCmd::Up {
                        detach,
                        yes,
                        sandboxes,
                    } => {
                        let secrets = match context::resolve_secrets_client(&conn) {
                            Ok(c) => c,
                            Err(e) => return done(Err(e)),
                        };
                        code(l::compose_up(
                            &engine,
                            &secrets,
                            &opts.files,
                            &opts.profiles,
                            &opts.args,
                            opts.no_user_base,
                            detach,
                            yes,
                            &sandboxes,
                        ))
                    }
                    ComposeCmd::Run {
                        yes,
                        sandbox,
                        command,
                    } => {
                        let secrets = match context::resolve_secrets_client(&conn) {
                            Ok(c) => c,
                            Err(e) => return done(Err(e)),
                        };
                        code(l::compose_run(
                            &engine,
                            &secrets,
                            &opts.files,
                            &opts.profiles,
                            &opts.args,
                            opts.no_user_base,
                            yes,
                            sandbox.as_deref(),
                            &command,
                        ))
                    }
                    ComposeCmd::Pull {
                        ignore_pull_failures,
                        sandboxes,
                    } => done(l::compose_pull(
                        &engine,
                        &opts.files,
                        &opts.profiles,
                        &opts.args,
                        opts.no_user_base,
                        ignore_pull_failures,
                        &sandboxes,
                    )),
                    ComposeCmd::Down { rm, sandboxes } => done(l::compose_down(
                        &engine,
                        &opts.files,
                        &opts.profiles,
                        &opts.args,
                        opts.no_user_base,
                        rm,
                        &sandboxes,
                    )),
                    ComposeCmd::Ps => done(l::compose_ps(
                        &engine,
                        &opts.files,
                        &opts.profiles,
                        &opts.args,
                        opts.no_user_base,
                    )),
                    ComposeCmd::Plan | ComposeCmd::Check | ComposeCmd::Config { .. } => {
                        unreachable!()
                    }
                },
                _ => unreachable!(),
            }
        }
    }
}

fn check(
    preset: &str,
    allow: &[String],
    deny: &[String],
    sandbox: &str,
    target: &str,
) -> Result<u8, String> {
    let mut set = PolicySet::new(preset.parse::<Preset>()?);
    for (action, list) in [(Action::Allow, allow), (Action::Deny, deny)] {
        for d in list {
            set.rules
                .push(Rule::new(action, d, Origin::Local).map_err(|e| format!("{d}: {e}"))?);
        }
    }
    let dest: Destination = target.parse().map_err(|e| format!("{target}: {e}"))?;
    let port = dest.port.unwrap_or(443);
    let host = dest.to_string();
    let host = host
        .rsplit_once(':')
        .filter(|_| dest.port.is_some())
        .map_or(host.as_str(), |(h, _)| h);
    let req = Request {
        host,
        ip: host.trim_matches(['[', ']']).parse().ok(),
        port,
        http: None,
    };
    let decision = set.evaluate(sandbox, &req);
    println!("{decision:?}");
    Ok(match decision {
        Decision::Allow(_) => 0,
        Decision::Deny(_) => 1,
        Decision::NeedsApproval => 2,
    })
}

fn kit_validate(files: &[PathBuf]) -> ExitCode {
    let mut failed = false;
    for f in files {
        let result = std::fs::read_to_string(f)
            .map_err(|e| vec![e.to_string()])
            .and_then(|t| osbx_kit::Descriptor::from_yaml(&t).map_err(|e| vec![e]))
            .and_then(|d| {
                let issues = osbx_kit::validate(&d);
                if issues.is_empty() {
                    Ok(d)
                } else {
                    Err(issues.iter().map(ToString::to_string).collect())
                }
            });
        match result {
            Ok(d) => println!(
                "{}: ok ({:?}, {} capability item(s))",
                f.display(),
                d.kind,
                d.capabilities.len()
            ),
            Err(problems) => {
                failed = true;
                for p in problems {
                    eprintln!("{}: {p}", f.display());
                }
            }
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn load_env_spec(
    file: &std::path::Path,
    env_args: &[String],
    no_user_base: bool,
) -> Result<osbx_spec::ProjectSpec, String> {
    let mut docs = Vec::new();
    if !no_user_base
        && let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        && let Ok(t) = std::fs::read_to_string(std::path::Path::new(&home).join(".sbxenv.yaml"))
    {
        docs.push(t);
    }
    docs.push(std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?);
    let dir = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let dir = sys::plain_path(&std::fs::canonicalize(dir).map_err(|e| e.to_string())?)
        .to_string_lossy()
        .into_owned();
    let args = compose::parse_kv_args(env_args, "--env-arg")?;
    let refs: Vec<&str> = docs.iter().map(String::as_str).collect();
    osbx_env::compile(
        &refs,
        &osbx_env::Context {
            project_dir: dir.clone(),
            file_dir: dir,
            args,
        },
    )
    .map_err(|e| e.to_string())
}

fn try_list_secrets(conn: &context::ConnectionArgs) -> Option<Vec<osbx_api::types::SecretMeta>> {
    context::resolve_secrets_client(conn)
        .ok()
        .and_then(|c| c.list().ok())
}

fn env_check(
    conn: &context::ConnectionArgs,
    file: &std::path::Path,
    env_args: &[String],
    no_user_base: bool,
) -> ExitCode {
    match load_env_spec(file, env_args, no_user_base) {
        Ok(project) => {
            let stored = try_list_secrets(conn);
            print!("{}", compose::format_plan(&project, &[], stored.as_deref()));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn env_config(
    file: &std::path::Path,
    env_args: &[String],
    no_user_base: bool,
    json: bool,
) -> ExitCode {
    match load_env_spec(file, env_args, no_user_base).and_then(|p| compose::format_config(&p, json))
    {
        Ok(s) => {
            print!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn compose_plan(conn: &context::ConnectionArgs, opts: &ComposeGlobalArgs) -> ExitCode {
    match compose::load(&opts.files, &opts.args, opts.no_user_base) {
        Ok(loaded) => {
            let stored = try_list_secrets(conn);
            print!(
                "{}",
                compose::format_plan(&loaded.project, &opts.profiles, stored.as_deref())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn compose_config(opts: &ComposeGlobalArgs, json: bool) -> ExitCode {
    match compose::load(&opts.files, &opts.args, opts.no_user_base)
        .and_then(|loaded| compose::format_config(&loaded.project, json))
    {
        Ok(s) => {
            print!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_command_tree_is_valid() {
        Cli::command().debug_assert();
    }
}
