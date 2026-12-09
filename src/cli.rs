use clap::{Args, Parser, Subcommand};

use crate::delivery::cli::{ApplyArgs, TopologyArgs};
use crate::gitops::cli::GitopsArgs;
use crate::storage::cli::StorageArgs;
use crate::tune::cli::TuneArgs;

#[derive(Parser)]
#[command(name = "amiterra")]
#[command(author = "Amiterra Architecture Team")]
#[command(version = amiterra::VERSION)]
#[command(about = "Amiterra (ami): Universal Private Cloud & Autonomous Infrastructure Engine", long_about = None)]
#[command(propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Initialize Amiterra environment (interactive Dev Workstation or Production Server setup)
    #[command(alias = "install")]
    Init(InitArgs),

    /// Join an existing Amiterra cluster as a Control-Plane or Worker node
    Join(JoinArgs),

    /// Start the Amiterra environment (local sandbox cluster or server node services)
    #[command(alias = "start")]
    Up(UpArgs),

    /// Stop the running Amiterra environment and release resources
    #[command(alias = "stop")]
    Down(DownArgs),

    /// Display context-aware health and status of the active environment
    Status(StatusArgs),

    /// Run system diagnostics and capability checks (alias: preflight)
    #[command(visible_alias = "preflight")]
    Doctor(DoctorArgs),

    /// Inspect, apply, or roll back host performance tuning (opt-in, reversible)
    Tune(TuneArgs),

    /// Bootstrap GitOps (Flux + Git binding), inspect state — opt-in, idempotent
    Gitops(GitopsArgs),

    /// Network address lifecycle: diff live facts vs applied configs, refresh
    Network(crate::network::cli::NetworkArgs),

    /// Platform contract registry: what you may rely on (works offline)
    Contracts(ContractsArgs),

    /// Pinned component versions (the same constants the installer uses)
    Versions(VersionsArgs),

    /// Machine-readable PoC/chaos experiment reports (R1-R4 evidence)
    #[command(hide = true)]
    PocReport(PocReportArgs),

    /// Passport catalog: sync the local cache, list and search workloads
    Catalog(crate::catalog::CatalogArgs),

    /// Validate or review a topology against the passport catalog (local door)
    Topology(TopologyArgs),

    /// Deliver a topology through the signed intent channel (local door)
    Apply(ApplyArgs),

    /// Print the full node join command (embeds the cluster token — run on the control plane)
    JoinCommand {
        /// Which join string to print: worker | control-plane | all (default: all)
        role: Option<String>,
        /// Machine-readable JSON report
        #[arg(long)]
        json: bool,
    },

    /// Storage inventory, tier plan, and opt-in LVM prepare for stateful workloads
    Storage(StorageArgs),

    /// Self-update, rollback, and release channel checks (Design Doc 0036)
    Update(crate::release::cli::UpdateArgs),

    /// Cluster agent channel: status and debug (Design Docs 0037/0038)
    Cluster {
        #[command(subcommand)]
        command: crate::cluster::cli::ClusterCommand,
    },

    /// Completely remove Amiterra, stop clusters, and restore host state
    Uninstall(UninstallArgs),

    /// Run background Kubelet monitoring and eBPF host tuning daemon (Day 2 systemd internal)
    #[command(hide = true)]
    Daemon(DaemonArgs),
}

#[derive(Args, Debug, Clone, Default)]
pub struct InitArgs {
    /// Node role in cluster: "control-plane-init", "control-plane", or "worker"
    /// (presence of role/token/server-url implies a production server target)
    #[arg(long)]
    pub role: Option<String>,

    /// Node internal IP address for cluster mesh (overrides auto-detection)
    #[arg(long)]
    pub node_ip: Option<String>,

    /// Node external IP address for WAN/NAT ingress
    #[arg(long)]
    pub node_external_ip: Option<String>,

    /// Pod network CIDR (defaults to collision-free candidate e.g., 10.42.0.0/16)
    #[arg(long)]
    pub pod_cidr: Option<String>,

    /// Service network CIDR (defaults to collision-free candidate e.g., 10.43.0.0/16)
    #[arg(long)]
    pub service_cidr: Option<String>,

    /// Cluster control-plane endpoint to join (e.g. https://<first-control-plane>:6443)
    #[arg(long)]
    pub server_url: Option<String>,

    /// Cluster join token
    #[arg(short = 't', long)]
    pub token: Option<String>,

    /// Platform claim token for Amiterra Cloud auto-registration
    #[arg(long)]
    pub claim_token: Option<String>,

    /// Additional Subject Alternative Names (SANs) for the K3s API server certificate
    #[arg(long, value_delimiter = ',')]
    pub tls_san: Vec<String>,

    /// Prevent regular workloads from scheduling on control-plane nodes
    #[arg(long)]
    pub isolate_control_plane: bool,

    /// Skip interactive prompts and accept default options
    /// (optional feature layers stay off unless flagged explicitly)
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Enable every applicable optional feature (storage, tuning, GitOps) without prompts
    #[arg(long)]
    pub all_features: bool,

    /// Prepare a dedicated LVM data disk by name (e.g. nvme2n1) — implies storage feature
    #[arg(long)]
    pub storage_disk: Option<String>,

    /// Apply the performance tuning profile after initialization (otherwise opt-in via `ami tune apply`)
    #[arg(long)]
    pub tune_apply: bool,

    /// Bootstrap GitOps (Flux + Git binding) after initialization (otherwise opt-in via `ami gitops bootstrap`)
    #[arg(long)]
    pub gitops_bootstrap: bool,

    /// Preview planned actions without applying any system modifications
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct JoinArgs {
    /// Cluster control-plane API endpoint (e.g., https://192.168.1.10:6443)
    pub server_url: Option<String>,

    /// Node join token or path to token file
    #[arg(short = 't', long)]
    pub token: Option<String>,

    /// Join as control-plane management node rather than worker
    #[arg(long, visible_alias = "master")]
    pub control_plane: bool,

    /// Node internal IP address for cluster mesh (overrides auto-detection)
    #[arg(long)]
    pub node_ip: Option<String>,

    /// Node external IP address for WAN/NAT ingress
    #[arg(long)]
    pub node_external_ip: Option<String>,

    /// Additional Subject Alternative Names (SANs) for the node certificate
    #[arg(long, value_delimiter = ',')]
    pub tls_san: Vec<String>,

    /// Skip interactive prompts and accept default options
    /// (optional feature layers stay off unless flagged explicitly)
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Enable every applicable optional feature (storage, tuning, GitOps) without prompts
    #[arg(long)]
    pub all_features: bool,

    /// Prepare a dedicated LVM data disk by name (e.g. nvme2n1) — implies storage feature
    #[arg(long)]
    pub storage_disk: Option<String>,

    /// Apply the performance tuning profile after joining
    #[arg(long)]
    pub tune_apply: bool,

    /// Bootstrap GitOps (Flux + Git binding) after joining
    #[arg(long)]
    pub gitops_bootstrap: bool,

    /// Preview planned actions without applying any system modifications
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct UpArgs {
    /// Preview planned actions without applying any system modifications
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct DownArgs {}

#[derive(Args, Debug, Clone, Default)]
pub struct StatusArgs {
    /// Output status report in machine-readable JSON format
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct DoctorArgs {
    /// Output diagnostics report in machine-readable JSON format
    #[arg(long)]
    pub json: bool,

    /// Storage inventory / tier / Order-Improve plan (alias of `ami storage plan`)
    #[arg(long)]
    pub storage: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct ContractsArgs {
    /// Machine-readable registry (Design Doc 0027 §2)
    #[arg(long)]
    pub json: bool,

    /// Filter by section: storage|gitops|cluster|versions|state|behavior|cli|amispec|paths
    #[arg(long)]
    pub section: Option<String>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct VersionsArgs {
    /// Machine-readable pins (Design Doc 0027 §2)
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct PocReportArgs {
    #[command(subcommand)]
    pub command: Option<PocReportCommand>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum PocReportCommand {
    /// Start a report (creates/overwrites the file)
    Start {
        /// Experiment id, e.g. postgres-failover
        #[arg(long)]
        id: String,
        /// Display name
        #[arg(long)]
        name: String,
        /// Risk retired by this experiment: R1|R2|R3|R4
        #[arg(long)]
        risk: Option<String>,
        /// Driving e2e scenario / test target
        #[arg(long)]
        scenario: Option<String>,
        /// Attempt counter (flake accounting)
        #[arg(long, default_value_t = 1)]
        attempt: u32,
        /// Cluster size under test
        #[arg(long)]
        nodes: Option<u32>,
        /// Harness profile, e.g. ubuntu
        #[arg(long)]
        profile: Option<String>,
        /// Report path (default: poc-report.json in cwd)
        #[arg(long)]
        file: Option<String>,
    },
    /// Append a timeline event
    Event {
        /// Event kind (node-lost, quorum-verified, ...)
        #[arg(long = "type")]
        kind: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        detail: Option<String>,
        #[arg(long)]
        file: Option<String>,
    },
    /// Append a measured metric with an optional acceptance threshold
    Metric {
        #[arg(long)]
        key: String,
        #[arg(long)]
        value: f64,
        #[arg(long)]
        unit: Option<String>,
        /// Acceptance threshold (direction via --higher-is-better)
        #[arg(long)]
        threshold: Option<f64>,
        /// Value is better when larger (default: smaller is better)
        #[arg(long)]
        higher_is_better: bool,
        #[arg(long)]
        file: Option<String>,
    },
    /// Record a point of failure
    Failure {
        #[arg(long)]
        detail: String,
        #[arg(long)]
        file: Option<String>,
    },
    /// Attach an artifact path (tap log, pcap, ...)
    Artifact {
        #[arg(long)]
        path: String,
        #[arg(long)]
        file: Option<String>,
    },
    /// Finalize with a verdict (unmet thresholds force fail)
    Finish {
        /// pass | fail | incomplete
        #[arg(long)]
        verdict: String,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        file: Option<String>,
    },
    /// Print the report (human summary or --json)
    Show {
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug, Clone, Default)]
pub struct DaemonArgs {
    /// Path to the workload tuning rules YAML configuration file
    #[arg(long, default_value = "/etc/amiterra/tuning_rules.yaml")]
    pub config: String,
}

#[derive(Args, Debug, Clone, Default)]
pub struct UninstallArgs {
    /// Automatically confirm uninstallation without prompting
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Purge all data directories and logs
    #[arg(long)]
    pub purge: bool,
}
