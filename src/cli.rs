use clap::{Args, Parser, Subcommand};

use crate::delivery::cli::{ApplyArgs, TopologyArgs};
use crate::gitops::cli::GitopsArgs;
use crate::secret::SecretString;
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
    #[command(visible_alias = "install")]
    Init(InitArgs),

    /// Join an existing Amiterra cluster as a Control-Plane or Worker node
    Join(JoinArgs),

    /// Start the Amiterra environment (local sandbox cluster or server node services)
    #[command(visible_alias = "start")]
    Up(UpArgs),

    /// Stop the running Amiterra environment and release resources
    #[command(visible_alias = "stop")]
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

    /// Network address lifecycle: diff live facts vs applied configs, reconcile drift
    Network(crate::network::cli::NetworkArgs),

    /// Platform contract registry: what you may rely on (works offline)
    Contracts(ContractsArgs),

    /// Show the CLI and pinned component versions (alias: versions)
    #[command(visible_alias = "versions")]
    Version(VersionsArgs),

    /// Machine-readable PoC/chaos experiment reports (R1-R4 evidence)
    #[command(hide = true)]
    PocReport(PocReportArgs),

    /// Passport catalog: sync the local cache, list and search workloads
    Catalog(crate::catalog::CatalogArgs),

    /// Validate, review, or deliver a topology against the passport catalog (local door)
    Topology(TopologyArgs),

    /// Deliver a topology through the signed intent channel (shortcut of `ami topology apply`)
    Apply(ApplyArgs),

    /// Print the full node join command (alias of `ami join --print`; embeds the cluster token — run on the control plane)
    JoinCommand {
        /// Which join string to print: worker | control-plane | all (default: all)
        role: Option<String>,
        /// Machine-readable JSON report
        #[arg(long)]
        json: bool,
    },

    /// Storage inventory, tier plan, and opt-in dedicated LVM disk for stateful workloads
    Storage(StorageArgs),

    /// Self-update the ami CLI binary: install, check, or roll back releases
    #[command(visible_alias = "self-update")]
    Update(crate::release::cli::UpdateArgs),

    /// Show cluster structure and agent channel state
    Cluster {
        #[command(subcommand)]
        command: crate::cluster::cli::ClusterCommand,
    },

    /// Platform console: enroll this cluster into the platform channel
    Console {
        #[command(subcommand)]
        command: crate::cluster::uplink::cli::ConsoleCommand,
    },

    /// Platform channel state: session, endpoints, lease (never secrets)
    Channel {
        #[command(subcommand)]
        command: crate::cluster::uplink::cli::ChannelCommand,
    },

    /// Agent channel diagnostics: toggle DEBUG traces without restarting the service
    Agent {
        #[command(subcommand)]
        command: crate::cluster::cli::AgentCommand,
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
    pub token: Option<SecretString>,

    /// Cluster channel CA fingerprint (sha256 hex) — enables channel
    /// enrollment (Design 0038 §2). Embedded by `ami join --print`.
    #[arg(long, value_name = "SHA256")]
    pub channel_ca_sha256: Option<String>,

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
    /// Print the join command for another node instead of joining this host
    /// (optional ROLE: all | worker | control-plane; default: all)
    #[arg(
        long,
        value_name = "ROLE",
        num_args = 0..=1,
        default_missing_value = "all",
        conflicts_with_all = [
            "server_url", "token", "control_plane", "node_ip", "node_external_ip",
            "tls_san", "yes", "all_features", "storage_disk", "tune_apply",
            "gitops_bootstrap", "dry_run",
        ]
    )]
    pub print: Option<String>,

    /// Machine-readable JSON report (use with --print)
    #[arg(long, requires = "print")]
    pub json: bool,

    /// Cluster control-plane API endpoint (e.g., https://192.168.1.10:6443)
    pub server_url: Option<String>,

    /// Node join token, or a path to a file holding it (keeps the token out of the process list)
    #[arg(short = 't', long)]
    pub token: Option<SecretString>,

    /// Cluster channel CA fingerprint (sha256 hex) — enables channel
    /// enrollment (Design 0038 §2). Embedded by `ami join --print`.
    #[arg(long, value_name = "SHA256")]
    pub channel_ca_sha256: Option<String>,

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

    /// Storage inventory / tier / Order-Improve plan (deprecated alias of `ami storage plan`)
    #[arg(long, hide = true)]
    pub storage: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct ContractsArgs {
    /// Machine-readable registry
    #[arg(long)]
    pub json: bool,

    /// Filter by section: storage|gitops|cluster|versions|state|behavior|cli|amispec|paths
    #[arg(long)]
    pub section: Option<String>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct VersionsArgs {
    /// Machine-readable pins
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

    /// Show planned actions without changing the system
    #[arg(long)]
    pub dry_run: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::cli::UpdateCommand;
    use crate::storage::cli::StorageCommand;
    use clap::Parser;

    fn parse(args: &[&str]) -> Cli {
        let mut full = vec!["amiterra"];
        full.extend_from_slice(args);
        Cli::try_parse_from(&full).expect("surface must parse")
    }

    #[test]
    fn agent_debug_parses_on_and_off() {
        assert!(matches!(
            parse(&["agent", "debug", "on"]).command,
            Some(Commands::Agent { .. })
        ));
        assert!(matches!(
            parse(&["agent", "debug", "off"]).command,
            Some(Commands::Agent { .. })
        ));
    }

    #[test]
    fn version_accepts_singular_and_plural() {
        assert!(matches!(
            parse(&["version"]).command,
            Some(Commands::Version(_))
        ));
        assert!(matches!(
            parse(&["versions"]).command,
            Some(Commands::Version(_))
        ));
    }

    #[test]
    fn console_connect_and_channel_status_parse() {
        use crate::cluster::uplink::cli::{ChannelCommand, ConsoleCommand};
        let v = parse(&["console", "connect", "--code", "ABC", "--pin", "ab"]);
        let Some(Commands::Console { command }) = v.command else {
            panic!("expected console");
        };
        let ConsoleCommand::Connect { code, pin, .. } = command;
        assert_eq!(code.expose(), "ABC");
        assert_eq!(pin.as_deref(), Some("ab"));
        // The claim code is the only required argument (Design 0039 §4.2).
        assert!(matches!(
            parse(&["console", "connect", "--code", "ABC"]).command,
            Some(Commands::Console { .. })
        ));
        assert!(
            Cli::try_parse_from(["amiterra", "console", "connect"]).is_err(),
            "connect without --code must not parse"
        );

        let v = parse(&["channel", "status", "--json"]);
        let Some(Commands::Channel { command }) = v.command else {
            panic!("expected channel");
        };
        assert!(matches!(command, ChannelCommand::Status { json: true }));
        assert!(matches!(
            parse(&["channel", "debug"]).command,
            Some(Commands::Channel {
                command: ChannelCommand::Debug
            })
        ));
    }

    #[test]
    fn update_verbs_are_subcommands_with_flag_compat() {
        let v = parse(&["update", "check"]);
        let Some(Commands::Update(u)) = v.command else {
            panic!("expected update");
        };
        assert!(matches!(u.command, Some(UpdateCommand::Check)));
        let v = parse(&["update", "rollback"]);
        let Some(Commands::Update(u)) = v.command else {
            panic!("expected update");
        };
        assert!(matches!(u.command, Some(UpdateCommand::Rollback)));
        // released v0.1.x flags keep working
        let v = parse(&["update", "--check"]);
        let Some(Commands::Update(u)) = v.command else {
            panic!("expected update");
        };
        assert!(u.check);
        let v = parse(&["update", "--rollback"]);
        let Some(Commands::Update(u)) = v.command else {
            panic!("expected update");
        };
        assert!(u.rollback);
    }

    #[test]
    fn topology_apply_parses_like_top_level_apply() {
        assert!(matches!(
            parse(&["topology", "apply", "-f", "t.yaml"]).command,
            Some(Commands::Topology(_))
        ));
        assert!(matches!(
            parse(&["apply", "-f", "t.yaml"]).command,
            Some(Commands::Apply(_))
        ));
    }

    #[test]
    fn mutation_verbs_accept_domain_aliases() {
        let v = parse(&["storage", "apply", "--disk", "sdb"]);
        let Some(Commands::Storage(s)) = v.command else {
            panic!("expected storage");
        };
        assert!(matches!(
            s.command,
            Some(StorageCommand::Apply { .. })
        ));
        let v = parse(&["storage", "prepare", "--disk", "sdb"]);
        let Some(Commands::Storage(s)) = v.command else {
            panic!("expected storage");
        };
        assert!(matches!(s.command, Some(StorageCommand::Apply { .. })));
        assert!(matches!(
            parse(&["network", "apply"]).command,
            Some(Commands::Network(_))
        ));
        assert!(matches!(
            parse(&["network", "refresh"]).command,
            Some(Commands::Network(_))
        ));
        assert!(matches!(
            parse(&["gitops", "apply"]).command,
            Some(Commands::Gitops(_))
        ));
        assert!(matches!(
            parse(&["gitops", "bootstrap"]).command,
            Some(Commands::Gitops(_))
        ));
    }

    #[test]
    fn lifecycle_aliases_are_accepted() {
        assert!(matches!(parse(&["install"]).command, Some(Commands::Init(_))));
        assert!(matches!(parse(&["start"]).command, Some(Commands::Up(_))));
        assert!(matches!(parse(&["stop"]).command, Some(Commands::Down(_))));
        assert!(matches!(
            parse(&["preflight"]).command,
            Some(Commands::Doctor(_))
        ));
    }

    #[test]
    fn join_print_is_canonical_and_join_command_alias_stays() {
        let v = parse(&["join", "--print"]);
        let Some(Commands::Join(j)) = v.command else {
            panic!("expected join");
        };
        assert_eq!(j.print.as_deref(), Some("all"));
        assert!(!j.json);

        let v = parse(&["join", "--print", "worker", "--json"]);
        let Some(Commands::Join(j)) = v.command else {
            panic!("expected join");
        };
        assert_eq!(j.print.as_deref(), Some("worker"));
        assert!(j.json);

        // released v0.1.x surface keeps parsing unchanged
        let v = parse(&["join-command", "control-plane", "--json"]);
        let Some(Commands::JoinCommand { role, json }) = v.command else {
            panic!("expected join-command");
        };
        assert_eq!(role.as_deref(), Some("control-plane"));
        assert!(json);

        // execute form: endpoint stays positional
        let v = parse(&["join", "https://1.2.3.4:6443", "--token", "t"]);
        let Some(Commands::Join(j)) = v.command else {
            panic!("expected join");
        };
        assert_eq!(j.server_url.as_deref(), Some("https://1.2.3.4:6443"));
        assert_eq!(j.token.as_ref().map(|s| s.expose()), Some("t"));
        assert!(j.print.is_none());
    }

    #[test]
    fn join_print_conflicts_with_execution_flags() {
        for args in [
            vec!["join", "--print", "--token", "t"],
            vec!["join", "--print", "worker", "--control-plane"],
            vec!["join", "--json"],
        ] {
            let mut full = vec!["amiterra"];
            full.extend_from_slice(&args);
            assert!(
                Cli::try_parse_from(&full).is_err(),
                "must not parse: {args:?}"
            );
        }
    }

    #[test]
    fn claim_token_is_gone() {
        assert!(Cli::try_parse_from(["amiterra", "init", "--claim-token", "x"]).is_err());
    }

    #[test]
    fn doctor_storage_is_hidden_but_keeps_working() {
        let v = parse(&["doctor", "--storage"]);
        let Some(Commands::Doctor(d)) = v.command else {
            panic!("expected doctor");
        };
        assert!(d.storage);

        let err = match Cli::try_parse_from(["amiterra", "doctor", "--help"]) {
            Err(e) => e,
            Ok(_) => panic!("--help must surface a help error"),
        };
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(!err.to_string().contains("--storage"));
    }

    #[test]
    fn tune_layer_selector_parses_and_platform_stays_as_alias() {
        use crate::tune::cli::TuneCommand;

        let v = parse(&["tune", "apply", "--layer", "host", "-y"]);
        let Some(Commands::Tune(t)) = v.command else {
            panic!("expected tune");
        };
        assert!(matches!(t.command, Some(TuneCommand::Apply { .. })));

        let v = parse(&["tune", "rollback", "--layer", "performance", "--dry-run"]);
        let Some(Commands::Tune(t)) = v.command else {
            panic!("expected tune");
        };
        assert!(matches!(t.command, Some(TuneCommand::Rollback { .. })));

        // released v0.1.x verb keeps parsing as a hidden alias
        let v = parse(&["tune", "platform", "-y"]);
        let Some(Commands::Tune(t)) = v.command else {
            panic!("expected tune");
        };
        assert!(matches!(t.command, Some(TuneCommand::Platform { .. })));

        assert!(matches!(
            parse(&["tune", "plan", "--json"]).command,
            Some(Commands::Tune(_))
        ));
    }
}
