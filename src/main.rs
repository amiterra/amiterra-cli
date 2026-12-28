pub mod capabilities;
pub mod catalog;
pub mod cleanup;
mod cli;
mod context;
pub mod contracts;
mod daemon;
pub mod delivery;
pub mod discovery;
pub mod features;
pub mod gitops;
pub mod guardrails;
mod installer;
pub mod join_command;
pub mod network;
pub mod poc_report;
mod preflight;
mod providers;
/// Shared release/update surface (library). Signing tooling is **not** here —
/// see the separate `amiterra-release` binary (Design Doc 0036).
pub use amiterra::cluster;
pub use amiterra::release;
pub use amiterra::secret;
pub mod storage;
pub mod tune;
pub mod ui;
pub mod wizard;

use clap::Parser;
use cli::{Cli, Commands, InitArgs};
use tracing_subscriber::EnvFilter;

/// Ensures that when launched via the `ami` symlink/alias, the process re-executes
/// the canonical `amiterra` binary in-place (same PID) before spawning threads,
/// so `ps`, `top`, `htop`, and `/proc/<pid>/comm` unambiguously show `amiterra`.
#[cfg(unix)]
fn ensure_canonical_process_name() {
    if let Some(arg0) = std::env::args_os().next() {
        let invoked_name = std::path::Path::new(&arg0)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");

        if invoked_name != "amiterra"
            && let Ok(real_exe) = std::env::current_exe().and_then(|p| p.canonicalize())
            && real_exe.file_name().and_then(|n| n.to_str()) == Some("amiterra")
        {
            use std::os::unix::process::CommandExt;
            let _ = std::process::Command::new(&real_exe)
                .args(std::env::args_os().skip(1))
                .exec();
        }
    }
}

fn main() -> anyhow::Result<()> {
    #[cfg(unix)]
    ensure_canonical_process_name();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let default_level = match &cli.command {
        Some(Commands::Daemon(_)) => "info",
        _ => "warn",
    };

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();

    match cli.command {
        Some(Commands::Init(args)) => {
            installer::handle_init(args).await?;
        }
        Some(Commands::Join(args)) => {
            if let Some(role) = args.print.as_deref() {
                join_command::handle(Some(role), args.json)?;
            } else {
                installer::handle_join(args).await?;
            }
        }
        Some(Commands::Up(args)) => {
            installer::handle_up(args).await?;
        }
        Some(Commands::Down(args)) => {
            installer::handle_down(args).await?;
        }
        Some(Commands::Status(args)) => {
            installer::handle_status(args).await?;
        }
        Some(Commands::Doctor(args)) => {
            if args.storage {
                eprintln!("note: `ami doctor --storage` is deprecated — use `ami storage plan`");
                storage::cli::handle_storage(storage::cli::StorageArgs {
                    command: Some(storage::cli::StorageCommand::Plan {
                        json: args.json,
                        full: false,
                    }),
                })?;
            } else {
                let report = preflight::run_preflight();
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    preflight::print_preflight_report(&report);
                }
            }
        }
        Some(Commands::Tune(args)) => {
            tune::cli::handle_tune(args)?;
        }
        Some(Commands::Gitops(args)) => {
            gitops::cli::handle_gitops(args)?;
        }
        Some(Commands::Network(args)) => {
            network::cli::handle_network(args).await?;
        }
        Some(Commands::Contracts(args)) => {
            contracts::print_registry(args.json, args.section.as_deref())?;
        }
        Some(Commands::Version(args)) => {
            contracts::print_versions(args.json)?;
        }
        Some(Commands::PocReport(args)) => {
            poc_report::handle(args)?;
        }
        Some(Commands::Catalog(args)) => {
            catalog::handle(args)?;
        }
        Some(Commands::Topology(args)) => {
            delivery::cli::handle_topology(args)?;
        }
        Some(Commands::Apply(args)) => {
            delivery::cli::handle_apply(args)?;
        }
        Some(Commands::JoinCommand { role, json }) => {
            join_command::handle(role.as_deref(), json)?;
        }
        Some(Commands::Storage(args)) => {
            storage::cli::handle_storage(args)?;
        }
        Some(Commands::Update(args)) => {
            release::cli::handle_update(args)?;
        }
        Some(Commands::Cluster { command }) => {
            cluster::cli::handle(command)?;
        }
        Some(Commands::Console { command }) => {
            cluster::uplink::cli::handle_console(command).await?;
        }
        Some(Commands::Channel { command }) => {
            cluster::uplink::cli::handle_channel(command)?;
        }
        Some(Commands::Agent { command }) => {
            cluster::cli::handle_agent(command)?;
        }
        Some(Commands::Uninstall(args)) => {
            installer::handle_uninstall(args).await?;
        }
        Some(Commands::Daemon(args)) => {
            tracing::info!("Starting Amiterra Daemon (Day 2)...");
            daemon::run(Some(std::path::PathBuf::from(args.config))).await?;
        }
        None => {
            installer::handle_init(InitArgs::default()).await?;
        }
    }

    Ok(())
}
