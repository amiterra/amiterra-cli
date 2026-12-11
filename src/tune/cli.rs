//! CLI surface for `ami tune`.

use anyhow::Result;
use clap::{Args, Subcommand};

use super::{
    LayerSel, apply, plan_for, print_plan, print_tuning_scope_warning, rollback, status,
};

#[derive(Args, Debug, Clone, Default)]
pub struct TuneArgs {
    #[command(subcommand)]
    pub command: Option<TuneCommand>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum TuneCommand {
    /// Preview the planned tuning without changing the host
    Plan {
        /// Layer to cover: host | performance (default: all layers)
        #[arg(long, value_name = "LAYER")]
        layer: Option<String>,
        /// Machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Apply the selected tuning layers (baseline + sysctl + limits)
    Apply {
        /// Layer to cover: host | performance (default: all layers)
        #[arg(long, value_name = "LAYER")]
        layer: Option<String>,
        /// Skip interactive confirmation
        #[arg(short = 'y', long)]
        yes: bool,
        /// Show planned changes only
        #[arg(long)]
        dry_run: bool,
    },
    /// Restore host values captured before `tune apply`
    Rollback {
        /// Layer to cover: host | performance (default: all layers)
        #[arg(long, value_name = "LAYER")]
        layer: Option<String>,
        /// Skip interactive confirmation
        #[arg(short = 'y', long)]
        yes: bool,
        /// Show what would be restored without touching the host
        #[arg(long)]
        dry_run: bool,
    },
    /// Show whether the host layer / performance profile are applied
    Status {
        /// Machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Apply the host layer only (compat alias of `ami tune apply --layer host`)
    #[command(hide = true)]
    Platform {
        /// Skip interactive confirmation
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

fn parse_sel(layer: Option<String>) -> Result<LayerSel> {
    match layer {
        None => Ok(LayerSel::All),
        Some(raw) => LayerSel::parse(&raw),
    }
}

pub fn handle_tune(args: TuneArgs) -> Result<()> {
    match args.command.unwrap_or(TuneCommand::Status { json: false }) {
        TuneCommand::Plan { layer, json } => {
            let sel = parse_sel(layer)?;
            let changes = plan_for(sel)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&changes)?);
                return Ok(());
            }
            print_plan(&changes, sel.label());
            print_tuning_scope_warning(sel);
            Ok(())
        }
        TuneCommand::Apply { layer, yes, dry_run } => {
            let sel = parse_sel(layer)?;
            apply(yes, dry_run, sel)?;
            // Verify hints belong to the standalone command; `ami init` runs
            // apply() internally and prints its own final next steps.
            if !dry_run {
                crate::ui::Ui::next_steps(
                    "Verify:",
                    &["ami tune status", "sysctl net.ipv4.tcp_congestion_control"],
                );
            }
            Ok(())
        }
        TuneCommand::Rollback {
            layer,
            yes,
            dry_run,
        } => rollback(yes, dry_run, parse_sel(layer)?),
        TuneCommand::Status { json } => {
            let st = status()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                crate::ui::Ui::header("Amiterra Tune Status", "Host tuning layers");
                println!(
                    "  Host layer (init)        : {}",
                    if st.host_applied {
                        "● applied"
                    } else {
                        "○ not applied"
                    }
                );
                println!(
                    "  Performance profile     : {}",
                    if st.performance_applied {
                        "● applied"
                    } else {
                        "○ not applied"
                    }
                );
                println!(
                    "  Baseline for rollback   : {}",
                    if st.baseline_present {
                        "● present"
                    } else {
                        "○ absent"
                    }
                );
                for n in &st.notes {
                    println!("  {} {}", crate::ui::Palette::yellow("!"), n);
                }
                println!();
            }
            Ok(())
        }
        // Hidden compat alias of `ami tune apply --layer host` (released verb).
        TuneCommand::Platform { yes } => apply(yes, false, LayerSel::Host),
    }
}
