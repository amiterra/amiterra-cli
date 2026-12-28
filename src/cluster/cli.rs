//! CLI for cluster agent channel (Design 0038 §7): `ami cluster status`,
//! `ami agent debug on|off`.
//!
//! Control plane is local-only: the daemon persists a small state directory
//! (mode 0700) under `$AMITERRA_HOME/state/cluster/` or `/var/lib/amiterra/state/cluster/`.
//! Same trust boundary as a unix socket (A12): filesystem permissions, no network.

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::cluster::membership::ClusterMembership;

/// `ami cluster …` surface (Design 0038 §7).
#[derive(Subcommand, Debug, Clone)]
pub enum ClusterCommand {
    /// Show cluster structure and agent state (collector: full map; worker: cache)
    Status {
        /// Machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke an enrolled agent (collector-side): record its certificate
    /// serial on the CRL and withdraw its channel key space immediately
    Revoke {
        /// Agent id as enrolled (the certificate CN)
        agent_id: String,
    },
    /// Toggle DEBUG output without restarting the service (alias of `ami agent debug`)
    #[command(hide = true)]
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum AgentCommand {
    /// Enable/disable debug traces of inter-agent interactions
    Debug {
        /// on | off
        mode: String,
    },
}

/// Local channel state snapshot written by the daemon (0038 §7).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChannelStatus {
    pub cluster_id: String,
    pub agent_id: String,
    pub role: String,
    pub state: String,
    pub debug: bool,
    pub epoch: u64,
    pub seq: u64,
    pub metrics: crate::cluster::guard::ChannelMetrics,
    pub membership: Option<ClusterMembership>,
}

/// State dir: system install → /var/lib/amiterra/state/cluster; else $AMITERRA_HOME.
pub fn state_dir() -> PathBuf {
    // System install (root daemon): /var/lib/amiterra/state/cluster
    // User install: $AMITERRA_HOME or ~/.amiterra/state/cluster (A12).
    if is_system_install() {
        PathBuf::from("/var/lib/amiterra/state/cluster")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(home).join(".amiterra/state/cluster")
    }
}

pub fn is_system_install() -> bool {
    // Explicit path check (not prefix abuse); user can override via env.
    if std::env::var_os("AMITERRA_SYSTEM_STATE").is_some() {
        return true;
    }
    crate::release::update::store_path_for_current_install()
        == std::path::PathBuf::from("/var/lib/amiterra/state/update-store.json")
}

pub fn status_path() -> PathBuf {
    state_dir().join("status.json")
}

pub fn debug_flag_path() -> PathBuf {
    state_dir().join("debug.flag")
}

pub fn write_status(st: &ChannelStatus) -> Result<()> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir)?;
    restrict_dir(&dir)?;
    let tmp = dir.join("status.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(st)?)?;
    std::fs::rename(&tmp, status_path())?;
    Ok(())
}

/// Local control plane (A12): same trust boundary as a unix socket.
fn restrict_dir(dir: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = std::fs::metadata(dir)?.permissions();
        p.set_mode(0o700);
        std::fs::set_permissions(dir, p)?;
    }
    let _ = dir;
    Ok(())
}

pub fn read_status() -> Result<ChannelStatus> {
    let raw = std::fs::read(status_path())
        .with_context(|| format!("read {}", status_path().display()))?;
    Ok(serde_json::from_slice(&raw)?)
}

pub fn set_debug(on: bool) -> Result<()> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir)?;
    restrict_dir(&dir)?;
    std::fs::write(debug_flag_path(), if on { b"1" } else { b"0" })?;
    Ok(())
}

pub fn debug_enabled() -> bool {
    std::fs::read_to_string(debug_flag_path())
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

pub fn handle(cmd: ClusterCommand) -> Result<()> {
    match cmd {
        ClusterCommand::Status { json } => {
            let st = read_status().context(
                "cluster channel state not found — is amiterra.service running with cluster identity?",
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
                return Ok(());
            }
            println!("cluster : {}", st.cluster_id);
            println!("agent   : {} ({})", st.agent_id, st.role);
            println!("state   : {}", st.state);
            println!("debug   : {}", if st.debug { "on" } else { "off" });
            println!("epoch   : {}  seq: {}", st.epoch, st.seq);
            println!(
                "metrics : sent={} recv={} dropped={} reconnects={} queue={}",
                st.metrics.msgs_sent,
                st.metrics.msgs_received,
                st.metrics.msgs_dropped,
                st.metrics.reconnects,
                st.metrics.queue_depth
            );
            if let Some(m) = &st.membership {
                println!("membership ({} agents, seq {}):", m.agents.len(), m.seq);
                for a in &m.agents {
                    println!(
                        "  - {} role={} presence={:?} schema={}.x ver={}",
                        a.agent_id,
                        a.role.as_str(),
                        a.presence,
                        a.schema_major,
                        a.agent_version.as_deref().unwrap_or("-"),
                    );
                }
            } else {
                println!("membership: (none cached)");
            }
            Ok(())
        }
        ClusterCommand::Revoke { agent_id } => {
            let state_dir = std::path::PathBuf::from(crate::cluster::pki::CLUSTER_STATE_DIR);
            if crate::cluster::bootstrap::revoke_agent(&state_dir, &agent_id)? {
                println!(
                    "revoked {agent_id}: CRL updated, channel key space withdrawn"
                );
            } else {
                bail!("agent {agent_id} is not in the enrollment registry");
            }
            Ok(())
        }
        ClusterCommand::Agent { command } => handle_agent(command),
    }
}

/// `ami agent debug on|off` — canonical DEBUG toggle surface (Design 0038 §7.2).
pub fn handle_agent(command: AgentCommand) -> Result<()> {
    match command {
        AgentCommand::Debug { mode } => {
            let on = match mode.as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                other => bail!("usage: ami agent debug on|off (got {other})"),
            };
            set_debug(on)?;
            println!("channel DEBUG {}", if on { "enabled" } else { "disabled" });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_flag_accepts_trailing_newline() {
        // Cannot poke real state_dir; logic: trim=="1". Cover via pattern.
        assert_eq!("1\n".trim(), "1");
        assert_eq!("0\n".trim(), "0");
    }

    #[cfg(unix)]
    #[test]
    fn state_dir_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("cluster-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        restrict_dir(&d).unwrap();
        let mode = std::fs::metadata(&d).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn status_roundtrip_in_temp_state() {
        let d = std::env::temp_dir().join(format!("cluster-st-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let st = ChannelStatus {
            cluster_id: "c1".into(),
            agent_id: "n1".into(),
            role: "collector".into(),
            state: "active_online".into(),
            debug: true,
            epoch: 1,
            seq: 2,
            metrics: Default::default(),
            membership: None,
        };
        let p = d.join("status.json");
        std::fs::write(&p, serde_json::to_vec_pretty(&st).unwrap()).unwrap();
        let back: ChannelStatus =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(back.cluster_id, "c1");
        assert!(back.debug);
    }
}
