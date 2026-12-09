//! Daemon integration: run the cluster agent channel if identity exists.
//!
//! Identity file (written by join/init):
//!   /etc/amiterra/cluster-identity.yaml  or  $AMITERRA_HOME/cluster-identity.yaml
//!
//! Fields: cluster_id, agent_id, role, collector_endpoint, collector_agent_id.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cluster::cli::{write_status, ChannelStatus};
use crate::cluster::diag::DebugSwitch;
use crate::cluster::identity::{AgentRole, ClusterIdentity};
use crate::cluster::worker::Worker;
use crate::cluster::HEARTBEAT_INTERVAL_SECS;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterIdentityFile {
    pub cluster_id: String,
    pub agent_id: String,
    pub role: String,
    pub collector_endpoint: String,
    #[serde(default)]
    pub collector_agent_id: Option<String>,
}

impl ClusterIdentityFile {
    pub fn load_default() -> Option<Self> {
        let candidates = [
            PathBuf::from("/etc/amiterra/cluster-identity.yaml"),
            {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                PathBuf::from(home).join(".amiterra/cluster-identity.yaml")
            },
        ];
        candidates.iter().find_map(|p| Self::load(p).ok())
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_yaml::from_str(&raw).map_err(|e| e.to_string())
    }

    pub fn to_identity(&self) -> ClusterIdentity {
        let collector_agent_id = self
            .collector_agent_id
            .clone()
            .unwrap_or_else(|| self.agent_id.clone());
        if self.role == "collector" {
            ClusterIdentity::collector(
                &self.cluster_id,
                &self.agent_id,
                &self.collector_endpoint,
            )
        } else {
            ClusterIdentity::worker(
                &self.cluster_id,
                &self.agent_id,
                &self.collector_endpoint,
                collector_agent_id,
            )
        }
    }
}

/// Persist a minimal status snapshot (for `ami cluster status`).
pub fn persist_status(
    id: &ClusterIdentity,
    state: &str,
    epoch: u64,
    seq: u64,
    debug: bool,
    membership: Option<crate::cluster::membership::ClusterMembership>,
    metrics: crate::cluster::guard::ChannelMetrics,
) {
    let st = ChannelStatus {
        cluster_id: id.cluster_id.clone(),
        agent_id: id.agent_id.clone(),
        role: id.role.as_str().to_string(),
        state: state.to_string(),
        debug,
        epoch,
        seq,
        metrics,
        membership,
    };
    let _ = write_status(&st);
}

/// Background worker loop: heartbeat + status persist (no Zenoh yet —
/// transport is injected in tests; production uses Zenoh backend).
pub async fn run_worker_channel(
    id: ClusterIdentity,
    debug: DebugSwitch,
    interval: Duration,
) {
    let mut worker = Worker::new(id.clone(), crate::cluster::cli::state_dir().join("membership.bin"));
    worker.load_cache();
    worker.mark_joined();
    debug.log(&crate::cluster::diag::trace_interaction(
        "->",
        "worker-start",
        &id.cluster_id,
        &id.agent_id,
        worker.boot_epoch(),
        0,
    ));
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let debug_on = crate::cluster::cli::debug_enabled();
        if debug_on {
            debug.enable();
        } else {
            debug.disable();
        }
        // Without a live transport, persist heartbeat state locally so
        // `ami cluster status` works offline (Q5).
        match worker.heartbeat() {
            Ok(env) => {
                debug.log(&crate::cluster::diag::trace_interaction(
                    "->",
                    "heartbeat",
                    &env.cluster_id,
                    &env.agent_id,
                    env.epoch,
                    env.seq,
                ));
            }
            Err(e) => debug.log(&format!("heartbeat skipped: {e}")),
        }
        persist_status(
            worker.identity(),
            match worker.state() {
                crate::cluster::worker::WorkerState::Pending => "pending",
                crate::cluster::worker::WorkerState::ActiveOnline => "active_online",
                crate::cluster::worker::WorkerState::ActiveOffline => "active_offline",
            },
            worker.boot_epoch(),
            0,
            debug.enabled(),
            worker.membership().cloned(),
            worker.metrics.clone(),
        );
    }
}

/// Spawn channel runtime if identity file present. Never panics.
pub fn spawn_if_configured(debug: DebugSwitch) -> bool {
    let Some(file) = ClusterIdentityFile::load_default() else {
        return false;
    };
    let id = file.to_identity();
    let interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);
    tokio::spawn(run_worker_channel(id, debug, interval));
    true
}
