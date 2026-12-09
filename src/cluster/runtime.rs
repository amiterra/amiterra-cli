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
use crate::cluster::identity::ClusterIdentity;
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
    /// Load from the first *existing* candidate. A file that exists but is
    /// invalid is a hard error (do not silently fall through).
    pub fn load_default() -> Result<Option<Self>, String> {
        let candidates = [
            PathBuf::from("/etc/amiterra/cluster-identity.yaml"),
            {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                PathBuf::from(home).join(".amiterra/cluster-identity.yaml")
            },
        ];
        for p in &candidates {
            if p.exists() {
                return Self::load(p).map(Some);
            }
        }
        Ok(None)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_yaml::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn to_identity(&self) -> Result<ClusterIdentity, String> {
        if self.cluster_id.is_empty() || self.agent_id.is_empty() {
            return Err("cluster_id/agent_id must be non-empty".into());
        }
        if self.collector_endpoint.is_empty() {
            return Err("collector_endpoint must be non-empty".into());
        }
        match self.role.as_str() {
            "collector" => Ok(ClusterIdentity::collector(
                &self.cluster_id,
                &self.agent_id,
                &self.collector_endpoint,
            )),
            "worker" => {
                // Worker must know its collector explicitly (R3) — never
                // default to self.
                let collector_agent_id = self
                    .collector_agent_id
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or("worker requires collector_agent_id")?;
                Ok(ClusterIdentity::worker(
                    &self.cluster_id,
                    &self.agent_id,
                    &self.collector_endpoint,
                    collector_agent_id,
                ))
            }
            other => Err(format!(
                "invalid role {other:?}: expected collector|worker"
            )),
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
    if let Err(e) = write_status(&st) {
        tracing::warn!("channel status persist failed: {e}");
    }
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
    match ClusterIdentityFile::load_default() {
        Ok(None) => false,
        Ok(Some(file)) => match file.to_identity() {
            Ok(id) => {
                let interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);
                tokio::spawn(run_worker_channel(id, debug, interval));
                true
            }
            Err(e) => {
                tracing::error!("cluster identity invalid: {e}");
                false
            }
        },
        Err(e) => {
            tracing::error!("cluster identity file unreadable: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_requires_explicit_collector_agent_id() {
        let f = ClusterIdentityFile {
            cluster_id: "c".into(),
            agent_id: "n2".into(),
            role: "worker".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: None,
        };
        assert!(f.to_identity().is_err());
    }

    #[test]
    fn worker_identity_carries_collector() {
        let f = ClusterIdentityFile {
            cluster_id: "c".into(),
            agent_id: "n2".into(),
            role: "worker".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: Some("n1".into()),
        };
        let id = f.to_identity().unwrap();
        assert_eq!(id.collector_agent_id, "n1");
    }

    #[test]
    fn invalid_role_rejected() {
        let f = ClusterIdentityFile {
            cluster_id: "c".into(),
            agent_id: "n1".into(),
            role: "Collctor".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: None,
        };
        assert!(f.to_identity().is_err());
    }

    #[test]
    fn empty_fields_rejected() {
        let f = ClusterIdentityFile {
            cluster_id: String::new(),
            agent_id: "n1".into(),
            role: "collector".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: None,
        };
        assert!(f.to_identity().is_err());
    }
}
