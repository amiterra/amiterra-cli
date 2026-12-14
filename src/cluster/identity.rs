//! Cluster identity (Design 0038 §2): labels + role, backed by mTLS.

use serde::{Deserialize, Serialize};

/// Role of an agent inside its cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    /// Control-plane node: the one collector for this cluster (Q3).
    Collector,
    /// Any other node; talks only to the collector.
    Worker,
}

impl AgentRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentRole::Collector => "collector",
            AgentRole::Worker => "worker",
        }
    }

    /// Parse a role name as it appears in certificate subjects (OU) and
    /// identity files.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "collector" => Ok(AgentRole::Collector),
            "worker" => Ok(AgentRole::Worker),
            other => anyhow::bail!("unknown agent role '{other}' — use `collector` or `worker`"),
        }
    }
}

/// Identity of one agent. Labels are *claims*; authentication is mTLS
/// (Design 0038 §2.1): certs are bound to (cluster_id, agent_id, role).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterIdentity {
    pub cluster_id: String,
    pub agent_id: String,
    pub role: AgentRole,
    /// Expected collector endpoint (workers) or self endpoint (collector).
    pub collector_endpoint: String,
    /// Collector agent_id as known from join (workers) or self (collector).
    pub collector_agent_id: String,
}

impl ClusterIdentity {
    /// Worker identity created at join (Design 0038 §3.1).
    pub fn worker(
        cluster_id: impl Into<String>,
        agent_id: impl Into<String>,
        collector_endpoint: impl Into<String>,
        collector_agent_id: impl Into<String>,
    ) -> Self {
        Self {
            cluster_id: cluster_id.into(),
            agent_id: agent_id.into(),
            role: AgentRole::Worker,
            collector_endpoint: collector_endpoint.into(),
            collector_agent_id: collector_agent_id.into(),
        }
    }

    /// Collector identity on the control-plane node.
    pub fn collector(
        cluster_id: impl Into<String>,
        agent_id: impl Into<String>,
        endpoint: impl Into<String>,
    ) -> Self {
        let agent_id: String = agent_id.into();
        Self {
            cluster_id: cluster_id.into(),
            agent_id: agent_id.clone(),
            role: AgentRole::Collector,
            collector_endpoint: endpoint.into(),
            collector_agent_id: agent_id,
        }
    }

    pub fn is_collector(&self) -> bool {
        self.role == AgentRole::Collector
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_and_collector_shapes() {
        let w = ClusterIdentity::worker("c1", "n2", "tls://10.0.0.1:17447", "n1");
        assert!(!w.is_collector());
        assert_eq!(w.collector_agent_id, "n1");
        let c = ClusterIdentity::collector("c1", "n1", "tls://10.0.0.1:17447");
        assert!(c.is_collector());
        assert_eq!(c.agent_id, c.collector_agent_id);
    }
}
