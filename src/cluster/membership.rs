//! Cluster membership and worker-side cache (Design 0038 §3.2).

use serde::{Deserialize, Serialize};

use crate::cluster::identity::AgentRole;

/// Presence state relative to the collector (0038 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    /// Heartbeats recently observed.
    #[default]
    Recent,
    /// No heartbeat for `PRESENCE_UNREACHABLE_AFTER` intervals; still listed
    /// in membership (R7 — structure must not flicker).
    Unreachable,
    /// Explicitly left / removed.
    Left,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub agent_id: String,
    pub role: AgentRole,
    pub schema_major: u16,
    #[serde(default)]
    pub cert_not_after: Option<u64>,
    /// Optional routing hint; not required for star topology (workers→collector).
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default)]
    pub presence: Presence,
    /// Software version of the agent (A14) — filled from its heartbeats.
    #[serde(default)]
    pub agent_version: Option<String>,
}

impl AgentInfo {
    pub fn new(agent_id: impl Into<String>, role: AgentRole) -> Self {
        Self {
            agent_id: agent_id.into(),
            role,
            schema_major: crate::cluster::codec::CODEC_SCHEMA.major,
            cert_not_after: None,
            addr: None,
            presence: Presence::Recent,
            agent_version: None,
        }
    }
}

/// Authoritative cluster structure (collector) / cached copy (workers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMembership {
    pub schema_major: u16,
    pub cluster_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub updated_at_utc: u64,
    pub agents: Vec<AgentInfo>,
    pub collector_agent_id: String,
    #[serde(default)]
    pub collector_addr: Option<String>,
}

impl ClusterMembership {
    pub fn new(cluster_id: impl Into<String>, collector_agent_id: impl Into<String>) -> Self {
        Self {
            schema_major: crate::cluster::codec::CODEC_SCHEMA.major,
            cluster_id: cluster_id.into(),
            epoch: 0,
            seq: 0,
            updated_at_utc: 0,
            agents: vec![],
            collector_agent_id: collector_agent_id.into(),
            collector_addr: None,
        }
    }

    /// Insert or replace agent by id (unique `agent_id` — 0038 §3.1).
    pub fn upsert_agent(&mut self, info: AgentInfo) -> bool {
        match self.agents.iter_mut().find(|a| a.agent_id == info.agent_id) {
            Some(slot) => {
                *slot = info;
                false
            }
            None => {
                self.agents.push(info);
                true
            }
        }
    }

    pub fn mark_presence(&mut self, agent_id: &str, presence: Presence) {
        if let Some(a) = self.agents.iter_mut().find(|a| a.agent_id == agent_id) {
            a.presence = presence;
        }
    }

    /// Remove only on explicit leave (never on unreachable — R7).
    pub fn remove_left(&mut self, agent_id: &str) -> bool {
        let before = self.agents.len();
        self.agents.retain(|a| a.agent_id != agent_id);
        self.agents.len() != before
    }

    pub fn agent(&self, agent_id: &str) -> Option<&AgentInfo> {
        self.agents.iter().find(|a| a.agent_id == agent_id)
    }
}

/// Bounded disk-backed cache of the last membership snapshot (workers, Q5).
#[derive(Debug)]
pub struct MembershipCache {
    path: PathBufStore,
    max_bytes: usize,
}

#[derive(Debug)]
struct PathBufStore(std::path::PathBuf);

impl MembershipCache {
    pub fn new(path: impl Into<std::path::PathBuf>, max_bytes: usize) -> Self {
        Self {
            path: PathBufStore(path.into()),
            max_bytes,
        }
    }

    pub fn load(&self) -> Option<ClusterMembership> {
        let raw = std::fs::read(&self.path.0).ok()?;
        if raw.len() > self.max_bytes {
            return None;
        }
        postcard::from_bytes(&raw).ok()
    }

    /// Atomic write (temp + rename) — no torn files (0038 §5.2).
    pub fn save(&self, m: &ClusterMembership) -> std::io::Result<()> {
        let raw = postcard::to_allocvec(m).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
        })?;
        if raw.len() > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "membership cache exceeds max_bytes",
            ));
        }
        if let Some(dir) = self.path.0.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.0.with_extension("tmp");
        std::fs::write(&tmp, &raw)?;
        std::fs::rename(&tmp, &self.path.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn upsert_unique_agent_id() {
        let mut m = ClusterMembership::new("c", "n1");
        assert!(m.upsert_agent(AgentInfo::new("n1", AgentRole::Collector)));
        assert!(!m.upsert_agent(AgentInfo::new("n1", AgentRole::Collector)));
        assert!(m.upsert_agent(AgentInfo::new("n2", AgentRole::Worker)));
        assert_eq!(m.agents.len(), 2);
    }

    #[test]
    fn unreachable_stays_in_membership() {
        let mut m = ClusterMembership::new("c", "n1");
        m.upsert_agent(AgentInfo::new("n2", AgentRole::Worker));
        m.mark_presence("n2", Presence::Unreachable);
        assert!(m.agent("n2").is_some());
        assert_eq!(m.agent("n2").unwrap().presence, Presence::Unreachable);
    }

    #[test]
    fn left_removed() {
        let mut m = ClusterMembership::new("c", "n1");
        m.upsert_agent(AgentInfo::new("n2", AgentRole::Worker));
        m.mark_presence("n2", Presence::Left);
        m.remove_left("n2");
        assert!(m.agent("n2").is_none());
    }

    #[test]
    fn cache_roundtrip_atomic() {
        let d = tempdir().unwrap();
        let cache = MembershipCache::new(d.path().join("m.bin"), 1024 * 1024);
        let mut m = ClusterMembership::new("c1", "n1");
        m.seq = 7;
        cache.save(&m).unwrap();
        assert_eq!(cache.load().unwrap().seq, 7);
    }
}
