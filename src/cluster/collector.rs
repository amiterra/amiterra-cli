//! Collector core (Design 0038 §6.2): authoritative membership, heartbeat
//! aggregation, membership publication. Only on control-plane nodes.

use std::collections::HashMap;
use std::time::Duration;

use crate::cluster::codec::{encode_payload, envelope, MembershipPayload};
use crate::cluster::envelope::{AntiReplay, Envelope, EnvelopeKind};
use crate::cluster::guard::ChannelMetrics;
use crate::cluster::identity::ClusterIdentity;
use crate::cluster::membership::{AgentInfo, ClusterMembership, Presence};
use crate::cluster::transport::{ChannelTransport, QoS};
use crate::cluster::{HEARTBEAT_INTERVAL_SECS, PRESENCE_UNREACHABLE_AFTER};

/// Keyspaces (0038 §4.3).
pub fn heartbeat_key(cluster_id: &str, agent_id: &str) -> String {
    format!("internal/{cluster_id}/agent/{agent_id}/heartbeat")
}

pub fn membership_key(cluster_id: &str) -> String {
    format!("internal/{cluster_id}/membership")
}

/// State of one member as tracked by the collector.
#[derive(Debug, Clone)]
pub struct MemberState {
    pub last_heartbeat: std::time::Instant,
    pub presence: Presence,
}

pub struct Collector {
    id: ClusterIdentity,
    membership: ClusterMembership,
    members: HashMap<String, MemberState>,
    anti_replay: AntiReplay,
    pub metrics: ChannelMetrics,
    epoch: u64,
    seq: u64,
    heartbeat_interval: Duration,
    joined_facts: Vec<String>, // agent_ids from join (authoritative set)
}

impl Collector {
    pub fn new(id: ClusterIdentity, epoch: u64) -> Self {
        debug_assert!(id.is_collector());
        let mut membership = ClusterMembership::new(id.cluster_id.clone(), id.agent_id.clone());
        membership.epoch = epoch;
        membership.upsert_agent(AgentInfo::new(id.agent_id.clone(), id.role));
        Self {
            id,
            membership,
            members: HashMap::new(),
            anti_replay: AntiReplay::new(),
            metrics: ChannelMetrics::default(),
            epoch,
            seq: 0,
            heartbeat_interval: Duration::from_secs(HEARTBEAT_INTERVAL_SECS),
            joined_facts: vec![],
        }
    }

    pub fn membership(&self) -> &ClusterMembership {
        &self.membership
    }

    pub fn identity(&self) -> &ClusterIdentity {
        &self.id
    }

    /// Register a join fact (0038 §3.1): unique agent_id enforcement (§3.1).
    /// Only worker role may join; the collector is this instance (Q3).
    pub fn accept_join(&mut self, agent_id: &str, role: crate::cluster::identity::AgentRole) -> Result<(), String> {
        if role != crate::cluster::identity::AgentRole::Worker {
            return Err("only worker role may join; collector is the local agent".into());
        }
        if self.joined_facts.iter().any(|a| a == agent_id) {
            return Err(format!("agent_id {agent_id} already joined"));
        }
        if agent_id.is_empty() {
            return Err("empty agent_id".into());
        }
        self.joined_facts.push(agent_id.to_string());
        self.membership.upsert_agent(AgentInfo::new(agent_id, role));
        self.members.insert(
            agent_id.to_string(),
            MemberState {
                last_heartbeat: std::time::Instant::now(),
                presence: Presence::Recent,
            },
        );
        Ok(())
    }

    /// Handle inbound envelope (already mTLS-authenticated at transport).
    pub fn handle_inbound(&mut self, env: &Envelope) -> CollectorEffect {
        if env.cluster_id != self.id.cluster_id {
            return CollectorEffect::Rejected("foreign cluster_id".into());
        }
        // R15 / 0038 §3.2: stale snapshots must not resurrect.
        if env.is_expired_at(now_ms()) {
            self.metrics.msgs_dropped += 1;
            return CollectorEffect::Rejected("expired".into());
        }
        // Unknown senders must not occupy the anti-replay map (R18a):
        // only joined agents get (epoch,seq) tracking.
        if matches!(env.kind, EnvelopeKind::Heartbeat | EnvelopeKind::Leave)
            && self.membership.agent(&env.agent_id).is_none()
        {
            self.metrics.msgs_dropped += 1;
            return CollectorEffect::Rejected("unknown agent_id".into());
        }
        if !self.anti_replay.accept(env) {
            self.metrics.msgs_dropped += 1;
            return CollectorEffect::Rejected("replay".into());
        }
        self.metrics.msgs_received += 1;
        match env.kind {
            EnvelopeKind::Heartbeat => self.on_heartbeat(env),
            // Membership from workers is not accepted (A4).
            EnvelopeKind::Membership => {
                CollectorEffect::Rejected("membership only from collector".into())
            }
            EnvelopeKind::Leave => self.on_leave(env),
            _ => CollectorEffect::Ignored,
        }
    }

    /// Explicit leave (R10): mark Left and drop from membership.
    fn on_leave(&mut self, env: &Envelope) -> CollectorEffect {
        if self.membership.agent(&env.agent_id).is_none() {
            return CollectorEffect::Rejected("unknown agent_id".into());
        }
        self.membership.mark_presence(&env.agent_id, Presence::Left);
        self.membership.remove_left(&env.agent_id);
        self.members.remove(&env.agent_id);
        CollectorEffect::Accepted
    }

    fn on_heartbeat(&mut self, env: &Envelope) -> CollectorEffect {
        if env.role != crate::cluster::identity::AgentRole::Worker {
            self.metrics.msgs_dropped += 1;
            return CollectorEffect::Rejected("heartbeat must be from worker role".into());
        }
        self.members.insert(
            env.agent_id.clone(),
            MemberState {
                last_heartbeat: std::time::Instant::now(),
                presence: Presence::Recent,
            },
        );
        self.membership.mark_presence(&env.agent_id, Presence::Recent);
        CollectorEffect::Accepted
    }

    /// Periodic tick: presence timeouts + membership republish (R8, §6.2).
    pub fn tick(&mut self, now: std::time::Instant) -> Option<Envelope> {
        let hb = self.heartbeat_interval;
        let limit = hb * PRESENCE_UNREACHABLE_AFTER;
        let mut changed = false;
        for (aid, st) in self.members.iter_mut() {
            if st.presence == Presence::Recent && now.duration_since(st.last_heartbeat) > limit {
                st.presence = Presence::Unreachable;
                self.membership.mark_presence(aid, Presence::Unreachable);
                changed = true;
            }
        }
        // Periodic refresh even without changes (R8).
        let _ = changed;
        self.seq += 1;
        let next_seq = self.seq;
        // Build snapshot *before* mutating membership.seq so an encode
        // failure cannot leave payload/seq inconsistent.
        let mut snapshot = self.membership.clone();
        snapshot.epoch = self.epoch;
        snapshot.seq = next_seq;
        snapshot.updated_at_utc = now_ms();
        let payload = match encode_payload(&MembershipPayload {
            membership: snapshot.clone(),
        }) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("membership encode failed: {e} — skip publish");
                self.seq = self.seq.saturating_sub(1);
                return None;
            }
        };
        self.membership.epoch = snapshot.epoch;
        self.membership.seq = snapshot.seq;
        self.membership.updated_at_utc = snapshot.updated_at_utc;
        let env = envelope(
            EnvelopeKind::Membership,
            &self.id,
            self.epoch,
            self.seq,
            (self.heartbeat_interval.as_millis() as u32) * 2,
            now_ms(),
            payload,
        );
        Some(env)
    }

    /// Publish membership via transport.
    pub async fn publish_membership(&mut self, transport: &dyn ChannelTransport) -> Result<(), crate::cluster::transport::TransportError> {
        let Some(env) = self.tick(std::time::Instant::now()) else {
            return Ok(());
        };
        let key = membership_key(&self.id.cluster_id);
        self.metrics.msgs_sent += 1;
        transport.publish(&key, env, QoS::Reliable).await
    }

    /// Local view for `ami cluster status` (R19).
    pub fn status_view(&self) -> ClusterMembership {
        self.membership.clone()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CollectorEffect {
    Accepted,
    Rejected(String),
    Ignored,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::identity::{AgentRole, ClusterIdentity};
    use crate::cluster::transport::MockTransport;

    fn collector() -> Collector {
        let mut c = Collector::new(ClusterIdentity::collector("c1", "n1", "tls://x:1"), 1);
        c.accept_join("n2", AgentRole::Worker).unwrap();
        c
    }

    fn hb(agent: &str, epoch: u64, seq: u64) -> Envelope {
        envelope(
            EnvelopeKind::Heartbeat,
            &ClusterIdentity::worker("c1", agent, "e", "n1"),
            epoch,
            seq,
            60000,
            now_ms(),
            vec![],
        )
    }

    #[test]
    fn unknown_agent_does_not_consume_anti_replay_slot() {
        let mut c = collector();
        // spoofed senders must not fill the anti-replay map
        for i in 0..200 {
            let mut e = hb("spoof", 1, i);
            e.agent_id = format!("spoof-{i}");
            let _ = c.handle_inbound(&e);
        }
        // a legitimate late joiner must still be accepted
        c.accept_join("n9", AgentRole::Worker).unwrap();
        assert_eq!(c.handle_inbound(&hb("n9", 1, 1)), CollectorEffect::Accepted);
    }

    #[test]
    fn leave_removes_agent_from_membership() {
        let mut c = collector(); // already joined n2
        assert!(c.membership.agent("n2").is_some());
        let mut e = hb("n2", 1, 2);
        e.kind = EnvelopeKind::Leave;
        assert_eq!(c.handle_inbound(&e), CollectorEffect::Accepted);
        assert!(c.membership.agent("n2").is_none());
    }

    #[test]
    fn rejects_heartbeat_from_non_worker_role() {
        let mut c = collector();
        let mut e = hb("n2", 1, 1);
        e.role = crate::cluster::identity::AgentRole::Collector;
        assert!(matches!(c.handle_inbound(&e), CollectorEffect::Rejected(_)));
    }

    #[test]
    fn rejects_expired_heartbeat() {
        let mut c = collector();
        let mut e = hb("n2", 1, 1);
        e.sent_at_utc = now_ms().saturating_sub(120_000);
        assert!(matches!(c.handle_inbound(&e), CollectorEffect::Rejected(_)));
    }

    #[test]
    fn heartbeat_updates_presence() {
        let mut c = collector();
        assert_eq!(c.handle_inbound(&hb("n2", 1, 1)), CollectorEffect::Accepted);
        assert_eq!(
            c.membership.agent("n2").unwrap().presence,
            Presence::Recent
        );
    }

    #[test]
    fn rejects_unknown_agent() {
        let mut c = collector();
        assert!(matches!(c.handle_inbound(&hb("evil", 1, 1)), CollectorEffect::Rejected(_)));
    }

    #[test]
    fn rejects_replay() {
        let mut c = collector();
        assert_eq!(c.handle_inbound(&hb("n2", 1, 1)), CollectorEffect::Accepted);
        assert!(matches!(c.handle_inbound(&hb("n2", 1, 1)), CollectorEffect::Rejected(_)));
    }

    #[test]
    fn rejects_worker_membership_publish() {
        let mut c = collector();
        let mut env = hb("n2", 1, 1);
        env.kind = EnvelopeKind::Membership;
        assert!(matches!(c.handle_inbound(&env), CollectorEffect::Rejected(_)));
    }

    #[test]
    fn presence_timeout_marks_unreachable_not_removed() {
        let mut c = collector();
        c.heartbeat_interval = Duration::from_millis(1);
        c.handle_inbound(&hb("n2", 1, 1));
        std::thread::sleep(Duration::from_millis(10));
        c.tick(std::time::Instant::now());
        assert!(c.membership.agent("n2").is_some());
        assert_eq!(
            c.membership.agent("n2").unwrap().presence,
            Presence::Unreachable
        );
    }

    #[test]
    fn join_rejects_duplicate_agent_id() {
        let mut c = collector();
        assert!(c.accept_join("n2", AgentRole::Worker).is_err());
    }

    #[test]
    fn join_rejects_collector_role_and_empty_id() {
        let mut c = collector();
        assert!(c.accept_join("n9", AgentRole::Collector).is_err());
        assert!(c.accept_join("", AgentRole::Worker).is_err());
    }

    #[tokio::test]
    async fn publish_membership_hits_transport() {
        let mut c = collector();
        let t = MockTransport::new();
        let mut sub = t.subscribe("internal/c1/membership").await.unwrap();
        c.publish_membership(&t).await.unwrap();
        assert!(matches!(
            sub.rx.recv().await,
            Some(crate::cluster::transport::ChannelEvent::Message(_))
        ));
    }
}
