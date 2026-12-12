//! Collector core (Design 0038 §6.2): authoritative membership, heartbeat
//! aggregation, membership publication. Only on control-plane nodes.

use std::collections::HashMap;
use std::time::Duration;

use crate::cluster::codec::envelope;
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

/// Subscription prefix covering every agent heartbeat (and its `leave`).
pub fn heartbeat_prefix(cluster_id: &str) -> String {
    format!("internal/{cluster_id}/agent/*/heartbeat")
}

/// State of one member as tracked by the collector.
#[derive(Debug, Clone)]
pub struct MemberState {
    pub last_heartbeat: std::time::Instant,
    pub presence: Presence,
    rate: RateWindow,
}

/// Hard inbound budget per agent (A6): steady-state heartbeats are 2/min;
/// 60/min absorbs legitimate bursts (leave, reconnect storms) while bounding
/// a flooding agent's share of collector CPU and queue. Excess is dropped
/// and counted, never queued.
pub const AGENT_MSGS_PER_MINUTE: u32 = 60;

#[derive(Debug, Clone)]
struct RateWindow {
    window_start: std::time::Instant,
    count: u32,
}

impl RateWindow {
    fn new() -> Self {
        Self {
            window_start: std::time::Instant::now(),
            count: 0,
        }
    }

    /// Count one message; false when the per-minute budget is exhausted.
    fn allow(&mut self, now: std::time::Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(60) {
            self.window_start = now;
            self.count = 0;
        }
        self.count += 1;
        self.count <= AGENT_MSGS_PER_MINUTE
    }
}

impl MemberState {
    fn new() -> Self {
        Self {
            last_heartbeat: std::time::Instant::now(),
            presence: Presence::Recent,
            rate: RateWindow::new(),
        }
    }
}

/// Cadence cap for membership snapshots (0038 §5.2: event-driven, with a
/// periodic refresh at most once per five minutes — never per tick).
pub const MEMBERSHIP_REFRESH: Duration = Duration::from_secs(300);
/// After a router (re)build, sessions reconnect and re-declare their
/// subscriptions for a few seconds — republish the snapshot on every tick
/// throughout this window so late declarers still receive it.
pub const MEMBERSHIP_REBUILD_GRACE: Duration = Duration::from_secs(90);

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
    /// Last membership publish (cadence control).
    last_publish: Option<std::time::Instant>,
    /// Structure fingerprint of the last publish (change detection).
    last_fingerprint: Option<u64>,
    /// RSS leak detector (R18b).
    rss: crate::cluster::guard::RssWatch,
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
            last_publish: None,
            last_fingerprint: None,
            rss: crate::cluster::guard::RssWatch::new(crate::cluster::RSS_COLLECTOR_BUDGET),
        }
    }

    /// Feed an RSS sample into the leak detector (R18b).
    pub fn observe_rss(&mut self) -> bool {
        match crate::cluster::guard::read_rss_bytes() {
            Some(bytes) => self.rss.sample(bytes),
            None => false,
        }
    }

    /// Cheap structure fingerprint (ids + presence + roles + versions) —
    /// publish on change, not on every tick (R8/0038 §5.2).
    fn membership_fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for a in &self.membership.agents {
            a.agent_id.hash(&mut h);
            a.presence.hash(&mut h);
            a.role.hash(&mut h);
            a.agent_version.hash(&mut h);
        }
        self.membership.collector_agent_id.hash(&mut h);
        h.finish()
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
        self.members.insert(agent_id.to_string(), MemberState::new());
        Ok(())
    }

    /// Reconcile membership with the enrollment registry — the join
    /// authority (certificates are only issued into it). Newly enrolled
    /// agents are joined; agents missing from the registry (revoked) are
    /// removed from membership.
    pub fn sync_enrolled(&mut self, enrolled: &[String]) {
        for id in enrolled {
            if self.membership.agent(id).is_none() {
                let _ = self.accept_join(id, crate::cluster::identity::AgentRole::Worker);
            }
        }
        let gone: Vec<String> = self
            .membership
            .agents
            .iter()
            .map(|a| a.agent_id.clone())
            .filter(|id| *id != self.membership.collector_agent_id && !enrolled.contains(id))
            .collect();
        for id in gone {
            self.membership.mark_presence(&id, crate::cluster::membership::Presence::Left);
            self.membership.remove_left(&id);
            self.members.remove(&id);
            // Release the id and its AntiReplay slot so a later
            // re-enrollment can join again.
            self.joined_facts.retain(|a| a != &id);
            self.anti_replay.forget(&id);
        }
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
        // Per-agent inbound budget (A6): a flooding agent is cut at the door.
        if matches!(env.kind, EnvelopeKind::Heartbeat | EnvelopeKind::Leave) {
            let now = std::time::Instant::now();
            let over = match self.members.get_mut(&env.agent_id) {
                Some(st) => !st.rate.allow(now),
                None => false,
            };
            if over {
                self.metrics.msgs_dropped += 1;
                return CollectorEffect::Rejected("rate limit".into());
            }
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

    /// Explicit leave (R10): mark Left and drop from membership. The id is
    /// released so the agent can rejoin later (reinstall / re-enrollment).
    fn on_leave(&mut self, env: &Envelope) -> CollectorEffect {
        if self.membership.agent(&env.agent_id).is_none() {
            return CollectorEffect::Rejected("unknown agent_id".into());
        }
        self.membership.mark_presence(&env.agent_id, Presence::Left);
        self.membership.remove_left(&env.agent_id);
        self.members.remove(&env.agent_id);
        self.joined_facts.retain(|a| a != &env.agent_id);
        self.anti_replay.forget(&env.agent_id);
        CollectorEffect::Accepted
    }

    fn on_heartbeat(&mut self, env: &Envelope) -> CollectorEffect {
        if env.role != crate::cluster::identity::AgentRole::Worker {
            self.metrics.msgs_dropped += 1;
            return CollectorEffect::Rejected("heartbeat must be from worker role".into());
        }
        let st = self
            .members
            .entry(env.agent_id.clone())
            .or_insert_with(MemberState::new);
        st.last_heartbeat = std::time::Instant::now();
        st.presence = Presence::Recent;
        self.membership.mark_presence(&env.agent_id, Presence::Recent);
        // Record the agent's software version (A14) when the payload carries
        // it — a version change is a structure change (see the fingerprint).
        if let Ok(h) = crate::cluster::fbs_wire::decode_heartbeat(&env.payload)
            && !h.agent_version.is_empty()
            && let Some(info) = self
                .membership
                .agents
                .iter_mut()
                .find(|a| a.agent_id == env.agent_id)
            && info.agent_version.as_deref() != Some(h.agent_version.as_str())
        {
            info.agent_version = Some(h.agent_version);
        }
        CollectorEffect::Accepted
    }

    /// Force the next [`Collector::tick`] to publish a membership snapshot
    /// regardless of the refresh cap — used after a router rebuild, when
    /// connected workers may have missed the last change-publish.
    pub fn force_republish(&mut self) {
        self.last_fingerprint = None;
        self.last_publish = None;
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
        // Cadence: publish on structure change, or when the refresh window
        // (5 min) elapses — a plain heartbeat never forces a republish.
        let fingerprint = self.membership_fingerprint();
        let due = self
            .last_publish
            .map(|t| now.duration_since(t) >= MEMBERSHIP_REFRESH)
            .unwrap_or(true);
        if !changed && !due && self.last_fingerprint == Some(fingerprint) {
            return None;
        }
        self.seq += 1;
        let next_seq = self.seq;
        // Build snapshot *before* mutating membership.seq so an encode
        // failure cannot leave payload/seq inconsistent.
        let mut snapshot = self.membership.clone();
        snapshot.epoch = self.epoch;
        snapshot.seq = next_seq;
        snapshot.updated_at_utc = now_ms();
        // FlatBuffers on the wire (R11); ordering truth stays in the envelope.
        let payload = crate::cluster::fbs_wire::encode_membership(&snapshot);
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
        self.last_publish = Some(now);
        self.last_fingerprint = Some(fingerprint);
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
    fn heartbeat_records_agent_version() {
        let mut c = collector(); // n2 joined
        let mut e = hb("n2", 1, 1);
        e.payload = crate::cluster::fbs_wire::encode_heartbeat(
            &crate::cluster::fbs_wire::HeartbeatWire {
                status: "ok".into(),
                uptime_s: 42,
                agent_version: "0.1.3".into(),
            },
        );
        assert_eq!(c.handle_inbound(&e), CollectorEffect::Accepted);
        assert_eq!(
            c.membership.agent("n2").and_then(|a| a.agent_version.as_deref()),
            Some("0.1.3"),
            "the agent's software version lands in the structure (A14)"
        );
    }

    #[test]
    fn agent_can_rejoin_after_leave_and_revoke() {
        let mut c = Collector::new(ClusterIdentity::collector("c1", "n1", "tls://x:1"), 1);
        // Join → leave (graceful shutdown).
        c.sync_enrolled(&["n2".into()]);
        let mut e = hb("n2", 1, 1);
        e.kind = EnvelopeKind::Leave;
        assert_eq!(c.handle_inbound(&e), CollectorEffect::Accepted);
        assert!(c.membership.agent("n2").is_none());
        // Re-enrollment (registry gains the agent again) must fully restore
        // it — a leave/revoke may not permanently blacklist the agent_id.
        c.sync_enrolled(&["n2".into()]);
        assert!(
            c.membership.agent("n2").is_some(),
            "rejoin after leave must restore membership"
        );
        assert_eq!(c.handle_inbound(&hb("n2", 2, 1)), CollectorEffect::Accepted);

        // Same for the revoke path: registry entry gone, then re-enrolled.
        c.sync_enrolled(&[]);
        assert!(c.membership.agent("n2").is_none());
        c.sync_enrolled(&["n2".into()]);
        assert!(
            c.membership.agent("n2").is_some(),
            "rejoin after revoke must restore membership"
        );
    }

    #[test]
    fn flooding_agent_is_rate_limited() {
        let mut c = collector(); // n2 joined
        let mut accepted = 0u32;
        let mut limited = 0u32;
        for seq in 1..=(AGENT_MSGS_PER_MINUTE + 10) {
            match c.handle_inbound(&hb("n2", 1, seq as u64)) {
                CollectorEffect::Accepted => accepted += 1,
                CollectorEffect::Rejected(_) => limited += 1,
                _ => {}
            }
        }
        assert_eq!(accepted, AGENT_MSGS_PER_MINUTE, "budget is exact");
        assert_eq!(limited, 10, "excess floods are dropped at the door (A6)");
    }

    #[test]
    fn force_republish_bypasses_the_refresh_cap() {
        let mut c = Collector::new(ClusterIdentity::collector("c1", "n1", "tls://x:1"), 1);
        let now = std::time::Instant::now();
        assert!(c.tick(now).is_some(), "first snapshot publishes");
        assert!(c.tick(now).is_none(), "no change within refresh — quiet");
        c.force_republish();
        assert!(c.tick(now).is_some(), "forced republish publishes again");
    }

    #[test]
    fn sync_enrolled_joins_registry_agents_and_drops_revoked() {
        let mut c = Collector::new(ClusterIdentity::collector("c1", "n1", "tls://x:1"), 1);
        // Enrolled agents are joined by the registry alone (the join
        // authority): their heartbeats must be accepted.
        c.sync_enrolled(&["n2".into(), "n3".into()]);
        assert!(c.membership.agent("n2").is_some());
        assert_eq!(c.handle_inbound(&hb("n2", 1, 1)), CollectorEffect::Accepted);
        // Idempotent re-sync changes nothing.
        c.sync_enrolled(&["n2".into(), "n3".into()]);
        assert_eq!(c.handle_inbound(&hb("n2", 1, 2)), CollectorEffect::Accepted);
        // Revocation (registry entry gone) withdraws membership; further
        // heartbeats are rejected as unknown.
        c.sync_enrolled(&["n3".into()]);
        assert!(c.membership.agent("n2").is_none());
        assert!(matches!(
            c.handle_inbound(&hb("n2", 1, 3)),
            CollectorEffect::Rejected(_)
        ));
        // The collector itself is never dropped by the registry.
        c.sync_enrolled(&[]);
        assert!(c.membership.agent("n1").is_some());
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
    fn membership_publish_follows_change_and_refresh_cadence() {
        let mut c = Collector::new(
            ClusterIdentity::collector("c1", "collector-1", "e"),
            7,
        );
        let t0 = std::time::Instant::now();
        // First tick is due (nothing published yet).
        assert!(c.tick(t0).is_some(), "initial snapshot must publish");
        // Unchanged structure, fresh window: no republish (0038 §5.2).
        assert!(
            c.tick(t0 + std::time::Duration::from_secs(30)).is_none(),
            "plain ticks must not republish membership"
        );
        // Refresh window elapsed: periodic republish keeps R8 fresh.
        assert!(
            c.tick(t0 + MEMBERSHIP_REFRESH + std::time::Duration::from_secs(1)).is_some(),
            "periodic refresh must publish"
        );
        // A join is a structural change: publish immediately.
        c.accept_join("node-b", crate::cluster::identity::AgentRole::Worker)
            .unwrap();
        assert!(
            c.tick(t0 + MEMBERSHIP_REFRESH + std::time::Duration::from_secs(2))
                .is_some(),
            "structure change must publish immediately"
        );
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
