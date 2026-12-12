//! Worker agent (Design 0038 §6.1): heartbeat to collector, membership cache,
//! graceful offline (no flood), pending until join completes.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cluster::codec::envelope;
use crate::cluster::envelope::{AntiReplay, Envelope, EnvelopeKind};
use crate::cluster::guard::{ChannelMetrics, RssWatch};
use crate::cluster::identity::ClusterIdentity;
use crate::cluster::membership::{ClusterMembership, MembershipCache};
use crate::cluster::transport::{ChannelTransport, QoS, TransportError};
use crate::cluster::{HEARTBEAT_INTERVAL_SECS, RSS_WORKER_BUDGET};

/// Worker lifecycle (0038 §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerState {
    /// Join not finished; no heartbeats with fabricated agent_id.
    Pending,
    /// Joined; channel up.
    ActiveOnline,
    /// Joined; no session to collector — work from cache, no flood.
    ActiveOffline,
}

pub struct Worker {
    id: ClusterIdentity,
    state: WorkerState,
    epoch: u64,
    seq: u64,
    anti_replay: AntiReplay,
    cache: MembershipCache,
    membership: Option<ClusterMembership>,
    pub metrics: ChannelMetrics,
    rss: RssWatch,
    boot_unix_ms: u64,
}

impl Worker {
    /// New worker in `pending` until [`Worker::mark_joined`] (0038 §3.1).
    pub fn new(id: ClusterIdentity, cache_path: PathBuf) -> Self {
        let boot_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            id,
            state: WorkerState::Pending,
            epoch: boot_unix_ms,
            seq: 0,
            anti_replay: AntiReplay::new(),
            cache: MembershipCache::new(cache_path, 512 * 1024),
            membership: None,
            metrics: ChannelMetrics::default(),
            rss: RssWatch::new(RSS_WORKER_BUDGET),
            boot_unix_ms,
        }
    }

    pub fn state(&self) -> WorkerState {
        self.state
    }

    pub fn identity(&self) -> &ClusterIdentity {
        &self.id
    }

    pub fn boot_epoch(&self) -> u64 {
        self.boot_unix_ms
    }

    /// Join completed: can now heartbeat as this agent_id.
    pub fn mark_joined(&mut self) {
        self.state = WorkerState::ActiveOnline;
    }

    pub fn mark_disconnected(&mut self) {
        if self.state == WorkerState::ActiveOnline {
            self.state = WorkerState::ActiveOffline;
        }
    }

    pub fn mark_connected(&mut self) {
        if self.state == WorkerState::ActiveOffline {
            self.state = WorkerState::ActiveOnline;
        }
    }

    /// Local cached structure (Q5); None if never received.
    pub fn membership(&self) -> Option<&ClusterMembership> {
        self.membership.as_ref()
    }

    /// Restore cache from disk on startup (offline usefulness).
    pub fn load_cache(&mut self) {
        if self.membership.is_none() {
            self.membership = self.cache.load();
        }
    }

    /// Build heartbeat envelope (only when joined).
    pub fn heartbeat(&mut self) -> Result<Envelope, String> {
        if self.state == WorkerState::Pending {
            return Err("pending: join not finished".into());
        }
        self.seq += 1;
        let payload = crate::cluster::fbs_wire::encode_heartbeat(&crate::cluster::fbs_wire::HeartbeatWire {
            status: "ok".into(),
            uptime_s: self.uptime_s(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
        });
        Ok(envelope(
            EnvelopeKind::Heartbeat,
            &self.id,
            self.epoch,
            self.seq,
            (2 * HEARTBEAT_INTERVAL_SECS * 1000) as u32,
            now_ms(),
            payload,
        ))
    }

    /// Send heartbeat; on failure flip to offline (no panic, no flood).
    pub async fn send_heartbeat(
        &mut self,
        transport: &dyn ChannelTransport,
    ) -> Result<(), TransportError> {
        let env = self.heartbeat().map_err(|e| TransportError::Send(e))?;
        let key = crate::cluster::collector::heartbeat_key(
            &self.id.cluster_id,
            &self.id.agent_id,
        );
        match transport.publish(&key, env, QoS::BestEffort).await {
            Ok(()) => {
                self.metrics.msgs_sent += 1;
                self.mark_connected();
                Ok(())
            }
            Err(e) => {
                self.mark_disconnected();
                Err(e)
            }
        }
    }

    /// Process inbound envelope. Star topology (0038 §1.2): a worker
    /// accepts *only* messages from its collector (A4, R4–R6).
    pub fn handle_inbound(&mut self, env: &Envelope) -> Result<(), String> {
        if env.cluster_id != self.id.cluster_id {
            return Err("foreign cluster_id".into());
        }
        if !crate::cluster::codec::CODEC_SCHEMA.compatible_with(&env.schema) {
            return Err(format!(
                "incompatible schema {}.{}",
                env.schema.major, env.schema.minor
            ));
        }
        if env.is_expired_at(now_ms()) {
            self.metrics.msgs_dropped += 1;
            return Err("expired".into());
        }
        // Only the collector may speak to a worker (star topology).
        if env.role != crate::cluster::identity::AgentRole::Collector
            || env.agent_id != self.id.collector_agent_id
        {
            return Err("message from non-collector".into());
        }
        if !self.anti_replay.accept(env) {
            self.metrics.msgs_dropped += 1;
            return Err("replay".into());
        }
        // Membership payloads carry the same ordering stamp as the envelope
        // (0038 §3.2): a mismatch means a tampered or corrupted message.
        let decoded = if env.kind == EnvelopeKind::Membership {
            match crate::cluster::fbs_wire::decode_membership(&env.payload) {
                Ok(m) if m.epoch == env.epoch && m.seq == env.seq => Some(m),
                Ok(_) => {
                    self.metrics.msgs_dropped += 1;
                    return Err("membership payload epoch/seq mismatch".into());
                }
                Err(e) => {
                    self.metrics.msgs_dropped += 1;
                    return Err(format!("membership decode: {e}"));
                }
            }
        } else {
            None
        };
        self.metrics.msgs_received += 1;
        if let Some(mut m) = decoded {
            // The wire snapshot carries structure; the envelope carries identity.
            m.cluster_id = env.cluster_id.clone();
            self.membership = Some(m);
            if let Some(m) = self.membership.as_ref()
                && let Err(e) = self.cache.save(m)
            {
                tracing::warn!("membership cache save failed: {e}");
            }
        }
        Ok(())
    }

    fn uptime_s(&self) -> u64 {
        now_ms().saturating_sub(self.boot_unix_ms) / 1000
    }

    /// Status for `ami cluster status` (R19 / 0038 §7.3).
    pub fn status_view(&self) -> serde_json::Value {
        serde_json::json!({
            "state": match self.state {
                WorkerState::Pending => "pending",
                WorkerState::ActiveOnline => "active_online",
                WorkerState::ActiveOffline => "active_offline",
            },
            "cluster_id": self.id.cluster_id,
            "agent_id": self.id.agent_id,
            "role": self.id.role.as_str(),
            "collector_agent_id": self.id.collector_agent_id,
            "epoch": self.epoch,
            "seq": self.seq,
            "metrics": self.metrics,
            "rss_peak": self.rss.peak(),
            "rss_budget": self.rss.budget(),
            "membership": self.membership,
        })
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct HeartbeatPayload {
    pub status: String,
    pub uptime_s: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Worker {
    /// Feed an RSS sample into the leak detector (R18b). Returns true when
    /// over budget (caller logs a warning — never a crash).
    pub fn observe_rss(&mut self) -> bool {
        match crate::cluster::guard::read_rss_bytes() {
            Some(bytes) => self.rss.sample(bytes),
            None => false,
        }
    }

    /// Explicit leave (R10): this node is going away — tell the collector so
    /// it can drop us from membership immediately.
    pub fn leave(&mut self) -> Result<Envelope, String> {
        if self.state == WorkerState::Pending {
            return Err("pending: join not finished".into());
        }
        self.seq += 1;
        Ok(envelope(
            EnvelopeKind::Leave,
            &self.id,
            self.epoch,
            self.seq,
            0,
            now_ms(),
            Vec::new(),
        ))
    }

    /// Publish the leave notification (reliable, never lost silently).
    pub async fn send_leave(
        &mut self,
        transport: &dyn ChannelTransport,
    ) -> Result<(), TransportError> {
        let env = self.leave().map_err(TransportError::Send)?;
        let key = crate::cluster::collector::heartbeat_key(&self.id.cluster_id, &self.id.agent_id);
        transport.publish(&key, env, QoS::ReliableBlock).await?;
        self.metrics.msgs_sent += 1;
        Ok(())
    }
}

/// Periodic driver helper (used by daemon loop / tests).
pub async fn run_heartbeat_loop(
    worker: &mut Worker,
    transport: &dyn ChannelTransport,
    interval: Duration,
    jitter: Duration,
) -> Result<(), TransportError> {
    let mut t = tokio::time::interval(interval);
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    t.tick().await; // first tick immediate
    if jitter > Duration::ZERO {
        tokio::time::sleep(jitter).await;
    }
    loop {
        t.tick().await;
        let _ = worker.send_heartbeat(transport).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::transport::MockTransport;

    fn worker() -> Worker {
        let d = std::env::temp_dir().join(format!("wtest-{}", std::process::id()));
        let mut w = Worker::new(
            ClusterIdentity::worker("c1", "n2", "tls://x:1", "n1"),
            d,
        );
        w.mark_joined();
        w
    }

    #[test]
    fn pending_refuses_heartbeat() {
        let d = std::env::temp_dir().join("wtest-pending");
        let mut w = Worker::new(
            ClusterIdentity::worker("c1", "n2", "tls://x:1", "n1"),
            d,
        );
        assert!(w.heartbeat().is_err());
    }

    #[test]
    fn rejects_any_message_from_non_collector() {
        let mut w = worker();
        // heartbeat from another worker — star topology forbids
        let env = envelope(
            EnvelopeKind::Heartbeat,
            &ClusterIdentity::worker("c1", "n3", "e", "n1"),
            1,
            1,
            60_000,
            now_ms(),
            vec![],
        );
        assert!(w.handle_inbound(&env).is_err());
    }

    #[test]
    fn membership_from_non_collector_rejected() {
        let mut w = worker();
        let env = envelope(
            EnvelopeKind::Membership,
            &ClusterIdentity::worker("c1", "evil", "e", "n1"),
            1,
            1,
            0,
            0,
            vec![],
        );
        assert!(w.handle_inbound(&env).is_err());
    }

    #[test]
    fn membership_from_collector_cached() {
        let mut w = worker();
        let mut m = ClusterMembership::new("c1", "n1");
        m.epoch = 1;
        m.seq = 1;
        let payload = crate::cluster::fbs_wire::encode_membership(&m);
        let env = envelope(
            EnvelopeKind::Membership,
            &ClusterIdentity::collector("c1", "n1", "e"),
            1,
            1,
            0,
            0,
            payload,
        );
        w.handle_inbound(&env).unwrap();
        assert_eq!(w.membership().unwrap().seq, 1);
    }

    #[test]
    fn membership_payload_stamp_mismatch_rejected() {
        let mut w = worker();
        let mut m = ClusterMembership::new("c1", "n1");
        m.epoch = 1;
        m.seq = 9; // differs from the envelope stamp below
        let payload = crate::cluster::fbs_wire::encode_membership(&m);
        let env = envelope(
            EnvelopeKind::Membership,
            &ClusterIdentity::collector("c1", "n1", "e"),
            1,
            1,
            0,
            0,
            payload,
        );
        assert!(
            w.handle_inbound(&env).is_err(),
            "payload/envelope stamp mismatch must be refused (0038 §3.2)"
        );
        assert!(w.membership().is_none(), "no cache poisoning from tampered stamps");
    }

    #[tokio::test]
    async fn leave_is_published_and_reaches_collector() {
        let mut w = worker();
        w.mark_joined();
        let t = MockTransport::new();
        w.send_leave(&t).await.unwrap();
        let published = t.published().await;
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].1.kind, EnvelopeKind::Leave);
        assert_eq!(w.metrics.msgs_sent, 1);
    }

    #[tokio::test]
    async fn heartbeat_sends_and_counts() {
        let mut w = worker();
        let t = MockTransport::new();
        w.send_heartbeat(&t).await.unwrap();
        assert_eq!(w.metrics.msgs_sent, 1);
        assert_eq!(t.published().await.len(), 1);
    }
}
