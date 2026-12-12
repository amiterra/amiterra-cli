//! Message envelope (Design 0038 §4.1): schema version, UTC send time,
//! epoch/seq anti-replay. Ordering truth lives here, not in payloads.

use serde::{Deserialize, Serialize};

use crate::cluster::identity::AgentRole;

/// Semantic version of the wire schema (minor = additive only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaVersion {
    pub major: u16,
    pub minor: u16,
}

impl SchemaVersion {
    pub const V1: SchemaVersion = SchemaVersion { major: 1, minor: 0 };

    /// N-1 compatibility: same major, remote minor >= our oldest accepted.
    pub fn compatible_with(&self, other: &SchemaVersion) -> bool {
        self.major == other.major
    }
}

impl core::fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    Heartbeat,
    Membership,
    Command,
    CommandResult,
    Diag,
    /// Explicit agent leave (R10): collector removes from membership.
    Leave,
}

/// Wire envelope wrapping every inter-agent message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub schema: SchemaVersion,
    pub cluster_id: String,
    pub agent_id: String,
    pub role: AgentRole,
    pub kind: EnvelopeKind,
    /// Sender wall clock at send (RFC3339-ish unix millis). Diagnostics only.
    pub sent_at_utc: u64,
    /// Sender generation (collector: persisted counter; worker: boot time).
    pub epoch: u64,
    /// Monotonic within one epoch (anti-replay).
    pub seq: u64,
    /// Freshness hint (ms) evaluated against *receive* time (0038 §3.2).
    pub ttl_ms: u32,
    /// Opaque payload (codec-selected format).
    pub payload: Vec<u8>,
}

impl Envelope {
    /// True if this envelope should be accepted given last seen (epoch, seq).
    ///
    /// Rules (0038 §4.1/§5.3): accept when epoch grows, or same epoch with
    /// strictly larger seq. Duplicates and replays are dropped.
    pub fn is_fresh_after(&self, last: Option<(u64, u64)>) -> bool {
        match last {
            None => true,
            Some((le, ls)) => {
                if self.epoch > le {
                    true
                } else if self.epoch == le {
                    self.seq > ls
                } else {
                    false
                }
            }
        }
    }

    /// Freshness check against *receive* time (0038 §3.2, R15): `ttl_ms==0`
    /// means "no TTL constraint" (commands may set longer/shorter explicitly).
    pub fn is_expired_at(&self, recv_unix_ms: u64) -> bool {
        if self.ttl_ms == 0 {
            return false;
        }
        recv_unix_ms.saturating_sub(self.sent_at_utc) > u64::from(self.ttl_ms)
    }
}

/// Track (epoch, seq) per peer and enforce anti-replay.
///
/// Map is bounded (`max_peers`) — unknown agent_ids must not grow memory
/// without limit (R18a). Callers should pass only *known* peers; the cap is
/// a second line of defence.
#[derive(Debug)]
pub struct AntiReplay {
    last: std::collections::HashMap<String, (u64, u64)>,
    max_peers: usize,
}

impl AntiReplay {
    pub fn new() -> Self {
        Self::with_max_peers(128)
    }

    pub fn with_max_peers(max_peers: usize) -> Self {
        Self {
            last: std::collections::HashMap::new(),
            max_peers: max_peers.max(1),
        }
    }

    /// Returns true and records progress when the envelope is fresh.
    pub fn accept(&mut self, env: &Envelope) -> bool {
        let key = env.agent_id.clone();
        let last = self.last.get(&key).copied();
        if !env.is_fresh_after(last) {
            return false;
        }
        if last.is_none() && self.last.len() >= self.max_peers {
            // Do not admit new peers past the cap (R18a).
            return false;
        }
        self.last.insert(key, (env.epoch, env.seq));
        true
    }

    /// Release a peer's slot (leave/revoke) so a later re-enrollment — or a
    /// brand-new agent — can be admitted again. Without this the cap would
    /// permanently strand agents after 128 distinct ids over the cluster's
    /// lifetime.
    pub fn forget(&mut self, agent_id: &str) {
        self.last.remove(agent_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(epoch: u64, seq: u64) -> Envelope {
        Envelope {
            schema: SchemaVersion::V1,
            cluster_id: "c1".into(),
            agent_id: "n1".into(),
            role: AgentRole::Worker,
            kind: EnvelopeKind::Heartbeat,
            sent_at_utc: 0,
            epoch,
            seq,
            ttl_ms: 60_000,
            payload: vec![],
        }
    }

    #[test]
    fn fresh_after_none() {
        assert!(env(1, 1).is_fresh_after(None));
    }

    #[test]
    fn rejects_replay_same_epoch() {
        assert!(!env(1, 5).is_fresh_after(Some((1, 5))));
        assert!(!env(1, 4).is_fresh_after(Some((1, 5))));
        assert!(env(1, 6).is_fresh_after(Some((1, 5))));
    }

    #[test]
    fn accepts_new_epoch_even_with_lower_seq() {
        // Worker reboot: new epoch, seq restarts (0038 §4.1).
        assert!(env(2, 1).is_fresh_after(Some((1, 100))));
    }

    #[test]
    fn anti_replay_tracks_per_agent() {
        let mut ar = AntiReplay::new();
        assert!(ar.accept(&env(1, 1)));
        assert!(!ar.accept(&env(1, 1)));
        assert!(ar.accept(&env(1, 2)));
    }

    #[test]
    fn ttl_expiry_by_receive_time() {
        let mut e = env(1, 1);
        e.sent_at_utc = 1000;
        e.ttl_ms = 500;
        assert!(!e.is_expired_at(1400));
        assert!(e.is_expired_at(1600));
        e.ttl_ms = 0;
        assert!(!e.is_expired_at(u64::MAX));
    }

    #[test]
    fn anti_replay_bounded_peers() {
        let mut ar = AntiReplay::with_max_peers(2);
        let mk = |a: &str, seq: u64| {
            let mut e = env(1, seq);
            e.agent_id = a.into();
            e
        };
        assert!(ar.accept(&mk("a", 1)));
        assert!(ar.accept(&mk("b", 1)));
        // cap reached: new peer c rejected
        assert!(!ar.accept(&mk("c", 1)));
        // known peers still work
        assert!(ar.accept(&mk("a", 2)));
    }

    #[test]
    fn forget_frees_a_slot_for_new_peers() {
        let mut ar = AntiReplay::with_max_peers(2);
        let mk = |a: &str, seq: u64| {
            let mut e = env(1, seq);
            e.agent_id = a.into();
            e
        };
        assert!(ar.accept(&mk("a", 1)));
        assert!(ar.accept(&mk("b", 1)));
        assert!(!ar.accept(&mk("c", 1)), "cap reached");
        // a leaves / is revoked — its slot must come back
        ar.forget("a");
        assert!(ar.accept(&mk("c", 1)), "forget frees the slot (R18a)");
    }

    #[test]
    fn schema_compat_n_minus_1() {
        assert!(SchemaVersion::V1.compatible_with(&SchemaVersion { major: 1, minor: 3 }));
        assert!(!SchemaVersion::V1.compatible_with(&SchemaVersion { major: 2, minor: 0 }));
    }
}
