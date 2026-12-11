//! Transport abstraction (Design 0038 §1.1 / Task 0012).
//!
//! Business logic (collector/worker) is written against [`ChannelTransport`].
//! Zenoh is one backend (feature `zenoh`, isolated); [`MockTransport`] is a
//! deterministic in-memory bus for unit/integration tests.

use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::cluster::envelope::Envelope;

/// Delivery class (0038 §5.1): congestion and retry policy live here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QoS {
    /// Heartbeat, diag: lossy, coalescable, DROP under congestion.
    BestEffort,
    /// Membership: reliable, replace-by-newest snapshot semantics.
    Reliable,
    /// Commands/results: reliable, block, immediate (Express).
    ReliableBlock,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("not connected")]
    NotConnected,
    #[error("send failed: {0}")]
    Send(String),
    #[error("encode: {0}")]
    Codec(String),
    #[error("timeout")]
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEvent {
    /// Envelope received on a subscribed key expression.
    Message(Envelope),
    /// Session to peer (collector or uplink) established.
    Connected { peer: String },
    /// Session lost; caller must backoff (no flood).
    Disconnected { peer: String },
}

/// Transport-agnostic channel API. Implementations: mock (tests), Zenoh
/// (production, feature-gated).
#[async_trait]
pub trait ChannelTransport: Send + Sync {
    /// Publish an envelope under `key` (see Design 0038 §4.3 keyspaces).
    async fn publish(&self, key: &str, env: Envelope, qos: QoS) -> Result<(), TransportError>;

    /// Subscribe to `key` prefix; events flow into the returned receiver.
    async fn subscribe(&self, key: &str) -> Result<TransportSubscription, TransportError>;
}

/// Handle for one subscription; drop to unsubscribe.
pub struct TransportSubscription {
    pub rx: tokio::sync::mpsc::Receiver<ChannelEvent>,
    _close: Option<Box<dyn FnOnce() + Send>>,
}

impl TransportSubscription {
    /// Build a subscription handle; `close` runs on drop (undeclare/abort).
    pub fn new(
        rx: tokio::sync::mpsc::Receiver<ChannelEvent>,
        close: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self {
        Self { rx, _close: close }
    }
}

/// In-memory transport for tests: a tiny key-value bus with prefix matching.
#[derive(Default)]
pub struct MockTransport {
    inner: Arc<Mutex<MockInner>>,
}

#[derive(Default)]
struct MockInner {
    subs: Vec<(String, tokio::sync::mpsc::Sender<ChannelEvent>)>,
    published: Vec<(String, Envelope)>,
}

impl MockTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test helper: everything published so far (key, envelope).
    pub async fn published(&self) -> Vec<(String, Envelope)> {
        self.inner.lock().await.published.clone()
    }

    /// Test helper: inject an inbound message for subscribers of `key`.
    pub async fn inject(&self, key: &str, env: Envelope) {
        let mut inner = self.inner.lock().await;
        for (prefix, tx) in &inner.subs {
            if key.starts_with(prefix.as_str()) {
                let _ = tx.try_send(ChannelEvent::Message(env.clone()));
            }
        }
    }
}

#[async_trait]
impl ChannelTransport for MockTransport {
    async fn publish(&self, key: &str, env: Envelope, _qos: QoS) -> Result<(), TransportError> {
        let mut inner = self.inner.lock().await;
        inner.published.push((key.to_string(), env.clone()));
        for (prefix, tx) in &inner.subs {
            if key.starts_with(prefix.as_str()) {
                let _ = tx.try_send(ChannelEvent::Message(env.clone()));
            }
        }
        Ok(())
    }

    async fn subscribe(&self, key: &str) -> Result<TransportSubscription, TransportError> {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        self.inner.lock().await.subs.push((key.to_string(), tx));
        Ok(TransportSubscription { rx, _close: None })
    }
}

/// Simple in-process peer registry keyed by cluster_id — used by collector/
/// worker tests to wire two transports without Zenoh.
#[derive(Default)]
pub struct BusRegistry {
    routes: Mutex<HashMap<String, Vec<String>>>,
}

impl BusRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::envelope::{EnvelopeKind, SchemaVersion};
    use crate::cluster::identity::AgentRole;

    fn env(seq: u64) -> Envelope {
        Envelope {
            schema: SchemaVersion::V1,
            cluster_id: "c".into(),
            agent_id: "n2".into(),
            role: AgentRole::Worker,
            kind: EnvelopeKind::Heartbeat,
            sent_at_utc: 0,
            epoch: 1,
            seq,
            ttl_ms: 1000,
            payload: vec![],
        }
    }

    #[tokio::test]
    async fn mock_pub_sub_prefix() {
        let t = MockTransport::new();
        let mut sub = t.subscribe("internal/c/").await.unwrap();
        t.publish("internal/c/x", env(1), QoS::BestEffort).await.unwrap();
        match sub.rx.recv().await {
            Some(ChannelEvent::Message(e)) => assert_eq!(e.seq, 1),
            other => panic!("unexpected {other:?}"),
        }
    }
}
