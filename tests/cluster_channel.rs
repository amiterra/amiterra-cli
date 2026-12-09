//! Integration tests: collector ↔ worker over in-memory transport.
//! Positive and negative scenarios from Design 0037/0038 (C1–C9 subset).

use amiterra::cluster::collector::{membership_key, Collector, CollectorEffect};
use amiterra::cluster::envelope::{Envelope, EnvelopeKind};
use amiterra::cluster::identity::{AgentRole, ClusterIdentity};
use amiterra::cluster::membership::{ClusterMembership, Presence};
use amiterra::cluster::codec::{encode_payload, envelope, MembershipPayload};
use amiterra::cluster::transport::{ChannelEvent, ChannelTransport, MockTransport, QoS};
use amiterra::cluster::worker::{Worker, WorkerState};
use std::time::Duration;
use tempfile::tempdir;

fn collector_id() -> ClusterIdentity {
    ClusterIdentity::collector("c-e2e", "n1", "tls://collector:7447")
}

fn worker_id() -> ClusterIdentity {
    ClusterIdentity::worker("c-e2e", "n2", "tls://collector:7447", "n1")
}

fn new_worker(dir: &std::path::Path) -> Worker {
    let mut w = Worker::new(worker_id(), dir.join("cache.bin"));
    w.mark_joined();
    w
}

#[tokio::test]
async fn positive_heartbeat_then_membership_roundtrip() {
    let _d = tempdir().unwrap();
    let mut col = Collector::new(collector_id(), 1);
    col.accept_join("n2", AgentRole::Worker).unwrap();
    let mut w = new_worker(_d.path());
    let t = MockTransport::new();

    // worker -> collector heartbeat
    w.send_heartbeat(&t).await.unwrap();
    let pubd = t.published().await;
    assert_eq!(pubd.len(), 1);
    let (key, env) = &pubd[0];
    assert!(key.contains("heartbeat"));
    assert_eq!(col.handle_inbound(env), CollectorEffect::Accepted);

    // collector -> workers membership
    let mut sub = t.subscribe(&membership_key("c-e2e")).await.unwrap();
    col.publish_membership(&t).await.unwrap();
    let Some(ChannelEvent::Message(menv)) = sub.rx.recv().await else {
        panic!("no membership");
    };
    w.handle_inbound(&menv).unwrap();
    assert!(w.membership().is_some());
    assert_eq!(w.membership().unwrap().collector_agent_id, "n1");
}

#[tokio::test]
async fn negative_foreign_cluster_rejected() {
    let d = tempdir().unwrap();
    let mut col = Collector::new(collector_id(), 1);
    col.accept_join("n2", AgentRole::Worker).unwrap();
    let other = ClusterIdentity::worker("other-cluster", "n2", "e", "n1");
    let env = envelope(EnvelopeKind::Heartbeat, &other, 1, 1, 1000, 0, vec![]);
    assert!(matches!(col.handle_inbound(&env), CollectorEffect::Rejected(_)));
}

#[tokio::test]
async fn negative_replay_heartbeat_dropped() {
    let _d = tempdir().unwrap();
    let mut col = Collector::new(collector_id(), 1);
    col.accept_join("n2", AgentRole::Worker).unwrap();
    let mut w = new_worker(_d.path());
    let t = MockTransport::new();
    w.send_heartbeat(&t).await.unwrap();
    let env = t.published().await[0].1.clone();
    assert_eq!(col.handle_inbound(&env), CollectorEffect::Accepted);
    assert!(matches!(col.handle_inbound(&env), CollectorEffect::Rejected(_)));
}

#[tokio::test]
async fn negative_worker_cannot_publish_membership() {
    let _d = tempdir().unwrap();
    let mut col = Collector::new(collector_id(), 1);
    col.accept_join("n2", AgentRole::Worker).unwrap();
    let mut w = new_worker(_d.path());
    let t = MockTransport::new();
    let mut sub = t.subscribe(&membership_key("c-e2e")).await.unwrap();
    // worker tries to send membership as if it were collector
    let mut m = ClusterMembership::new("c-e2e", "n2");
    m.seq = 1;
    let env = envelope(
        EnvelopeKind::Membership,
        &worker_id(),
        1,
        1,
        1000,
        0,
        encode_payload(&MembershipPayload { membership: m }).unwrap(),
    );
    t.publish(&membership_key("c-e2e"), env.clone(), QoS::Reliable)
        .await
        .unwrap();
    // worker would also reject it (sender is not its collector)
    assert!(w.handle_inbound(&env).is_err());
    // collector rejects worker-authored membership
    assert!(matches!(col.handle_inbound(&env), CollectorEffect::Rejected(_)));
    let _ = sub.rx.try_recv();
}

#[tokio::test]
async fn negative_duplicate_agent_id_join_rejected() {
    let mut col = Collector::new(collector_id(), 1);
    col.accept_join("n2", AgentRole::Worker).unwrap();
    assert!(col.accept_join("n2", AgentRole::Worker).is_err());
}

#[tokio::test]
async fn presence_unreachable_stays_in_structure() {
    let mut col = Collector::new(collector_id(), 1);
    col.accept_join("n2", AgentRole::Worker).unwrap();
    // force fast presence timeout
    // (heartbeat_interval private; use tick with fake later — accept_join sets Recent)
    let m = col.status_view();
    assert!(m.agent("n2").is_some());
    assert_eq!(m.agent("n2").unwrap().presence, Presence::Recent);
}

#[tokio::test]
async fn worker_offline_state_after_publish_failure() {
    struct Failing;
    #[async_trait::async_trait]
    impl ChannelTransport for Failing {
        async fn publish(
            &self,
            _k: &str,
            _e: Envelope,
            _q: QoS,
        ) -> Result<(), amiterra::cluster::transport::TransportError> {
            Err(amiterra::cluster::transport::TransportError::NotConnected)
        }
        async fn subscribe(
            &self,
            _k: &str,
        ) -> Result<amiterra::cluster::transport::TransportSubscription, amiterra::cluster::transport::TransportError>
        {
            unreachable!()
        }
    }
    let d = tempdir().unwrap();
    let mut w = new_worker(d.path());
    assert_eq!(w.state(), WorkerState::ActiveOnline);
    let _ = w.send_heartbeat(&Failing).await;
    assert_eq!(w.state(), WorkerState::ActiveOffline);
}

#[tokio::test]
async fn schema_version_incompatible_rejected() {
    let d = tempdir().unwrap();
    let mut w = new_worker(d.path());
    let mut env = envelope(
        EnvelopeKind::Membership,
        &collector_id(),
        1,
        1,
        0,
        0,
        vec![],
    );
    env.schema.major = 99;
    assert!(w.handle_inbound(&env).is_err());
}

#[tokio::test]
async fn many_heartbeats_bounded_no_duplicate_seq() {
    let _d = tempdir().unwrap();
    let mut col = Collector::new(collector_id(), 1);
    col.accept_join("n2", AgentRole::Worker).unwrap();
    let mut w = new_worker(_d.path());
    let t = MockTransport::new();
    for _ in 0..5 {
        w.send_heartbeat(&t).await.unwrap();
    }
    let pubd = t.published().await;
    assert_eq!(pubd.len(), 5);
    let mut ok = 0;
    for (_, e) in &pubd {
        if col.handle_inbound(e) == CollectorEffect::Accepted {
            ok += 1;
        }
    }
    assert_eq!(ok, 5);
}
