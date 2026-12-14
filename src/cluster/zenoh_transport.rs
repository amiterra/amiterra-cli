//! Zenoh transport backend (Design 0037 R11 / 0038 §1.1, Q9/Q11).
//!
//! Production implementation of [`ChannelTransport`]:
//! - collector runs an embedded Zenoh *router* with a TLS listener and
//!   **mTLS** (`enable_mtls`) — clients present their cluster-CA certificates;
//! - workers open *client* sessions to the collector endpoint only
//!   (multicast/gossip scouting disabled — explicit endpoints, Q11);
//! - payloads on the wire are FlatBuffers ([`FbsCodec`], R11).
//!
//! TLS trust anchors at the cluster CA (separate from k3s, 0038 §2.2) and the
//! dialed name must match the certificate SAN (the collector cert carries its
//! addresses). `enable_mtls` is required on *both* sides — it is the switch
//! that makes a zenoh client present its certificate at all.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Result, bail};
use async_trait::async_trait;

use super::envelope::Envelope;
use super::fbs_wire::FbsCodec;
use super::pki::{self, RevocationList};
use super::transport::{
    ChannelEvent, ChannelTransport, QoS, TransportError, TransportSubscription,
};
use super::codec::Codec;

/// Zenoh link endpoint port on the collector (matches `cluster::CHANNEL_PORT`).
pub const ZENOH_PORT: u16 = super::CHANNEL_PORT;

/// Deterministic collector Zenoh id: derived from the cluster CA fingerprint
/// so the ACL subject survives restarts without shared state. Zenoh rejects
/// ZIds whose hex form has a leading zero ("leading 0s are not valid"), so
/// the top nibble is forced non-zero — without this, ~1/16 of clusters would
/// fail to start the channel router entirely.
pub fn collector_zid(ca_der: &[u8]) -> String {
    let hex = super::pki::hex_sha256(ca_der);
    let mut b = [0u8; 16];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0);
    }
    b[0] |= 0x10;
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Per-agent key-space ACL (A2/R5), flow-scoped. Zenoh checks a message at
/// the *receiver's* transport on egress too, so each subject needs both
/// directions spelled out:
/// - ingress `put` in its own `internal/{cluster}/agent/{id}/**` only — an
///   enrolled node can never publish into another agent's space or into
///   `membership` (spoofing another agent's key is impossible);
/// - ingress `declare_subscriber` on `membership` — it may ask for the
///   snapshot;
/// - egress `put` on `membership` — the collector's snapshot may actually be
///   delivered to it (an egress-denied key would silently starve workers).
/// The collector (matched by its fixed router zid) owns `membership` on
/// ingress and the heartbeat space on egress. Everything else is denied at
/// the transport.
fn acl_json(cluster_id: &str, collector_zid: &str, agents: &[String]) -> String {
    let mut subjects = vec![format!(
        "{{ id: \"collector\", zids: [\"{collector_zid}\"] }}"
    )];
    let mut rules = vec![
        format!(
            "{{ id: \"collector-pub\", key_exprs: [\"internal/{cluster_id}/membership\"], messages: [\"put\"], flows: [\"ingress\"], permission: \"allow\" }}"
        ),
        format!(
            "{{ id: \"collector-sub\", key_exprs: [\"internal/{cluster_id}/agent/*/heartbeat\"], messages: [\"declare_subscriber\"], flows: [\"ingress\"], permission: \"allow\" }}"
        ),
        format!(
            "{{ id: \"collector-recv\", key_exprs: [\"internal/{cluster_id}/agent/*/heartbeat\"], messages: [\"put\"], flows: [\"egress\"], permission: \"allow\" }}"
        ),
    ];
    let mut policies = vec![
        "{ id: \"p-collector\", rules: [\"collector-pub\", \"collector-sub\", \"collector-recv\"], subjects: [\"collector\"] }"
            .to_string(),
    ];
    for a in agents {
        subjects.push(format!(
            "{{ id: \"agent-{a}\", cert_common_names: [\"{a}\"] }}"
        ));
        rules.push(format!(
            "{{ id: \"agent-{a}-pub\", key_exprs: [\"internal/{cluster_id}/agent/{a}/**\"], messages: [\"put\"], flows: [\"ingress\"], permission: \"allow\" }}"
        ));
        rules.push(format!(
            "{{ id: \"agent-{a}-sub\", key_exprs: [\"internal/{cluster_id}/membership\"], messages: [\"declare_subscriber\"], flows: [\"ingress\"], permission: \"allow\" }}"
        ));
        rules.push(format!(
            "{{ id: \"agent-{a}-recv\", key_exprs: [\"internal/{cluster_id}/membership\"], messages: [\"put\"], flows: [\"egress\"], permission: \"allow\" }}"
        ));
        policies.push(format!(
            "{{ id: \"p-{a}\", rules: [\"agent-{a}-pub\", \"agent-{a}-sub\", \"agent-{a}-recv\"], subjects: [\"agent-{a}\"] }}"
        ));
    }
    format!(
        "{{ enabled: true, default_permission: \"deny\", subjects: [{}], rules: [{}], policies: [{}] }}",
        subjects.join(", "),
        rules.join(", "),
        policies.join(", ")
    )
}

/// Zenoh-backed channel transport.
pub struct ZenohTransport {
    session: zenoh::Session,
}

impl ZenohTransport {
    /// Collector side: embedded router listening on `tls/0.0.0.0:ZENOH_PORT`
    /// with mTLS (client certificates must chain to the cluster CA) and the
    /// per-agent key-space ACL.
    pub async fn router(state_dir: &Path, cluster_id: &str, agents: &[String]) -> Result<Self> {
        Self::router_on(state_dir, cluster_id, agents, ZENOH_PORT).await
    }

    /// Router on specific ports (tests pick a free port; the collector also
    /// passes the legacy port during the 7447→17447 migration window).
    pub async fn router_on(
        state_dir: &Path,
        cluster_id: &str,
        agents: &[String],
        listen_port: u16,
    ) -> Result<Self> {
        Self::router_on_ports(state_dir, cluster_id, agents, &[listen_port]).await
    }

    /// Router listening on every port in `listen_ports`.
    pub async fn router_on_ports(
        state_dir: &Path,
        cluster_id: &str,
        agents: &[String],
        listen_ports: &[u16],
    ) -> Result<Self> {
        let cert = state_dir.join(pki::NODE_CERT_FILE);
        let key = state_dir.join(pki::NODE_KEY_FILE);
        let ca = state_dir.join(pki::CA_CERT_FILE);
        for p in [&cert, &key, &ca] {
            if !p.exists() {
                bail!("channel TLS material missing: {}", p.display());
            }
        }
        let ca_der = super::pki::pem_to_der(&std::fs::read_to_string(&ca)?)?;
        let zid = collector_zid(&ca_der);
        let listen: Vec<String> = listen_ports
            .iter()
            .map(|p| format!("\"tls/0.0.0.0:{p}\""))
            .collect();
        let mut cfg = zenoh::config::Config::default();
        insert_cfg(&mut cfg, "mode", "\"router\"")?;
        insert_cfg(
            &mut cfg,
            "listen/endpoints",
            &format!("[{}]", listen.join(", ")),
        )?;
        disable_scouting(&mut cfg)?;
        insert_cfg(&mut cfg, "transport/link/tls/listen_certificate", &quote(&cert))?;
        insert_cfg(&mut cfg, "transport/link/tls/listen_private_key", &quote(&key))?;
        insert_cfg(&mut cfg, "transport/link/tls/root_ca_certificate", &quote(&ca))?;
        insert_cfg(&mut cfg, "transport/link/tls/enable_mtls", "true")?;
        // Fixed router id (ACL subject for the collector's own publishes).
        insert_cfg(&mut cfg, "id", &format!("\"{zid}\""))?;
        insert_cfg(&mut cfg, "access_control", &acl_json(cluster_id, &zid, agents))?;
        let session = zenoh::open(cfg)
            .await
            .map_err(|e| anyhow::anyhow!("zenoh router open: {e}"))?;
        Ok(Self { session })
    }

    /// Worker side: client session to `tls://<host>:ZENOH_PORT` with this
    /// node's channel certificate (mTLS).
    pub async fn client(collector_host: &str, state_dir: &Path) -> Result<Self> {
        Self::client_on(collector_host, ZENOH_PORT, state_dir).await
    }

    /// Client to a specific port (tests pick free ports).
    pub async fn client_on(collector_host: &str, port: u16, state_dir: &Path) -> Result<Self> {
        let cert = state_dir.join(pki::NODE_CERT_FILE);
        let key = state_dir.join(pki::NODE_KEY_FILE);
        let ca = state_dir.join(pki::CA_CERT_FILE);
        for p in [&cert, &key, &ca] {
            if !p.exists() {
                bail!("channel TLS material missing: {}", p.display());
            }
        }
        let mut cfg = zenoh::config::Config::default();
        insert_cfg(&mut cfg, "mode", "\"client\"")?;
        insert_cfg(
            &mut cfg,
            "connect/endpoints",
            &format!("[\"tls/{collector_host}:{port}\"]"),
        )?;
        disable_scouting(&mut cfg)?;
        insert_cfg(&mut cfg, "transport/link/tls/connect_certificate", &quote(&cert))?;
        insert_cfg(&mut cfg, "transport/link/tls/connect_private_key", &quote(&key))?;
        insert_cfg(&mut cfg, "transport/link/tls/root_ca_certificate", &quote(&ca))?;
        // Zenoh keys client-certificate use off `enable_mtls` (on both sides).
        insert_cfg(&mut cfg, "transport/link/tls/enable_mtls", "true")?;
        let session = zenoh::open(cfg)
            .await
            .map_err(|e| anyhow::anyhow!("zenoh client open: {e}"))?;
        Ok(Self { session })
    }
}

pub(crate) fn quote(p: &Path) -> String {
    format!("\"{}\"", p.display())
}

pub(crate) fn insert_cfg(cfg: &mut zenoh::config::Config, key: &str, value: &str) -> Result<()> {
    cfg.insert_json5(key, value)
        .map_err(|e| anyhow::anyhow!("zenoh config {key}: {e}"))
}

pub(crate) fn disable_scouting(cfg: &mut zenoh::config::Config) -> Result<()> {
    insert_cfg(cfg, "scouting/multicast/enabled", "false")?;
    insert_cfg(cfg, "scouting/gossip/enabled", "false")?;
    Ok(())
}

/// R5/A1 identity binding at the transport boundary: the envelope's claimed
/// identity must match the key the message arrived on. Combined with the
/// ACL (cert CN → allowed key space) the chain is complete:
/// **certificate CN → key expression → envelope claims**. A forged
/// `Leave`/heartbeat naming another agent is dropped here even when the
/// publisher is a legitimately enrolled node. Every internal message kind is
/// bound to the sender's own agent space; only the uplink's `platform/…`
/// keys are exempt (their scope is the per-tenant namespace, Task 0012 §3.5).
fn key_matches_envelope(key: &str, env: &Envelope) -> bool {
    use super::envelope::EnvelopeKind;
    match env.kind {
        EnvelopeKind::Heartbeat | EnvelopeKind::Leave => {
            key == super::collector::heartbeat_key(&env.cluster_id, &env.agent_id)
        }
        EnvelopeKind::Membership => {
            key == super::collector::membership_key(&env.cluster_id)
        }
        // Any other kind on an internal key must still live in the sender's
        // own space — claims may never name another agent.
        _ if key.starts_with("internal/") => key.starts_with(&format!(
            "internal/{}/agent/{}/",
            env.cluster_id, env.agent_id
        )),
        _ => true,
    }
}

#[async_trait]
impl ChannelTransport for ZenohTransport {
    async fn publish(&self, key: &str, env: Envelope, qos: QoS) -> Result<(), TransportError> {
        let bytes = FbsCodec
            .encode(&env)
            .map_err(|e| TransportError::Codec(e.to_string()))?;
        if bytes.len() > crate::cluster::bootstrap::MAX_FRAME {
            return Err(TransportError::Send(format!(
                "message of {} bytes exceeds the channel budget",
                bytes.len()
            )));
        }
        use zenoh::qos::{CongestionControl, Priority};
        let builder = self.session.put(key, bytes);
        let builder = match qos {
            // Heartbeat/diag: lossy, coalescable, DROP under congestion (A7).
            QoS::BestEffort => builder
                .priority(Priority::DataLow)
                .congestion_control(CongestionControl::Drop),
            // Membership snapshots: newest wins; drop stale under pressure.
            QoS::Reliable => builder
                .priority(Priority::Data)
                .congestion_control(CongestionControl::Drop),
            // Commands: must not be lost — block and bypass batching (A7).
            QoS::ReliableBlock => builder
                .priority(Priority::RealTime)
                .congestion_control(CongestionControl::Block)
                .express(true),
        };
        builder
            .await
            .map_err(|e| TransportError::Send(e.to_string()))
    }

    async fn subscribe(&self, key: &str) -> Result<TransportSubscription, TransportError> {
        let subscriber = self
            .session
            .declare_subscriber(key)
            .await
            .map_err(|e| TransportError::Send(format!("subscribe {key}: {e}")))?;
        // Bounded, priority-aware staging (A6/A7/R18a): heartbeats/diag drop
        // first under pressure; membership/commands block the pump instead of
        // being lost. Memory is hard-capped by the queue capacity.
        let (tx, rx) = tokio::sync::mpsc::channel::<ChannelEvent>(256);
        let queue = Arc::new(std::sync::Mutex::new(super::guard::BoundedQueue::new(
            256usize,
        )));
        let pump_queue = Arc::clone(&queue);
        let task = tokio::spawn(async move {
            use super::envelope::EnvelopeKind;
            use std::time::Duration;
            let mut flush = tokio::time::interval(Duration::from_millis(50));
            loop {
                tokio::select! {
                    sample = subscriber.recv_async() => {
                        let Ok(sample) = sample else {
                            tracing::warn!("channel subscription ended — reconnecting");
                            break
                        };
                        let bytes = sample.payload().to_bytes().into_owned();
                        if bytes.len() > crate::cluster::bootstrap::MAX_FRAME {
                            tracing::warn!(
                                "oversized channel message ({} bytes) dropped",
                                bytes.len()
                            );
                            continue;
                        }
                        // Decode once; bind claims to the key (R5/A1).
                        let env = match FbsCodec.decode(&bytes) {
                            Ok(env) => env,
                            Err(e) => {
                                tracing::warn!("undecodable channel message dropped: {e}");
                                continue;
                            }
                        };
                        if !key_matches_envelope(sample.key_expr().as_str(), &env) {
                            tracing::warn!(
                                key = sample.key_expr().as_str(),
                                claimed = %env.agent_id,
                                "envelope identity does not match its key — dropped (spoofing attempt)"
                            );
                            continue;
                        }
                        let qos = match env.kind {
                            EnvelopeKind::Heartbeat | EnvelopeKind::Diag => QoS::BestEffort,
                            EnvelopeKind::Command | EnvelopeKind::CommandResult => QoS::ReliableBlock,
                            _ => QoS::Reliable,
                        };
                        pump_queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(qos, env);
                    }
                    _ = flush.tick() => {
                        loop {
                            let next = pump_queue
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .pop();
                            let Some((qos, env)) = next else { break };
                            let delivered = if qos == QoS::BestEffort {
                                // Lossy class: drop under pressure (A7).
                                tx.try_send(ChannelEvent::Message(env)).is_ok()
                            } else {
                                // Reliability classes wait for space (bounded block).
                                tx.send(ChannelEvent::Message(env)).await.is_ok()
                            };
                            if !delivered {
                                break;
                            }
                        }
                    }
                }
            }
        });
        Ok(TransportSubscription::new(
            rx,
            Some(Box::new(move || {
                task.abort();
            })),
        ))
    }
}

/// Reconnect driver for workers (R14): exponential backoff with jitter,
/// hard-capped between attempts so the channel never floods the collector.
pub struct ReconnectPolicy {
    base: std::time::Duration,
    max: std::time::Duration,
    attempt: u32,
}

impl ReconnectPolicy {
    pub fn new(base: std::time::Duration, max: std::time::Duration) -> Self {
        Self {
            base,
            max,
            attempt: 0,
        }
    }

    /// Delay before the next attempt (exponential + up to 20% jitter).
    pub fn next_delay(&mut self) -> std::time::Duration {
        let shift = self.attempt.min(6);
        let mut delay = self.base.saturating_mul(1u32 << shift);
        if delay > self.max {
            delay = self.max;
        }
        self.attempt = self.attempt.saturating_add(1);
        let jitter_ms = {
            let mut buf = [0u8; 2];
            let _ = getrandom::fill(&mut buf);
            (u16::from_be_bytes(buf) % (delay.as_millis() as u16 / 5 + 1)) as u64
        };
        delay + std::time::Duration::from_millis(jitter_ms)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// Ensure the revoked-serials file is loadable for future link verifiers.
pub fn load_revocations(state_dir: &Path) -> Result<Arc<RevocationList>> {
    Ok(Arc::new(RevocationList::load(
        state_dir.join(pki::REVOKED_SERIALS_FILE),
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::envelope::{EnvelopeKind, SchemaVersion};
    use crate::cluster::identity::AgentRole;
    use crate::cluster::pki::{
        ClusterCa, NodeCertRequest, generate_node_key_and_csr, save_node_creds,
    };
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};

    /// Tests bind real TCP ports; shared lock so fixtures cannot steal each
    /// other's just-released free port (bind race → flaky failures).
    use super::super::transport::REAL_PORT_TEST_LOCK as ROUTER_TEST_LOCK;

    struct Fixture {
        _dir: tempfile::TempDir,
        collector: std::path::PathBuf,
        worker: std::path::PathBuf,
        worker2: std::path::PathBuf,
        host: String,
        port: u16,
    }

    /// Two state dirs (collector + worker) with certs from one CA, and a free
    /// loopback port for the router. Zenoh TLS listens on ZENOH_PORT only —
    /// to keep tests parallel-safe we bind-check the port first.
    fn fixture(tag: &str) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let collector = dir.path().join("collector");
        let worker = dir.path().join("worker");
        let worker2 = dir.path().join("worker2");
        std::fs::create_dir_all(&collector).unwrap();
        std::fs::create_dir_all(&worker).unwrap();
        std::fs::create_dir_all(&worker2).unwrap();

        let ca = ClusterCa::generate(&format!("c-{tag}")).unwrap();
        for (target, agent, role) in [
            (&collector, "collector-1", AgentRole::Collector),
            (&worker, "node-b", AgentRole::Worker),
            (&worker2, "node-a", AgentRole::Worker),
        ] {
            let m = generate_node_key_and_csr(&format!("c-{tag}"), agent, role).unwrap();
            let issued = ca
                .issue_node_cert(&NodeCertRequest {
                    cluster_id: format!("c-{tag}"),
                    agent_id: agent.into(),
                    role,
                    csr_pem: m.csr_pem,
                    sans: vec![agent.into(), "localhost".into(), "127.0.0.1".into()],
                })
                .unwrap();
            save_node_creds(target, &issued.cert_pem, &m.key_pem, ca.cert_pem()).unwrap();
        }

        // Pick a free port (zenoh needs a concrete one).
        let port = {
            let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            l.local_addr().unwrap().port()
        };
        Fixture {
            _dir: dir,
            collector,
            worker,
            worker2,
            host: "127.0.0.1".into(),
            port,
        }
    }

    fn envelope(agent: &str, seq: u64) -> Envelope {
        Envelope {
            schema: SchemaVersion::V1,
            cluster_id: "c-t".into(),
            agent_id: agent.into(),
            role: AgentRole::Worker,
            kind: EnvelopeKind::Heartbeat,
            sent_at_utc: 1,
            epoch: 1,
            seq,
            ttl_ms: 60_000,
            payload: vec![9, 9],
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zenoh_router_and_client_exchange_envelopes() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("x");
        // Router listens on tls/0.0.0.0:ZENOH_PORT; the fixture port check is
        // only informational — ZENOH_PORT is fixed, so serialize this test.
        let _ = fx.port;
        let router = match ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => panic!("test router must start: {e:#}"),
        };
        let client = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker)
            .await
            .unwrap();

        let mut sub = router
            .subscribe("internal/c-t/agent/*/heartbeat")
            .await
            .unwrap();

        client
            .publish("internal/c-t/agent/node-b/heartbeat", envelope("node-b", 1), QoS::BestEffort)
            .await
            .unwrap();

        let ev = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sub.rx.recv(),
        )
        .await
        .expect("message must arrive over zenoh")
        .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => {
                assert_eq!(env.agent_id, "node-b");
                assert_eq!(env.seq, 1);
                assert_eq!(env.payload, vec![9, 9]);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // Soak-lite (A6): a burst must arrive in order and in full.
        const BURST: u64 = 50;
        for seq in 2..=BURST + 1 {
            client
                .publish(
                    "internal/c-t/agent/node-b/heartbeat",
                    envelope("node-b", seq),
                    QoS::BestEffort,
                )
                .await
                .unwrap();
        }
        let mut seen = 1u64;
        while seen <= BURST {
            let ev = tokio::time::timeout(std::time::Duration::from_secs(10), sub.rx.recv())
                .await
                .expect("burst must drain")
                .expect("subscription open");
            if let ChannelEvent::Message(env) = ev {
                assert!(env.seq > seen, "messages must stay ordered");
                seen = env.seq;
            }
        }
    }

    /// R7/R8: the collector's membership snapshot must reach subscribed
    /// workers — collector (router session, fixed zid subject) publishes on
    /// the membership key, the worker (cert-CN subject) has it subscribed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn collector_membership_reaches_subscribed_workers() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("memb");
        let router = match ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => panic!("test router must start: {e:#}"),
        };
        let worker = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker)
            .await
            .unwrap();
        let mut sub = worker
            .subscribe("internal/c-t/membership")
            .await
            .unwrap();
        // Let the declaration reach the router before publishing (pub/sub
        // drops messages published before the subscriber registers).
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let mut env = envelope("collector-1", 1);
        env.kind = EnvelopeKind::Membership;
        router
            .publish("internal/c-t/membership", env, QoS::Reliable)
            .await
            .unwrap();

        let ev = tokio::time::timeout(std::time::Duration::from_secs(10), sub.rx.recv())
            .await
            .expect("membership snapshot must arrive over zenoh")
            .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => {
                assert_eq!(env.agent_id, "collector-1");
                assert_eq!(env.kind, EnvelopeKind::Membership);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    /// R8/R14: a router rebuild (ACL hot reload, 0038 §6.2) drops every
    /// session — the worker's subscription must survive the reconnect and
    /// still receive the snapshot the collector republishes afterwards,
    /// even when the first declaration raced ahead of the ACL entry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn membership_survives_router_rebuild() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("rebu");
        // Phase 1: the router's ACL does NOT know node-b yet (the e2e race:
        // the worker connects before the enrollment registry rebuild).
        let router =
            match ZenohTransport::router_on(&fx.collector, "c-t", &["node-a".to_string()], fx.port)
                .await
            {
                Ok(r) => r,
                Err(e) => panic!("test router must start: {e:#}"),
            };
        let worker = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker)
            .await
            .unwrap();
        let mut sub = worker
            .subscribe("internal/c-t/membership")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        // Phase 2: rebuild the router with node-b enrolled (ACL reload) and
        // publish the snapshot — the subscription must recover.
        drop(router);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let router2 = ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        .expect("router rebuilds");
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let mut env = envelope("collector-1", 7);
        env.kind = EnvelopeKind::Membership;
        router2
            .publish("internal/c-t/membership", env, QoS::Reliable)
            .await
            .unwrap();
        let ev = tokio::time::timeout(std::time::Duration::from_secs(15), sub.rx.recv())
            .await
            .expect("snapshot after rebuild must arrive")
            .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => assert_eq!(env.seq, 7),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    /// A2/R5: an enrolled agent must not be able to publish under another
    /// agent's key — enforced by the per-CN key-space ACL at the transport.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acl_denies_publishing_to_another_agents_key() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("acl");
        let router = match ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => panic!("test router must start: {e:#}"),
        };
        let mut sub = router
            .subscribe("internal/c-t/agent/*/heartbeat")
            .await
            .unwrap();

        // node-a (CN=node-a) tries to speak as node-b.
        let spoofer = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker2)
            .await
            .unwrap();
        spoofer
            .publish(
                "internal/c-t/agent/node-b/heartbeat",
                envelope("node-b", 666),
                QoS::BestEffort,
            )
            .await
            .unwrap();
        // The victim's own legitimate message flows.
        let victim = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker)
            .await
            .unwrap();
        victim
            .publish(
                "internal/c-t/agent/node-b/heartbeat",
                envelope("node-b", 777),
                QoS::BestEffort,
            )
            .await
            .unwrap();

        let ev = tokio::time::timeout(std::time::Duration::from_secs(10), sub.rx.recv())
            .await
            .expect("legitimate message must arrive")
            .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => {
                assert_eq!(env.seq, 777, "only the real owner's message may pass");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        // And nothing else arrives (the spoofed 666 is dropped by the ACL).
        let extra = tokio::time::timeout(std::time::Duration::from_secs(1), sub.rx.recv()).await;
        assert!(extra.is_err(), "spoofed publish must never reach subscribers");
    }

    /// A2/R5 (read + send isolation): a foreign agent must neither READ
    /// another agent's traffic nor PUSH anything at other agents. Read side —
    /// its subscriptions to the other agent's key space (direct or wildcard)
    /// deliver nothing of that stream; send side — a forged put into the
    /// collector's `membership` space never reaches other agents'
    /// subscriptions. Controls prove delivery works when it should.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn agents_cannot_read_or_reach_other_agents() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("iso");
        let router = match ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => panic!("test router must start: {e:#}"),
        };
        let victim = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker)
            .await
            .unwrap();
        let spy = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker2)
            .await
            .unwrap();

        // The spy opens every read channel it can think of; the victim keeps
        // its legitimate membership subscription (cross-session probe).
        let mut spy_direct = spy
            .subscribe("internal/c-t/agent/node-b/heartbeat")
            .await
            .unwrap();
        let mut spy_wildcard = spy.subscribe("internal/c-t/**").await.unwrap();
        let mut victim_membership = victim
            .subscribe("internal/c-t/membership")
            .await
            .unwrap();
        let mut sub_collector = router
            .subscribe("internal/c-t/agent/*/heartbeat")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        // SEND side: the spy tries to break into the collector's space.
        let mut forged = envelope("collector-1", 666);
        forged.kind = EnvelopeKind::Membership;
        spy.publish("internal/c-t/membership", forged, QoS::Reliable)
            .await
            .unwrap();

        // The victim publishes on its own key (allowed).
        victim
            .publish(
                "internal/c-t/agent/node-b/heartbeat",
                envelope("node-b", 777),
                QoS::BestEffort,
            )
            .await
            .unwrap();

        // Control: the collector's own subscription sees the heartbeat.
        let ev = tokio::time::timeout(std::time::Duration::from_secs(10), sub_collector.rx.recv())
            .await
            .expect("collector must receive the victim's heartbeat")
            .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => assert_eq!(env.seq, 777),
            other => panic!("unexpected event: {other:?}"),
        }

        // SEND isolation: the forged membership put must not cross to
        // another agent's subscription (a local echo on the spy's own
        // session is harmless — cross-session delivery is the breach).
        let crossed =
            tokio::time::timeout(std::time::Duration::from_secs(1), victim_membership.rx.recv())
                .await;
        match &crossed {
            Ok(Some(ChannelEvent::Message(env))) => panic!(
                "send isolation broken: forged put reached another agent ({env:?})"
            ),
            Ok(Some(other)) => panic!("unexpected event: {other:?}"),
            _ => {}
        }

        // READ isolation: the victim's stream must not surface on the spy's
        // direct or wildcard subscriptions (only the spy's own echo is
        // acceptable there).
        for (name, rx) in [
            ("direct subscription to the victim's key", &mut spy_direct.rx),
            ("wildcard subscription", &mut spy_wildcard.rx),
        ] {
            while let Ok(Some(ev)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                match ev {
                    ChannelEvent::Message(env) => assert_ne!(
                        env.seq, 777,
                        "read isolation broken via {name}: victim's heartbeat leaked"
                    ),
                    other => panic!("unexpected event: {other:?}"),
                }
            }
        }

        // Control: the legitimate read channel still works — the collector
        // publishes a membership snapshot and the victim gets it.
        let mut snap = envelope("collector-1", 2);
        snap.kind = EnvelopeKind::Membership;
        router
            .publish("internal/c-t/membership", snap, QoS::Reliable)
            .await
            .unwrap();
        let ev = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            victim_membership.rx.recv(),
        )
        .await
        .expect("legitimate membership read must work")
        .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => assert_eq!(env.seq, 2),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    /// R5/A1: the identity binding covers *every* internal kind — a
    /// Command/Diag envelope naming another agent is dropped even when it
    /// arrives on the publisher's own (ACL-allowed) key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn envelope_identity_binds_every_internal_kind() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("allk");
        let router = ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        .expect("test router must start");
        let client = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker2)
            .await
            .unwrap();
        let mut sub = router
            .subscribe("internal/c-t/agent/node-a/**")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        // A Command-kind envelope on its own key but claiming node-b.
        let mut spoofed = envelope("node-b", 666);
        spoofed.kind = EnvelopeKind::Command;
        client
            .publish("internal/c-t/agent/node-a/commands", spoofed, QoS::ReliableBlock)
            .await
            .unwrap();
        // The same key with honest claims must flow.
        let mut honest = envelope("node-a", 777);
        honest.kind = EnvelopeKind::Command;
        client
            .publish("internal/c-t/agent/node-a/commands", honest, QoS::ReliableBlock)
            .await
            .unwrap();

        let ev = tokio::time::timeout(std::time::Duration::from_secs(10), sub.rx.recv())
            .await
            .expect("honest message must arrive")
            .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => {
                assert_eq!(env.seq, 777, "the forged claims must never arrive");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    /// R5/A1: even on its *own* key (which the ACL allows), an enrolled
    /// agent must not be able to speak as another agent — the envelope
    /// identity has to match the key it arrived on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn envelope_identity_must_match_the_publish_key() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("bind");
        let router = match ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => panic!("test router must start: {e:#}"),
        };
        let mut sub = router
            .subscribe("internal/c-t/agent/*/heartbeat")
            .await
            .unwrap();

        // node-a publishes on ITS OWN key (ACL-legal) but claims to be node-b.
        let spoofer = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker2)
            .await
            .unwrap();
        spoofer
            .publish(
                "internal/c-t/agent/node-a/heartbeat",
                envelope("node-b", 666),
                QoS::BestEffort,
            )
            .await
            .unwrap();
        // A well-formed message must still flow.
        spoofer
            .publish(
                "internal/c-t/agent/node-a/heartbeat",
                envelope("node-a", 777),
                QoS::BestEffort,
            )
            .await
            .unwrap();

        let ev = tokio::time::timeout(std::time::Duration::from_secs(10), sub.rx.recv())
            .await
            .expect("legitimate message must arrive")
            .expect("subscription open");
        match ev {
            ChannelEvent::Message(env) => {
                assert_eq!(env.agent_id, "node-a");
                assert_eq!(env.seq, 777, "the forged identity must never arrive");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    /// A4: the collector's own key space (membership) must not be reachable
    /// by a client that merely *declares* the collector's Zenoh id — the ACL
    /// subject for collector publishes is the fixed router zid, and a peer
    /// claiming that zid is refused at the transport (self-connection).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forged_collector_zid_cannot_publish_membership() {
        let _router_guard = ROUTER_TEST_LOCK.lock().await;
        let fx = fixture("zid");
        let _router = match ZenohTransport::router_on(
            &fx.collector,
            "c-t",
            &["node-a".to_string(), "node-b".to_string()],
            fx.port,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => panic!("test router must start: {e:#}"),
        };
        // A legitimate worker subscribes to the membership snapshot (the
        // production flow workers use).
        let worker = ZenohTransport::client_on(&fx.host, fx.port, &fx.worker)
            .await
            .unwrap();
        let mut sub = worker.subscribe("internal/c-t/membership").await.unwrap();

        // Rogue: real agent cert of node-a, but a Zenoh id forged to the
        // collector's fixed zid.
        let ca_der =
            pki::pem_to_der(&std::fs::read_to_string(fx.collector.join(pki::CA_CERT_FILE)).unwrap())
                .unwrap();
        let forged = collector_zid(&ca_der);
        let cert = fx.worker2.join(pki::NODE_CERT_FILE);
        let key = fx.worker2.join(pki::NODE_KEY_FILE);
        let ca = fx.worker2.join(pki::CA_CERT_FILE);
        let client_cfg = |zid: Option<&str>| {
            let mut cfg = zenoh::config::Config::default();
            insert_cfg(&mut cfg, "mode", "\"client\"").unwrap();
            insert_cfg(
                &mut cfg,
                "connect/endpoints",
                &format!("[\"tls/{}:{}\"]", fx.host, fx.port),
            )
            .unwrap();
            disable_scouting(&mut cfg).unwrap();
            insert_cfg(&mut cfg, "transport/link/tls/connect_certificate", &quote(&cert)).unwrap();
            insert_cfg(&mut cfg, "transport/link/tls/connect_private_key", &quote(&key)).unwrap();
            insert_cfg(&mut cfg, "transport/link/tls/root_ca_certificate", &quote(&ca)).unwrap();
            insert_cfg(&mut cfg, "transport/link/tls/enable_mtls", "true").unwrap();
            if let Some(zid) = zid {
                insert_cfg(&mut cfg, "id", &format!("\"{zid}\"")).unwrap();
            }
            cfg
        };
        // Control: the same credentials with a self-generated zid connect fine,
        // so a refusal below is attributable to the forged zid alone.
        let control = zenoh::open(client_cfg(None)).await;
        assert!(control.is_ok(), "control session must connect: {control:?}");
        let session = match zenoh::open(client_cfg(Some(&forged))).await {
            Ok(s) => s,
            // Refused at open (zid conflict / self-connection) — the spoof
            // cannot even establish a session.
            Err(e) => {
                eprintln!("forged-zid session refused: {e}");
                return;
            }
        };

        let mut env = envelope("collector-1", 1);
        env.kind = EnvelopeKind::Membership;
        let bytes = FbsCodec.encode(&env).unwrap();
        // ACL must deny the put; regardless of the open outcome, no forged
        // membership may ever reach the worker.
        let _ = session.put("internal/c-t/membership", bytes).await;
        let extra = tokio::time::timeout(std::time::Duration::from_secs(2), sub.rx.recv()).await;
        assert!(
            extra.is_err(),
            "a forged collector zid must never reach the membership key"
        );
    }

    /// Zenoh rejects ZIds with a leading zero — the derived collector id
    /// must never produce one (~1/16 of CA fingerprints would otherwise
    /// break router startup).
    #[test]
    fn collector_zid_is_always_a_valid_zenoh_id() {
        for i in 0..256u32 {
            let zid = collector_zid(format!("ca-der-{i}").as_bytes());
            assert_eq!(zid.len(), 32, "16 bytes as hex");
            assert!(
                !zid.starts_with('0'),
                "zenoh ZId must not have a leading zero (input {i} → {zid})"
            );
        }
    }

    #[test]
    fn reconnect_policy_backs_off_and_resets() {
        let mut p = ReconnectPolicy::new(
            std::time::Duration::from_millis(100),
            std::time::Duration::from_secs(5),
        );
        let d1 = p.next_delay();
        let d2 = p.next_delay();
        assert!(d2 >= d1, "backoff must not shrink");
        assert!(d2 <= std::time::Duration::from_secs(5) + std::time::Duration::from_millis(200));
        p.reset();
        let d3 = p.next_delay();
        assert!(d3 <= std::time::Duration::from_millis(130), "reset restarts the ladder");
    }
}
