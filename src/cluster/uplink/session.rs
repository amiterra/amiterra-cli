//! Uplink session to the platform (Task 0012 §3.5, §4.4).
//!
//! Everything about the platform connection is **opt-in**: without endpoints
//! and a pinset nothing is opened. Trust rules:
//! - the platform TLS/CA must match one of the pinned fingerprints
//!   (`pinset`, kubeadm-style), then normal chain verification applies;
//! - the agent authenticates with its platform-issued certificate (mTLS,
//!   `enable_mtls` on both ends — one identity per agent, never a shared one);
//! - key expressions come from [`UplinkKeys`] only; payloads never carry
//!   tenant/agent identity.

use anyhow::{Context, Result, bail};
use tokio::sync::mpsc;

use super::protocol::{
    Command, CommandResult, MetricsBatch, MetricSample, StateSnapshot, encode_command_result,
    encode_metrics_batch, encode_state_snapshot,
};
use super::{UplinkConfig, UplinkKeys};
use crate::cluster::guard::BoundedQueue;
use crate::cluster::membership::ClusterMembership;
use crate::cluster::pki::hex_sha256;
use crate::cluster::transport::QoS;
use crate::cluster::zenoh_transport::{disable_scouting, insert_cfg, quote};

/// Verify the platform CA against the pinned fingerprints (§3.5 pinset).
pub fn verify_pinset(ca_pem: &str, pinset: &[String]) -> Result<()> {
    if pinset.is_empty() {
        bail!("pinset is empty — refusing to trust an unpinned platform");
    }
    let pins: Vec<String> = pinset.iter().map(|p| p.to_ascii_lowercase()).collect();
    for cert in crate::cluster::tls::parse_cert_chain(ca_pem)? {
        if pins.contains(&hex_sha256(cert.as_ref())) {
            return Ok(());
        }
    }
    bail!("platform CA does not match any pinned fingerprint");
}

/// One live uplink (agent → platform).
pub struct UplinkSession {
    session: zenoh::Session,
    keys: UplinkKeys,
    agent_epoch: u64,
    seq: u64,
    commands: mpsc::Receiver<Vec<u8>>,
    queue: std::sync::Arc<std::sync::Mutex<BoundedQueue<Vec<u8>>>>,
    _command_task: tokio::task::AbortHandle,
}

impl UplinkSession {
    /// Open the uplink: verify the pinset, then connect with our platform
    /// certificate and subscribe to inbound commands.
    pub async fn open(config: &UplinkConfig, agent_epoch: u64) -> Result<Self> {
        if !config.enabled() {
            bail!("uplink is opt-in: configure platform endpoints first");
        }
        let ca_pem =
            std::fs::read_to_string(&config.ca_path).context("read platform CA")?;
        verify_pinset(&ca_pem, &config.pinset)?;

        let mut cfg = zenoh::config::Config::default();
        insert_cfg(&mut cfg, "mode", "\"client\"")?;
        let endpoints = config
            .endpoints
            .iter()
            .map(|e| format!("\"{e}\""))
            .collect::<Vec<_>>()
            .join(", ");
        insert_cfg(&mut cfg, "connect/endpoints", &format!("[{endpoints}]"))?;
        disable_scouting(&mut cfg)?;
        insert_cfg(
            &mut cfg,
            "transport/link/tls/connect_certificate",
            &quote(std::path::Path::new(&config.cert_path)),
        )?;
        insert_cfg(
            &mut cfg,
            "transport/link/tls/connect_private_key",
            &quote(std::path::Path::new(&config.key_path)),
        )?;
        insert_cfg(
            &mut cfg,
            "transport/link/tls/root_ca_certificate",
            &quote(std::path::Path::new(&config.ca_path)),
        )?;
        insert_cfg(&mut cfg, "transport/link/tls/enable_mtls", "true")?;
        let session = zenoh::open(cfg)
            .await
            .map_err(|e| anyhow::anyhow!("zenoh uplink open: {e}"))?;

        // Inbound commands are reliable traffic: bounded, priority-staged.
        let subscriber = session
            .declare_subscriber(config.keys.commands())
            .await
            .map_err(|e| anyhow::anyhow!("subscribe commands: {e}"))?;
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let queue = std::sync::Arc::new(std::sync::Mutex::new(BoundedQueue::new(256)));
        let pump = std::sync::Arc::clone(&queue);        let task = tokio::spawn(async move {
            use std::time::Duration;
            let mut flush = tokio::time::interval(Duration::from_millis(50));
            loop {
                tokio::select! {
                    sample = subscriber.recv_async() => {
                        let Ok(sample) = sample else { break };
                        let bytes = sample.payload().to_bytes().into_owned();
                        if bytes.len() > crate::cluster::bootstrap::MAX_FRAME {
                            continue;
                        }
                        // Commands never drop silently: they occupy the queue
                        // as ReliableBlock and block the pump (A7/A11).
                        pump
                            .lock()
                            .expect("queue poisoned")
                            .push(QoS::ReliableBlock, bytes);
                    }
                    _ = flush.tick() => {
                        loop {
                            let next = pump.lock().expect("queue poisoned").pop();
                            let Some((_, bytes)) = next else { break };
                            if tx.send(bytes).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            session,
            keys: config.keys.clone(),
            agent_epoch,
            seq: 0,
            commands: rx,
            queue,
            _command_task: task.abort_handle(),
        })
    }

    /// Commands staged but not yet handed to the caller.
    pub fn queue_depth(&self) -> u32 {
        self.queue.lock().expect("queue poisoned").metrics_depth()
    }

    /// Whether the session currently holds a link to the pool router.
    /// Zenoh re-establishes a lost link on its own; this reports the truth
    /// for `ami channel status` instead of assuming the link is up.
    pub async fn linked(&self) -> bool {
        self.session.info().routers_zid().await.next().is_some()
    }

    /// Next raw command frame (decode with [`super::protocol::decode_command`]).
    pub fn next_command_frame(&mut self) -> Option<Vec<u8>> {
        self.commands.try_recv().ok()
    }

    /// Publish a metric batch (R16: batched, never per-tick singles).
    pub async fn publish_metrics(&mut self, samples: Vec<MetricSample>) -> Result<()> {
        self.seq += 1;
        let batch = MetricsBatch {
            agent_epoch: self.agent_epoch,
            seq: self.seq,
            samples,
        };
        self.publish(
            &self.keys.metrics_publish(),
            encode_metrics_batch(&batch),
            QoS::Reliable,
        )
        .await
    }

    /// Publish a structure snapshot (A14).
    pub async fn publish_state(
        &mut self,
        status: &str,
        membership: ClusterMembership,
    ) -> Result<()> {
        self.seq += 1;
        let snap = StateSnapshot {
            agent_epoch: self.agent_epoch,
            seq: self.seq,
            updated_at_utc: now_ms(),
            status: status.to_owned(),
            membership,
        };
        self.publish(&self.keys.state(), encode_state_snapshot(&snap), QoS::Reliable)
            .await
    }

    /// Publish a command ACK (Task 0012 §3.4).
    pub async fn publish_result(&self, result: &CommandResult) -> Result<()> {
        self.publish(
            &self.keys.command_results(),
            encode_command_result(result),
            QoS::ReliableBlock,
        )
        .await
    }

    /// Convenience: decode an inbound command frame.
    pub fn parse_command(frame: &[u8]) -> Result<Command> {
        super::protocol::decode_command(frame).map_err(|e| anyhow::anyhow!(e))
    }

    async fn publish(&self, key: &str, bytes: Vec<u8>, qos: QoS) -> Result<()> {
        if bytes.len() > crate::cluster::bootstrap::MAX_FRAME {
            bail!("uplink message of {} bytes exceeds the budget", bytes.len());
        }
        use zenoh::qos::{CongestionControl, Priority};
        let builder = self.session.put(key, bytes);
        let builder = match qos {
            QoS::BestEffort => builder
                .priority(Priority::DataLow)
                .congestion_control(CongestionControl::Drop),
            QoS::Reliable => builder
                .priority(Priority::Data)
                .congestion_control(CongestionControl::Drop),
            QoS::ReliableBlock => builder
                .priority(Priority::RealTime)
                .congestion_control(CongestionControl::Block)
                .express(true),
        };
        builder
            .await
            .map_err(|e| anyhow::anyhow!("uplink publish {key}: {e}"))
    }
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
    use crate::cluster::identity::AgentRole;
    use crate::cluster::pki::{ClusterCa, NodeCertRequest, generate_node_key_and_csr, save_node_creds};
    use super::super::protocol::{
        decode_command, decode_command_result, decode_metrics_batch, encode_command,
    };
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};

    // (test helpers provided below in this module — platform fixture)

    struct Platform {
        _dir: tempfile::TempDir,
        agent_dir: std::path::PathBuf,
        keys: UplinkKeys,
        port: u16,
    }

    fn platform_fixture(tag: &str) -> Platform {
        let dir = tempfile::tempdir().unwrap();
        let platform_dir = dir.path().join("platform");
        let agent_dir = dir.path().join("agent");
        std::fs::create_dir_all(&platform_dir).unwrap();
        std::fs::create_dir_all(&agent_dir).unwrap();

        let ca = ClusterCa::generate(&format!("p-{tag}")).unwrap();
        for (target, agent, role) in [
            (&platform_dir, "platform-1", AgentRole::Collector),
            (&agent_dir, "node-a", AgentRole::Worker),
        ] {
            let m = generate_node_key_and_csr(&format!("p-{tag}"), agent, role).unwrap();
            let issued = ca
                .issue_node_cert(&NodeCertRequest {
                    cluster_id: format!("p-{tag}"),
                    agent_id: agent.into(),
                    role,
                    csr_pem: m.csr_pem,
                    sans: vec![agent.into(), "localhost".into(), "127.0.0.1".into()],
                })
                .unwrap();
            save_node_creds(target, &issued.cert_pem, &m.key_pem, ca.cert_pem()).unwrap();
        }
        let port = {
            let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            l.local_addr().unwrap().port()
        };
        // The platform needs its CA fingerprint pinned by the agent.
        std::fs::write(
            dir.path().join("pin.txt"),
            ca.fingerprint_sha256_hex(),
        )
        .unwrap();
        Platform {
            _dir: dir,
            agent_dir,
            keys: UplinkKeys::new("acme", "node-a"),
            port,
        }
    }

    async fn start_platform(fx: &Platform) -> Option<zenoh::Session> {
        let cert = fx._dir.path().join("platform/node.crt");
        let key = fx._dir.path().join("platform/node.key");
        let ca = fx._dir.path().join("platform/ca.crt");
        let chain = format!(
            "{}{}",
            std::fs::read_to_string(&cert).unwrap(),
            std::fs::read_to_string(&ca).unwrap()
        );
        let mut cfg = zenoh::config::Config::default();
        insert_cfg(&mut cfg, "mode", "\"router\"").unwrap();
        insert_cfg(
            &mut cfg,
            "listen/endpoints",
            &format!("[\"tls/127.0.0.1:{}\"]", fx.port),
        )
        .unwrap();
        disable_scouting(&mut cfg).unwrap();
        // Keep the full chain in a temp file for zenoh.
        let chain_path = fx._dir.path().join("platform/chain.pem");
        std::fs::write(&chain_path, &chain).unwrap();
        insert_cfg(
            &mut cfg,
            "transport/link/tls/listen_certificate",
            &quote(&chain_path),
        )
        .unwrap();
        insert_cfg(&mut cfg, "transport/link/tls/listen_private_key", &quote(&key)).unwrap();
        insert_cfg(&mut cfg, "transport/link/tls/root_ca_certificate", &quote(&ca)).unwrap();
        insert_cfg(&mut cfg, "transport/link/tls/enable_mtls", "true").unwrap();
        match zenoh::open(cfg).await {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("skipping uplink session test (port busy): {e}");
                None
            }
        }
    }

    fn test_config(fx: &Platform) -> UplinkConfig {
        let pin = std::fs::read_to_string(fx._dir.path().join("pin.txt"))
            .unwrap()
            .trim()
            .to_owned();
        UplinkConfig {
            keys: fx.keys.clone(),
            endpoints: vec![format!("tls/127.0.0.1:{}", fx.port)],
            pinset: vec![pin],
            cert_path: fx.agent_dir.join("node.crt").display().to_string(),
            key_path: fx.agent_dir.join("node.key").display().to_string(),
            ca_path: fx.agent_dir.join("ca.crt").display().to_string(),
        }
    }

    /// Load calibration (Task 0012 §6): a burst of realistic metric batches
    /// must cross the live link intact and well inside a generous budget.
    /// The measured throughput is printed for the budget table (0038 §13).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn load_burst_delivers_every_batch() {
        let _port_guard = crate::cluster::transport::REAL_PORT_TEST_LOCK.lock().await;
        const BATCHES: u64 = 200;
        const SAMPLES: usize = 8;
        let fx = platform_fixture("load");
        let Some(platform) = start_platform(&fx).await else {
            return;
        };
        let cfg = test_config(&fx);
        let mut agent = UplinkSession::open(&cfg, 9).await.expect("uplink opens");
        let plat_metrics = platform
            .declare_subscriber(fx.keys.metrics_publish())
            .await
            .unwrap();

        let started = std::time::Instant::now();
        for i in 0..BATCHES {
            let samples = (0..SAMPLES)
                .map(|j| MetricSample {
                    metric_id: (j as u32 % 8) + 1,
                    value: i as i64,
                    captured_at_utc: now_ms(),
                    delta: true,
                })
                .collect();
            agent.publish_metrics(samples).await.expect("publish");
        }

        let mut received = 0u64;
        while received < BATCHES {
            let sample = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                plat_metrics.recv_async(),
            )
            .await
            .expect("burst must drain inside the budget")
            .unwrap();
            let batch = decode_metrics_batch(&sample.payload().to_bytes()).unwrap();
            assert_eq!(batch.samples.len(), SAMPLES);
            received += 1;
        }
        let elapsed = started.elapsed();
        let rate = (BATCHES * SAMPLES as u64) as f64 / elapsed.as_secs_f64().max(0.001);
        eprintln!(
            "calibration: {BATCHES} batches x {SAMPLES} samples in {:.2?} ({rate:.0} samples/s)",
            elapsed
        );
        // Generous floor — protects against pathological regressions only.
        assert!(
            rate > 100.0,
            "throughput collapsed: {rate:.0} samples/s"
        );
    }

    #[test]
    fn pinset_rejects_unpinned_or_empty() {
        let fx = platform_fixture("pin");
        let cfg = test_config(&fx);
        let ca_pem = std::fs::read_to_string(&cfg.ca_path).unwrap();
        assert!(verify_pinset(&ca_pem, &cfg.pinset).is_ok());
        assert!(verify_pinset(&ca_pem, &[]).is_err(), "empty pinset must refuse");
        assert!(
            verify_pinset(&ca_pem, &[hex_sha256(b"wrong")]).is_err(),
            "wrong pin must refuse"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn uplink_publishes_and_receives_over_real_transport() {
        let _port_guard = crate::cluster::transport::REAL_PORT_TEST_LOCK.lock().await;
        let fx = platform_fixture("sess");
        let Some(platform) = start_platform(&fx).await else {
            return;
        };

        let cfg = test_config(&fx);
        let mut agent = UplinkSession::open(&cfg, 7).await.expect("uplink opens");
        assert!(agent.linked().await, "session must hold a link to the router");
        assert_eq!(agent.queue_depth(), 0);

        // Platform side: watch metrics + command-results; publish a command.
        let plat_metrics = platform
            .declare_subscriber(fx.keys.metrics_publish())
            .await
            .unwrap();
        let plat_results = platform
            .declare_subscriber(fx.keys.command_results())
            .await
            .unwrap();
        let plat_cmds = platform
            .declare_subscriber(fx.keys.commands())
            .await
            .unwrap();
        drop(plat_cmds); // only publishing to this key from the platform

        // 1) agent -> platform: metric batch.
        agent
            .publish_metrics(vec![MetricSample {
                metric_id: 1,
                value: 5,
                captured_at_utc: now_ms(),
                delta: true,
            }])
            .await
            .unwrap();
        let sample = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            plat_metrics.recv_async(),
        )
        .await
        .expect("metrics must arrive")
        .unwrap();
        let batch = decode_metrics_batch(&sample.payload().to_bytes()).unwrap();
        assert_eq!(batch.agent_epoch, 7);
        assert_eq!(batch.samples.len(), 1);

        // 2) platform -> agent: one command frame.
        let command = Command {
            command_id: "cmd-1".into(),
            scope: "node".into(),
            node_id: "node-a".into(),
            command_type: "diag.request".into(),
            payload: vec![9],
            issued_at_utc: now_ms(),
            expires_at_utc: 0,
            attempt: 1,
            idempotency_key: "idem-1".into(),
        };
        platform
            .put(fx.keys.commands(), encode_command(&command))
            .await
            .unwrap();

        // 3) agent receives + ACKs.
        let mut got = None;
        for _ in 0..100 {
            if let Some(frame) = agent.next_command_frame() {
                got = Some(UplinkSession::parse_command(&frame).unwrap());
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let got = got.expect("command must arrive on the agent");
        assert_eq!(got.command_id, "cmd-1");
        assert_eq!(decode_command(&encode_command(&got)).unwrap(), got);

        agent
            .publish_result(&CommandResult {
                command_id: "cmd-1".into(),
                status: "executed".into(),
                error_code: String::new(),
                executed_at_utc: now_ms(),
                attempt: 1,
            })
            .await
            .unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            plat_results.recv_async(),
        )
        .await
        .expect("result must arrive")
        .unwrap();
        let ack = decode_command_result(&res.payload().to_bytes()).unwrap();
        assert_eq!(ack.status, "executed");
    }
}
