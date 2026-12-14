//! Daemon integration: run the cluster agent channel if identity exists.
//!
//! Identity file (written by join/init):
//!   /etc/amiterra/cluster-identity.yaml  or  $AMITERRA_HOME/cluster-identity.yaml
//!
//! Fields: cluster_id, agent_id, role, collector_endpoint, collector_agent_id.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cluster::cli::{write_status, ChannelStatus};
use crate::cluster::diag::DebugSwitch;
use crate::cluster::identity::ClusterIdentity;
use crate::cluster::worker::Worker;
use crate::cluster::HEARTBEAT_INTERVAL_SECS;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterIdentityFile {
    pub cluster_id: String,
    pub agent_id: String,
    pub role: String,
    pub collector_endpoint: String,
    #[serde(default)]
    pub collector_agent_id: Option<String>,
}

impl ClusterIdentityFile {
    /// Load from the first *existing* candidate. A file that exists but is
    /// invalid is a hard error (do not silently fall through).
    pub fn load_default() -> Result<Option<Self>, String> {
        let candidates = [
            PathBuf::from("/etc/amiterra/cluster-identity.yaml"),
            {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                PathBuf::from(home).join(".amiterra/cluster-identity.yaml")
            },
        ];
        for p in &candidates {
            if p.exists() {
                return Self::load(p).map(Some);
            }
        }
        Ok(None)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_yaml::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Persist the identity file (not secret) atomically.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let yaml = serde_yaml::to_string(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("yaml.tmp");
        std::fs::write(&tmp, yaml).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn to_identity(&self) -> Result<ClusterIdentity, String> {
        if self.cluster_id.is_empty() || self.agent_id.is_empty() {
            return Err("cluster_id/agent_id must be non-empty".into());
        }
        if self.collector_endpoint.is_empty() {
            return Err("collector_endpoint must be non-empty".into());
        }
        let role = match self.role.as_str() {
            "collector" => crate::cluster::identity::AgentRole::Collector,
            "worker" => crate::cluster::identity::AgentRole::Worker,
            other => {
                return Err(format!(
                    "invalid role {other:?}: expected collector|worker"
                ))
            }
        };
        // Same identity bounds as everywhere else (charset etc.) — an
        // identity file must not be an ACL-injection vector.
        crate::cluster::pki::validate_identity(&self.cluster_id, &self.agent_id, role)
            .map_err(|e| e.to_string())?;
        match role {
            crate::cluster::identity::AgentRole::Collector => Ok(ClusterIdentity::collector(
                &self.cluster_id,
                &self.agent_id,
                &self.collector_endpoint,
            )),
            // Worker must know its collector explicitly (R3) — never
            // default to self.
            crate::cluster::identity::AgentRole::Worker => {
                let collector_agent_id = self
                    .collector_agent_id
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or("worker requires collector_agent_id")?;
                Ok(ClusterIdentity::worker(
                    &self.cluster_id,
                    &self.agent_id,
                    &self.collector_endpoint,
                    collector_agent_id,
                ))
            }
        }
    }
}

/// Persist a minimal status snapshot (for `ami cluster status`).
pub fn persist_status(
    id: &ClusterIdentity,
    state: &str,
    epoch: u64,
    seq: u64,
    debug: bool,
    membership: Option<crate::cluster::membership::ClusterMembership>,
    metrics: crate::cluster::guard::ChannelMetrics,
) {
    let st = ChannelStatus {
        cluster_id: id.cluster_id.clone(),
        agent_id: id.agent_id.clone(),
        role: id.role.as_str().to_string(),
        state: state.to_string(),
        debug,
        epoch,
        seq,
        metrics,
        membership,
    };
    if let Err(e) = write_status(&st) {
        tracing::warn!("channel status persist failed: {e}");
    }
}

/// Background worker loop: heartbeat + status persist (no Zenoh yet —
/// transport is injected in tests; production uses Zenoh backend).
pub async fn run_worker_channel(
    id: ClusterIdentity,
    debug: DebugSwitch,
    interval: Duration,
) {
    use crate::cluster::transport::ChannelTransport;
    let mut worker = Worker::new(id.clone(), crate::cluster::cli::state_dir().join("membership.bin"));
    worker.load_cache();
    worker.mark_joined();
    debug.log(&crate::cluster::diag::trace_interaction(
        "->",
        "worker-start",
        &id.cluster_id,
        &id.agent_id,
        worker.boot_epoch(),
        0,
    ));

    let (host, port) = endpoint_addr(&id.collector_endpoint);
    let mut backoff = crate::cluster::zenoh_transport::ReconnectPolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(60),
    );
    loop {
        // R14: connect with backoff + jitter; the channel never floods.
        let transport = match crate::cluster::zenoh_transport::ZenohTransport::client_on(
            &host,
            port,
            Path::new(crate::cluster::pki::CLUSTER_STATE_DIR),
        )
        .await
        {
            Ok(t) => {
                backoff.reset();
                t
            }
            Err(e) => {
                worker.metrics.reconnects += 1;
                tracing::warn!("channel connect to {host} failed: {e:#}");
                tokio::time::sleep(backoff.next_delay()).await;
                continue;
            }
        };
        let mut sub = match transport
            .subscribe(&crate::cluster::collector::membership_key(&id.cluster_id))
            .await
        {
            Ok(s) => {
                tracing::info!("channel membership subscription established");
                Some(s)
            }
            Err(e) => {
                tracing::warn!("channel membership subscribe failed: {e:#}");
                None
            }
        };

        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown_signal() => {
                    // R10: announce the departure before the process exits.
                    if let Err(e) = worker.send_leave(&transport).await {
                        tracing::warn!("leave notification failed: {e}");
                    }
                    return;
                }
                _ = tick.tick() => {
                    if crate::cluster::cli::debug_enabled() {
                        debug.enable();
                    } else {
                        debug.disable();
                    }
                    if worker.observe_rss() {
                        tracing::warn!("worker RSS exceeds the channel budget (R18b)");
                    }
                    match worker.send_heartbeat(&transport).await {
                        Ok(()) => {
                            debug.log(&crate::cluster::diag::trace_interaction(
                                "->",
                                "heartbeat",
                                &id.cluster_id,
                                &id.agent_id,
                                worker.boot_epoch(),
                                0,
                            ));
                        }
                        Err(e) => {
                            // Transport lost: fall through to the reconnect loop.
                            tracing::warn!("heartbeat publish failed: {e}; reconnecting");
                            break;
                        }
                    }
                    let mut metrics = worker.metrics.clone();
                    metrics.queue_depth = sub.as_ref().map(|s| s.rx.len() as u32).unwrap_or(0);
                    persist_status(
                        worker.identity(),
                        match worker.state() {
                            crate::cluster::worker::WorkerState::Pending => "pending",
                            crate::cluster::worker::WorkerState::ActiveOnline => "active_online",
                            crate::cluster::worker::WorkerState::ActiveOffline => "active_offline",
                        },
                        worker.boot_epoch(),
                        0,
                        debug.enabled(),
                        worker.membership().cloned(),
                        metrics,
                    );
                }
                ev = recv_event(&mut sub) => {
                    match ev {
                        Some(crate::cluster::transport::ChannelEvent::Message(env)) => {
                            use crate::cluster::envelope::EnvelopeKind;
                            let kind = env.kind;
                            let claimed = env.agent_id.clone();
                            if let Err(e) = worker.handle_inbound(&env) {
                                tracing::warn!(kind = ?kind, %claimed, "channel inbound rejected: {e}");
                                debug.log(&format!("inbound rejected: {e}"));
                            } else if kind == EnvelopeKind::Membership {
                                tracing::info!(
                                    agents = worker.membership().map(|m| m.agents.len()).unwrap_or(0),
                                    "membership snapshot cached from collector"
                                );
                            }
                        }
                        // Subscription died with its transport: reconnect.
                        None => break,
                        // Connection-state events are informational here.
                        Some(_) => {}
                    }
                }
            }
        }
    }
}

/// Resolve on SIGINT/SIGTERM (systemd stop) — drives the graceful leave.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Split a `tls://host:port` identity endpoint into host and port; a missing
/// port falls back to the channel default (the identity file is authoritative
/// when it names one).
fn endpoint_addr(endpoint: &str) -> (String, u16) {
    let rest = endpoint
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(endpoint);
    match rest.rsplit_once(':') {
        Some((host, port)) => match port.parse() {
            Ok(p) if p > 0 => (host.to_owned(), p),
            _ => (rest.to_owned(), crate::cluster::CHANNEL_PORT),
        },
        None => (rest.to_owned(), crate::cluster::CHANNEL_PORT),
    }
}

/// Await the next subscription event (None when no subscription).
async fn recv_event(
    sub: &mut Option<crate::cluster::transport::TransportSubscription>,
) -> Option<crate::cluster::transport::ChannelEvent> {
    match sub {
        Some(s) => s.rx.recv().await,
        None => std::future::pending().await,
    }
}

pub async fn run_collector_channel(id: ClusterIdentity, debug: DebugSwitch, interval: Duration) {
    use crate::cluster::collector::Collector;
    use crate::cluster::transport::{ChannelTransport, QoS};
    let state = crate::cluster::cli::state_dir();
    let mut collector = Collector::new(id.clone(), next_collector_epoch(&state));

    // Join-time enrollment endpoint (Design 0038 §2.2 bootstrap-flow):
    // serves node certificates over pinned TLS; token auth inside.
    match crate::cluster::bootstrap::load_collector_service(
        Path::new(crate::cluster::pki::CLUSTER_STATE_DIR),
        &id.cluster_id,
    ) {
        Ok(service) => {
            let bind = tokio::net::TcpListener::bind((
                "0.0.0.0",
                crate::cluster::bootstrap::BOOTSTRAP_PORT,
            ))
            .await;
            match bind {
                Ok(listener) => {
                    tracing::info!(
                        port = crate::cluster::bootstrap::BOOTSTRAP_PORT,
                        "channel bootstrap endpoint listening"
                    );
                    tokio::spawn(async move {
                        if let Err(e) = std::sync::Arc::new(service).serve(listener).await {
                            tracing::warn!("channel bootstrap endpoint stopped: {e:#}");
                        }
                    });
                }
                Err(e) => tracing::warn!("channel bootstrap listener failed: {e}"),
            }
        }
        Err(e) => {
            tracing::warn!("channel bootstrap unavailable (channel PKI not initialized?): {e:#}")
        }
    }

    // Real transport (R11): Zenoh router with mTLS links and the per-agent
    // key-space ACL. Zenoh ACL is open-time configuration — when the
    // enrollment registry grows we rebuild the session (workers reconnect
    // with backoff; that is the rolling reload sanctioned by Task 0012 §3.5).
    let state_dir = Path::new(crate::cluster::pki::CLUSTER_STATE_DIR);
    let enrolled_path = state_dir.join(crate::cluster::bootstrap::ENROLLED_IDS_FILE);
    'router: loop {
        let agents = crate::cluster::bootstrap::load_enrolled_ids(state_dir);
        // The enrollment registry is the join authority (certificates are
        // only issued into it): join new agents, drop revoked ones.
        collector.sync_enrolled(&agents);
        // (Re)building the router drops every session — republish the
        // snapshot so reconnecting workers cannot miss it (≤5 min refresh).
        collector.force_republish();
        let transport =
            match crate::cluster::zenoh_transport::ZenohTransport::router_on_ports(
                state_dir,
                &id.cluster_id,
                &agents,
                // Migration window (Design 0039 §3.5): the collector keeps the
                // legacy 7447 listener so pre-17447 identity files work.
                &[crate::cluster::CHANNEL_PORT, crate::cluster::CHANNEL_PORT_LEGACY],
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!("channel transport unavailable: {e:#}; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue 'router;
                }
            };
        let mut sub = match transport
            .subscribe(&crate::cluster::collector::heartbeat_prefix(&id.cluster_id))
            .await
        {
            Ok(s) => {
                tracing::info!("channel heartbeat subscription established");
                Some(s)
            }
            Err(e) => {
                tracing::warn!("channel heartbeat subscribe failed: {e:#}");
                None
            }
        };
        let registry_stamp = std::fs::metadata(&enrolled_path).ok().and_then(|m| m.modified().ok());
        // Grace window after a (re)build: sessions are reconnecting and
        // re-declaring their subscriptions, and a snapshot published before
        // the declarations land would be lost to the 5-min refresh cap.
        // Republish on every tick until the window closes.
        let rebuild_grace =
            std::time::Instant::now() + crate::cluster::collector::MEMBERSHIP_REBUILD_GRACE;

        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The enrollment registry is polled on a short timer too: a revocation
        // must take effect in seconds, not on the next heartbeat tick (A6).
        let mut registry_watch = tokio::time::interval(Duration::from_secs(5));
        registry_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = registry_watch.tick() => {
                    // Reopen the router when the enrollment registry changed
                    // so revocations and new agents get their key space.
                    let stamp = std::fs::metadata(&enrolled_path).ok().and_then(|m| m.modified().ok());
                    if stamp != registry_stamp {
                        tracing::info!("channel enrollment registry changed; rebuilding router ACL");
                        break;
                    }
                }
                _ = tick.tick() => {
                if std::time::Instant::now() < rebuild_grace {
                    collector.force_republish();
                }
                if crate::cluster::cli::debug_enabled() {
                    debug.enable();
                } else {
                    debug.disable();
                }
                if collector.observe_rss() {
                    tracing::warn!("collector RSS exceeds the channel budget (R18b)");
                }
                if let Some(env) = collector.tick(std::time::Instant::now()) {
                    debug.log(&crate::cluster::diag::trace_interaction(
                        "->",
                        "membership",
                        &env.cluster_id,
                        &env.agent_id,
                        env.epoch,
                        env.seq,
                    ));
                    let key = crate::cluster::collector::membership_key(&id.cluster_id);
                    if let Err(e) = transport.publish(&key, env, QoS::Reliable).await {
                        tracing::warn!("membership publish failed: {e}");
                    }
                }
                let mut metrics = collector.metrics.clone();
                metrics.queue_depth = sub.as_ref().map(|s| s.rx.len() as u32).unwrap_or(0);
                persist_status(
                    collector.identity(),
                    "active_online",
                    collector.membership().epoch,
                    collector.membership().seq,
                    debug.enabled(),
                    Some(collector.status_view()),
                    metrics,
                );
            }
                ev = recv_event(&mut sub) => {
                    match ev {
                        Some(crate::cluster::transport::ChannelEvent::Message(env)) => {
                            debug.log(&crate::cluster::diag::trace_interaction(
                                "<-",
                                "inbound",
                                &env.cluster_id,
                                &env.agent_id,
                                env.epoch,
                                env.seq,
                            ));
                            let _ = collector.handle_inbound(&env);
                        }
                        // Subscription died with its transport: rebuild the router.
                        None => break,
                        // Connection-state events are informational here.
                        Some(_) => {}
                    }
                }
            }
        }
    }
}
/// Persistent monotonic collector epoch (0038 §4.1): +1 at every process
/// start, durable on disk; a missing/corrupt file falls back to boot time —
/// with the fallback *written* so the counter restarts deterministically
/// (A10: no split-brain from clock rollback).
pub fn next_collector_epoch(state_dir: &Path) -> u64 {
    let path = state_dir.join("channel-epoch");
    let previous = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok());
    let boot = now_epoch();
    let next = match previous {
        Some(p) if p >= boot => p + 1, // counter ahead of the clock: keep growing
        Some(p) => {
            // Clock moved past a corrupt/old counter — rebase on boot time.
            let _ = p;
            boot
        }
        None => boot,
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = state_dir.join("channel-epoch.tmp");
    if std::fs::write(&tmp, format!("{next}\n")).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
        if let Ok(f) = std::fs::File::open(&path) {
            let _ = f.sync_all();
        }
    }
    next
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Spawn channel runtime if identity file present. Never panics.
/// Collector and worker roles get *different* loops (Design 0038 §6).
pub fn spawn_if_configured(debug: DebugSwitch) -> bool {
    match ClusterIdentityFile::load_default() {
        Ok(None) => false,
        Ok(Some(file)) => match file.to_identity() {
            Ok(id) => {
                spawn_role(id, debug);
                true
            }
            Err(e) => {
                tracing::error!("cluster identity invalid: {e}");
                false
            }
        },
        Err(e) => {
            tracing::error!("cluster identity file unreadable: {e}");
            false
        }
    }
}

/// The init/join flows write the identity file *after* this daemon is already
/// running (the cluster id is probed from the Kubernetes API first). Watch for
/// the file and start the channel the moment it appears.
pub fn spawn_when_identity_appears() {
    tokio::spawn(async {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match ClusterIdentityFile::load_default() {
                Ok(Some(file)) => match file.to_identity() {
                    Ok(id) => {
                        spawn_role(id, DebugSwitch::new(60));
                        tracing::info!("cluster identity appeared — agent channel started");
                        return;
                    }
                    Err(e) => tracing::debug!("cluster identity not ready yet: {e}"),
                },
                Ok(None) => {}
                Err(e) => tracing::debug!("cluster identity file not readable yet: {e}"),
            }
        }
    });
}

fn spawn_role(id: ClusterIdentity, debug: DebugSwitch) {
    let interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);
    if id.is_collector() {
        tokio::spawn(run_collector_channel(id, debug, interval));
    } else {
        tokio::spawn(run_worker_channel(id, debug, interval));
    }
}

#[cfg(test)]
mod epoch_tests {
    use super::next_collector_epoch;

    #[test]
    fn epoch_is_persistent_and_monotonic() {
        let dir = tempfile::tempdir().unwrap();
        let e1 = next_collector_epoch(dir.path());
        let e2 = next_collector_epoch(dir.path());
        assert!(e2 > e1, "epoch must grow across restarts: {e1} -> {e2}");
    }

    #[test]
    fn corrupt_epoch_file_rebases_and_rewrites() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("channel-epoch"), "not-a-number").unwrap();
        let e = next_collector_epoch(dir.path());
        assert!(e > 0);
        // The fallback is persisted immediately (mandatory write, 0038 §4.1).
        let stored = std::fs::read_to_string(dir.path().join("channel-epoch"))
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap();
        assert_eq!(stored, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_identity_from_file_is_collector_role() {
        let f = ClusterIdentityFile {
            cluster_id: "c".into(),
            agent_id: "n1".into(),
            role: "collector".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: None,
        };
        let id = f.to_identity().unwrap();
        assert!(id.is_collector());
    }

    #[test]
    fn worker_requires_explicit_collector_agent_id() {
        let f = ClusterIdentityFile {
            cluster_id: "c".into(),
            agent_id: "n2".into(),
            role: "worker".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: None,
        };
        assert!(f.to_identity().is_err());
    }

    #[test]
    fn worker_identity_carries_collector() {
        let f = ClusterIdentityFile {
            cluster_id: "c".into(),
            agent_id: "n2".into(),
            role: "worker".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: Some("n1".into()),
        };
        let id = f.to_identity().unwrap();
        assert_eq!(id.collector_agent_id, "n1");
    }

    #[test]
    fn invalid_role_rejected() {
        let f = ClusterIdentityFile {
            cluster_id: "c".into(),
            agent_id: "n1".into(),
            role: "Collctor".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: None,
        };
        assert!(f.to_identity().is_err());
    }

    #[test]
    #[test]
    fn endpoint_addr_parses_host_and_port() {
        // The port in the identity endpoint is authoritative (Design 0039 §3.5).
        assert_eq!(
            endpoint_addr("tls://10.0.0.5:17447"),
            ("10.0.0.5".to_string(), 17447)
        );
        assert_eq!(
            endpoint_addr("tls://10.0.0.5:7447"),
            ("10.0.0.5".to_string(), 7447),
            "legacy ports from old identity files are honored"
        );
        assert_eq!(
            endpoint_addr("tls://collector.example"),
            ("collector.example".to_string(), crate::cluster::CHANNEL_PORT),
            "missing port falls back to the channel default"
        );
    }

    fn empty_fields_rejected() {
        let f = ClusterIdentityFile {
            cluster_id: String::new(),
            agent_id: "n1".into(),
            role: "collector".into(),
            collector_endpoint: "tls://x".into(),
            collector_agent_id: None,
        };
        assert!(f.to_identity().is_err());
    }
}
