//! Daemon-side uplink driver (Task 0012 §3.5–§3.6, Design 0039 Appendix A).
//!
//! The uplink is **opt-in**: it runs only when a config file exists, and it
//! picks up one that appears later (enrollment is a separate command). The
//! driver owns the platform session, publishes metric batches (sourced from
//! the persisted channel status — one source of truth) and executes inbound
//! commands through the [`CommandLedger`] so every command is idempotent,
//! TTL-bound and restart-safe (A11).
//!
//! Certificate and lease lifecycle (Design 0039 §4.3, §4.4, §7.3) runs next
//! to the session: the certificate is renewed at 2/3 of its lifetime, an
//! expired one is reactivated by proof of possession, and the lease is
//! refreshed by a PoP heartbeat — the day-0 platform shape has no ingest to
//! observe traffic.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};

use super::config::{self, UplinkFile};
use super::ledger::{CommandLedger, CommandState, Disposition, MAX_ATTEMPTS};
use super::platform::{EnrollResp, PlatformClient, PlatformError, csr_for_key, verify_enroll_pins};
use super::protocol::{Command, CommandResult, MetricSample, decode_command};
use super::session::UplinkSession;
use super::status::UplinkStatus;

/// How often the driver looks for a config while it has no session.
const CONFIG_POLL: Duration = Duration::from_secs(15);
/// Retry cadence after a failed heartbeat.
const HEARTBEAT_RETRY: Duration = Duration::from_secs(60);
/// Retry cadence after a failed renewal / reactivation, and while refused.
const REISSUE_RETRY: Duration = Duration::from_secs(600);
/// Heartbeat cadence before the platform has stated its lease TTL.
const HEARTBEAT_DEFAULT: Duration = Duration::from_secs(4 * 3600);

/// Lifecycle schedule: when the next call is due and how often to heartbeat.
struct Care {
    next_due_ms: u64,
    heartbeat_every_ms: u64,
    /// The platform has no `/v1/heartbeat` (older deployment): the lease
    /// cannot be refreshed, renewal and reactivation still work.
    heartbeat_supported: bool,
    /// The platform refused this agent (revoked, or the key no longer
    /// matches): stop connecting until the config changes or it says otherwise.
    refused: bool,
}

impl Care {
    fn new() -> Self {
        Self {
            next_due_ms: 0,
            heartbeat_every_ms: HEARTBEAT_DEFAULT.as_millis() as u64,
            heartbeat_supported: true,
            refused: false,
        }
    }

    /// The earlier of the renewal point and the next heartbeat.
    fn schedule(&self, file: &UplinkFile, status: &UplinkStatus, now: u64) -> u64 {
        let heartbeat = status
            .last_heartbeat_at_ms
            .saturating_add(self.heartbeat_every_ms);
        if file.not_after_ms == 0 {
            return heartbeat.max(now);
        }
        file.renew_at_ms().min(heartbeat).max(now)
    }
}

enum Maintained {
    /// Nothing changed; the session may continue.
    Unchanged,
    /// A new certificate is on disk; the session must reconnect with it.
    Reissued,
}

/// A sixth of the lease TTL, so five heartbeats fit before a silent agent
/// would expire — bounded to keep a short lease alive and a long one cheap.
fn heartbeat_every(lease_ttl_ms: u64) -> u64 {
    (lease_ttl_ms / 6).clamp(5 * 60_000, 6 * 3_600_000)
}

fn rejected(e: &anyhow::Error) -> Option<(u16, &str)> {
    e.downcast_ref::<PlatformError>()
        .and_then(PlatformError::rejection)
}

/// One lifecycle step: refresh the lease, renew the certificate once it is
/// two thirds through its life, reactivate when the certificate or the lease
/// has expired. Failures are recorded in `status` and retried later; they
/// never take the session down — a platform API outage must not drop a
/// working channel.
async fn maintain(
    path: &Path,
    file: &mut UplinkFile,
    status: &mut UplinkStatus,
    care: &mut Care,
    now: u64,
) -> Result<Maintained> {
    if file.api_url.is_empty() {
        // Config without lifecycle fields: the channel works, the
        // certificate cannot be renewed.
        care.next_due_ms = now + HEARTBEAT_DEFAULT.as_millis() as u64;
        return Ok(Maintained::Unchanged);
    }
    let client = match PlatformClient::new(&file.api_url, &file.pinset) {
        Ok(c) => c,
        Err(e) => {
            care.next_due_ms = now + HEARTBEAT_RETRY.as_millis() as u64;
            status.fail(now, &format!("{e:#}"), None);
            return Err(e);
        }
    };
    let key_pem = match std::fs::read_to_string(&file.key_path) {
        Ok(k) => k,
        Err(e) => {
            care.next_due_ms = now + REISSUE_RETRY.as_millis() as u64;
            status.fail(now, &format!("read agent key: {e}"), None);
            return Err(e.into());
        }
    };

    let expired = file.not_after_ms > 0 && now >= file.not_after_ms;
    let renew_due = file.not_after_ms > 0 && now >= file.renew_at_ms();
    let heartbeat_due = care.heartbeat_supported
        && now
            >= status
                .last_heartbeat_at_ms
                .saturating_add(care.heartbeat_every_ms);
    if !expired && !renew_due && !heartbeat_due {
        care.next_due_ms = care.schedule(file, status, now);
        return Ok(Maintained::Unchanged);
    }

    let mut reactivate = expired;
    if !expired && care.heartbeat_supported {
        match client
            .heartbeat(&file.tenant_id, &file.agent_id, &key_pem)
            .await
        {
            Ok(hb) => {
                care.refused = false;
                status.last_heartbeat_at_ms = now;
                status.lease_expires_at_ms = hb.lease_expires_at;
                care.heartbeat_every_ms =
                    heartbeat_every(hb.lease_expires_at.saturating_sub(hb.last_seen_at));
                status.event(
                    now,
                    "heartbeat",
                    format!("lease until {}", hb.lease_expires_at),
                );
            }
            Err(e) => match rejected(&e) {
                // The lease ran out while we were silent: §4.4 brings it back.
                Some((409, body)) => {
                    status.event(now, "lease-expired", body);
                    reactivate = true;
                }
                Some((403, body)) => {
                    care.refused = true;
                    care.next_due_ms = now + REISSUE_RETRY.as_millis() as u64;
                    status.set_state(now, "refused", body);
                    return Err(e);
                }
                Some((404 | 405, _)) => {
                    care.heartbeat_supported = false;
                    status.event(
                        now,
                        "heartbeat-unsupported",
                        "platform has no /v1/heartbeat — lease refresh disabled",
                    );
                }
                _ => {
                    care.next_due_ms = now + HEARTBEAT_RETRY.as_millis() as u64;
                    status.fail(now, &format!("{e:#}"), client.last_trace_id().as_deref());
                    return Err(e);
                }
            },
        }
    }

    if !reactivate && renew_due {
        match reissue(&client, file, &key_pem, false).await {
            Ok(resp) => return apply(path, file, resp, status, care, now, "renewed"),
            Err(e) => {
                care.next_due_ms = now + REISSUE_RETRY.as_millis() as u64;
                status.fail(now, &format!("{e:#}"), client.last_trace_id().as_deref());
                return Err(e);
            }
        }
    }
    if reactivate {
        let reason = if expired {
            "certificate expired"
        } else {
            "lease expired"
        };
        match reissue(&client, file, &key_pem, true).await {
            Ok(resp) => return apply(path, file, resp, status, care, now, reason),
            Err(e) => {
                if let Some((403, body)) = rejected(&e) {
                    care.refused = true;
                    status.set_state(now, "refused", body);
                }
                care.next_due_ms = now + REISSUE_RETRY.as_millis() as u64;
                status.fail(now, &format!("{e:#}"), client.last_trace_id().as_deref());
                return Err(e);
            }
        }
    }
    care.next_due_ms = care.schedule(file, status, now);
    Ok(Maintained::Unchanged)
}

async fn reissue(
    client: &PlatformClient,
    file: &UplinkFile,
    key_pem: &str,
    reactivate: bool,
) -> Result<EnrollResp> {
    let csr_pem = csr_for_key(key_pem)?;
    if reactivate {
        client
            .reactivate(&file.tenant_id, &file.agent_id, key_pem, &csr_pem)
            .await
    } else {
        client
            .renew(&file.tenant_id, &file.agent_id, key_pem, &csr_pem)
            .await
    }
}

/// Install a freshly issued certificate (the key stays), record the new
/// lifetime and ask for a reconnect with it.
fn apply(
    path: &Path,
    file: &mut UplinkFile,
    resp: EnrollResp,
    status: &mut UplinkStatus,
    care: &mut Care,
    now: u64,
    reason: &str,
) -> Result<Maintained> {
    // Pessimistic schedule first: a failure below must not spin the loop.
    care.next_due_ms = now + REISSUE_RETRY.as_millis() as u64;
    verify_enroll_pins(&resp, &file.pinset)?;
    let dir = Path::new(&file.cert_path)
        .parent()
        .context("certificate path has no parent directory")?;
    config::install_credentials(dir, &resp.cert_pem, None, &resp.ca_pem)?;
    file.issued_at_ms = now;
    file.not_after_ms = resp.not_after_utc.saturating_mul(1000);
    file.save(path)?;
    status.cert_not_after_ms = file.not_after_ms;
    status.renew_at_ms = file.renew_at_ms();
    status.last_renew_at_ms = now;
    status.event(
        now,
        "reissued",
        format!("{reason}; certificate valid until {}", resp.not_after_utc),
    );
    care.next_due_ms = care.schedule(file, status, now);
    Ok(Maintained::Reissued)
}

/// What an inbound command asks the agent to do (besides the ACK).
#[derive(Debug, PartialEq, Eq)]
pub enum CommandAction {
    /// Publish a state snapshot (diag.request).
    PublishState,
    /// Nothing beyond the ACK.
    None,
}

/// Process one command through the ledger (A11) and decide the action.
/// Pure decision core — fully unit-testable without a platform.
pub fn dispatch_command(
    ledger: &mut CommandLedger,
    agent_id: &str,
    cmd: &Command,
    now_utc: u64,
) -> Result<(CommandResult, CommandAction)> {
    let result_for = |status: &str, err: &str, attempt: u32| CommandResult {
        command_id: cmd.command_id.clone(),
        status: status.into(),
        error_code: err.into(),
        executed_at_utc: now_utc,
        attempt,
    };
    // The idempotent execution decision (no side effects beyond the ledger).
    let run =
        |ledger: &mut CommandLedger, attempt: u32| -> Result<(CommandResult, CommandAction)> {
            if !cmd.targets(agent_id) {
                let r = result_for("failed", "not-targeted", attempt);
                ledger.finish(&r)?;
                return Ok((r, CommandAction::None));
            }
            if cmd.expires_at_utc > 0 && now_utc > cmd.expires_at_utc {
                let r = result_for("failed", "expired", attempt);
                ledger.finish(&r)?;
                return Ok((r, CommandAction::None));
            }
            if cmd.command_type == "diag.request" {
                let r = result_for("executed", "", attempt);
                ledger.finish(&r)?;
                return Ok((r, CommandAction::PublishState));
            }
            // Unknown types fail cleanly and dead-letter after MAX_ATTEMPTS.
            let r = result_for("failed", "unsupported", attempt);
            ledger.finish(&r)?;
            Ok((r, CommandAction::None))
        };
    match ledger.record(cmd, now_utc)? {
        Disposition::Accept => run(ledger, cmd.attempt.max(1)),
        // Recovery semantics (§3.4): re-ACK what the journal already knows;
        // an unfinished command gets another bounded attempt (dead-letter at
        // MAX_ATTEMPTS).
        Disposition::Duplicate => match ledger.state_of(&cmd.command_id) {
            Some(CommandState::Executed) => {
                Ok((result_for("executed", "", cmd.attempt), CommandAction::None))
            }
            Some(CommandState::DeadLettered) => Ok((
                result_for("failed", "dead-letter", MAX_ATTEMPTS),
                CommandAction::None,
            )),
            _ => run(ledger, cmd.attempt.max(1)),
        },
        Disposition::Expired => {
            let r = result_for("failed", "expired", cmd.attempt);
            ledger.finish(&r)?;
            Ok((r, CommandAction::None))
        }
        Disposition::DeadLettered => {
            let r = result_for("failed", "dead-letter", cmd.attempt);
            ledger.finish(&r)?;
            Ok((r, CommandAction::None))
        }
    }
}

/// Metric samples from the persisted channel status (A15 source of truth).
pub fn metrics_from_status(state_dir: &Path) -> Vec<MetricSample> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut samples = Vec::new();
    if let Ok(raw) = std::fs::read_to_string(state_dir.join("status.json"))
        && let Ok(st) = serde_json::from_str::<crate::cluster::cli::ChannelStatus>(&raw)
    {
        let m = st.metrics;
        for (id, value) in [
            (1, m.msgs_sent),
            (2, m.msgs_received),
            (3, m.msgs_dropped),
            (4, m.reconnects),
            (5, m.queue_depth as u64),
        ] {
            samples.push(MetricSample {
                metric_id: id,
                value: value as i64,
                captured_at_utc: now,
                delta: false,
            });
        }
        if let Some(membership) = st.membership {
            samples.push(MetricSample {
                metric_id: 8,
                value: membership.agents.len() as i64,
                captured_at_utc: now,
                delta: false,
            });
        }
    }
    if let Some(rss) = crate::cluster::guard::read_rss_bytes() {
        samples.push(MetricSample {
            metric_id: 6,
            value: rss as i64,
            captured_at_utc: now,
            delta: false,
        });
    }
    samples
}

/// Uplink state snapshot source: the persisted channel status.
pub fn state_snapshot(
    state_dir: &Path,
) -> Option<(String, crate::cluster::membership::ClusterMembership)> {
    let raw = std::fs::read_to_string(state_dir.join("status.json")).ok()?;
    let st: crate::cluster::cli::ChannelStatus = serde_json::from_str(&raw).ok()?;
    Some((st.state, st.membership?))
}

/// Run the uplink for the life of the process: opt-in, never blocks the
/// cluster channel.
pub async fn run_uplink(agent_epoch: u64) {
    let state_dir = crate::cluster::cli::state_dir();
    let mut ledger = match CommandLedger::open(state_dir.join("uplink-ledger.jsonl")) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("uplink ledger unusable: {e:#}");
            return;
        }
    };
    let mut status = UplinkStatus::default();
    let mut care = Care::new();
    // 0.25 / 0.5 / 1 / 2 / 4 … s: a blip of the pool costs a second, not five.
    let mut backoff = crate::cluster::zenoh_transport::ReconnectPolicy::new(
        Duration::from_millis(250),
        Duration::from_secs(60),
    );
    let mut opened_once = false;
    let mut enrolled_as: Option<(String, String)> = None;

    loop {
        let Some((path, mut file)) = config::load() else {
            if status.state != "disabled" {
                status.set_state(now_ms(), "disabled", "no uplink config");
                let _ = status.write();
            }
            tokio::time::sleep(CONFIG_POLL).await;
            continue;
        };
        if file.endpoints.is_empty() {
            if status.state != "disabled" {
                status.set_state(now_ms(), "disabled", "uplink config has no endpoints");
                let _ = status.write();
            }
            tokio::time::sleep(CONFIG_POLL).await;
            continue;
        }
        let identity = (file.tenant_id.clone(), file.agent_id.clone());
        if enrolled_as.as_ref() != Some(&identity) {
            // First sight of this agent, or a re-enrollment: its lifecycle
            // starts from scratch (a revocation never carries over).
            enrolled_as = Some(identity);
            care = Care::new();
        }
        status.tenant_id = file.tenant_id.clone();
        status.agent_id = file.agent_id.clone();
        status.endpoints = file.endpoints.clone();
        status.api_url = file.api_url.clone();
        status.cert_not_after_ms = file.not_after_ms;
        status.renew_at_ms = file.renew_at_ms();

        let now = now_ms();
        if now >= care.next_due_ms {
            if let Err(e) = maintain(&path, &mut file, &mut status, &mut care, now).await {
                tracing::warn!("uplink lifecycle: {e:#}");
            }
            let _ = status.write();
        }
        if care.refused {
            // A refused agent holds no transport rights: stop knocking.
            tokio::time::sleep(REISSUE_RETRY).await;
            continue;
        }

        status.set_state(now_ms(), "connecting", "");
        let mut session = match UplinkSession::open(&file.to_config(), agent_epoch).await {
            Ok(s) => {
                backoff.reset();
                s
            }
            Err(e) => {
                status.set_state(now_ms(), "disconnected", format!("{e:#}"));
                let _ = status.write();
                tracing::warn!("uplink connect failed: {e:#}");
                tokio::time::sleep(backoff.next_delay()).await;
                continue;
            }
        };
        let now = now_ms();
        status.connected_at_ms = now;
        if opened_once {
            status.reconnects += 1;
        }
        opened_once = true;
        status.set_state(now, "connected", file.endpoints.join(", "));
        let _ = status.write();
        tracing::info!(endpoints = %file.endpoints.join(", "), "uplink connected");

        let mut tick =
            tokio::time::interval(Duration::from_secs(file.metrics_interval_secs.max(1)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let samples = metrics_from_status(&state_dir);
                    if !samples.is_empty()
                        && let Err(e) = session.publish_metrics(samples).await
                    {
                        tracing::warn!("uplink metrics publish failed: {e}; reconnecting");
                        break;
                    }
                    let now = now_ms();
                    status.last_metrics_at_ms = now;
                    status.queue_depth = session.queue_depth();
                    // Zenoh re-establishes a lost link itself; the state we
                    // report must still be the truth about the link.
                    if !session.linked().await {
                        status.set_state(
                            now,
                            "disconnected",
                            "no link to the pool router — zenoh is reconnecting",
                        );
                    } else if status.state != "connected" {
                        status.set_state(now, "connected", file.endpoints.join(", "));
                    }
                    let _ = status.write();
                    // The operator may have re-enrolled the cluster meanwhile.
                    let changed = match config::load() {
                        Some((_, current)) => {
                            current.agent_id != file.agent_id
                                || current.issued_at_ms != file.issued_at_ms
                        }
                        None => true,
                    };
                    if changed {
                        tracing::info!("uplink config changed on disk; restarting the session");
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(200)) => {
                    // Command polling window (commands are rare; the ledger
                    // makes every dispatch idempotent).
                    while let Some(frame) = session.next_command_frame() {
                        let cmd = match decode_command(&frame) {
                            Ok(c) => c,
                            Err(e) => {
                                tracing::warn!("undecodable uplink command dropped: {e}");
                                continue;
                            }
                        };
                        match dispatch_command(&mut ledger, &file.agent_id, &cmd, now_ms()) {
                            Ok((result, action)) => {
                                if action == CommandAction::PublishState
                                    && let Some((state, membership)) = state_snapshot(&state_dir)
                                {
                                    if let Err(e) = session.publish_state(&state, membership).await {
                                        tracing::warn!("uplink state publish failed: {e:#}");
                                    }
                                }
                                if let Err(e) = session.publish_result(&result).await {
                                    tracing::warn!("uplink ACK failed: {e:#}");
                                    break;
                                }
                            }
                            Err(e) => tracing::warn!("command dispatch failed: {e:#}"),
                        }
                    }
                }
                _ = tokio::time::sleep_until(care_due(care.next_due_ms)) => {
                    let now = now_ms();
                    match maintain(&path, &mut file, &mut status, &mut care, now).await {
                        Ok(Maintained::Reissued) => {
                            let _ = status.write();
                            break;
                        }
                        Ok(Maintained::Unchanged) => {}
                        Err(e) => tracing::warn!("uplink lifecycle: {e:#}"),
                    }
                    let _ = status.write();
                }
            }
        }
        status.set_state(now_ms(), "disconnected", "session ended");
        let _ = status.write();
    }
}

fn care_due(due_ms: u64) -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_millis(due_ms.saturating_sub(now_ms()))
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
    use crate::cluster::uplink::{UplinkConfig, UplinkKeys};

    fn cmd(id: &str, kind: &str, expires: u64, attempt: u32) -> Command {
        Command {
            command_id: id.into(),
            scope: "node".into(),
            node_id: "node-7".into(),
            command_type: kind.into(),
            payload: vec![],
            issued_at_utc: now_ms(),
            expires_at_utc: expires,
            attempt,
            idempotency_key: format!("idem-{id}"),
        }
    }

    fn file(issued_at_ms: u64, not_after_ms: u64) -> UplinkFile {
        UplinkFile {
            tenant_id: "acme".into(),
            agent_id: "a-1".into(),
            endpoints: vec!["tls/pool-1.channel.amiterra.io:17447".into()],
            pinset: vec!["ab".repeat(32)],
            cert_path: "/etc/amiterra/uplink/agent.crt".into(),
            key_path: "/etc/amiterra/uplink/agent.key".into(),
            ca_path: "/etc/amiterra/uplink/ca.crt".into(),
            metrics_interval_secs: 60,
            api_url: "https://channel.amiterra.io:8443".into(),
            cluster_id: String::new(),
            issued_at_ms,
            not_after_ms,
        }
    }

    #[test]
    fn dispatch_executes_idempotently_and_dead_letters() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = CommandLedger::open(dir.path().join("l.jsonl")).unwrap();

        // diag.request executes and asks for a state snapshot.
        let (r, a) =
            dispatch_command(&mut ledger, "node-7", &cmd("c1", "diag.request", 0, 1), 10).unwrap();
        assert_eq!(r.status, "executed");
        assert_eq!(a, CommandAction::PublishState);
        // Duplicate re-ACKs the recorded state (recovery, §3.4).
        let (r2, a2) =
            dispatch_command(&mut ledger, "node-7", &cmd("c1", "diag.request", 0, 1), 20).unwrap();
        assert_eq!(r2.status, "executed");
        assert_eq!(a2, CommandAction::None);
        // Commands for other nodes are refused.
        let other = Command {
            node_id: "node-8".into(),
            ..cmd("c2", "diag.request", 0, 1)
        };
        let (r3, _) = dispatch_command(&mut ledger, "node-7", &other, 30).unwrap();
        assert_eq!(r3.status, "failed");
        assert_eq!(r3.error_code, "not-targeted");
        // Unknown types fail cleanly and dead-letter after MAX_ATTEMPTS.
        for attempt in 1..=MAX_ATTEMPTS {
            let (r, _) =
                dispatch_command(&mut ledger, "node-7", &cmd("c3", "explode", 0, attempt), 40)
                    .unwrap();
            assert_eq!(r.status, "failed");
            assert_eq!(r.error_code, "unsupported");
        }
        let (r4, _) =
            dispatch_command(&mut ledger, "node-7", &cmd("c3", "explode", 0, 1), 50).unwrap();
        assert_eq!(r4.error_code, "dead-letter");
    }

    #[test]
    fn expired_commands_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = CommandLedger::open(dir.path().join("l.jsonl")).unwrap();
        let (r, a) = dispatch_command(
            &mut ledger,
            "node-7",
            &cmd("late", "diag.request", 100, 1),
            500,
        )
        .unwrap();
        assert_eq!(r.status, "failed");
        assert_eq!(r.error_code, "expired");
        assert_eq!(a, CommandAction::None);
    }

    #[test]
    fn uplink_is_opt_in_without_endpoints() {
        let cfg = UplinkConfig {
            keys: UplinkKeys::new("t", "n"),
            endpoints: vec![],
            pinset: vec![],
            cert_path: String::new(),
            key_path: String::new(),
            ca_path: String::new(),
        };
        assert!(!cfg.enabled());
    }

    #[test]
    fn heartbeat_cadence_is_a_sixth_of_the_lease() {
        let hour = 3_600_000;
        assert_eq!(heartbeat_every(24 * hour), 4 * hour);
        assert_eq!(
            heartbeat_every(60_000),
            5 * 60_000,
            "short leases are floored"
        );
        assert_eq!(
            heartbeat_every(100 * 24 * hour),
            6 * hour,
            "long leases are capped"
        );
    }

    #[test]
    fn care_takes_the_earlier_of_renewal_and_heartbeat() {
        let day = 24 * 3_600_000;
        let care = Care::new();
        let mut status = UplinkStatus::default();
        status.last_heartbeat_at_ms = 1_000;
        let f = file(0, 30 * day);
        // Heartbeat (4 h after the last one) comes first.
        assert_eq!(care.schedule(&f, &status, 2_000), 1_000 + 4 * 3_600_000);
        // Renewal at 2/3 of 30 days comes first once the heartbeat is fresh.
        status.last_heartbeat_at_ms = 20 * day;
        assert_eq!(care.schedule(&f, &status, 20 * day), 20 * day);
        // Never in the past.
        assert_eq!(care.schedule(&f, &status, 25 * day), 25 * day);
        // Without certificate dates only the heartbeat schedules.
        assert_eq!(
            care.schedule(&file(0, 0), &status, 20 * day),
            20 * day + 4 * 3_600_000
        );
    }
}
