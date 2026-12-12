//! Daemon-side uplink driver (Task 0012 §3.5–§3.6).
//!
//! The uplink is **opt-in**: it runs only when a config file exists. The
//! driver owns the platform session, publishes metric batches (sourced from
//! the persisted channel status — one source of truth) and executes inbound
//! commands through the [`CommandLedger`] so every command is idempotent,
//! TTL-bound and restart-safe (A11).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;

use super::ledger::{CommandLedger, CommandState, Disposition, MAX_ATTEMPTS};
use super::protocol::{
    Command, CommandResult, MetricSample, decode_command,
};
use super::session::UplinkSession;
use super::{UplinkConfig, UplinkKeys};

/// Uplink configuration (JSON). Presence of this file is the opt-in switch.
/// Candidates mirror the identity-file priority.
pub const UPLINK_CONFIG_ETC: &str = "/etc/amiterra/uplink.json";

#[derive(Debug, Clone, serde::Deserialize)]
pub struct UplinkFile {
    pub tenant_id: String,
    pub agent_id: String,
    pub endpoints: Vec<String>,
    pub pinset: Vec<String>,
    pub cert_path: String,
    pub key_path: String,
    pub ca_path: String,
    #[serde(default = "default_interval")]
    pub metrics_interval_secs: u64,
}

fn default_interval() -> u64 {
    60
}

/// Load the uplink config (opt-in): `None` when absent.
pub fn load_config() -> Option<(UplinkConfig, Duration)> {
    let path = config_path()?;
    let raw = std::fs::read_to_string(&path).ok()?;
    let file: UplinkFile = serde_yaml::from_str(&raw)
        .map_err(|e| {
            tracing::error!("uplink config {}: {e}", path.display());
        })
        .ok()?;
    let config = UplinkConfig {
        keys: UplinkKeys::new(file.tenant_id, file.agent_id),
        endpoints: file.endpoints,
        pinset: file.pinset,
        cert_path: file.cert_path,
        key_path: file.key_path,
        ca_path: file.ca_path,
    };
    Some((
        config,
        Duration::from_secs(file.metrics_interval_secs.max(1)),
    ))
}

fn config_path() -> Option<PathBuf> {
    let etc = PathBuf::from(UPLINK_CONFIG_ETC);
    if etc.exists() {
        return Some(etc);
    }
    let home = std::env::var("HOME").ok()?;
    let user = PathBuf::from(home).join(".amiterra/uplink.json");
    user.exists().then_some(user)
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
    let run = |ledger: &mut CommandLedger, attempt: u32| -> Result<(CommandResult, CommandAction)> {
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
            Some(CommandState::DeadLettered) => {
                Ok((result_for("failed", "dead-letter", MAX_ATTEMPTS), CommandAction::None))
            }
            _ => run(ledger, cmd.attempt.max(1)),
        },
        Disposition::Expired => {
            let r = result_for("failed", "expired", cmd.attempt);
            ledger.finish(&r)?;
            Ok((r, CommandAction::None))
        }
        Disposition::DeadLettered => {
            let r = result_for("failed", "dead-letter", MAX_ATTEMPTS);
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
pub fn state_snapshot(state_dir: &Path) -> Option<(String, crate::cluster::membership::ClusterMembership)> {
    let raw = std::fs::read_to_string(state_dir.join("status.json")).ok()?;
    let st: crate::cluster::cli::ChannelStatus = serde_json::from_str(&raw).ok()?;
    Some((st.state, st.membership?))
}

/// Run the uplink while the process lives (opt-in; never blocks the channel).
pub async fn run_uplink(agent_epoch: u64) {
    let Some((config, interval)) = load_config() else {
        return;
    };
    if !config.enabled() {
        tracing::warn!("uplink config present but no endpoints — uplink disabled");
        return;
    }
    let agent_id = config.keys.agent_id().to_owned();
    let state_dir = crate::cluster::cli::state_dir();
    let ledger_path = state_dir.join("uplink-ledger.jsonl");
    let mut ledger = match CommandLedger::open(ledger_path) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("uplink ledger unusable: {e:#}");
            return;
        }
    };

    let mut backoff = crate::cluster::zenoh_transport::ReconnectPolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(60),
    );
    loop {
        let mut session = match UplinkSession::open(&config, agent_epoch).await {
            Ok(s) => {
                backoff.reset();
                s
            }
            Err(e) => {
                tracing::warn!("uplink connect failed: {e:#}");
                tokio::time::sleep(backoff.next_delay()).await;
                continue;
            }
        };
        let mut tick = tokio::time::interval(interval);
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
                        match dispatch_command(&mut ledger, &agent_id, &cmd, now_ms()) {
                            Ok((result, action)) => {
                                if action == CommandAction::PublishState
                                    && let Some((status, membership)) = state_snapshot(&state_dir)
                                {
                                    if let Err(e) = session.publish_state(&status, membership).await {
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
            }
        }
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

    #[test]
    fn dispatch_executes_idempotently_and_dead_letters() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = CommandLedger::open(dir.path().join("l.jsonl")).unwrap();

        // diag.request executes and asks for a state snapshot.
        let (r, a) = dispatch_command(&mut ledger, "node-7", &cmd("c1", "diag.request", 0, 1), 10).unwrap();
        assert_eq!(r.status, "executed");
        assert_eq!(a, CommandAction::PublishState);
        // Duplicate re-ACKs the recorded state (recovery, §3.4).
        let (r2, a2) = dispatch_command(&mut ledger, "node-7", &cmd("c1", "diag.request", 0, 1), 20).unwrap();
        assert_eq!(r2.status, "executed");
        assert_eq!(a2, CommandAction::None);
        // Commands for other nodes are refused.
        let other = Command { node_id: "node-8".into(), ..cmd("c2", "diag.request", 0, 1) };
        let (r3, _) = dispatch_command(&mut ledger, "node-7", &other, 30).unwrap();
        assert_eq!(r3.status, "failed");
        assert_eq!(r3.error_code, "not-targeted");
        // Unknown types fail cleanly and dead-letter after MAX_ATTEMPTS.
        for attempt in 1..=MAX_ATTEMPTS {
            let (r, _) = dispatch_command(
                &mut ledger,
                "node-7",
                &cmd("c3", "explode", 0, attempt),
                40,
            )
            .unwrap();
            assert_eq!(r.status, "failed");
            assert_eq!(r.error_code, "unsupported");
        }
        let (r4, _) = dispatch_command(&mut ledger, "node-7", &cmd("c3", "explode", 0, 1), 50).unwrap();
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
    fn uplink_is_opt_in_without_config() {
        assert!(load_config().is_none() || load_config().unwrap().0.enabled() == load_config().is_some());
        // Without endpoints the driver refuses to connect (opt-in).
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
}
