//! What the daemon knows about the platform channel, for `ami channel status`
//! (Design 0039 Appendix A): session state, endpoints, lease, last failures
//! and the trace id of the last platform answer — never keys or tokens.

use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::config::{restrict_dir, write_atomic};

const MAX_EVENTS: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UplinkEvent {
    pub at_ms: u64,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UplinkStatus {
    /// disabled | connecting | connected | disconnected | refused
    pub state: String,
    /// When the current state was entered.
    pub since_ms: u64,
    pub tenant_id: String,
    pub agent_id: String,
    pub endpoints: Vec<String>,
    pub api_url: String,
    pub connected_at_ms: u64,
    pub reconnects: u64,
    pub queue_depth: u32,
    pub last_metrics_at_ms: u64,
    pub last_error: String,
    pub last_error_at_ms: u64,
    pub last_trace_id: String,
    pub cert_not_after_ms: u64,
    pub renew_at_ms: u64,
    pub last_renew_at_ms: u64,
    pub last_heartbeat_at_ms: u64,
    pub lease_expires_at_ms: u64,
    pub events: Vec<UplinkEvent>,
}

impl UplinkStatus {
    pub fn path() -> PathBuf {
        crate::cluster::cli::state_dir().join("uplink-status.json")
    }

    pub fn read() -> Option<Self> {
        serde_json::from_slice(&std::fs::read(Self::path()).ok()?).ok()
    }

    pub fn write(&self) -> Result<()> {
        let path = Self::path();
        let dir = path.parent().expect("status path has a parent");
        restrict_dir(dir)?;
        write_atomic(&path, &serde_json::to_vec_pretty(self)?, 0o600)
    }

    /// Record an event; the journal keeps the last [`MAX_EVENTS`] entries.
    pub fn event(&mut self, at_ms: u64, kind: &str, detail: impl Into<String>) {
        self.events.push(UplinkEvent {
            at_ms,
            kind: kind.to_owned(),
            detail: detail.into(),
        });
        if self.events.len() > MAX_EVENTS {
            let overflow = self.events.len() - MAX_EVENTS;
            self.events.drain(..overflow);
        }
    }

    pub fn set_state(&mut self, at_ms: u64, state: &str, detail: impl Into<String>) {
        if self.state != state {
            self.since_ms = at_ms;
        }
        self.state = state.to_owned();
        self.event(at_ms, state, detail);
    }

    pub fn fail(&mut self, at_ms: u64, err: &str, trace_id: Option<&str>) {
        self.last_error = err.to_owned();
        self.last_error_at_ms = at_ms;
        if let Some(t) = trace_id {
            self.last_trace_id = t.to_owned();
        }
        self.event(at_ms, "error", err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_journal_is_bounded_and_state_tracks_its_start() {
        let mut st = UplinkStatus::default();
        st.set_state(10, "connected", "up");
        st.set_state(20, "connected", "still up");
        assert_eq!(st.since_ms, 10, "same state keeps its start");
        st.set_state(30, "disconnected", "down");
        assert_eq!(st.since_ms, 30);
        for i in 0..50 {
            st.event(100 + i, "tick", format!("{i}"));
        }
        assert_eq!(st.events.len(), MAX_EVENTS);
        assert_eq!(st.events.last().unwrap().detail, "49");
    }

    #[test]
    fn failures_keep_the_trace_id_of_the_platform_answer() {
        let mut st = UplinkStatus::default();
        st.fail(1, "boom", Some("req-7"));
        assert_eq!(st.last_error, "boom");
        assert_eq!(st.last_trace_id, "req-7");
        st.fail(2, "again", None);
        assert_eq!(
            st.last_trace_id, "req-7",
            "a transport failure keeps the last answer's id"
        );
        assert_eq!(st.last_error_at_ms, 2);
    }
}
