//! Diagnostics (Design 0038 §7): DEBUG toggle without restart, status view.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Process-wide DEBUG switch (R20): flip without restarting the service.
#[derive(Debug, Clone, Default)]
pub struct DebugSwitch {
    inner: Arc<AtomicBool>,
    /// Per-minute budget for debug lines (R17).
    pub rate_limit_per_min: u32,
}

impl DebugSwitch {
    pub fn new(rate_limit_per_min: u32) -> Self {
        Self {
            inner: Arc::new(AtomicBool::new(false)),
            rate_limit_per_min,
        }
    }

    pub fn enable(&self) {
        self.inner.store(true, Ordering::SeqCst);
    }

    pub fn disable(&self) {
        self.inner.store(false, Ordering::SeqCst);
    }

    pub fn enabled(&self) -> bool {
        self.inner.load(Ordering::SeqCst)
    }

    /// One debug line, if enabled (caller adds rate limiting).
    pub fn log(&self, line: &str) {
        if self.enabled() {
            tracing::info!(target: "amiterra::channel::debug", "{}", line);
        }
    }
}

/// Human-readable interaction trace (R21) — never secrets (R22).
pub fn trace_interaction(direction: &str, kind: &str, cluster_id: &str, agent_id: &str, epoch: u64, seq: u64) -> String {
    format!("{direction} kind={kind} cluster={cluster_id} agent={agent_id} epoch={epoch} seq={seq}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_toggle_no_restart() {
        let d = DebugSwitch::new(60);
        assert!(!d.enabled());
        d.enable();
        assert!(d.enabled());
        d.disable();
        assert!(!d.enabled());
    }

    #[test]
    fn trace_line_has_no_secret_fields() {
        let s = trace_interaction("->", "heartbeat", "c1", "n2", 1, 2);
        assert!(s.contains("heartbeat"));
        assert!(!s.to_lowercase().contains("key"));
    }
}
