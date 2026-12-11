//! Diagnostics (Design 0038 §7): DEBUG toggle without restart, status view.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Process-wide DEBUG switch (R20): flip without restarting the service.
/// DEBUG output is rate-limited (R17): at most `rate_limit_per_min` lines per
/// wall-clock minute (0 = unlimited); excess lines are counted and dropped so
/// DEBUG can never flood logs or disk (R22-safe content only).
#[derive(Debug, Clone, Default)]
pub struct DebugSwitch {
    inner: Arc<AtomicBool>,
    /// Per-minute budget for debug lines (R17).
    pub rate_limit_per_min: u32,
    window: Arc<std::sync::Mutex<RateWindow>>,
}

#[derive(Debug, Default)]
struct RateWindow {
    window_start_ms: u64,
    emitted: u32,
    suppressed: u64,
}

impl DebugSwitch {
    pub fn new(rate_limit_per_min: u32) -> Self {
        Self {
            inner: Arc::new(AtomicBool::new(false)),
            rate_limit_per_min,
            window: Arc::new(std::sync::Mutex::new(RateWindow::default())),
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

    /// One debug line, if enabled and within the per-minute budget (R17).
    pub fn log(&self, line: &str) {
        if !self.enabled() {
            return;
        }
        if self.rate_limit_per_min > 0 {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let mut w = self.window.lock().expect("rate window poisoned");
            if now_ms.saturating_sub(w.window_start_ms) >= 60_000 {
                w.window_start_ms = now_ms;
                w.emitted = 0;
            }
            if w.emitted >= self.rate_limit_per_min {
                w.suppressed += 1;
                return;
            }
            w.emitted += 1;
        }
        tracing::info!(target: "amiterra::channel::debug", "{}", line);
    }

    /// Lines suppressed by the rate limiter (A15/Q12 diagnostics).
    pub fn suppressed(&self) -> u64 {
        self.window
            .lock()
            .map(|w| w.suppressed)
            .unwrap_or(0)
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
    fn debug_output_is_rate_limited() {
        let d = DebugSwitch::new(2);
        d.enable();
        d.log("one");
        d.log("two");
        d.log("three (over budget)");
        d.log("four (over budget)");
        assert_eq!(d.suppressed(), 2, "excess lines must be dropped and counted");
        // Disabled lines never count against the budget.
        d.disable();
        d.log("off");
        assert_eq!(d.suppressed(), 2);
    }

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
