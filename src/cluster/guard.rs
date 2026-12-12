//! Resource guard (Design 0038 §5.2, R16–R18b): bounded queues, drop policy,
//! leak-safe counters. No unbounded buffers anywhere in the channel path.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

use crate::cluster::transport::QoS;

/// Counters surfaced via `ami cluster status` (A15).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ChannelMetrics {
    pub msgs_sent: u64,
    pub msgs_received: u64,
    pub msgs_dropped: u64,
    pub reconnects: u64,
    pub queue_depth: u32,
}

/// Bounded staging queue with priority-aware drop policy (A7/R18a).
///
/// When full, lower-priority classes are dropped first (heartbeat/diag
/// before membership/commands) — never unbounded growth.
#[derive(Debug)]
pub struct BoundedQueue<T> {
    cap: usize,
    q: VecDeque<(QoS, T)>,
    dropped: u64,
}

impl<T> BoundedQueue<T> {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            q: VecDeque::new(),
            dropped: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.q.len()
    }

    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Push; if full, evict the *lowest priority* item (or the new one).
    pub fn push(&mut self, qos: QoS, item: T) -> bool {
        if self.q.len() < self.cap {
            self.q.push_back((qos, item));
            return true;
        }
        // try to evict BestEffort first
        if qos == QoS::BestEffort {
            self.dropped += 1;
            return false;
        }
        if let Some(pos) = self
            .q
            .iter()
            .position(|(q, _)| *q == QoS::BestEffort)
        {
            self.q.remove(pos);
            self.dropped += 1;
            self.q.push_back((qos, item));
            true
        } else {
            self.dropped += 1;
            false
        }
    }

    pub fn pop(&mut self) -> Option<(QoS, T)> {
        self.q.pop_front()
    }

    pub fn metrics_depth(&self) -> u32 {
        self.q.len() as u32
    }
}

/// Current resident set size in bytes (Linux `/proc/self/status`; other
/// platforms report `None` — budgets only apply where measurable).
pub fn read_rss_bytes() -> Option<usize> {
    let raw = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: usize = rest.trim().trim_end_matches(" kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// Simple leak detector: baseline at the first sample, flag RSS *growth*
/// beyond the budget (R18b). The daemon hosts more than the channel, so an
/// absolute threshold would cry wolf forever — growth is the leak signal.
#[derive(Debug)]
pub struct RssWatch {
    budget: usize,
    baseline: Option<usize>,
    peak: usize,
}

impl RssWatch {
    pub fn new(budget: usize) -> Self {
        Self {
            budget,
            baseline: None,
            peak: 0,
        }
    }

    /// Feed a sample (bytes). Returns true when RSS grew over the budget
    /// since the first sample.
    pub fn sample(&mut self, rss: usize) -> bool {
        let base = *self.baseline.get_or_insert(rss);
        self.peak = self.peak.max(rss);
        rss > base.saturating_add(self.budget)
    }

    pub fn peak(&self) -> usize {
        self.peak
    }

    pub fn budget(&self) -> usize {
        self.budget
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_queue_drops_best_effort_first() {
        let mut q = BoundedQueue::new(2);
        assert!(q.push(QoS::BestEffort, vec![1]));
        assert!(q.push(QoS::ReliableBlock, vec![2]));
        // full: new BestEffort dropped
        assert!(!q.push(QoS::BestEffort, vec![3]));
        assert_eq!(q.len(), 2);
        // full: new Reliable evicts BestEffort
        assert!(q.push(QoS::Reliable, vec![4]));
        assert_eq!(q.len(), 2);
        assert!(q.dropped() >= 1);
    }

    #[test]
    fn rss_watch_flags_growth() {
        let mut w = RssWatch::new(100);
        // First sample is the baseline.
        assert!(!w.sample(50));
        // Growth within budget: quiet.
        assert!(!w.sample(120));
        // Growth beyond budget: leak signal.
        assert!(w.sample(200));
        assert_eq!(w.peak(), 200);
    }
}
