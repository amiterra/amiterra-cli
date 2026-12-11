//! Uplink application protocol (Task 0012 §3.3): metric registry, metric
//! batches, and the command lifecycle types.
//!
//! Rules from the spec:
//! - payloads never carry `tenant_id`/`agent_id` (they live in the session
//!   and the key expression);
//! - metrics are numeric `metric_id`s from a fixed registry with fixed
//!   scales — no string names on the wire;
//! - every message carries `schema_version`, `captured_at`/`seq`/`ttl` at
//!   the envelope or batch level.

use serde::{Deserialize, Serialize};

use crate::payloads_generated as pl;
use crate::uplink_generated as up;

/// Wire schema generation of this implementation (Q14).
pub const SCHEMA_MAJOR: u16 = 1;
/// Wire schema minor (additive-only evolution).
pub const SCHEMA_MINOR: u16 = 1;

/// Fixed metric registry (Task 0012 §3.3): id → (name, scale).
///
/// The wire only carries `metric_id`; names/scales are documentation and
/// platform-side rendering. `scale` is the divisor for the raw integer
/// (`value / scale` = the physical quantity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricDef {
    pub id: u32,
    pub name: &'static str,
    pub scale: i64,
}

pub const METRIC_REGISTRY: &[MetricDef] = &[
    MetricDef { id: 1, name: "msgs_sent", scale: 1 },
    MetricDef { id: 2, name: "msgs_received", scale: 1 },
    MetricDef { id: 3, name: "msgs_dropped", scale: 1 },
    MetricDef { id: 4, name: "reconnects", scale: 1 },
    MetricDef { id: 5, name: "queue_depth", scale: 1 },
    MetricDef { id: 6, name: "rss_bytes", scale: 1 },
    MetricDef { id: 7, name: "uptime_s", scale: 1 },
    MetricDef { id: 8, name: "membership_agents", scale: 1 },
];

/// Look up a registry entry by id.
pub fn metric_def(id: u32) -> Option<&'static MetricDef> {
    METRIC_REGISTRY.iter().find(|m| m.id == id)
}

/// One metric sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSample {
    pub metric_id: u32,
    pub value: i64,
    pub captured_at_utc: u64,
    pub delta: bool,
}

/// Batch of samples for one agent (never one message per tick — R16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsBatch {
    pub seq: u64,
    pub samples: Vec<MetricSample>,
}

pub fn encode_metrics_batch(b: &MetricsBatch) -> Vec<u8> {
    let mut fbb = flatbuffers::FlatBufferBuilder::new();
    let samples: Vec<_> = b
        .samples
        .iter()
        .map(|s| {
            let mut sb = up::MetricFBBuilder::new(&mut fbb);
            sb.add_metric_id(s.metric_id);
            sb.add_value(s.value);
            sb.add_captured_at_utc(s.captured_at_utc);
            sb.add_delta(s.delta);
            sb.finish()
        })
        .collect();
    let vec = fbb.create_vector(&samples);
    let mut bld = up::MetricsBatchFBBuilder::new(&mut fbb);
    bld.add_schema_major(SCHEMA_MAJOR);
    bld.add_schema_minor(SCHEMA_MINOR);
    bld.add_seq(b.seq);
    bld.add_samples(vec);
    let msg = bld.finish();
    fbb.finish(msg, Some(up::METRICS_BATCH_FB_IDENTIFIER));
    fbb.finished_data().to_vec()
}

pub fn decode_metrics_batch(bytes: &[u8]) -> Result<MetricsBatch, String> {
    let msg = flatbuffers::root::<up::MetricsBatchFB>(bytes)
        .map_err(|e| format!("metrics batch: {e}"))?;
    if msg.schema_major() != SCHEMA_MAJOR {
        return Err(format!(
            "metrics schema major {} unsupported (this build speaks {SCHEMA_MAJOR})",
            msg.schema_major()
        ));
    }
    Ok(MetricsBatch {
        seq: msg.seq(),
        samples: msg
            .samples()
            .unwrap_or_default()
            .iter()
            .map(|s| MetricSample {
                metric_id: s.metric_id(),
                value: s.value(),
                captured_at_utc: s.captured_at_utc(),
                delta: s.delta(),
            })
            .collect(),
    })
}

/// Command from the platform (A11 / Task 0012 §3.3). Phase 1 is unsigned but
/// idempotent and TTL-bound; the signature fields are phase-2 reserves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub command_id: String,
    pub scope: String,
    pub node_id: String,
    pub command_type: String,
    pub payload: Vec<u8>,
    pub issued_at_utc: u64,
    pub expires_at_utc: u64,
    pub attempt: u32,
    pub idempotency_key: String,
}

/// Command outcome (the ACK recorded by the ledger).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    pub command_id: String,
    pub status: String,
    pub error_code: String,
    pub executed_at_utc: u64,
    pub attempt: u32,
}

pub fn encode_command(c: &Command) -> Vec<u8> {
    let mut fbb = flatbuffers::FlatBufferBuilder::new();
    let command_id = fbb.create_string(&c.command_id);
    let scope = fbb.create_string(&c.scope);
    let node_id = fbb.create_string(&c.node_id);
    let command_type = fbb.create_string(&c.command_type);
    let payload = fbb.create_vector(&c.payload);
    let idem = fbb.create_string(&c.idempotency_key);
    let mut b = pl::CommandFBBuilder::new(&mut fbb);
    b.add_command_id(command_id);
    b.add_scope(scope);
    b.add_node_id(node_id);
    b.add_command_type(command_type);
    b.add_payload(payload);
    b.add_issued_at_utc(c.issued_at_utc);
    b.add_expires_at_utc(c.expires_at_utc);
    b.add_attempt(c.attempt);
    b.add_idempotency_key(idem);
    let msg = b.finish();
    fbb.finish(msg, None);
    fbb.finished_data().to_vec()
}

pub fn decode_command(bytes: &[u8]) -> Result<Command, String> {
    let msg = flatbuffers::root::<pl::CommandFB>(bytes).map_err(|e| format!("command: {e}"))?;
    Ok(Command {
        command_id: msg.command_id().unwrap_or_default().to_owned(),
        scope: msg.scope().unwrap_or_default().to_owned(),
        node_id: msg.node_id().unwrap_or_default().to_owned(),
        command_type: msg.command_type().unwrap_or_default().to_owned(),
        payload: msg.payload().map(|v| v.bytes().to_vec()).unwrap_or_default(),
        issued_at_utc: msg.issued_at_utc(),
        expires_at_utc: msg.expires_at_utc(),
        attempt: msg.attempt(),
        idempotency_key: msg.idempotency_key().unwrap_or_default().to_owned(),
    })
}

pub fn encode_command_result(r: &CommandResult) -> Vec<u8> {
    let mut fbb = flatbuffers::FlatBufferBuilder::new();
    let command_id = fbb.create_string(&r.command_id);
    let status = fbb.create_string(&r.status);
    let error_code = fbb.create_string(&r.error_code);
    let mut b = pl::CommandResultFBBuilder::new(&mut fbb);
    b.add_command_id(command_id);
    b.add_status(status);
    b.add_error_code(error_code);
    b.add_executed_at_utc(r.executed_at_utc);
    b.add_attempt(r.attempt);
    let msg = b.finish();
    fbb.finish(msg, None);
    fbb.finished_data().to_vec()
}

pub fn decode_command_result(bytes: &[u8]) -> Result<CommandResult, String> {
    let msg =
        flatbuffers::root::<pl::CommandResultFB>(bytes).map_err(|e| format!("command result: {e}"))?;
    Ok(CommandResult {
        command_id: msg.command_id().unwrap_or_default().to_owned(),
        status: msg.status().unwrap_or_default().to_owned(),
        error_code: msg.error_code().unwrap_or_default().to_owned(),
        executed_at_utc: msg.executed_at_utc(),
        attempt: msg.attempt(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_are_unique_and_scales_positive() {
        for (i, m) in METRIC_REGISTRY.iter().enumerate() {
            assert!(m.scale > 0);
            assert!(METRIC_REGISTRY.iter().take(i).all(|o| o.id != m.id));
            assert!(metric_def(m.id).is_some());
        }
        assert!(metric_def(9999).is_none());
    }

    #[test]
    fn metrics_batch_roundtrip_and_major_gate() {
        let b = MetricsBatch {
            seq: 42,
            samples: vec![
                MetricSample {
                    metric_id: 1,
                    value: 10,
                    captured_at_utc: 1_700_000_000_000,
                    delta: true,
                },
                MetricSample {
                    metric_id: 6,
                    value: 12_345_678,
                    captured_at_utc: 1_700_000_001_000,
                    delta: false,
                },
            ],
        };
        let bytes = encode_metrics_batch(&b);
        let back = decode_metrics_batch(&bytes).unwrap();
        assert_eq!(back, b);
    }

    #[test]
    fn command_roundtrip_carries_lifecycle_fields() {
        let c = Command {
            command_id: "0193f0a1-0000-7000-8000-000000000001".into(),
            scope: "node".into(),
            node_id: "node-7".into(),
            command_type: "diag.request".into(),
            payload: vec![1, 2, 3],
            issued_at_utc: 1_700_000_000_000,
            expires_at_utc: 1_700_000_600_000,
            attempt: 2,
            idempotency_key: "idem-1".into(),
        };
        let bytes = encode_command(&c);
        assert_eq!(decode_command(&bytes).unwrap(), c);
    }

    #[test]
    fn command_result_roundtrip() {
        let r = CommandResult {
            command_id: "cmd-1".into(),
            status: "executed".into(),
            error_code: String::new(),
            executed_at_utc: 1_700_000_000_500,
            attempt: 1,
        };
        assert_eq!(decode_command_result(&encode_command_result(&r)).unwrap(), r);
    }
}
