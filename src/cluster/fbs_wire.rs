//! FlatBuffers wire format (Design 0037 R11, 0038 §4.1–4.2).
//!
//! The envelope and its payloads are encoded with the generated
//! `schemas/cluster/v1` bindings — this is what the Zenoh transport puts on
//! the wire. Schema evolution: minor = additive only (Q14); decode rejects
//! other majors explicitly.

use flatbuffers::FlatBufferBuilder;

use super::codec::{CODEC_SCHEMA, Codec, CodecError};
use super::envelope::{Envelope, EnvelopeKind, SchemaVersion};
use super::identity::AgentRole;
use super::membership::{AgentInfo, ClusterMembership, Presence};
use crate::envelope_generated as enf;
use crate::payloads_generated as pl;

/// FlatBuffers envelope codec (R11).
#[derive(Debug, Default, Clone, Copy)]
pub struct FbsCodec;

fn kind_to_fbs(kind: EnvelopeKind) -> enf::MessageKind {
    match kind {
        EnvelopeKind::Heartbeat => enf::MessageKind::Heartbeat,
        EnvelopeKind::Membership => enf::MessageKind::Membership,
        EnvelopeKind::Command => enf::MessageKind::Command,
        EnvelopeKind::CommandResult => enf::MessageKind::CommandResult,
        EnvelopeKind::Diag => enf::MessageKind::Diag,
        EnvelopeKind::Leave => enf::MessageKind::Leave,
    }
}

fn kind_from_fbs(kind: enf::MessageKind) -> Result<EnvelopeKind, CodecError> {
    Ok(match kind {
        enf::MessageKind::Heartbeat => EnvelopeKind::Heartbeat,
        enf::MessageKind::Membership => EnvelopeKind::Membership,
        enf::MessageKind::Command => EnvelopeKind::Command,
        enf::MessageKind::CommandResult => EnvelopeKind::CommandResult,
        enf::MessageKind::Diag => EnvelopeKind::Diag,
        enf::MessageKind::Leave => EnvelopeKind::Leave,
        other => {
            return Err(CodecError::Decode(format!("unknown message kind {other:?}")));
        }
    })
}

fn role_to_fbs(role: AgentRole) -> enf::AgentRole {
    match role {
        AgentRole::Worker => enf::AgentRole::Worker,
        AgentRole::Collector => enf::AgentRole::Collector,
    }
}

fn role_from_fbs(role: enf::AgentRole) -> AgentRole {
    match role {
        enf::AgentRole::Collector => AgentRole::Collector,
        _ => AgentRole::Worker,
    }
}

impl Codec for FbsCodec {
    fn name(&self) -> &'static str {
        "flatbuffers"
    }

    fn encode(&self, env: &Envelope) -> Result<Vec<u8>, CodecError> {
        if !CODEC_SCHEMA.compatible_with(&env.schema) {
            return Err(CodecError::SchemaMajor {
                got: env.schema.major,
                expected: CODEC_SCHEMA.major,
            });
        }
        let mut fbb = FlatBufferBuilder::new();
        let cluster_id = fbb.create_string(&env.cluster_id);
        let agent_id = fbb.create_string(&env.agent_id);
        let payload = fbb.create_vector(&env.payload);
        let mut b = enf::EnvelopeBuilder::new(&mut fbb);
        b.add_schema_version(&enf::SchemaVersion::new(env.schema.major, env.schema.minor));
        b.add_cluster_id(cluster_id);
        b.add_agent_id(agent_id);
        b.add_role(role_to_fbs(env.role));
        b.add_kind(kind_to_fbs(env.kind));
        b.add_sent_at_utc(env.sent_at_utc);
        b.add_epoch(env.epoch);
        b.add_seq(env.seq);
        b.add_ttl_ms(env.ttl_ms);
        b.add_payload(payload);
        let msg = b.finish();
        fbb.finish(msg, Some(enf::ENVELOPE_IDENTIFIER));
        Ok(fbb.finished_data().to_vec())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Envelope, CodecError> {
        let msg = flatbuffers::root::<enf::Envelope>(bytes)
            .map_err(|e| CodecError::Decode(format!("envelope: {e}")))?;
        let Some(version) = msg.schema_version() else {
            return Err(CodecError::Decode("envelope without schema_version".into()));
        };
        let schema = SchemaVersion {
            major: version.major(),
            minor: version.minor(),
        };
        if !CODEC_SCHEMA.compatible_with(&schema) {
            return Err(CodecError::SchemaMajor {
                got: schema.major,
                expected: CODEC_SCHEMA.major,
            });
        }
        Ok(Envelope {
            schema,
            cluster_id: msg.cluster_id().unwrap_or_default().to_owned(),
            agent_id: msg.agent_id().unwrap_or_default().to_owned(),
            role: role_from_fbs(msg.role()),
            kind: kind_from_fbs(msg.kind())?,
            sent_at_utc: msg.sent_at_utc(),
            epoch: msg.epoch(),
            seq: msg.seq(),
            ttl_ms: msg.ttl_ms(),
            payload: msg.payload().map(|v| v.bytes().to_vec()).unwrap_or_default(),
        })
    }
}

// ---------------------------------------------------------------------------
// Payloads (0038 §4.2)
// ---------------------------------------------------------------------------

/// Status/uptime of one agent (R9), with its software version (A14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatWire {
    pub status: String,
    pub uptime_s: u64,
    pub agent_version: String,
}

pub fn encode_heartbeat(h: &HeartbeatWire) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let status = fbb.create_string(&h.status);
    let version = fbb.create_string(&h.agent_version);
    let mut b = pl::HeartbeatFBBuilder::new(&mut fbb);
    b.add_status(status);
    b.add_uptime_s(h.uptime_s);
    b.add_agent_version(version);
    let msg = b.finish();
    fbb.finish(msg, None);
    fbb.finished_data().to_vec()
}

pub fn decode_heartbeat(bytes: &[u8]) -> Result<HeartbeatWire, CodecError> {
    let msg = flatbuffers::root::<pl::HeartbeatFB>(bytes)
        .map_err(|e| CodecError::Decode(format!("heartbeat: {e}")))?;
    Ok(HeartbeatWire {
        status: msg.status().unwrap_or_default().to_owned(),
        uptime_s: msg.uptime_s(),
        agent_version: msg.agent_version().unwrap_or_default().to_owned(),
    })
}

fn presence_to_str(p: Presence) -> &'static str {
    match p {
        Presence::Recent => "recent",
        Presence::Unreachable => "unreachable",
        Presence::Left => "left",
    }
}

fn presence_from_str(raw: &str) -> Presence {
    match raw {
        "unreachable" => Presence::Unreachable,
        "left" => Presence::Left,
        _ => Presence::Recent,
    }
}

/// Encode the cluster structure snapshot (R7/R8) as `ClusterMembershipFB`.
pub fn encode_membership(m: &ClusterMembership) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let collector_agent_id = fbb.create_string(&m.collector_agent_id);
    let addr = m.collector_addr.as_deref().map(|a| fbb.create_string(a));
    let agents: Vec<_> = m
        .agents
        .iter()
        .map(|a| {
            let agent_id = fbb.create_string(&a.agent_id);
            let addr = a.addr.as_deref().map(|x| fbb.create_string(x));
            let presence = fbb.create_string(presence_to_str(a.presence));
            let version = a.agent_version.as_deref().map(|v| fbb.create_string(v));
            let mut b = pl::AgentInfoFBBuilder::new(&mut fbb);
            b.add_agent_id(agent_id);
            b.add_role(role_to_fbs(a.role));
            b.add_schema_major(a.schema_major);
            b.add_schema_minor(0);
            b.add_cert_not_after_utc(a.cert_not_after.unwrap_or(0));
            if let Some(a) = addr {
                b.add_addr(a);
            }
            b.add_presence(presence);
            if let Some(v) = version {
                b.add_agent_version(v);
            }
            b.finish()
        })
        .collect();
    let agents_vec = fbb.create_vector(&agents);
    let mut b = pl::ClusterMembershipFBBuilder::new(&mut fbb);
    b.add_agents(agents_vec);
    b.add_collector_agent_id(collector_agent_id);
    if let Some(a) = addr {
        b.add_collector_addr(a);
    }
    b.add_epoch(m.epoch);
    b.add_seq(m.seq);
    b.add_updated_at_utc(m.updated_at_utc);
    let msg = b.finish();
    fbb.finish(msg, None);
    fbb.finished_data().to_vec()
}

/// Decode the cluster structure snapshot.
pub fn decode_membership(bytes: &[u8]) -> Result<ClusterMembership, CodecError> {
    let msg = flatbuffers::root::<pl::ClusterMembershipFB>(bytes)
        .map_err(|e| CodecError::Decode(format!("membership: {e}")))?;
    let agents = msg
        .agents()
        .unwrap_or_default()
        .iter()
        .map(|a| AgentInfo {
            agent_id: a.agent_id().unwrap_or_default().to_owned(),
            role: role_from_fbs(a.role()),
            schema_major: a.schema_major(),
            cert_not_after: match a.cert_not_after_utc() {
                0 => None,
                v => Some(v),
            },
            addr: a.addr().map(|s| s.to_owned()).filter(|s| !s.is_empty()),
            presence: presence_from_str(a.presence().unwrap_or_default()),
            agent_version: a.agent_version().map(|s| s.to_owned()).filter(|s| !s.is_empty()),
        })
        .collect();
    Ok(ClusterMembership {
        schema_major: CODEC_SCHEMA.major,
        cluster_id: String::new(), // filled by the receiver from its own identity
        epoch: msg.epoch(),
        seq: msg.seq(),
        updated_at_utc: msg.updated_at_utc(),
        agents,
        collector_agent_id: msg.collector_agent_id().unwrap_or_default().to_owned(),
        collector_addr: msg
            .collector_addr()
            .map(|s| s.to_owned())
            .filter(|s| !s.is_empty()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_all_kinds() {
        let codec = FbsCodec;
        for kind in [
            EnvelopeKind::Heartbeat,
            EnvelopeKind::Membership,
            EnvelopeKind::Command,
            EnvelopeKind::CommandResult,
            EnvelopeKind::Diag,
            EnvelopeKind::Leave,
        ] {
            let env = Envelope {
                schema: SchemaVersion::V1,
                cluster_id: "c-test".into(),
                agent_id: "node-a".into(),
                role: AgentRole::Collector,
                kind,
                sent_at_utc: 1_700_000_000_000,
                epoch: 7,
                seq: 42,
                ttl_ms: 60_000,
                payload: vec![1, 2, 3],
            };
            let bytes = codec.encode(&env).unwrap();
            let back = codec.decode(&bytes).unwrap();
            assert_eq!(back, env, "roundtrip for {kind:?}");
        }
    }

    #[test]
    fn envelope_accepts_newer_minor_within_major() {
        // Q14: minor = additive; N-1 agents interoperate within one major.
        let codec = FbsCodec;
        let env = Envelope {
            schema: SchemaVersion { major: 1, minor: 9 },
            cluster_id: "c".into(),
            agent_id: "a".into(),
            role: AgentRole::Worker,
            kind: EnvelopeKind::Heartbeat,
            sent_at_utc: 0,
            epoch: 1,
            seq: 1,
            ttl_ms: 0,
            payload: vec![1],
        };
        let bytes = codec.encode(&env).unwrap();
        let back = codec.decode(&bytes).unwrap();
        assert_eq!(back.schema.minor, 9);
    }

    #[test]
    fn envelope_rejects_other_major() {
        let codec = FbsCodec;
        let env = Envelope {
            schema: SchemaVersion {
                major: 2,
                minor: 0,
            },
            cluster_id: "c".into(),
            agent_id: "a".into(),
            role: AgentRole::Worker,
            kind: EnvelopeKind::Diag,
            sent_at_utc: 0,
            epoch: 0,
            seq: 0,
            ttl_ms: 0,
            payload: vec![],
        };
        assert!(codec.encode(&env).is_err());
    }

    #[test]
    fn heartbeat_roundtrip() {
        let h = HeartbeatWire {
            status: "ok".into(),
            uptime_s: 3600,
            agent_version: "0.1.3".into(),
        };
        let back = decode_heartbeat(&encode_heartbeat(&h)).unwrap();
        assert_eq!(back, h);
    }

    #[test]
    fn membership_roundtrip_preserves_presence_and_ids() {
        let m = ClusterMembership {
            schema_major: 1,
            cluster_id: "c-test".into(),
            epoch: 3,
            seq: 9,
            updated_at_utc: 1_700_000_000_000,
            agents: vec![
                AgentInfo {
                    agent_id: "node-a".into(),
                    role: AgentRole::Worker,
                    schema_major: 1,
                    cert_not_after: Some(123),
                    addr: Some("10.0.0.1".into()),
                    presence: Presence::Unreachable,
                    agent_version: Some("0.1.3".into()),
                },
                AgentInfo {
                    agent_id: "node-b".into(),
                    role: AgentRole::Collector,
                    schema_major: 1,
                    cert_not_after: None,
                    addr: None,
                    presence: Presence::Recent,
                    agent_version: None,
                },
            ],
            collector_agent_id: "node-b".into(),
            collector_addr: Some("10.0.0.2".into()),
        };
        let mut back = decode_membership(&encode_membership(&m)).unwrap();
        back.cluster_id = m.cluster_id.clone(); // receiver fills it
        assert_eq!(back, m);
    }
}
