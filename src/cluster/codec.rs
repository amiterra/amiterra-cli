//! Codec abstraction (Design 0038 §4.2 / Task 0012): business logic never
//! depends on a single wire serializer. `PostcardCodec` is the compact
//! deterministic default; `.fbs` schemas in `schemas/cluster/v1/` document
//! the FlatBuffers contract for the Zenoh payload adapter.

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::cluster::envelope::{Envelope, EnvelopeKind, SchemaVersion};
use crate::cluster::identity::AgentRole;
use crate::cluster::membership::ClusterMembership;

/// Version reported in every envelope (`SchemaVersion::V1`).
pub const CODEC_SCHEMA: SchemaVersion = SchemaVersion::V1;

/// Serializer for envelopes and inner payloads.
pub trait Codec: Send + Sync {
    fn name(&self) -> &'static str;
    fn encode(&self, env: &Envelope) -> Result<Vec<u8>, CodecError>;
    fn decode(&self, bytes: &[u8]) -> Result<Envelope, CodecError>;
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("encode: {0}")]
    Encode(String),
    #[error("decode: {0}")]
    Decode(String),
    #[error("incompatible schema major {got}, expected {expected}")]
    SchemaMajor { got: u16, expected: u16 },
}

/// Compact binary codec (postcard): deterministic, zero-copy friendly decode
/// for FlatBuffers-like access patterns on small messages.
#[derive(Debug, Default, Clone, Copy)]
pub struct PostcardCodec;

impl Codec for PostcardCodec {
    fn name(&self) -> &'static str {
        "postcard"
    }

    fn encode(&self, env: &Envelope) -> Result<Vec<u8>, CodecError> {
        if !CODEC_SCHEMA.compatible_with(&env.schema) {
            return Err(CodecError::SchemaMajor {
                got: env.schema.major,
                expected: CODEC_SCHEMA.major,
            });
        }
        postcard::to_allocvec(env).map_err(|e| CodecError::Encode(e.to_string()))
    }

    fn decode(&self, bytes: &[u8]) -> Result<Envelope, CodecError> {
        let env: Envelope =
            postcard::from_bytes(bytes).map_err(|e| CodecError::Decode(e.to_string()))?;
        if !CODEC_SCHEMA.compatible_with(&env.schema) {
            return Err(CodecError::SchemaMajor {
                got: env.schema.major,
                expected: CODEC_SCHEMA.major,
            });
        }
        Ok(env)
    }
}

/// Human-readable codec for diagnostics (`ami cluster status`, DEBUG).
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    fn name(&self) -> &'static str {
        "json"
    }

    fn encode(&self, env: &Envelope) -> Result<Vec<u8>, CodecError> {
        serde_json::to_vec(env).map_err(|e| CodecError::Encode(e.to_string()))
    }

    fn decode(&self, bytes: &[u8]) -> Result<Envelope, CodecError> {
        serde_json::from_slice(bytes).map_err(|e| CodecError::Decode(e.to_string()))
    }
}

/// Typed payload helpers (inner FlatBuffers/serde structures).
pub fn encode_payload<T: Serialize>(v: &T) -> Result<Vec<u8>, CodecError> {
    postcard::to_allocvec(v).map_err(|e| CodecError::Encode(e.to_string()))
}

pub fn decode_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    postcard::from_bytes(bytes).map_err(|e| CodecError::Decode(e.to_string()))
}

/// Build a ready envelope around an encoded payload.
pub fn envelope(
    kind: EnvelopeKind,
    identity: &crate::cluster::identity::ClusterIdentity,
    epoch: u64,
    seq: u64,
    ttl_ms: u32,
    sent_at_utc: u64,
    payload: Vec<u8>,
) -> Envelope {
    Envelope {
        schema: CODEC_SCHEMA,
        cluster_id: identity.cluster_id.clone(),
        agent_id: identity.agent_id.clone(),
        role: identity.role,
        kind,
        sent_at_utc,
        epoch,
        seq,
        ttl_ms,
        payload,
    }
}

/// Membership payload: ordering truth stays in Envelope; these fields
/// mirror epoch/seq for autonomous cache snapshots (0038 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipPayload {
    pub membership: ClusterMembership,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_roundtrip() {
        let id = crate::cluster::identity::ClusterIdentity::worker("c", "n", "e", "col");
        let env = envelope(
            EnvelopeKind::Heartbeat,
            &id,
            1,
            2,
            60000,
            123,
            vec![1, 2, 3],
        );
        let c = PostcardCodec;
        let bytes = c.encode(&env).unwrap();
        let back = c.decode(&bytes).unwrap();
        assert_eq!(env, back);
    }

    #[test]
    fn rejects_wrong_major() {
        let id = crate::cluster::identity::ClusterIdentity::worker("c", "n", "e", "col");
        let mut env = envelope(EnvelopeKind::Heartbeat, &id, 1, 1, 0, 0, vec![]);
        env.schema = SchemaVersion { major: 9, minor: 0 };
        assert!(matches!(
            PostcardCodec.encode(&env),
            Err(CodecError::SchemaMajor { .. })
        ));
    }

    #[test]
    fn json_roundtrip_for_diag() {
        let id = crate::cluster::identity::ClusterIdentity::collector("c", "n1", "e");
        let env = envelope(EnvelopeKind::Diag, &id, 3, 4, 0, 9, b"x".to_vec());
        let bytes = JsonCodec.encode(&env).unwrap();
        assert_eq!(JsonCodec.decode(&bytes).unwrap(), env);
    }
}
