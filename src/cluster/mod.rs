//! Cluster-internal agent channel (Design Docs 0037/0038).
//!
//! One binary (`amiterra.service`) plays either *collector* (control-plane
//! node) or *worker* (any other node). Workers never expose a public network
//! surface; they talk only to their collector over mTLS-backed
//! [`transport::ChannelTransport`]. Host network is untrusted (Zero Trust).
//!
//! Business logic is transport-agnostic: Zenoh is an implementation behind
//! [`transport::ChannelTransport`], not a dependency of these modules.

pub mod cli;
pub mod codec;
pub mod collector;
pub mod diag;
pub mod envelope;
pub mod guard;
pub mod identity;
pub mod membership;
pub mod transport;
pub mod runtime;
pub mod worker;

pub use envelope::{Envelope, EnvelopeKind, SchemaVersion};
pub use identity::{AgentRole, ClusterIdentity};
pub use membership::{AgentInfo, ClusterMembership, Presence, MembershipCache};
pub use transport::{ChannelTransport, ChannelEvent, QoS, TransportError};

/// Default heartbeat period (seconds) — Design 0038 §5.2.
pub const HEARTBEAT_INTERVAL_SECS: u64 = 30;
/// Worker considered unreachable after this many missed heartbeats.
pub const PRESENCE_UNREACHABLE_AFTER: u32 = 3;
/// Soft budget: channel RSS on a worker (bytes), calibrated in production.
pub const RSS_WORKER_BUDGET: usize = 30 * 1024 * 1024;
/// Soft budget: channel RSS on the collector (bytes) at 50 nodes.
pub const RSS_COLLECTOR_BUDGET: usize = 80 * 1024 * 1024;
