//! Cluster-internal agent channel (Design Docs 0037/0038).
//!
//! One binary (`amiterra.service`) plays either *collector* (control-plane
//! node) or *worker* (any other node). Workers never expose a public network
//! surface; they talk only to their collector over mTLS-backed
//! [`transport::ChannelTransport`]. Host network is untrusted (Zero Trust).
//!
//! Business logic is transport-agnostic: Zenoh is an implementation behind
//! [`transport::ChannelTransport`], not a dependency of these modules.

/// Agent channel endpoint port on the collector (Zenoh TLS link, 0038 §1.1).
///
/// 17447 replaces the Zenoh default 7447 (Design 0039 §3.5): the default is
/// claimed by any other Zenoh-based app on the host, and the port must also
/// stay below the OS ephemeral range (32768+) and outside the k8s NodePort
/// range. Same number is used for the platform channel's fallback endpoint.
pub const CHANNEL_PORT: u16 = 17447;

/// Deprecated: the pre-17447 channel port. The collector still listens on
/// it during the migration window so pre-existing identity files keep
/// working (hidden compat alias — see Design 0039 §3.5).
pub const CHANNEL_PORT_LEGACY: u16 = 7447;

pub mod bootstrap;
pub mod cli;
pub mod codec;
pub mod collector;
pub mod diag;
pub mod envelope;
pub mod fbs_wire;
pub mod guard;
pub mod identity;
pub mod membership;
pub mod pki;
pub mod tls;
pub mod transport;
pub mod uplink;
pub mod runtime;
pub mod worker;
pub mod zenoh_transport;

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
