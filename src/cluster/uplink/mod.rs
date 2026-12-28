//! Platform uplink (Task 0012): the agent → console.amiterra.io channel.
//!
//! The uplink reuses the internal channel machinery — [`crate::cluster::transport::ChannelTransport`]
//! over Zenoh with mTLS — but has its own key namespace and rules:
//! - key expressions are built here and **nowhere else** (§3.5: keys are
//!   assigned by the platform discipline, never taken from payloads);
//! - `tenant_id`/`agent_id` live in the key expression and the session, and
//!   are **not** duplicated in payloads;
//! - everything is **opt-in**: without explicit uplink configuration no
//!   platform connection is ever opened.

pub mod cli;
pub mod config;
pub mod daemon;
pub mod ledger;
pub mod platform;
pub mod protocol;
pub mod session;
pub mod status;

/// Key expressions of the uplink (Task 0012 §3.5). Built centrally so the
/// tenant/agent isolation rule cannot drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkKeys {
    tenant_id: String,
    agent_id: String,
}

impl UplinkKeys {
    pub fn new(tenant_id: impl Into<String>, agent_id: impl Into<String>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            agent_id: agent_id.into(),
        }
    }

    /// Tenant this session speaks for.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Agent this session speaks for.
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// `platform/{tenant}/{agent}/metrics/**`
    pub fn metrics(&self) -> String {
        format!(
            "platform/{}/{}/metrics/**",
            self.tenant_id, self.agent_id
        )
    }

    /// `platform/{tenant}/{agent}/metrics` (single batch publish target)
    pub fn metrics_publish(&self) -> String {
        format!("platform/{}/{}/metrics", self.tenant_id, self.agent_id)
    }

    /// `platform/{tenant}/{agent}/events/**`
    pub fn events(&self) -> String {
        format!("platform/{}/{}/events/**", self.tenant_id, self.agent_id)
    }

    /// `platform/{tenant}/{agent}/state`
    pub fn state(&self) -> String {
        format!("platform/{}/{}/state", self.tenant_id, self.agent_id)
    }

    /// `platform/{tenant}/{agent}/commands/**` — inbound to the agent.
    pub fn commands(&self) -> String {
        format!(
            "platform/{}/{}/commands/**",
            self.tenant_id, self.agent_id
        )
    }

    /// `platform/{tenant}/{agent}/command-results`
    pub fn command_results(&self) -> String {
        format!(
            "platform/{}/{}/command-results",
            self.tenant_id, self.agent_id
        )
    }
}

/// Explicit uplink enrollment (Task 0012 §3.5: opt-in, per-agent identity).
#[derive(Debug, Clone)]
pub struct UplinkConfig {
    pub keys: UplinkKeys,
    /// Platform Zenoh endpoints (tls://…); empty = uplink disabled.
    pub endpoints: Vec<String>,
    /// Pinned fingerprints (sha256 hex) of platform TLS/CA certificates.
    pub pinset: Vec<String>,
    /// Per-agent credential files (client cert/key issued by the platform).
    pub cert_path: String,
    pub key_path: String,
    pub ca_path: String,
}

impl UplinkConfig {
    /// The uplink is off unless explicitly configured (opt-in).
    pub fn enabled(&self) -> bool {
        !self.endpoints.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyexprs_pin_tenant_and_agent() {
        let k = UplinkKeys::new("acme", "node-7");
        assert_eq!(k.metrics(), "platform/acme/node-7/metrics/**");
        assert_eq!(k.metrics_publish(), "platform/acme/node-7/metrics");
        assert_eq!(k.events(), "platform/acme/node-7/events/**");
        assert_eq!(k.state(), "platform/acme/node-7/state");
        assert_eq!(k.commands(), "platform/acme/node-7/commands/**");
        assert_eq!(k.command_results(), "platform/acme/node-7/command-results");
    }

    #[test]
    fn tenants_never_share_key_namespaces() {
        let a = UplinkKeys::new("tenant-a", "node-1");
        let b = UplinkKeys::new("tenant-b", "node-1");
        assert_ne!(a.metrics(), b.metrics());
        assert!(!a.metrics().contains("tenant-b"));
        assert!(!b.commands().contains("tenant-a"));
    }

    #[test]
    fn uplink_is_opt_in() {
        let off = UplinkConfig {
            keys: UplinkKeys::new("t", "n"),
            endpoints: vec![],
            pinset: vec![],
            cert_path: String::new(),
            key_path: String::new(),
            ca_path: String::new(),
        };
        assert!(!off.enabled());
    }
}
