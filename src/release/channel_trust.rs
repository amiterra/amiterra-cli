//! Channel trust pins (runtime channel `cli ↔ amiterra.io`).
//!
//! Design Doc 0036: distribution trust (release signatures) and channel trust
//! are independent. Task 0010 ships the *artifacts and embed slot* only; the
//! production `cp.amiterra.io` pinset arrives with F6.

use serde::{Deserialize, Serialize};

pub const PINS_SCHEMA: &str = "amiterra.channel.pins/v1";

/// Embedded channel pinset (public). May be a test-only pinset until F6.
///
/// `#[used]` keeps the string in the linked binary (dead-code elimination
/// would otherwise drop it while only this module references it).
pub const EMBEDDED_CHANNEL_PINS_JSON: &str =
    include_str!("../../assets/release/channel-pins.json");

#[used]
static KEEP_CHANNEL_PINS_IN_BINARY: &str = EMBEDDED_CHANNEL_PINS_JSON;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelPins {
    pub schema: String,
    pub profile: String,
    pub endpoints: Vec<ChannelEndpoint>,
    #[serde(default, rename = "clientAuth")]
    pub client_auth: Option<ClientAuthPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelEndpoint {
    pub host: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub tls: TlsPolicy,
    pub pins: Vec<Pin>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsPolicy {
    #[serde(default, rename = "minVersion")]
    pub min_version: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pin {
    pub alg: String,
    pub value: String,
    #[serde(default, rename = "notAfter")]
    pub not_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientAuthPolicy {
    pub mode: String,
    #[serde(default, rename = "clientCaFingerprintSha256")]
    pub client_ca_fingerprint_sha256: Option<String>,
    #[serde(default, rename = "issueOn")]
    pub issue_on: Option<String>,
}

impl ChannelPins {
    pub fn from_json(json: &str) -> Result<Self, String> {
        let p: ChannelPins = serde_json::from_str(json).map_err(|e| format!("channel-pins: {e}"))?;
        if p.schema != PINS_SCHEMA {
            return Err(format!("unsupported channel-pins schema {}", p.schema));
        }
        Ok(p)
    }

    pub fn embedded() -> Result<Self, String> {
        Self::from_json(EMBEDDED_CHANNEL_PINS_JSON)
    }

    /// SPKI pin check for a host: `spki_sha256` value compared to the hex/base64
    /// digest of the server certificate SPKI. Callers (TLS stack hooks) supply
    /// the observed SPKI hash; this module stays transport-agnostic.
    pub fn endpoint(&self, host: &str) -> Option<&ChannelEndpoint> {
        self.endpoints.iter().find(|e| e.host == host)
    }

    pub fn is_pinned(&self, host: &str, spki_sha256_b64: &str) -> bool {
        self.endpoint(host)
            .map(|e| e.pins.iter().any(|p| p.alg == "spki-sha256" && p.value == spki_sha256_b64))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_pins_parse() {
        let p = ChannelPins::embedded().expect("channel-pins must parse");
        assert_eq!(p.schema, PINS_SCHEMA);
    }

    #[test]
    fn pin_lookup() {
        let p = ChannelPins::embedded().unwrap();
        // Test pinset uses host "channel.test" with a fixed dummy pin.
        if let Some(ep) = p.endpoint("channel.test") {
            assert!(p.is_pinned("channel.test", &ep.pins[0].value));
            assert!(!p.is_pinned("channel.test", "not-a-pin"));
        }
        assert!(!p.is_pinned("evil.example", "x"));
    }
}
