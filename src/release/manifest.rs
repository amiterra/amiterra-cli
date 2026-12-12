//! Canonical release manifest (`release-manifest.json`, schema `amiterra.release.manifest/v1`).
//!
//! One signed document covers the whole release. `SHA256SUMS` is a compatibility
//! layer only — authenticity comes from the signature over *these exact bytes*.

use serde::{Deserialize, Serialize};

pub const MANIFEST_SCHEMA: &str = "amiterra.release.manifest/v1";
pub const SIG_SCHEMA: &str = "amiterra.release.signature/v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub schema: String,
    pub product: String,
    pub version: String,
    pub channel: String,
    pub released_at: String,
    pub crypto: CryptoProfile,
    #[serde(default)]
    pub min_cli_config_schema: Option<String>,
    pub artifacts: Vec<ReleaseTarget>,
    #[serde(default)]
    pub files: Vec<ReleaseFile>,
    #[serde(default)]
    pub prev_version: Option<String>,
    #[serde(default)]
    pub yanked: bool,
    /// TUF-lite freshness (TD 0012 item 1): manifest expiry, unix ms UTC.
    /// `None` = no expiry (only for legacy manifests).
    #[serde(default)]
    pub expires_at_utc: Option<u64>,
    /// TUF-lite monotonicity (TD 0012 item 1): strictly increasing release
    /// sequence per channel. `None` = legacy manifest without a sequence.
    #[serde(default)]
    pub sequence: Option<u64>,
}

impl ReleaseManifest {
    /// TUF-lite checks: the manifest must be unexpired and must advance the
    /// channel sequence (rollback protection).
    pub fn check_freshness(
        &self,
        now_utc_ms: u64,
        last_sequence: Option<u64>,
    ) -> Result<(), String> {
        if let Some(exp) = self.expires_at_utc
            && now_utc_ms > exp
        {
            return Err(format!(
                "release manifest expired at {exp} (now {now_utc_ms})"
            ));
        }
        if let (Some(seq), Some(last)) = (self.sequence, last_sequence)
            && seq <= last
        {
            return Err(format!(
                "release sequence {seq} does not advance past {last} (rollback rejected)"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CryptoProfile {
    pub profile: String,
    pub digest_alg: String,
}

impl CryptoProfile {
    pub fn hybrid() -> Self {
        Self {
            profile: "hybrid-ed25519-ml-dsa-65".into(),
            digest_alg: "sha256".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseTarget {
    pub name: String,
    pub os: String,
    pub arch: String,
    pub size: u64,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseFile {
    pub name: String,
    pub digest_sha256: String,
}

/// Detached signature bundle over a single file (manifest, channel pointer, SHA256SUMS).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureBundle {
    pub schema: String,
    /// `sha256:<hexdigest>` of the signed file bytes as-is (no reserialization).
    pub signed: String,
    pub keyset_id: String,
    pub signatures: Vec<SignatureEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureEntry {
    pub alg: String,
    #[serde(rename = "keyId")]
    pub key_id: String,
    /// base64 signature bytes
    pub sig: String,
}

impl ReleaseManifest {
    pub fn target(&self, os: &str, arch: &str) -> Option<&ReleaseTarget> {
        self.artifacts.iter().find(|a| a.os == os && a.arch == arch)
    }

    pub fn artifact_by_name(&self, name: &str) -> Option<&ReleaseTarget> {
        self.artifacts.iter().find(|a| a.name == name)
    }
}

/// Parse a manifest from raw file bytes (verification path — no pretty re-encode).
pub fn parse_manifest(bytes: &[u8]) -> Result<ReleaseManifest, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("manifest parse: {e}"))
}

pub fn parse_sig_bundle(bytes: &[u8]) -> Result<SignatureBundle, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("sig-bundle parse: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freshness_rejects_expired_and_rollback() {
        let mut m = ReleaseManifest {
            schema: "1.0".into(),
            product: "amiterra-cli".into(),
            version: "v0.2.0".into(),
            channel: "stable".into(),
            released_at: "2026-12-03T00:00:00Z".into(),
            crypto: CryptoProfile::hybrid(),
            min_cli_config_schema: None,
            artifacts: vec![],
            files: vec![],
            prev_version: None,
            yanked: false,
            expires_at_utc: Some(1_000),
            sequence: Some(5),
        };
        // Expired.
        assert!(m.check_freshness(2_000, None).is_err());
        // Fresh + advancing.
        assert!(m.check_freshness(500, Some(4)).is_ok());
        // Rollback: sequence must strictly advance.
        assert!(m.check_freshness(500, Some(5)).is_err());
        assert!(m.check_freshness(500, Some(6)).is_err());
        // Legacy manifests (no expiry/sequence) keep verifying.
        m.expires_at_utc = None;
        m.sequence = None;
        assert!(m.check_freshness(u64::MAX, Some(u64::MAX)).is_ok());
    }

    #[test]
    fn manifest_roundtrip() {
        let m = ReleaseManifest {
            schema: MANIFEST_SCHEMA.into(),
            product: "amiterra-cli".into(),
            version: "v0.1.0".into(),
            channel: "stable".into(),
            released_at: "2026-12-03T00:00:00Z".into(),
            crypto: CryptoProfile::hybrid(),
            min_cli_config_schema: Some("0.1.0".into()),
            artifacts: vec![ReleaseTarget {
                name: "amiterra-cli-linux-x86_64".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                size: 10,
                digest_sha256: "ab".into(),
            }],
            files: vec![],
            prev_version: None,
            yanked: false,
            expires_at_utc: None,
            sequence: None,
        };
        let s = serde_json::to_string(&m).unwrap();
        let back = parse_manifest(s.as_bytes()).unwrap();
        assert_eq!(m, back);
        assert!(back.target("linux", "x86_64").is_some());
        assert!(back.target("linux", "aarch64").is_none());
    }
}
