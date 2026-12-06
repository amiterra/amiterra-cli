//! Declarative `RuntimeRelease` config (Design 0015 / Doc 0036).
//!
//! Default `autoUpgrade: false` — the daemon only reports availability.
//! `pinnedDigestSha256` overrides the channel pointer when set.

use serde::{Deserialize, Serialize};
use std::path::Path;

pub const KIND: &str = "RuntimeRelease";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeRelease {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub metadata: Meta,
    pub spec: Spec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Meta {
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Spec {
    #[serde(rename = "targetVersion")]
    pub target_version: Option<String>,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(rename = "autoUpgrade", default)]
    pub auto_upgrade: bool,
    #[serde(rename = "pinnedDigestSha256", default)]
    pub pinned_digest_sha256: Option<String>,
    #[serde(rename = "allowDowngrade", default)]
    pub allow_downgrade: bool,
}

fn default_channel() -> String {
    "stable".into()
}

impl Spec {
    /// Whether the daemon may install `candidate` given pins and downgrade policy.
    pub fn allows(&self, current: &str, candidate: &str, candidate_digest: &str) -> Result<(), String> {
        if let Some(pin) = &self.pinned_digest_sha256
            && !pin.is_empty()
            && pin != candidate_digest
        {
            return Err(format!(
                "pinnedDigestSha256 mismatch: config {pin} != candidate {candidate_digest}"
            ));
        }
        if is_older(candidate, current) && !self.allow_downgrade {
            return Err(format!(
                "downgrade {current} → {candidate} requires allowDowngrade: true"
            ));
        }
        Ok(())
    }
}

impl RuntimeRelease {
    pub fn from_yaml(text: &str) -> Result<Self, String> {
        let r: RuntimeRelease =
            serde_yaml::from_str(text).map_err(|e| format!("RuntimeRelease parse: {e}"))?;
        if r.kind != KIND {
            return Err(format!("unexpected kind {}", r.kind));
        }
        Ok(r)
    }

    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let t = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        Self::from_yaml(&t).map(Some)
    }
}

/// Compare v-prefixed versions with semver pre-release ordering:
/// `v0.1.3` (release) > `v0.1.3-rc.2` (pre-release) > `v0.1.2`.
fn is_older(a: &str, b: &str) -> bool {
    let split = |s: &str| -> (Vec<u64>, String) {
        let s = s.trim_start_matches('v');
        let (nums, pre) = match s.split_once('-') {
            Some((n, p)) => (n, p.to_string()),
            None => (s, String::new()),
        };
        let core = nums
            .split('.')
            .filter_map(|p| p.parse::<u64>().ok())
            .collect::<Vec<u64>>();
        (core, pre)
    };
    let (ac, ap) = split(a);
    let (bc, bp) = split(b);
    if ac != bc {
        return ac < bc;
    }
    // Same core: empty pre-release (stable) is GREATER than any pre-release.
    match (ap.is_empty(), bp.is_empty()) {
        (true, false) => false,
        (false, true) => true,
        _ => ap < bp,
    }
}

/// Default config path for this process install mode.
pub fn default_path(system: bool) -> std::path::PathBuf {
    if system {
        std::path::PathBuf::from("/etc/amiterra/runtime-release.yaml")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        std::path::PathBuf::from(home)
            .join(".amiterra")
            .join("runtime-release.yaml")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
apiVersion: core.amiterra.io/v1alpha1
kind: RuntimeRelease
metadata:
  name: amiterra-host-daemon
spec:
  targetVersion: "v0.2.0"
  channel: "stable"
  autoUpgrade: false
  pinnedDigestSha256: "abc"
"#;

    #[test]
    fn parse_and_pin() {
        let r = RuntimeRelease::from_yaml(YAML).unwrap();
        assert!(!r.spec.auto_upgrade);
        assert!(r.spec.allows("v0.1.0", "v0.2.0", "abc").is_ok());
        assert!(r.spec.allows("v0.1.0", "v0.2.0", "zzz").is_err());
    }

    #[test]
    fn release_newer_than_rc() {
        assert!(!is_older("v0.1.3", "v0.1.3-rc.2"));
        assert!(is_older("v0.1.3-rc.2", "v0.1.3"));
        assert!(is_older("v0.1.2", "v0.1.3"));
        assert!(!is_older("v0.1.3", "v0.1.2"));
    }

    #[test]
    fn downgrade_denied_by_default() {
        let r = RuntimeRelease::from_yaml(YAML).unwrap();
        assert!(r.spec.allows("v0.2.0", "v0.1.0", "abc").is_err());
    }
}
