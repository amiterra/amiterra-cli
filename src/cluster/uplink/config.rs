//! Uplink configuration on disk (Design 0039 §4.2 step 7): the opt-in switch
//! plus the agent's platform credentials. The private key never leaves the
//! node; everything lives in a 0700 directory, key and config are 0600.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{UplinkConfig, UplinkKeys};

/// System-wide uplink config. Its presence is the opt-in switch.
pub const UPLINK_CONFIG_ETC: &str = "/etc/amiterra/uplink.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UplinkFile {
    pub tenant_id: String,
    pub agent_id: String,
    pub endpoints: Vec<String>,
    pub pinset: Vec<String>,
    pub cert_path: String,
    pub key_path: String,
    pub ca_path: String,
    #[serde(default = "default_interval")]
    pub metrics_interval_secs: u64,
    /// Enrollment API base URL — where renew / reactivate / heartbeat go.
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub cluster_id: String,
    /// When the current certificate was issued, node clock (ms). With
    /// `not_after_ms` it yields the renewal point.
    #[serde(default)]
    pub issued_at_ms: u64,
    /// `not_after` of the current certificate, platform clock (ms).
    #[serde(default)]
    pub not_after_ms: u64,
}

fn default_interval() -> u64 {
    60
}

impl UplinkFile {
    pub fn to_config(&self) -> UplinkConfig {
        UplinkConfig {
            keys: UplinkKeys::new(self.tenant_id.clone(), self.agent_id.clone()),
            endpoints: self.endpoints.clone(),
            pinset: self.pinset.clone(),
            cert_path: self.cert_path.clone(),
            key_path: self.key_path.clone(),
            ca_path: self.ca_path.clone(),
        }
    }

    /// Renewal point of the current certificate (Design 0039 §4.3).
    pub fn renew_at_ms(&self) -> u64 {
        renew_at_ms(self.issued_at_ms, self.not_after_ms)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = path.parent().context("uplink config path has no parent")?;
        restrict_dir(dir)?;
        write_atomic(path, &serde_json::to_vec_pretty(self)?, 0o600)
    }
}

/// Two thirds of the certificate lifetime, measured from issuance.
pub fn renew_at_ms(issued_at_ms: u64, not_after_ms: u64) -> u64 {
    if not_after_ms <= issued_at_ms {
        return not_after_ms;
    }
    issued_at_ms + (not_after_ms - issued_at_ms) / 3 * 2
}

/// Where the daemon looks for the config: system first, then the user's.
pub fn config_path() -> Option<PathBuf> {
    let etc = PathBuf::from(UPLINK_CONFIG_ETC);
    if etc.exists() {
        return Some(etc);
    }
    let home = std::env::var("HOME").ok()?;
    let user = PathBuf::from(home).join(".amiterra/uplink.json");
    user.exists().then_some(user)
}

/// Load the uplink config (opt-in): `None` when absent or unreadable.
pub fn load() -> Option<(PathBuf, UplinkFile)> {
    let path = config_path()?;
    let raw = std::fs::read_to_string(&path).ok()?;
    match serde_json::from_str::<UplinkFile>(&raw) {
        Ok(file) => Some((path, file)),
        Err(e) => {
            tracing::error!("uplink config {}: {e}", path.display());
            None
        }
    }
}

/// Where `ami console connect` writes: the system location for a system
/// install (root daemon) or when a system config already exists, the user's
/// home otherwise.
pub fn write_base_dir() -> PathBuf {
    if crate::cluster::cli::is_system_install() || Path::new(UPLINK_CONFIG_ETC).exists() {
        return PathBuf::from("/etc/amiterra");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())).join(".amiterra")
}

/// Write the agent credentials into `dir` and return their paths. `key_pem`
/// is `None` on renewal: the key on disk stays untouched.
pub fn install_credentials(
    dir: &Path,
    cert_pem: &str,
    key_pem: Option<&str>,
    ca_pem: &str,
) -> Result<(PathBuf, PathBuf, PathBuf)> {
    restrict_dir(dir)?;
    let cert = dir.join("agent.crt");
    let key = dir.join("agent.key");
    let ca = dir.join("ca.crt");
    write_atomic(&cert, cert_pem.as_bytes(), 0o600)?;
    if let Some(k) = key_pem {
        write_atomic(&key, k.as_bytes(), 0o600)?;
    }
    write_atomic(&ca, ca_pem.as_bytes(), 0o600)?;
    Ok((cert, key, ca))
}

pub(crate) fn restrict_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restrict {}", dir.display()))?;
    }
    Ok(())
}

/// Write via a temporary file so a reader never sees a half-written
/// certificate or key; the file is private from creation.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new();
    f.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        f.mode(mode);
    }
    let _ = mode;
    let mut f = f
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> UplinkFile {
        UplinkFile {
            tenant_id: "acme".into(),
            agent_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            endpoints: vec!["tls/pool-1.channel.amiterra.io:17447".into()],
            pinset: vec!["ab".repeat(32)],
            cert_path: "/etc/amiterra/uplink/agent.crt".into(),
            key_path: "/etc/amiterra/uplink/agent.key".into(),
            ca_path: "/etc/amiterra/uplink/ca.crt".into(),
            metrics_interval_secs: 60,
            api_url: "https://channel.amiterra.io:8443".into(),
            cluster_id: "ami-1234".into(),
            issued_at_ms: 1_000,
            not_after_ms: 31_000,
        }
    }

    #[test]
    fn renewal_is_at_two_thirds_of_the_lifetime() {
        let day = 24 * 3600 * 1000;
        assert_eq!(renew_at_ms(0, 30 * day), 20 * day);
        assert_eq!(renew_at_ms(100, 31_000), 100 + 30_900 / 3 * 2);
        // A certificate that is already past its expiry renews immediately.
        assert_eq!(renew_at_ms(5_000, 4_000), 4_000);
        assert_eq!(renew_at_ms(0, 0), 0);
        // No overflow on absurd inputs.
        assert_eq!(renew_at_ms(0, u64::MAX), u64::MAX / 3 * 2);
    }

    #[test]
    fn config_roundtrips_and_stays_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("amiterra/uplink.json");
        sample().save(&path).unwrap();
        let back: UplinkFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back.agent_id, sample().agent_id);
        assert_eq!(back.api_url, sample().api_url);
        assert_eq!(
            back.to_config().keys.metrics(),
            "platform/acme/01ARZ3NDEKTSV4RRFFQ69G5FAV/metrics/**"
        );
        assert!(back.to_config().enabled());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
    }

    #[test]
    fn credentials_install_is_atomic_and_keeps_the_key_on_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, ca) =
            install_credentials(dir.path(), "cert-v1", Some("key"), "ca").unwrap();
        install_credentials(dir.path(), "cert-v2", None, "ca").unwrap();
        assert_eq!(std::fs::read_to_string(&cert).unwrap(), "cert-v2");
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "key");
        assert_eq!(std::fs::read_to_string(&ca).unwrap(), "ca");
        assert!(!dir.path().join("agent.tmp").exists(), "no temp leftovers");
    }

    #[test]
    fn config_without_lifecycle_fields_still_loads() {
        let old = r#"{
            "tenant_id": "acme", "agent_id": "a-1",
            "endpoints": ["tls/pool-1.channel.amiterra.io:17447"],
            "pinset": ["ab"],
            "cert_path": "/c", "key_path": "/k", "ca_path": "/ca"
        }"#;
        let f: UplinkFile = serde_json::from_str(old).unwrap();
        assert_eq!(f.metrics_interval_secs, 60);
        assert!(f.api_url.is_empty());
        assert_eq!(f.renew_at_ms(), 0);
    }
}
