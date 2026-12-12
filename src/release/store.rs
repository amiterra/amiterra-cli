//! Known-good update store (Design Doc 0036 — rollback).
//!
//! Layout (system install):
//!   /var/lib/amiterra/state/update-store.json
//!   /var/lib/amiterra/state/bin/<version>/<target>
//! User install:
//!   $AMITERRA_HOME/state/…

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const STORE_SCHEMA: &str = "amiterra.update.store/v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStore {
    /// Highest release sequence accepted on this host (TUF-lite rollback
    /// protection, TD 0012 item 1).
    #[serde(default)]
    pub last_sequence: Option<u64>,
    pub schema: String,
    pub current: Option<Installed>,
    pub known_good: Option<Installed>,
    #[serde(default)]
    pub history: Vec<StoreEvent>,
    #[serde(default)]
    pub keyset_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Installed {
    pub version: String,
    pub digest_sha256: String,
    pub installed_at: String,
    #[serde(default)]
    pub promoted_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreEvent {
    pub version: String,
    pub event: String,
    pub at: String,
}

impl Default for UpdateStore {
    fn default() -> Self {
        Self {
            schema: STORE_SCHEMA.into(),
            current: None,
            known_good: None,
            history: vec![],
            keyset_fingerprint: None,
            last_sequence: None,
        }
    }
}

impl UpdateStore {
    /// Record an accepted release sequence (monotonic maximum, TUF-lite).
    pub fn record_sequence(&mut self, seq: u64) {
        self.last_sequence = Some(self.last_sequence.map_or(seq, |p| p.max(seq)));
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(path)?;
        let s: UpdateStore = serde_json::from_slice(&bytes)?;
        if s.schema != STORE_SCHEMA {
            anyhow::bail!("update store schema {} not supported", s.schema);
        }
        Ok(s)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        std::fs::write(&tmp, &bytes)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn commit(
        &mut self,
        version: &str,
        digest_sha256: &str,
        now: &str,
    ) {
        let previous = self.current.clone();
        self.current = Some(Installed {
            version: version.to_string(),
            digest_sha256: digest_sha256.to_string(),
            installed_at: now.to_string(),
            promoted_at: None,
        });
        // Promotion to known-good happens after health-check (update.rs).
        if previous.is_none() && self.known_good.is_none() {
            // First install: nothing to promote yet.
        }
        self.history.push(StoreEvent {
            version: version.to_string(),
            event: "commit".into(),
            at: now.to_string(),
        });
    }

    pub fn promote_known_good(&mut self, now: &str) {
        if let Some(mut c) = self.current.clone() {
            c.promoted_at = Some(now.to_string());
            self.known_good = Some(c);
            if let Some(v) = self.current.as_ref().map(|c| c.version.clone()) {
                self.history.push(StoreEvent {
                    version: v,
                    event: "promote-known-good".into(),
                    at: now.to_string(),
                });
            }
        }
    }

    pub fn record(&mut self, version: &str, event: &str, now: &str) {
        self.history.push(StoreEvent {
            version: version.to_string(),
            event: event.to_string(),
            at: now.to_string(),
        });
        if self.history.len() > 50 {
            let n = self.history.len() - 50;
            self.history.drain(0..n);
        }
    }
}

/// Where binaries and the store live for this process.
#[derive(Debug, Clone)]
pub struct UpdatePaths {
    pub state_dir: PathBuf,
    pub store_path: PathBuf,
    pub bin_dir: PathBuf,
    pub target_bin: PathBuf,
}

impl UpdatePaths {
    /// Resolve paths for root vs user install. `install_dir` is where the
    /// live `amiterra` binary sits (e.g. `/usr/local/bin` or `~/.amiterra/bin`).
    pub fn resolve(install_dir: &Path, home: Option<&Path>) -> Self {
        let state_dir = if is_system_dir(install_dir) {
            PathBuf::from("/var/lib/amiterra/state")
        } else {
            let h = home
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())));
            h.join(".amiterra").join("state")
        };
        Self {
            store_path: state_dir.join("update-store.json"),
            bin_dir: state_dir.join("bin"),
            target_bin: install_dir.join("amiterra"),
            state_dir,
        }
    }
}

fn is_system_dir(p: &Path) -> bool {
    p.starts_with("/usr") || p.starts_with("/opt") || p == Path::new("/bin")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn commit_promote_roundtrip() {
        let d = tempdir().unwrap();
        let p = d.path().join("update-store.json");
        let mut s = UpdateStore::default();
        s.commit("v0.1.0", "aa", "2026-12-03T00:00:00Z");
        s.promote_known_good("2026-12-03T00:00:01Z");
        s.commit("v0.2.0", "bb", "2026-12-03T01:00:00Z");
        s.save(&p).unwrap();
        let back = UpdateStore::load(&p).unwrap();
        assert_eq!(back.current.as_ref().unwrap().version, "v0.2.0");
        assert_eq!(back.known_good.as_ref().unwrap().version, "v0.1.0");
    }

    #[test]
    fn missing_store_is_default() {
        let d = tempdir().unwrap();
        let s = UpdateStore::load(&d.path().join("nope.json")).unwrap();
        assert!(s.current.is_none());
    }

    #[test]
    fn system_paths() {
        let p = UpdatePaths::resolve(Path::new("/usr/local/bin"), None);
        assert!(p.store_path.starts_with("/var/lib/amiterra/state"));
    }
}
