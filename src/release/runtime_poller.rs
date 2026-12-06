//! Declarative RuntimeRelease polling for `amiterra daemon` (V6).
//!
//! The daemon does not invent policy: it reads a local YAML file and either
//! notifies (default) or runs the same verified update state machine as
//! `ami update`. GitOps never writes this file (single update-path, ADR 0015).

use crate::release::keyset::VendorKeyset;
use crate::release::runtime_release::{default_path, RuntimeRelease};
use crate::release::store::UpdatePaths;
use crate::release::update::{install_from_dir_only, plan_from_manifest};
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

/// How often the daemon reconciles declared vs installed release.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
pub struct PollerConfig {
    pub interval: Duration,
    pub system: bool,
    pub channel_base: String,
}

impl Default for PollerConfig {
    fn default() -> Self {
        Self {
            interval: DEFAULT_POLL_INTERVAL,
            system: true,
            channel_base: crate::release::update::DEFAULT_BASE_URL.to_string(),
        }
    }
}

/// One reconciliation tick. Safe to call from tests with an explicit config path.
pub fn reconcile_once(
    cfg_path: &Path,
    paths: &UpdatePaths,
    keyset: &VendorKeyset,
    channel_base: &str,
) -> Result<PollOutcome> {
    let Some(spec) = RuntimeRelease::load(cfg_path).map_err(anyhow::Error::msg)? else {
        return Ok(PollOutcome::NoConfig);
    };
    let current = crate::release::cli::live_binary_version().or_else(|| current_version(paths));
    let Some(target) = spec.spec.target_version.clone() else {
        return Ok(PollOutcome::NoTarget);
    };
    if Some(&target) == current.as_ref() {
        return Ok(PollOutcome::InSync { version: target });
    }
    if let Err(reason) = spec.spec.allows(
        current.as_deref().unwrap_or_default(),
        &target,
        spec.spec.pinned_digest_sha256.as_deref().unwrap_or_default(),
    ) {
        return Ok(PollOutcome::Blocked { reason });
    }

    if !spec.spec.auto_upgrade {
        return Ok(PollOutcome::NotifyOnly {
            current: current.unwrap_or_else(|| "(none)".into()),
            target,
        });
    }

    // autoUpgrade: reuse the signed update path (GitHub source for pre-release).
    let source_github = target.contains('-');
    let base = if source_github {
        let repo = std::env::var("AMITERRA_GITHUB_REPO")
            .unwrap_or_else(|_| "amiterra/amiterra-cli".to_string());
        format!("https://github.com/{repo}/releases/download/{target}")
    } else {
        format!("{}/dist/{}", channel_base.trim_end_matches('/'), target)
    };
    let manifest_url = format!("{base}/release-manifest.json");
    let (mbytes, sig, artifact_base) = crate::release::cli::fetch_manifest_pair(&manifest_url)?;
    crate::release::verify::verify_detached(keyset, &mbytes, &sig)
        .map_err(|e| anyhow::anyhow!("manifest verify failed: {e}"))?;
    let manifest = crate::release::manifest::parse_manifest(&mbytes).map_err(anyhow::Error::msg)?;
    if let Some(pin) = spec.spec.pinned_digest_sha256.as_deref()
        && !pin.is_empty()
    {
        if let Some(a) = manifest.target(current_os(), current_arch())
            && a.digest_sha256 != pin
        {
            return Ok(PollOutcome::Blocked {
                reason: format!(
                    "pinnedDigestSha256 mismatch: want {pin}, artifact {}",
                    a.digest_sha256
                ),
            });
        }
    }
    let plan = plan_from_manifest(
        &manifest,
        current_os(),
        current_arch(),
        current.as_deref(),
        &artifact_base,
    )?;
    let Some(plan) = plan else {
        return Ok(PollOutcome::InSync {
            version: manifest.version,
        });
    };
    let tmp = std::env::temp_dir().join(format!("amiterra-rr-{}", plan.version));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    std::fs::write(tmp.join("release-manifest.json"), &mbytes)?;
    std::fs::write(tmp.join("release-manifest.json.sig"), &sig)?;
    let art = crate::release::cli::http_get(&plan.url)?;
    std::fs::write(tmp.join(&plan.target_name), &art)?;
    let report = install_from_dir_only(
        keyset,
        &tmp,
        paths,
        current_os(),
        current_arch(),
        true,
        true,
        &plan.target_name,
    )?;
    Ok(PollOutcome::Upgraded {
        from: report.from_version.unwrap_or_else(|| "(none)".into()),
        to: report.to_version,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    NoConfig,
    NoTarget,
    InSync { version: String },
    NotifyOnly { current: String, target: String },
    Blocked { reason: String },
    Upgraded { from: String, to: String },
}

impl PollOutcome {
    pub fn log(&self) {
        match self {
            PollOutcome::NoConfig => {}
            PollOutcome::NoTarget => info!("RuntimeRelease: no targetVersion set"),
            PollOutcome::InSync { version } => {
                info!("RuntimeRelease: in sync ({version})")
            }
            PollOutcome::NotifyOnly { current, target } => {
                info!("RuntimeRelease: update available {current} -> {target} (autoUpgrade: false; run `ami update`)")
            }
            PollOutcome::Blocked { reason } => {
                warn!("RuntimeRelease: update blocked: {reason}")
            }
            PollOutcome::Upgraded { from, to } => {
                info!("RuntimeRelease: auto-upgraded {from} -> {to}")
            }
        }
    }
}

fn current_version(paths: &UpdatePaths) -> Option<String> {
    crate::release::store::UpdateStore::load(&paths.store_path)
        .ok()
        .and_then(|s| s.current.map(|c| c.version))
}

fn current_os() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "unknown"
    }
}

fn current_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "unknown"
    }
}

/// Background loop for `amiterra daemon`.
pub async fn run_loop(poller: PollerConfig, paths: UpdatePaths, keyset: VendorKeyset) {
    let cfg_path = default_path(poller.system);
    let mut tick = tokio::time::interval(poller.interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    info!(
        "RuntimeRelease poller started (interval {:?}, config {})",
        poller.interval,
        cfg_path.display()
    );
    loop {
        tick.tick().await;
        match reconcile_once(&cfg_path, &paths, &keyset, &poller.channel_base) {
            Ok(outcome) => outcome.log(),
            Err(e) => warn!("RuntimeRelease reconcile error: {e:#}"),
        }
    }
}

/// Convenience wrapper used by daemon startup.
pub fn paths_for_daemon() -> UpdatePaths {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("amiterra"));
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
    UpdatePaths::resolve(&dir, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::keyset::{KeyStatus, VendorKey, KEYSET_SCHEMA};
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn test_keyset() -> VendorKeyset {
        let mut th = BTreeMap::new();
        th.insert("ed25519".to_string(), 1u32);
        VendorKeyset {
            schema: KEYSET_SCHEMA.into(),
            keyset_id: "rr-test".into(),
            threshold_policy: th,
            keys: vec![VendorKey {
                key_id: "ed25519:t".into(),
                alg: "ed25519".into(),
                pubkey: String::new(),
                status: KeyStatus::Active,
                not_before: None,
                not_after: None,
            }],
        }
    }

    #[test]
    fn missing_config_is_no_config() {
        let d = tempdir().unwrap();
        let paths = UpdatePaths::resolve(d.path(), Some(d.path()));
        let out = reconcile_once(
            &d.path().join("missing.yaml"),
            &paths,
            &test_keyset(),
            "https://example.invalid",
        )
        .unwrap();
        assert_eq!(out, PollOutcome::NoConfig);
    }

    #[test]
    fn auto_upgrade_false_only_notifies() {
        let d = tempdir().unwrap();
        let cfg = d.path().join("runtime-release.yaml");
        std::fs::write(
            &cfg,
            r#"
apiVersion: core.amiterra.io/v1alpha1
kind: RuntimeRelease
metadata:
  name: t
spec:
  targetVersion: "v9.9.9"
  channel: stable
  autoUpgrade: false
"#,
        )
        .unwrap();
        let paths = UpdatePaths::resolve(&d.path().join("bin"), Some(d.path()));
        std::fs::create_dir_all(paths.state_dir.clone()).unwrap();
        let out = reconcile_once(&cfg, &paths, &test_keyset(), "https://example.invalid").unwrap();
        match out {
            PollOutcome::NotifyOnly { target, .. } => assert_eq!(target, "v9.9.9"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn downgrade_is_blocked_without_network() {
        let d = tempdir().unwrap();
        let cfg = d.path().join("runtime-release.yaml");
        std::fs::write(
            &cfg,
            r#"
apiVersion: core.amiterra.io/v1alpha1
kind: RuntimeRelease
metadata:
  name: t
spec:
  targetVersion: "v0.0.1"
  autoUpgrade: true
  allowDowngrade: false
"#,
        )
        .unwrap();
        let paths = UpdatePaths::resolve(&d.path().join("bin"), Some(d.path()));
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let mut store = crate::release::store::UpdateStore::default();
        store.commit("v9.9.9", "aa", "t");
        store.save(&paths.store_path).unwrap();
        let out = reconcile_once(&cfg, &paths, &test_keyset(), "https://example.invalid").unwrap();
        assert!(matches!(out, PollOutcome::Blocked { .. }), "{out:?}");
    }
}
