//! `ami update` state machine (Design Doc 0036).
//!
//! IDLE → CHECK → DOWNLOAD → VERIFY → STAGE → RENAME → RESTART → HEALTH → COMMIT
//! Fail-closed: nothing before RENAME touches the installed binary.

use crate::release::keyset::VendorKeyset;
use crate::release::manifest::{ReleaseManifest, SignatureBundle, MANIFEST_SCHEMA};
use crate::release::store::{UpdatePaths, UpdateStore};
use crate::release::verify::{sha256_hex, verify_release_dir, verify_release_dir_filtered};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_BASE_URL: &str = "https://get.amiterra.io";
pub const CHANNEL: &str = "stable";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePlan {
    pub version: String,
    pub channel: String,
    pub target_name: String,
    pub digest_sha256: String,
    pub url: String,
    pub notes_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateReport {
    pub from_version: Option<String>,
    pub to_version: String,
    pub digest_sha256: String,
    pub events: Vec<String>,
    pub timed: bool,
}

impl UpdateReport {
    fn ev(&mut self, s: impl Into<String>) {
        self.events.push(s.into());
    }
}

/// Decide what to install. `None` = already current (exit 2).
pub fn plan_from_manifest(
    manifest: &ReleaseManifest,
    os: &str,
    arch: &str,
    current: Option<&str>,
    artifact_base_url: &str,
) -> Result<Option<UpdatePlan>> {
    let target = manifest
        .target(os, arch)
        .with_context(|| format!("no artifact for {os}/{arch} in manifest"))?;
    if let Some(cur) = current
        && cur == manifest.version
    {
        return Ok(None);
    }
    Ok(Some(UpdatePlan {
        version: manifest.version.clone(),
        channel: manifest.channel.clone(),
        target_name: target.name.clone(),
        digest_sha256: target.digest_sha256.clone(),
        url: format!("{}/{}", artifact_base_url.trim_end_matches('/'), target.name),
        notes_url: None,
    }))
}

/// Local bundle install / `--from <dir>` and CI self-check.
pub fn install_from_dir(
    keyset: &VendorKeyset,
    release_dir: &Path,
    paths: &UpdatePaths,
    os: &str,
    arch: &str,
    yes: bool,
    restart: bool,
) -> Result<UpdateReport> {
    install_from_dir_inner(keyset, release_dir, paths, os, arch, yes, restart, None)
}

/// `only_artifact`: verify just this target name (downloaded single-binary updates).
pub fn install_from_dir_only(
    keyset: &VendorKeyset,
    release_dir: &Path,
    paths: &UpdatePaths,
    os: &str,
    arch: &str,
    yes: bool,
    restart: bool,
    only_artifact: &str,
) -> Result<UpdateReport> {
    install_from_dir_inner(
        keyset,
        release_dir,
        paths,
        os,
        arch,
        yes,
        restart,
        Some(only_artifact.to_string()),
    )
}

/// Accept a release bundle as a directory or a tarball (`.tar`, `.tar.gz`,
/// `.tgz`) — the air-gapped / DR path (TD 0012 item 6). Tarballs are extracted
/// to a temporary directory whose lifetime is the caller's install call.
pub fn materialize_bundle(from: &Path) -> Result<std::path::PathBuf> {
    if from.is_dir() {
        return Ok(from.to_path_buf());
    }
    if !from.is_file() {
        bail!("bundle not found: {}", from.display());
    }
    let tmp = tempfile::tempdir().context("create bundle extract dir")?;
    let out = tmp.path().to_path_buf();
    let status = std::process::Command::new("tar")
        .arg("-xf")
        .arg(from)
        .arg("-C")
        .arg(&out)
        .status()
        .context("run tar (air-gapped bundle extraction)")?;
    if !status.success() {
        bail!("tar failed to extract {}", from.display());
    }
    // The extracted tree must itself be a verified release directory.
    std::mem::forget(tmp); // keep the directory until process exit (install reads it)
    Ok(out)
}

/// TUF-lite freshness gate for every install path (TD 0012 item 1): the manifest
/// must be unexpired and must advance the stored sequence.
fn check_install_freshness(
    manifest: &crate::release::manifest::ReleaseManifest,
    store: &UpdateStore,
) -> Result<()> {
    manifest
        .check_freshness(now_utc_ms(), store.last_sequence)
        .map_err(|e| anyhow::anyhow!(e))
}

fn install_from_dir_inner(
    keyset: &VendorKeyset,
    release_dir: &Path,
    paths: &UpdatePaths,
    os: &str,
    arch: &str,
    yes: bool,
    restart: bool,
    only_artifact: Option<String>,
) -> Result<UpdateReport> {
    let mut report = UpdateReport::default();
    let manifest = match only_artifact.as_deref() {
        Some(name) => verify_release_dir_filtered(keyset, release_dir, Some(&[name.to_string()]))
            .map_err(|e| anyhow::anyhow!("{e}"))
            .context("release verification failed (fail-closed: binary not replaced)")?,
        None => verify_release_dir(keyset, release_dir)
            .map_err(|e| anyhow::anyhow!("{e}"))
            .context("release verification failed (fail-closed: binary not replaced)")?,
    };
    report.ev(format!("verified release {}", manifest.version));
    if manifest.yanked && !yes {
        bail!("release {} is yanked; pass --allow-yanked/--yes to override", manifest.version);
    }
    let target = manifest
        .target(os, arch)
        .with_context(|| format!("no artifact for {os}/{arch}"))?;
    let src = release_dir.join(&target.name);
    let bytes = std::fs::read(&src)?;
    let digest = sha256_hex(&bytes);
    if digest != target.digest_sha256 {
        bail!(
            "artifact digest mismatch for {}: manifest {} != file {}",
            target.name,
            target.digest_sha256,
            digest
        );
    }
    report.digest_sha256 = digest.clone();
    report.to_version = manifest.version.clone();

    let mut store = UpdateStore::load(&paths.store_path)?;
    report.from_version = store.current.as_ref().map(|c| c.version.clone());

    // STAGE: same filesystem as target binary
    std::fs::create_dir_all(&paths.state_dir)?;
    std::fs::create_dir_all(paths.bin_dir.join(&manifest.version))?;
    let staged_copy = paths
        .bin_dir
        .join(&manifest.version)
        .join(&target.name);
    std::fs::copy(&src, &staged_copy)?;
    report.ev(format!("staged {}", staged_copy.display()));

    let tmp = paths.target_bin.with_extension("update.tmp");
    std::fs::copy(&staged_copy, &tmp)?;
    set_executable(&tmp)?;

    // RENAME: atomic replace (no ETXTBSY — we never write in place)
    let from_version = report.from_version.clone();
    atomic_install(&tmp, &paths.target_bin, &manifest.version, &digest, &mut report)?;

    if restart {
        report.ev("try-restart");
        try_restart_daemon(&mut report);
    }

    // HEALTH: binary runs and reports the expected version
    match health_check(&paths.target_bin, &manifest.version) {
        Ok(()) => {
            report.ev("health ok");
            // V2 semantics: known-good = the healthy version we just left
            // (rollback target = undo this update). First install promotes itself.
            let previous = store.current.clone();
            check_install_freshness(&manifest, &store)?;
            // TUF-lite: keep the accepted sequence (rollback protection) and
            // append to the transparency log (TD 0012 items 1/3).
            if let Some(seq) = manifest.sequence {
                store.record_sequence(seq);
            }
            let _ = crate::release::transparency::record_release(
                &paths.state_dir.join("transparency.log"),
                &manifest.version,
                manifest.sequence,
                &digest,
            );
            store.commit(&manifest.version, &digest, &now_rfc3339());
            match previous {
                Some(prev) => {
                    store.known_good = Some(prev);
                    store.record(
                        &manifest.version,
                        "commit-known-good-kept",
                        &now_rfc3339(),
                    );
                }
                None => {
                    store.promote_known_good(&now_rfc3339());
                }
            }
            store.save(&paths.store_path)?;
            report.ev("committed");
        }
        Err(e) => {
            report.ev(format!("health FAILED: {e:#}"));
            auto_rollback(
                &mut store,
                paths,
                from_version.as_deref(),
                &mut report,
            )?;
        }
    }
    Ok(report)
}

fn atomic_install(
    tmp: &Path,
    target: &Path,
    version: &str,
    digest: &str,
    report: &mut UpdateReport,
) -> Result<()> {
    // fsync file then rename — power-loss safe on POSIX
    if let Ok(f) = std::fs::File::open(tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(tmp, target).with_context(|| {
        format!(
            "atomic rename {} → {} (version {version} digest {digest})",
            tmp.display(),
            target.display()
        )
    })?;
    set_executable(target)?;
    if let Some(dir) = target.parent()
        && let Ok(d) = std::fs::File::open(dir)
    {
        let _ = d.sync_all();
    }
    report.ev(format!("renamed to {}", target.display()));
    Ok(())
}

fn auto_rollback(
    store: &mut UpdateStore,
    paths: &UpdatePaths,
    _failed_version: Option<&str>,
    report: &mut UpdateReport,
) -> Result<()> {
    let Some(kg) = store.known_good.clone() else {
        store.record("?", "failed-no-known-good", &now_rfc3339());
        let _ = store.save(&paths.store_path);
        bail!(
            "update failed health-check and no known-good is recorded — \
             reinstall manually: curl -fsSL https://get.amiterra.io | sudo bash \
             (or `ami update --from <dir>`); system left without committed update"
        );
    };
    let slot = find_slot(paths, &kg.version);
    let Some(slot_bin) = slot else {
        store.record(&kg.version, "rollback-slot-missing", &now_rfc3339());
        let _ = store.save(&paths.store_path);
        bail!(
            "known-good {} binary not found in {} — manual reinstall required",
            kg.version,
            paths.bin_dir.display()
        );
    };
    let tmp = paths.target_bin.with_extension("rollback.tmp");
    std::fs::copy(&slot_bin, &tmp)?;
    atomic_install(
        &tmp,
        &paths.target_bin,
        &kg.version,
        &kg.digest_sha256,
        report,
    )?;
    try_restart_daemon(report);
    store.record(&kg.version, "auto-rollback", &now_rfc3339());
    store.save(&paths.store_path)?;
    report.ev(format!("auto-rollback to known-good {}", kg.version));
    bail!(
        "update failed health-check — rolled back to known-good {}",
        kg.version
    );
}

fn find_slot(paths: &UpdatePaths, version: &str) -> Option<PathBuf> {
    let dir = paths.bin_dir.join(version);
    let mut names: Vec<PathBuf> = vec![];
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                names.push(p);
            }
        }
    }
    names.into_iter().next()
}

/// Rollback to known-good (`ami update --rollback`) — undo the last update.
pub fn rollback_to_known_good(paths: &UpdatePaths, restart: bool) -> Result<UpdateReport> {
    let mut store = UpdateStore::load(&paths.store_path)?;
    let mut report = UpdateReport::default();
    let kg = store
        .known_good
        .clone()
        .context("no known-good recorded — cannot rollback")?;
    let current = store.current.as_ref().map(|c| c.version.clone());
    if current.as_deref() == Some(kg.version.as_str()) {
        bail!(
            "already at known-good {} — nothing to rollback",
            kg.version
        );
    }
    report.from_version = current;
    report.to_version = kg.version.clone();
    report.digest_sha256 = kg.digest_sha256.clone();
    let slot = find_slot(paths, &kg.version).context("known-good binary missing from store")?;
    let tmp = paths.target_bin.with_extension("rollback.tmp");
    std::fs::copy(&slot, &tmp)?;
    atomic_install(
        &tmp,
        &paths.target_bin,
        &kg.version,
        &kg.digest_sha256,
        &mut report,
    )?;
    if restart {
        try_restart_daemon(&mut report);
    }
    // After rollback the roles swap: current := kg, known-good stays kg
    // (further rollback is a no-op until another update runs).
    store.commit(&kg.version, &kg.digest_sha256, &now_rfc3339());
    store.record(&kg.version, "manual-rollback", &now_rfc3339());
    store.save(&paths.store_path)?;
    report.ev("rollback committed");
    Ok(report)
}

fn health_check(bin: &Path, expected_version: &str) -> Result<()> {
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .context("run binary --version")?;
    if !out.status.success() {
        bail!("--version exited {}", out.status);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if !text.contains(expected_version.trim_start_matches('v'))
        && !text.contains(expected_version)
    {
        bail!(
            "version mismatch: expected {expected_version}, got {}",
            text.trim()
        );
    }
    Ok(())
}

fn try_restart_daemon(report: &mut UpdateReport) {
    let out = std::process::Command::new("systemctl")
        .args(["try-restart", "amiterra.service"])
        .output();
    match out {
        Ok(o) if o.status.success() => report.ev("systemctl try-restart amiterra.service: ok"),
        Ok(o) => report.ev(format!(
            "systemctl try-restart: exit {} (daemon may be user-level)",
            o.status
        )),
        Err(_) => report.ev("systemctl unavailable — skipped daemon restart (user-level)"),
    }
}

fn set_executable(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(p)?.permissions();
    perm.set_mode(0o755);
    std::fs::set_permissions(p, perm)?;
    Ok(())
}

/// Store path for the install that hosts the running binary.
pub fn store_path_for_current_install() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("amiterra"));
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
    UpdatePaths::resolve(&dir, None).store_path
}

fn now_rfc3339() -> String {
    // Keep dependency-free: process-uptime-free wall clock via SystemTime.
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("unix:{}.{:09}", d.as_secs(), d.subsec_nanos())
}

/// Verify a downloaded or local release without installing (used by `--check` / CI).
pub fn verify_only(keyset: &VendorKeyset, dir: &Path) -> Result<ReleaseManifest> {
    verify_release_dir(keyset, dir).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Verify + TUF-lite freshness/monotonicity against the last accepted
/// sequence (TD 0012 item 1).
pub fn verify_only_fresh(
    keyset: &VendorKeyset,
    dir: &Path,
    now_utc_ms: u64,
    last_sequence: Option<u64>,
) -> Result<ReleaseManifest> {
    let manifest = verify_only(keyset, dir)?;
    manifest
        .check_freshness(now_utc_ms, last_sequence)
        .map_err(|e| anyhow::anyhow!(e))?;
    Ok(manifest)
}

/// Unix ms UTC of now (freshness clock).
pub fn now_utc_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Build a signed digest string for a file (sign helper, used by release tool).
pub fn signed_field(file_bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(file_bytes))
}

/// Validate a signature bundle structurally before verify (release tool).
pub fn bundle_for(
    keyset_id: &str,
    file_bytes: &[u8],
    signatures: Vec<crate::release::manifest::SignatureEntry>,
) -> SignatureBundle {
    SignatureBundle {
        schema: crate::release::manifest::SIG_SCHEMA.into(),
        signed: signed_field(file_bytes),
        keyset_id: keyset_id.to_string(),
        signatures,
    }
}

/// Manifest must use the known schema (release tool + verify).
pub fn ensure_manifest_schema(m: &ReleaseManifest) -> Result<()> {
    if m.schema != MANIFEST_SCHEMA {
        bail!("unsupported manifest schema {}", m.schema);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::keyset::{KeyStatus, VendorKey, VendorKeyset};
    use crate::release::manifest::{
        CryptoProfile, ReleaseFile, ReleaseManifest, ReleaseTarget, SignatureEntry,
        SignatureBundle, MANIFEST_SCHEMA, SIG_SCHEMA,
    };
    use base64::Engine as _;
    use ed25519_dalek::Signer;
    use tempfile::tempdir;

    fn test_keyset(sk: &ed25519_dalek::SigningKey) -> VendorKeyset {
        let pk = sk.verifying_key();
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(pk.to_bytes());
        let mut th = std::collections::BTreeMap::new();
        th.insert("ed25519".to_string(), 1u32);
        VendorKeyset {
            schema: crate::release::keyset::KEYSET_SCHEMA.into(),
            keyset_id: "test-ks".into(),
            threshold_policy: th,
            keys: vec![VendorKey {
                key_id: "ed25519:test".into(),
                alg: "ed25519".into(),
                pubkey: pk_b64,
                status: KeyStatus::Active,
                not_before: None,
                not_after: None,
            }],
        }
    }

    fn signed_release(dir: &Path, sk: &ed25519_dalek::SigningKey, version: &str) {
        let bin_name = "amiterra-cli-linux-x86_64";
        let bin = format!("#!/bin/sh\necho {version}\n");
        std::fs::write(dir.join(bin_name), &bin).unwrap();
        let digest = sha256_hex(bin.as_bytes());
        let manifest = ReleaseManifest {
            schema: MANIFEST_SCHEMA.into(),
            product: "amiterra-cli".into(),
            version: version.into(),
            channel: "stable".into(),
            released_at: "2026-12-03T00:00:00Z".into(),
            crypto: CryptoProfile::hybrid(),
            min_cli_config_schema: None,
            artifacts: vec![ReleaseTarget {
                name: bin_name.into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                size: bin.len() as u64,
                digest_sha256: digest,
            }],
            files: vec![],
            prev_version: None,
            yanked: false,
            expires_at_utc: None,
            sequence: None,
        };
        let mbytes = serde_json::to_vec(&manifest).unwrap();
        std::fs::write(dir.join("release-manifest.json"), &mbytes).unwrap();
        let sig = sk.sign(&mbytes);
        let bundle = SignatureBundle {
            schema: SIG_SCHEMA.into(),
            signed: signed_field(&mbytes),
            keyset_id: "test-ks".into(),
            signatures: vec![SignatureEntry {
                alg: "ed25519".into(),
                key_id: "ed25519:test".into(),
                sig: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            }],
        };
        std::fs::write(
            dir.join("release-manifest.json.sig"),
            serde_json::to_vec(&bundle).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn materialize_bundle_accepts_dirs_and_tarballs() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_dir = dir.path().join("bundle");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::write(bundle_dir.join("x"), "x").unwrap();
        assert_eq!(
            materialize_bundle(&bundle_dir).unwrap(),
            bundle_dir.as_path()
        );

        let tarball = dir.path().join("bundle.tar.gz");
        let status = std::process::Command::new("tar")
            .args(["-czf"])
            .arg(&tarball)
            .arg("-C")
            .arg(dir.path())
            .arg("bundle")
            .status()
            .unwrap();
        assert!(status.success());
        let extracted = materialize_bundle(&tarball).unwrap();
        assert!(extracted.join("bundle/x").exists() || extracted.join("x").exists());
    }

    #[test]
    fn install_from_verified_dir_and_rollback() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let ks = test_keyset(&sk);
        let rel = tempdir().unwrap();
        signed_release(rel.path(), &sk, "v0.1.0");

        let root = tempdir().unwrap();
        let install_dir = root.path().join("bin");
        std::fs::create_dir_all(&install_dir).unwrap();
        let paths = UpdatePaths::resolve(&install_dir, Some(root.path()));

        let r1 = install_from_dir(&ks, rel.path(), &paths, "linux", "x86_64", true, false).unwrap();
        assert_eq!(r1.to_version, "v0.1.0");
        assert!(paths.target_bin.exists());

        let store = UpdateStore::load(&paths.store_path).unwrap();
        assert_eq!(store.known_good.as_ref().unwrap().version, "v0.1.0");

        // Second release
        let rel2 = tempdir().unwrap();
        signed_release(rel2.path(), &sk, "v0.2.0");
        let r2 = install_from_dir(&ks, rel2.path(), &paths, "linux", "x86_64", true, false).unwrap();
        assert_eq!(r2.to_version, "v0.2.0");
        assert_eq!(r2.from_version.as_deref(), Some("v0.1.0"));

        let rb = rollback_to_known_good(&paths, false).unwrap();
        assert_eq!(rb.to_version, "v0.1.0");
    }

    #[test]
    fn bad_signature_does_not_touch_binary() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let ks = test_keyset(&sk);
        let rel = tempdir().unwrap();
        signed_release(rel.path(), &sk, "v0.1.0");
        // Corrupt signature
        std::fs::write(
            rel.path().join("release-manifest.json.sig"),
            b"{\"schema\":\"amiterra.release.signature/v1\",\"signed\":\"sha256:00\",\"keysetId\":\"test-ks\",\"signatures\":[]}",
        )
        .unwrap();

        let root = tempdir().unwrap();
        let install_dir = root.path().join("bin");
        std::fs::create_dir_all(&install_dir).unwrap();
        let paths = UpdatePaths::resolve(&install_dir, Some(root.path()));
        std::fs::write(&paths.target_bin, b"old-binary").unwrap();

        let err = install_from_dir(&ks, rel.path(), &paths, "linux", "x86_64", true, false);
        assert!(err.is_err());
        assert_eq!(std::fs::read(&paths.target_bin).unwrap(), b"old-binary");
    }

    #[test]
    fn plan_skips_when_current() {
        let m = ReleaseManifest {
            schema: MANIFEST_SCHEMA.into(),
            product: "amiterra-cli".into(),
            version: "v1.0.0".into(),
            channel: "stable".into(),
            released_at: "t".into(),
            crypto: CryptoProfile::hybrid(),
            min_cli_config_schema: None,
            artifacts: vec![ReleaseTarget {
                name: "amiterra-cli-linux-x86_64".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                size: 1,
                digest_sha256: "x".into(),
            }],
            files: vec![ReleaseFile {
                name: "SHA256SUMS".into(),
                digest_sha256: "y".into(),
            }],
            prev_version: None,
            yanked: false,
            expires_at_utc: None,
            sequence: None,
        };
        assert!(plan_from_manifest(&m, "linux", "x86_64", Some("v1.0.0"), "https://x/dist/v1.0.0")
            .unwrap()
            .is_none());
        assert!(plan_from_manifest(&m, "linux", "x86_64", Some("v0.9.0"), "https://x/dist/v1.0.0")
            .unwrap()
            .is_some());
    }
}
