//! Integration tests: signed release → install → rollback (library API).
//!
//! These exercise the same paths as `ami update` without spawning the CLI
//! binary. Binary-level smoke stays in scripts/release + fixtures.

use amiterra::release::keyset::{KeyStatus, VendorKey, VendorKeyset, KEYSET_SCHEMA};
use amiterra::release::manifest::{
    CryptoProfile, ReleaseManifest, ReleaseTarget, SignatureBundle, SignatureEntry,
    MANIFEST_SCHEMA, SIG_SCHEMA,
};
use amiterra::release::store::{UpdatePaths, UpdateStore};
use amiterra::release::update::{install_from_dir, signed_field, verify_only};
use amiterra::release::verify::{sha256_hex, ALG_ED25519};
use base64::Engine as _;
use ed25519_dalek::Signer;
use std::path::Path;
use tempfile::tempdir;

fn signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[11u8; 32])
}

fn keyset(sk: &ed25519_dalek::SigningKey) -> VendorKeyset {
    let pk = sk.verifying_key();
    let pk_b64 = base64::engine::general_purpose::STANDARD.encode(pk.to_bytes());
    let mut th = std::collections::BTreeMap::new();
    th.insert(ALG_ED25519.to_string(), 1u32);
    VendorKeyset {
        schema: KEYSET_SCHEMA.into(),
        keyset_id: "itest-ks".into(),
        threshold_policy: th,
        keys: vec![VendorKey {
            key_id: "ed25519:itest".into(),
            alg: ALG_ED25519.into(),
            pubkey: pk_b64,
            status: KeyStatus::Active,
            not_before: None,
            not_after: None,
        }],
    }
}

fn write_signed_release(dir: &Path, sk: &ed25519_dalek::SigningKey, version: &str) {
    let name = "amiterra-cli-linux-x86_64";
    let body = format!("#!/bin/sh\necho {version}\n");
    std::fs::write(dir.join(name), &body).unwrap();
    let manifest = ReleaseManifest {
        schema: MANIFEST_SCHEMA.into(),
        product: "amiterra-cli".into(),
        version: version.into(),
        channel: "stable".into(),
        released_at: "2026-12-03T00:00:00Z".into(),
        crypto: CryptoProfile::hybrid(),
        min_cli_config_schema: None,
        artifacts: vec![ReleaseTarget {
            name: name.into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            size: body.len() as u64,
            digest_sha256: sha256_hex(body.as_bytes()),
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
        keyset_id: "itest-ks".into(),
        signatures: vec![SignatureEntry {
            alg: ALG_ED25519.into(),
            key_id: "ed25519:itest".into(),
            sig: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
        }],
    };
    std::fs::write(
        dir.join("release-manifest.json.sig"),
        serde_json::to_vec(&bundle).unwrap(),
    )
    .unwrap();
}

fn sandbox() -> (tempfile::TempDir, UpdatePaths) {
    let root = tempdir().unwrap();
    let install = root.path().join("bin");
    std::fs::create_dir_all(&install).unwrap();
    let paths = UpdatePaths::resolve(&install, Some(root.path()));
    (root, paths)
}

#[test]
fn signed_install_is_verified_and_rollback_restores_previous() {
    let sk = signing_key();
    let ks = keyset(&sk);
    let (_root, paths) = sandbox();

    let r1 = tempdir().unwrap();
    write_signed_release(r1.path(), &sk, "v0.1.0");
    let rep1 = install_from_dir(&ks, r1.path(), &paths, "linux", "x86_64", true, false).unwrap();
    assert_eq!(rep1.to_version, "v0.1.0");
    assert!(paths.target_bin.exists());

    let r2 = tempdir().unwrap();
    write_signed_release(r2.path(), &sk, "v0.2.0");
    let rep2 = install_from_dir(&ks, r2.path(), &paths, "linux", "x86_64", true, false).unwrap();
    assert_eq!(rep2.to_version, "v0.2.0");
    assert_eq!(rep2.from_version.as_deref(), Some("v0.1.0"));

    let store = UpdateStore::load(&paths.store_path).unwrap();
    assert_eq!(store.current.as_ref().unwrap().version, "v0.2.0");
    assert_eq!(store.known_good.as_ref().unwrap().version, "v0.1.0");

    let rb = amiterra::release::update::rollback_to_known_good(&paths, false).unwrap();
    assert_eq!(rb.to_version, "v0.1.0");
    assert_eq!(
        UpdateStore::load(&paths.store_path).unwrap().current.unwrap().version,
        "v0.1.0"
    );
}

#[test]
fn tampered_release_leaves_installed_binary_untouched() {
    let sk = signing_key();
    let ks = keyset(&sk);
    let (_root, paths) = sandbox();
    std::fs::write(&paths.target_bin, b"pristine").unwrap();

    let rel = tempdir().unwrap();
    write_signed_release(rel.path(), &sk, "v0.2.0");
    std::fs::write(rel.path().join("release-manifest.json.sig"), b"{}").unwrap();

    assert!(install_from_dir(&ks, rel.path(), &paths, "linux", "x86_64", true, false).is_err());
    assert_eq!(std::fs::read(&paths.target_bin).unwrap(), b"pristine");
}

#[test]
fn verify_only_rejects_wrong_digest_artifact() {
    let sk = signing_key();
    let ks = keyset(&sk);
    let rel = tempdir().unwrap();
    write_signed_release(rel.path(), &sk, "v0.2.0");
    // mutate artifact after signing
    let p = rel.path().join("amiterra-cli-linux-x86_64");
    std::fs::write(&p, "evil").unwrap();
    assert!(verify_only(&ks, rel.path()).is_err());
}

#[test]
fn embedded_keyset_is_used_by_default_in_prod_shape() {
    // The shipped keyset must parse; signature policy is fail-closed on
    // required algs (covered in unit tests).
    let ks = VendorKeyset::embedded().expect("embedded vendor keyset");
    assert!(!ks.keys.is_empty());
    assert!(ks.threshold_policy.values().all(|n| *n >= 1));
}
