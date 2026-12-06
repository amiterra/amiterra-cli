//! Fail-closed signature verification over release artifacts.
//!
//! Algorithm:
//! 1. Signature bundle `signed` field must match sha256 of the *file bytes as-is*.
//! 2. Every required algorithm in the keyset policy must have >= threshold
//!    valid signatures from active keys.
//! 3. Unknown required algorithm → hard error (crypto-agility without silent downgrades).

use crate::release::keyset::{policy_requires, VendorKeyset, KeyStatus};
use crate::release::manifest::{parse_sig_bundle, SignatureBundle};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::path::Path;
use thiserror::Error;

pub const ALG_ED25519: &str = "ed25519";
pub const ALG_ML_DSA_65: &str = "ml-dsa-65";

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("keyset: {0}")]
    Keyset(String),
    #[error("signature bundle: {0}")]
    Bundle(String),
    #[error("digest mismatch for {name}: expected {expected}, got {actual}")]
    DigestMismatch {
        name: String,
        expected: String,
        actual: String,
    },
    #[error("missing signatures: alg={alg} have={have} need={need}")]
    InsufficientSignatures { alg: String, have: u32, need: u32 },
    #[error("unknown or unsupported required algorithm: {alg}")]
    UnknownAlgorithm { alg: String },
    #[error("signature verification failed for key {key_id}: {detail}")]
    BadSignature { key_id: String, detail: String },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_encode(&h.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Verify a detached signature bundle over `signed_bytes`.
pub fn verify_detached(
    keyset: &VendorKeyset,
    signed_bytes: &[u8],
    bundle_bytes: &[u8],
) -> Result<(), VerifyError> {
    let bundle = parse_sig_bundle(bundle_bytes).map_err(VerifyError::Bundle)?;
    verify_bundle(keyset, signed_bytes, &bundle)
}

pub fn verify_bundle(
    keyset: &VendorKeyset,
    signed_bytes: &[u8],
    bundle: &SignatureBundle,
) -> Result<(), VerifyError> {
    if bundle.keyset_id != keyset.keyset_id {
        return Err(VerifyError::Bundle(format!(
            "keyset id mismatch: bundle={} ours={}",
            bundle.keyset_id, keyset.keyset_id
        )));
    }
    let expected = format!("sha256:{}", sha256_hex(signed_bytes));
    if bundle.signed != expected {
        return Err(VerifyError::Bundle(format!(
            "signed digest mismatch: bundle claims {}, file is {}",
            bundle.signed, expected
        )));
    }

    let mut valid: std::collections::BTreeMap<String, u32> = Default::default();
    let mut seen_keys: std::collections::BTreeSet<String> = Default::default();

    for entry in &bundle.signatures {
        // Each key counts at most once toward the threshold (no double-sign inflation).
        if !seen_keys.insert(entry.key_id.clone()) {
            return Err(VerifyError::BadSignature {
                key_id: entry.key_id.clone(),
                detail: "duplicate keyId in signature bundle".into(),
            });
        }
        let Some(key) = keyset.active_key(&entry.key_id) else {
            return Err(VerifyError::BadSignature {
                key_id: entry.key_id.clone(),
                detail: "key not active in keyset (unknown or revoked)".into(),
            });
        };
        if key.alg != entry.alg {
            return Err(VerifyError::BadSignature {
                key_id: entry.key_id.clone(),
                detail: format!("alg mismatch key={} entry={}", key.alg, entry.alg),
            });
        }
        let sig = base64::engine::general_purpose::STANDARD
            .decode(entry.sig.as_bytes())
            .map_err(|e| VerifyError::BadSignature {
                key_id: entry.key_id.clone(),
                detail: format!("sig base64: {e}"),
            })?;
        let pk = base64::engine::general_purpose::STANDARD
            .decode(key.pubkey.as_bytes())
            .map_err(|e| VerifyError::Keyset(format!("pubkey base64 {key_id}: {e}", key_id = key.key_id)))?;

        verify_one(&entry.alg, &pk, signed_bytes, &sig, &entry.key_id)?;
        *valid.entry(entry.alg.clone()).or_default() += 1;
    }

    // Fail closed: every required algorithm must meet its threshold.
    for (alg, need) in keyset.required_algs() {
        if *need == 0 {
            continue;
        }
        match alg.as_str() {
            ALG_ED25519 | ALG_ML_DSA_65 => {}
            other => {
                if policy_requires(keyset, other) {
                    return Err(VerifyError::UnknownAlgorithm {
                        alg: other.to_string(),
                    });
                }
            }
        }
        let have = valid.get(alg).copied().unwrap_or(0);
        if have < *need {
            return Err(VerifyError::InsufficientSignatures {
                alg: alg.clone(),
                have,
                need: *need,
            });
        }
    }

    // Also reject unexpected algorithms only if they appear without being known
    // and required — unknown algs in the bundle are ignored unless required.
    for alg in valid.keys() {
        let known = matches!(alg.as_str(), ALG_ED25519 | ALG_ML_DSA_65);
        if !known && policy_requires(keyset, alg) {
            return Err(VerifyError::UnknownAlgorithm { alg: alg.clone() });
        }
    }

    Ok(())
}

fn verify_one(
    alg: &str,
    pubkey: &[u8],
    message: &[u8],
    signature: &[u8],
    key_id: &str,
) -> Result<(), VerifyError> {
    let bad = |d: String| VerifyError::BadSignature {
        key_id: key_id.to_string(),
        detail: d,
    };
    match alg {
        ALG_ED25519 => {
            let pk: [u8; 32] = pubkey
                .try_into()
                .map_err(|_| bad("ed25519 pubkey must be 32 bytes".into()))?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|e| bad(e.to_string()))?;
            let sig: [u8; 64] = signature
                .try_into()
                .map_err(|_| bad("ed25519 signature must be 64 bytes".into()))?;
            let sig = ed25519_dalek::Signature::from_bytes(&sig);
            use ed25519_dalek::Verifier;
            vk.verify(message, &sig).map_err(|e| bad(e.to_string()))
        }
        ALG_ML_DSA_65 => verify_ml_dsa_65(pubkey, message, signature).map_err(bad),
        other => Err(VerifyError::UnknownAlgorithm {
            alg: other.to_string(),
        }),
    }
}

/// ML-DSA-65 (FIPS 204) verification.
/// Standard sizes: pk = 1952 bytes, sig = 3309 bytes. Context is empty (release bundle).
fn verify_ml_dsa_65(
    pubkey: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    const ML_DSA_65_PK: usize = 1952;
    const ML_DSA_65_SIG: usize = 3309;
    if pubkey.len() != ML_DSA_65_PK {
        return Err(format!(
            "ml-dsa-65 pubkey must be {ML_DSA_65_PK} bytes, got {}",
            pubkey.len()
        ));
    }
    if signature.len() != ML_DSA_65_SIG {
        return Err(format!(
            "ml-dsa-65 signature must be {ML_DSA_65_SIG} bytes, got {}",
            signature.len()
        ));
    }
    #[cfg(feature = "ml-dsa")]
    {
        use ml_dsa::{MlDsa65, Signature as MlSig, VerifyingKey as MlVk};
        let mut pk = [0u8; ML_DSA_65_PK];
        pk.copy_from_slice(pubkey);
        let vk = MlVk::<MlDsa65>::decode(&pk.into());
        let mut sg = [0u8; ML_DSA_65_SIG];
        sg.copy_from_slice(signature);
        let sig = MlSig::<MlDsa65>::try_from(&sg[..])
            .map_err(|e| format!("ml-dsa signature decode: {e:?}"))?;
        if vk.verify_with_context(message, b"", &sig) {
            Ok(())
        } else {
            Err("ml-dsa-65 signature invalid".into())
        }
    }
    #[cfg(not(feature = "ml-dsa"))]
    {
        Err("ml-dsa-65 verification requires the `ml-dsa` cargo feature (Task 0011)".into())
    }
}

/// Verify `release-manifest.json` + its `.sig` bundle, then every listed file in `dir`.
pub fn verify_release_dir(
    keyset: &VendorKeyset,
    dir: &Path,
) -> Result<crate::release::manifest::ReleaseManifest, VerifyError> {
    verify_release_dir_filtered(keyset, dir, None)
}

/// Like [`verify_release_dir`] but only checks listed artifact names (plus
/// non-artifact `files[]` always). `None` = verify everything.
/// Used by `ami update --to`, which downloads a single target binary.
pub fn verify_release_dir_filtered(
    keyset: &VendorKeyset,
    dir: &Path,
    only_artifacts: Option<&[String]>,
) -> Result<crate::release::manifest::ReleaseManifest, VerifyError> {
    let manifest_path = dir.join("release-manifest.json");
    let sig_path = dir.join("release-manifest.json.sig");
    let manifest_bytes = std::fs::read(&manifest_path)?;
    let sig_bytes = std::fs::read(&sig_path)?;

    verify_detached(keyset, &manifest_bytes, &sig_bytes)?;

    let manifest = crate::release::manifest::parse_manifest(&manifest_bytes)
        .map_err(VerifyError::Bundle)?;

    for art in &manifest.artifacts {
        if let Some(only) = only_artifacts
            && !only.iter().any(|n| n == &art.name)
        {
            continue;
        }
        let path = dir.join(&art.name);
        let bytes = std::fs::read(&path)?;
        let actual = sha256_hex(&bytes);
        if actual != art.digest_sha256 {
            return Err(VerifyError::DigestMismatch {
                name: art.name.clone(),
                expected: art.digest_sha256.clone(),
                actual,
            });
        }
    }
    // Non-artifact support files (SHA256SUMS, changelog) only when full verify
    // or when the file exists next to a partial download.
    if only_artifacts.is_none() {
        for f in &manifest.files {
            let path = dir.join(&f.name);
            let bytes = std::fs::read(&path)?;
            let actual = sha256_hex(&bytes);
            if actual != f.digest_sha256 {
                return Err(VerifyError::DigestMismatch {
                    name: f.name.clone(),
                    expected: f.digest_sha256.clone(),
                    actual,
                });
            }
        }
    }
    Ok(manifest)
}

#[allow(dead_code)]
fn unused_key_status(_: KeyStatus) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::keyset::VendorKeyset;

    fn ed25519_pair() -> (ed25519_dalek::SigningKey, String, String) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key();
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(pk.to_bytes());
        let key_id = format!("{}:{}", ALG_ED25519, sha256_hex(&pk.to_bytes())[..16].to_string());
        (sk, pk_b64, key_id)
    }

    fn keyset_with(pk_b64: String, key_id: String) -> VendorKeyset {
        let mut threshold = std::collections::BTreeMap::new();
        threshold.insert(ALG_ED25519.to_string(), 1u32);
        VendorKeyset {
            schema: crate::release::keyset::KEYSET_SCHEMA.into(),
            keyset_id: "test-keyset".into(),
            threshold_policy: threshold,
            keys: vec![crate::release::keyset::VendorKey {
                key_id,
                alg: ALG_ED25519.into(),
                pubkey: pk_b64,
                status: crate::release::keyset::KeyStatus::Active,
                not_before: None,
                not_after: None,
            }],
        }
    }

    #[test]
    fn verify_accepts_valid_ed25519() {
        use ed25519_dalek::Signer;
        let (sk, pk_b64, key_id) = ed25519_pair();
        let ks = keyset_with(pk_b64, key_id.clone());
        let msg = b"{\"hello\":\"release\"}";
        let sig = sk.sign(msg);
        let bundle = crate::release::manifest::SignatureBundle {
            schema: crate::release::manifest::SIG_SCHEMA.into(),
            signed: format!("sha256:{}", sha256_hex(msg)),
            keyset_id: "test-keyset".into(),
            signatures: vec![crate::release::manifest::SignatureEntry {
                alg: ALG_ED25519.into(),
                key_id,
                sig: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            }],
        };
        let b = serde_json::to_vec(&bundle).unwrap();
        assert!(verify_detached(&ks, msg, &b).is_ok());
    }

    #[test]
    fn verify_rejects_tampered_payload() {
        use ed25519_dalek::Signer;
        let (sk, pk_b64, key_id) = ed25519_pair();
        let ks = keyset_with(pk_b64, key_id.clone());
        let msg = b"original";
        let sig = sk.sign(msg);
        let bundle = crate::release::manifest::SignatureBundle {
            schema: crate::release::manifest::SIG_SCHEMA.into(),
            signed: format!("sha256:{}", sha256_hex(msg)),
            keyset_id: "test-keyset".into(),
            signatures: vec![crate::release::manifest::SignatureEntry {
                alg: ALG_ED25519.into(),
                key_id,
                sig: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            }],
        };
        let b = serde_json::to_vec(&bundle).unwrap();
        let err = verify_detached(&ks, b"tampered", &b).unwrap_err();
        assert!(matches!(err, VerifyError::Bundle(_)), "{err}");
    }

    #[test]
    fn verify_rejects_bad_signature() {
        let (sk, pk_b64, key_id) = ed25519_pair();
        let _ = &sk;
        let ks = keyset_with(pk_b64, key_id.clone());
        let msg = b"payload";
        let mut bundle = crate::release::manifest::SignatureBundle {
            schema: crate::release::manifest::SIG_SCHEMA.into(),
            signed: format!("sha256:{}", sha256_hex(msg)),
            keyset_id: "test-keyset".into(),
            signatures: vec![crate::release::manifest::SignatureEntry {
                alg: ALG_ED25519.into(),
                key_id,
                sig: base64::engine::general_purpose::STANDARD.encode([1u8; 64]),
            }],
        };
        bundle.signatures[0].sig =
            base64::engine::general_purpose::STANDARD.encode([1u8; 64]);
        let b = serde_json::to_vec(&bundle).unwrap();
        assert!(verify_detached(&ks, msg, &b).is_err());
    }

    #[test]
    fn verify_fails_closed_on_unknown_required_alg() {
        let (sk, pk_b64, key_id) = ed25519_pair();
        let mut ks = keyset_with(pk_b64, key_id.clone());
        ks.threshold_policy.insert("dilithium3".into(), 1);
        use ed25519_dalek::Signer;
        let msg = b"x";
        let sig = sk.sign(msg);
        let bundle = crate::release::manifest::SignatureBundle {
            schema: crate::release::manifest::SIG_SCHEMA.into(),
            signed: format!("sha256:{}", sha256_hex(msg)),
            keyset_id: "test-keyset".into(),
            signatures: vec![crate::release::manifest::SignatureEntry {
                alg: ALG_ED25519.into(),
                key_id,
                sig: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            }],
        };
        let b = serde_json::to_vec(&bundle).unwrap();
        let err = verify_detached(&ks, msg, &b).unwrap_err();
        assert!(matches!(err, VerifyError::InsufficientSignatures { .. } | VerifyError::UnknownAlgorithm { .. }), "{err}");
    }
}
