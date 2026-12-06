//! Signing helpers shared by `amiterra-release` (multi-key threshold, dual-alg).
//!
//! Private keys never live in this crate's assets; callers load them from a
//! key directory (ceremony output) or secure store.

use anyhow::{bail, Context, Result};
use base64::Engine as _;

use crate::release::manifest::SignatureEntry;
use crate::release::verify::{sha256_hex, ALG_ED25519, ALG_ML_DSA_65};

/// A loaded signing key (one algorithm).
pub enum SigningMaterial {
    Ed25519(ed25519_dalek::SigningKey),
    #[cfg(feature = "ml-dsa")]
    MlDsa65(ml_dsa::SigningKey<ml_dsa::MlDsa65>),
}

impl SigningMaterial {
    pub fn key_id(&self) -> String {
        match self {
            SigningMaterial::Ed25519(sk) => {
                let pk = sk.verifying_key();
                format!("{}:{}", ALG_ED25519, &sha256_hex(&pk.to_bytes())[..16])
            }
            #[cfg(feature = "ml-dsa")]
            SigningMaterial::MlDsa65(sk) => {
                let vk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65> = sk.as_ref();
                let enc = vk.encode();
                format!("{}:{}", ALG_ML_DSA_65, &sha256_hex(enc.as_slice())[..16])
            }
        }
    }

    pub fn alg(&self) -> &'static str {
        match self {
            SigningMaterial::Ed25519(_) => ALG_ED25519,
            #[cfg(feature = "ml-dsa")]
            SigningMaterial::MlDsa65(_) => ALG_ML_DSA_65,
        }
    }

    /// base64 public key bytes for the keyset.
    pub fn public_b64(&self) -> String {
        match self {
            SigningMaterial::Ed25519(sk) => {
                base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes())
            }
            #[cfg(feature = "ml-dsa")]
            SigningMaterial::MlDsa65(sk) => {
                let vk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65> = sk.as_ref();
                base64::engine::general_purpose::STANDARD.encode(vk.encode())
            }
        }
    }

    /// Produce a signature entry over raw file bytes.
    pub fn sign_entry(&self, message: &[u8]) -> Result<SignatureEntry> {
        let sig_b64 = match self {
            SigningMaterial::Ed25519(sk) => {
                use ed25519_dalek::Signer;
                let sig = sk.sign(message);
                base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())
            }
            #[cfg(feature = "ml-dsa")]
            SigningMaterial::MlDsa65(sk) => {
                use ml_dsa::Signer;
                let sig: ml_dsa::Signature<ml_dsa::MlDsa65> = sk.sign(message);
                let enc = sig.encode();
                base64::engine::general_purpose::STANDARD.encode(enc.as_slice())
            }
        };
        Ok(SignatureEntry {
            alg: self.alg().to_string(),
            key_id: self.key_id(),
            sig: sig_b64,
        })
    }
}

/// Load an Ed25519 secret (base64 32-byte seed, `keygen` output format).
pub fn load_ed25519_sec(path: &std::path::Path) -> Result<SigningMaterial> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .context("decode ed25519.sec (base64 seed)")?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("ed25519.sec must decode to 32 bytes")?;
    Ok(SigningMaterial::Ed25519(ed25519_dalek::SigningKey::from_bytes(
        &seed,
    )))
}

/// Load an ML-DSA-65 secret (base64 32-byte seed).
#[cfg(feature = "ml-dsa")]
pub fn load_ml_dsa_sec(path: &std::path::Path) -> Result<SigningMaterial> {
    use ml_dsa::{MlDsa65, Seed, SigningKey};
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .context("decode ml-dsa-65.sec (base64 seed)")?;
    let seed_arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("ml-dsa-65.sec must decode to 32 bytes")?;
    Ok(SigningMaterial::MlDsa65(SigningKey::<MlDsa65>::from_seed(
        &Seed::from(seed_arr),
    )))
}

#[cfg(not(feature = "ml-dsa"))]
pub fn load_ml_dsa_sec(_path: &std::path::Path) -> Result<SigningMaterial> {
    bail!("ml-dsa signing requires the `ml-dsa` cargo feature (Task 0011)")
}

/// Generate an ML-DSA-65 key from OS entropy (keygen).
#[cfg(feature = "ml-dsa")]
pub fn generate_ml_dsa65() -> Result<(SigningMaterial, Vec<u8>)> {
    use ml_dsa::{MlDsa65, Seed, SigningKey};
    let mut seed_bytes = [0u8; 32];
    getrandom::fill(&mut seed_bytes).map_err(|e| anyhow::anyhow!("entropy: {e}"))?;
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed_bytes));
    Ok((SigningMaterial::MlDsa65(sk), seed_bytes.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_entry_roundtrip() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let mat = SigningMaterial::Ed25519(sk);
        let entry = mat.sign_entry(b"hello").unwrap();
        assert_eq!(entry.alg, ALG_ED25519);
        assert!(!entry.sig.is_empty());
        assert!(mat.key_id().starts_with("ed25519:"));
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_sign_entry_roundtrip() {
        use ml_dsa::{MlDsa65, Seed, SigningKey};
        let mat = SigningMaterial::MlDsa65(SigningKey::<MlDsa65>::from_seed(&Seed::from([7u8; 32])));
        let entry = mat.sign_entry(b"hello").unwrap();
        assert_eq!(entry.alg, ALG_ML_DSA_65);
        assert!(mat.key_id().starts_with("ml-dsa-65:"));
    }
}
