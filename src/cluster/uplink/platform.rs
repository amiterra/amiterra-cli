//! Platform enrollment API client (Design 0039 §4.2–§4.4).
//!
//! Three flows over one pinned HTTPS client:
//! - `enroll` — one-time claim code + CSR → agent certificate;
//! - `renew` / `reactivate` — proof-of-possession of the *current* key
//!   (server nonce → ECDSA P-256 signature) + CSR → new certificate;
//! - `heartbeat` — the same proof without a CSR: refreshes the lease and
//!   returns its expiry.
//!
//! Trust: the platform CA is pinned by SHA-256 fingerprint. The server chain
//! must carry the pinned CA, which then becomes the only webpki trust
//! anchor — an unpinned platform is never contacted.

use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::cluster::pki::hex_lower;

/// Enrollment API of the platform (Design 0039 §3.3). The day-0 deployment
/// publishes it on :8443; the port moves to 443 with the channel VIP.
pub const DEFAULT_API_URL: &str = "https://channel.amiterra.io:8443";

#[derive(Debug, Clone, Serialize)]
struct EnrollReq<'a> {
    code: &'a str,
    csr_pem: &'a str,
    cluster_id: &'a str,
    hostname: &'a str,
    agent_version: &'a str,
}

/// What the platform answers to enroll / renew / reactivate.
#[derive(Debug, Clone, Deserialize)]
pub struct EnrollResp {
    pub tenant_id: String,
    pub agent_id: String,
    pub cert_pem: String,
    pub ca_pem: String,
    /// SHA-256 of the platform CA certificate (DER) — must be in our pinset.
    pub pin_sha256: String,
    pub endpoints: Vec<String>,
    /// Certificate expiry, platform clock (unix seconds).
    pub not_after_utc: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HeartbeatResp {
    pub status: String,
    pub last_seen_at: u64,
    pub lease_expires_at: u64,
}

#[derive(Serialize)]
struct ChallengeReq<'a> {
    tenant_id: &'a str,
    agent_id: &'a str,
}

#[derive(Deserialize)]
struct ChallengeResp {
    nonce: String,
}

#[derive(Serialize)]
struct PopReq<'a> {
    tenant_id: &'a str,
    agent_id: &'a str,
    nonce: &'a str,
    signature_hex: &'a str,
    csr_pem: &'a str,
}

#[derive(Serialize)]
struct HeartbeatReq<'a> {
    tenant_id: &'a str,
    agent_id: &'a str,
    nonce: &'a str,
    signature_hex: &'a str,
}

/// Why a platform API call failed.
#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    /// The platform answered with a non-success status; `body` is its reason.
    #[error("platform API rejected the request ({status}): {body}")]
    Rejected { status: u16, body: String },
    /// No answer: DNS, TCP, TLS (including a pin mismatch) or timeout.
    #[error("platform API unreachable: {0}")]
    Unreachable(String),
    /// The answer did not parse as the documented contract.
    #[error("platform API response unusable: {0}")]
    Protocol(String),
}

impl PlatformError {
    /// The platform answered, and the answer was a refusal.
    pub fn rejection(&self) -> Option<(u16, &str)> {
        match self {
            PlatformError::Rejected { status, body } => Some((*status, body.as_str())),
            _ => None,
        }
    }
}

pub struct PlatformClient {
    base: String,
    http: reqwest::Client,
    last_trace_id: Mutex<Option<String>>,
}

impl PlatformClient {
    /// `pinset`: SHA-256 fingerprints (hex) of platform CAs the server chain
    /// may be rooted in. Empty is refused.
    pub fn new(base_url: &str, pinset: &[String]) -> Result<Self> {
        let base = base_url.trim().trim_end_matches('/').to_owned();
        anyhow::ensure!(
            base.starts_with("https://"),
            "platform API URL must be https:// (got {base})"
        );
        let tls = crate::cluster::tls::platform_client_config(pinset)?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls).clone())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .context("build platform API client")?;
        Ok(Self {
            base,
            http,
            last_trace_id: Mutex::new(None),
        })
    }

    /// `x-request-id` of the last answer — the thread through platform logs.
    pub fn last_trace_id(&self) -> Option<String> {
        self.last_trace_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Claim-code enrollment (§4.2): the private key never leaves the node.
    pub async fn enroll(
        &self,
        code: &str,
        csr_pem: &str,
        cluster_id: &str,
        hostname: &str,
        agent_version: &str,
    ) -> Result<EnrollResp> {
        self.post(
            "/v1/enroll",
            &EnrollReq {
                code,
                csr_pem,
                cluster_id,
                hostname,
                agent_version,
            },
        )
        .await
    }

    /// Certificate renewal on a live channel (§4.3). Requires an `active`
    /// agent; an expired one must reactivate instead.
    pub async fn renew(
        &self,
        tenant_id: &str,
        agent_id: &str,
        key_pem: &str,
        csr_pem: &str,
    ) -> Result<EnrollResp> {
        let (nonce, signature_hex) = self.pop(tenant_id, agent_id, key_pem).await?;
        self.post(
            "/v1/renew",
            &PopReq {
                tenant_id,
                agent_id,
                nonce: &nonce,
                signature_hex: &signature_hex,
                csr_pem,
            },
        )
        .await
    }

    /// Self-service reactivation (§4.4): works for an expired certificate and
    /// an expired lease; a revoked agent is refused forever.
    pub async fn reactivate(
        &self,
        tenant_id: &str,
        agent_id: &str,
        key_pem: &str,
        csr_pem: &str,
    ) -> Result<EnrollResp> {
        let (nonce, signature_hex) = self.pop(tenant_id, agent_id, key_pem).await?;
        self.post(
            "/v1/reactivate",
            &PopReq {
                tenant_id,
                agent_id,
                nonce: &nonce,
                signature_hex: &signature_hex,
                csr_pem,
            },
        )
        .await
    }

    /// Lease heartbeat: proves the key is still here and refreshes the lease.
    /// `409` means the lease expired (reactivate); `403` means revoked.
    pub async fn heartbeat(
        &self,
        tenant_id: &str,
        agent_id: &str,
        key_pem: &str,
    ) -> Result<HeartbeatResp> {
        let (nonce, signature_hex) = self.pop(tenant_id, agent_id, key_pem).await?;
        self.post(
            "/v1/heartbeat",
            &HeartbeatReq {
                tenant_id,
                agent_id,
                nonce: &nonce,
                signature_hex: &signature_hex,
            },
        )
        .await
    }

    async fn pop(
        &self,
        tenant_id: &str,
        agent_id: &str,
        key_pem: &str,
    ) -> Result<(String, String)> {
        let challenge: ChallengeResp = self
            .post(
                "/v1/challenge",
                &ChallengeReq {
                    tenant_id,
                    agent_id,
                },
            )
            .await?;
        let signature_hex = pop_sign(key_pem, challenge.nonce.as_bytes())?;
        Ok((challenge.nonce, signature_hex))
    }

    async fn post<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
    ) -> Result<Resp> {
        let resp = self
            .http
            .post(format!("{}{path}", self.base))
            .json(req)
            .send()
            .await
            .map_err(|e| PlatformError::Unreachable(e.to_string()))?;
        *self.last_trace_id.lock().unwrap_or_else(|e| e.into_inner()) = resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let body: String = body.chars().take(200).collect();
            return Err(PlatformError::Rejected {
                status: status.as_u16(),
                body,
            }
            .into());
        }
        resp.json::<Resp>()
            .await
            .map_err(|e| PlatformError::Protocol(e.to_string()).into())
    }
}

/// Fresh ECDSA P-256 agent key (PKCS#8 PEM) and its PKCS#10 CSR.
pub fn generate_key_and_csr() -> Result<(String, String)> {
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generate agent key")?;
    let key_pem = key.serialize_pem();
    let csr_pem = csr_for_key(&key_pem)?;
    Ok((key_pem, csr_pem))
}

/// CSR for an existing agent key: renewal keeps the key (the proof of
/// possession is made with it) and only the certificate is re-issued.
pub fn csr_for_key(key_pem: &str) -> Result<String> {
    use rcgen::{CertificateParams, KeyPair};
    let key = KeyPair::from_pem(key_pem).context("parse agent key")?;
    let params = CertificateParams::new(Vec::new()).context("CSR params")?;
    params
        .serialize_request(&key)
        .context("build CSR")?
        .pem()
        .context("CSR PEM")
}

/// Proof of possession: DER ECDSA P-256 signature over the raw nonce bytes,
/// hex-encoded (the platform verifies it against the stored certificate).
pub fn pop_sign(key_pem: &str, nonce: &[u8]) -> Result<String> {
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use p256::pkcs8::DecodePrivateKey;
    let der = crate::cluster::pki::pem_to_der(key_pem)?;
    let key = SigningKey::from_pkcs8_der(&der)
        .map_err(|e| anyhow::anyhow!("load agent key (PKCS#8): {e}"))?;
    let sig: Signature = key.sign(nonce);
    Ok(hex_lower(sig.to_der().as_bytes()))
}

/// The CA the platform handed us must be one we pinned. TLS already proved
/// the platform's identity; this keeps a stored CA from ever drifting away
/// from the pinset.
pub fn verify_enroll_pins(resp: &EnrollResp, pinset: &[String]) -> Result<()> {
    let pin = resp.pin_sha256.to_ascii_lowercase();
    anyhow::ensure!(
        pinset.iter().any(|p| p.eq_ignore_ascii_case(&pin)),
        "platform answered with a CA that is not in the pinset"
    );
    let chain = crate::cluster::tls::parse_cert_chain(&resp.ca_pem)?;
    anyhow::ensure!(
        crate::cluster::pki::hex_sha256(chain[0].as_ref()) == pin,
        "platform CA does not match the pin the platform reported"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify(key_pem: &str, nonce: &[u8], signature_hex: &str) -> Result<()> {
        use p256::ecdsa::{Signature, SigningKey, signature::Verifier};
        use p256::pkcs8::DecodePrivateKey;
        let key = SigningKey::from_pkcs8_der(&crate::cluster::pki::pem_to_der(key_pem)?)?;
        let sig = Signature::from_der(&hex_decode(signature_hex))?;
        key.verifying_key().verify(nonce, &sig)?;
        Ok(())
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn key_is_p256_pkcs8_and_csr_parses() {
        use rcgen::CertificateSigningRequestParams;
        let (key_pem, csr_pem) = generate_key_and_csr().unwrap();
        assert!(key_pem.contains("BEGIN PRIVATE KEY"), "PKCS#8 PEM");
        CertificateSigningRequestParams::from_pem(&csr_pem).expect("CSR parses");
        // A second CSR for the same key (renewal) parses as well.
        CertificateSigningRequestParams::from_pem(&csr_for_key(&key_pem).unwrap())
            .expect("renewal CSR parses");
    }

    #[test]
    fn pop_signature_is_der_over_the_raw_nonce() {
        let (key_pem, _) = generate_key_and_csr().unwrap();
        let nonce = "0123456789ABCDEFGHJKMNPQRS";
        let sig = pop_sign(&key_pem, nonce.as_bytes()).unwrap();
        verify(&key_pem, nonce.as_bytes(), &sig).expect("signature verifies");
        assert!(verify(&key_pem, b"another-nonce", &sig).is_err());
    }

    #[test]
    fn client_refuses_unpinned_and_plaintext_endpoints() {
        assert!(PlatformClient::new(DEFAULT_API_URL, &[]).is_err());
        assert!(PlatformClient::new("http://channel.amiterra.io", &["ab".repeat(32)]).is_err());
        assert!(PlatformClient::new(DEFAULT_API_URL, &["ab".repeat(32)]).is_ok());
    }

    #[test]
    fn rejections_are_classifiable() {
        let e = PlatformError::Rejected {
            status: 409,
            body: "agent is not active".into(),
        };
        assert_eq!(e.rejection(), Some((409, "agent is not active")));
        assert!(
            PlatformError::Unreachable("dns".into())
                .rejection()
                .is_none()
        );
    }

    #[test]
    fn enroll_response_must_carry_the_pinned_ca() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
        };
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "amiterra platform-ca");
        let ca = params.self_signed(&key).unwrap();
        let pin = crate::cluster::pki::hex_sha256(ca.der().as_ref());

        let resp = |pin_sha256: &str| EnrollResp {
            tenant_id: "acme".into(),
            agent_id: "a-1".into(),
            cert_pem: String::new(),
            ca_pem: ca.pem(),
            pin_sha256: pin_sha256.to_owned(),
            endpoints: vec![],
            not_after_utc: 0,
        };
        let pinset = vec![pin.clone()];
        assert!(verify_enroll_pins(&resp(&pin.to_ascii_uppercase()), &pinset).is_ok());
        assert!(verify_enroll_pins(&resp(&pin), &["cd".repeat(32)]).is_err());
        assert!(verify_enroll_pins(&resp(&"ef".repeat(32)), &pinset).is_err());
    }
}
