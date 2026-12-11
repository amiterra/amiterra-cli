//! Cluster channel PKI (Design 0038 §2).
//!
//! A dedicated **cluster CA** — a trust domain separate from k3s (0038 §2.2) —
//! issues short-lived node certificates bound to `(cluster_id, agent_id, role)`.
//! Private keys never leave their node: the worker generates its key locally
//! and sends only a PKCS#10 CSR (whose requested subject is *ignored*; the
//! binding comes from the authenticated bootstrap request).
//!
//! Files (0038 §2.2–2.3, root-only state):
//! - `ca.crt` (0644) / `ca.key` (0600) — cluster CA on the collector;
//! - `node.crt` / `node.key` (0600) — channel identity of one node;
//! - `revoked-serials.txt` — serial numbers refused by the mTLS verifiers.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use super::identity::AgentRole;

/// Root-only state directory of the channel PKI.
pub const CLUSTER_STATE_DIR: &str = "/var/lib/amiterra/cluster";
pub const CA_CERT_FILE: &str = "ca.crt";
pub const CA_KEY_FILE: &str = "ca.key";
pub const NODE_CERT_FILE: &str = "node.crt";
pub const NODE_KEY_FILE: &str = "node.key";
pub const REVOKED_SERIALS_FILE: &str = "revoked-serials.txt";

/// Short-lived node certificates (0038 §2.2: rotation/revocation policy).
pub const NODE_CERT_TTL_DAYS: i64 = 30;
/// Tolerated clock skew when checking validity (Q6/A13).
pub const VALIDITY_SKEW: Duration = Duration::minutes(5);
/// Subject CN of the cluster CA.
pub const CA_COMMON_NAME: &str = "amiterra cluster CA";

/// Identity a node certificate is bound to (0038 §2.1).
#[derive(Debug, Clone)]
pub struct NodeCertRequest {
    pub cluster_id: String,
    pub agent_id: String,
    pub role: AgentRole,
    /// PKCS#10 CSR (PEM) over the node's locally generated key.
    pub csr_pem: String,
    /// Subject alternative names (DNS names and/or IP literals) the
    /// certificate must cover — e.g. the collector's dial addresses.
    pub sans: Vec<String>,
}

/// A certificate issued by the cluster CA.
#[derive(Debug, Clone)]
pub struct IssuedNodeCert {
    pub cert_pem: String,
    /// Expiry as unix ms UTC.
    pub not_after_utc: u64,
    /// DER serial number bytes (revocation identity).
    pub serial: Vec<u8>,
}

/// Verified identity extracted from a channel certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub cluster_id: String,
    pub agent_id: String,
    pub role: AgentRole,
    /// DER serial number bytes (revocation identity).
    pub serial: Vec<u8>,
}

/// The cluster CA: certificate plus its private signing key.
pub struct ClusterCa {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    cert_der: Vec<u8>,
    key_pem: String,
}

impl ClusterCa {
    /// Generate a fresh Ed25519 cluster CA (self-signed, `CA:TRUE`).
    pub fn generate(cluster_id: &str) -> Result<Self> {
        validate_identity(cluster_id, "ca", AgentRole::Collector)?;
        let key = KeyPair::generate_for(&PKCS_ED25519).context("generate CA key")?;
        let key_pem = key.serialize_pem();

        let mut params = CertificateParams::new(Vec::new()).context("CA params")?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, CA_COMMON_NAME);
        params
            .distinguished_name
            .push(DnType::OrganizationName, cluster_id);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = OffsetDateTime::now_utc() - VALIDITY_SKEW;
        params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
        params.serial_number = Some(random_serial());

        let cert = params
            .clone()
            .self_signed(&key)
            .map_err(|e| anyhow::anyhow!("self-sign CA: {e}"))?;
        let cert_pem = cert.pem();
        let cert_der = cert.der().to_vec();

        Ok(Self {
            issuer: Issuer::new(params, key),
            cert_pem,
            cert_der,
            key_pem,
        })
    }

    /// Load the CA from `ca.crt` + `ca.key` in `dir`.
    pub fn load(dir: &Path) -> Result<Self> {
        let cert_pem = fs::read_to_string(dir.join(CA_CERT_FILE))
            .with_context(|| format!("read {}", dir.join(CA_CERT_FILE).display()))?;
        let key_pem = fs::read_to_string(dir.join(CA_KEY_FILE))
            .with_context(|| format!("read {}", dir.join(CA_KEY_FILE).display()))?;
        let cert_der = pem_to_der(&cert_pem).context("decode ca.crt")?;
        let key = KeyPair::from_pem(&key_pem).context("parse CA key")?;
        let issuer =
            Issuer::from_ca_cert_pem(&cert_pem, key).map_err(|e| anyhow::anyhow!("parse CA cert: {e}"))?;
        Ok(Self {
            issuer,
            cert_pem,
            cert_der,
            key_pem,
        })
    }

    /// Persist `ca.crt` (0644) and `ca.key` (0600) atomically.
    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        atomic_write(&dir.join(CA_CERT_FILE), self.cert_pem.as_bytes(), 0o644)?;
        atomic_write(&dir.join(CA_KEY_FILE), self.key_pem.as_bytes(), 0o600)?;
        Ok(())
    }

    /// PEM of the CA certificate (public).
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// DER of the CA certificate (public).
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Lowercase hex SHA-256 over the CA certificate DER — the join pin
    /// (`--channel-ca-sha256`, kubeadm-style discovery).
    pub fn fingerprint_sha256_hex(&self) -> String {
        hex_sha256(&self.cert_der)
    }

    /// Issue a node certificate from a PKCS#10 CSR.
    ///
    /// The CSR's requested subject is **ignored**: the binding comes from the
    /// authenticated request (`cluster_id`/`agent_id`/`role`). Only the CSR's
    /// public key is taken (the parser verifies the CSR signature).
    pub fn issue_node_cert(&self, req: &NodeCertRequest) -> Result<IssuedNodeCert> {
        validate_identity(&req.cluster_id, &req.agent_id, req.role)?;
        let csr = CertificateSigningRequestParams::from_pem(&req.csr_pem)
            .map_err(|e| anyhow::anyhow!("invalid CSR: {e}"))?;

        let serial = random_serial_bytes();
        let not_before = OffsetDateTime::now_utc() - VALIDITY_SKEW;
        let not_after = OffsetDateTime::now_utc() + Duration::days(NODE_CERT_TTL_DAYS);

        let mut params = CertificateParams::new(req.sans.clone()).context("leaf params")?;
        params
            .distinguished_name
            .push(DnType::CommonName, req.agent_id.as_str());
        params
            .distinguished_name
            .push(DnType::OrganizationName, req.cluster_id.as_str());
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, req.role.as_str());
        params.not_before = not_before;
        params.not_after = not_after;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages =
            vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];

        // Subject/validity are ours; only the CSR's public key is trusted.
        let request = CertificateSigningRequestParams {
            params,
            public_key: csr.public_key,
        };
        let cert = request
            .signed_by(&self.issuer)
            .map_err(|e| anyhow::anyhow!("sign node cert: {e}"))?;
        let cert_pem = cert.pem();
        // The revocation identity is the serial *as encoded in the cert*
        // (DER INTEGER content, incl. any leading 0x00).
        let serial = cert_serial_der(&pem_to_der(&cert_pem)?)?;
        Ok(IssuedNodeCert {
            cert_pem,
            not_after_utc: not_after.unix_timestamp().max(0) as u64,
            serial,
        })
    }
}

/// Serial number bytes exactly as carried in the certificate (DER INTEGER).
pub fn cert_serial_der(cert_der: &[u8]) -> Result<Vec<u8>> {
    use x509_parser::prelude::*;

    let (_, cert) = X509Certificate::from_der(cert_der).context("parse X.509 certificate")?;
    Ok(cert.raw_serial().to_vec())
}

/// Parse and validate a channel certificate into its bound identity.
///
/// Checks: subject shape (`CN=agent_id`, `O=cluster_id`, `OU=role`) and the
/// validity window (±`VALIDITY_SKEW`). Chain and revocation are enforced by
/// the mTLS verifiers (see [`super::tls`]).
pub fn parse_peer_identity(cert_der: &[u8]) -> Result<PeerIdentity> {
    use x509_parser::prelude::*;

    let (_, cert) = X509Certificate::from_der(cert_der).context("parse X.509 certificate")?;
    let subject = cert.subject();
    let cn = subject
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(str::to_owned)
        .context("certificate subject missing CN (agent_id)")?;
    let org = subject
        .iter_organization()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(str::to_owned)
        .context("certificate subject missing O (cluster_id)")?;
    let ou = subject
        .iter_organizational_unit()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(str::to_owned)
        .context("certificate subject missing OU (role)")?;
    let role = AgentRole::parse(&ou).context("certificate OU is not a valid role")?;

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if now + VALIDITY_SKEW.whole_seconds() < not_before
        || now - VALIDITY_SKEW.whole_seconds() > not_after
    {
        bail!(
            "channel certificate for '{cn}' is outside its validity window \
             (not_before={not_before}, not_after={not_after}, now={now})"
        );
    }

    let serial = cert.raw_serial().to_vec();
    validate_identity(&org, &cn, role)?;
    Ok(PeerIdentity {
        cluster_id: org,
        agent_id: cn,
        role,
        serial,
    })
}

/// Check that an identity is well-formed (defensive bound-checking on input).
pub fn validate_identity(cluster_id: &str, agent_id: &str, role: AgentRole) -> Result<()> {
    for (label, value) in [("cluster_id", cluster_id), ("agent_id", agent_id)] {
        if value.is_empty() || value.len() > 128 {
            bail!("{label} must be 1..=128 characters");
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            bail!("{label} contains unsupported characters: {value:?}");
        }
    }
    let _ = role;
    Ok(())
}

/// PEM key pair for a node, plus the PKCS#10 CSR to send to the collector.
/// The private key is generated locally and never leaves the node (0038 §2.2).
pub struct NodeKeyMaterial {
    pub key_pem: String,
    pub csr_pem: String,
}

/// Generate a node key pair and its CSR for the given identity.
pub fn generate_node_key_and_csr(
    cluster_id: &str,
    agent_id: &str,
    role: AgentRole,
) -> Result<NodeKeyMaterial> {
    validate_identity(cluster_id, agent_id, role)?;
    let key = KeyPair::generate_for(&PKCS_ED25519).context("generate node key")?;
    let mut params = CertificateParams::new(Vec::new()).context("csr params")?;
    params.distinguished_name.push(DnType::CommonName, agent_id);
    params
        .distinguished_name
        .push(DnType::OrganizationName, cluster_id);
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, role.as_str());
    let csr = params
        .serialize_request(&key)
        .map_err(|e| anyhow::anyhow!("serialize CSR: {e}"))?;
    Ok(NodeKeyMaterial {
        key_pem: key.serialize_pem(),
        csr_pem: csr.pem().context("encode CSR")?,
    })
}

/// Persist node channel credentials: `node.crt`, `node.key` (0600), `ca.crt`.
pub fn save_node_creds(dir: &Path, cert_pem: &str, key_pem: &str, ca_pem: &str) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    atomic_write(&dir.join(NODE_CERT_FILE), cert_pem.as_bytes(), 0o644)?;
    atomic_write(&dir.join(NODE_KEY_FILE), key_pem.as_bytes(), 0o600)?;
    atomic_write(&dir.join(CA_CERT_FILE), ca_pem.as_bytes(), 0o644)?;
    Ok(())
}

/// Revocation list of node certificate serials (0038 §2.2: refuse connections
/// carrying a revoked serial — fresh CRL/status check at verify time).
/// `path: None` = in-memory only.
#[derive(Debug, Clone)]
pub struct RevocationList {
    path: Option<PathBuf>,
    serials: BTreeSet<String>,
}

impl RevocationList {
    /// In-memory list (no persistence; `revoke` records locally).
    pub fn empty() -> Self {
        Self {
            path: None,
            serials: BTreeSet::new(),
        }
    }

    /// Load from `path` (missing file = empty list).
    pub fn load(path: PathBuf) -> Result<Self> {
        let serials = match fs::read_to_string(&path) {
            Ok(raw) => raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        };
        Ok(Self {
            path: Some(path),
            serials,
        })
    }

    pub fn is_revoked(&self, serial_der: &[u8]) -> bool {
        self.serials.contains(&hex_lower(serial_der))
    }

    /// Record a serial as revoked (append-only; durable when a store is set).
    pub fn revoke(&mut self, serial_der: &[u8]) -> Result<()> {
        let hex = hex_lower(serial_der);
        if !self.serials.insert(hex.clone()) {
            return Ok(());
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        writeln!(f, "{hex}")?;
        f.sync_all()?;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.serials.len()
    }

    pub fn is_empty(&self) -> bool {
        self.serials.is_empty()
    }
}

/// Lowercase hex encoding of arbitrary bytes.
pub fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase hex SHA-256 digest.
pub fn hex_sha256(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_lower(&h.finalize())
}

/// Decode the first PEM block ("-----BEGIN x-----" base64 body) to DER.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    use base64::Engine;

    let mut body = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_block = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_block {
            body.push_str(line);
        }
    }
    if body.is_empty() {
        bail!("no PEM block found");
    }
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .context("decode PEM base64 body")
}

fn random_serial_bytes() -> Vec<u8> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("OS RNG must be available");
    buf.to_vec()
}

fn random_serial() -> SerialNumber {
    SerialNumber::from_slice(&random_serial_bytes())
}

/// Atomic durable write with explicit permissions (tmp + fsync + rename).
fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let dir = path.parent().context("path must have a parent directory")?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
    ));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("rename into {}", path.display()))?;
    if let Ok(dirf) = fs::File::open(dir) {
        let _ = dirf.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(cluster: &str, agent: &str, role: AgentRole) -> NodeCertRequest {
        let m = generate_node_key_and_csr(cluster, agent, role).unwrap();
        NodeCertRequest {
            cluster_id: cluster.into(),
            agent_id: agent.into(),
            role,
            csr_pem: m.csr_pem,
            sans: vec![agent.to_string(), "localhost".into(), "127.0.0.1".into()],
        }
    }

    #[test]
    fn ca_generate_save_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let ca = ClusterCa::generate("c-test").unwrap();
        ca.save(dir.path()).unwrap();

        let meta = fs::metadata(dir.path().join(CA_KEY_FILE)).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "CA key must be 0600");
        }

        let loaded = ClusterCa::load(dir.path()).unwrap();
        assert_eq!(loaded.cert_pem(), ca.cert_pem());
        assert_eq!(loaded.fingerprint_sha256_hex(), ca.fingerprint_sha256_hex());

        // Loaded CA keeps signing with the same key.
        let issued = loaded.issue_node_cert(&identity("c-test", "node-a", AgentRole::Worker));
        assert!(issued.is_ok());
    }

    #[test]
    fn issued_cert_is_bound_to_identity() {
        let ca = ClusterCa::generate("c-test").unwrap();
        let issued = ca
            .issue_node_cert(&identity("c-test", "node-a", AgentRole::Collector))
            .unwrap();
        let der = pem_to_der(&issued.cert_pem).unwrap();
        let peer = parse_peer_identity(&der).unwrap();
        assert_eq!(peer.cluster_id, "c-test");
        assert_eq!(peer.agent_id, "node-a");
        assert_eq!(peer.role, AgentRole::Collector);
        assert_eq!(peer.serial, issued.serial);
        assert!(issued.not_after_utc > 0);
    }

    #[test]
    fn csr_requested_subject_is_ignored() {
        let ca = ClusterCa::generate("c-test").unwrap();
        // CSR claims to be someone else; the issued cert must use the
        // authenticated request's identity, not the CSR contents.
        let material = generate_node_key_and_csr("evil", "attacker", AgentRole::Collector).unwrap();
        let req = NodeCertRequest {
            cluster_id: "c-test".into(),
            agent_id: "node-a".into(),
            role: AgentRole::Worker,
            csr_pem: material.csr_pem,
            sans: vec!["node-a".into()],
        };
        let issued = ca.issue_node_cert(&req).unwrap();
        let peer = parse_peer_identity(&pem_to_der(&issued.cert_pem).unwrap()).unwrap();
        assert_eq!(peer.cluster_id, "c-test");
        assert_eq!(peer.agent_id, "node-a");
        assert_eq!(peer.role, AgentRole::Worker);
    }

    #[test]
    fn tampered_csr_is_rejected() {
        let ca = ClusterCa::generate("c-test").unwrap();
        let mut req = identity("c-test", "node-a", AgentRole::Worker);
        req.csr_pem = req.csr_pem.replace("A", "B");
        assert!(ca.issue_node_cert(&req).is_err(), "broken CSR must not be signed");
    }

    #[test]
    fn revoked_serial_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let mut crl = RevocationList::load(dir.path().join(REVOKED_SERIALS_FILE)).unwrap();
        assert!(crl.is_empty());

        let ca = ClusterCa::generate("c-test").unwrap();
        let issued = ca
            .issue_node_cert(&identity("c-test", "node-a", AgentRole::Worker))
            .unwrap();
        assert!(!crl.is_revoked(&issued.serial));
        crl.revoke(&issued.serial).unwrap();
        assert!(crl.is_revoked(&issued.serial));

        // Durable: reload from disk.
        let crl2 = RevocationList::load(dir.path().join(REVOKED_SERIALS_FILE)).unwrap();
        assert!(crl2.is_revoked(&issued.serial));
    }

    #[test]
    fn invalid_identity_values_are_rejected() {
        let ca = ClusterCa::generate("c-test").unwrap();
        let mut req = identity("c-test", "node-a", AgentRole::Worker);
        req.agent_id = "bad agent!".into();
        assert!(ca.issue_node_cert(&req).is_err());
    }
}
