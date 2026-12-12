//! Join-time channel enrollment (Design 0038 §2.2 bootstrap-flow).
//!
//! The worker presents a PKCS#10 CSR over TLS — the server is authenticated
//! by the CA hash pin carried in the join command (kubeadm-style discovery) —
//! and authenticates itself with the cluster join token (same trust boundary
//! as `ami join`: whoever holds it can already join the cluster). The
//! collector answers with a node certificate bound to
//! `(cluster_id, agent_id, role)`; the worker's private key never leaves it.
//!
//! Wire format (R11): FlatBuffers `BootstrapRequest`/`BootstrapResponse`
//! (`schemas/cluster/v1/bootstrap.fbs`) in a `u32` big-endian length frame,
//! hard-limited to [`MAX_FRAME`] bytes (A6).

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::identity::AgentRole;
use super::pki::{
    self, ClusterCa, IssuedNodeCert, NodeCertRequest, generate_node_key_and_csr, parse_peer_identity,
    pem_to_der, validate_identity,
};
use super::tls::{bootstrap_client_config, bootstrap_server_config};
use crate::bootstrap_generated as fbs;
use crate::envelope_generated::{AgentRole as FbsAgentRole, SchemaVersion as FbsSchemaVersion};

/// Join-time enrollment listener port on the collector.
pub const BOOTSTRAP_PORT: u16 = 7448;
/// k3s join token file on the collector (root-only) — the channel bootstrap
/// credential, same trust boundary as `ami join`.
pub const K3S_NODE_TOKEN_PATH: &str = "/var/lib/rancher/k3s/server/node-token";
/// Enrolled agent ids (one per line) — the authority for the collector's
/// per-agent key-space ACL (A2/R5).
pub const ENROLLED_IDS_FILE: &str = "enrolled-ids";
/// Hard message budget (0038 §5.2 / A6): ≤64 KiB per frame.
pub const MAX_FRAME: usize = 64 * 1024;
/// Wire schema generation of this implementation (Q14).
pub const SCHEMA_MAJOR: u16 = 1;
/// Wire schema minor (additive-only evolution within a major).
pub const SCHEMA_MINOR: u16 = 0;

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME {
        bail!("outgoing frame of {} bytes exceeds {MAX_FRAME}", payload.len());
    }
    w.write_all(&(payload.len() as u32).to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.context("read frame length")?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        bail!("incoming frame of {len} bytes exceeds {MAX_FRAME}");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.context("read frame body")?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Messages (FlatBuffers)
// ---------------------------------------------------------------------------

/// One enrollment request (worker → collector).
#[derive(Debug, Clone)]
pub struct EnrollRequest {
    pub cluster_id: String,
    pub agent_id: String,
    pub role: AgentRole,
    /// PKCS#10 CSR (PEM) over the node's locally generated key.
    pub csr_pem: String,
    /// Join token (secret; never logged).
    pub bootstrap_token: String,
    pub request_nonce: Vec<u8>,
}

/// One enrollment response (collector → worker).
#[derive(Debug, Clone)]
pub struct EnrollResponse {
    pub ok: bool,
    pub node_cert_pem: String,
    pub ca_cert_pem: String,
    pub not_after_utc: u64,
    pub request_nonce: Vec<u8>,
    pub error: String,
}

fn fbs_role(role: AgentRole) -> FbsAgentRole {
    match role {
        AgentRole::Worker => FbsAgentRole::Worker,
        AgentRole::Collector => FbsAgentRole::Collector,
    }
}

fn role_from_fbs(role: FbsAgentRole) -> AgentRole {
    match role {
        FbsAgentRole::Collector => AgentRole::Collector,
        _ => AgentRole::Worker,
    }
}

pub fn encode_request(req: &EnrollRequest) -> Result<Vec<u8>> {
    let mut fbb = flatbuffers::FlatBufferBuilder::new();
    let cluster_id = fbb.create_string(&req.cluster_id);
    let agent_id = fbb.create_string(&req.agent_id);
    let token = fbb.create_string(&req.bootstrap_token);
    let csr = fbb.create_string(&req.csr_pem);
    let nonce = fbb.create_vector(&req.request_nonce);
    let mut b = fbs::BootstrapRequestBuilder::new(&mut fbb);
    b.add_schema_version(&FbsSchemaVersion::new(SCHEMA_MAJOR, SCHEMA_MINOR));
    b.add_cluster_id(cluster_id);
    b.add_agent_id(agent_id);
    b.add_role(fbs_role(req.role));
    b.add_csr_pem(csr);
    b.add_bootstrap_token(token);
    b.add_request_nonce(nonce);
    let msg = b.finish();
    fbb.finish(msg, Some(fbs::BOOTSTRAP_REQUEST_IDENTIFIER));
    Ok(fbb.finished_data().to_vec())
}

pub fn decode_request(buf: &[u8]) -> Result<EnrollRequest> {
    let msg = flatbuffers::root::<fbs::BootstrapRequest>(buf)
        .map_err(|e| anyhow::anyhow!("decode BootstrapRequest: {e}"))?;
    let Some(version) = msg.schema_version() else {
        bail!("BootstrapRequest without schema_version");
    };
    if version.major() != SCHEMA_MAJOR {
        bail!(
            "bootstrap schema major {} unsupported (this build speaks {SCHEMA_MAJOR})",
            version.major()
        );
    }
    Ok(EnrollRequest {
        cluster_id: msg.cluster_id().unwrap_or_default().to_owned(),
        agent_id: msg.agent_id().unwrap_or_default().to_owned(),
        role: role_from_fbs(msg.role()),
        csr_pem: msg.csr_pem().unwrap_or_default().to_owned(),
        bootstrap_token: msg.bootstrap_token().unwrap_or_default().to_owned(),
        request_nonce: msg.request_nonce().map(|v| v.bytes().to_vec()).unwrap_or_default(),
    })
}

pub fn encode_response(resp: &EnrollResponse) -> Result<Vec<u8>> {
    let mut fbb = flatbuffers::FlatBufferBuilder::new();
    let node_cert = fbb.create_string(&resp.node_cert_pem);
    let ca_cert = fbb.create_string(&resp.ca_cert_pem);
    let error = fbb.create_string(&resp.error);
    let nonce = fbb.create_vector(&resp.request_nonce);
    let status = if resp.ok {
        fbs::BootstrapStatus::Ok
    } else {
        fbs::BootstrapStatus::Denied
    };
    let mut b = fbs::BootstrapResponseBuilder::new(&mut fbb);
    b.add_schema_version(&FbsSchemaVersion::new(SCHEMA_MAJOR, SCHEMA_MINOR));
    b.add_status(status);
    b.add_node_cert_pem(node_cert);
    b.add_ca_cert_pem(ca_cert);
    b.add_not_after_utc(resp.not_after_utc);
    b.add_request_nonce(nonce);
    b.add_error(error);
    let msg = b.finish();
    fbb.finish(msg, None);
    Ok(fbb.finished_data().to_vec())
}

pub fn decode_response(buf: &[u8]) -> Result<EnrollResponse> {
    let msg = flatbuffers::root::<fbs::BootstrapResponse>(buf)
        .map_err(|e| anyhow::anyhow!("decode BootstrapResponse: {e}"))?;
    let Some(version) = msg.schema_version() else {
        bail!("BootstrapResponse without schema_version");
    };
    if version.major() != SCHEMA_MAJOR {
        bail!(
            "bootstrap schema major {} unsupported (this build speaks {SCHEMA_MAJOR})",
            version.major()
        );
    }
    Ok(EnrollResponse {
        ok: msg.status() == fbs::BootstrapStatus::Ok,
        node_cert_pem: msg.node_cert_pem().unwrap_or_default().to_owned(),
        ca_cert_pem: msg.ca_cert_pem().unwrap_or_default().to_owned(),
        not_after_utc: msg.not_after_utc(),
        request_nonce: msg.request_nonce().map(|v| v.bytes().to_vec()).unwrap_or_default(),
        error: msg.error().unwrap_or_default().to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Collector side: the enrollment service
// ---------------------------------------------------------------------------

/// Join-time enrollment service of the collector (0038 §2.2).
///
/// Serves exactly one request per TLS connection and closes it. The join
/// token is compared in constant time and never logged (R22).
pub struct BootstrapService {
    tls: Arc<rustls::ServerConfig>,
    ca: Arc<ClusterCa>,
    cluster_id: String,
    /// Expected join token (the k3s node-token of this cluster).
    expected_token: String,
    /// State dir of the channel PKI + enrollment registry.
    state_dir: std::path::PathBuf,
}

impl BootstrapService {
    pub fn new(
        ca: Arc<ClusterCa>,
        cluster_id: &str,
        expected_token: &str,
        server_cert_pem: &str,
        server_key_pem: &str,
        state_dir: &std::path::Path,
    ) -> Result<Self> {
        validate_identity(cluster_id, "bootstrap", AgentRole::Collector)?;
        // The chain must include the CA so pinned clients can find it.
        let chain = format!("{server_cert_pem}{}", ca.cert_pem());
        let tls = bootstrap_server_config(&chain, server_key_pem)?;
        Ok(Self {
            tls,
            ca,
            cluster_id: cluster_id.to_owned(),
            expected_token: expected_token.to_owned(),
            state_dir: state_dir.to_owned(),
        })
    }

    /// Serve until the listener is closed.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, peer) = listener.accept().await.context("accept")?;
            let svc = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(e) = svc.handle(stream).await {
                    tracing::debug!("bootstrap from {peer} failed: {e:#}");
                }
            });
        }
    }

    async fn handle(&self, stream: TcpStream) -> Result<()> {
        let mut tls = tokio_rustls::TlsAcceptor::from(Arc::clone(&self.tls))
            .accept(stream)
            .await
            .context("bootstrap TLS accept")?;

        let frame = read_frame(&mut tls).await?;
        let req = decode_request(&frame)?;
        let resp = match self.process(&req) {
            Ok(issued) => EnrollResponse {
                ok: true,
                node_cert_pem: issued.cert_pem,
                ca_cert_pem: self.ca.cert_pem().to_owned(),
                not_after_utc: issued.not_after_utc,
                request_nonce: req.request_nonce.clone(),
                error: String::new(),
            },
            Err(e) => EnrollResponse {
                ok: false,
                node_cert_pem: String::new(),
                ca_cert_pem: String::new(),
                not_after_utc: 0,
                request_nonce: req.request_nonce.clone(),
                // Safe to echo: never contains the token (R22).
                error: format!("{e:#}"),
            },
        };
        write_frame(&mut tls, &encode_response(&resp)?).await?;
        tls.shutdown().await.ok();
        Ok(())
    }

    fn process(&self, req: &EnrollRequest) -> Result<IssuedNodeCert> {
        // An empty cluster_id means "stamp yours": the worker may not know it
        // yet — it learns it from the issued certificate.
        if !req.cluster_id.is_empty() && req.cluster_id != self.cluster_id {
            bail!("foreign cluster_id");
        }
        if !constant_time_eq(req.bootstrap_token.as_bytes(), self.expected_token.as_bytes()) {
            bail!("invalid join token");
        }
        validate_identity(&self.cluster_id, &req.agent_id, req.role)?;
        // The bootstrap endpoint enrolls *workers* only (0038 §2.2): the
        // collector certificate is created locally by `init_collector_channel`.
        // A token holder must not be able to mint a `role=collector` cert.
        if req.role != AgentRole::Worker {
            bail!("bootstrap enrollment issues worker certificates only");
        }
        // Unique agent_id (0038 §3.1): a second node with the join token must
        // not obtain a certificate for an agent that is already enrolled —
        // that would be impersonation plus an AntiReplay slot DoS on the
        // victim. Re-enrolling an existing node is `ami cluster revoke` first.
        if load_enrolled_records(&self.state_dir)
            .iter()
            .any(|(a, _)| a == &req.agent_id)
        {
            bail!("agent_id already enrolled; revoke it first to re-enroll");
        }
        let issued = self.ca.issue_node_cert(&NodeCertRequest {
            cluster_id: self.cluster_id.clone(),
            agent_id: req.agent_id.clone(),
            role: req.role,
            csr_pem: req.csr_pem.clone(),
            sans: vec![req.agent_id.clone(), "localhost".into(), "127.0.0.1".into()],
        })?;
        // Registry entry carries the cert serial so revocation can withdraw
        // the agent's key space (ACL) and record the CRL serial at once.
        record_enrolled_id(&self.state_dir, &req.agent_id, &hex_lower(&issued.serial))?;
        tracing::info!(
            agent_id = %req.agent_id,
            role = %req.role.as_str(),
            "channel certificate issued (bootstrap)"
        );
        Ok(issued)
    }
}

// ---------------------------------------------------------------------------
// Worker side: enrollment client
// ---------------------------------------------------------------------------

/// Everything the worker needs to enroll (and what it stores afterwards).
pub struct EnrolledCreds {
    /// Cluster id as stamped by the collector (learned from the cert).
    pub cluster_id: String,
    /// Collector agent id (learned from the verified server certificate).
    pub collector_agent_id: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
    pub not_after_utc: u64,
}

// R22: the private key must never appear in logs or debug output.
impl std::fmt::Debug for EnrolledCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrolledCreds")
            .field("cluster_id", &self.cluster_id)
            .field("collector_agent_id", &self.collector_agent_id)
            .field("cert_pem", &self.cert_pem)
            .field("key_pem", &"«redacted»")
            .field("ca_pem", &self.ca_pem)
            .field("not_after_utc", &self.not_after_utc)
            .finish()
    }
}

/// Enroll this node with the collector's bootstrap endpoint.
///
/// `ca_sha256_hex` is the pin from the join command; `bootstrap_token` is the
/// cluster join token. The node key is generated locally and never leaves.
pub async fn enroll(
    addr: SocketAddr,
    ca_sha256_hex: &str,
    agent_id: &str,
    role: AgentRole,
    bootstrap_token: &str,
) -> Result<EnrolledCreds> {
    // cluster_id is stamped by the collector and learned from the issued cert;
    // the CSR carries placeholder claims (ignored by the issuer).
    validate_identity("pending", agent_id, role)?;
    let key = generate_node_key_and_csr("pending", agent_id, role)?;

    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("OS RNG unavailable: {e:?}"))?;

    // The CSR travels as PEM in `csr_pem`.
    let req = EnrollRequest {
        cluster_id: String::new(),
        agent_id: agent_id.to_owned(),
        role,
        csr_pem: key.csr_pem.clone(),
        bootstrap_token: bootstrap_token.to_owned(),
        request_nonce: nonce.to_vec(),
    };

    let stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connect to bootstrap endpoint {addr}"))?;
    let tls = tokio_rustls::TlsConnector::from(bootstrap_client_config(ca_sha256_hex)?)
        .connect(
            rustls::pki_types::ServerName::try_from(addr.ip().to_string())?,
            stream,
        )
        .await
        .context("bootstrap TLS connect (CA pin)")?;

    // The server certificate is CA-verified (pin); it must be a collector —
    // its identity is what the worker records as its collector (R3/A1).
    let collector_identity = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| parse_peer_identity(c.as_ref()))
        .transpose()
        .context("parse collector certificate")?
        .filter(|p| p.role == AgentRole::Collector)
        .context("bootstrap server certificate is not a collector")?;

    let (mut rd, mut wr) = tokio::io::split(tls);
    write_frame(&mut wr, &encode_request(&req)?).await?;
    let frame = read_frame(&mut rd).await?;
    let resp = decode_response(&frame)?;

    if resp.request_nonce != req.request_nonce {
        bail!("bootstrap response nonce mismatch (possible confusion/replay)");
    }
    if !resp.ok {
        bail!("collector refused enrollment: {}", resp.error);
    }

    // Defense in depth: the issued certificate must carry the identity we asked for.
    let der = pem_to_der(&resp.node_cert_pem).context("decode issued certificate")?;
    let peer = parse_peer_identity(&der).context("parse issued certificate")?;
    if peer.agent_id != agent_id || peer.role != role {
        bail!(
            "issued certificate identity mismatch: got {}/{}/{}",
            peer.cluster_id,
            peer.agent_id,
            peer.role.as_str()
        );
    }

    Ok(EnrolledCreds {
        cluster_id: peer.cluster_id,
        collector_agent_id: collector_identity.agent_id,
        cert_pem: resp.node_cert_pem,
        key_pem: key.key_pem,
        ca_pem: resp.ca_cert_pem,
        not_after_utc: resp.not_after_utc,
    })
}

/// Enrolled agent ids, one per line (registry for the collector ACL).
/// Each line is `agent_id serial_hex`; the id is the first field.
pub fn load_enrolled_ids(state_dir: &std::path::Path) -> Vec<String> {
    load_enrolled_records(state_dir)
        .into_iter()
        .map(|(id, _serial)| id)
        .collect()
}

/// Full registry entries `(agent_id, cert_serial_hex)`.
pub fn load_enrolled_records(state_dir: &std::path::Path) -> Vec<(String, String)> {
    std::fs::read_to_string(state_dir.join(ENROLLED_IDS_FILE))
        .map(|raw| {
            raw.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .filter_map(|l| {
                    let mut parts = l.split_whitespace();
                    Some((parts.next()?.to_owned(), parts.next().unwrap_or("").to_owned()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Append an agent to the enrollment registry (durable, mode 0600).
fn record_enrolled_id(
    state_dir: &std::path::Path,
    agent_id: &str,
    serial_hex: &str,
) -> Result<()> {
    let path = state_dir.join(ENROLLED_IDS_FILE);
    if load_enrolled_records(state_dir).iter().any(|(a, _)| a == agent_id) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    writeln!(f, "{agent_id} {serial_hex}")?;
    f.sync_all()?;
    Ok(())
}

/// Remove an agent from the enrollment registry. Returns its cert serial hex.
/// The collector ACL rebuild (registry mtime watch) then denies everything
/// from this agent — effective channel revocation.
pub fn remove_enrolled_id(state_dir: &std::path::Path, agent_id: &str) -> Option<String> {
    let path = state_dir.join(ENROLLED_IDS_FILE);
    let records = load_enrolled_records(state_dir);
    let serial = records.iter().find(|(a, _)| a == agent_id)?.1.clone();
    let kept: String = records
        .iter()
        .filter(|(a, _)| a != agent_id)
        .map(|(a, s)| format!("{a} {s}\n"))
        .collect();
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, kept).ok()?;
    std::fs::rename(&tmp, &path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Some(serial)
}

/// Revoke an enrolled agent (collector-side, `ami cluster revoke`):
/// record the certificate serial on the CRL and withdraw the agent's ACL
/// key space. Idempotent; `Ok(false)` when the agent is unknown.
pub fn revoke_agent(state_dir: &std::path::Path, agent_id: &str) -> Result<bool> {
    let Some(serial_hex) = remove_enrolled_id(state_dir, agent_id) else {
        return Ok(false);
    };
    let serial = unhex(&serial_hex).context("registry serial is not hex")?;
    let mut crl = crate::cluster::pki::RevocationList::load(
        state_dir.join(crate::cluster::pki::REVOKED_SERIALS_FILE),
    )?;
    crl.revoke(&serial)?;
    tracing::info!(agent_id, "agent revoked: CRL recorded, key space withdrawn");
    Ok(true)
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

// ---------------------------------------------------------------------------
// Product wiring: init-time collector identity, join-time enrollment
// ---------------------------------------------------------------------------

/// Collector-side channel identity at `ami init` (0038 §2.2): generate or load
/// the cluster CA, issue the collector certificate, persist credentials and
/// the identity file. Returns the CA fingerprint — the join pin that
/// `ami join --print` embeds.
pub fn init_collector_channel(
    state_dir: &std::path::Path,
    identity_path: &std::path::Path,
    cluster_id: &str,
    agent_id: &str,
    collector_endpoint: &str,
    sans: Vec<String>,
) -> Result<String> {
    use crate::cluster::runtime::ClusterIdentityFile;

    let ca_path = state_dir.join(pki::CA_CERT_FILE);
    let ca = if ca_path.exists() {
        // Re-init / upgrade: keep the existing CA (node certs stay valid).
        ClusterCa::load(state_dir).context("load existing cluster CA")?
    } else {
        let ca = ClusterCa::generate(cluster_id).context("generate cluster CA")?;
        ca.save(state_dir).context("persist cluster CA")?;
        ca
    };

    let material = generate_node_key_and_csr(cluster_id, agent_id, AgentRole::Collector)?;
    let issued = ca.issue_node_cert(&NodeCertRequest {
        cluster_id: cluster_id.to_owned(),
        agent_id: agent_id.to_owned(),
        role: AgentRole::Collector,
        csr_pem: material.csr_pem,
        sans,
    })?;
    pki::save_node_creds(state_dir, &issued.cert_pem, &material.key_pem, ca.cert_pem())?;

    let identity = ClusterIdentityFile {
        cluster_id: cluster_id.to_owned(),
        agent_id: agent_id.to_owned(),
        role: "collector".to_owned(),
        collector_endpoint: collector_endpoint.to_owned(),
        collector_agent_id: Some(agent_id.to_owned()),
    };
    identity.save(identity_path).map_err(|e| anyhow::anyhow!(e))?;
    Ok(ca.fingerprint_sha256_hex())
}

/// Worker-side channel enrollment after `ami join` (0038 §2.2 bootstrap):
/// obtain the node certificate, persist credentials and the identity file.
pub async fn enroll_and_persist(
    bootstrap_addr: SocketAddr,
    ca_sha256_hex: &str,
    agent_id: &str,
    collector_endpoint: &str,
    bootstrap_token: &str,
    state_dir: &std::path::Path,
    identity_path: &std::path::Path,
) -> Result<()> {
    use crate::cluster::runtime::ClusterIdentityFile;

    let creds = enroll(
        bootstrap_addr,
        ca_sha256_hex,
        agent_id,
        AgentRole::Worker,
        bootstrap_token,
    )
    .await?;
    pki::save_node_creds(state_dir, &creds.cert_pem, &creds.key_pem, &creds.ca_pem)?;

    let identity = ClusterIdentityFile {
        cluster_id: creds.cluster_id.clone(),
        agent_id: agent_id.to_owned(),
        role: "worker".to_owned(),
        collector_endpoint: collector_endpoint.to_owned(),
        collector_agent_id: Some(creds.collector_agent_id.clone()),
    };
    identity.save(identity_path).map_err(|e| anyhow::anyhow!(e))?;
    tracing::info!(agent_id, cluster_id = %creds.cluster_id, "channel enrollment complete");
    Ok(())
}

/// Build the collector's bootstrap service from on-disk state (CA + collector
/// cert + the k3s join token). Used by the daemon runtime.
pub fn load_collector_service(state_dir: &std::path::Path, cluster_id: &str) -> Result<BootstrapService> {
    let ca = ClusterCa::load(state_dir).context("load cluster CA")?;
    let cert_pem = std::fs::read_to_string(state_dir.join(pki::NODE_CERT_FILE))
        .context("read node.crt")?;
    let key_pem = std::fs::read_to_string(state_dir.join(pki::NODE_KEY_FILE))
        .context("read node.key")?;
    let token = std::fs::read_to_string(K3S_NODE_TOKEN_PATH)
        .map_err(|e| anyhow::anyhow!("read join token: {e}"))?;
    BootstrapService::new(
        Arc::new(ca),
        cluster_id,
        token.trim(),
        &cert_pem,
        &key_pem,
        state_dir,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    struct Fixture {
        _dir: tempfile::TempDir,
        ca: Arc<ClusterCa>,
        server_cert: String,
        server_key: String,
    }

    impl Fixture {
        fn state_dir(&self) -> &std::path::Path {
            self._dir.path()
        }
    }

    fn fixture(cluster: &str) -> Fixture {
        let ca = Arc::new(ClusterCa::generate(cluster).unwrap());
        let material = generate_node_key_and_csr(cluster, "collector-1", AgentRole::Collector).unwrap();
        let issued = ca
            .issue_node_cert(&NodeCertRequest {
                cluster_id: cluster.into(),
                agent_id: "collector-1".into(),
                role: AgentRole::Collector,
                csr_pem: material.csr_pem,
                sans: vec!["collector-1".into(), "localhost".into(), "127.0.0.1".into()],
            })
            .unwrap();
        Fixture {
            _dir: tempfile::tempdir().unwrap(),
            ca,
            server_cert: issued.cert_pem,
            server_key: material.key_pem,
        }
    }

    async fn spawn_service(fx: &Fixture, cluster: &str, token: &str) -> SocketAddr {
        let svc = Arc::new(
            BootstrapService::new(
                Arc::clone(&fx.ca),
                cluster,
                token,
                &fx.server_cert,
                &fx.server_key,
                fx.state_dir(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = svc.serve(listener).await;
        });
        addr
    }

    #[tokio::test]
    async fn enroll_end_to_end_issues_bound_certificate() {
        let fx = fixture("c-test");
        let addr = spawn_service(&fx, "c-test", "join-token-secret").await;

        let creds = enroll(
            addr,
            &fx.ca.fingerprint_sha256_hex(),
            "node-b",
            AgentRole::Worker,
            "join-token-secret",
        )
        .await
        .unwrap();

        let peer = parse_peer_identity(&pem_to_der(&creds.cert_pem).unwrap()).unwrap();
        assert_eq!(peer.agent_id, "node-b");
        assert_eq!(peer.cluster_id, "c-test");
        assert_eq!(creds.cluster_id, "c-test", "worker learns cluster_id from the cert");
        assert_eq!(peer.role, AgentRole::Worker);
        assert_eq!(creds.ca_pem, fx.ca.cert_pem());
        assert!(creds.not_after_utc > 0);
    }

    #[tokio::test]
    async fn enrollment_registry_records_serial_and_revoke_withdraws_key_space() {
        let fx = fixture("c-reg");
        let addr = spawn_service(&fx, "c-reg", "join-token-secret").await;

        let creds = enroll(
            addr,
            &fx.ca.fingerprint_sha256_hex(),
            "node-b",
            AgentRole::Worker,
            "join-token-secret",
        )
        .await
        .unwrap();

        // Registry entry exists and carries the issued cert serial (hex).
        let records = load_enrolled_records(fx.state_dir());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, "node-b");
        let serial_hex = &records[0].1;
        assert!(!serial_hex.is_empty());
        assert_eq!(
            unhex(serial_hex).unwrap(),
            pem_to_der(&creds.cert_pem)
                .map(|d| crate::cluster::pki::cert_serial_der(&d).unwrap())
                .unwrap(),
            "registry serial must be the issued certificate's serial"
        );

        // Revocation: CRL gains the serial, registry drops the agent (the
        // collector ACL rebuild then denies its key space).
        assert!(revoke_agent(fx.state_dir(), "node-b").unwrap());
        assert!(load_enrolled_ids(fx.state_dir()).is_empty());
        let crl = crate::cluster::pki::RevocationList::load(
            fx.state_dir().join(crate::cluster::pki::REVOKED_SERIALS_FILE),
        )
        .unwrap();
        assert!(crl.is_revoked(&unhex(serial_hex).unwrap()));
        // Idempotence: unknown agents are reported, not re-revoked.
        assert!(!revoke_agent(fx.state_dir(), "node-b").unwrap());
        assert!(!revoke_agent(fx.state_dir(), "ghost").unwrap());
    }

    #[tokio::test]
    async fn enroll_rejects_bad_token_and_foreign_cluster() {
        let fx = fixture("c-test");
        let addr = spawn_service(&fx, "c-test", "join-token-secret").await;
        let pin = fx.ca.fingerprint_sha256_hex();

        let bad = enroll(addr, &pin, "node-b", AgentRole::Worker, "WRONG").await;
        assert!(bad.is_err(), "wrong token must be refused");
        assert!(
            !format!("{:?}", bad.unwrap_err()).contains("join-token-secret"),
            "error text must not echo secrets (R22)"
        );

    }

    #[test]
    fn service_rejects_foreign_cluster_id() {
        let fx = fixture("c-test");
        let svc = BootstrapService::new(
            Arc::clone(&fx.ca),
            "c-test",
            "join-token-secret",
            &fx.server_cert,
            &fx.server_key,
            fx.state_dir(),
        )
        .unwrap();
        let material = generate_node_key_and_csr("pending", "node-b", AgentRole::Worker).unwrap();
        let req = EnrollRequest {
            cluster_id: "other".into(),
            agent_id: "node-b".into(),
            role: AgentRole::Worker,
            csr_pem: material.csr_pem,
            bootstrap_token: "join-token-secret".into(),
            request_nonce: vec![],
        };
        assert!(svc.process(&req).is_err(), "foreign cluster_id must be refused");
    }

    #[tokio::test]
    async fn enroll_rejects_wrong_pin() {
        let fx = fixture("c-test");
        let addr = spawn_service(&fx, "c-test", "join-token-secret").await;
        let wrong_pin = super::super::pki::hex_sha256(b"not the ca");
        let bad = enroll(addr, &wrong_pin, "node-b", AgentRole::Worker, "join-token-secret").await;
        assert!(bad.is_err(), "wrong CA pin must fail the TLS handshake");
    }

    #[tokio::test]
    async fn enroll_rejects_duplicate_agent_id() {
        let fx = fixture("c-dup");
        let addr = spawn_service(&fx, "c-dup", "join-token-secret").await;
        let pin = fx.ca.fingerprint_sha256_hex();

        enroll(addr, &pin, "node-b", AgentRole::Worker, "join-token-secret")
            .await
            .unwrap();
        // A second node holding the join token must not obtain a
        // certificate for an agent that is already enrolled (0038 §3.1):
        // that would be impersonation plus an AntiReplay slot DoS.
        let second = enroll(addr, &pin, "node-b", AgentRole::Worker, "join-token-secret").await;
        assert!(
            second.is_err(),
            "re-enrollment of an active agent_id must be refused"
        );
        assert!(
            load_enrolled_ids(fx.state_dir()) == vec!["node-b".to_string()],
            "refused re-enrollment must not touch the registry"
        );
    }

    #[tokio::test]
    async fn enroll_never_issues_collector_role() {
        let fx = fixture("c-role");
        let addr = spawn_service(&fx, "c-role", "join-token-secret").await;
        let pin = fx.ca.fingerprint_sha256_hex();

        // The bootstrap endpoint enrolls workers only; the collector
        // certificate exists solely via local `init_collector_channel`.
        let as_collector = enroll(
            addr,
            &pin,
            "fake-collector",
            AgentRole::Collector,
            "join-token-secret",
        )
        .await;
        assert!(
            as_collector.is_err(),
            "bootstrap must not mint role=collector certificates"
        );
        assert!(load_enrolled_ids(fx.state_dir()).is_empty());
    }

    #[test]
    fn request_roundtrip_preserves_fields() {
        let req = EnrollRequest {
            cluster_id: "c-test".into(),
            agent_id: "node-b".into(),
            role: AgentRole::Worker,
            csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\n...\n".into(),
            bootstrap_token: "secret-token".into(),
            request_nonce: vec![1, 2, 3],
        };
        let bytes = encode_request(&req).unwrap();
        let back = decode_request(&bytes).unwrap();
        assert_eq!(back.cluster_id, req.cluster_id);
        assert_eq!(back.agent_id, req.agent_id);
        assert_eq!(back.role, req.role);
        assert_eq!(back.csr_pem, req.csr_pem);
        assert_eq!(back.bootstrap_token, req.bootstrap_token);
        assert_eq!(back.request_nonce, req.request_nonce);
    }

    #[tokio::test]
    async fn frames_respect_the_size_budget() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let send = tokio::spawn(async move {
            write_frame(&mut client, b"hello").await.unwrap();
        });
        let got = read_frame(&mut server).await.unwrap();
        assert_eq!(got, b"hello");
        send.await.unwrap();

        let (mut big, sink) = tokio::io::duplex(8);
        let over = vec![0u8; MAX_FRAME + 1];
        assert!(write_frame(&mut big, &over).await.is_err(), "oversized frame must be refused");
        // And the reader refuses an oversized declared length.
        let (mut liar, mut honest) = tokio::io::duplex(16);
        liar.write_all(&((MAX_FRAME as u32 + 1).to_be_bytes())).await.unwrap();
        assert!(read_frame(&mut honest).await.is_err());
        drop(sink);
    }
}
