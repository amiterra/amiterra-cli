//! mTLS for the agent channel (Design 0038 §2, R5/R6, A1).
//!
//! The trust anchor is the **cluster CA only** — a domain separate from k3s.
//! Client and server certificates are cluster-CA-issued and bound to
//! `(cluster_id, agent_id, role)`; the verifiers enforce the chain, the
//! validity window (webpki), the revocation list and the subject binding.
//!
//! The join-time bootstrap uses a pin-based server verifier (kubeadm-style):
//! the join command carries the SHA-256 of the CA certificate, and the server
//! chain must contain exactly that CA.

use std::fmt;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore,
    ServerConfig, SignatureScheme,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};

use super::pki::{PeerIdentity, RevocationList, hex_sha256, parse_peer_identity, pem_to_der};

/// Crypto provider for all channel TLS (Ed25519 PKI, rustls default backend).
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Extract every certificate block from a PEM bundle (leaf first).
pub fn parse_cert_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    let mut rest = pem;
    while rest.contains("-----BEGIN") {
        let der = pem_to_der(rest).context("decode certificate PEM block")?;
        out.push(CertificateDer::from(der));
        // Advance past the block just decoded.
        if let Some(end) = rest.find("-----END") {
            if let Some(after) = rest[end..].find('\n') {
                rest = &rest[end + after..];
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if out.is_empty() {
        anyhow::bail!("no certificates found in PEM");
    }
    Ok(out)
}

fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(&mut pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("parse private key PEM: {e}"))
}

fn root_store(ca_pem: &str) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in parse_cert_chain(ca_pem)? {
        store
            .add(cert)
            .map_err(|e| anyhow::anyhow!("add CA to root store: {e}"))?;
    }
    Ok(store)
}

/// mTLS server config for the collector: clients must present a cluster-CA
/// certificate bound to *this* cluster (0038 §2.2 validation rules).
pub fn channel_server_config(
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    cluster_id: &str,
    revoked: Arc<RevocationList>,
) -> Result<Arc<ServerConfig>> {
    let roots = root_store(ca_pem)?;
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| anyhow::anyhow!("client verifier: {e}"))?;
    let chain = parse_cert_chain(cert_pem)?;
    let key = parse_private_key(key_pem)?;
    let verifier = Arc::new(ChannelClientAuth {
        inner,
        cluster_id: cluster_id.to_owned(),
        revoked,
    });
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .context("TLS versions")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .context("server cert/key")?;
    Ok(Arc::new(cfg))
}

/// mTLS client config for a node: the server must present a cluster-CA
/// certificate of the expected collector (role + agent id).
pub fn channel_client_config(
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    expect_collector_agent_id: &str,
    revoked: Arc<RevocationList>,
) -> Result<Arc<ClientConfig>> {
    let roots = root_store(ca_pem)?;
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| anyhow::anyhow!("server verifier: {e}"))?;
    let chain = parse_cert_chain(cert_pem)?;
    let key = parse_private_key(key_pem)?;
    let verifier = Arc::new(ChannelServerAuth {
        inner,
        expect_collector_agent_id: expect_collector_agent_id.to_owned(),
        revoked,
    });
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .context("TLS versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(chain, key)
        .context("client cert/key")?;
    Ok(Arc::new(cfg))
}

/// Bootstrap server config (join-time): server-auth only — the requester is
/// authenticated by the one-time join token, not by a client certificate
/// (0038 §2.2 bootstrap-flow). The chain **must include the CA certificate**
/// so pinned clients can locate their trust anchor.
pub fn bootstrap_server_config(cert_pem: &str, key_pem: &str) -> Result<Arc<ServerConfig>> {
    let chain = parse_cert_chain(cert_pem)?;
    let key = parse_private_key(key_pem)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .context("TLS versions")?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("server cert/key")?;
    Ok(Arc::new(cfg))
}

/// Bootstrap client config (join-time, before any client certificate): the
/// server chain must contain the CA whose SHA-256 equals the join pin.
pub fn bootstrap_client_config(ca_sha256_hex: &str) -> Result<Arc<ClientConfig>> {
    pinned_client_config(&[ca_sha256_hex.to_owned()], true)
}

/// Platform API client config (Design 0039 §4.2): the server chain must
/// contain a CA whose SHA-256 is in `pins`; that CA becomes the only trust
/// anchor. Platform server certificates carry no cluster identity, so the
/// bootstrap verifier's cluster-subject check does not apply.
pub fn platform_client_config(pins: &[String]) -> Result<Arc<ClientConfig>> {
    anyhow::ensure!(
        !pins.is_empty(),
        "platform pinset is empty — refusing to trust an unpinned platform"
    );
    pinned_client_config(pins, false)
}

fn pinned_client_config(pins: &[String], check_cluster_identity: bool) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(PinnedCaVerifier {
        pins: pins.iter().map(|p| p.to_ascii_lowercase()).collect(),
        check_cluster_identity,
        revoked: Arc::new(RevocationList::empty()),
    });
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .context("TLS versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Identity of a verified peer from a completed server-side handshake.
pub fn peer_identity(conn: &rustls::ServerConnection) -> Result<PeerIdentity> {
    let certs = conn
        .peer_certificates()
        .context("no peer certificates (client auth missing)")?;
    let leaf = certs.first().context("empty peer certificate chain")?;
    parse_peer_identity(leaf)
}

/// Server-side verifier: webpki chain to the cluster CA + revocation +
/// subject binding to *our* cluster (R4/R5).
struct ChannelClientAuth {
    inner: Arc<dyn ClientCertVerifier>,
    cluster_id: String,
    revoked: Arc<RevocationList>,
}

impl fmt::Debug for ChannelClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelClientAuth")
            .field("cluster_id", &self.cluster_id)
            .finish()
    }
}

impl ClientCertVerifier for ChannelClientAuth {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        let peer = parse_peer_identity(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if peer.cluster_id != self.cluster_id {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        if self.revoked.is_revoked(&peer.serial) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Client-side verifier for the channel: webpki chain + revocation + the
/// server must be the expected collector (A1/A2 authorization).
struct ChannelServerAuth {
    inner: Arc<WebPkiServerVerifier>,
    expect_collector_agent_id: String,
    revoked: Arc<RevocationList>,
}

impl fmt::Debug for ChannelServerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelServerAuth")
            .field("expect_collector_agent_id", &self.expect_collector_agent_id)
            .finish()
    }
}

impl ServerCertVerifier for ChannelServerAuth {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let peer = parse_peer_identity(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if peer.role != super::identity::AgentRole::Collector
            || peer.agent_id != self.expect_collector_agent_id
        {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        if self.revoked.is_revoked(&peer.serial) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Bootstrap-time verifier: accept only chains rooted at a CA whose SHA-256
/// equals the join pin (kubeadm-style discovery). The pinned CA is
/// located in the server's chain and then used as a webpki trust anchor —
/// no hand-rolled crypto.
struct PinnedCaVerifier {
    pins: Vec<String>,
    check_cluster_identity: bool,
    revoked: Arc<RevocationList>,
}

impl fmt::Debug for PinnedCaVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCaVerifier").field("pins", &self.pins).finish()
    }
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let pinned = intermediates
            .iter()
            .chain(std::iter::once(end_entity))
            .find(|c| self.pins.contains(&hex_sha256(c.as_ref())))
            .ok_or(TlsError::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let mut store = RootCertStore::empty();
        store
            .add(pinned.clone())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
            .build()
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let verified =
            inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        if self.check_cluster_identity {
            let peer = parse_peer_identity(end_entity)
                .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
            if self.revoked.is_revoked(&peer.serial) {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::identity::AgentRole;
    use crate::cluster::pki;
    use crate::cluster::pki::{ClusterCa, NodeCertRequest, generate_node_key_and_csr};
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct TestPki {
        ca: ClusterCa,
        server_cert: String,
        server_key: String,
    }

    fn test_pki(cluster: &str) -> TestPki {
        let ca = ClusterCa::generate(cluster).unwrap();
        let server = generate_node_key_and_csr(cluster, "collector-1", AgentRole::Collector).unwrap();
        let issued = ca
            .issue_node_cert(&NodeCertRequest {
                cluster_id: cluster.into(),
                agent_id: "collector-1".into(),
                role: AgentRole::Collector,
                csr_pem: server.csr_pem,
                sans: vec![
                    "collector-1".into(),
                    "localhost".into(),
                    "127.0.0.1".into(),
                ],
            })
            .unwrap();
        TestPki {
            ca,
            server_cert: issued.cert_pem,
            server_key: server.key_pem,
        }
    }

    fn client_cert(ca: &ClusterCa, cluster: &str, agent: &str, role: AgentRole) -> (String, String) {
        let m = generate_node_key_and_csr(cluster, agent, role).unwrap();
        let issued = ca
            .issue_node_cert(&NodeCertRequest {
                cluster_id: cluster.into(),
                agent_id: agent.into(),
                role,
                csr_pem: m.csr_pem,
                sans: vec![agent.into()],
            })
            .unwrap();
        (issued.cert_pem, m.key_pem)
    }

    async fn handshake(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<ClientConfig>,
    ) -> tokio::io::Result<(
        tokio_rustls::server::TlsStream<TcpStream>,
        tokio_rustls::client::TlsStream<TcpStream>,
    )> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let addr = listener.local_addr()?;
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg).accept(stream).await?;
            // Read one byte so the server side observes the handshake result.
            let mut buf = [0u8; 1];
            let _ = tls.read(&mut buf).await;
            Ok::<_, std::io::Error>(tls)
        });
        let stream = TcpStream::connect(addr).await?;
        let mut client = tokio_rustls::TlsConnector::from(client_cfg)
            .connect(ServerName::try_from("127.0.0.1").unwrap(), stream)
            .await?;
        client.write_all(b"x").await?;
        let server = server_task.await.unwrap()?;
        Ok((server, client))
    }

    #[tokio::test]
    async fn mtls_binds_peer_identity() {
        let pki = test_pki("c-test");
        let (ccert, ckey) = client_cert(&pki.ca, "c-test", "node-b", AgentRole::Worker);
        let revoked = Arc::new(RevocationList::empty());
        let server_cfg = channel_server_config(
            pki.ca.cert_pem(),
            &pki.server_cert,
            &pki.server_key,
            "c-test",
            revoked.clone(),
        )
        .unwrap();
        let client_cfg = channel_client_config(
            pki.ca.cert_pem(),
            &ccert,
            &ckey,
            "collector-1",
            revoked,
        )
        .unwrap();

        let (server, _client) = handshake(server_cfg, client_cfg).await.unwrap();
        let peer = peer_identity(server.get_ref().1).unwrap();
        assert_eq!(peer.cluster_id, "c-test");
        assert_eq!(peer.agent_id, "node-b");
        assert_eq!(peer.role, AgentRole::Worker);
    }

    #[tokio::test]
    async fn mtls_rejects_wrong_cluster_and_revoked() {
        let pki = test_pki("c-test");
        let (ccert, ckey) = client_cert(&pki.ca, "other-cluster", "node-b", AgentRole::Worker);
        let revoked = Arc::new(RevocationList::empty());
        let server_cfg = channel_server_config(
            pki.ca.cert_pem(),
            &pki.server_cert,
            &pki.server_key,
            "c-test",
            revoked.clone(),
        )
        .unwrap();
        let client_cfg = channel_client_config(pki.ca.cert_pem(), &ccert, &ckey, "collector-1", revoked).unwrap();
        assert!(handshake(server_cfg.clone(), client_cfg).await.is_err(), "foreign cluster must be rejected");

        // Revoked serial: same cluster, but the serial is refused.
        let (ccert, ckey) = client_cert(&pki.ca, "c-test", "node-b", AgentRole::Worker);
        let der = pki::pem_to_der(&ccert).unwrap();
        let serial = parse_peer_identity(&der).unwrap().serial;
        let mut crl = RevocationList::empty();
        crl.revoke(&serial).unwrap();
        let revoked = Arc::new(crl);
        let server_cfg = channel_server_config(
            pki.ca.cert_pem(),
            &pki.server_cert,
            &pki.server_key,
            "c-test",
            revoked.clone(),
        )
        .unwrap();
        let client_cfg = channel_client_config(pki.ca.cert_pem(), &ccert, &ckey, "collector-1", revoked).unwrap();
        assert!(handshake(server_cfg, client_cfg).await.is_err(), "revoked cert must be rejected");
    }

    #[tokio::test]
    async fn client_rejects_wrong_collector_identity() {
        let pki = test_pki("c-test");
        let (ccert, ckey) = client_cert(&pki.ca, "c-test", "node-b", AgentRole::Worker);
        let revoked = Arc::new(RevocationList::empty());
        let server_cfg = channel_server_config(
            pki.ca.cert_pem(),
            &pki.server_cert,
            &pki.server_key,
            "c-test",
            revoked.clone(),
        )
        .unwrap();
        // Expecting a different collector agent id than the server cert's.
        let client_cfg = channel_client_config(pki.ca.cert_pem(), &ccert, &ckey, "collector-2", revoked).unwrap();
        assert!(handshake(server_cfg, client_cfg).await.is_err(), "wrong collector must be rejected");
    }

    #[tokio::test]
    async fn bootstrap_pin_accepts_the_right_ca_only() {
        let pki = test_pki("c-test");
        // Server chain includes the CA so the pinned verifier can find it.
        let server_cert_chain = format!("{}{}", pki.server_cert, pki.ca.cert_pem());
        let server_cfg =
            bootstrap_server_config(&server_cert_chain, &pki.server_key).unwrap();

        let pin = pki.ca.fingerprint_sha256_hex();
        let client_cfg = bootstrap_client_config(&pin).unwrap();
        assert!(handshake(server_cfg.clone(), client_cfg).await.is_ok(), "correct pin must connect");

        let bad_pin = hex_sha256(b"not the ca");
        let client_cfg = bootstrap_client_config(&bad_pin).unwrap();
        assert!(handshake(server_cfg, client_cfg).await.is_err(), "wrong pin must fail");
    }

    /// Platform API servers present a CN-only certificate (no cluster O/OU):
    /// the pinned verifier must accept it when the chain carries the pinned
    /// CA, and refuse a wrong pin or a chain without the CA.
    #[tokio::test]
    async fn platform_pin_accepts_a_server_cert_without_cluster_identity() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
            PKCS_ECDSA_P256_SHA256,
        };

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "amiterra platform-ca");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params =
            CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "channel.amiterra.io");
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let server = |chain: &str| {
            Arc::new(
                ServerConfig::builder_with_provider(provider())
                    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        parse_cert_chain(chain).unwrap(),
                        parse_private_key(&srv_key.serialize_pem()).unwrap(),
                    )
                    .unwrap(),
            )
        };

        let pin = hex_sha256(ca_cert.der().as_ref());
        let full_chain = format!("{}{}", srv_cert.pem(), ca_cert.pem());
        let client_cfg = platform_client_config(&[pin.clone()]).unwrap();
        assert!(
            handshake(server(&full_chain), client_cfg).await.is_ok(),
            "pinned CA in the chain must connect"
        );

        let client_cfg = platform_client_config(&[hex_sha256(b"not the ca")]).unwrap();
        assert!(
            handshake(server(&full_chain), client_cfg).await.is_err(),
            "wrong pin must fail"
        );

        let client_cfg = platform_client_config(&[pin]).unwrap();
        assert!(
            handshake(server(&srv_cert.pem()), client_cfg).await.is_err(),
            "a chain without the pinned CA must fail"
        );

        assert!(platform_client_config(&[]).is_err(), "empty pinset must refuse");
    }
}
