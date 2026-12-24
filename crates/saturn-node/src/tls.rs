//! TLS 1.3 & QUIC transport configuration: PEM cert loading, deterministic Ed25519 certs,
//! SHA-256 certificate pinning, WebPKI verification, and BBR congestion control.

use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig as QuinnClientConfig, ServerConfig as QuinnServerConfig, TransportConfig, VarInt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::{ring_provider, DEFAULT_IDLE_TIMEOUT, DEFAULT_KEEPALIVE_INTERVAL};

/// Compute the SHA-256 digest of a DER-encoded X.509 certificate.
pub fn cert_sha256(cert_der: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    hasher.finalize().into()
}

/// Loaded TLS certificate chain and private key.
#[derive(Clone)]
pub struct TlsIdentity {
    pub certs: Vec<CertificateDer<'static>>,
    pub key_der: Vec<u8>,
    pub key_is_pkcs8: bool,
    pub leaf_sha256: [u8; 32],
}

impl TlsIdentity {
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        if self.key_is_pkcs8 {
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
        } else {
            rustls_pemfile::private_key(&mut BufReader::new(self.key_der.as_slice()))
                .ok()
                .flatten()
                .unwrap_or_else(|| {
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
                })
        }
    }

    pub fn from_pem_files(
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let cert_bytes = std::fs::read(cert_path)?;
        let mut cert_reader = BufReader::new(cert_bytes.as_slice());
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut cert_reader).collect::<Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            return Err("no certificates found in cert_path".into());
        }
        let key_bytes = std::fs::read(key_path)?;
        let mut key_reader = BufReader::new(key_bytes.as_slice());
        let key = rustls_pemfile::private_key(&mut key_reader)?
            .ok_or("no private key found in key_path")?;
        let (key_der, key_is_pkcs8) = match key {
            PrivateKeyDer::Pkcs8(k) => (k.secret_pkcs8_der().to_vec(), true),
            other => {
                let _ = other;
                (key_bytes, false)
            }
        };
        let leaf_sha256 = cert_sha256(certs[0].as_ref());
        Ok(Self {
            certs,
            key_der,
            key_is_pkcs8,
            leaf_sha256,
        })
    }

    /// Generate a deterministic self-signed Ed25519 certificate bound to `server_key`.
    pub fn from_signing_key(
        server_key: &SigningKey,
        sni: &str,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        const ED25519_PKCS8_PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut pkcs8 = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32);
        pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
        pkcs8.extend_from_slice(&server_key.to_bytes());
        let key = PrivatePkcs8KeyDer::from(pkcs8.clone());
        let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ED25519)?;
        let cn = if sni.trim().is_empty() {
            "saturn"
        } else {
            sni.trim()
        };
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let cert = params.self_signed(&key_pair)?;
        let der = cert.der().to_vec();
        let leaf_sha256 = cert_sha256(&der);
        Ok(Self {
            certs: vec![CertificateDer::from(der)],
            key_der: pkcs8,
            key_is_pkcs8: true,
            leaf_sha256,
        })
    }
}

/// Client-side certificate pinning mode.
#[derive(Debug, Clone)]
pub enum ServerCertMode {
    PinnedDer(CertificateDer<'static>),
    PinnedSha256([u8; 32]),
    WebPki,
}

#[derive(Debug)]
struct Sha256PinVerifier {
    expected: [u8; 32],
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Sha256PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = cert_sha256(end_entity.as_ref());
        // Constant-time comparison.
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(self.expected.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

pub fn build_high_perf_transport(
    keepalive: Duration,
    idle_timeout: Duration,
    datagram_buf: Option<usize>,
) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    cfg.keep_alive_interval(Some(keepalive));
    if let Ok(idle) = idle_timeout.try_into() {
        cfg.max_idle_timeout(Some(idle));
    }
    cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
    cfg.receive_window(VarInt::from_u32(16 * 1024 * 1024));
    cfg.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
    cfg.send_window(16 * 1024 * 1024);
    cfg.datagram_receive_buffer_size(datagram_buf.or(Some(1350 * 256)));
    cfg.datagram_send_buffer_size(1350 * 256);
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(512));
    cfg
}

pub fn build_rustls_server_config(
    identity: &TlsIdentity,
    alpns: Vec<Vec<u8>>,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(identity.certs.clone(), identity.private_key())?;
    server_crypto.alpn_protocols = alpns;
    Ok(server_crypto)
}

pub fn build_quic_server_config(
    identity: &TlsIdentity,
    alpns: Vec<Vec<u8>>,
    idle_timeout: Duration,
) -> Result<QuinnServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let rustls_cfg = build_rustls_server_config(identity, alpns)?;
    let quic_server = QuicServerConfig::try_from(rustls_cfg)?;
    let mut cfg = QuinnServerConfig::with_crypto(Arc::new(quic_server));
    cfg.transport_config(Arc::new(build_high_perf_transport(
        DEFAULT_KEEPALIVE_INTERVAL,
        idle_timeout,
        Some(1350 * 256),
    )));
    Ok(cfg)
}

pub fn build_rustls_client_config(
    mode: &ServerCertMode,
    alpns: Vec<Vec<u8>>,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let provider = ring_provider();
    let mut client_crypto = match mode {
        ServerCertMode::PinnedDer(der) => {
            let verifier = crate::PinnedServerVerification {
                pinned_cert: der.clone(),
                supported: provider.signature_verification_algorithms,
            };
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        }
        ServerCertMode::PinnedSha256(digest) => {
            let verifier = Sha256PinVerifier {
                expected: *digest,
                supported: provider.signature_verification_algorithms,
            };
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        }
        ServerCertMode::WebPki => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
    };
    client_crypto.alpn_protocols = alpns;
    Ok(client_crypto)
}

pub fn build_quic_client_config(
    mode: &ServerCertMode,
    alpns: Vec<Vec<u8>>,
    keepalive: Duration,
    idle_timeout: Duration,
) -> Result<QuinnClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let rustls_cfg = build_rustls_client_config(mode, alpns)?;
    let quic_client = QuicClientConfig::try_from(rustls_cfg)?;
    let mut cfg = QuinnClientConfig::new(Arc::new(quic_client));
    cfg.transport_config(Arc::new(build_high_perf_transport(
        keepalive,
        idle_timeout,
        Some(1350 * 256),
    )));
    Ok(cfg)
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn default_idle_timeout() -> Duration {
    DEFAULT_IDLE_TIMEOUT
}
