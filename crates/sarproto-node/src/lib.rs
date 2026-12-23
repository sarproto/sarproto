//! SARPROTO M2 reference node: QUIC transport + authenticated control stream + datagram echo.
//!
//! This is a bootstrapping transport proof, not the final tunnel: data plane currently echoes
//! datagrams instead of forwarding IP packets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use sarproto_core::auth::{sign_auth, verifying_key_bytes};
use sarproto_core::control::{AuthRequest, ControlMessage};
use sarproto_core::datagram::{AddressFamily, Datagram, DatagramHeader};
use sarproto_core::session::{AuthOutcome, AuthServer};
use tokio::sync::Mutex;
use sarproto_core::{PROTOCOL_VERSION, ALPN};

pub mod proxy;
pub use proxy::spawn_proxy_server;

pub(crate) struct TestPki {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl TestPki {
    /// Build a deterministic self-signed certificate for a server identity key.
    ///
    /// The certificate's Ed25519 public key is the server's SARPROTO identity key, so a
    /// client that pins the certificate also pins the identity that signs enrollment grants.
    pub(crate) fn from_signing_key(server_key: &SigningKey) -> Result<Self, Box<dyn std::error::Error>> {
        const ED25519_PKCS8_PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut pkcs8 = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32);
        pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
        pkcs8.extend_from_slice(&server_key.to_bytes());
        let key = PrivatePkcs8KeyDer::from(pkcs8);
        let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ED25519)?;
        let params = rcgen::CertificateParams::new(vec!["sarproto".to_string()])?;
        let cert = params.self_signed(&key_pair)?;
        let cert = CertificateDer::from(cert.der().to_vec());
        Ok(Self { cert, key })
    }

    pub(crate) fn cert(&self) -> &CertificateDer<'static> {
        &self.cert
    }
}

/// Return the deterministic TLS certificate for a server identity key.
pub fn server_certificate(
    server_key: &SigningKey,
) -> Result<CertificateDer<'static>, Box<dyn std::error::Error>> {
    Ok(TestPki::from_signing_key(server_key)?.cert)
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Start a server endpoint on `addr`. Returns the endpoint and a JoinHandle-like task future.
pub async fn spawn_server(
    addr: SocketAddr,
    server_key: SigningKey,
    enrolled_device: [u8; 32],
    now: u64,
) -> Result<(Endpoint, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let pki = TestPki::from_signing_key(&server_key)?;
    let mut server_crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![pki.cert.clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(pki.key.clone_key()))?;
    server_crypto.alpn_protocols = vec![ALPN.to_vec()];
    let quic_server = QuicServerConfig::try_from(server_crypto)?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server));
    Arc::get_mut(&mut server_config.transport).unwrap().datagram_receive_buffer_size(Some(1350 * 64));
    let endpoint = Endpoint::server(server_config, addr)?;

    let mut auth = AuthServer::new(&server_key, 120_000);
    // Enroll the test device by constructing a grant via the server key.
    let grant = sarproto_core::EnrollmentGrant::issue(&server_key, enrolled_device, now + 300_000, [1u8; 16]);
    auth.enroll(&grant, now).ok();

    let auth = Arc::new(Mutex::new(auth));
    let task_endpoint = endpoint.clone();
    let handle = tokio::spawn(async move {
        while let Some(incoming) = task_endpoint.accept().await {
            let auth = auth.clone();
            let _ = incoming.await.map(|conn| {
                tokio::spawn(async move {
                    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut buf = Vec::new();
                        if let Ok(Some(chunk)) = recv.read_chunk(64 * 1024, true).await {
                            buf.extend_from_slice(&chunk.bytes);
                        }
                        if let Ok(ControlMessage::AuthRequest(req)) = ControlMessage::decode(&buf) {
                            let outcome = auth.lock().await.handle_auth(&req, now_ms());
                            let reply = match outcome {
                                AuthOutcome::Accepted { reply } => ControlMessage::AuthOk(reply),
                                AuthOutcome::Rejected { reply } => ControlMessage::AuthReject(reply),
                            };
                            let mut out = Vec::new();
                            let _ = reply.encode(&mut out);
                            let _ = send.write_all(&out).await;
                            let _ = send.finish();
                            if matches!(ControlMessage::decode(&buf), Ok(ControlMessage::AuthRequest(_))) {
                                loop {
                                    match conn.read_datagram().await {
                                        Ok(dg) => {
                                            let _ = conn.send_datagram(dg);
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                    }
                });
            });
        }
    });
    Ok((endpoint, handle))
}

#[derive(Debug)]
pub(crate) struct PinnedServerVerification {
    pub(crate) pinned_cert: CertificateDer<'static>,
    pub(crate) supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServerVerification {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, RustlsError> {
        if end_entity.as_ref() == self.pinned_cert.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
        }
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Connect to a server whose TLS certificate equals `pinned_server_cert`, authenticate with the
/// device key, and send one keepalive/datagram expecting an echo.
pub async fn run_client(
    server_addr: SocketAddr,
    device_key: &SigningKey,
    pinned_server_cert: &CertificateDer<'static>,
    datagram: &[u8],
) -> Result<AuthOutcome, Box<dyn std::error::Error>> {
    let pinned = PinnedServerVerification {
        pinned_cert: pinned_server_cert.clone(),
        supported: rustls::crypto::ring::default_provider().signature_verification_algorithms,
    };
    let mut client_crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![ALPN.to_vec()];
    let quic_client = QuicClientConfig::try_from(client_crypto)?;
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(quic_client)));
    let conn = endpoint.connect(server_addr, "localhost")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    let nonce = [7u8; 16];
    let ts = now_ms();
    let pubkey = verifying_key_bytes(device_key);
    let req = AuthRequest {
        version: PROTOCOL_VERSION,
        device_pubkey: pubkey,
        session_nonce: nonce,
        timestamp_ms: ts,
        signature: sign_auth(device_key, PROTOCOL_VERSION, &nonce, ts),
    };
    let mut out = Vec::new();
    ControlMessage::AuthRequest(req).encode(&mut out)?;
    send.write_all(&out).await?;
    send.finish()?;

    let resp_bytes = recv.read_to_end(64 * 1024).await?;
    let resp = ControlMessage::decode(&resp_bytes)?;
    let outcome = match resp {
        ControlMessage::AuthOk(reply) => AuthOutcome::Accepted { reply },
        ControlMessage::AuthReject(reply) => AuthOutcome::Rejected { reply },
        other => return Err(format!("unexpected auth reply: {other:?}").into()),
    };
    if matches!(outcome, AuthOutcome::Rejected { .. }) {
        return Ok(outcome);
    }
    conn.send_datagram(datagram.to_vec().into())?;
    let echoed = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read_datagram()).await??;
    if echoed.as_ref() != datagram {
        return Err("echo mismatch".into());
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[tokio::test]
    async fn server_accepts_enrolled_device_and_echoes_datagram() {
        rustls::crypto::ring::default_provider().install_default().ok();
        let server_key = key(1);
        let device_key = key(7);
        let device_pub = verifying_key_bytes(&device_key);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _h) = spawn_server("127.0.0.1:0".parse().unwrap(), server_key, device_pub, now_ms()).await.unwrap();
        let addr = endpoint.local_addr().unwrap();
        let mut header = DatagramHeader::default();
        header.family = AddressFamily::Keepalive;
        let mut raw = Vec::new();
        Datagram::encode(&header, &[], &mut raw).unwrap();
        let result = run_client(addr, &device_key, &pinned, &raw).await.unwrap();
        assert!(matches!(result, AuthOutcome::Accepted { reply } if reply.session_id == 1));
        endpoint.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn server_rejects_unknown_device() {
        rustls::crypto::ring::default_provider().install_default().ok();
        let server_key = key(1);
        let stranger = key(9);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _h) = spawn_server("127.0.0.1:0".parse().unwrap(), server_key, verifying_key_bytes(&key(7)), now_ms()).await.unwrap();
        let addr = endpoint.local_addr().unwrap();
        let result = run_client(addr, &stranger, &pinned, &[]).await.unwrap();
        assert!(matches!(result, AuthOutcome::Rejected { .. }));
        endpoint.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn server_certificate_is_deterministic_and_bound_to_identity() {
        let server_key = key(1);
        let first = server_certificate(&server_key).unwrap();
        let second = server_certificate(&server_key).unwrap();
        assert_eq!(first.as_ref(), second.as_ref());
        assert_ne!(first.as_ref(), server_certificate(&key(2)).unwrap().as_ref());
    }

    #[tokio::test]
    async fn client_rejects_mismatched_pinned_certificate() {
        rustls::crypto::ring::default_provider().install_default().ok();
        let server_key = key(1);
        let device_key = key(7);
        let wrong_pin = server_certificate(&key(2)).unwrap();
        let (endpoint, _h) = spawn_server("127.0.0.1:0".parse().unwrap(), server_key, verifying_key_bytes(&device_key), now_ms()).await.unwrap();
        let addr = endpoint.local_addr().unwrap();
        let result = run_client(addr, &device_key, &wrong_pin, &[]).await;
        assert!(result.is_err(), "handshake must fail against an unpinned certificate");
        endpoint.close(0u32.into(), b"done");
    }

}
