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

pub struct TestPki {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl TestPki {
    pub fn generate() -> Result<Self, Box<dyn std::error::Error>> {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let cert = CertificateDer::from(generated.cert);
        let key = PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
        Ok(Self { cert, key })
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Start a server endpoint on `addr`. Returns the endpoint and a JoinHandle-like task future.
pub async fn spawn_server(
    addr: SocketAddr,
    server_key: SigningKey,
    enrolled_device: [u8; 32],
    now: u64,
) -> Result<(Endpoint, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let pki = TestPki::generate()?;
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
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// Connect, authenticate with the device key, and send one keepalive/datagram expecting an echo.
pub async fn run_client(
    server_addr: SocketAddr,
    device_key: &SigningKey,
    datagram: &[u8],
) -> Result<AuthOutcome, Box<dyn std::error::Error>> {
    let mut client_crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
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
        let (endpoint, _h) = spawn_server("127.0.0.1:0".parse().unwrap(), server_key, device_pub, now_ms()).await.unwrap();
        let addr = endpoint.local_addr().unwrap();
        let mut header = DatagramHeader::default();
        header.family = AddressFamily::Keepalive;
        let mut raw = Vec::new();
        Datagram::encode(&header, &[], &mut raw).unwrap();
        let result = run_client(addr, &device_key, &raw).await.unwrap();
        assert!(matches!(result, AuthOutcome::Accepted { reply } if reply.session_id == 1));
        endpoint.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn server_rejects_unknown_device() {
        rustls::crypto::ring::default_provider().install_default().ok();
        let server_key = key(1);
        let stranger = key(9);
        let (endpoint, _h) = spawn_server("127.0.0.1:0".parse().unwrap(), server_key, verifying_key_bytes(&key(7)), now_ms()).await.unwrap();
        let addr = endpoint.local_addr().unwrap();
        let result = run_client(addr, &stranger, &[]).await.unwrap();
        assert!(matches!(result, AuthOutcome::Rejected { .. }));
        endpoint.close(0u32.into(), b"done");
    }

}
