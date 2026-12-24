//! SATURN reference node: QUIC v1 / TLS 1.3 transport, channel-bound Ed25519 authentication,
//! datagram echo server/client (M2), and authenticated SOCKS5-over-QUIC TCP proxy (M3).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, ServerConfig, TransportConfig};
use rand_core::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use saturn_core::auth::{sign_auth, verifying_key_bytes};
use saturn_core::control::{AuthRequest, ControlMessage, MAX_CONTROL_FRAME};
use saturn_core::session::{AuthOutcome, AuthServer};
use saturn_core::{ALPN, PROTOCOL_VERSION, SATURN_AUTH_REJECT_CODE, TLS_CHANNEL_BINDING_LABEL};
use tokio::sync::{Mutex, Semaphore};

pub mod admin_api;
pub mod client_proxy;
pub mod config;
pub mod decoy;
pub mod events;
pub mod proxy;
pub mod relay;
pub mod server;
pub mod tcp_mux;
pub mod tls;
pub mod tun;
pub mod tunnel;

pub use proxy::{
    spawn_proxy_server, spawn_proxy_server_with_config, start_socks_proxy,
    start_socks_proxy_with_config, ProxyClientConfig, ProxyServerConfig, SocksProxy,
};
pub use server::{start_saturn_server, RunningServer};

pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub const DEFAULT_SNI: &str = "saturn";

pub(crate) struct TestPki {
    pub(crate) cert: CertificateDer<'static>,
    pub(crate) key: PrivatePkcs8KeyDer<'static>,
}

impl TestPki {
    /// Build a deterministic self-signed certificate for a server identity key.
    ///
    /// The certificate's Ed25519 public key is the server's SATURN identity key, so a
    /// client that pins the certificate also pins the identity that signs enrollment grants.
    pub(crate) fn from_signing_key(
        server_key: &SigningKey,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        const ED25519_PKCS8_PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut pkcs8 = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32);
        pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
        pkcs8.extend_from_slice(&server_key.to_bytes());
        let key = PrivatePkcs8KeyDer::from(pkcs8);
        let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ED25519)?;
        let mut params = rcgen::CertificateParams::new(vec![DEFAULT_SNI.to_string()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, DEFAULT_SNI);
        // Fixed deterministic validity window keeps cert DER stable for a given server key.
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let cert = params.self_signed(&key_pair)?;
        let cert = CertificateDer::from(cert.der().to_vec());
        Ok(Self { cert, key })
    }
}

/// Return the deterministic TLS certificate for a server identity key.
pub fn server_certificate(
    server_key: &SigningKey,
) -> Result<CertificateDer<'static>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(TestPki::from_signing_key(server_key)?.cert)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn build_transport_config(datagram_buf: Option<usize>) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    cfg.keep_alive_interval(Some(DEFAULT_KEEPALIVE_INTERVAL));
    if let Ok(idle) = DEFAULT_IDLE_TIMEOUT.try_into() {
        cfg.max_idle_timeout(Some(idle));
    }
    if let Some(size) = datagram_buf {
        cfg.datagram_receive_buffer_size(Some(size));
    }
    cfg
}

/// Returns the `ring` crypto provider for pure-C/no-CMake static cross-compilation.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) fn build_server_config(
    server_key: &SigningKey,
    datagram_buf: Option<usize>,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let pki = TestPki::from_signing_key(server_key)?;
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![pki.cert], PrivateKeyDer::Pkcs8(pki.key))?;
    server_crypto.alpn_protocols = vec![ALPN.to_vec()];
    let quic_server = QuicServerConfig::try_from(server_crypto)?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server));
    server_config.transport_config(Arc::new(build_transport_config(datagram_buf)));
    Ok(server_config)
}

pub(crate) fn build_client_endpoint(
    server_addr: SocketAddr,
    pinned_server_cert: &CertificateDer<'static>,
) -> Result<Endpoint, Box<dyn std::error::Error + Send + Sync>> {
    let provider = ring_provider();
    let pinned = PinnedServerVerification {
        pinned_cert: pinned_server_cert.clone(),
        supported: provider.signature_verification_algorithms,
    };
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![ALPN.to_vec()];
    let quic_client = QuicClientConfig::try_from(client_crypto)?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(Arc::new(build_transport_config(Some(1350 * 64))));

    let bind_addr = match server_addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mut endpoint = Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}

pub(crate) fn export_channel_binding(
    conn: &Connection,
) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, TLS_CHANNEL_BINDING_LABEL, &[])
        .map_err(|_| "failed to export TLS channel binding material")?;
    Ok(out)
}

pub(crate) fn random_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    nonce
}

pub(crate) async fn read_control_frame(recv: &mut RecvStream) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 5];
    recv.read_exact(&mut prefix).await.ok()?;
    let len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    if len > MAX_CONTROL_FRAME {
        return None;
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.ok()?;
    let mut frame = Vec::with_capacity(5 + len);
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(&payload);
    Some(frame)
}

pub(crate) async fn send_auth_reject_and_close(
    conn: &Connection,
    send: &mut quinn::SendStream,
    reply: saturn_core::AuthReject,
) {
    let mut out = Vec::new();
    if ControlMessage::AuthReject(reply).encode(&mut out).is_ok() {
        let _ = send.write_all(&out).await;
        let _ = send.finish();
        // Give the peer a brief window to read the AuthReject frame before CONNECTION_CLOSE.
        let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
    }
    conn.close(SATURN_AUTH_REJECT_CODE.into(), b"auth rejected");
}

/// Start a datagram echo server endpoint on `addr` (M2 reference server).
pub async fn spawn_server(
    addr: SocketAddr,
    server_key: SigningKey,
    enrolled_device: [u8; 32],
    now: u64,
) -> Result<(Endpoint, tokio::task::JoinHandle<()>), Box<dyn std::error::Error + Send + Sync>> {
    let server_config = build_server_config(&server_key, Some(1350 * 64))?;
    let endpoint = Endpoint::server(server_config, addr)?;

    let mut auth = AuthServer::new(&server_key, 120_000);
    let grant = saturn_core::EnrollmentGrant::issue(
        &server_key,
        enrolled_device,
        now.saturating_add(300_000),
        random_nonce(),
    );
    auth.enroll(&grant, now)?;

    let auth = Arc::new(Mutex::new(auth));
    let conn_limit = Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS));
    let task_endpoint = endpoint.clone();
    let handle = tokio::spawn(async move {
        while let Some(incoming) = task_endpoint.accept().await {
            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                incoming.refuse();
                continue;
            };
            let auth = auth.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let conn = match tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, incoming).await {
                    Ok(Ok(conn)) => conn,
                    _ => return,
                };
                let binding = match export_channel_binding(&conn) {
                    Ok(b) => b,
                    Err(_) => return,
                };
                let Ok(Ok((mut send, mut recv))) =
                    tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.accept_bi()).await
                else {
                    return;
                };
                let Ok(Some(buf)) =
                    tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, read_control_frame(&mut recv))
                        .await
                else {
                    return;
                };
                let Ok(ControlMessage::AuthRequest(req)) = ControlMessage::decode(&buf) else {
                    conn.close(SATURN_AUTH_REJECT_CODE.into(), b"invalid auth frame");
                    return;
                };
                let outcome = auth.lock().await.handle_auth(&req, &binding, now_ms());
                match outcome {
                    AuthOutcome::Accepted { reply } => {
                        let mut out = Vec::new();
                        if ControlMessage::AuthOk(reply).encode(&mut out).is_err() {
                            return;
                        }
                        if send.write_all(&out).await.is_err() {
                            return;
                        }
                        let _ = send.finish();
                    }
                    AuthOutcome::Rejected { reply } => {
                        send_auth_reject_and_close(&conn, &mut send, reply).await;
                        return;
                    }
                }
                while let Ok(dg) = conn.read_datagram().await {
                    let _ = conn.send_datagram(dg);
                }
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
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if end_entity.as_ref() == self.pinned_cert.as_ref() {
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

/// Connect to a server whose TLS certificate equals `pinned_server_cert`, authenticate with the
/// device key bound to the TLS 1.3 session, and send one datagram expecting an echo.
pub async fn run_client(
    server_addr: SocketAddr,
    device_key: &SigningKey,
    pinned_server_cert: &CertificateDer<'static>,
    datagram: &[u8],
) -> Result<AuthOutcome, Box<dyn std::error::Error + Send + Sync>> {
    let endpoint = build_client_endpoint(server_addr, pinned_server_cert)?;
    let conn = tokio::time::timeout(
        DEFAULT_HANDSHAKE_TIMEOUT,
        endpoint.connect(server_addr, DEFAULT_SNI)?,
    )
    .await??;
    let binding = export_channel_binding(&conn)?;
    let (mut send, mut recv) =
        tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.open_bi()).await??;

    let nonce = random_nonce();
    let ts = now_ms();
    let pubkey = verifying_key_bytes(device_key);
    let req = AuthRequest {
        version: PROTOCOL_VERSION,
        device_pubkey: pubkey,
        session_nonce: nonce,
        timestamp_ms: ts,
        signature: sign_auth(device_key, PROTOCOL_VERSION, &nonce, ts, &binding),
    };
    let mut out = Vec::new();
    ControlMessage::AuthRequest(req).encode(&mut out)?;
    send.write_all(&out).await?;
    send.finish()?;

    let resp_bytes = tokio::time::timeout(
        DEFAULT_HANDSHAKE_TIMEOUT,
        recv.read_to_end(MAX_CONTROL_FRAME + 5),
    )
    .await??;
    let resp = ControlMessage::decode(&resp_bytes)?;
    let outcome = match resp {
        ControlMessage::AuthOk(reply) => AuthOutcome::Accepted { reply },
        ControlMessage::AuthReject(reply) => AuthOutcome::Rejected { reply },
        other => return Err(format!("unexpected auth reply: {other:?}").into()),
    };
    if matches!(outcome, AuthOutcome::Rejected { .. }) {
        endpoint.close(0u32.into(), b"done");
        return Ok(outcome);
    }
    conn.send_datagram(datagram.to_vec().into())?;
    let echoed = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram()).await??;
    endpoint.close(0u32.into(), b"done");
    if echoed.as_ref() != datagram {
        return Err("echo mismatch".into());
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use saturn_core::datagram::{AddressFamily, Datagram, DatagramHeader};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[tokio::test]
    async fn server_accepts_enrolled_device_and_echoes_datagram() {
        let server_key = key(1);
        let device_key = key(7);
        let device_pub = verifying_key_bytes(&device_key);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _h) = spawn_server(
            "127.0.0.1:0".parse().unwrap(),
            server_key,
            device_pub,
            now_ms(),
        )
        .await
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let header = DatagramHeader {
            family: AddressFamily::Keepalive,
            ..DatagramHeader::default()
        };
        let mut raw = Vec::new();
        Datagram::encode(&header, &[], &mut raw).unwrap();
        let result = run_client(addr, &device_key, &pinned, &raw).await.unwrap();
        assert!(matches!(result, AuthOutcome::Accepted { reply } if reply.session_id == 1));
        endpoint.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn server_rejects_unknown_device_and_closes_without_echoing() {
        let server_key = key(1);
        let stranger = key(9);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _h) = spawn_server(
            "127.0.0.1:0".parse().unwrap(),
            server_key,
            verifying_key_bytes(&key(7)),
            now_ms(),
        )
        .await
        .unwrap();
        let addr = endpoint.local_addr().unwrap();

        // Direct test ensures a rejected peer cannot sneak datagrams into the echo loop.
        let client_ep = build_client_endpoint(addr, &pinned).unwrap();
        let conn = client_ep.connect(addr, DEFAULT_SNI).unwrap().await.unwrap();
        let binding = export_channel_binding(&conn).unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let nonce = random_nonce();
        let ts = now_ms();
        let req = AuthRequest {
            version: PROTOCOL_VERSION,
            device_pubkey: verifying_key_bytes(&stranger),
            session_nonce: nonce,
            timestamp_ms: ts,
            signature: sign_auth(&stranger, PROTOCOL_VERSION, &nonce, ts, &binding),
        };
        let mut out = Vec::new();
        ControlMessage::AuthRequest(req).encode(&mut out).unwrap();
        // Send AuthRequest in two chunks to also verify framed control decoding.
        send.write_all(&out[..3]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        send.write_all(&out[3..]).await.unwrap();
        send.finish().unwrap();

        let resp_bytes = recv.read_to_end(MAX_CONTROL_FRAME + 5).await.unwrap();
        assert!(matches!(
            ControlMessage::decode(&resp_bytes).unwrap(),
            ControlMessage::AuthReject(_)
        ));
        let _ = conn.send_datagram(vec![1, 2, 3, 4].into());
        let echo = tokio::time::timeout(Duration::from_millis(400), conn.read_datagram()).await;
        assert!(
            !matches!(echo, Ok(Ok(_))),
            "rejected client must never receive echoed datagrams"
        );

        client_ep.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn server_certificate_is_deterministic_and_bound_to_identity() {
        let server_key = key(1);
        let first = server_certificate(&server_key).unwrap();
        let second = server_certificate(&server_key).unwrap();
        assert_eq!(first.as_ref(), second.as_ref());
        assert_ne!(
            first.as_ref(),
            server_certificate(&key(2)).unwrap().as_ref()
        );
    }

    #[tokio::test]
    async fn client_rejects_mismatched_pinned_certificate() {
        let server_key = key(1);
        let device_key = key(7);
        let wrong_pin = server_certificate(&key(2)).unwrap();
        let (endpoint, _h) = spawn_server(
            "127.0.0.1:0".parse().unwrap(),
            server_key,
            verifying_key_bytes(&device_key),
            now_ms(),
        )
        .await
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let result = run_client(addr, &device_key, &wrong_pin, &[]).await;
        assert!(
            result.is_err(),
            "handshake must fail against an unpinned certificate"
        );
        endpoint.close(0u32.into(), b"done");
    }
}
