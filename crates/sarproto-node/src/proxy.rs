//! SARPROTO SOCKS5-over-QUIC proxy (M3 bootstrap for TCP traffic).
//!
//! Control stream: control `AuthRequest` → `AuthReply`. Every subsequent QUIC bi-stream carries
//! one proxied TCP flow preceded by a compact target header:
//! `atyp:u8 | (len:u8 + domain | ipv4[4]) | port:u16(be)`.

use std::net::SocketAddr;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sarproto_core::auth::{sign_auth, verifying_key_bytes};
use sarproto_core::control::{AuthRequest, ControlMessage};
use sarproto_core::session::{AuthOutcome, AuthServer};
use sarproto_core::{ALPN, PROTOCOL_VERSION};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use crate::{now_ms, PinnedServerVerification, TestPki};

const ATYP_DOMAIN: u8 = 1;
const ATYP_IPV4: u8 = 3;

/// Spawn a proxy server: QUIC + auth + stream-to-TCP forwarding.
pub async fn spawn_proxy_server(
    addr: SocketAddr,
    server_key: SigningKey,
    enrolled_device: [u8; 32],
    now: u64,
) -> Result<(Endpoint, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let pki = TestPki::from_signing_key(&server_key)?;
    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![pki.cert().clone()], PrivateKeyDer::Pkcs8(pki.key.clone_key()))?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let quic = QuicServerConfig::try_from(crypto)?;
    let cfg = ServerConfig::with_crypto(Arc::new(quic));
    let endpoint = Endpoint::server(cfg, addr)?;
    let mut auth = AuthServer::new(&server_key, 120_000);
    let grant = sarproto_core::EnrollmentGrant::issue(&server_key, enrolled_device, now + 300_000, [1u8; 16]);
    auth.enroll(&grant, now).ok();
    let auth = Arc::new(Mutex::new(auth));
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let auth = auth.clone();
            let _ = incoming.await.map(|conn| {
                tokio::spawn(async move {
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                    let Some(frame) = read_control_frame(&mut recv).await else { return };
                    let Ok(ControlMessage::AuthRequest(req)) = ControlMessage::decode(&frame) else { return };
                    let outcome = auth.lock().await.handle_auth(&req, now_ms());
                    let reply = match outcome {
                        AuthOutcome::Accepted { reply } => ControlMessage::AuthOk(reply),
                        AuthOutcome::Rejected { reply } => {
                            let mut out = Vec::new();
                            let _ = ControlMessage::AuthReject(reply).encode(&mut out);
                            let _ = send.write_all(&out).await;
                            let _ = send.finish();
                            return;
                        }
                    };
                    let mut out = Vec::new();
                    let _ = reply.encode(&mut out);
                    if send.write_all(&out).await.is_err() { return; }
                    let _ = send.finish();
                    // Control stream is done; accept proxy streams.
                    while let Ok((mut psend, mut precv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let _ = handle_target_stream(&mut psend, &mut precv).await;
                        });
                    }
                });
            });
        }
    });
    Ok((endpoint, task))
}

async fn read_control_frame(recv: &mut RecvStream) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 5];
    recv.read_exact(&mut prefix).await.ok()?;
    let len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    if len > 64 * 1024 { return None; }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.ok()?;
    let mut frame = Vec::with_capacity(5 + len);
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(&payload);
    Some(frame)
}

async fn read_target(recv: &mut RecvStream) -> Result<(String, u16), std::io::Error> {
    let atyp = recv.read_u8().await?;
    let host = match atyp {
        ATYP_DOMAIN => {
            let len = recv.read_u8().await? as usize;
            let mut buf = vec![0u8; len];
            recv.read_exact(&mut buf).await.map_err(|e| std::io::Error::other(e.to_string()))?;
            String::from_utf8(buf).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "domain utf-8"))?
        }
        ATYP_IPV4 => {
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf).await.map_err(|e| std::io::Error::other(e.to_string()))?;
            format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3])
        }
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "unsupported address type")),
    };
    let port = recv.read_u16().await?;
    Ok((host, port))
}

async fn write_target(send: &mut SendStream, host: &str, port: u16) -> Result<(), std::io::Error> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        send.write_u8(ATYP_IPV4).await?;
        send.write_all(&ip.octets()).await?;
    } else {
        let bytes = host.as_bytes();
        if bytes.len() > 255 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "host too long")); }
        send.write_u8(ATYP_DOMAIN).await?;
        send.write_u8(bytes.len() as u8).await?;
        send.write_all(bytes).await?;
    }
    send.write_u16(port).await
}

async fn handle_target_stream(send: &mut SendStream, recv: &mut RecvStream) -> Result<(), std::io::Error> {
    let (host, port) = read_target(recv).await?;
    let mut tcp = TcpStream::connect((host.as_str(), port)).await?;
    let (mut tr, mut tw) = tcp.split();
    let up = tokio::io::copy(&mut tr, send);
    let mut down = tokio::io::copy(recv, &mut tw);
    let _ = tokio::try_join!(up, down);
    Ok(())
}

/// A running local SOCKS5 listener backed by a QUIC connection.
pub struct SocksProxy {
    pub local_addr: SocketAddr,
    pub endpoint: Endpoint,
    pub task: tokio::task::JoinHandle<()>,
}

/// Authenticate to `server_addr` and start a local SOCKS5 listener on `listen_addr`.
pub async fn start_socks_proxy(
    server_addr: SocketAddr,
    device_key: SigningKey,
    pinned_server_cert: &CertificateDer<'static>,
    listen_addr: SocketAddr,
) -> Result<SocksProxy, Box<dyn std::error::Error>> {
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
    authenticate(&conn, &device_key).await?;

    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let conn = conn.clone();
            tokio::spawn(async move {
                let _ = handle_socks_client(stream, conn).await;
            });
        }
    });
    Ok(SocksProxy { local_addr, endpoint, task })
}

async fn authenticate(conn: &Connection, device_key: &SigningKey) -> Result<(), Box<dyn std::error::Error>> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let nonce = [7u8; 16];
    let ts = now_ms();
    let req = AuthRequest {
        version: PROTOCOL_VERSION,
        device_pubkey: verifying_key_bytes(device_key),
        session_nonce: nonce,
        timestamp_ms: ts,
        signature: sign_auth(device_key, PROTOCOL_VERSION, &nonce, ts),
    };
    let mut out = Vec::new();
    ControlMessage::AuthRequest(req).encode(&mut out)?;
    send.write_all(&out).await?;
    send.finish()?;
    let resp_bytes = recv.read_to_end(64 * 1024).await?;
    match ControlMessage::decode(&resp_bytes)? {
        ControlMessage::AuthOk(_) => Ok(()),
        ControlMessage::AuthReject(reject) => Err(format!("auth rejected: {:?}", reject.reason).into()),
        other => Err(format!("unexpected auth reply: {other:?}").into()),
    }
}

async fn handle_socks_client(mut local: TcpStream, conn: Connection) -> Result<(), std::io::Error> {
    let ver = local.read_u8().await?;
    let nmethods = local.read_u8().await?;
    let mut methods = vec![0u8; nmethods as usize];
    local.read_exact(&mut methods).await?;
    if ver != 5 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "not socks5"));
    }
    local.write_all(&[5, 0]).await?;
    let mut head = [0u8; 4];
    local.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 1 {
        local.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let (host, port) = match head[3] {
        1 => {
            let mut ip = [0u8; 4];
            local.read_exact(&mut ip).await?;
            (format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]), local.read_u16().await?)
        }
        3 => {
            let len = local.read_u8().await? as usize;
            let mut buf = vec![0u8; len];
            local.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "domain"))?;
            (host, local.read_u16().await?)
        }
        _ => {
            local.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };

    let (mut send, mut recv) = conn.open_bi().await?;
    write_target(&mut send, &host, port).await?;
    local.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;

    let (mut lr, mut lw) = local.into_split();
    let up = async move {
        let _ = tokio::io::copy(&mut lr, &mut send).await;
        let _ = send.finish();
    };
    let down = async move {
        let _ = tokio::io::copy(&mut recv, &mut lw).await;
    };
    tokio::join!(up, down);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server_certificate;
    use ed25519_dalek::SigningKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }

    #[tokio::test]
    async fn socks_proxy_forwards_tcp_through_quic() {
        rustls::crypto::ring::default_provider().install_default().ok();
        // Local echo target.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let server_key = key(1);
        let device_key = key(7);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _server_task) = spawn_proxy_server(
            "127.0.0.1:0".parse().unwrap(),
            server_key,
            verifying_key_bytes(&device_key),
            now_ms(),
        ).await.unwrap();
        let server_addr = endpoint.local_addr().unwrap();
        let proxy = start_socks_proxy(server_addr, device_key, &pinned, "127.0.0.1:0".parse().unwrap()).await.unwrap();
        let socks_addr = proxy.local_addr;

        let mut client = TcpStream::connect(socks_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [5, 0]);

        let ip = match echo_addr.ip() { std::net::IpAddr::V4(v4) => v4.octets(), _ => unreachable!() };
        client.write_all(&[5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3]]).await.unwrap();
        client.write_all(&echo_addr.port().to_be_bytes()).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[5, 0]);

        client.write_all(b"hello through sarproto").await.unwrap();
        let mut buf = vec![0u8; 22];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello through sarproto");

        proxy.endpoint.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
        echo_task.abort();
    }
}
