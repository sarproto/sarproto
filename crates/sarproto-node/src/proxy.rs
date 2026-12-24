//! SARPROTO authenticated SOCKS5-over-QUIC TCP proxy (M3).
//!
//! Control stream (first bidirectional QUIC stream): `AuthRequest` → `AuthOk` / `AuthReject`
//! bound to the TLS 1.3 exporter value. Every subsequent bidirectional QUIC stream carries one
//! proxied TCP connection:
//!   - Client → Server header: `atyp:u8 | addr | port:u16(BE)`
//!     (`atyp`: `0x01` = IPv4[4], `0x03` = len:u8 + UTF-8 domain, `0x04` = IPv6[16])
//!   - Server → Client reply: `status:u8` (`0x00` = OK, RFC 1928 reply codes on failure)
//!   - Followed by full-duplex TCP bytes with proper half-close propagation.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use rustls::pki_types::CertificateDer;
use sarproto_core::auth::{sign_auth, verifying_key_bytes};
use sarproto_core::control::{AuthRequest, ControlMessage, MAX_CONTROL_FRAME};
use sarproto_core::session::{AuthOutcome, AuthServer};
use sarproto_core::{PROTOCOL_VERSION, SAR_AUTH_REJECT_CODE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};

use crate::{
    build_client_endpoint, build_server_config, export_channel_binding, now_ms, random_nonce,
    read_control_frame, send_auth_reject_and_close, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_SNI,
};

// RFC 1928 address types (shared between SOCKS5 and QUIC proxy stream header).
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

// SOCKS5 / proxy stream connect reply codes (RFC 1928 §6).
const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for the SARPROTO proxy server.
#[derive(Debug, Clone)]
pub struct ProxyServerConfig {
    /// Permit forwarding to loopback, private RFC1918, link-local, and ULA targets.
    /// Defaults to `false` to prevent SSRF against internal host/cloud services.
    pub allow_private: bool,
    /// Maximum concurrent authenticated QUIC connections accepted by the server.
    pub max_connections: usize,
    /// Maximum allowed clock skew in milliseconds during `AuthRequest` verification.
    pub max_skew_ms: u64,
}

impl Default for ProxyServerConfig {
    fn default() -> Self {
        Self {
            allow_private: false,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_skew_ms: 120_000,
        }
    }
}

/// Configuration for the local SOCKS5-over-QUIC client proxy.
#[derive(Debug, Clone)]
pub struct ProxyClientConfig {
    /// TLS SNI hostname presented to the server (defaults to `"sarproto"`).
    pub server_name: String,
    /// Maximum concurrent local SOCKS5 TCP connections.
    pub max_local_connections: usize,
}

impl Default for ProxyClientConfig {
    fn default() -> Self {
        Self {
            server_name: DEFAULT_SNI.to_string(),
            max_local_connections: 1024,
        }
    }
}

/// Check whether `ip` is private, loopback, link-local, ULA, unspecified, or multicast.
pub fn is_restricted_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_restricted_ipv4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
        }
    }
}

fn is_restricted_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

/// Spawn a proxy server with default safe config (`allow_private: false`) and one enrolled device.
pub async fn spawn_proxy_server(
    addr: SocketAddr,
    server_key: SigningKey,
    enrolled_device: [u8; 32],
    now: u64,
) -> Result<(Endpoint, tokio::task::JoinHandle<()>), Box<dyn std::error::Error + Send + Sync>> {
    spawn_proxy_server_with_config(
        addr,
        server_key,
        &[enrolled_device],
        now,
        ProxyServerConfig::default(),
    )
    .await
}

/// Spawn a proxy server with explicit config and one or more enrolled device public keys.
pub async fn spawn_proxy_server_with_config(
    addr: SocketAddr,
    server_key: SigningKey,
    enrolled_devices: &[[u8; 32]],
    now: u64,
    config: ProxyServerConfig,
) -> Result<(Endpoint, tokio::task::JoinHandle<()>), Box<dyn std::error::Error + Send + Sync>> {
    let server_cfg = build_server_config(&server_key, None)?;
    let endpoint = Endpoint::server(server_cfg, addr)?;

    let mut auth = AuthServer::new(&server_key, config.max_skew_ms);
    for device_pub in enrolled_devices {
        let grant = sarproto_core::EnrollmentGrant::issue(
            &server_key,
            *device_pub,
            now.saturating_add(300_000),
            random_nonce(),
        );
        auth.enroll(&grant, now)?;
    }

    let auth = Arc::new(Mutex::new(auth));
    let conn_limit = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let allow_private = config.allow_private;
    let ep = endpoint.clone();

    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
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
                let peer = conn.remote_address();
                let binding = match export_channel_binding(&conn) {
                    Ok(b) => b,
                    Err(_) => return,
                };
                let Ok(Ok((mut send, mut recv))) =
                    tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.accept_bi()).await
                else {
                    return;
                };
                let Ok(Some(frame)) =
                    tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, read_control_frame(&mut recv))
                        .await
                else {
                    return;
                };
                let Ok(ControlMessage::AuthRequest(req)) = ControlMessage::decode(&frame) else {
                    conn.close(SAR_AUTH_REJECT_CODE.into(), b"invalid auth frame");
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
                        eprintln!(
                            "sarproto-server: rejected peer {peer}: {:?} ({})",
                            reply.reason, reply.detail
                        );
                        send_auth_reject_and_close(&conn, &mut send, reply).await;
                        return;
                    }
                }
                while let Ok((psend, precv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        if let Err(err) = handle_target_stream(psend, precv, allow_private).await {
                            let _ = err;
                        }
                    });
                }
            });
        }
    });
    Ok((endpoint, task))
}

async fn read_target(recv: &mut RecvStream) -> Result<(String, u16), std::io::Error> {
    let atyp = recv.read_u8().await?;
    let host = match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| std::io::Error::new(ErrorKind::UnexpectedEof, e.to_string()))?;
            Ipv4Addr::from(buf).to_string()
        }
        ATYP_DOMAIN => {
            let len = recv.read_u8().await? as usize;
            if len == 0 {
                return Err(std::io::Error::new(ErrorKind::InvalidData, "empty domain"));
            }
            let mut buf = vec![0u8; len];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| std::io::Error::new(ErrorKind::UnexpectedEof, e.to_string()))?;
            String::from_utf8(buf)
                .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "domain utf-8"))?
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 16];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| std::io::Error::new(ErrorKind::UnexpectedEof, e.to_string()))?;
            Ipv6Addr::from(buf).to_string()
        }
        _ => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "unsupported address type",
            ));
        }
    };
    let port = recv.read_u16().await?;
    if port == 0 {
        return Err(std::io::Error::new(ErrorKind::InvalidData, "port is zero"));
    }
    Ok((host, port))
}

async fn write_target(send: &mut SendStream, host: &str, port: u16) -> Result<(), std::io::Error> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        send.write_u8(ATYP_IPV4).await?;
        send.write_all(&ip.octets()).await?;
    } else if let Ok(ip6) = host.parse::<Ipv6Addr>() {
        send.write_u8(ATYP_IPV6).await?;
        send.write_all(&ip6.octets()).await?;
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "invalid domain length",
            ));
        }
        send.write_u8(ATYP_DOMAIN).await?;
        send.write_u8(bytes.len() as u8).await?;
        send.write_all(bytes).await?;
    }
    send.write_u16(port).await
}

fn map_connect_error(err: &std::io::Error) -> u8 {
    match err.kind() {
        ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        ErrorKind::HostUnreachable => REP_HOST_UNREACHABLE,
        ErrorKind::PermissionDenied => REP_NOT_ALLOWED,
        _ => REP_GENERAL_FAILURE,
    }
}

async fn handle_target_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    allow_private: bool,
) -> Result<(), std::io::Error> {
    let (host, port) =
        match tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, read_target(&mut recv)).await {
            Ok(Ok(target)) => target,
            _ => {
                let _ = send.write_u8(REP_GENERAL_FAILURE).await;
                let _ = send.finish();
                return Ok(());
            }
        };

    // Resolve first and validate every target address to prevent DNS-rebinding SSRF.
    let resolved = match tokio::time::timeout(
        DEFAULT_DIAL_TIMEOUT,
        lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.collect::<Vec<_>>(),
        Ok(Err(_)) | Err(_) => {
            let _ = send.write_u8(REP_HOST_UNREACHABLE).await;
            let _ = send.finish();
            return Ok(());
        }
    };

    let allowed: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|sa| allow_private || !is_restricted_egress_ip(sa.ip()))
        .collect();
    if allowed.is_empty() {
        let _ = send.write_u8(REP_NOT_ALLOWED).await;
        let _ = send.finish();
        return Ok(());
    }

    let mut tcp = None;
    let mut last_rep = REP_HOST_UNREACHABLE;
    for target_addr in allowed {
        match tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, TcpStream::connect(target_addr)).await {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(err)) => last_rep = map_connect_error(&err),
            Err(_) => last_rep = REP_HOST_UNREACHABLE,
        }
    }

    let Some(tcp) = tcp else {
        let _ = send.write_u8(last_rep).await;
        let _ = send.finish();
        return Ok(());
    };

    if send.write_u8(REP_SUCCEEDED).await.is_err() {
        return Ok(());
    }

    let (mut tr, mut tw) = tcp.into_split();
    let up = async move {
        let _ = tokio::io::copy(&mut tr, &mut send).await;
        let _ = send.finish();
    };
    let down = async move {
        let _ = tokio::io::copy(&mut recv, &mut tw).await;
        let _ = tw.shutdown().await;
    };
    tokio::join!(up, down);
    Ok(())
}

/// Manages a reconnecting authenticated QUIC session for the SOCKS5 client proxy.
struct SessionPool {
    endpoint: Endpoint,
    server_addr: SocketAddr,
    server_name: String,
    device_key: SigningKey,
    current: Mutex<Option<Connection>>,
}

impl SessionPool {
    async fn open_bi(
        &self,
    ) -> Result<(SendStream, RecvStream), Box<dyn std::error::Error + Send + Sync>> {
        // First try the existing healthy connection.
        if let Some(conn) = self.current.lock().await.clone() {
            if conn.close_reason().is_none() {
                if let Ok(streams) = conn.open_bi().await {
                    return Ok(streams);
                }
            }
        }
        // Reconnect and re-authenticate under the mutex so concurrent requests share one dial.
        let mut guard = self.current.lock().await;
        if let Some(conn) = guard.clone() {
            if conn.close_reason().is_none() {
                if let Ok(streams) = conn.open_bi().await {
                    return Ok(streams);
                }
            }
        }
        let conn = self.dial_and_auth().await?;
        let streams = conn.open_bi().await?;
        *guard = Some(conn);
        Ok(streams)
    }

    async fn connect_initial(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let conn = self.dial_and_auth().await?;
        *self.current.lock().await = Some(conn);
        Ok(())
    }

    async fn dial_and_auth(&self) -> Result<Connection, Box<dyn std::error::Error + Send + Sync>> {
        let conn = tokio::time::timeout(
            DEFAULT_HANDSHAKE_TIMEOUT,
            self.endpoint.connect(self.server_addr, &self.server_name)?,
        )
        .await??;
        if let Err(err) = authenticate(&conn, &self.device_key).await {
            conn.close(SAR_AUTH_REJECT_CODE.into(), b"client auth failed");
            return Err(err);
        }
        Ok(conn)
    }
}

/// A running local SOCKS5 listener backed by a reconnecting QUIC connection.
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
) -> Result<SocksProxy, Box<dyn std::error::Error + Send + Sync>> {
    start_socks_proxy_with_config(
        server_addr,
        device_key,
        pinned_server_cert,
        listen_addr,
        ProxyClientConfig::default(),
    )
    .await
}

/// Authenticate to `server_addr` with custom client settings and start a local SOCKS5 listener.
pub async fn start_socks_proxy_with_config(
    server_addr: SocketAddr,
    device_key: SigningKey,
    pinned_server_cert: &CertificateDer<'static>,
    listen_addr: SocketAddr,
    config: ProxyClientConfig,
) -> Result<SocksProxy, Box<dyn std::error::Error + Send + Sync>> {
    let endpoint = build_client_endpoint(server_addr, pinned_server_cert)?;
    let pool = Arc::new(SessionPool {
        endpoint: endpoint.clone(),
        server_addr,
        server_name: config.server_name,
        device_key,
        current: Mutex::new(None),
    });
    pool.connect_initial().await?;

    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let limit = Arc::new(Semaphore::new(config.max_local_connections.max(1)));
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let pool = pool.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_socks_client(stream, pool).await;
            });
        }
    });
    Ok(SocksProxy {
        local_addr,
        endpoint,
        task,
    })
}

async fn authenticate(
    conn: &Connection,
    device_key: &SigningKey,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let binding = export_channel_binding(conn)?;
    let (mut send, mut recv) =
        tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.open_bi()).await??;
    let nonce = random_nonce();
    let ts = now_ms();
    let req = AuthRequest {
        version: PROTOCOL_VERSION,
        device_pubkey: verifying_key_bytes(device_key),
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
    match ControlMessage::decode(&resp_bytes)? {
        ControlMessage::AuthOk(_) => Ok(()),
        ControlMessage::AuthReject(reject) => {
            Err(format!("auth rejected: {:?} ({})", reject.reason, reject.detail).into())
        }
        other => Err(format!("unexpected auth reply: {other:?}").into()),
    }
}

async fn send_socks_reply(local: &mut TcpStream, rep: u8) -> Result<(), std::io::Error> {
    local
        .write_all(&[5, rep, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await
}

async fn handle_socks_client(
    mut local: TcpStream,
    pool: Arc<SessionPool>,
) -> Result<(), std::io::Error> {
    let parsed = tokio::time::timeout(DEFAULT_SOCKS_HANDSHAKE_TIMEOUT, async {
        let ver = local.read_u8().await?;
        let nmethods = local.read_u8().await?;
        if ver != 5 || nmethods == 0 {
            return Ok::<_, std::io::Error>(None);
        }
        let mut methods = vec![0u8; nmethods as usize];
        local.read_exact(&mut methods).await?;
        if !methods.contains(&0x00) {
            let _ = local.write_all(&[5, 0xFF]).await;
            return Ok(None);
        }
        local.write_all(&[5, 0x00]).await?;

        let mut head = [0u8; 4];
        local.read_exact(&mut head).await?;
        if head[0] != 5 || head[2] != 0 {
            let _ = send_socks_reply(&mut local, REP_GENERAL_FAILURE).await;
            return Ok(None);
        }
        if head[1] != 1 {
            let _ = send_socks_reply(&mut local, REP_COMMAND_NOT_SUPPORTED).await;
            return Ok(None);
        }
        let target = match head[3] {
            ATYP_IPV4 => {
                let mut ip = [0u8; 4];
                local.read_exact(&mut ip).await?;
                (Ipv4Addr::from(ip).to_string(), local.read_u16().await?)
            }
            ATYP_DOMAIN => {
                let len = local.read_u8().await? as usize;
                if len == 0 {
                    let _ = send_socks_reply(&mut local, REP_ADDRESS_NOT_SUPPORTED).await;
                    return Ok(None);
                }
                let mut buf = vec![0u8; len];
                local.read_exact(&mut buf).await?;
                let host = String::from_utf8(buf)
                    .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "domain"))?;
                (host, local.read_u16().await?)
            }
            ATYP_IPV6 => {
                let mut ip = [0u8; 16];
                local.read_exact(&mut ip).await?;
                (Ipv6Addr::from(ip).to_string(), local.read_u16().await?)
            }
            _ => {
                let _ = send_socks_reply(&mut local, REP_ADDRESS_NOT_SUPPORTED).await;
                return Ok(None);
            }
        };
        if target.1 == 0 {
            let _ = send_socks_reply(&mut local, REP_GENERAL_FAILURE).await;
            return Ok(None);
        }
        Ok(Some(target))
    })
    .await;

    let (host, port) = match parsed {
        Ok(Ok(Some(target))) => target,
        _ => return Ok(()),
    };

    let (mut send, mut recv) = match pool.open_bi().await {
        Ok(streams) => streams,
        Err(err) => {
            eprintln!("sarproto-client: tunnel error for {host}:{port}: {err}");
            let _ = send_socks_reply(&mut local, REP_NETWORK_UNREACHABLE).await;
            return Ok(());
        }
    };

    if write_target(&mut send, &host, port).await.is_err() {
        let _ = send_socks_reply(&mut local, REP_GENERAL_FAILURE).await;
        return Ok(());
    }

    let status = match tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, recv.read_u8()).await {
        Ok(Ok(code)) => code,
        _ => {
            let _ = send_socks_reply(&mut local, REP_GENERAL_FAILURE).await;
            return Ok(());
        }
    };

    if status != REP_SUCCEEDED {
        let _ = send_socks_reply(&mut local, status).await;
        let _ = send.finish();
        return Ok(());
    }

    send_socks_reply(&mut local, REP_SUCCEEDED).await?;

    let (mut lr, mut lw) = local.into_split();
    let up = async move {
        let _ = tokio::io::copy(&mut lr, &mut send).await;
        let _ = send.finish();
    };
    let down = async move {
        let _ = tokio::io::copy(&mut recv, &mut lw).await;
        let _ = lw.shutdown().await;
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

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    async fn spawn_echo_server(bind: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        (addr, task)
    }

    #[test]
    fn egress_acl_blocks_private_loopback_metadata_and_mapped_v6() {
        assert!(is_restricted_egress_ip("127.0.0.1".parse().unwrap()));
        assert!(is_restricted_egress_ip("10.0.0.1".parse().unwrap()));
        assert!(is_restricted_egress_ip("172.16.5.1".parse().unwrap()));
        assert!(is_restricted_egress_ip("192.168.1.1".parse().unwrap()));
        assert!(is_restricted_egress_ip("169.254.169.254".parse().unwrap()));
        assert!(is_restricted_egress_ip("100.64.0.1".parse().unwrap()));
        assert!(is_restricted_egress_ip("::1".parse().unwrap()));
        assert!(is_restricted_egress_ip("fc00::1".parse().unwrap()));
        assert!(is_restricted_egress_ip("fe80::1".parse().unwrap()));
        assert!(is_restricted_egress_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_restricted_egress_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_restricted_egress_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_restricted_egress_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn socks_proxy_forwards_tcp_and_propagates_half_close() {
        let (echo_addr, echo_task) = spawn_echo_server("127.0.0.1:0").await;
        let server_key = key(1);
        let device_key = key(7);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _server_task) = spawn_proxy_server_with_config(
            "127.0.0.1:0".parse().unwrap(),
            server_key,
            &[verifying_key_bytes(&device_key)],
            now_ms(),
            ProxyServerConfig {
                allow_private: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let server_addr = endpoint.local_addr().unwrap();
        let proxy = start_socks_proxy(
            server_addr,
            device_key,
            &pinned,
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [5, 0]);

        let ip = match echo_addr.ip() {
            IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        };
        client
            .write_all(&[5, 1, 0, ATYP_IPV4, ip[0], ip[1], ip[2], ip[3]])
            .await
            .unwrap();
        client
            .write_all(&echo_addr.port().to_be_bytes())
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[5, REP_SUCCEEDED]);

        client.write_all(b"hello through sarproto").await.unwrap();
        client.shutdown().await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, b"hello through sarproto");

        proxy.endpoint.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks_proxy_blocks_loopback_by_default_and_reports_auth_method_mismatch() {
        let (echo_addr, echo_task) = spawn_echo_server("127.0.0.1:0").await;
        let server_key = key(1);
        let device_key = key(7);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _server_task) = spawn_proxy_server(
            "127.0.0.1:0".parse().unwrap(),
            server_key,
            verifying_key_bytes(&device_key),
            now_ms(),
        )
        .await
        .unwrap();
        let proxy = start_socks_proxy(
            endpoint.local_addr().unwrap(),
            device_key,
            &pinned,
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap();

        // Unsupported auth method list must reply 0xFF.
        let mut bad_auth = TcpStream::connect(proxy.local_addr).await.unwrap();
        bad_auth.write_all(&[5, 1, 2]).await.unwrap();
        let mut mresp = [0u8; 2];
        bad_auth.read_exact(&mut mresp).await.unwrap();
        assert_eq!(mresp, [5, 0xFF]);

        // Loopback target must be denied (0x02) when allow_private is false.
        let mut client = TcpStream::connect(proxy.local_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        client
            .write_all(&[5, 1, 0, ATYP_IPV4, 127, 0, 0, 1])
            .await
            .unwrap();
        client
            .write_all(&echo_addr.port().to_be_bytes())
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[5, REP_NOT_ALLOWED]);

        proxy.endpoint.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks_proxy_supports_domain_and_ipv6_and_reports_refused() {
        let (echo_addr, echo_task) = spawn_echo_server("127.0.0.1:0").await;
        let v6_echo = TcpListener::bind("[::1]:0").await;
        let server_key = key(1);
        let device_key = key(7);
        let pinned = server_certificate(&server_key).unwrap();
        let (endpoint, _server_task) = spawn_proxy_server_with_config(
            "127.0.0.1:0".parse().unwrap(),
            server_key,
            &[verifying_key_bytes(&device_key)],
            now_ms(),
            ProxyServerConfig {
                allow_private: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let proxy = start_socks_proxy(
            endpoint.local_addr().unwrap(),
            device_key,
            &pinned,
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap();

        // Domain target: localhost
        let mut client = TcpStream::connect(proxy.local_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut r2 = [0u8; 2];
        client.read_exact(&mut r2).await.unwrap();
        client.write_all(&[5, 1, 0, ATYP_DOMAIN, 9]).await.unwrap();
        client.write_all(b"localhost").await.unwrap();
        client
            .write_all(&echo_addr.port().to_be_bytes())
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[5, REP_SUCCEEDED]);
        client.write_all(b"ping").await.unwrap();
        let mut pbuf = [0u8; 4];
        client.read_exact(&mut pbuf).await.unwrap();
        assert_eq!(&pbuf, b"ping");

        // IPv6 target if host has ::1 enabled
        if let Ok(v6_listener) = v6_echo {
            let v6_addr = v6_listener.local_addr().unwrap();
            let v6_task = tokio::spawn(async move {
                if let Ok((mut s, _)) = v6_listener.accept().await {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
            });
            let mut c6 = TcpStream::connect(proxy.local_addr).await.unwrap();
            c6.write_all(&[5, 1, 0]).await.unwrap();
            c6.read_exact(&mut r2).await.unwrap();
            c6.write_all(&[5, 1, 0, ATYP_IPV6]).await.unwrap();
            c6.write_all(&Ipv6Addr::LOCALHOST.octets()).await.unwrap();
            c6.write_all(&v6_addr.port().to_be_bytes()).await.unwrap();
            c6.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..2], &[5, REP_SUCCEEDED]);
            c6.write_all(b"v6").await.unwrap();
            let mut b2 = [0u8; 2];
            c6.read_exact(&mut b2).await.unwrap();
            assert_eq!(&b2, b"v6");
            v6_task.abort();
        }

        // Closed port must fail with non-zero SOCKS5 reply instead of false 0x00.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let mut cf = TcpStream::connect(proxy.local_addr).await.unwrap();
        cf.write_all(&[5, 1, 0]).await.unwrap();
        cf.read_exact(&mut r2).await.unwrap();
        cf.write_all(&[5, 1, 0, ATYP_IPV4, 127, 0, 0, 1])
            .await
            .unwrap();
        cf.write_all(&closed_port.to_be_bytes()).await.unwrap();
        cf.read_exact(&mut reply).await.unwrap();
        assert_ne!(reply[1], REP_SUCCEEDED);

        proxy.endpoint.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks_proxy_reconnects_after_server_restart() {
        let (echo_addr, echo_task) = spawn_echo_server("127.0.0.1:0").await;
        let server_key = key(1);
        let device_key = key(7);
        let device_pub = verifying_key_bytes(&device_key);
        let pinned = server_certificate(&server_key).unwrap();
        let (ep1, task1) = spawn_proxy_server_with_config(
            "127.0.0.1:0".parse().unwrap(),
            server_key.clone(),
            &[device_pub],
            now_ms(),
            ProxyServerConfig {
                allow_private: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let server_addr = ep1.local_addr().unwrap();
        let proxy = start_socks_proxy(
            server_addr,
            device_key,
            &pinned,
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap();

        // Shut down first server and wait for socket release before restarting on the same address.
        ep1.close(0u32.into(), b"restart");
        let _ = tokio::time::timeout(Duration::from_secs(2), ep1.wait_idle()).await;
        task1.abort();
        drop(ep1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (ep2, _task2) = spawn_proxy_server_with_config(
            server_addr,
            server_key,
            &[device_pub],
            now_ms(),
            ProxyServerConfig {
                allow_private: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut r2 = [0u8; 2];
        client.read_exact(&mut r2).await.unwrap();
        let ip = match echo_addr.ip() {
            IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        };
        client
            .write_all(&[5, 1, 0, ATYP_IPV4, ip[0], ip[1], ip[2], ip[3]])
            .await
            .unwrap();
        client
            .write_all(&echo_addr.port().to_be_bytes())
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[5, REP_SUCCEEDED]);
        client.write_all(b"after-restart").await.unwrap();
        let mut buf = [0u8; 13];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after-restart");

        proxy.endpoint.close(0u32.into(), b"done");
        ep2.close(0u32.into(), b"done");
        echo_task.abort();
    }
}
