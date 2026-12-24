//! Server-side stream/datagram relay supporting TCP (`STREAM_TCP`), UDP (`STREAM_UDP`),
//! DNS (`STREAM_DNS`), upstream SOCKS5 forwarding (for Xray/routing cascades), SSRF ACL,
//! and per-device byte accounting with quota enforcement.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use saturn_core::session::DeviceAccount;
use saturn_core::stream::{TargetAddr, UdpPacket, STREAM_DNS, STREAM_TCP, STREAM_UDP};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};

use crate::config::EgressConfig;
use crate::proxy::is_restricted_egress_ip;
use crate::tunnel::{TunnelRecv, TunnelSend};

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;

fn map_err(err: &std::io::Error) -> u8 {
    match err.kind() {
        ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        ErrorKind::HostUnreachable => REP_HOST_UNREACHABLE,
        ErrorKind::PermissionDenied => REP_NOT_ALLOWED,
        _ => REP_GENERAL_FAILURE,
    }
}

/// Handle a single authenticated bidirectional stream carrying `STREAM_TCP`, `STREAM_UDP`,
/// or `STREAM_DNS`.
pub async fn handle_stream(
    mut send: TunnelSend,
    mut recv: TunnelRecv,
    egress: Arc<EgressConfig>,
    account: Arc<DeviceAccount>,
) {
    if account.quota_exceeded() {
        let _ = send.write_u8(REP_NOT_ALLOWED).await;
        let _ = send.finish().await;
        return;
    }

    let timeout = Duration::from_millis(egress.connect_timeout_ms.max(1000));
    let Ok(Ok(stream_type)) = tokio::time::timeout(timeout, recv.read_u8()).await else {
        return;
    };

    match stream_type {
        STREAM_TCP => {
            let _ = handle_tcp_relay(&mut send, &mut recv, &egress, &account, timeout).await;
        }
        STREAM_UDP => {
            let _ = handle_udp_stream(&mut send, &mut recv, &egress, &account, timeout).await;
        }
        STREAM_DNS => {
            let _ = handle_dns_stream(&mut send, &mut recv, &egress, &account, timeout).await;
        }
        // Legacy direct TargetAddr (no stream type byte) fallback if atyp matches 0x04.
        other => {
            let _ =
                handle_legacy_tcp(other, &mut send, &mut recv, &egress, &account, timeout).await;
        }
    }
}

async fn read_target_addr(recv: &mut TunnelRecv) -> std::io::Result<TargetAddr> {
    let atyp = recv.read_u8().await?;
    read_target_addr_with_atyp(atyp, recv).await
}

async fn read_target_addr_with_atyp(
    atyp: u8,
    recv: &mut TunnelRecv,
) -> std::io::Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            recv.read_exact(&mut ip).await?;
            let port = recv.read_u16().await?;
            Ok(TargetAddr::Ipv4(ip, port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            recv.read_exact(&mut ip).await?;
            let port = recv.read_u16().await?;
            Ok(TargetAddr::Ipv6(ip, port))
        }
        0x03 => {
            let len = recv.read_u8().await? as usize;
            if len == 0 {
                return Err(std::io::Error::new(ErrorKind::InvalidData, "empty domain"));
            }
            let mut buf = vec![0u8; len];
            recv.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf)
                .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "non-utf8 domain"))?;
            let port = recv.read_u16().await?;
            Ok(TargetAddr::Domain(host, port))
        }
        _ => Err(std::io::Error::new(ErrorKind::InvalidData, "bad atyp")),
    }
}

async fn handle_legacy_tcp(
    atyp: u8,
    send: &mut TunnelSend,
    recv: &mut TunnelRecv,
    egress: &EgressConfig,
    account: &DeviceAccount,
    timeout: Duration,
) -> std::io::Result<()> {
    let addr = match tokio::time::timeout(timeout, read_target_addr_with_atyp(atyp, recv)).await {
        Ok(Ok(a)) => a,
        _ => {
            let _ = send.write_u8(REP_GENERAL_FAILURE).await;
            let _ = send.finish().await;
            return Ok(());
        }
    };
    relay_tcp_to_target(addr, send, recv, egress, account, timeout).await
}

async fn handle_tcp_relay(
    send: &mut TunnelSend,
    recv: &mut TunnelRecv,
    egress: &EgressConfig,
    account: &DeviceAccount,
    timeout: Duration,
) -> std::io::Result<()> {
    let addr = match tokio::time::timeout(timeout, read_target_addr(recv)).await {
        Ok(Ok(a)) if a.port() != 0 => a,
        _ => {
            let _ = send.write_u8(REP_GENERAL_FAILURE).await;
            let _ = send.finish().await;
            return Ok(());
        }
    };
    relay_tcp_to_target(addr, send, recv, egress, account, timeout).await
}

async fn relay_tcp_to_target(
    addr: TargetAddr,
    send: &mut TunnelSend,
    recv: &mut TunnelRecv,
    egress: &EgressConfig,
    account: &DeviceAccount,
    timeout: Duration,
) -> std::io::Result<()> {
    let tcp = if let Some(ref upstream) = egress.socks5_upstream {
        match tokio::time::timeout(timeout, dial_via_socks5(upstream, &addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let _ = send.write_u8(map_err(&e)).await;
                let _ = send.finish().await;
                return Ok(());
            }
            Err(_) => {
                let _ = send.write_u8(REP_HOST_UNREACHABLE).await;
                let _ = send.finish().await;
                return Ok(());
            }
        }
    } else {
        let host = addr.host_string();
        let port = addr.port();
        let resolved = match tokio::time::timeout(timeout, lookup_host((host.as_str(), port))).await
        {
            Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
            _ => {
                let _ = send.write_u8(REP_HOST_UNREACHABLE).await;
                let _ = send.finish().await;
                return Ok(());
            }
        };
        let allowed: Vec<SocketAddr> = resolved
            .into_iter()
            .filter(|sa| egress.allow_private || !is_restricted_egress_ip(sa.ip()))
            .collect();
        if allowed.is_empty() {
            let _ = send.write_u8(REP_NOT_ALLOWED).await;
            let _ = send.finish().await;
            return Ok(());
        }
        let mut connected = None;
        let mut last = REP_HOST_UNREACHABLE;
        for sa in allowed {
            match tokio::time::timeout(timeout, TcpStream::connect(sa)).await {
                Ok(Ok(s)) => {
                    connected = Some(s);
                    break;
                }
                Ok(Err(e)) => last = map_err(&e),
                Err(_) => last = REP_HOST_UNREACHABLE,
            }
        }
        match connected {
            Some(s) => s,
            None => {
                let _ = send.write_u8(last).await;
                let _ = send.finish().await;
                return Ok(());
            }
        }
    };

    let _ = tcp.set_nodelay(true);
    send.write_u8(REP_SUCCEEDED).await?;
    let (mut tr, mut tw) = tcp.into_split();

    let up = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match recv.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    account.add_bytes_in(n as u64);
                    if tw.write_all(&buf[..n]).await.is_err() || account.quota_exceeded() {
                        break;
                    }
                }
            }
        }
        let _ = tw.shutdown().await;
    };
    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    account.add_bytes_out(n as u64);
                    if send.write_all(&buf[..n]).await.is_err() || account.quota_exceeded() {
                        break;
                    }
                }
            }
        }
        let _ = send.finish().await;
    };
    tokio::join!(up, down);
    Ok(())
}

/// Dial a target address through an upstream RFC 1928 SOCKS5 proxy (e.g., Xray on 127.0.0.1:19080).
pub async fn dial_via_socks5(upstream: &str, target: &TargetAddr) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(upstream).await?;
    let _ = s.set_nodelay(true);
    // Greeting: VER=5, NMETHODS=1, NOAUTH=0
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    if method != [0x05, 0x00] {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "upstream SOCKS5 rejected no-auth",
        ));
    }
    let mut req = vec![0x05, 0x01, 0x00];
    target
        .encode(&mut req)
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(std::io::Error::new(
            ErrorKind::ConnectionRefused,
            format!("upstream SOCKS5 failed with code {}", hdr[1]),
        ));
    }
    // Consume BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).await?;
        }
        0x03 => {
            let len = s.read_u8().await? as usize;
            let mut rest = vec![0u8; len + 2];
            s.read_exact(&mut rest).await?;
        }
        _ => {}
    }
    Ok(s)
}

/// Relay framed `UdpPacket`s bidirectionally over a `STREAM_UDP` stream.
async fn handle_udp_stream(
    send: &mut TunnelSend,
    recv: &mut TunnelRecv,
    egress: &EgressConfig,
    account: &DeviceAccount,
    _timeout: Duration,
) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let _ = send.write_u8(REP_SUCCEEDED).await;
    let idle = Duration::from_secs(egress.idle_timeout_secs.max(15));

    let up_sock = sock.clone();
    let last_session = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let up_session = last_session.clone();
    let allow_private = egress.allow_private;

    let mut len_buf = [0u8; 2];
    loop {
        tokio::select! {
            res = tokio::time::timeout(idle, recv.read_exact(&mut len_buf)) => {
                let Ok(Ok(())) = res else { break; };
                let plen = u16::from_be_bytes(len_buf) as usize;
                let mut pkt_buf = vec![0u8; plen];
                if recv.read_exact(&mut pkt_buf).await.is_err() {
                    break;
                }
                let Ok(pkt) = UdpPacket::decode(&pkt_buf) else { continue; };
                up_session.store(pkt.session_id, std::sync::atomic::Ordering::Relaxed);
                if let Some(sa) = resolve_allowed_udp(&pkt.addr, allow_private).await {
                    account.add_bytes_in(pkt.payload.len() as u64);
                    let _ = up_sock.send_to(&pkt.payload, sa).await;
                }
            }
            res = {
                async {
                    let mut buf = vec![0u8; 2048];
                    up_sock.recv_from(&mut buf).await.map(|(n, from)| (buf, n, from))
                }
            } => {
                let Ok((buf, n, from)) = res else { break; };
                let addr = match from.ip() {
                    IpAddr::V4(v4) => TargetAddr::Ipv4(v4.octets(), from.port()),
                    IpAddr::V6(v6) => TargetAddr::Ipv6(v6.octets(), from.port()),
                };
                let reply = UdpPacket {
                    session_id: last_session.load(std::sync::atomic::Ordering::Relaxed),
                    addr,
                    payload: buf[..n].to_vec(),
                };
                let mut wire = Vec::new();
                if reply.encode(&mut wire).is_err() { continue; }
                let len = (wire.len() as u16).to_be_bytes();
                account.add_bytes_out(n as u64);
                if send.write_all(&len).await.is_err() || send.write_all(&wire).await.is_err() {
                    break;
                }
                if account.quota_exceeded() {
                    break;
                }
            }
        }
    }
    let _ = send.finish().await;
    Ok(())
}

/// Handle a DNS-over-tunnel query: `len:u16(BE) | dns_wire_query` -> `len:u16(BE) | dns_wire_reply`.
async fn handle_dns_stream(
    send: &mut TunnelSend,
    recv: &mut TunnelRecv,
    egress: &EgressConfig,
    account: &DeviceAccount,
    timeout: Duration,
) -> std::io::Result<()> {
    let qlen = tokio::time::timeout(timeout, recv.read_u16())
        .await
        .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "dns len timeout"))??
        as usize;
    if qlen == 0 || qlen > 4096 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "invalid dns length",
        ));
    }
    let mut query = vec![0u8; qlen];
    recv.read_exact(&mut query).await?;
    account.add_bytes_in(qlen as u64);

    let default_up = "1.1.1.1:53".to_string();
    let upstreams: Vec<String> = if egress.dns_upstreams.is_empty() {
        vec![default_up]
    } else {
        egress.dns_upstreams.clone()
    };

    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await?;
    let mut resp = vec![0u8; 4096];
    for up in upstreams {
        let Ok(target) = up.parse::<SocketAddr>() else {
            continue;
        };
        if sock.send_to(&query, target).await.is_err() {
            continue;
        }
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut resp)).await
        {
            account.add_bytes_out(n as u64);
            send.write_u16(n as u16).await?;
            send.write_all(&resp[..n]).await?;
            let _ = send.finish().await;
            return Ok(());
        }
    }
    send.write_u16(0).await?;
    let _ = send.finish().await;
    Ok(())
}

pub async fn resolve_allowed_udp(addr: &TargetAddr, allow_private: bool) -> Option<SocketAddr> {
    match addr {
        TargetAddr::Ipv4(ip, port) => {
            let ip_addr = IpAddr::V4(Ipv4Addr::from(*ip));
            if allow_private || !is_restricted_egress_ip(ip_addr) {
                Some(SocketAddr::new(ip_addr, *port))
            } else {
                None
            }
        }
        TargetAddr::Ipv6(ip, port) => {
            let ip_addr = IpAddr::V6(std::net::Ipv6Addr::from(*ip));
            if allow_private || !is_restricted_egress_ip(ip_addr) {
                Some(SocketAddr::new(ip_addr, *port))
            } else {
                None
            }
        }
        TargetAddr::Domain(host, port) => {
            let resolved = lookup_host((host.as_str(), *port)).await.ok()?;
            resolved
                .into_iter()
                .find(|sa| allow_private || !is_restricted_egress_ip(sa.ip()))
        }
    }
}
