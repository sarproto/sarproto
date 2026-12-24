//! Local client proxies (`SOCKS5 TCP + UDP ASSOCIATE` and `HTTP CONNECT / plain HTTP`)
//! backed by `SessionPool`.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use saturn_core::stream::{TargetAddr, UdpPacket, STREAM_TCP, STREAM_UDP};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::events;
use crate::tunnel::SessionPool;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

/// Running local SOCKS5 listener handle.
pub struct LocalListener {
    pub local_addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

/// Start a local RFC 1928 SOCKS5 proxy supporting TCP `CONNECT` and `UDP ASSOCIATE`.
pub async fn start_socks5_listener(
    listen_addr: SocketAddr,
    pool: Arc<SessionPool>,
    enable_udp: bool,
    max_connections: usize,
) -> Result<LocalListener, std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let limit = Arc::new(Semaphore::new(max_connections.max(1)));
    let task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                continue;
            };
            let pool = pool.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_socks5(stream, pool, enable_udp).await;
            });
        }
    });
    events::emit_listener("SOCKS5", &local_addr.to_string());
    Ok(LocalListener { local_addr, task })
}

/// Start a local HTTP/HTTPS CONNECT proxy backed by `SessionPool`.
pub async fn start_http_listener(
    listen_addr: SocketAddr,
    pool: Arc<SessionPool>,
    max_connections: usize,
) -> Result<LocalListener, std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let limit = Arc::new(Semaphore::new(max_connections.max(1)));
    let task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                continue;
            };
            let pool = pool.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_http_proxy(stream, pool).await;
            });
        }
    });
    events::emit_listener("HTTP", &local_addr.to_string());
    Ok(LocalListener { local_addr, task })
}

async fn handle_socks5(
    mut client: TcpStream,
    pool: Arc<SessionPool>,
    enable_udp: bool,
) -> std::io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut hdr))
        .await
        .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "socks5 greet timeout"))??;
    if hdr[0] != 0x05 {
        return Err(std::io::Error::new(ErrorKind::InvalidData, "not socks5"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xFF]).await?;
        return Ok(());
    }
    client.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Ok(());
    }
    let cmd = req[1];
    let target = match read_socks_addr(req[3], &mut client).await {
        Ok(t) => t,
        Err(_) => {
            let _ = send_socks_reply(
                &mut client,
                REP_ADDRESS_NOT_SUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await;
            return Ok(());
        }
    };

    match cmd {
        0x01 => {
            // CONNECT
            if target.port() == 0 {
                let _ = send_socks_reply(
                    &mut client,
                    REP_GENERAL_FAILURE,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await;
                return Ok(());
            }
            let (mut tsend, mut trecv) = match pool.open_bi().await {
                Ok(pair) => pair,
                Err(_) => {
                    let _ = send_socks_reply(
                        &mut client,
                        REP_GENERAL_FAILURE,
                        SocketAddr::from(([0, 0, 0, 0], 0)),
                    )
                    .await;
                    return Ok(());
                }
            };
            let mut hdr_out = Vec::with_capacity(32);
            hdr_out.push(STREAM_TCP);
            if target.encode(&mut hdr_out).is_err() || tsend.write_all(&hdr_out).await.is_err() {
                let _ = send_socks_reply(
                    &mut client,
                    REP_GENERAL_FAILURE,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await;
                return Ok(());
            }
            let status = match tokio::time::timeout(Duration::from_secs(15), trecv.read_u8()).await
            {
                Ok(Ok(s)) => s,
                _ => REP_GENERAL_FAILURE,
            };
            if status != REP_SUCCEEDED {
                let _ = send_socks_reply(&mut client, status, SocketAddr::from(([0, 0, 0, 0], 0)))
                    .await;
                return Ok(());
            }
            send_socks_reply(
                &mut client,
                REP_SUCCEEDED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;

            pool.active_streams.fetch_add(1, Ordering::Relaxed);
            let (mut cr, mut cw) = client.into_split();
            let pool_u = pool.clone();
            let up = async {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match cr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            pool_u.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                            if tsend.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = tsend.finish().await;
            };
            let pool_d = pool.clone();
            let down = async {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match trecv.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            pool_d.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = cw.shutdown().await;
            };
            tokio::join!(up, down);
            pool.active_streams.fetch_sub(1, Ordering::Relaxed);
        }
        0x03 if enable_udp => {
            // UDP ASSOCIATE relayed over Saturn STREAM_UDP
            let bind_ip = client.local_addr()?.ip();
            let udp = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
            let udp_addr = udp.local_addr()?;

            let (mut tsend, mut trecv) = match pool.open_bi().await {
                Ok(pair) => pair,
                Err(_) => {
                    let _ = send_socks_reply(
                        &mut client,
                        REP_GENERAL_FAILURE,
                        SocketAddr::from(([0, 0, 0, 0], 0)),
                    )
                    .await;
                    return Ok(());
                }
            };
            if tsend.write_u8(STREAM_UDP).await.is_err() {
                let _ = send_socks_reply(
                    &mut client,
                    REP_GENERAL_FAILURE,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await;
                return Ok(());
            }
            let status = match tokio::time::timeout(Duration::from_secs(10), trecv.read_u8()).await
            {
                Ok(Ok(s)) => s,
                _ => REP_GENERAL_FAILURE,
            };
            if status != REP_SUCCEEDED {
                let _ = send_socks_reply(&mut client, status, SocketAddr::from(([0, 0, 0, 0], 0)))
                    .await;
                return Ok(());
            }
            send_socks_reply(&mut client, REP_SUCCEEDED, udp_addr).await?;

            let client_udp = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
            let c_udp_up = client_udp.clone();
            let c_udp_dn = client_udp.clone();
            let udp_dn = udp.clone();
            let pool_u = pool.clone();
            let pool_d = pool.clone();
            let (mut cr, _cw) = client.into_split();

            let tcp_watch = async {
                let mut b = [0u8; 1];
                let _ = cr.read(&mut b).await;
            };
            let up = async {
                let mut buf = vec![0u8; 65_535];
                while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                    if n < 4 || buf[2] != 0 {
                        // Drop fragmented SOCKS5 UDP packets.
                        continue;
                    }
                    *c_udp_up.lock().await = Some(from);
                    let Ok((addr, consumed)) = TargetAddr::decode(&buf[3..n]) else {
                        continue;
                    };
                    let payload = buf[3 + consumed..n].to_vec();
                    let pkt = UdpPacket {
                        session_id: 1,
                        addr,
                        payload,
                    };
                    let mut wire = Vec::new();
                    if pkt.encode(&mut wire).is_err() {
                        continue;
                    }
                    pool_u
                        .bytes_up
                        .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                    let len = (wire.len() as u16).to_be_bytes();
                    if tsend.write_all(&len).await.is_err() || tsend.write_all(&wire).await.is_err()
                    {
                        break;
                    }
                }
            };
            let down = async {
                let mut len_buf = [0u8; 2];
                loop {
                    if trecv.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let plen = u16::from_be_bytes(len_buf) as usize;
                    let mut wire = vec![0u8; plen];
                    if trecv.read_exact(&mut wire).await.is_err() {
                        break;
                    }
                    let Ok(pkt) = UdpPacket::decode(&wire) else {
                        continue;
                    };
                    if let Some(peer) = *c_udp_dn.lock().await {
                        let mut out = vec![0x00, 0x00, 0x00];
                        if pkt.addr.encode(&mut out).is_err() {
                            continue;
                        }
                        out.extend_from_slice(&pkt.payload);
                        pool_d
                            .bytes_down
                            .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                        let _ = udp_dn.send_to(&out, peer).await;
                    }
                }
            };
            tokio::select! {
                _ = tcp_watch => {}
                _ = up => {}
                _ = down => {}
            }
            let _ = tsend.finish().await;
        }
        _ => {
            let _ = send_socks_reply(
                &mut client,
                REP_COMMAND_NOT_SUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await;
        }
    }
    Ok(())
}

async fn read_socks_addr(atyp: u8, s: &mut TcpStream) -> std::io::Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            s.read_exact(&mut ip).await?;
            let port = s.read_u16().await?;
            Ok(TargetAddr::Ipv4(ip, port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            s.read_exact(&mut ip).await?;
            let port = s.read_u16().await?;
            Ok(TargetAddr::Ipv6(ip, port))
        }
        0x03 => {
            let len = s.read_u8().await? as usize;
            let mut buf = vec![0u8; len];
            s.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf)
                .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "non-utf8 domain"))?;
            let port = s.read_u16().await?;
            Ok(TargetAddr::Domain(host, port))
        }
        _ => Err(std::io::Error::new(ErrorKind::InvalidData, "bad atyp")),
    }
}

async fn send_socks_reply(s: &mut TcpStream, rep: u8, bind: SocketAddr) -> std::io::Result<()> {
    let mut out = vec![0x05, rep, 0x00];
    match bind.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&bind.port().to_be_bytes());
    s.write_all(&out).await
}

async fn handle_http_proxy(mut client: TcpStream, pool: Arc<SessionPool>) -> std::io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut buf = vec![0u8; 8192];
    let mut filled = 0;
    loop {
        let n = client.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Ok(());
        }
        filled += n;
        if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") || filled >= buf.len() {
            break;
        }
    }
    let header_end = buf[..filled]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(filled);
    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let first_line = header_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");

    let (target, is_connect) = if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = parse_host_port(raw_target, 443)?;
        (to_target_addr(&h, p), true)
    } else if let Some(rest) = raw_target
        .strip_prefix("http://")
        .or_else(|| raw_target.strip_prefix("HTTP://"))
    {
        let authority = rest.split('/').next().unwrap_or(rest);
        let (h, p) = parse_host_port(authority, 80)?;
        (to_target_addr(&h, p), false)
    } else {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };

    let (mut tsend, mut trecv) = match pool.open_bi().await {
        Ok(pair) => pair,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    let mut wire = vec![STREAM_TCP];
    target
        .encode(&mut wire)
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    tsend.write_all(&wire).await?;
    let status = trecv.read_u8().await.unwrap_or(REP_GENERAL_FAILURE);
    if status != REP_SUCCEEDED {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    if is_connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if filled > header_end {
            tsend.write_all(&buf[header_end..filled]).await?;
        }
    } else {
        tsend.write_all(&buf[..filled]).await?;
    }

    pool.active_streams.fetch_add(1, Ordering::Relaxed);
    let (mut cr, mut cw) = client.into_split();
    let pool_u = pool.clone();
    let up = async {
        let mut b = vec![0u8; 16 * 1024];
        loop {
            match cr.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pool_u.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                    if tsend.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = tsend.finish().await;
    };
    let pool_d = pool.clone();
    let down = async {
        let mut b = vec![0u8; 16 * 1024];
        loop {
            match trecv.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pool_d.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                    if cw.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(up, down);
    pool.active_streams.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

fn parse_host_port(authority: &str, default_port: u16) -> std::io::Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "bad ipv6 host"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().unwrap_or(default_port)
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, port_s)) = authority.rsplit_once(':') {
        if let Ok(port) = port_s.parse::<u16>() {
            return Ok((host.to_string(), port));
        }
    }
    Ok((authority.to_string(), default_port))
}

fn to_target_addr(host: &str, port: u16) -> TargetAddr {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        TargetAddr::Ipv4(v4.octets(), port)
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        TargetAddr::Ipv6(v6.octets(), port)
    } else {
        TargetAddr::Domain(host.to_string(), port)
    }
}
