//! Lightweight L3/L4 user-space IPv4 packet forwarder bridging `PacketIo` <-> `SessionPool`.
//!
//! Handles:
//! - ICMPv4 Echo Request -> immediate Echo Reply (ping works inside TUN)
//! - UDPv4 datagrams (including DNS port 53) -> forwarded via Saturn `STREAM_UDP` / `STREAM_DNS`
//! - TCPv4 streams -> terminated locally via `smoltcp` and relayed over Saturn `STREAM_TCP`
//!   with full half-close & flow control.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use saturn_core::stream::{TargetAddr, UdpPacket, STREAM_DNS, STREAM_TCP, STREAM_UDP};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket,
    UdpPacket as SmolUdpPacket,
};
use tokio::sync::mpsc;

use crate::events;
use crate::tun::PacketIo;
use crate::tunnel::SessionPool;

const TCP_BUF_SIZE: usize = 64 * 1024;

struct TunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_out: Vec<Vec<u8>>,
    mtu: usize,
}

struct TunRxToken(Vec<u8>);
struct TunTxToken<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for TunRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

impl<'a> TxToken for TunTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push(buf);
        res
    }
}

impl Device for TunDevice {
    type RxToken<'a>
        = TunRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TunTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((TunRxToken(pkt), TunTxToken(&mut self.tx_out)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken(&mut self.tx_out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum.ipv4 = Checksum::Both;
        caps.checksum.tcp = Checksum::Both;
        caps.checksum.udp = Checksum::Both;
        caps
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Copy)]
struct FlowKey {
    src: SocketAddr,
    dst: SocketAddr,
}

struct TcpFlowBridge {
    handle: SocketHandle,
    to_remote: mpsc::Sender<Vec<u8>>,
    from_remote: mpsc::Receiver<Vec<u8>>,
    remote_eof: bool,
    local_closed: bool,
    pending_write: Vec<u8>,
}

/// Run the user-space TUN packet pump until `stop` is set or `io.recv_packet()` returns `None`.
pub async fn run_tun_stack(
    io: Arc<dyn PacketIo>,
    pool: Arc<SessionPool>,
    mtu: u16,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let mtu = mtu.clamp(576, 1500) as usize;
    let mut device = TunDevice {
        rx_queue: VecDeque::new(),
        tx_out: Vec::new(),
        mtu,
    };
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x5A70_9001;
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(smoltcp::wire::IpAddress::v4(0, 0, 0, 1), 0));
    });
    let mut sockets = SocketSet::new(vec![]);
    let mut flows: HashMap<FlowKey, TcpFlowBridge> = HashMap::new();

    // Dedicated blocking reader thread feeds raw IP packets into an async channel.
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(512);
    let io_reader = io.clone();
    let stop_reader = stop.clone();
    std::thread::spawn(move || {
        while !stop_reader.load(Ordering::Relaxed) {
            match io_reader.recv_packet() {
                Ok(Some(pkt)) if pkt.is_empty() => continue,
                Ok(Some(pkt)) => {
                    if in_tx.blocking_send(pkt).is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    });

    // Dedicated UDP/DNS reply channel injected back into `io`.
    let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<Vec<u8>>(256);
    let mut tick = tokio::time::interval(Duration::from_millis(2));
    let mut last_stats = Instant::now();

    events::emit_state("connected", pool.current_transport().await, Some("tun"));

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }

        tokio::select! {
            Some(raw) = in_rx.recv() => {
                if raw.len() < 20 || (raw[0] >> 4) != 4 {
                    continue;
                }
                let Ok(ip_pkt) = Ipv4Packet::new_checked(&raw) else { continue; };
                let src_ip = Ipv4Addr::from(ip_pkt.src_addr().0);
                let dst_ip = Ipv4Addr::from(ip_pkt.dst_addr().0);
                let proto = ip_pkt.next_header();
                match proto {
                    IpProtocol::Icmp => {
                        if let Some(reply) = build_icmp_echo_reply(&raw) {
                            let _ = io.send_packet(&reply);
                        }
                    }
                    IpProtocol::Udp => {
                        if let Ok(udp_pkt) = SmolUdpPacket::new_checked(ip_pkt.payload()) {
                            let src = SocketAddr::new(IpAddr::V4(src_ip), udp_pkt.src_port());
                            let dst = SocketAddr::new(IpAddr::V4(dst_ip), udp_pkt.dst_port());
                            let payload = udp_pkt.payload().to_vec();
                            let pool_c = pool.clone();
                            let out_tx = udp_out_tx.clone();
                            tokio::spawn(async move {
                                let _ = forward_udp_packet(pool_c, src, dst, payload, out_tx).await;
                            });
                        }
                    }
                    IpProtocol::Tcp => {
                        if let Ok(tcp_pkt) = TcpPacket::new_checked(ip_pkt.payload()) {
                            let key = FlowKey {
                                src: SocketAddr::new(IpAddr::V4(src_ip), tcp_pkt.src_port()),
                                dst: SocketAddr::new(IpAddr::V4(dst_ip), tcp_pkt.dst_port()),
                            };
                            if tcp_pkt.syn() && !tcp_pkt.ack() && !flows.contains_key(&key) {
                                let rx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                                let tx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                                let mut sock = TcpSocket::new(rx_buf, tx_buf);
                                let dst_ep = IpEndpoint::new(
                                    smoltcp::wire::IpAddress::v4(dst_ip.octets()[0], dst_ip.octets()[1], dst_ip.octets()[2], dst_ip.octets()[3]),
                                    tcp_pkt.dst_port(),
                                );
                                if sock.listen(dst_ep).is_ok() {
                                    let handle = sockets.add(sock);
                                    let (to_rem_tx, to_rem_rx) = mpsc::channel::<Vec<u8>>(64);
                                    let (from_rem_tx, from_rem_rx) = mpsc::channel::<Vec<u8>>(64);
                                    flows.insert(key, TcpFlowBridge {
                                        handle,
                                        to_remote: to_rem_tx,
                                        from_remote: from_rem_rx,
                                        remote_eof: false,
                                        local_closed: false,
                                        pending_write: Vec::new(),
                                    });
                                    let pool_c = pool.clone();
                                    let dst_addr = TargetAddr::Ipv4(dst_ip.octets(), key.dst.port());
                                    tokio::spawn(async move {
                                        bridge_tcp_to_saturn(pool_c, dst_addr, to_rem_rx, from_rem_tx).await;
                                    });
                                }
                            }
                            device.rx_queue.push_back(raw);
                        }
                    }
                    _ => {}
                }
            }
            Some(udp_reply) = udp_out_rx.recv() => {
                let _ = io.send_packet(&udp_reply);
            }
            _ = tick.tick() => {}
        }

        let now = SmolInstant::now();
        let _ = iface.poll(now, &mut device, &mut sockets);

        // Flush smoltcp outgoing IP packets back into TUN.
        for out_pkt in device.tx_out.drain(..) {
            let _ = io.send_packet(&out_pkt);
        }

        // Pump bytes between smoltcp sockets and Saturn stream tasks.
        let mut closed_keys = Vec::new();
        for (key, bridge) in flows.iter_mut() {
            let sock = sockets.get_mut::<TcpSocket>(bridge.handle);

            // Drain data from local app (smoltcp) -> Saturn remote stream
            if sock.can_recv() {
                let mut tmp = vec![0u8; 16 * 1024];
                if let Ok(n) = sock.recv_slice(&mut tmp) {
                    if n > 0 {
                        pool.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                        tmp.truncate(n);
                        if bridge.to_remote.try_send(tmp).is_err() {
                            sock.abort();
                        }
                    }
                }
            }

            // Pull data from Saturn remote stream -> local app (smoltcp)
            if bridge.pending_write.is_empty() && !bridge.remote_eof {
                match bridge.from_remote.try_recv() {
                    Ok(chunk) if chunk.is_empty() => bridge.remote_eof = true,
                    Ok(chunk) => bridge.pending_write = chunk,
                    Err(mpsc::error::TryRecvError::Disconnected) => bridge.remote_eof = true,
                    Err(mpsc::error::TryRecvError::Empty) => {}
                }
            }
            if !bridge.pending_write.is_empty() && sock.can_send() {
                if let Ok(n) = sock.send_slice(&bridge.pending_write) {
                    pool.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                    if n >= bridge.pending_write.len() {
                        bridge.pending_write.clear();
                    } else {
                        bridge.pending_write.drain(..n);
                    }
                }
            }
            if bridge.remote_eof && bridge.pending_write.is_empty() && !bridge.local_closed {
                sock.close();
                bridge.local_closed = true;
            }
            if sock.state() == tcp::State::Closed && !sock.may_recv() && !sock.may_send() {
                closed_keys.push(*key);
            }
        }
        for k in closed_keys {
            if let Some(b) = flows.remove(&k) {
                sockets.remove(b.handle);
            }
        }

        if last_stats.elapsed() >= Duration::from_secs(1) {
            last_stats = Instant::now();
            let tr = pool.current_transport().await;
            let rtt = pool.rtt_ms.load(Ordering::Relaxed);
            events::emit_stats(
                pool.bytes_up.load(Ordering::Relaxed),
                pool.bytes_down.load(Ordering::Relaxed),
                flows.len() as u32,
                if rtt > 0 { Some(rtt) } else { None },
                tr,
            );
        }
    }

    io.shutdown();
    Ok(())
}

async fn bridge_tcp_to_saturn(
    pool: Arc<SessionPool>,
    target: TargetAddr,
    mut to_remote: mpsc::Receiver<Vec<u8>>,
    from_remote: mpsc::Sender<Vec<u8>>,
) {
    let Ok((mut tsend, mut trecv)) = pool.open_bi().await else {
        let _ = from_remote.send(Vec::new()).await;
        return;
    };
    let mut hdr = vec![STREAM_TCP];
    if target.encode(&mut hdr).is_err() || tsend.write_all(&hdr).await.is_err() {
        let _ = from_remote.send(Vec::new()).await;
        return;
    }
    let Ok(Ok(0)) = tokio::time::timeout(Duration::from_secs(10), trecv.read_u8()).await else {
        let _ = from_remote.send(Vec::new()).await;
        return;
    };
    pool.active_streams.fetch_add(1, Ordering::Relaxed);
    let up = async {
        while let Some(chunk) = to_remote.recv().await {
            if tsend.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = tsend.finish().await;
    };
    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match trecv.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if from_remote.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = from_remote.send(Vec::new()).await;
    };
    tokio::join!(up, down);
    pool.active_streams.fetch_sub(1, Ordering::Relaxed);
}

async fn forward_udp_packet(
    pool: Arc<SessionPool>,
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
    out_tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) = (src, dst) else {
        return Ok(());
    };
    // Fast-path DNS (port 53) via STREAM_DNS.
    if dst_v4.port() == 53 {
        let (mut tsend, mut trecv) = pool.open_bi().await?;
        tsend.write_u8(STREAM_DNS).await?;
        tsend.write_u16(payload.len() as u16).await?;
        tsend.write_all(&payload).await?;
        let _ = tsend.finish().await;
        pool.bytes_up
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        let rlen = tokio::time::timeout(Duration::from_secs(4), trecv.read_u16())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns timeout"))??
            as usize;
        if rlen > 0 && rlen <= 4096 {
            let mut reply = vec![0u8; rlen];
            trecv.read_exact(&mut reply).await?;
            pool.bytes_down.fetch_add(rlen as u64, Ordering::Relaxed);
            if let Some(pkt) = build_udp_ipv4_packet(
                *dst_v4.ip(),
                dst_v4.port(),
                *src_v4.ip(),
                src_v4.port(),
                &reply,
            ) {
                let _ = out_tx.send(pkt).await;
            }
        }
        return Ok(());
    }

    // Generic UDP packet via STREAM_UDP (one-shot request/reply window).
    let (mut tsend, mut trecv) = pool.open_bi().await?;
    tsend.write_u8(STREAM_UDP).await?;
    if trecv.read_u8().await? != 0 {
        return Ok(());
    }
    let pkt = UdpPacket {
        session_id: 1,
        addr: TargetAddr::Ipv4(dst_v4.ip().octets(), dst_v4.port()),
        payload,
    };
    let mut wire = Vec::new();
    pkt.encode(&mut wire)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    pool.bytes_up
        .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
    tsend.write_u16(wire.len() as u16).await?;
    tsend.write_all(&wire).await?;

    let mut len_buf = [0u8; 2];
    if let Ok(Ok(())) =
        tokio::time::timeout(Duration::from_secs(3), trecv.read_exact(&mut len_buf)).await
    {
        let rlen = u16::from_be_bytes(len_buf) as usize;
        let mut rwire = vec![0u8; rlen];
        if trecv.read_exact(&mut rwire).await.is_ok() {
            if let Ok(rpkt) = UdpPacket::decode(&rwire) {
                pool.bytes_down
                    .fetch_add(rpkt.payload.len() as u64, Ordering::Relaxed);
                if let Some(ip_pkt) = build_udp_ipv4_packet(
                    *dst_v4.ip(),
                    dst_v4.port(),
                    *src_v4.ip(),
                    src_v4.port(),
                    &rpkt.payload,
                ) {
                    let _ = out_tx.send(ip_pkt).await;
                }
            }
        }
    }
    let _ = tsend.finish().await;
    Ok(())
}

fn build_icmp_echo_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 28 {
        return None;
    }
    let ihl = ((req[0] & 0x0F) as usize) * 4;
    if req.len() < ihl + 8 || req[ihl] != 8 {
        return None;
    }
    let mut reply = req.to_vec();
    // Swap src & dst IPv4
    for i in 0..4 {
        reply.swap(12 + i, 16 + i);
    }
    // ICMP type 8 (echo req) -> 0 (echo reply)
    reply[ihl] = 0;
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let csum = inet_checksum(&reply[ihl..]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&csum.to_be_bytes());
    // Recompute IPv4 header checksum
    reply[10] = 0;
    reply[11] = 0;
    let ip_csum = inet_checksum(&reply[..ihl]);
    reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    Some(reply)
}

pub fn build_udp_ipv4_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut buf = vec![0u8; total_len];
    let repr = Ipv4Repr {
        src_addr: smoltcp::wire::Ipv4Address(src_ip.octets()),
        dst_addr: smoltcp::wire::Ipv4Address(dst_ip.octets()),
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
    repr.emit(&mut ip_pkt, &smoltcp::phy::ChecksumCapabilities::default());
    let mut udp_pkt = SmolUdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_pkt.set_src_port(src_port);
    udp_pkt.set_dst_port(dst_port);
    udp_pkt.set_len(udp_len as u16);
    udp_pkt.payload_mut().copy_from_slice(payload);
    udp_pkt.fill_checksum(
        &smoltcp::wire::IpAddress::Ipv4(repr.src_addr),
        &smoltcp::wire::IpAddress::Ipv4(repr.dst_addr),
    );
    Some(buf)
}

fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&b) = rem.first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
