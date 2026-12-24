//! Unified transport session (`QUIC/H3` primary + `TCP/TLS H2` fallback) and reconnecting
//! `SessionPool` with fresh DNS resolution, random padding, jittered keepalives, and live RTT.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use quinn::{Connection, Endpoint, RecvStream as QuinnRecv, SendStream as QuinnSend};
use rand_core::RngCore;
use rustls::pki_types::ServerName;
use saturn_core::auth::{sign_auth, verifying_key_bytes};
use saturn_core::control::{AuthOk, AuthRequest, ControlMessage, MAX_CONTROL_FRAME};
use saturn_core::uri::TransportMode;
use saturn_core::{
    ALPN_H2, ALPN_H3, ALPN_HTTP11, ALPN_SATURN, PROTOCOL_VERSION, TCP_AUTH_PREFACE,
    TLS_CHANNEL_BINDING_LABEL,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use crate::events;
use crate::tcp_mux::{MuxConnection, MuxRecvStream, MuxSendStream};
use crate::tls::{build_quic_client_config, build_rustls_client_config, ServerCertMode};
use crate::{now_ms, random_nonce, DEFAULT_HANDSHAKE_TIMEOUT};

pub type ProtectSocketFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Bidirectional stream over either QUIC or TCP/TLS Mux.
pub enum TunnelSend {
    Quic(QuinnSend),
    Tcp(MuxSendStream),
}

pub enum TunnelRecv {
    Quic(QuinnRecv),
    Tcp(MuxRecvStream),
}

impl TunnelSend {
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Quic(s) => s.write_all(buf).await.map_err(to_io),
            Self::Tcp(s) => s.write_all(buf).await,
        }
    }

    pub async fn write_u8(&mut self, b: u8) -> io::Result<()> {
        self.write_all(&[b]).await
    }

    pub async fn write_u16(&mut self, v: u16) -> io::Result<()> {
        self.write_all(&v.to_be_bytes()).await
    }

    pub async fn finish(&mut self) -> io::Result<()> {
        match self {
            Self::Quic(s) => s.finish().map_err(to_io),
            Self::Tcp(s) => s.finish().await,
        }
    }
}

impl TunnelRecv {
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Quic(r) => r.read(buf).await.map_err(to_io).map(|o| o.unwrap_or(0)),
            Self::Tcp(r) => r.read(buf).await,
        }
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Quic(r) => r.read_exact(buf).await.map_err(to_io),
            Self::Tcp(r) => r.read_exact(buf).await.map(|_| ()),
        }
    }

    pub async fn read_u8(&mut self) -> io::Result<u8> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b).await?;
        Ok(b[0])
    }

    pub async fn read_u16(&mut self) -> io::Result<u16> {
        let mut b = [0u8; 2];
        self.read_exact(&mut b).await?;
        Ok(u16::from_be_bytes(b))
    }

    pub async fn read_to_end(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        match self {
            Self::Quic(r) => r.read_to_end(limit).await.map_err(to_io),
            Self::Tcp(r) => {
                let mut out = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = r.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    if out.len() + n > limit {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "frame too large",
                        ));
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Ok(out)
            }
        }
    }
}

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

impl AsyncWrite for TunnelSend {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf).map_err(to_io),
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for TunnelRecv {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Quic(r) => Pin::new(r).poll_read(cx, buf),
            Self::Tcp(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

fn to_io<E: std::fmt::Display>(err: E) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, err.to_string())
}

#[derive(Clone)]
pub enum TunnelSession {
    Quic {
        conn: Connection,
        rtt_ms: Arc<AtomicU64>,
    },
    Tcp {
        mux: MuxConnection,
    },
}

impl TunnelSession {
    pub fn transport_kind(&self) -> &'static str {
        match self {
            Self::Quic { .. } => "quic",
            Self::Tcp { .. } => "tcp",
        }
    }

    pub fn is_closed(&self) -> bool {
        match self {
            Self::Quic { conn, .. } => conn.close_reason().is_some(),
            Self::Tcp { mux } => mux.is_closed(),
        }
    }

    pub fn rtt_ms(&self) -> Option<u64> {
        match self {
            Self::Quic { conn, rtt_ms } => {
                let stored = rtt_ms.load(Ordering::Relaxed);
                if stored > 0 {
                    Some(stored)
                } else {
                    Some(conn.rtt().as_millis() as u64)
                }
            }
            Self::Tcp { mux } => mux.rtt_ms(),
        }
    }

    pub async fn open_bi(&self) -> io::Result<(TunnelSend, TunnelRecv)> {
        match self {
            Self::Quic { conn, .. } => {
                let (s, r) = conn.open_bi().await.map_err(to_io)?;
                Ok((TunnelSend::Quic(s), TunnelRecv::Quic(r)))
            }
            Self::Tcp { mux } => {
                let (s, r) = mux.open_bi().await?;
                Ok((TunnelSend::Tcp(s), TunnelRecv::Tcp(r)))
            }
        }
    }

    pub async fn send_datagram(&self, data: Vec<u8>) -> io::Result<()> {
        match self {
            Self::Quic { conn, .. } => conn.send_datagram(data.into()).map_err(to_io),
            Self::Tcp { mux } => mux.send_datagram(data).await,
        }
    }

    pub async fn recv_datagram(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::Quic { conn, .. } => conn
                .read_datagram()
                .await
                .map(|b| b.to_vec())
                .map_err(to_io),
            Self::Tcp { mux } => mux.recv_datagram().await,
        }
    }

    pub fn close(&self) {
        match self {
            Self::Quic { conn, .. } => conn.close(0u32.into(), b"bye"),
            Self::Tcp { mux } => mux.close(),
        }
    }
}

/// Configuration for `SessionPool`.
#[derive(Clone)]
pub struct SessionPoolConfig {
    pub addresses: Vec<String>,
    pub sni: String,
    pub cert_mode: ServerCertMode,
    pub device_key: SigningKey,
    pub enroll_grant: Option<Vec<u8>>,
    pub transport: TransportMode,
    pub stealth: bool,
    pub padding: bool,
    pub keepalive: Duration,
    pub idle_timeout: Duration,
    pub protect_socket: Option<ProtectSocketFn>,
}

/// Maintains an authenticated, auto-reconnecting Saturn session with QUIC -> TCP/TLS fallback.
pub struct SessionPool {
    cfg: SessionPoolConfig,
    current: Mutex<Option<TunnelSession>>,
    connect_lock: Mutex<()>,
    quic_endpoint: Mutex<Option<Endpoint>>,
    closed: AtomicBool,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub active_streams: AtomicU64,
    pub rtt_ms: AtomicU64,
    grant_consumed: AtomicBool,
}

impl SessionPool {
    pub fn new(cfg: SessionPoolConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            current: Mutex::new(None),
            connect_lock: Mutex::new(()),
            quic_endpoint: Mutex::new(None),
            closed: AtomicBool::new(false),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            rtt_ms: AtomicU64::new(0),
            grant_consumed: AtomicBool::new(false),
        })
    }

    pub async fn current_transport(&self) -> Option<&'static str> {
        self.current
            .lock()
            .await
            .as_ref()
            .filter(|s| !s.is_closed())
            .map(|s| s.transport_kind())
    }

    pub async fn get_or_connect(self: &Arc<Self>) -> Result<TunnelSession, io::Error> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "pool closed"));
        }
        if let Some(s) = self.current.lock().await.clone() {
            if !s.is_closed() {
                return Ok(s);
            }
        }
        let _guard = self.connect_lock.lock().await;
        if let Some(s) = self.current.lock().await.clone() {
            if !s.is_closed() {
                return Ok(s);
            }
        }
        events::emit_state("connecting", None, None);
        let session = self.connect_once().await?;
        let kind = session.transport_kind();
        if let Some(rtt) = session.rtt_ms() {
            self.rtt_ms.store(rtt, Ordering::Relaxed);
        }
        *self.current.lock().await = Some(session.clone());
        events::emit_state("connected", Some(kind), None);
        Ok(session)
    }

    pub async fn open_bi(self: &Arc<Self>) -> Result<(TunnelSend, TunnelRecv), io::Error> {
        let mut last_err = None;
        for attempt in 0..2 {
            let session = self.get_or_connect().await?;
            match session.open_bi().await {
                Ok(pair) => return Ok(pair),
                Err(err) => {
                    last_err = Some(err);
                    // Clear dead session and retry once cleanly.
                    let mut cur = self.current.lock().await;
                    if attempt == 0
                        || cur.as_ref().is_some_and(|s| {
                            s.transport_kind() == session.transport_kind() && s.is_closed()
                        })
                    {
                        *cur = None;
                    }
                    drop(cur);
                    events::emit_state("reconnecting", None, None);
                }
            }
        }
        Err(last_err
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "reconnect failed")))
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Some(s) = self.current.lock().await.take() {
            s.close();
        }
        if let Some(ep) = self.quic_endpoint.lock().await.take() {
            ep.close(0u32.into(), b"shutdown");
        }
    }

    async fn resolve_addresses(&self) -> Result<Vec<SocketAddr>, io::Error> {
        let mut resolved = Vec::new();
        for addr_str in &self.cfg.addresses {
            if let Ok(sa) = addr_str.parse::<SocketAddr>() {
                resolved.push(sa);
            } else {
                match lookup_host(addr_str).await {
                    Ok(iter) => resolved.extend(iter),
                    Err(e) => {
                        events::emit_log("warn", &format!("DNS lookup failed for {addr_str}: {e}"));
                    }
                }
            }
        }
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "server addresses resolved to nothing",
            ));
        }
        Ok(resolved)
    }

    async fn connect_once(self: &Arc<Self>) -> Result<TunnelSession, io::Error> {
        let addrs = self.resolve_addresses().await?;
        let mut last_err =
            io::Error::new(io::ErrorKind::ConnectionRefused, "no transport succeeded");

        for addr in addrs {
            match self.cfg.transport {
                TransportMode::Quic => match self.connect_quic(addr).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last_err = e,
                },
                TransportMode::Tcp => match self.connect_tcp_tls(addr).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last_err = e,
                },
                TransportMode::Auto => {
                    // Prefer QUIC/H3 first (3.5s budget); fall back seamlessly to TCP/TLS H2.
                    match tokio::time::timeout(Duration::from_millis(3500), self.connect_quic(addr))
                        .await
                    {
                        Ok(Ok(s)) => return Ok(s),
                        Ok(Err(e)) => {
                            events::emit_log(
                                "info",
                                &format!("QUIC failed ({e}); falling back to TCP/TLS"),
                            );
                        }
                        Err(_) => {
                            events::emit_log("info", "QUIC timed out; falling back to TCP/TLS");
                        }
                    }
                    match self.connect_tcp_tls(addr).await {
                        Ok(s) => return Ok(s),
                        Err(e) => last_err = e,
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn connect_quic(
        self: &Arc<Self>,
        server_addr: SocketAddr,
    ) -> Result<TunnelSession, io::Error> {
        let alpns = if self.cfg.stealth {
            vec![ALPN_H3.to_vec()]
        } else {
            vec![ALPN_SATURN.to_vec()]
        };
        let quic_cfg = build_quic_client_config(
            &self.cfg.cert_mode,
            alpns,
            self.cfg.keepalive,
            self.cfg.idle_timeout,
        )
        .map_err(to_io)?;

        let bind_addr = match server_addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = create_udp_socket(bind_addr, self.cfg.protect_socket.as_ref())?;
        let mut endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime"))?,
        )
        .map_err(to_io)?;
        endpoint.set_default_client_config(quic_cfg);

        let conn = tokio::time::timeout(
            DEFAULT_HANDSHAKE_TIMEOUT,
            endpoint
                .connect(server_addr, &self.cfg.sni)
                .map_err(to_io)?,
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake timeout"))?
        .map_err(to_io)?;

        let mut binding = [0u8; 32];
        conn.export_keying_material(&mut binding, TLS_CHANNEL_BINDING_LABEL, &[])
            .map_err(|_| io::Error::other("TLS exporter failed"))?;

        let (mut send, recv) = tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "auth stream open timeout"))?
            .map_err(to_io)?;

        let frame = self.build_auth_frame(&binding)?;
        if self.cfg.padding {
            let pad = random_pad_frame();
            send.write_all(&pad).await.map_err(to_io)?;
        }
        send.write_all(&frame).await.map_err(to_io)?;

        let mut t_recv = TunnelRecv::Quic(recv);
        let resp_frame = tokio::time::timeout(
            DEFAULT_HANDSHAKE_TIMEOUT,
            read_control_frame_async(&mut t_recv),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "auth reply timeout"))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "auth closed by server"))?;

        self.handle_auth_reply(&resp_frame)?;

        // Keep Stream 0 open for jittered Ping/Pong keepalive & RTT measurement.
        let rtt_cell = Arc::new(AtomicU64::new(conn.rtt().as_millis() as u64));
        let ping_rtt = rtt_cell.clone();
        let pool_rtt = self.clone();
        let keepalive = self.cfg.keepalive;
        let ping_conn = conn.clone();
        tokio::spawn(async move {
            loop {
                let jitter = (rand_u64() % 40) as f64 / 100.0 - 0.2;
                let wait = keepalive.mul_f64((1.0 + jitter).max(0.5));
                tokio::time::sleep(wait).await;
                if ping_conn.close_reason().is_some() {
                    break;
                }
                let nonce = rand_u64();
                let sent_at = Instant::now();
                let mut out = Vec::new();
                let ping = ControlMessage::Ping { nonce };
                if ping.encode(&mut out).is_err() {
                    break;
                }
                if send.write_all(&out).await.is_err() {
                    break;
                }
                if let Ok(Some(resp)) = tokio::time::timeout(
                    Duration::from_secs(5),
                    read_control_frame_async(&mut t_recv),
                )
                .await
                {
                    if let Ok(ControlMessage::Pong { nonce: r }) = ControlMessage::decode(&resp) {
                        if r == nonce {
                            let ms = sent_at.elapsed().as_millis().max(1) as u64;
                            ping_rtt.store(ms, Ordering::Relaxed);
                            pool_rtt.rtt_ms.store(ms, Ordering::Relaxed);
                        }
                    }
                }
            }
        });

        // Retain the latest QUIC endpoint so close() shuts it down cleanly.
        if let Some(old) = self.quic_endpoint.lock().await.replace(endpoint) {
            old.close(0u32.into(), b"replaced");
        }

        Ok(TunnelSession::Quic {
            conn,
            rtt_ms: rtt_cell,
        })
    }

    async fn connect_tcp_tls(
        self: &Arc<Self>,
        server_addr: SocketAddr,
    ) -> Result<TunnelSession, io::Error> {
        let alpns = if self.cfg.stealth {
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
        } else {
            vec![ALPN_SATURN.to_vec()]
        };
        let rustls_cfg = build_rustls_client_config(&self.cfg.cert_mode, alpns).map_err(to_io)?;
        let connector = TlsConnector::from(Arc::new(rustls_cfg));

        let tcp = create_tcp_stream(server_addr, self.cfg.protect_socket.as_ref()).await?;
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from(self.cfg.sni.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))?;
        let mut tls = tokio::time::timeout(
            DEFAULT_HANDSHAKE_TIMEOUT,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))??;

        let mut binding = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut binding, TLS_CHANNEL_BINDING_LABEL, Some(&[]))
            .map_err(|_| io::Error::other("TLS exporter failed"))?;

        tls.write_all(&TCP_AUTH_PREFACE).await?;

        let frame = self.build_auth_frame(&binding)?;
        if self.cfg.padding {
            let pad = random_pad_frame();
            tls.write_all(&pad).await?;
        }
        tls.write_all(&frame).await?;
        tls.flush().await?;

        let resp_frame = tokio::time::timeout(
            DEFAULT_HANDSHAKE_TIMEOUT,
            read_control_frame_async(&mut tls),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "auth reply timeout"))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "auth closed by server"))?;

        self.handle_auth_reply(&resp_frame)?;
        let mux = MuxConnection::new(tls, true);

        // Spawn jittered keepalive ping loop for RTT measurement & dead-path detection.
        let ping_mux = mux.clone();
        let pool_ref = self.clone();
        let keepalive = self.cfg.keepalive;
        tokio::spawn(async move {
            loop {
                let jitter = (rand_u64() % 40) as f64 / 100.0 - 0.2;
                let wait = keepalive.mul_f64((1.0 + jitter).max(0.5));
                tokio::time::sleep(wait).await;
                if ping_mux.is_closed() {
                    break;
                }
                if ping_mux.send_ping().await.is_err() {
                    break;
                }
                if let Some(rtt) = ping_mux.rtt_ms() {
                    pool_ref.rtt_ms.store(rtt, Ordering::Relaxed);
                }
            }
        });

        Ok(TunnelSession::Tcp { mux })
    }

    fn build_auth_frame(&self, binding: &[u8; 32]) -> Result<Vec<u8>, io::Error> {
        let nonce = random_nonce();
        let ts = now_ms();
        let auth = AuthRequest {
            version: PROTOCOL_VERSION,
            device_pubkey: verifying_key_bytes(&self.cfg.device_key),
            session_nonce: nonce,
            timestamp_ms: ts,
            signature: sign_auth(&self.cfg.device_key, PROTOCOL_VERSION, &nonce, ts, binding),
        };
        let msg = if let Some(ref grant) = self.cfg.enroll_grant {
            if !self.grant_consumed.load(Ordering::Relaxed) {
                ControlMessage::EnrollRequest {
                    grant: grant.clone(),
                    auth,
                }
            } else {
                ControlMessage::AuthRequest(auth)
            }
        } else {
            ControlMessage::AuthRequest(auth)
        };
        let mut out = Vec::new();
        msg.encode(&mut out).map_err(to_io)?;
        Ok(out)
    }

    fn handle_auth_reply(&self, bytes: &[u8]) -> Result<AuthOk, io::Error> {
        match ControlMessage::decode(bytes).map_err(to_io)? {
            ControlMessage::AuthOk(ok) => {
                self.grant_consumed.store(true, Ordering::Relaxed);
                Ok(ok)
            }
            ControlMessage::AuthReject(rej) => {
                let reason = format!("{:?}", rej.reason);
                events::emit_auth_error(&reason, &rej.detail);
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("auth rejected ({reason}): {}", rej.detail),
                ))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected auth reply: {other:?}"),
            )),
        }
    }
}

fn random_pad_frame() -> Vec<u8> {
    let pad_len = (16 + (rand_u64() % 240)) as usize;
    let mut pad = vec![0u8; pad_len];
    rand_core::OsRng.fill_bytes(&mut pad);
    let mut out = Vec::new();
    let _ = ControlMessage::Pad(pad).encode(&mut out);
    out
}

pub(crate) fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut b);
    u64::from_ne_bytes(b)
}

pub async fn read_control_frame_async<R: AsyncRead + Unpin>(recv: &mut R) -> Option<Vec<u8>> {
    loop {
        let mut prefix = [0u8; 5];
        recv.read_exact(&mut prefix).await.ok()?;
        let len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
        if len > MAX_CONTROL_FRAME {
            return None;
        }
        let mut payload = vec![0u8; len];
        recv.read_exact(&mut payload).await.ok()?;
        // Skip transparent Pad frames (kind == 0x03).
        if prefix[0] == 0x03 {
            continue;
        }
        let mut frame = Vec::with_capacity(5 + len);
        frame.extend_from_slice(&prefix);
        frame.extend_from_slice(&payload);
        return Some(frame);
    }
}

fn create_udp_socket(
    bind_addr: SocketAddr,
    protect: Option<&ProtectSocketFn>,
) -> io::Result<std::net::UdpSocket> {
    let domain = if bind_addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_nonblocking(true);
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    if let Some(cb) = protect {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if !cb(sock.as_raw_fd()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "protect_socket rejected UDP socket",
                ));
            }
        }
        #[cfg(windows)]
        {
            let _ = cb;
        }
    }
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

async fn create_tcp_stream(
    server_addr: SocketAddr,
    protect: Option<&ProtectSocketFn>,
) -> io::Result<TcpStream> {
    let domain = if server_addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    let _ = sock.set_nonblocking(true);
    if let Some(cb) = protect {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if !cb(sock.as_raw_fd()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "protect_socket rejected TCP socket",
                ));
            }
        }
        #[cfg(windows)]
        {
            let _ = cb;
        }
    }
    match sock.connect(&server_addr.into()) {
        Ok(()) => {}
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock
                || e.raw_os_error() == Some(115)
                || e.raw_os_error() == Some(10035) => {}
        Err(e) => return Err(e),
    }
    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;
    tokio::time::timeout(Duration::from_secs(10), stream.writable())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))??;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}
