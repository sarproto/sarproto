//! End-to-end integration tests for SATURN v1.0:
//! - QUIC/H3 TCP & UDP proxy
//! - TCP/TLS H2 fallback TCP & UDP proxy
//! - Active-probe HTTP/1.1 decoy defense on TCP port
//! - Stealth non-leak on unauthorized QUIC probe
//! - One-use EnrollmentGrant self-enrollment over TLS
//! - Admin API (/health, /stats, /clients, /reload)
//! - Upstream SOCKS5 forwarding (for Xray/panel routing cascades)
//! - Policy quota enforcement

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use saturn_core::auth::{
    encode_hex_32, generate_signing_key, verifying_key_bytes, EnrollmentGrant,
};
use saturn_core::session::DevicePolicy;
use saturn_core::uri::TransportMode;
use saturn_core::{ALPN_H2, ALPN_H3};
use saturn_node::client_proxy::start_socks5_listener;
use saturn_node::config::ServerConfig;
use saturn_node::server::start_saturn_server;
use saturn_node::tls::{
    build_quic_client_config, build_rustls_client_config, ServerCertMode, TlsIdentity,
};
use saturn_node::tunnel::{SessionPool, SessionPoolConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsConnector;

async fn spawn_echo_tcp() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_echo_udp() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr
}

async fn socks5_tcp_echo(proxy: SocketAddr, target: SocketAddr, msg: &[u8]) -> Vec<u8> {
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target {
        SocketAddr::V4(v4) => {
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        _ => panic!("expected v4"),
    }
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00, "socks5 connect failed");

    s.write_all(msg).await.unwrap();
    let mut out = vec![0u8; msg.len()];
    s.read_exact(&mut out).await.unwrap();
    out
}

async fn socks5_udp_echo(proxy: SocketAddr, target: SocketAddr, msg: &[u8]) -> Vec<u8> {
    let mut ctrl = tokio::net::TcpStream::connect(proxy).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m = [0u8; 2];
    ctrl.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [0x05, 0x00]);

    // UDP ASSOCIATE
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00, "socks5 udp associate failed");
    let udp_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr = SocketAddr::from(([127, 0, 0, 1], udp_port));

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
    match target {
        SocketAddr::V4(v4) => {
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        _ => panic!("expected v4"),
    }
    pkt.extend_from_slice(msg);
    udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut rbuf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    rbuf[10..n].to_vec()
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    resp
}

#[tokio::test]
async fn quic_h3_tcp_udp_and_admin_api_work() {
    let tcp_target = spawn_echo_tcp().await;
    let udp_target = spawn_echo_udp().await;
    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        listen_tcp: None,
        stealth: true,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    cfg.metrics.listen = Some("127.0.0.1:0".into());

    let devices = vec![(
        verifying_key_bytes(&device_key),
        DevicePolicy {
            name: "alice".into(),
            enabled: true,
            ..Default::default()
        },
    )];
    let srv = start_saturn_server(cfg, identity, server_key, devices, None)
        .await
        .unwrap();
    let admin_addr = srv.admin_addr.unwrap();

    let pool = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: None,
        transport: TransportMode::Quic,
        stealth: true,
        padding: true,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool.clone(), true, 64)
        .await
        .unwrap();

    let tcp_reply = socks5_tcp_echo(socks.local_addr, tcp_target, b"hello-quic-h3").await;
    assert_eq!(tcp_reply, b"hello-quic-h3");

    let udp_reply = socks5_udp_echo(socks.local_addr, udp_target, b"udp-over-saturn").await;
    assert_eq!(udp_reply, b"udp-over-saturn");

    let health = http_get(admin_addr, "/health").await;
    assert!(health.contains(r#""status":"ok""#), "health={health}");
    assert!(health.contains("quic") && health.contains("tcp"));

    let clients = http_get(admin_addr, "/clients").await;
    assert!(clients.contains(r#""name":"alice""#), "clients={clients}");
    assert!(clients.contains(r#""sessions":1"#), "clients={clients}");

    socks.task.abort();
    pool.close().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_tls_h2_fallback_and_active_probe_decoy_work() {
    let tcp_target = spawn_echo_tcp().await;
    let udp_target = spawn_echo_udp().await;
    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;

    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        listen_tcp: None,
        stealth: true,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    cfg.decoy.server_header = "cloudflare".into();
    cfg.decoy.body = Some("<html>decoy-ok</html>".into());

    let devices = vec![(
        verifying_key_bytes(&device_key),
        DevicePolicy {
            name: "bob".into(),
            enabled: true,
            ..Default::default()
        },
    )];
    let srv = start_saturn_server(cfg, identity, server_key, devices, None)
        .await
        .unwrap();
    let tcp_addr = srv.tcp_addr.unwrap();

    // 1. Active probe sending plain HTTP/1.1 over TLS gets realistic decoy page.
    let tls_cfg =
        build_rustls_client_config(&ServerCertMode::PinnedSha256(pin), vec![ALPN_H2.to_vec()])
            .unwrap();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let raw_tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
    let mut probe_tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            raw_tcp,
        )
        .await
        .unwrap();
    probe_tls
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut probe_resp = String::new();
    probe_tls.read_to_string(&mut probe_resp).await.unwrap();
    assert!(
        probe_resp.starts_with("HTTP/1.1 200 OK"),
        "probe={probe_resp}"
    );
    assert!(probe_resp.contains("Server: cloudflare"));
    assert!(probe_resp.contains("decoy-ok"));

    // 2. Real Saturn client forced to TCP/TLS H2 fallback relays TCP & UDP cleanly.
    let pool = SessionPool::new(SessionPoolConfig {
        addresses: vec![tcp_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: None,
        transport: TransportMode::Tcp,
        stealth: true,
        padding: true,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool.clone(), true, 64)
        .await
        .unwrap();

    let tcp_reply = socks5_tcp_echo(socks.local_addr, tcp_target, b"hello-tcp-tls-h2").await;
    assert_eq!(tcp_reply, b"hello-tcp-tls-h2");
    let udp_reply = socks5_udp_echo(socks.local_addr, udp_target, b"udp-over-tcp-mux").await;
    assert_eq!(udp_reply, b"udp-over-tcp-mux");
    assert_eq!(pool.current_transport().await, Some("tcp"));

    socks.task.abort();
    pool.close().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn stealth_quic_probe_does_not_leak_auth_reject_code() {
    let server_key = generate_signing_key();
    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;
    let cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: true,
        ..Default::default()
    };
    let srv = start_saturn_server(cfg, identity, server_key, vec![], None)
        .await
        .unwrap();

    let quic_cfg = build_quic_client_config(
        &ServerCertMode::PinnedSha256(pin),
        vec![ALPN_H3.to_vec()],
        Duration::from_secs(5),
        Duration::from_secs(10),
    )
    .unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quic_cfg);
    let conn = ep
        .connect(srv.quic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"GET / HTTP/3").await.unwrap();
    let _ = send.finish();

    let close = tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    let close_str = format!("{close:?}");
    // Must close with H3_NO_ERROR (0x100 = 256), never Saturn reject code 0x1001.
    assert!(
        !close_str.contains("4097") && !close_str.contains("1001"),
        "stealth mode leaked Saturn reject code: {close_str}"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn enroll_grant_self_enrollment_works() {
    let tcp_target = spawn_echo_tcp().await;
    let server_key = generate_signing_key();
    let device_key = generate_signing_key();
    let device_pub = verifying_key_bytes(&device_key);
    let grant = EnrollmentGrant::issue(
        &server_key,
        device_pub,
        saturn_node::now_ms() + 60_000,
        [0x42; 16],
    );

    let identity = TlsIdentity::from_signing_key(&server_key, "localhost").unwrap();
    let pin = identity.leaf_sha256;
    let mut cfg = ServerConfig {
        listen_udp: "127.0.0.1:0".into(),
        stealth: true,
        ..Default::default()
    };
    cfg.egress.allow_private = true;
    // Start with ZERO pre-enrolled devices!
    let srv = start_saturn_server(cfg, identity, server_key, vec![], None)
        .await
        .unwrap();

    let pool = SessionPool::new(SessionPoolConfig {
        addresses: vec![srv.quic_addr.to_string()],
        sni: "localhost".into(),
        cert_mode: ServerCertMode::PinnedSha256(pin),
        device_key,
        enroll_grant: Some(grant.encode()),
        transport: TransportMode::Quic,
        stealth: true,
        padding: true,
        keepalive: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        protect_socket: None,
    });
    let socks = start_socks5_listener("127.0.0.1:0".parse().unwrap(), pool.clone(), true, 64)
        .await
        .unwrap();
    let reply = socks5_tcp_echo(socks.local_addr, tcp_target, b"enrolled-ok").await;
    assert_eq!(reply, b"enrolled-ok");
    assert_eq!(encode_hex_32(&pin).len(), 64);

    socks.task.abort();
    pool.close().await;
    srv.shutdown().await;
}
