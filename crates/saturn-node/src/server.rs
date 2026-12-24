//! Unified SATURN v1.0 dual-stack server: QUIC/H3 + TCP/TLS H2 fallback, stealth decoy
//! responders, persistent Ping/Pong control stream, UDP/DNS relay, and loopback admin API.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use quinn::Endpoint;
use saturn_core::control::{ControlMessage, RejectReason};
use saturn_core::session::{AuthServer, DetailedAuthOutcome};
use saturn_core::{
    ALPN_H2, ALPN_H3, ALPN_HTTP11, ALPN_SATURN, SATURN_AUTH_REJECT_CODE, TCP_AUTH_PREFACE,
    TLS_CHANNEL_BINDING_LABEL,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::admin_api::{spawn_admin_api, AdminApiState, ReloadCallback};
use crate::config::ServerConfig;
use crate::decoy::{serve_decoy_quic, serve_decoy_tcp};
use crate::relay::handle_stream;
use crate::tcp_mux::MuxConnection;
use crate::tls::{build_quic_server_config, build_rustls_server_config, TlsIdentity};
use crate::tunnel::{read_control_frame_async, TunnelRecv, TunnelSend};
use crate::{now_ms, DEFAULT_HANDSHAKE_TIMEOUT};

pub struct RunningServer {
    pub quic_addr: SocketAddr,
    pub tcp_addr: Option<SocketAddr>,
    pub admin_addr: Option<SocketAddr>,
    pub auth: Arc<Mutex<AuthServer>>,
    pub quic_endpoint: Endpoint,
    pub cert_sha256: [u8; 32],
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningServer {
    pub async fn shutdown(self) {
        self.quic_endpoint.close(0u32.into(), b"shutdown");
        for t in self.tasks {
            t.abort();
        }
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            self.quic_endpoint.wait_idle(),
        )
        .await;
    }
}

pub async fn start_saturn_server(
    cfg: ServerConfig,
    identity: TlsIdentity,
    server_key: SigningKey,
    devices: Vec<([u8; 32], saturn_core::session::DevicePolicy)>,
    reload_cb: Option<ReloadCallback>,
) -> Result<RunningServer, Box<dyn std::error::Error + Send + Sync>> {
    let mut auth_srv = AuthServer::new(&server_key, cfg.egress.max_skew_ms);
    for (pk, policy) in devices {
        let _ = auth_srv.enroll_with_policy(pk, policy);
    }
    let auth = Arc::new(Mutex::new(auth_srv));
    let conn_limit = Arc::new(Semaphore::new(cfg.egress.max_connections.max(1)));
    let egress = Arc::new(cfg.egress.clone());
    let decoy = Arc::new(cfg.decoy.clone());
    let stealth = cfg.stealth;
    let cert_sha256 = identity.leaf_sha256;

    // 1. QUIC/H3 listener
    let quic_alpns: Vec<Vec<u8>> = if cfg.alpn_quic.is_empty() {
        vec![ALPN_H3.to_vec(), ALPN_SATURN.to_vec()]
    } else {
        cfg.alpn_quic
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect()
    };
    let quic_cfg = build_quic_server_config(
        &identity,
        quic_alpns,
        std::time::Duration::from_secs(cfg.egress.idle_timeout_secs.max(15)),
    )?;
    let udp_addr: SocketAddr = cfg.listen_udp.parse()?;
    let quic_ep = Endpoint::server(quic_cfg, udp_addr)?;
    let quic_addr = quic_ep.local_addr()?;

    let mut tasks = Vec::new();
    let mut transports = vec!["quic".to_string()];

    {
        let ep = quic_ep.clone();
        let auth = auth.clone();
        let conn_limit = conn_limit.clone();
        let egress = egress.clone();
        let decoy = decoy.clone();
        tasks.push(tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let auth = auth.clone();
                let egress = egress.clone();
                let decoy = decoy.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(conn)) =
                        tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, incoming).await
                    else {
                        return;
                    };
                    let peer_ip = conn.remote_address().ip().to_string();
                    let mut binding = [0u8; 32];
                    if conn
                        .export_keying_material(&mut binding, TLS_CHANNEL_BINDING_LABEL, &[])
                        .is_err()
                    {
                        return;
                    }
                    let Ok(Ok((mut send, recv))) =
                        tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.accept_bi()).await
                    else {
                        if stealth {
                            serve_decoy_quic(conn, &decoy).await;
                        }
                        return;
                    };
                    let mut t_recv = TunnelRecv::Quic(recv);
                    let Ok(Some(frame)) = tokio::time::timeout(
                        DEFAULT_HANDSHAKE_TIMEOUT,
                        read_control_frame_async(&mut t_recv),
                    )
                    .await
                    else {
                        if stealth {
                            serve_decoy_quic(conn, &decoy).await;
                        } else {
                            conn.close(SATURN_AUTH_REJECT_CODE.into(), b"missing auth");
                        }
                        return;
                    };

                    let outcome = {
                        let mut a = auth.lock().await;
                        match ControlMessage::decode(&frame) {
                            Ok(ControlMessage::AuthRequest(req)) => {
                                a.authenticate_detailed(&req, &binding, now_ms())
                            }
                            Ok(ControlMessage::EnrollRequest { grant, auth: req }) => {
                                a.authenticate_with_grant(&grant, &req, &binding, now_ms())
                            }
                            _ => DetailedAuthOutcome::StealthReject(saturn_core::AuthReject {
                                reason: RejectReason::BadSignature,
                                detail: "invalid control frame".into(),
                            }),
                        }
                    };

                    let account = match outcome {
                        DetailedAuthOutcome::Accepted { reply, account } => {
                            let mut out = Vec::new();
                            if ControlMessage::AuthOk(reply).encode(&mut out).is_err() {
                                return;
                            }
                            if send.write_all(&out).await.is_err() {
                                return;
                            }
                            account
                        }
                        DetailedAuthOutcome::RejectKnownDevice(reply) => {
                            let mut out = Vec::new();
                            if ControlMessage::AuthReject(reply).encode(&mut out).is_ok() {
                                let _ = send.write_all(&out).await;
                                let _ = send.finish();
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_millis(200),
                                    send.stopped(),
                                )
                                .await;
                            }
                            conn.close(SATURN_AUTH_REJECT_CODE.into(), b"policy");
                            return;
                        }
                        DetailedAuthOutcome::StealthReject(reply) => {
                            if stealth {
                                serve_decoy_quic(conn, &decoy).await;
                            } else {
                                let mut out = Vec::new();
                                if ControlMessage::AuthReject(reply).encode(&mut out).is_ok() {
                                    let _ = send.write_all(&out).await;
                                    let _ = send.finish();
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_millis(200),
                                        send.stopped(),
                                    )
                                    .await;
                                }
                                conn.close(SATURN_AUTH_REJECT_CODE.into(), b"rejected");
                            }
                            return;
                        }
                    };

                    account.session_started();
                    account.record_ip(peer_ip, now_ms());

                    // Keep Stream 0 alive to answer Ping -> Pong for live client RTT.
                    tokio::spawn(async move {
                        while let Some(ctrl_bytes) = read_control_frame_async(&mut t_recv).await {
                            if let Ok(ControlMessage::Ping { nonce }) =
                                ControlMessage::decode(&ctrl_bytes)
                            {
                                let mut out = Vec::new();
                                let pong = ControlMessage::Pong { nonce };
                                if pong.encode(&mut out).is_ok()
                                    && send.write_all(&out).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    });

                    while let Ok((psend, precv)) = conn.accept_bi().await {
                        let eg = egress.clone();
                        let acc = account.clone();
                        tokio::spawn(async move {
                            handle_stream(
                                TunnelSend::Quic(psend),
                                TunnelRecv::Quic(precv),
                                eg,
                                acc,
                            )
                            .await;
                        });
                    }
                    account.session_ended();
                });
            }
        }));
    }

    // 2. TCP/TLS 1.3 H2 fallback listener (with active-probe HTTP decoy!)
    let tcp_addr = if let Some(tcp_str) = cfg.effective_tcp_listen() {
        let tcp_alpns: Vec<Vec<u8>> = if cfg.alpn_tcp.is_empty() {
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec(), ALPN_SATURN.to_vec()]
        } else {
            cfg.alpn_tcp.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let rustls_cfg = build_rustls_server_config(&identity, tcp_alpns)?;
        let acceptor = TlsAcceptor::from(Arc::new(rustls_cfg));
        let bind_tcp: SocketAddr = tcp_str.parse()?;
        // If user left listen_tcp omitted and listen_udp used port 0, reuse quic_addr port!
        let target_tcp = if cfg.listen_tcp.is_none() && bind_tcp.port() == 0 {
            SocketAddr::new(quic_addr.ip(), quic_addr.port())
        } else {
            bind_tcp
        };
        let listener = TcpListener::bind(target_tcp).await?;
        let bound_tcp = listener.local_addr()?;
        transports.push("tcp".to_string());

        let auth = auth.clone();
        let conn_limit = conn_limit.clone();
        let egress = egress.clone();
        let decoy = decoy.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((tcp_stream, peer)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let auth = auth.clone();
                let egress = egress.clone();
                let decoy = decoy.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tcp_stream.set_nodelay(true);
                    let Ok(Ok(mut tls)) = tokio::time::timeout(
                        DEFAULT_HANDSHAKE_TIMEOUT,
                        acceptor.accept(tcp_stream),
                    )
                    .await
                    else {
                        return;
                    };

                    // Read first 8 bytes: Saturn clients send TCP_AUTH_PREFACE; probers send HTTP!
                    let mut preface = [0u8; 8];
                    let Ok(Ok(n)) =
                        tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, tls.read(&mut preface))
                            .await
                    else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if n < 8 || preface != TCP_AUTH_PREFACE {
                        serve_decoy_tcp(tls, &preface[..n], &decoy).await;
                        return;
                    }

                    let mut binding = [0u8; 32];
                    if tls
                        .get_ref()
                        .1
                        .export_keying_material(&mut binding, TLS_CHANNEL_BINDING_LABEL, Some(&[]))
                        .is_err()
                    {
                        return;
                    }

                    let Ok(Some(frame)) = tokio::time::timeout(
                        DEFAULT_HANDSHAKE_TIMEOUT,
                        read_control_frame_async(&mut tls),
                    )
                    .await
                    else {
                        return;
                    };

                    let outcome = {
                        let mut a = auth.lock().await;
                        match ControlMessage::decode(&frame) {
                            Ok(ControlMessage::AuthRequest(req)) => {
                                a.authenticate_detailed(&req, &binding, now_ms())
                            }
                            Ok(ControlMessage::EnrollRequest { grant, auth: req }) => {
                                a.authenticate_with_grant(&grant, &req, &binding, now_ms())
                            }
                            _ => DetailedAuthOutcome::StealthReject(saturn_core::AuthReject {
                                reason: RejectReason::BadSignature,
                                detail: "invalid control frame".into(),
                            }),
                        }
                    };

                    let account = match outcome {
                        DetailedAuthOutcome::Accepted { reply, account } => {
                            let mut out = Vec::new();
                            if ControlMessage::AuthOk(reply).encode(&mut out).is_err() {
                                return;
                            }
                            if tls.write_all(&out).await.is_err() || tls.flush().await.is_err() {
                                return;
                            }
                            account
                        }
                        DetailedAuthOutcome::RejectKnownDevice(reply) => {
                            let mut out = Vec::new();
                            if ControlMessage::AuthReject(reply).encode(&mut out).is_ok() {
                                let _ = tls.write_all(&out).await;
                                let _ = tls.flush().await;
                            }
                            let _ = tls.shutdown().await;
                            return;
                        }
                        DetailedAuthOutcome::StealthReject(reply) => {
                            if stealth {
                                let _ = tls.shutdown().await;
                            } else {
                                let mut out = Vec::new();
                                if ControlMessage::AuthReject(reply).encode(&mut out).is_ok() {
                                    let _ = tls.write_all(&out).await;
                                    let _ = tls.flush().await;
                                }
                                let _ = tls.shutdown().await;
                            }
                            return;
                        }
                    };

                    account.session_started();
                    account.record_ip(peer.ip().to_string(), now_ms());
                    let mux = MuxConnection::new(tls, false);
                    while let Some((psend, precv)) = mux.accept_bi().await {
                        let eg = egress.clone();
                        let acc = account.clone();
                        tokio::spawn(async move {
                            handle_stream(TunnelSend::Tcp(psend), TunnelRecv::Tcp(precv), eg, acc)
                                .await;
                        });
                    }
                    account.session_ended();
                });
            }
        }));
        Some(bound_tcp)
    } else {
        None
    };

    // 3. Optional loopback admin/metrics API
    let admin_addr = if let Some(ref listen_str) = cfg.metrics.listen {
        let addr: SocketAddr = listen_str.parse()?;
        let state = AdminApiState {
            auth: auth.clone(),
            auth_token: cfg.metrics.auth_token.clone(),
            started_at: Instant::now(),
            transports,
            reload: reload_cb,
        };
        let (bound, handle) = spawn_admin_api(addr, state).await?;
        tasks.push(handle);
        Some(bound)
    } else {
        None
    };

    Ok(RunningServer {
        quic_addr,
        tcp_addr,
        admin_addr,
        auth,
        quic_endpoint: quic_ep,
        cert_sha256,
        tasks,
    })
}
