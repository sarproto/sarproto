//! Loopback HTTP/1.1 admin & metrics API for `saturn-server`.
//!
//! Endpoints:
//! - `GET /health`
//! - `GET /stats`
//! - `GET /clients`
//! - `POST /reload`

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use saturn_core::session::AuthServer;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

pub type ReloadCallback =
    Arc<dyn Fn() -> Result<String, Box<dyn std::error::Error + Send + Sync>> + Send + Sync>;

#[derive(Clone)]
pub struct AdminApiState {
    pub auth: Arc<Mutex<AuthServer>>,
    pub auth_token: Option<String>,
    pub started_at: Instant,
    pub transports: Vec<String>,
    pub reload: Option<ReloadCallback>,
}

#[derive(Serialize)]
struct HealthResponse<'a> {
    status: &'static str,
    version: &'static str,
    uptime_secs: u64,
    transports: &'a [String],
}

#[derive(Serialize)]
struct StatsResponse {
    total_sessions: u64,
    active_sessions: u32,
    devices: usize,
    inbound: u64,
    outbound: u64,
    uptime_secs: u64,
}

#[derive(Serialize)]
struct ClientRow {
    name: String,
    device_pub: String,
    enabled: bool,
    sessions: u32,
    inbound: u64,
    outbound: u64,
    last_seen_ms: u64,
    ip: Option<String>,
    quota_bytes: Option<u64>,
    expires_at_ms: Option<u64>,
}

pub async fn spawn_admin_api(
    listen_addr: SocketAddr,
    state: AdminApiState,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let _ = handle_http(stream, st).await;
            });
        }
    });
    Ok((local_addr, task))
}

async fn handle_http(mut stream: TcpStream, state: AdminApiState) -> std::io::Result<()> {
    let mut buf = vec![0u8; 8192];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(&mut stream, 400, r#"{"error":"bad request"}"#).await;
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or(parts[1]);

    if let Some(ref token) = state.auth_token {
        if !token.is_empty() && path != "/health" {
            let expected = format!("Bearer {token}");
            let authorized = lines.any(|l| {
                l.split_once(':').is_some_and(|(k, v)| {
                    k.eq_ignore_ascii_case("authorization") && v.trim() == expected
                })
            });
            if !authorized {
                return write_json(&mut stream, 401, r#"{"error":"unauthorized"}"#).await;
            }
        }
    }

    match (method, path) {
        ("GET", "/health") => {
            let body = serde_json::to_string(&HealthResponse {
                status: "ok",
                version: env!("CARGO_PKG_VERSION"),
                uptime_secs: state.started_at.elapsed().as_secs(),
                transports: &state.transports,
            })
            .unwrap_or_else(|_| "{}".into());
            write_json(&mut stream, 200, &body).await
        }
        ("GET", "/stats") => {
            let auth = state.auth.lock().await;
            let snaps = auth.snapshots();
            let active_sessions: u32 = snaps.iter().map(|s| s.sessions).sum();
            let inbound: u64 = snaps.iter().map(|s| s.inbound).sum();
            let outbound: u64 = snaps.iter().map(|s| s.outbound).sum();
            let body = serde_json::to_string(&StatsResponse {
                total_sessions: auth.session_count(),
                active_sessions,
                devices: snaps.len(),
                inbound,
                outbound,
                uptime_secs: state.started_at.elapsed().as_secs(),
            })
            .unwrap_or_else(|_| "{}".into());
            write_json(&mut stream, 200, &body).await
        }
        ("GET", "/clients") => {
            let auth = state.auth.lock().await;
            let rows: Vec<ClientRow> = auth
                .snapshots()
                .into_iter()
                .map(|s| ClientRow {
                    name: s.name,
                    device_pub: s.device_pub,
                    enabled: s.enabled,
                    sessions: s.sessions,
                    inbound: s.inbound,
                    outbound: s.outbound,
                    last_seen_ms: s.last_seen_ms,
                    ip: s.ip,
                    quota_bytes: s.quota_bytes,
                    expires_at_ms: s.expires_at_ms,
                })
                .collect();
            let body = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
            write_json(&mut stream, 200, &body).await
        }
        ("POST", "/reload") => {
            if let Some(cb) = state.reload.clone() {
                let res = tokio::task::spawn_blocking(move || cb()).await;
                match res {
                    Ok(Ok(msg)) => {
                        let body =
                            serde_json::json!({ "status": "reloaded", "detail": msg }).to_string();
                        write_json(&mut stream, 200, &body).await
                    }
                    Ok(Err(e)) => {
                        let body = serde_json::json!({ "error": e.to_string() }).to_string();
                        write_json(&mut stream, 500, &body).await
                    }
                    Err(e) => {
                        let body = serde_json::json!({ "error": e.to_string() }).to_string();
                        write_json(&mut stream, 500, &body).await
                    }
                }
            } else {
                write_json(&mut stream, 501, r#"{"error":"reload not configured"}"#).await
            }
        }
        _ => write_json(&mut stream, 404, r#"{"error":"not found"}"#).await,
    }
}

async fn write_json(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "OK",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    stream.shutdown().await
}
