use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use rustls::pki_types::CertificateDer;
use saturn_core::auth::{decode_hex_32, encode_hex_32, generate_signing_key, verifying_key_bytes};
use saturn_core::uri::{SaturnUri, TransportMode};
use saturn_node::client_proxy::{start_http_listener, start_socks5_listener};
use saturn_node::config::ClientConfig;
use saturn_node::events;
use saturn_node::tls::ServerCertMode;
use saturn_node::tunnel::{SessionPool, SessionPoolConfig};
use tokio::io::AsyncBufReadExt;

const USAGE: &str = "\
Usage:
  saturn-client --config <client.toml|client.json> [--events json|text] [--stdin-shutdown]
  saturn-client --uri <saturn://v1?...> [--listen <IP:PORT>] [--events json|text]
  saturn-client --generate-device
  saturn-client [LEGACY OPTIONS] (--device-key <64-hex> | --device-key-file <PATH>)

Options:
  --generate-device           Generate a new Ed25519 device key pair and exit
  --config <PATH>             Path to Saturn v1.0 client TOML or JSON config
  --uri <saturn://v1?...>     Import connection parameters from a saturn:// URI
  --server <HOST:PORT>        Server address or hostname:port (default: 127.0.0.1:4433)
  --sni <NAME>                TLS SNI hostname (default: localhost)
  --pin-file <PATH>           Pinned server DER certificate
  --pin-sha256 <64-hex>       Pinned server TLS cert SHA-256 fingerprint
  --transport <auto|quic|tcp> Transport mode (default: auto)
  --no-stealth                Disable stealth H3/H2 ALPN
  --no-padding                Disable handshake random padding
  --listen <IP:PORT>          Local SOCKS5 listen address (default: 127.0.0.1:1080)
  --device-key <64-hex>       Device Ed25519 secret key (or env SATURN_DEVICE_KEY)
  --device-key-file <PATH>    Read device secret key hex from file
  --events <text|json>        Output format (default: text)
  --stdin-shutdown            Exit gracefully when stdin sends stop command or closes
  -V, --version               Print version and exit
  -h, --help                  Print help and exit";

fn key_from_hex(
    value: &str,
    flag: &str,
) -> Result<SigningKey, Box<dyn std::error::Error + Send + Sync>> {
    let raw = decode_hex_32(value).map_err(|e| format!("invalid {flag}: {e}"))?;
    Ok(SigningKey::from_bytes(&raw))
}

fn next_val(
    flag: &str,
    inline: Option<String>,
    iter: &mut impl Iterator<Item = String>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(v) = inline {
        return Ok(v);
    }
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}").into())
}

async fn wait_shutdown_signal(stdin_shutdown: bool, stop: Arc<AtomicBool>) {
    let stdin_task = async {
        if stdin_shutdown {
            let stdin = tokio::io::stdin();
            let mut reader = tokio::io::BufReader::new(stdin).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if line.contains("\"stop\"") || line.trim().eq_ignore_ascii_case("stop") {
                    break;
                }
            }
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let sig_task = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    #[cfg(not(unix))]
    let sig_task = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    tokio::select! {
        _ = sig_task => {}
        _ = stdin_task => {}
    }
    stop.store(true, Ordering::Relaxed);
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut generate_device = false;
    let mut config_path: Option<PathBuf> = None;
    let mut uri_str: Option<String> = None;
    let mut server_str: Option<String> = None;
    let mut listen_str: Option<String> = None;
    let mut pin_file: Option<PathBuf> = None;
    let mut pin_sha256: Option<String> = None;
    let mut sni: Option<String> = None;
    let mut transport_override: Option<String> = None;
    let mut stealth_override: Option<bool> = None;
    let mut padding_override: Option<bool> = None;
    let mut device_key_hex: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut events_mode: Option<String> = None;
    let mut stdin_shutdown = false;

    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        match flag {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("saturn-client {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--generate-device" => generate_device = true,
            "--config" => config_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--uri" => uri_str = Some(next_val(flag, inline, &mut iter)?),
            "--server" => server_str = Some(next_val(flag, inline, &mut iter)?),
            "--sni" => sni = Some(next_val(flag, inline, &mut iter)?),
            "--listen" => listen_str = Some(next_val(flag, inline, &mut iter)?),
            "--pin-file" => pin_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--pin-sha256" => pin_sha256 = Some(next_val(flag, inline, &mut iter)?),
            "--transport" => transport_override = Some(next_val(flag, inline, &mut iter)?),
            "--no-stealth" => stealth_override = Some(false),
            "--no-padding" => padding_override = Some(false),
            "--device-key" => device_key_hex = Some(next_val(flag, inline, &mut iter)?),
            "--device-key-file" => {
                device_key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?));
            }
            "--events" => events_mode = Some(next_val(flag, inline, &mut iter)?),
            "--stdin-shutdown" => stdin_shutdown = true,
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}").into()),
        }
    }

    if generate_device {
        let key = generate_signing_key();
        println!("device-key: {}", encode_hex_32(&key.to_bytes()));
        println!("device-pub: {}", encode_hex_32(&verifying_key_bytes(&key)));
        return Ok(());
    }

    let mut cfg = if let Some(ref cp) = config_path {
        ClientConfig::load(cp)?
    } else if let Some(ref u) = uri_str {
        let parsed = SaturnUri::parse(u)?;
        ClientConfig::from_uri(&parsed)
    } else {
        ClientConfig::default()
    };

    if let Some(s) = server_str {
        cfg.server.addresses = vec![s];
    }
    if let Some(s) = sni {
        cfg.server.sni = s;
    }
    if let Some(l) = listen_str {
        cfg.listener.socks.enabled = true;
        cfg.listener.socks.listen = l;
    }
    if let Some(p) = pin_file {
        cfg.server.pin_cert_file = Some(p);
    }
    if let Some(p) = pin_sha256 {
        cfg.server.pin_sha256 = Some(p);
    }
    if let Some(t) = transport_override {
        cfg.server.transport = t;
    }
    if let Some(st) = stealth_override {
        cfg.server.stealth = st;
    }
    if let Some(pd) = padding_override {
        cfg.server.padding = pd;
    }
    if let Some(ev) = events_mode {
        cfg.telemetry.events = ev;
    }
    if stdin_shutdown {
        cfg.telemetry.stdin_shutdown = true;
    }

    events::set_json_mode(cfg.telemetry.events.eq_ignore_ascii_case("json"));

    if cfg.server.addresses.is_empty() {
        return Err("no server address configured (--config, --uri, or --server)".into());
    }

    // Resolve device Ed25519 secret key (env > CLI > config > file).
    let device_key = if let Some(h) = device_key_hex {
        key_from_hex(&h, "--device-key")?
    } else if let Ok(h) = std::env::var("SATURN_DEVICE_KEY") {
        key_from_hex(&h, "SATURN_DEVICE_KEY")?
    } else if let Some(ref h) = cfg.server.device_key {
        key_from_hex(h, "server.device_key")?
    } else if let Some(ref path) = device_key_file.or_else(|| cfg.server.device_key_file.clone()) {
        let content = std::fs::read_to_string(path)?;
        key_from_hex(&content, "device_key_file")?
    } else {
        return Err(
            "device key missing (set SATURN_DEVICE_KEY, server.device_key, or --device-key-file)"
                .into(),
        );
    };

    // Resolve certificate pinning mode.
    let cert_mode = if let Some(ref pin_hex) = cfg.server.pin_sha256 {
        ServerCertMode::PinnedSha256(decode_hex_32(pin_hex)?)
    } else if let Some(ref pf) = cfg.server.pin_cert_file {
        let bytes = std::fs::read(pf)?;
        if bytes.is_empty() {
            return Err(format!("pin file '{}' is empty", pf.display()).into());
        }
        ServerCertMode::PinnedDer(CertificateDer::from(bytes))
    } else {
        ServerCertMode::WebPki
    };

    let enroll_grant = match cfg.server.enroll_grant {
        Some(ref b64) if !b64.trim().is_empty() => Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b64.trim())
                .map_err(|e| format!("invalid enroll_grant base64url: {e}"))?,
        ),
        _ => None,
    };

    let transport = TransportMode::parse(&cfg.server.transport)?;
    let pool = SessionPool::new(SessionPoolConfig {
        addresses: cfg.server.addresses.clone(),
        sni: cfg.server.sni.clone(),
        cert_mode,
        device_key,
        enroll_grant,
        transport,
        stealth: cfg.server.stealth,
        padding: cfg.server.padding,
        keepalive: Duration::from_secs(cfg.server.keepalive_secs.max(3)),
        idle_timeout: Duration::from_secs(cfg.server.idle_timeout_secs.max(15)),
        protect_socket: None,
    });

    let stop = Arc::new(AtomicBool::new(false));
    let mut tasks = Vec::new();

    if cfg.listener.socks.enabled {
        let listen: SocketAddr = cfg.listener.socks.listen.parse()?;
        let socks =
            start_socks5_listener(listen, pool.clone(), cfg.listener.socks.enable_udp, 1024)
                .await?;
        tasks.push(socks.task);
    }
    if cfg.listener.http.enabled {
        let listen: SocketAddr = cfg.listener.http.listen.parse()?;
        let http = start_http_listener(listen, pool.clone(), 1024).await?;
        tasks.push(http.task);
    }

    // Eagerly establish initial connection so UI immediately transitions connecting -> connected.
    let init_pool = pool.clone();
    tokio::spawn(async move {
        if let Err(e) = init_pool.get_or_connect().await {
            events::emit_log("warn", &format!("initial connect failed: {e}"));
        }
    });

    // Periodic JSON stats emitter.
    if events::is_json_mode() && cfg.telemetry.stats_interval_ms > 0 {
        let st_pool = pool.clone();
        let st_stop = stop.clone();
        let interval = Duration::from_millis(cfg.telemetry.stats_interval_ms.max(250));
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            while !st_stop.load(Ordering::Relaxed) {
                ticker.tick().await;
                let rtt = st_pool.rtt_ms.load(Ordering::Relaxed);
                let tr = st_pool.current_transport().await;
                events::emit_stats(
                    st_pool.bytes_up.load(Ordering::Relaxed),
                    st_pool.bytes_down.load(Ordering::Relaxed),
                    st_pool.active_streams.load(Ordering::Relaxed) as u32,
                    if rtt > 0 { Some(rtt) } else { None },
                    tr,
                );
            }
        }));
    }

    // Optional OS TUN listener (Windows Wintun).
    #[cfg(windows)]
    if cfg.listener.tun.enabled {
        let mut server_ips = Vec::new();
        for a in &cfg.server.addresses {
            if let Ok(sa) = a.parse::<SocketAddr>() {
                server_ips.push(sa.ip());
            } else if let Ok(iter) = tokio::net::lookup_host(a).await {
                server_ips.extend(iter.map(|s| s.ip()));
            }
        }
        let tun_io = saturn_node::tun::os_tun::WintunPacketIo::open(
            &cfg.listener.tun.device_name,
            &cfg.listener.tun.ipv4,
            cfg.listener.tun.mtu,
            &cfg.listener.tun.dns,
            &server_ips,
        )?;
        let tun_pool = pool.clone();
        let tun_stop = stop.clone();
        let mtu = cfg.listener.tun.mtu;
        tasks.push(tokio::spawn(async move {
            if let Err(e) =
                saturn_node::tun::stack::run_tun_stack(tun_io, tun_pool, mtu, tun_stop).await
            {
                events::emit_log("error", &format!("TUN stack exited: {e}"));
            }
        }));
    }

    wait_shutdown_signal(cfg.telemetry.stdin_shutdown, stop.clone()).await;
    events::emit_state("disconnected", None, None);
    pool.close().await;
    for t in tasks {
        t.abort();
    }
    Ok(())
}
