use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use saturn_core::auth::{
    decode_hex_32, encode_hex_32, generate_signing_key, verifying_key_bytes,
    verifying_key_from_bytes,
};
use saturn_core::session::DevicePolicy;
use saturn_core::uri::{SaturnUri, TransportMode};
use saturn_node::config::{DeviceConfig, ServerConfig};
use saturn_node::server::start_saturn_server;
use saturn_node::tls::TlsIdentity;

const USAGE: &str = "\
Usage:
  saturn-server --config <server.toml>
  saturn-server keygen [--out <server.key>]
  saturn-server export --config <server.toml> --device <name> [--address <host:port>] [--device-key <64-hex>] [--format uri|toml]
  saturn-server check-config --config <server.toml>
  saturn-server [LEGACY OPTIONS] --device-pub <64-hex>

Options:
  --config <PATH>             Path to Saturn v1.0 server TOML configuration
  --listen <IP:PORT>          Listen address for both UDP/QUIC and TCP/TLS (default: 127.0.0.1:4433)
  --cert-out <PATH>           Write self-signed server DER certificate (default: server-cert.der)
  --device-pub <64-hex>       Enrolled Ed25519 device public key (repeatable)
  --server-key <64-hex>       Server Ed25519 secret key (or env SATURN_SERVER_KEY)
  --server-key-file <PATH>    Read/create persistent server secret key (0600 on Unix)
  --allow-private             Allow forwarding to loopback/private/link-local targets
  --no-stealth                Disable stealth H3/H2 ALPN and decoy responder
  --metrics <IP:PORT>         Enable loopback HTTP metrics/admin API (e.g. 127.0.0.1:1987)
  --max-connections <N>       Maximum concurrent connections (default: 2048)
  -V, --version               Print version and exit
  -h, --help                  Print help and exit";

fn key_from_hex(
    value: &str,
    flag: &str,
) -> Result<SigningKey, Box<dyn std::error::Error + Send + Sync>> {
    let raw = decode_hex_32(value).map_err(|e| format!("invalid {flag}: {e}"))?;
    Ok(SigningKey::from_bytes(&raw))
}

fn pubkey_from_hex(value: &str) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> {
    let raw = decode_hex_32(value).map_err(|e| format!("invalid --device-pub: {e}"))?;
    verifying_key_from_bytes(raw)
        .map_err(|_| "--device-pub is not a valid Ed25519 public key".to_string())?;
    Ok(raw)
}

fn write_secret_file(
    path: &Path,
    contents: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)?;
        Ok(())
    }
}

fn load_or_create_server_key(
    key_hex: Option<String>,
    key_file: Option<&Path>,
) -> Result<SigningKey, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(h) = key_hex {
        key_from_hex(&h, "--server-key")
    } else if let Ok(h) = std::env::var("SATURN_SERVER_KEY") {
        key_from_hex(&h, "SATURN_SERVER_KEY")
    } else if let Some(path) = key_file {
        if path.exists() {
            let content = std::fs::read_to_string(path)?;
            key_from_hex(&content, "server_key_file")
        } else {
            let key = generate_signing_key();
            write_secret_file(path, &format!("{}\n", encode_hex_32(&key.to_bytes())))?;
            println!("generated persistent server key: {}", path.display());
            Ok(key)
        }
    } else {
        Ok(generate_signing_key())
    }
}

fn load_identity(
    cfg: &ServerConfig,
    server_key: &SigningKey,
    base_dir: Option<&Path>,
) -> Result<TlsIdentity, Box<dyn std::error::Error + Send + Sync>> {
    if let (Some(cert_p), Some(key_p)) = (&cfg.tls.cert_path, &cfg.tls.key_path) {
        let cert_r = resolve_path(cert_p, base_dir);
        let key_r = resolve_path(key_p, base_dir);
        TlsIdentity::from_pem_files(&cert_r, &key_r)
    } else {
        let id = TlsIdentity::from_signing_key(server_key, &cfg.tls.sni)?;
        if let Some(ref cert_out) = cfg.tls.cert_out {
            let out_p = resolve_path(cert_out, base_dir);
            std::fs::write(&out_p, id.certs[0].as_ref())?;
        }
        Ok(id)
    }
}

fn resolve_path(p: &Path, base: Option<&Path>) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(b) = base {
        b.join(p)
    } else {
        p.to_path_buf()
    }
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(sub) = args.first().map(|s| s.as_str()) {
        match sub {
            "keygen" => return cmd_keygen(&args[1..]),
            "check-config" => return cmd_check_config(&args[1..]),
            "export" => return cmd_export(&args[1..]),
            _ => {}
        }
    }

    let mut config_path: Option<PathBuf> = None;
    let mut listen_str = "127.0.0.1:4433".to_string();
    let mut cert_out = Some(PathBuf::from("server-cert.der"));
    let mut device_pubs: Vec<[u8; 32]> = Vec::new();
    let mut server_key_hex: Option<String> = None;
    let mut server_key_file: Option<PathBuf> = None;
    let mut allow_private = false;
    let mut stealth = true;
    let mut metrics_listen: Option<String> = None;
    let mut max_connections = 2048usize;

    let mut iter = args.into_iter();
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
                println!("saturn-server {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--config" => config_path = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--listen" => listen_str = next_val(flag, inline, &mut iter)?,
            "--cert-out" => cert_out = Some(PathBuf::from(next_val(flag, inline, &mut iter)?)),
            "--device-pub" => {
                let hex_val = next_val(flag, inline, &mut iter)?;
                device_pubs.push(pubkey_from_hex(&hex_val)?);
            }
            "--server-key" => server_key_hex = Some(next_val(flag, inline, &mut iter)?),
            "--server-key-file" => {
                server_key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?));
            }
            "--allow-private" => allow_private = true,
            "--no-stealth" => stealth = false,
            "--metrics" => metrics_listen = Some(next_val(flag, inline, &mut iter)?),
            "--loglvl" | "--logfile" | "--jobs" => {
                let _ = next_val(flag, inline, &mut iter)?;
            }
            "--max-connections" => {
                let raw = next_val(flag, inline, &mut iter)?;
                max_connections = raw.parse::<usize>()?;
                if max_connections == 0 {
                    return Err("--max-connections must be >= 1".into());
                }
            }
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}").into()),
        }
    }

    let (cfg, base_dir, server_key, devices) = if let Some(ref cp) = config_path {
        let base = cp.parent().filter(|p| !p.as_os_str().is_empty());
        let cfg = ServerConfig::load(cp)?;
        let key_file_resolved = cfg
            .tls
            .server_key_file
            .as_ref()
            .map(|p| resolve_path(p, base));
        let sk = load_or_create_server_key(server_key_hex, key_file_resolved.as_deref())?;
        let devs = cfg.load_all_devices(base)?;
        (cfg, base.map(|p| p.to_path_buf()), sk, devs)
    } else {
        if device_pubs.is_empty() {
            return Err(
                "provide --config <server.toml> or at least one --device-pub <64-hex>".into(),
            );
        }
        let mut cfg = ServerConfig {
            listen_udp: listen_str.clone(),
            listen_tcp: Some(listen_str),
            stealth,
            ..Default::default()
        };
        cfg.tls.cert_out = cert_out;
        cfg.egress.allow_private = allow_private;
        cfg.egress.max_connections = max_connections;
        cfg.metrics.listen = metrics_listen;
        let sk = load_or_create_server_key(server_key_hex, server_key_file.as_deref())?;
        let devs: Vec<([u8; 32], DevicePolicy)> = device_pubs
            .iter()
            .enumerate()
            .map(|(i, pk)| {
                (
                    *pk,
                    DevicePolicy {
                        name: format!("device-{}", i + 1),
                        ..Default::default()
                    },
                )
            })
            .collect();
        for pk in &device_pubs {
            cfg.devices.push(DeviceConfig {
                name: String::new(),
                public_key: encode_hex_32(pk),
                enabled: true,
                max_sessions: 0,
                quota_bytes: None,
                expires_at_ms: None,
            });
        }
        (cfg, None, sk, devs)
    };

    let identity = load_identity(&cfg, &server_key, base_dir.as_deref())?;
    let pin_hex = encode_hex_32(&identity.leaf_sha256);
    println!(
        "server pubkey: {}",
        encode_hex_32(&verifying_key_bytes(&server_key))
    );
    println!("tls cert sha256: {pin_hex}");
    println!("enrolled devices: {}", devices.len());
    if cfg.egress.allow_private {
        eprintln!("warning: allow_private is enabled; clients can reach internal/loopback targets");
    }

    let auth_slot: Arc<
        std::sync::Mutex<Option<Arc<tokio::sync::Mutex<saturn_core::session::AuthServer>>>>,
    > = Arc::new(std::sync::Mutex::new(None));
    let reload_cb: Option<saturn_node::admin_api::ReloadCallback> =
        config_path.as_ref().map(|cp| {
            let cp = cp.clone();
            let base = base_dir.clone();
            let slot = auth_slot.clone();
            Arc::new(move || {
                let reloaded = ServerConfig::load(&cp)?;
                let devs = reloaded.load_all_devices(base.as_deref())?;
                let count = devs.len();
                if let Some(auth_arc) = slot.lock().unwrap().clone() {
                    let mut auth = auth_arc.blocking_lock();
                    auth.sync_devices(devs)?;
                    Ok(format!("reloaded {count} device(s)"))
                } else {
                    Ok(format!("validated {count} device(s)"))
                }
            }) as saturn_node::admin_api::ReloadCallback
        });

    let running = start_saturn_server(cfg, identity, server_key, devices, reload_cb).await?;
    *auth_slot.lock().unwrap() = Some(running.auth.clone());
    println!("saturn-server QUIC listening on {}", running.quic_addr);
    if let Some(tcp) = running.tcp_addr {
        println!("saturn-server TCP/TLS listening on {tcp}");
    }
    if let Some(adm) = running.admin_addr {
        println!("saturn-server admin API listening on http://{adm}");
    }

    // Wire SIGHUP live device reload on Unix when running from --config.
    #[cfg(unix)]
    if let Some(ref cp) = config_path {
        let cp = cp.clone();
        let base = base_dir.clone();
        let auth = running.auth.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut hup) = signal(SignalKind::hangup()) {
                while hup.recv().await.is_some() {
                    if let Ok(reloaded) = ServerConfig::load(&cp) {
                        if let Ok(devs) = reloaded.load_all_devices(base.as_deref()) {
                            let count = devs.len();
                            if auth.lock().await.sync_devices(devs).is_ok() {
                                println!("reloaded {count} device(s) on SIGHUP");
                            }
                        }
                    }
                }
            }
        });
    }

    wait_shutdown_signal().await;
    running.shutdown().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out" && i + 1 < args.len() {
            out_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            return Err(format!("unknown keygen arg: {}", args[i]).into());
        }
    }
    let key = generate_signing_key();
    let priv_hex = encode_hex_32(&key.to_bytes());
    let pub_hex = encode_hex_32(&verifying_key_bytes(&key));
    if let Some(p) = out_path {
        write_secret_file(&p, &format!("{priv_hex}\n"))?;
        println!("wrote secret key: {}", p.display());
    } else {
        println!("secret-key: {priv_hex}");
    }
    println!("public-key: {pub_hex}");
    Ok(())
}

fn cmd_check_config(args: &[String]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut config_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config" && i + 1 < args.len() {
            config_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            return Err(format!("unknown check-config arg: {}", args[i]).into());
        }
    }
    let cp = config_path.ok_or("missing --config <server.toml>")?;
    let cfg = ServerConfig::load(&cp)?;
    let _: SocketAddr = cfg.listen_udp.parse()?;
    let devs = cfg.load_all_devices(cp.parent().filter(|p| !p.as_os_str().is_empty()))?;
    println!("ok: {} device(s), stealth={}", devs.len(), cfg.stealth);
    Ok(())
}

fn cmd_export(args: &[String]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut config_path: Option<PathBuf> = None;
    let mut device_name: Option<String> = None;
    let mut address: Option<String> = None;
    let mut device_key: Option<String> = None;
    let mut format = "uri".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--device" if i + 1 < args.len() => {
                device_name = Some(args[i + 1].clone());
                i += 2;
            }
            "--address" if i + 1 < args.len() => {
                address = Some(args[i + 1].clone());
                i += 2;
            }
            "--device-key" if i + 1 < args.len() => {
                device_key = Some(args[i + 1].clone());
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            other => return Err(format!("unknown export arg: {other}").into()),
        }
    }

    let cp = config_path.ok_or("missing --config <server.toml>")?;
    let cfg = ServerConfig::load(&cp)?;
    let base = cp.parent().filter(|p| !p.as_os_str().is_empty());
    let sk_path = cfg
        .tls
        .server_key_file
        .as_ref()
        .map(|p| resolve_path(p, base));
    let sk = load_or_create_server_key(None, sk_path.as_deref())?;
    let id = load_identity(&cfg, &sk, base)?;
    let pin = encode_hex_32(&id.leaf_sha256);
    let addr = address.unwrap_or_else(|| cfg.listen_udp.clone());
    let uri = SaturnUri {
        name: device_name,
        addresses: vec![addr],
        sni: cfg.tls.sni.clone(),
        pin_sha256: Some(pin),
        device_key,
        enroll_grant: None,
        transport: TransportMode::Auto,
        stealth: cfg.stealth,
        padding: true,
        dns: vec!["1.1.1.1".into()],
        subscription_url: None,
    };

    if format == "toml" {
        let client_cfg = saturn_node::config::ClientConfig::from_uri(&uri);
        println!("{}", toml::to_string_pretty(&client_cfg)?);
    } else {
        println!("{}", uri.to_uri_string()?);
    }
    Ok(())
}
