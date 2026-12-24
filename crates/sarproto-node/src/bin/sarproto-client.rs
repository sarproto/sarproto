use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use rustls::pki_types::CertificateDer;
use sarproto_core::auth::{generate_signing_key, verifying_key_bytes};
use sarproto_node::proxy::{start_socks_proxy_with_config, ProxyClientConfig};
use sarproto_node::DEFAULT_SNI;

const USAGE: &str = "\
Usage: sarproto-client [OPTIONS] (--device-key <64-hex> | --device-key-file <PATH>)
       sarproto-client --generate-device

Options:
  --generate-device           Generate a new Ed25519 device key pair and exit
  --server <HOST:PORT>        Server address or hostname:port (default: 127.0.0.1:4433)
  --sni <NAME>                TLS SNI hostname (default: sarproto)
  --pin-file <PATH>           Pinned server DER certificate (default: server-cert.der)
  --listen <IP:PORT>          Local SOCKS5 listen address (default: 127.0.0.1:1080)
  --device-key <64-hex>       Device Ed25519 secret key (or env SARPROTO_DEVICE_KEY)
  --device-key-file <PATH>    Read device secret key hex from file
  -V, --version               Print version and exit
  -h, --help                  Print help and exit";

fn key_from_hex(value: &str, flag: &str) -> Result<SigningKey, String> {
    let bytes = hex::decode(value.trim()).map_err(|e| format!("invalid {flag}: {e}"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{flag} must be 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&key))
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
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut generate_device = false;
    let mut server_str = "127.0.0.1:4433".to_string();
    let mut listen_str = "127.0.0.1:1080".to_string();
    let mut pin_file = PathBuf::from("server-cert.der");
    let mut sni = DEFAULT_SNI.to_string();
    let mut device_key_hex: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;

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
                println!("sarproto-client {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--generate-device" => {
                if inline.is_some() {
                    return Err("--generate-device does not take a value".into());
                }
                generate_device = true;
            }
            "--server" => server_str = next_val(flag, inline, &mut iter)?,
            "--sni" => sni = next_val(flag, inline, &mut iter)?,
            "--listen" => listen_str = next_val(flag, inline, &mut iter)?,
            "--pin-file" => pin_file = PathBuf::from(next_val(flag, inline, &mut iter)?),
            "--device-key" => device_key_hex = Some(next_val(flag, inline, &mut iter)?),
            "--device-key-file" => {
                device_key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?));
            }
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}").into()),
        }
    }

    if generate_device {
        let key = generate_signing_key();
        println!("device-key: {}", hex::encode(key.to_bytes()));
        println!("device-pub: {}", hex::encode(verifying_key_bytes(&key)));
        return Ok(());
    }

    let server: SocketAddr = match server_str.parse::<SocketAddr>() {
        Ok(sa) => sa,
        Err(_) => tokio::net::lookup_host(&server_str)
            .await
            .map_err(|e| format!("failed to resolve --server '{server_str}': {e}"))?
            .next()
            .ok_or_else(|| format!("--server '{server_str}' resolved to no addresses"))?,
    };

    let listen: SocketAddr = listen_str
        .parse()
        .map_err(|e| format!("invalid --listen '{listen_str}': {e}"))?;
    if !listen.ip().is_loopback() {
        eprintln!("warning: local SOCKS5 listener {listen} is exposed beyond loopback without authentication");
    }

    let device_key = if let Some(h) = device_key_hex {
        eprintln!("warning: passing --device-key on CLI exposes it to local process lists; prefer --device-key-file or SARPROTO_DEVICE_KEY");
        key_from_hex(&h, "--device-key")?
    } else if let Ok(h) = std::env::var("SARPROTO_DEVICE_KEY") {
        key_from_hex(&h, "SARPROTO_DEVICE_KEY")?
    } else if let Some(path) = device_key_file {
        let content = std::fs::read_to_string(&path)?;
        key_from_hex(&content, "--device-key-file")?
    } else {
        return Err("one of --device-key, --device-key-file, or SARPROTO_DEVICE_KEY is required (or pass --generate-device)".into());
    };

    let pin_bytes = std::fs::read(&pin_file)
        .map_err(|e| format!("failed to read --pin-file '{}': {e}", pin_file.display()))?;
    if pin_bytes.is_empty() {
        return Err(format!("--pin-file '{}' is empty", pin_file.display()).into());
    }
    let pin = CertificateDer::from(pin_bytes);

    let proxy = start_socks_proxy_with_config(
        server,
        device_key,
        &pin,
        listen,
        ProxyClientConfig {
            server_name: sni,
            ..Default::default()
        },
    )
    .await
    .map_err(|e| format!("client startup failed: {e}"))?;
    println!("sarproto-client SOCKS5 listening on {}", proxy.local_addr);

    wait_shutdown_signal().await;
    proxy.endpoint.close(0u32.into(), b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(2), proxy.endpoint.wait_idle()).await;
    Ok(())
}
