use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use sarproto_core::auth::{generate_signing_key, verifying_key_bytes, verifying_key_from_bytes};
use sarproto_node::proxy::{spawn_proxy_server_with_config, ProxyServerConfig};
use sarproto_node::{now_ms, server_certificate, DEFAULT_MAX_CONNECTIONS};

const USAGE: &str = "\
Usage: sarproto-server [OPTIONS] --device-pub <64-hex>

Options:
  --listen <IP:PORT>          Listen address (default: 127.0.0.1:4433)
  --cert-out <PATH>           Write pinned server DER certificate (default: server-cert.der)
  --device-pub <64-hex>       Enrolled Ed25519 device public key (repeatable)
  --server-key <64-hex>       Server Ed25519 secret key (or env SARPROTO_SERVER_KEY)
  --server-key-file <PATH>    Read/create persistent server secret key (0600 on Unix)
  --allow-private             Allow forwarding to loopback/private/link-local targets
  --max-connections <N>       Maximum concurrent connections (default: 1024)
  -V, --version               Print version and exit
  -h, --help                  Print help and exit";

fn key_from_hex(value: &str, flag: &str) -> Result<SigningKey, String> {
    let trimmed = value.trim();
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid {flag}: {e}"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{flag} must be 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&key))
}

fn pubkey_from_hex(value: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.trim()).map_err(|e| format!("invalid --device-pub: {e}"))?;
    let raw: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "--device-pub must be 32 bytes (64 hex chars)".to_string())?;
    verifying_key_from_bytes(raw)
        .map_err(|_| "--device-pub is not a valid Ed25519 public key".to_string())?;
    Ok(raw)
}

fn write_secret_file(path: &Path, contents: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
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
    let mut listen_str = "127.0.0.1:4433".to_string();
    let mut cert_out = PathBuf::from("server-cert.der");
    let mut device_pubs: Vec<[u8; 32]> = Vec::new();
    let mut server_key_hex: Option<String> = None;
    let mut server_key_file: Option<PathBuf> = None;
    let mut allow_private = false;
    let mut max_connections = DEFAULT_MAX_CONNECTIONS;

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
                println!("sarproto-server {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--listen" => listen_str = next_val(flag, inline, &mut iter)?,
            "--cert-out" => cert_out = PathBuf::from(next_val(flag, inline, &mut iter)?),
            "--device-pub" => {
                let hex_val = next_val(flag, inline, &mut iter)?;
                device_pubs.push(pubkey_from_hex(&hex_val)?);
            }
            "--server-key" => server_key_hex = Some(next_val(flag, inline, &mut iter)?),
            "--server-key-file" => {
                server_key_file = Some(PathBuf::from(next_val(flag, inline, &mut iter)?));
            }
            "--allow-private" => {
                if inline.is_some() {
                    return Err("--allow-private does not take a value".into());
                }
                allow_private = true;
            }
            "--max-connections" => {
                let raw = next_val(flag, inline, &mut iter)?;
                max_connections = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-connections '{raw}': {e}"))?;
                if max_connections == 0 {
                    return Err("--max-connections must be >= 1".into());
                }
            }
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}").into()),
        }
    }

    if device_pubs.is_empty() {
        return Err("at least one --device-pub <64-hex> is required".into());
    }

    let listen: SocketAddr = listen_str
        .parse()
        .map_err(|e| format!("invalid --listen '{listen_str}': {e}"))?;

    let server_key = if let Some(h) = server_key_hex {
        eprintln!("warning: passing --server-key on CLI exposes it to local process lists; prefer --server-key-file or SARPROTO_SERVER_KEY");
        key_from_hex(&h, "--server-key")?
    } else if let Ok(h) = std::env::var("SARPROTO_SERVER_KEY") {
        key_from_hex(&h, "SARPROTO_SERVER_KEY")?
    } else if let Some(ref path) = server_key_file {
        if path.exists() {
            let content = std::fs::read_to_string(path)?;
            key_from_hex(&content, "--server-key-file")?
        } else {
            let key = generate_signing_key();
            write_secret_file(path, &format!("{}\n", hex::encode(key.to_bytes())))?;
            println!("generated persistent server key: {}", path.display());
            key
        }
    } else {
        eprintln!("warning: generating ephemeral server key; restarts will change the pinned TLS certificate (use --server-key-file to persist)");
        generate_signing_key()
    };

    let cert = server_certificate(&server_key).map_err(|e| format!("cert error: {e}"))?;
    std::fs::write(&cert_out, cert.as_ref())?;
    println!(
        "server pubkey: {}",
        hex::encode(verifying_key_bytes(&server_key))
    );
    println!("TLS pin written to: {}", cert_out.display());
    println!("enrolled devices: {}", device_pubs.len());
    if allow_private {
        eprintln!(
            "warning: --allow-private is enabled; clients can reach internal/loopback targets"
        );
    }

    let (endpoint, _task) = spawn_proxy_server_with_config(
        listen,
        server_key,
        &device_pubs,
        now_ms(),
        ProxyServerConfig {
            allow_private,
            max_connections,
            ..Default::default()
        },
    )
    .await
    .map_err(|e| format!("server startup failed: {e}"))?;
    println!("sarproto-server listening on {}", endpoint.local_addr()?);

    wait_shutdown_signal().await;
    endpoint.close(0u32.into(), b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    Ok(())
}
