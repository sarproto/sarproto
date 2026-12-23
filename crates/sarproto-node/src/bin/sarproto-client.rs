use std::net::SocketAddr;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use rustls::pki_types::CertificateDer;
use sarproto_core::auth::{generate_signing_key, verifying_key_bytes};
use sarproto_node::proxy::start_socks_proxy;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn key_from_hex(value: &str) -> Result<SigningKey, String> {
    let bytes = hex::decode(value).map_err(|e| format!("invalid hex: {e}"))?;
    if bytes.len() != 32 { return Err("key must be 32 bytes (64 hex chars)".into()); }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&key))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage: sarproto-client --server 127.0.0.1:4433 --pin-file server-cert.der --listen 127.0.0.1:1080 --device-key <64-hex>\n       sarproto-client --generate-device");
        return Ok(());
    }
    if args.iter().any(|a| a == "--generate-device") {
        let key = generate_signing_key();
        println!("device-key: {}", hex::encode(key.to_bytes()));
        println!("device-pub: {}", hex::encode(verifying_key_bytes(&key)));
        return Ok(());
    }
    let server: SocketAddr = arg(&args, "--server").unwrap_or_else(|| "127.0.0.1:4433".into()).parse()?;
    let listen: SocketAddr = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:1080".into()).parse()?;
    let pin_file = PathBuf::from(arg(&args, "--pin-file").unwrap_or_else(|| "server-cert.der".into()));
    let device_key = match arg(&args, "--device-key") {
        Some(hex_key) => key_from_hex(&hex_key)?,
        None => return Err("--device-key <64-hex> is required (or use --generate-device)".into()),
    };
    let pin = CertificateDer::from(std::fs::read(&pin_file)?);
    let proxy = start_socks_proxy(server, device_key, &pin, listen).await?;
    println!("sarproto-client SOCKS5 listening on {}", proxy.local_addr);
    tokio::signal::ctrl_c().await?;
    proxy.endpoint.close(0u32.into(), b"shutdown");
    Ok(())
}
