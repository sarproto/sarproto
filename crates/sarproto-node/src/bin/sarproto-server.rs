use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use sarproto_node::{now_ms, server_certificate, spawn_proxy_server};
use sarproto_core::auth::verifying_key_bytes;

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
        println!("Usage: sarproto-server --listen 127.0.0.1:4433 --cert-out server-cert.der --device-pub <64-hex> [--server-key <64-hex>]");
        return Ok(());
    }
    let listen = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:4433".into()).parse()?;
    let cert_out = PathBuf::from(arg(&args, "--cert-out").unwrap_or_else(|| "server-cert.der".into()));
    let device_hex = arg(&args, "--device-pub").ok_or("--device-pub <64-hex> is required")?;
    let device_pub = <[u8; 32]>::try_from(hex::decode(&device_hex).map_err(|e| format!("invalid --device-pub: {e}"))?).map_err(|_| "device key must be 32 bytes")?;
    let server_key = match arg(&args, "--server-key") {
        Some(hex_key) => key_from_hex(&hex_key)?,
        None => sarproto_core::auth::generate_signing_key(),
    };
    let cert = server_certificate(&server_key)?;
    std::fs::write(&cert_out, cert.as_ref())?;
    println!("server pubkey: {}", hex::encode(verifying_key_bytes(&server_key)));
    println!("TLS pin written to: {}", cert_out.display());
    println!("enrolled device: {}", hex::encode(device_pub));
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let (endpoint, _task) = spawn_proxy_server(listen, server_key, device_pub, now).await?;
    println!("sarproto-server listening on {}", endpoint.local_addr()?);
    tokio::signal::ctrl_c().await?;
    endpoint.close(0u32.into(), b"shutdown");
    Ok(())
}
