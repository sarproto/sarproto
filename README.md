# SATURN v1.0

SATURN is an independent, high-speed, censorship-resistant VPN transport protocol built in Rust.

## Workspace Crates

- `crates/saturn-core` — wire codecs, Ed25519 TLS 1.3 channel-bound authentication, one-use `EnrollmentGrant`, device policy & accounting, `saturn://v1` URI codec, TCP/TLS mux frames, and IPv4/IPv6 CIDR math.
- `crates/saturn-node` — dual-stack QUIC/H3 & TCP/TLS H2 fallback server/client, active-probe HTTP/1.1, H2 & H3 decoy responders, random handshake padding, BBR congestion control, TCP + UDP ASSOCIATE SOCKS5 proxy, HTTP CONNECT proxy, upstream SOCKS5 forwarding, user-space `smoltcp` TUN stack (Windows Wintun & Unix `tun_fd`), loopback admin API (`/health`, `/stats`, `/clients`, `/reload`), and `saturn-server` / `saturn-client` CLI binaries.
- `crates/saturn-ffi` — C-ABI (`saturn_ffi.h`, `SaturnCore.xcframework`) and Android JNI bindings (`org.saturn.core.SaturnClient`) for embedding the SATURN v1.0 engine on Android, iOS, macOS, and Windows.

## Build & Test

```bash
cargo test --workspace
cargo build --release --workspace
```

## Quick Start

```bash
# Generate server & device keys
saturn-server keygen --out server.key
saturn-client --generate-device

# Run server from config
saturn-server --config server.toml

# Export client saturn://v1 link
saturn-server export --config server.toml --device alice --address vpn.example.com:443

# Connect client with structured JSON telemetry
saturn-client --config client.toml --events json --stdin-shutdown
```

Licensed under MIT.
