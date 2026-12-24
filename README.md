<p align="center">
  <img src="https://raw.githubusercontent.com/saturn-vpn/.github/main/assets/banners/saturn.svg" alt="SATURN Banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/saturn-vpn/saturn/actions/workflows/ci.yml"><img src="https://github.com/saturn-vpn/saturn/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/saturn-vpn/saturn/releases/latest"><img src="https://img.shields.io/github/v/release/saturn-vpn/saturn?color=6C9CFF&label=release" alt="Latest Release" /></a>
  <a href="https://saturn-vpn.github.io/protocol/"><img src="https://img.shields.io/badge/docs-saturn-vpn.github.io-8B5CF6" alt="Documentation" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/rust-stable-orange" alt="Rust" />
</p>

<p align="center">
  <a href="https://saturn-vpn.github.io/">Home</a> ·
  <a href="https://saturn-vpn.github.io/protocol/">Protocol Docs</a> ·
  <a href="https://github.com/saturn-vpn/saturn-panel">Control Panel</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-windows">Windows</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-macos">macOS</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-android">Android</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-ios">iOS</a>
</p>

# SATURN

**SATURN** is a modern, self-contained encrypted tunnel protocol designed around **QUIC v1**, **TLS 1.3**, **Ed25519** device identity, and practical censorship resistance. It powers the open-source [Saturn ecosystem](https://saturn-vpn.github.io/).

> **Status: v0.3.0 MVP.** Working Rust workspace (`saturn-core` + `saturn-node`) shipping cross-platform `saturn-server` and `saturn-client` binaries with TLS 1.3 channel-bound authentication, replay protection, RFC 1928 SOCKS5-over-QUIC TCP proxy (IPv4, IPv6, domains), egress SSRF protection, and automatic reconnect.

## Goals

- **Standard cryptography only** — **QUIC v1 + TLS 1.3** (`quinn` + `rustls`/`ring`) and **Ed25519** device signatures (zero custom crypto)
- **Channel-bound identity** — `AuthRequest` signs a transcript bound to RFC 8446 §7.5 `export_keying_material`, rejecting replayed nonces and consumed one-use enrollment grants
- **Resilient sessions** — 10 s QUIC keepalives, 60 s idle timeout, and automatic client reconnect after network changes or server restarts
- **Practical egress safety** — Server-side SSRF ACL blocks loopback, RFC 1918, CGNAT, link-local, ULA, and IPv4-mapped private targets by default
- **Compact & portable** — Single static Rust binaries for Linux (`x86_64`), Windows (`x86_64`), and macOS (universal `arm64` + `x86_64`)

## Quick Start

Download prebuilt binaries from [GitHub Releases](https://github.com/saturn-vpn/saturn/releases/latest) (verified against `SHA256SUMS.txt`), or build from source with `cargo build --release --workspace`.

```bash
# 1. Generate a device Ed25519 key pair on the client
./saturn-client --generate-device
# Save device-key in a restricted file (chmod 600 device.key)
# Copy device-pub hex to pass to the server

# 2. Start the server with a persistent identity key (auto-created with 0600 perms)
./saturn-server \
  --listen 0.0.0.0:4433 \
  --server-key-file server.key \
  --cert-out server-cert.der \
  --device-pub <DEVICE_PUB_HEX>

# 3. Copy server-cert.der to the client and start the local SOCKS5 proxy
./saturn-client \
  --server <SERVER_HOST_OR_IP>:4433 \
  --pin-file server-cert.der \
  --listen 127.0.0.1:1080 \
  --device-key-file device.key

# 4. Route traffic through the tunnel
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

Both binaries also accept `SATURN_SERVER_KEY` / `SATURN_DEVICE_KEY` environment variables so secret keys never appear in process listings. Pass `--allow-private` on the server only for local loopback testing.

## Workspace Layout

| Crate | Description |
| --- | --- |
| `crates/saturn-core` | Wire primitives: 8-byte datagram codec, binary control framing, TLS-bound Ed25519 auth transcripts, one-use enrollment grants, replay-protected `AuthServer` |
| `crates/saturn-node` | `quinn` + `rustls` (`ring`) transport, deterministic Ed25519 server certs, M2 datagram echo, M3 SOCKS5-over-QUIC TCP proxy, `saturn-server` & `saturn-client` CLIs |

## Build & Test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

## Documentation

- [Full Online Documentation](https://saturn-vpn.github.io/protocol/)
- [docs/SPEC.md](docs/SPEC.md) — wire protocol, TLS channel binding, framing, and security checklist
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — workspace architecture & ecosystem integration
- [docs/ROADMAP.md](docs/ROADMAP.md) — completed milestones & upcoming deliverables
- [docs/MIGRATION.md](docs/MIGRATION.md) — ecosystem transition plan
- [docs/COMPARISON.md](docs/COMPARISON.md) — design influences from WireGuard, QUIC, Hysteria, TUIC & Tailscale

## License

MIT — see [LICENSE](LICENSE).
