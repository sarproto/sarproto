# SARTUN Architecture

## Current Workspace (`sartun`)

All protocol crates and MVP binaries live inside a single Rust Cargo workspace:

```text
┌──────────────────────────────────────────────────────────┐
│                 sartun (Cargo workspace)               │
├───────────────────────────┬──────────────────────────────┤
│      sartun-core        │        sartun-node         │
│  • Datagram 8B codec      │  • quinn + rustls (ring)     │
│  • Control stream codec   │  • Deterministic Ed25519 TLS │
│  • Ed25519 auth + binding │  • Replay-safe auth handler  │
│  • One-use grants         │  • SOCKS5-over-QUIC proxy    │
│  • AuthServer state       │  • Egress SSRF ACL           │
└───────────────────────────┴──────────────┬───────────────┘
                                           │
                    ┌──────────────────────┴──────────────────────┐
                    │                                             │
            sartun-server                               sartun-client
     (QUIC/TLS 1.3 exit proxy)                    (local SOCKS5 -> QUIC tunnel)
```

## Companion Ecosystem Integration

SARTUN is designed to become the native transport engine for the wider [SarTun ecosystem](https://sartun-vpn.github.io/):

- **[st-panel](https://github.com/sartun-vpn/st-panel)** — Self-hosted control panel that will manage device enrollments, keys, quotas, and `sar://` exports.
- **[st-client-shared](https://github.com/sartun-vpn/st-client-shared)** — Portable .NET 10 core where the `IVpnBackend` contract isolates transport engines from routing, subscriptions, and ViewModels.
- **Desktop & mobile heads** — Windows (`WPF`), macOS (`Avalonia`), Android (`VpnService`), and iOS (`NetworkExtension`) will adopt `sartun-client` via local IPC or embedded C ABI once TUN/UDP milestones (M5) ship.

## Why Rust for the Protocol Engine?

- Memory safety for network-facing wire parsers and state machines
- Mature QUIC v1 (`quinn`) and TLS 1.3 (`rustls` + `ring`) with zero custom cryptography
- Static cross-compilation for Linux, Windows, macOS (universal), Android, and iOS
- Seamless fuzzing via `cargo-fuzz`
