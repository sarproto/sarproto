# SARPROTO Roadmap

| Milestone | Deliverable | Status |
| --- | --- | --- |
| M0 | Protocol specification, architecture & comparison | Done |
| M1 | `sarproto-core` crate: datagram framing, control messages, Ed25519 auth, replay & grant protection | Done (`cargo-fuzz` planned) |
| M2 | QUIC v1 / TLS 1.3 transport, channel-bound auth, pinned Ed25519 cert, keepalive, datagram echo | Done |
| M3 | Authenticated SOCKS5-over-QUIC TCP proxy (IPv4/IPv6/domain), SSRF ACL, half-close, auto-reconnect | Done (TUN/systemd planned) |
| M4 | `sarproto-server` & `sarproto-client` CLIs with persistent key files, env vars & cross-platform releases | Done (local IPC & desktop heads planned) |
| M5 | Full TUN packet forwarding, UDP relay, DNS-over-stream, mobile engines (`VpnService` / `NEPacketTunnelProvider`) | Planned |
| M6 | Control panel enrollment API, `sar://` invitation links, legacy migration importer | Planned |
| M7 | Active-probe decoy HTTP/3 responder, fuzzing, external security audit & v1.0 freeze | Planned |
