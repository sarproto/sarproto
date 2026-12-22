# SARPROTO

**SARPROTO** is a modern, self-contained tunnel protocol for desktop and mobile clients: one protocol for
desktop and mobile clients, designed around QUIC, established cryptography and practical
censorship resistance.

> Status: **design phase (v0.1 draft)**. No production code yet; see [docs/SPEC.md](docs/SPEC.md).

## Goals

- modern encrypted transport based on **QUIC v1 + TLS 1.3** (no custom cryptography)
- fast reconnect and connection roaming (Wi-Fi ↔ LTE, NAT rebinding)
- native multiplexing: IP datagrams, DNS, control, subscriptions and logs over one connection
- low latency and low battery cost on mobile
- practical obfuscation (UDP/443, HTTP/3-like handshake, active-probe resistance)
- simple server: single binary, integrates with the control panel

## Documents

- [docs/SPEC.md](docs/SPEC.md) — wire protocol, handshake, authentication, frames
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, repositories, platform engines
- [docs/MIGRATION.md](docs/MIGRATION.md) — moving the ecosystem to SARPROTO
- [docs/ROADMAP.md](docs/ROADMAP.md) — milestones and deliverables
- [docs/COMPARISON.md](docs/COMPARISON.md) — what we borrow from existing protocols

## License

MIT
