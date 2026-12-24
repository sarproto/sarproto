# Ecosystem Migration to SARTUN

- **Phase 0 (Done):** Protocol specification, architecture & threat model.
- **Phase 1 (Done):** `sartun-core` crate — framing, Ed25519 auth transcripts, one-use grants, replay protection.
- **Phase 2 (Done — v0.3.0 MVP):** `sartun-node` — QUIC v1/TLS 1.3 transport, channel-bound auth, SSRF-protected SOCKS5-over-QUIC TCP proxy, `sartun-server` and `sartun-client` CLIs for Linux/Windows/macOS.
- **Phase 3 (Planned):** Full TUN/IP forwarding, UDP relay, DNS-over-stream, and local IPC contract so desktop clients can swap in `sartun-client` behind `IVpnBackend`.
- **Phase 4 (Planned):** Control panel enrollment integration, native `sar://` invitations, and mobile embedded engines (`VpnService` on Android, `NEPacketTunnelProvider` on iOS).
- **Phase 5 (Planned):** External security review, fuzzing sign-off, and v1.0 protocol freeze.

## Compatibility Principles

- Existing `st-client-*` apps accept both `sar://` and `tt://` deep links during the transition.
- Protocol selection is explicit per profile; never silently downgrade a SARTUN profile to a legacy transport.
