# Ecosystem Migration to SARPROTO

- **Phase 0 (Done):** Protocol specification, architecture & threat model.
- **Phase 1 (Done):** `sarproto-core` crate — framing, Ed25519 auth transcripts, one-use grants, replay protection.
- **Phase 2 (Done — v0.2.0 MVP):** `sarproto-node` — QUIC v1/TLS 1.3 transport, channel-bound auth, SSRF-protected SOCKS5-over-QUIC TCP proxy, `sarproto-server` and `sarproto-client` CLIs for Linux/Windows/macOS.
- **Phase 3 (Planned):** Full TUN/IP forwarding, UDP relay, DNS-over-stream, and local IPC contract so desktop clients can swap in `sarproto-client` behind `IVpnBackend`.
- **Phase 4 (Planned):** Control panel enrollment integration, native `sar://` invitations, and mobile embedded engines (`VpnService` on Android, `NEPacketTunnelProvider` on iOS).
- **Phase 5 (Planned):** External security review, fuzzing sign-off, and v1.0 protocol freeze.

## Compatibility Principles

- Existing `sp-client-*` apps accept both `sar://` and `tt://` deep links during the transition.
- Protocol selection is explicit per profile; never silently downgrade a SARPROTO profile to a legacy transport.
