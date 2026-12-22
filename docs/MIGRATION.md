# Migration from TrustTunnel to SARPROTO

Phase 0 (current): protocol spec + threat model.
Phase 1: `sarproto-core` crate + interop tests (handshake, datagrams, control stream).
Phase 2: `sarproto-client` engine for Linux/Windows/macOS; local IPC contract; Windows/macOS
         heads switch `DesktopVpnBackend` to the sarproto engine.
Phase 3: `sarproto-server` + panel integration; new `sar://` invitations; legacy `tt://` links
         imported as compatibility profiles.
Phase 4: Android (`VpnService` + embedded engine) and iOS (`NEPacketTunnelProvider` + embedded
         `xcframework`).
Phase 5: freeze TrustTunnel client/server support behind a feature flag; delete bundled
         TrustTunnel binaries and docs references.

Compatibility rules:

- `tt://` links remain accepted by `ProfileImporter` and converted to SARPROTO endpoints with the
  same name/credentials; the panel shows a migration notice.
- Until Phase 4 ships, clients continue to work with TrustTunnel endpoints; protocol layers are
  selected per-profile (`protocol: "sarproto" | "trusttunnel"`).
- Never silently downgrade a `sarproto` profile to TrustTunnel.
