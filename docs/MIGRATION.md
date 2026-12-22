# Migration from the legacy protocol to SARPROTO

Phase 0 (current): protocol spec + threat model.
Phase 1: `sarproto-core` crate + interop tests (handshake, datagrams, control stream).
Phase 2: `sarproto-client` engine for Linux/Windows/macOS; local IPC contract; Windows/macOS
         heads switch `DesktopVpnBackend` to the sarproto engine.
Phase 3: `sarproto-server` + panel integration; new `sar://` invitations; legacy invitation links
         imported as compatibility profiles.
Phase 4: Android (`VpnService` + embedded engine) and iOS (`NEPacketTunnelProvider` + embedded
         `xcframework`).
Phase 5: freeze legacy client/server support behind a feature flag; delete bundled
         legacy binaries and docs references.

Compatibility rules:

- Legacy invitation links remain accepted by `ProfileImporter` and converted to SARPROTO endpoints
  with the same name/credentials; the panel shows a migration notice.
- Until Phase 4 ships, clients continue to work with legacy endpoints; protocol layers are
  selected per-profile (`protocol: "sarproto" | "legacy"`).
- Never silently downgrade a `sarproto` profile to the legacy protocol.
