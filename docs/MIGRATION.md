# SATURN Migration & Cutover Status

SATURN v1.0 has completed full cutover across the entire ecosystem. All external legacy tunnel binaries, schemes, and configuration formats have been retired.

| Phase | Deliverable | Status |
| --- | --- | --- |
| Phase 1 | `saturn-core` v1.0 wire codecs, Ed25519 TLS 1.3 channel-bound auth, `saturn://v1` URI, CIDR math | Complete |
| Phase 2 | `saturn-node` QUIC/H3 + TCP/TLS H2 fallback, decoy responders, UDP/DNS relay, TUN stack, admin API | Complete |
| Phase 3 | `saturn-ffi` C-ABI & Android JNI crate (`SaturnCore.xcframework` / `libsaturn_android.so`) | Complete |
| Phase 4 | `saturn-client-shared` native models, Ed25519, `saturn://v1` codec, JSON-lines supervision | Complete |
| Phase 5 | Windows WPF, macOS Avalonia, Android VpnService, iOS NEPacketTunnelProvider clients | Complete |
| Phase 6 | Python `saturn-panel` and Go `saturn-server-panel` native `server.toml` + `saturn://v1` export | Complete |
