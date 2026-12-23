# SARPROTO roadmap

| Milestone | Deliverable | Status |
| --- | --- | --- |
| M0 | Spec v0.1 draft, architecture, migration plan | done (this repo) |
| M1 | `sarproto-core` Rust crate: datagram framing, control messages, unit tests + fuzz targets | core crate + unit tests done; fuzz targets next |
| M2 | Handshake/auth over QUIC with pinned Ed25519 + device enrollment; interop fixture | QUIC/TLS loopback handshake + auth + datagram echo + deterministic Ed25519-pinned server certificate done (`sarproto-node`, 4 integration tests); streaming + interop fixture next |
| M3 | `sarproto-server` daemon: TUN, routing, metrics, systemd unit | bootstrap: authenticated QUIC + SOCKS5-over-QUIC TCP forwarding (`sarproto-node::proxy`, e2e test); TUN/systemd next |
| M4 | `sarproto-client` CLI + local control protocol; Windows/macOS heads | pending |
| M5 | Android/iOS engines + VpnService/NEPacketTunnelProvider integration | pending |
| M6 | Panel integration + `sar://` links + migration importer | pending |
| M7 | External security review + 1.0 protocol freeze | pending |
