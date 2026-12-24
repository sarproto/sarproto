# SATURN Roadmap

| Milestone | Deliverable | Status |
| --- | --- | --- |
| M0 | Protocol specification, architecture & comparison | Done |
| M1 | `saturn-core` crate: datagram framing, control messages, Ed25519 auth, replay & grant protection | Done |
| M2 | QUIC v1 / TLS 1.3 transport, channel-bound auth, pinned Ed25519 cert, keepalive, datagram echo | Done |
| M3 | Authenticated SOCKS5 & HTTP CONNECT proxy (TCP + UDP ASSOCIATE), SSRF ACL, upstream SOCKS5 | Done |
| M4 | `saturn-server` & `saturn-client` v1.0 CLIs with TOML/JSON config, `--events json`, `--stdin-shutdown` | Done |
| M5 | User-space `smoltcp` TUN stack, Wintun & Unix `tun_fd`, DNS-over-tunnel, `saturn-ffi` C-ABI & JNI | Done |
| M6 | Control panel loopback admin API (`/health`, `/stats`, `/clients`, `/reload`), `saturn://v1` links | Done |
| M7 | Stealth H3/H2 ALPN, TCP/TLS fallback mux, active-probe decoy responder, random handshake padding | Done |
