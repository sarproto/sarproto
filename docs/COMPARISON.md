# What SARPROTO borrows from existing protocols

| Protocol | Strong side | What SARPROTO adopts |
| --- | --- | --- |
| WireGuard | small audited handshake, roaming by peer ID, kernel performance | compact handshake identity, roaming on endpoint change, small state |
| QUIC / HTTP3 | TLS 1.3, multiplexed streams, 0-RTT, congestion control, connection IDs | transport substrate, built-in multiplexing and migration |
| Shadowsocks / VMess | flexible framing, practical censorship circumvention | low-overhead datagram framing, obfuscation profile |
| VLESS / Trojan / Xray | TLS camouflage, routing/fallback, multiplexing | TLS 1.3 camouflage, fallback-to-decoy behavior, per-stream routing |
| Hysteria / TUIC | UDP/QUIC transport with congestion control | QUIC datagram transport, aggressive delivery for lossy networks |
| Tailscale / Nebula | easy device auth, identity-based networking | per-device keys, short-lived session tickets, zero-config QR bootstrap |

What we deliberately **do not** invent: the cryptographic handshake, AEAD, key exchange or TLS
layer. SARPROTO reuses standardized primitives so the security review surface stays small.
