# SARPROTO Protocol Specification (v0.2 MVP)

## 0. Scope

SARPROTO is a tunnel protocol carrying IPv4/IPv6 traffic and control messages between a client and an exit node. It is a **VPN transport protocol**, not an anonymity network.

> This specification distinguishes between what is **implemented today** in `v0.2.0` (`crates/sarproto-core` + `crates/sarproto-node`) and what is **planned** for future milestones (see [ROADMAP.md](ROADMAP.md)).

## 1. Transport

- **Primary transport (implemented):** QUIC v1 (RFC 9000) with TLS 1.3 (RFC 8446) over UDP using `quinn` + `rustls` (`ring`).
- **ALPN:** `sarproto/1`.
- **Keepalive & Idle Timeout (implemented):** 10 s keepalive ping, 60 s idle timeout, automatic client reconnect on disconnect.
- **Datagrams (framing implemented, echo server/client implemented):** QUIC DATAGRAM extension (RFC 9221).
- **Streams (implemented):** QUIC bidirectional streams carry Stream 0 control auth and subsequent TCP proxy streams.
- **Fallback (planned):** Optional TCP/TLS 1.3 listener when UDP is blocked.

## 2. Identity & Authentication

- **Server identity (implemented):** Ed25519 keypair wrapped in a deterministic self-signed X.509 certificate (`server-cert.der`) pinned on the client.
- **Device identity (implemented):** Per-device Ed25519 keypair. Public keys are enrolled on the server via `--device-pub` or server-signed one-use `EnrollmentGrant`.
- **TLS 1.3 channel binding (implemented):** Both peers derive a 32-byte value via RFC 8446 §7.5 `export_keying_material(label="EXPORTER-sarproto-auth-v1", context="")`.
- **Signed auth transcript (`sarproto-auth-v2`, implemented):**
  ```text
  b"sarproto-auth-v2" || version:u8 || device_pubkey[32] || session_nonce[16]
                      || timestamp_ms:u64(BE) || channel_binding[32]
  ```
- **Replay & clock-skew protection (implemented):**
  - Client generates a cryptographically random 16-byte `session_nonce` per handshake.
  - Server checks `|now_ms - timestamp_ms| <= max_skew_ms` (default 120 s).
  - Server verifies the Ed25519 signature *before* inserting `(device_pubkey, session_nonce)` into its bounded replay cache (prevents cache poisoning by unauthenticated peers).
  - Consumed `EnrollmentGrant` nonces are tracked until expiry so revoked devices cannot re-enroll by replaying an old grant.
- **Auth rejection (implemented):** Server sends `AuthReject`, flushes briefly, and closes the QUIC connection with application error code `0x1001` (`SAR_AUTH_REJECT_CODE`). No datagrams or proxy streams are processed before `AuthOk`.

## 3. Control Stream Framing (Implemented)

Frame layout on Stream 0:

```text
kind:u8 | length:u32(BE) | payload[length]     (max length = 65,536 bytes)
```

| Kind | Message | Payload |
| --- | --- | --- |
| `0x01` | `Ping` | `nonce:u64(BE)` |
| `0x02` | `Pong` | `nonce:u64(BE)` |
| `0x10` | `AuthRequest` | `version:u8 \| device_pubkey[32] \| session_nonce[16] \| timestamp_ms:u64(BE) \| signature[64]` |
| `0x11` | `AuthOk` | `session_id:u64(BE) \| config_hash[32] \| max_packet_size:u16(BE) \| idle_timeout_secs:u16(BE)` |
| `0x12` | `AuthReject` | `reason:u8 \| detail_len:u16(BE) \| detail_utf8[detail_len]` |

`RejectReason`: `1` `UnknownDevice`, `2` `BadSignature`, `3` `Expired`, `4` `QuotaExceeded`, `5` `UnsupportedVersion`, `6` `PolicyDenied`.

*Planned control messages:* `SessionSettings`, `RouteUpdate`, `StatsSubscribe`, `LogEvent`, DNS-over-stream.

## 4. Proxy TCP Stream Framing (Implemented — M3)

After `AuthOk` on Stream 0, each subsequent QUIC bidirectional stream carries one proxied TCP connection using RFC 1928 address types:

1. **Client → Server target header:**
   ```text
   atyp:u8 | address | port:u16(BE)
   ```
   - `atyp = 0x01`: IPv4 (4 bytes)
   - `atyp = 0x03`: Domain (`len:u8` + `len` UTF-8 bytes, `1..=255`)
   - `atyp = 0x04`: IPv6 (16 bytes)
2. **Server → Client connect reply:**
   - Single byte `status:u8` using RFC 1928 reply codes (`0x00` succeeded, `0x01` general failure, `0x02` not allowed by egress ACL, `0x03` network unreachable, `0x04` host unreachable, `0x05` connection refused).
3. **Full-duplex TCP bytes:** Half-close (`FIN`) propagates independently in both directions (`send.finish()` / `tw.shutdown()`).

**Egress SSRF policy (implemented):** Before dialing, the server resolves the target host and rejects loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), ULA (`fc00::/7`), unspecified, broadcast, multicast, and IPv4-mapped restricted IPv6 addresses unless `--allow-private` is explicitly passed.

## 5. Datagram Framing (Core Implemented)

8-byte header + payload (max payload `1350` bytes):

```text
version:u8 | flags:u8 | reserved:u16 | length:u16(BE) | af:u8 | hop:u8 | payload[length]
```

- `af`: `0` = Keepalive (empty payload), `4` = IPv4 (non-empty), `6` = IPv6 (non-empty).
- `flags`: `0x01` `DONT_FRAGMENT`, `0x02` `ECN_CAPABLE`; unknown bits ignored for forward compatibility.

## 6. Planned Security & Transport Features

- Full TUN/IP packet forwarding & UDP relay / DNS-over-stream
- TCP/TLS 1.3 fallback listener
- 0-RTT resumption with monotonic replay counters
- Decoy HTTP/3 static responder for active-probe resistance
- `sar://` invitation links & control panel enrollment API
- `cargo-fuzz` targets & external cryptographic security audit
