# SARPROTO v0.1 — protocol specification (draft)

## 0. Scope

SARPROTO is a tunnel protocol carrying IPv4/IPv6 packets and DNS between a client and an exit
node. It is a **VPN protocol**, not an anonymity network and not a claim of perfect unblocking.

## 1. Transport

- **Primary transport:** QUIC v1 (RFC 9000) with TLS 1.3 (RFC 8446) over UDP/443.
- **Datagrams:** QUIC DATAGRAM extension (RFC 9221) carries IP packets.
- **Streams:** QUIC bidirectional/unidirectional streams carry control, DNS queries, config and logs.
- **Fallback:** optional TCP/TLS 1.3 listener with the same application protocol; clients try QUIC
  first, then TCP fallback if UDP is blocked (configurable).
- **Ports:** server listens on UDP/443 and TCP/443 by default; any port can be configured.
- **ALPN:** `sarproto/1`.

## 2. Identity and authentication

- Server identity is an **Ed25519** key. A client trusts a server by pinning the Ed25519
  fingerprint encoded in the `sar://` invitation link (TOFU only if explicitly allowed).
- Client identity is a per-device **X25519** keypair. The public key is registered with the server
  through a short-lived one-use enrollment token (issued by the panel) or a pre-shared device
  enrollment bundle.
- Authentication happens inside the TLS 1.3 session:
  1. client sends `AuthRequest { device_pubkey, session_nonce, timestamp, signature }`, where
     `signature = Ed25519(device_key, transcript_hash || session_nonce || timestamp)`;
  2. server validates the device (account/profile mapping, routing policy, quotas), replies
     `AuthOk { session_id, config_hash, limits }` or `AuthReject { reason }`;
  3. both sides derive no custom keys — QUIC/TLS keys are used; app-layer `session_nonce` only
     provides replay binding for the auth exchange.
- Auth failure closes the connection with `SAR_AUTH_REJECT`. No data frames are accepted before
  `AuthOk`.

## 3. Frames over QUIC datagrams

Each datagram carries one IP packet with a compact 8-byte header:

```
version:u8 | flags:u8 | reserved:u16 | length:u16 | af:u8 | hop:u8 | payload[length]
```

- `af`: 4 = IPv4, 6 = IPv6, 0 = keepalive (empty payload).
- `flags`: interface/priority hints (DF, ECN, DSCP bucket); unknown bits are ignored.
- `payload`: raw IP packet (or an ICMP/ICMPv6 packet).
- IP packet size: client MUST fragment/trim to path MTU; the server enforces a max datagram size
  (default 1350 bytes) and drops oversized packets with an `ICMP Fragmentation Needed` if possible.
- QUIC DATAGRAM is not retransmitted — reliable delivery is left to TCP/QUIC streams inside the
  tunnel, exactly as with ordinary IP.

## 4. Control streams

- **Stream 0 (control, bidirectional):** length-prefixed CBOR/T: `SessionSettings`, `RouteUpdate`,
  `StatsSubscribe`, `Ping/Pong`, `LogEvent`.
- **DNS:** server provides a DNS-over-stream resolver on a configured stream; a client may also
  send DNS over UDP inside the tunnel.
- **Config sync:** the panel pushes profile routing rules and endpoint settings; the client stores
  them locally with an `ETag`/hash and only fetches deltas.

The concrete message schema lives in `proto/control.capnp` (to be added in M1).

## 5. Roaming and reconnects

- QUIC connection IDs + server-issued `session_id` let the server resume a session after a
  client's IP changes.
- **0-RTT resume** is allowed only for a previously authenticated device using a server-issued
  session ticket; replay protection uses a monotonic per-ticket counter stored on the server.
- Idle timeout: 30 s default; keepalive every 10 s when idle.
- The server keeps the last 1 s of datagram sequence state to suppress replays of duplicated 1-RTT
  packets.

## 6. Congestion, MTU and battery

- QUIC congestion control: CUBIC by default, BBR optional.
- UDP/QUIC is used for all traffic, including TCP-inside-tunnel: the tunnel remains reliable
  end-to-end for TCP flows, while QUIC itself never retransmits DATAGRAM packets.
- Mobile: clients use QUIC PING only when connected; on idle, connections are suspended after the
  configured idle timeout and resumed with 0-RTT.

## 7. Obfuscation profile

- Server listens on UDP/443 and speaks a real QUIC/TLS 1.3 handshake with a valid certificate
  (self-signed pinned or ACME-issued for a configured hostname).
- On authentication failure or unsupported ALPN, the server can act as a **decoy HTTP/3
  endpoint** (static site) to resist active probing.
- No proprietary magic bytes before QUIC; TLS record sizes and timing are left to the QUIC stack.
- `sar://` invitation links replace `tt://`; the legacy `tt://` parser remains as a migration
  importer that translates endpoint data to SARPROTO settings.

## 8. Routing semantics

- Routing rules (domain/IP/port/process/geo) are evaluated on the client as today; SARPROTO only
  transports allowed flows. The server has its own egress ACL/policy.
- Split tunnel modes: `proxy` (local SOCKS5/HTTP proxy) and `tun` (all system traffic), matching
  the current ttui modes.
- DNS leak protection: when TUN mode is active, all DNS goes through the tunnel unless the client
  explicitly overrides it in routing.

## 9. Limits in v0.1

- IPv4 and IPv6 packet transport, UDP relay, DNS, TCP/MSS handling.
- No multipath or MPQUIC; no onion routing; no custom congestion control.
- Server-to-server chaining is out of scope.

## 10. Security review checklist (must pass before beta)

- [ ] external crypto review of TLS/QUIC usage and auth binding
- [ ] replay/0-RTT window analysis
- [ ] active-probe and decoy behavior test
- [ ] fuzzing of control message parser
- [ ] MTU/fragmentation and UDP amplification limits
