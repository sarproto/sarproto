# SARPROTO architecture

## Components

```
┌──────────────────────┐      ┌────────────────────────────┐
│  UI heads           │      │  Control panel (Go)        │
│  Windows/macOS/     │      │  panel + endpoint mgmt     │
│  Android/iOS        │      └─────────────┬──────────────┘
│  via Presentation  │                    │ enroll/issue tokens
└─────────┬──────────┘                    │
          │ local IPC (control + events)  │
┌─────────▼──────────┐          ┌─────────▼──────────┐
│  sarproto-client   │  QUIC    │  sarproto-server   │
│  (Rust library/bin)│◄────────►│  (Rust daemon)     │
│  TUN/proxy engine  │ UDP/443  │  TUN + routing     │
└────────────────────┘          └────────────────────┘
```

## Repositories (proposed)

- `sarproto` — protocol spec, test vectors, reference Rust crate `sarproto-core` and interop fixtures.
- `sarproto-server` — server daemon, CLI, systemd unit, container image.
- `sarproto-client` — client engine library + CLI; TUN adapters and local control socket.
- UI client repositories — UI heads keep the portable presentation layer; `IVpnBackend` becomes a thin IPC
  wrapper around `sarproto-client` (Windows/macOS; Android/iOS via native VPN service + embedded
  engine library).
- Control panel — replaces endpoint installation/config with `sarproto-server` enrollments,
  certificate/identity management, subscriptions and health metrics.
- Shared client library — rename protocol-specific models to `SarSettings`/`SarEndpoint` behind
  compatibility aliases so stored legacy profiles import once and never break.

## Why Rust for the engine

- memory safety for network-facing parsers;
- first-class QUIC implementation (`quinn`), mature TLS 1.3 via `rustls`;
- small static binaries with broad cross-compilation (Linux/Windows/macOS/Android/iOS C ABI);
- easy fuzzing with `cargo-fuzz`.

UI remains .NET; the engine exposes a local control protocol and optional C ABI for mobile VPN
extensions.

## Migration strategy (top level)

See [MIGRATION.md](MIGRATION.md). The UI keeps its `IVpnBackend` contract, so heads do not need a
rewrite: only the concrete backend and the server behind the panel change.
