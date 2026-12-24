//! SARPROTO core wire primitives, Ed25519 authentication, and replay-protected session state.
//!
//! Implements the deterministic datagram framing, binary control stream codec, TLS-bound
//! Ed25519 authentication transcripts, one-use enrollment grants, and stateful verification
//! documented in `docs/SPEC.md`.

pub mod auth;
pub mod control;
pub mod datagram;
pub mod error;
pub mod session;

pub use auth::{
    generate_signing_key, sign_auth, verify_auth, verifying_key_bytes, verifying_key_from_bytes,
    EnrollmentGrant,
};
pub use control::{AuthOk, AuthReject, AuthRequest, ControlMessage, RejectReason};
pub use datagram::{AddressFamily, DatagramFlags, DatagramHeader, MAX_DATAGRAM_SIZE};
pub use error::ProtocolError;
pub use session::{AuthOutcome, AuthServer, DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_MAX_PACKET_SIZE};

pub const PROTOCOL_VERSION: u8 = 1;
pub const ALPN: &[u8] = b"sarproto/1";
/// RFC 8446 §7.5 TLS exporter label binding `AuthRequest` signatures to the QUIC TLS 1.3 session.
pub const TLS_CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-sarproto-auth-v1";
/// QUIC application error code sent when closing a connection after `AuthReject`.
pub const SAR_AUTH_REJECT_CODE: u32 = 0x1001;
