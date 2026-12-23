//! SARPROTO v0.1 core wire primitives.
//!
//! This crate contains no cryptography; it implements the deterministic framing and control
//! messages described in `docs/SPEC.md`. The QUIC/TLS layer is added in later milestones.

pub mod auth;
pub mod control;
pub mod datagram;
pub mod session;
pub mod error;

pub use auth::{generate_signing_key, sign_auth, verify_auth, verifying_key_bytes, verifying_key_from_bytes, EnrollmentGrant};
pub use control::{AuthOk, AuthReject, AuthRequest, ControlMessage, RejectReason};
pub use session::{AuthOutcome, AuthServer};
pub use datagram::{AddressFamily, DatagramFlags, DatagramHeader, MAX_DATAGRAM_SIZE};
pub use error::ProtocolError;

pub const PROTOCOL_VERSION: u8 = 1;
pub const ALPN: &[u8] = b"sarproto/1";
