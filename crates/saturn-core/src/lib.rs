//! SATURN core wire primitives, Ed25519 authentication, multiplexing, URI codec, routing, and
//! replay-protected session state.

pub mod auth;
pub mod control;
pub mod datagram;
pub mod error;
pub mod routing;
pub mod session;
pub mod stream;
pub mod uri;

pub use auth::{
    decode_hex_32, encode_hex, encode_hex_32, generate_signing_key, sign_auth, verify_auth,
    verifying_key_bytes, verifying_key_from_bytes, EnrollmentGrant, ENROLLMENT_GRANT_LEN,
};
pub use control::{AuthOk, AuthReject, AuthRequest, ControlMessage, RejectReason, MAX_PAD_LEN};
pub use datagram::{AddressFamily, DatagramFlags, DatagramHeader, MAX_DATAGRAM_SIZE};
pub use error::ProtocolError;
pub use routing::{exclude_cidrs, Cidr, IpRuleMatcher};
pub use session::{
    AuthOutcome, AuthServer, DetailedAuthOutcome, DeviceAccount, DevicePolicy, DeviceSnapshot,
    DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_MAX_PACKET_SIZE,
};
pub use stream::{
    MuxFrame, TargetAddr, UdpPacket, MAX_MUX_PAYLOAD, STREAM_DNS, STREAM_TCP, STREAM_UDP,
};
pub use uri::{SaturnUri, TransportMode};

pub const PROTOCOL_VERSION: u8 = 1;
/// Default stealth QUIC ALPN so active observers see standard HTTP/3 traffic.
pub const ALPN_H3: &[u8] = b"h3";
/// Default stealth TCP/TLS ALPN so active observers see standard HTTP/2 traffic.
pub const ALPN_H2: &[u8] = b"h2";
/// Fallback HTTP/1.1 ALPN for TCP/TLS decoy compatibility.
pub const ALPN_HTTP11: &[u8] = b"http/1.1";
/// Explicit non-stealth Saturn ALPN.
pub const ALPN_SATURN: &[u8] = b"saturn/1";
/// Legacy alias kept equal to `ALPN_SATURN`.
pub const ALPN: &[u8] = ALPN_SATURN;
/// RFC 8446 §7.5 TLS exporter label binding `AuthRequest` signatures to the TLS 1.3 session.
pub const TLS_CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-saturn-auth-v1";
/// QUIC application error code sent on non-stealth `AuthReject`.
pub const SATURN_AUTH_REJECT_CODE: u32 = 0x1001;
/// Standard HTTP/3 `H3_NO_ERROR` close code used in stealth mode.
pub const H3_NO_ERROR: u32 = 0x0100;
/// 8-byte binary preface distinguishing Saturn TCP/TLS mux clients from HTTP/1.1 & HTTP/2 probes.
pub const TCP_AUTH_PREFACE: [u8; 8] = [0x53, 0x41, 0x54, 0x31, 0x00, 0x01, 0x0D, 0x0A];
