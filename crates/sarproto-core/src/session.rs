//! Server-side authentication state for SARPROTO v0.1 (no transport yet).
//!
//! The server verifies enrollment grants, checks the device signature on `AuthRequest`
//! and answers with `AuthOk` or `AuthReject`. Transport (QUIC) wiring happens in M2 next.

use std::collections::HashSet;

use ed25519_dalek::SigningKey;

use crate::auth::{verifying_key_bytes, verify_auth, EnrollmentGrant};
use crate::control::{AuthOk, AuthReject, AuthRequest, RejectReason};
use crate::error::ProtocolError;
use crate::PROTOCOL_VERSION;

pub const DEFAULT_MAX_PACKET_SIZE: u16 = 1350;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u16 = 30;

/// Result of processing an `AuthRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted { reply: AuthOk },
    Rejected { reply: AuthReject },
}

/// Tracks enrolled device keys and issues sessions after successful authentication.
pub struct AuthServer {
    server_pubkey: [u8; 32],
    devices: HashSet<[u8; 32]>,
    max_skew_ms: u64,
    next_session_id: u64,
    max_packet_size: u16,
    idle_timeout_secs: u16,
}

impl AuthServer {
    pub fn new(server_key: &SigningKey, max_skew_ms: u64) -> Self {
        Self {
            server_pubkey: verifying_key_bytes(server_key),
            devices: HashSet::new(),
            max_skew_ms,
            next_session_id: 1,
            max_packet_size: DEFAULT_MAX_PACKET_SIZE,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
        }
    }

    pub fn server_pubkey(&self) -> [u8; 32] {
        self.server_pubkey
    }

    /// Enroll a device by verifying a server-signed grant. Returns true if the device is now enrolled.
    pub fn enroll(&mut self, grant: &EnrollmentGrant, now_ms: u64) -> Result<bool, ProtocolError> {
        grant.verify(&self.server_pubkey, now_ms)?;
        Ok(self.devices.insert(grant.device_pubkey))
    }

    pub fn revoke(&mut self, device_pubkey: &[u8; 32]) -> bool {
        self.devices.remove(device_pubkey)
    }

    pub fn is_enrolled(&self, device_pubkey: &[u8; 32]) -> bool {
        self.devices.contains(device_pubkey)
    }

    pub fn session_count(&self) -> u64 {
        self.next_session_id.saturating_sub(1)
    }

    /// Process an authentication request at `now_ms`.
    pub fn handle_auth(&mut self, req: &AuthRequest, now_ms: u64) -> AuthOutcome {
        if req.version != PROTOCOL_VERSION {
            return reject(RejectReason::UnsupportedVersion, format!("protocol version {}", req.version));
        }
        let skew = now_ms.abs_diff(req.timestamp_ms);
        if skew > self.max_skew_ms {
            return reject(RejectReason::Expired, "auth timestamp outside allowed window".into());
        }
        if !self.is_enrolled(&req.device_pubkey) {
            return reject(RejectReason::UnknownDevice, "device is not enrolled".into());
        }
        if verify_auth(
            &req.device_pubkey,
            req.version,
            &req.session_nonce,
            req.timestamp_ms,
            &req.signature,
        )
        .is_err()
        {
            return reject(RejectReason::BadSignature, "invalid device signature".into());
        }

        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.saturating_add(1);
        AuthOutcome::Accepted {
            reply: AuthOk {
                session_id,
                config_hash: [0u8; 32],
                max_packet_size: self.max_packet_size,
                idle_timeout_secs: self.idle_timeout_secs,
            },
        }
    }
}

fn reject(reason: RejectReason, detail: String) -> AuthOutcome {
    AuthOutcome::Rejected {
        reply: AuthReject { reason, detail },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{sign_auth, verifying_key_bytes};
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn enrolled_server() -> (AuthServer, SigningKey) {
        let server_key = key(1);
        let device_key = key(7);
        let mut server = AuthServer::new(&server_key, 60_000);
        let grant = EnrollmentGrant::issue(&server_key, verifying_key_bytes(&device_key), 10_000, [4u8; 16]);
        assert_eq!(server.enroll(&grant, 1_000), Ok(true));
        (server, device_key)
    }

    fn request(device: &SigningKey, nonce: [u8; 16], ts: u64) -> AuthRequest {
        AuthRequest {
            version: PROTOCOL_VERSION,
            device_pubkey: verifying_key_bytes(device),
            session_nonce: nonce,
            timestamp_ms: ts,
            signature: sign_auth(device, PROTOCOL_VERSION, &nonce, ts),
        }
    }

    #[test]
    fn accepts_enrolled_device_and_issues_incrementing_sessions() {
        let (mut server, device) = enrolled_server();
        let first = server.handle_auth(&request(&device, [1u8; 16], 5_000), 5_000);
        let AuthOutcome::Accepted { reply } = first else { panic!("expected accept") };
        assert_eq!(reply.session_id, 1);
        assert_eq!(reply.max_packet_size, 1350);
        assert_eq!(reply.idle_timeout_secs, 30);
        assert_eq!(server.session_count(), 1);

        let second = server.handle_auth(&request(&device, [2u8; 16], 5_001), 5_001);
        let AuthOutcome::Accepted { reply } = second else { panic!("expected accept") };
        assert_eq!(reply.session_id, 2);
        assert_eq!(server.session_count(), 2);
    }

    #[test]
    fn rejects_unknown_device_and_bad_signature() {
        let (mut server, device) = enrolled_server();
        let stranger = key(9);
        assert!(matches!(
            server.handle_auth(&request(&stranger, [1u8; 16], 5_000), 5_000),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::UnknownDevice
        ));

        let mut bad = request(&device, [3u8; 16], 5_000);
        bad.signature[0] ^= 1;
        assert!(matches!(
            server.handle_auth(&bad, 5_000),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::BadSignature
        ));
    }

    #[test]
    fn rejects_expired_timestamp_and_unsupported_version() {
        let (mut server, device) = enrolled_server();
        assert!(matches!(
            server.handle_auth(&request(&device, [1u8; 16], 0), 60_001),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::Expired
        ));

        let mut old = request(&device, [2u8; 16], 5_000);
        old.version = 2;
        assert!(matches!(
            server.handle_auth(&old, 5_000),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::UnsupportedVersion
        ));
    }

    #[test]
    fn rejects_bad_or_expired_enrollment_and_revocation() {
        let mut server = AuthServer::new(&key(1), 60_000);
        let device = key(7);
        let wrong_server_grant = EnrollmentGrant::issue(&key(2), verifying_key_bytes(&device), 10_000, [1u8; 16]);
        assert_eq!(server.enroll(&wrong_server_grant, 1_000), Err(ProtocolError::AuthFailed));

        let expired = EnrollmentGrant::issue(&key(1), verifying_key_bytes(&device), 1_000, [1u8; 16]);
        assert_eq!(server.enroll(&expired, 1_000), Err(ProtocolError::Expired));

        let grant = EnrollmentGrant::issue(&key(1), verifying_key_bytes(&device), 10_000, [2u8; 16]);
        assert_eq!(server.enroll(&grant, 1_000), Ok(true));
        assert!(server.is_enrolled(&verifying_key_bytes(&device)));
        assert!(server.revoke(&verifying_key_bytes(&device)));
        assert!(!server.is_enrolled(&verifying_key_bytes(&device)));
    }
}
