//! Server-side authentication state for SARPROTO with replay protection and one-use grants.
//!
//! Tracks enrolled device keys, rejects replayed `(device_pubkey, session_nonce)` pairs within
//! the configured clock-skew window, prevents re-use of consumed enrollment grants (even after
//! device revocation), and verifies TLS 1.3 channel-bound Ed25519 signatures.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::SigningKey;

use crate::auth::{verify_auth, verifying_key_bytes, EnrollmentGrant};
use crate::control::{AuthOk, AuthReject, AuthRequest, RejectReason};
use crate::error::ProtocolError;
use crate::PROTOCOL_VERSION;

pub const DEFAULT_MAX_PACKET_SIZE: u16 = 1350;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u16 = 60;
const MAX_REPLAY_ENTRIES: usize = 65_536;

/// Result of processing an `AuthRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted { reply: AuthOk },
    Rejected { reply: AuthReject },
}

/// Tracks enrolled device keys, replay caches, and issues sessions after authentication.
pub struct AuthServer {
    server_pubkey: [u8; 32],
    devices: HashSet<[u8; 32]>,
    used_grants: HashMap<[u8; 16], u64>,
    seen_nonces: HashMap<([u8; 32], [u8; 16]), u64>,
    max_skew_ms: u64,
    next_session_id: u64,
    session_count: u64,
    max_packet_size: u16,
    idle_timeout_secs: u16,
    config_hash: [u8; 32],
}

impl AuthServer {
    pub fn new(server_key: &SigningKey, max_skew_ms: u64) -> Self {
        Self {
            server_pubkey: verifying_key_bytes(server_key),
            devices: HashSet::new(),
            used_grants: HashMap::new(),
            seen_nonces: HashMap::new(),
            max_skew_ms,
            next_session_id: 1,
            session_count: 0,
            max_packet_size: DEFAULT_MAX_PACKET_SIZE,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            config_hash: [0u8; 32],
        }
    }

    pub fn with_limits(mut self, max_packet_size: u16, idle_timeout_secs: u16) -> Self {
        self.max_packet_size = max_packet_size;
        self.idle_timeout_secs = idle_timeout_secs;
        self
    }

    pub fn with_config_hash(mut self, config_hash: [u8; 32]) -> Self {
        self.config_hash = config_hash;
        self
    }

    pub fn server_pubkey(&self) -> [u8; 32] {
        self.server_pubkey
    }

    /// Enroll a device directly (e.g., from trusted local configuration).
    pub fn enroll_direct(&mut self, device_pubkey: [u8; 32]) -> Result<bool, ProtocolError> {
        crate::auth::verifying_key_from_bytes(device_pubkey)?;
        Ok(self.devices.insert(device_pubkey))
    }

    /// Enroll a device by verifying a server-signed, one-use grant.
    ///
    /// Rejects expired grants, invalid signatures, and grants whose nonce was already consumed.
    pub fn enroll(&mut self, grant: &EnrollmentGrant, now_ms: u64) -> Result<bool, ProtocolError> {
        self.used_grants.retain(|_, exp| *exp > now_ms);
        grant.verify(&self.server_pubkey, now_ms)?;
        if self.used_grants.contains_key(&grant.nonce) {
            return Err(ProtocolError::AuthFailed);
        }
        if self.used_grants.len() >= MAX_REPLAY_ENTRIES {
            return Err(ProtocolError::AuthFailed);
        }
        self.used_grants.insert(grant.nonce, grant.expires_at_ms);
        Ok(self.devices.insert(grant.device_pubkey))
    }

    pub fn revoke(&mut self, device_pubkey: &[u8; 32]) -> bool {
        self.devices.remove(device_pubkey)
    }

    pub fn is_enrolled(&self, device_pubkey: &[u8; 32]) -> bool {
        self.devices.contains(device_pubkey)
    }

    pub fn session_count(&self) -> u64 {
        self.session_count
    }

    /// Process an authentication request bound to `channel_binding` at `now_ms`.
    pub fn handle_auth(
        &mut self,
        req: &AuthRequest,
        channel_binding: &[u8; 32],
        now_ms: u64,
    ) -> AuthOutcome {
        if req.version != PROTOCOL_VERSION {
            return reject(
                RejectReason::UnsupportedVersion,
                format!("protocol version {}", req.version),
            );
        }
        let skew = now_ms.abs_diff(req.timestamp_ms);
        if skew > self.max_skew_ms {
            return reject(
                RejectReason::Expired,
                "auth timestamp outside allowed window".into(),
            );
        }
        if !self.is_enrolled(&req.device_pubkey) {
            return reject(RejectReason::UnknownDevice, "device is not enrolled".into());
        }

        // Verify signature before mutating the replay cache so unauthenticated requests cannot
        // poison cache entries for a valid device's nonce.
        if verify_auth(
            &req.device_pubkey,
            req.version,
            &req.session_nonce,
            req.timestamp_ms,
            channel_binding,
            &req.signature,
        )
        .is_err()
        {
            return reject(
                RejectReason::BadSignature,
                "invalid device signature".into(),
            );
        }

        self.seen_nonces.retain(|_, exp| *exp >= now_ms);
        let replay_key = (req.device_pubkey, req.session_nonce);
        if self.seen_nonces.contains_key(&replay_key) {
            return reject(RejectReason::PolicyDenied, "replayed auth nonce".into());
        }
        if self.seen_nonces.len() >= MAX_REPLAY_ENTRIES {
            return reject(
                RejectReason::PolicyDenied,
                "auth replay cache full, retry later".into(),
            );
        }
        let expires_at = req
            .timestamp_ms
            .saturating_add(self.max_skew_ms)
            .max(now_ms.saturating_add(self.max_skew_ms));
        self.seen_nonces.insert(replay_key, expires_at);

        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1);
        if self.next_session_id == 0 {
            self.next_session_id = 1;
        }
        self.session_count = self.session_count.saturating_add(1);

        AuthOutcome::Accepted {
            reply: AuthOk {
                session_id,
                config_hash: self.config_hash,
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

    const TEST_BINDING: [u8; 32] = [0x55; 32];

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn enrolled_server() -> (AuthServer, SigningKey) {
        let server_key = key(1);
        let device_key = key(7);
        let mut server = AuthServer::new(&server_key, 60_000);
        let grant = EnrollmentGrant::issue(
            &server_key,
            verifying_key_bytes(&device_key),
            10_000,
            [4u8; 16],
        );
        assert_eq!(server.enroll(&grant, 1_000), Ok(true));
        (server, device_key)
    }

    fn request(device: &SigningKey, nonce: [u8; 16], ts: u64, binding: &[u8; 32]) -> AuthRequest {
        AuthRequest {
            version: PROTOCOL_VERSION,
            device_pubkey: verifying_key_bytes(device),
            session_nonce: nonce,
            timestamp_ms: ts,
            signature: sign_auth(device, PROTOCOL_VERSION, &nonce, ts, binding),
        }
    }

    #[test]
    fn accepts_enrolled_device_and_issues_incrementing_sessions() {
        let (mut server, device) = enrolled_server();
        let first = server.handle_auth(
            &request(&device, [1u8; 16], 5_000, &TEST_BINDING),
            &TEST_BINDING,
            5_000,
        );
        let AuthOutcome::Accepted { reply } = first else {
            panic!("expected accept")
        };
        assert_eq!(reply.session_id, 1);
        assert_eq!(reply.max_packet_size, DEFAULT_MAX_PACKET_SIZE);
        assert_eq!(reply.idle_timeout_secs, DEFAULT_IDLE_TIMEOUT_SECS);
        assert_eq!(server.session_count(), 1);

        let second = server.handle_auth(
            &request(&device, [2u8; 16], 5_001, &TEST_BINDING),
            &TEST_BINDING,
            5_001,
        );
        let AuthOutcome::Accepted { reply } = second else {
            panic!("expected accept")
        };
        assert_eq!(reply.session_id, 2);
        assert_eq!(server.session_count(), 2);
    }

    #[test]
    fn rejects_replayed_auth_nonce() {
        let (mut server, device) = enrolled_server();
        let req = request(&device, [0x11; 16], 5_000, &TEST_BINDING);
        assert!(matches!(
            server.handle_auth(&req, &TEST_BINDING, 5_000),
            AuthOutcome::Accepted { .. }
        ));
        assert!(matches!(
            server.handle_auth(&req, &TEST_BINDING, 5_001),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::PolicyDenied
        ));
    }

    #[test]
    fn rejects_unknown_device_bad_signature_and_mismatched_binding() {
        let (mut server, device) = enrolled_server();
        let stranger = key(9);
        assert!(matches!(
            server.handle_auth(
                &request(&stranger, [1u8; 16], 5_000, &TEST_BINDING),
                &TEST_BINDING,
                5_000
            ),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::UnknownDevice
        ));

        let mut bad = request(&device, [3u8; 16], 5_000, &TEST_BINDING);
        bad.signature[0] ^= 1;
        assert!(matches!(
            server.handle_auth(&bad, &TEST_BINDING, 5_000),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::BadSignature
        ));

        // Bad signature must not poison the nonce.
        let valid = request(&device, [3u8; 16], 5_000, &TEST_BINDING);
        assert!(matches!(
            server.handle_auth(&valid, &TEST_BINDING, 5_000),
            AuthOutcome::Accepted { .. }
        ));

        let other_binding = [0x99; 32];
        assert!(matches!(
            server.handle_auth(
                &request(&device, [4u8; 16], 5_000, &TEST_BINDING),
                &other_binding,
                5_000
            ),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::BadSignature
        ));
    }

    #[test]
    fn rejects_expired_past_future_timestamp_and_unsupported_version() {
        let (mut server, device) = enrolled_server();
        assert!(matches!(
            server.handle_auth(
                &request(&device, [1u8; 16], 0, &TEST_BINDING),
                &TEST_BINDING,
                60_001
            ),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::Expired
        ));
        assert!(matches!(
            server.handle_auth(
                &request(&device, [1u8; 16], 120_001, &TEST_BINDING),
                &TEST_BINDING,
                60_000
            ),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::Expired
        ));

        let mut old = request(&device, [2u8; 16], 5_000, &TEST_BINDING);
        old.version = 2;
        assert!(matches!(
            server.handle_auth(&old, &TEST_BINDING, 5_000),
            AuthOutcome::Rejected { reply } if reply.reason == RejectReason::UnsupportedVersion
        ));
    }

    #[test]
    fn rejects_bad_expired_and_replayed_enrollment_grants() {
        let mut server = AuthServer::new(&key(1), 60_000);
        let device = key(7);
        let wrong_server_grant =
            EnrollmentGrant::issue(&key(2), verifying_key_bytes(&device), 10_000, [1u8; 16]);
        assert_eq!(
            server.enroll(&wrong_server_grant, 1_000),
            Err(ProtocolError::AuthFailed)
        );

        let expired =
            EnrollmentGrant::issue(&key(1), verifying_key_bytes(&device), 1_000, [1u8; 16]);
        assert_eq!(server.enroll(&expired, 1_000), Err(ProtocolError::Expired));

        let grant =
            EnrollmentGrant::issue(&key(1), verifying_key_bytes(&device), 10_000, [2u8; 16]);
        assert_eq!(server.enroll(&grant, 1_000), Ok(true));
        assert!(server.is_enrolled(&verifying_key_bytes(&device)));
        assert!(server.revoke(&verifying_key_bytes(&device)));
        assert!(!server.is_enrolled(&verifying_key_bytes(&device)));
        // Replaying the same grant after revocation must fail.
        assert_eq!(server.enroll(&grant, 1_500), Err(ProtocolError::AuthFailed));
    }
}
