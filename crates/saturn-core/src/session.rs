//! Server-side authentication state for SATURN with replay protection, one-use grants,
//! per-device policies (enabled, max sessions, byte quotas, expiry), and live accounting.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use ed25519_dalek::SigningKey;

use crate::auth::{encode_hex_32, verify_auth, verifying_key_bytes, EnrollmentGrant};
use crate::control::{AuthOk, AuthReject, AuthRequest, RejectReason};
use crate::error::ProtocolError;
use crate::PROTOCOL_VERSION;

pub const DEFAULT_MAX_PACKET_SIZE: u16 = 1350;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u16 = 60;
const MAX_REPLAY_ENTRIES: usize = 65_536;

/// Policy governing an enrolled device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePolicy {
    pub name: String,
    pub enabled: bool,
    /// Maximum concurrent sessions (`0` = unlimited).
    pub max_sessions: u32,
    /// Total byte quota (`bytes_in + bytes_out`). `None` = unlimited.
    pub quota_bytes: Option<u64>,
    /// Unix timestamp in milliseconds after which the device cannot connect.
    pub expires_at_ms: Option<u64>,
}

impl Default for DevicePolicy {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            max_sessions: 0,
            quota_bytes: None,
            expires_at_ms: None,
        }
    }
}

/// Live accounting state for a single enrolled device.
pub struct DeviceAccount {
    pub pubkey: [u8; 32],
    policy: RwLock<DevicePolicy>,
    enabled: AtomicBool,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub active_sessions: AtomicU32,
    pub last_seen_ms: AtomicU64,
    last_ip: RwLock<Option<String>>,
}

impl DeviceAccount {
    pub fn new(pubkey: [u8; 32], policy: DevicePolicy) -> Self {
        let enabled = policy.enabled;
        Self {
            pubkey,
            policy: RwLock::new(policy),
            enabled: AtomicBool::new(enabled),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            active_sessions: AtomicU32::new(0),
            last_seen_ms: AtomicU64::new(0),
            last_ip: RwLock::new(None),
        }
    }

    pub fn update_policy(&self, policy: DevicePolicy) {
        self.enabled.store(policy.enabled, Ordering::Relaxed);
        *self.policy.write().unwrap() = policy;
    }

    pub fn policy(&self) -> DevicePolicy {
        self.policy.read().unwrap().clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn add_bytes_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_bytes_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }

    pub fn total_bytes(&self) -> u64 {
        self.bytes_in
            .load(Ordering::Relaxed)
            .saturating_add(self.bytes_out.load(Ordering::Relaxed))
    }

    pub fn quota_exceeded(&self) -> bool {
        match self.policy.read().unwrap().quota_bytes {
            Some(limit) if limit > 0 => self.total_bytes() >= limit,
            _ => false,
        }
    }

    pub fn record_ip(&self, ip: String, now_ms: u64) {
        self.last_seen_ms.store(now_ms, Ordering::Relaxed);
        *self.last_ip.write().unwrap() = Some(ip);
    }

    pub fn session_started(&self) {
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_ended(&self) {
        let _ = self
            .active_sessions
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn snapshot(&self) -> DeviceSnapshot {
        let policy = self.policy.read().unwrap();
        let pub_hex = encode_hex_32(&self.pubkey);
        let name = if policy.name.is_empty() {
            pub_hex[..12].to_owned()
        } else {
            policy.name.clone()
        };
        DeviceSnapshot {
            name,
            device_pub: pub_hex,
            enabled: policy.enabled,
            sessions: self.active_sessions.load(Ordering::Relaxed),
            inbound: self.bytes_in.load(Ordering::Relaxed),
            outbound: self.bytes_out.load(Ordering::Relaxed),
            last_seen_ms: self.last_seen_ms.load(Ordering::Relaxed),
            ip: self.last_ip.read().unwrap().clone(),
            quota_bytes: policy.quota_bytes,
            expires_at_ms: policy.expires_at_ms,
        }
    }
}

/// Read-only snapshot of device state exposed by the server metrics API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSnapshot {
    pub name: String,
    pub device_pub: String,
    pub enabled: bool,
    pub sessions: u32,
    pub inbound: u64,
    pub outbound: u64,
    pub last_seen_ms: u64,
    pub ip: Option<String>,
    pub quota_bytes: Option<u64>,
    pub expires_at_ms: Option<u64>,
}

/// Result of processing an `AuthRequest` (legacy simple enum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted { reply: AuthOk },
    Rejected { reply: AuthReject },
}

/// Detailed authentication outcome separating known-device policy rejections from
/// unauthenticated/stealth probes (which must NOT reveal Saturn presence in stealth mode).
pub enum DetailedAuthOutcome {
    Accepted {
        reply: AuthOk,
        account: Arc<DeviceAccount>,
    },
    /// Valid signature from an enrolled device, rejected due to policy (disabled/expired/quota).
    RejectKnownDevice(AuthReject),
    /// Unknown device, bad signature, replay, timestamp skew, or bad version.
    StealthReject(AuthReject),
}

/// Tracks enrolled device keys, policies, accounting, and replay caches.
pub struct AuthServer {
    server_pubkey: [u8; 32],
    devices: HashMap<[u8; 32], Arc<DeviceAccount>>,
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
            devices: HashMap::new(),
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

    /// Enroll a device directly with default policy.
    pub fn enroll_direct(&mut self, device_pubkey: [u8; 32]) -> Result<bool, ProtocolError> {
        self.enroll_with_policy(device_pubkey, DevicePolicy::default())
    }

    /// Enroll or update a device with an explicit policy, preserving existing byte counters.
    pub fn enroll_with_policy(
        &mut self,
        device_pubkey: [u8; 32],
        policy: DevicePolicy,
    ) -> Result<bool, ProtocolError> {
        crate::auth::verifying_key_from_bytes(device_pubkey)?;
        if let Some(existing) = self.devices.get(&device_pubkey) {
            existing.update_policy(policy);
            return Ok(false);
        }
        self.devices.insert(
            device_pubkey,
            Arc::new(DeviceAccount::new(device_pubkey, policy)),
        );
        Ok(true)
    }

    /// Replace the enrolled device set during live reload while preserving counters and replay state.
    pub fn sync_devices(
        &mut self,
        entries: Vec<([u8; 32], DevicePolicy)>,
    ) -> Result<(), ProtocolError> {
        let mut next = HashMap::with_capacity(entries.len());
        for (pubkey, policy) in entries {
            crate::auth::verifying_key_from_bytes(pubkey)?;
            if let Some(existing) = self.devices.remove(&pubkey) {
                existing.update_policy(policy);
                next.insert(pubkey, existing);
            } else {
                next.insert(pubkey, Arc::new(DeviceAccount::new(pubkey, policy)));
            }
        }
        self.devices = next;
        Ok(())
    }

    /// Enroll a device by verifying a server-signed, one-use grant.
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
        self.enroll_direct(grant.device_pubkey)
    }

    pub fn revoke(&mut self, device_pubkey: &[u8; 32]) -> bool {
        self.devices.remove(device_pubkey).is_some()
    }

    pub fn is_enrolled(&self, device_pubkey: &[u8; 32]) -> bool {
        self.devices.contains_key(device_pubkey)
    }

    pub fn account(&self, device_pubkey: &[u8; 32]) -> Option<Arc<DeviceAccount>> {
        self.devices.get(device_pubkey).cloned()
    }

    pub fn session_count(&self) -> u64 {
        self.session_count
    }

    pub fn snapshots(&self) -> Vec<DeviceSnapshot> {
        let mut list: Vec<DeviceSnapshot> = self.devices.values().map(|a| a.snapshot()).collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    /// Authenticate with a one-use server-signed `EnrollmentGrant` over the TLS channel.
    pub fn authenticate_with_grant(
        &mut self,
        grant_bytes: &[u8],
        req: &AuthRequest,
        channel_binding: &[u8; 32],
        now_ms: u64,
    ) -> DetailedAuthOutcome {
        let grant = match EnrollmentGrant::decode(grant_bytes) {
            Ok(g) => g,
            Err(_) => {
                return DetailedAuthOutcome::StealthReject(AuthReject {
                    reason: RejectReason::BadSignature,
                    detail: "invalid enrollment grant".into(),
                });
            }
        };
        if grant.device_pubkey != req.device_pubkey {
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::BadSignature,
                detail: "grant key mismatch".into(),
            });
        }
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
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::BadSignature,
                detail: "invalid device signature".into(),
            });
        }
        if self.enroll(&grant, now_ms).is_err() {
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::Expired,
                detail: "enrollment grant rejected".into(),
            });
        }
        self.authenticate_detailed(req, channel_binding, now_ms)
    }

    /// Full authentication with policy enforcement and stealth rejection classification.
    pub fn authenticate_detailed(
        &mut self,
        req: &AuthRequest,
        channel_binding: &[u8; 32],
        now_ms: u64,
    ) -> DetailedAuthOutcome {
        if req.version != PROTOCOL_VERSION {
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::UnsupportedVersion,
                detail: format!("protocol version {}", req.version),
            });
        }
        let skew = now_ms.abs_diff(req.timestamp_ms);
        if skew > self.max_skew_ms {
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::Expired,
                detail: "auth timestamp outside allowed window".into(),
            });
        }
        let Some(account) = self.devices.get(&req.device_pubkey).cloned() else {
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::UnknownDevice,
                detail: "device is not enrolled".into(),
            });
        };

        // Verify signature before mutating the replay cache or revealing policy status.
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
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::BadSignature,
                detail: "invalid device signature".into(),
            });
        }

        self.seen_nonces.retain(|_, exp| *exp >= now_ms);
        let replay_key = (req.device_pubkey, req.session_nonce);
        if self.seen_nonces.contains_key(&replay_key) {
            return DetailedAuthOutcome::StealthReject(AuthReject {
                reason: RejectReason::PolicyDenied,
                detail: "replayed auth nonce".into(),
            });
        }

        // Enforce device policy only after valid Ed25519 signature verification.
        let policy = account.policy();
        if !policy.enabled {
            return DetailedAuthOutcome::RejectKnownDevice(AuthReject {
                reason: RejectReason::PolicyDenied,
                detail: "device disabled".into(),
            });
        }
        if let Some(exp) = policy.expires_at_ms {
            if exp > 0 && now_ms >= exp {
                return DetailedAuthOutcome::RejectKnownDevice(AuthReject {
                    reason: RejectReason::Expired,
                    detail: "device expired".into(),
                });
            }
        }
        if let Some(limit) = policy.quota_bytes {
            if limit > 0 && account.total_bytes() >= limit {
                return DetailedAuthOutcome::RejectKnownDevice(AuthReject {
                    reason: RejectReason::QuotaExceeded,
                    detail: "traffic quota exceeded".into(),
                });
            }
        }
        if policy.max_sessions > 0
            && account.active_sessions.load(Ordering::Relaxed) >= policy.max_sessions
        {
            return DetailedAuthOutcome::RejectKnownDevice(AuthReject {
                reason: RejectReason::QuotaExceeded,
                detail: "maximum concurrent sessions reached".into(),
            });
        }

        if self.seen_nonces.len() >= MAX_REPLAY_ENTRIES {
            return DetailedAuthOutcome::RejectKnownDevice(AuthReject {
                reason: RejectReason::PolicyDenied,
                detail: "auth replay cache full, retry later".into(),
            });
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
        account.last_seen_ms.store(now_ms, Ordering::Relaxed);

        DetailedAuthOutcome::Accepted {
            reply: AuthOk {
                session_id,
                config_hash: self.config_hash,
                max_packet_size: self.max_packet_size,
                idle_timeout_secs: self.idle_timeout_secs,
            },
            account,
        }
    }

    /// Process an authentication request bound to `channel_binding` at `now_ms`.
    pub fn handle_auth(
        &mut self,
        req: &AuthRequest,
        channel_binding: &[u8; 32],
        now_ms: u64,
    ) -> AuthOutcome {
        match self.authenticate_detailed(req, channel_binding, now_ms) {
            DetailedAuthOutcome::Accepted { reply, .. } => AuthOutcome::Accepted { reply },
            DetailedAuthOutcome::RejectKnownDevice(reply)
            | DetailedAuthOutcome::StealthReject(reply) => AuthOutcome::Rejected { reply },
        }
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
            server.authenticate_detailed(
                &request(&stranger, [1u8; 16], 5_000, &TEST_BINDING),
                &TEST_BINDING,
                5_000
            ),
            DetailedAuthOutcome::StealthReject(reply) if reply.reason == RejectReason::UnknownDevice
        ));

        let mut bad = request(&device, [3u8; 16], 5_000, &TEST_BINDING);
        bad.signature[0] ^= 1;
        assert!(matches!(
            server.authenticate_detailed(&bad, &TEST_BINDING, 5_000),
            DetailedAuthOutcome::StealthReject(reply) if reply.reason == RejectReason::BadSignature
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
    fn enforces_policy_quota_expiry_and_preserves_counters_on_sync() {
        let server_key = key(1);
        let device = key(7);
        let pubkey = verifying_key_bytes(&device);
        let mut server = AuthServer::new(&server_key, 60_000);
        server
            .enroll_with_policy(
                pubkey,
                DevicePolicy {
                    name: "alice".into(),
                    enabled: true,
                    max_sessions: 1,
                    quota_bytes: Some(1000),
                    expires_at_ms: Some(10_000),
                },
            )
            .unwrap();

        let DetailedAuthOutcome::Accepted { account, .. } = server.authenticate_detailed(
            &request(&device, [1; 16], 5_000, &TEST_BINDING),
            &TEST_BINDING,
            5_000,
        ) else {
            panic!("expected accept")
        };
        account.session_started();
        account.add_bytes_in(600);
        account.add_bytes_out(200);

        // Max sessions enforced.
        assert!(matches!(
            server.authenticate_detailed(
                &request(&device, [2; 16], 5_000, &TEST_BINDING),
                &TEST_BINDING,
                5_000
            ),
            DetailedAuthOutcome::RejectKnownDevice(r) if r.reason == RejectReason::QuotaExceeded
        ));
        account.session_ended();

        // Sync preserves counters.
        server
            .sync_devices(vec![(
                pubkey,
                DevicePolicy {
                    name: "alice-updated".into(),
                    enabled: true,
                    max_sessions: 2,
                    quota_bytes: Some(1000),
                    expires_at_ms: Some(10_000),
                },
            )])
            .unwrap();
        let snap = &server.snapshots()[0];
        assert_eq!(snap.name, "alice-updated");
        assert_eq!(snap.inbound, 600);
        assert_eq!(snap.outbound, 200);

        // Exceed quota.
        account.add_bytes_in(250);
        assert!(matches!(
            server.authenticate_detailed(
                &request(&device, [3; 16], 5_000, &TEST_BINDING),
                &TEST_BINDING,
                5_000
            ),
            DetailedAuthOutcome::RejectKnownDevice(r) if r.reason == RejectReason::QuotaExceeded
        ));

        // Expired.
        server
            .enroll_with_policy(
                pubkey,
                DevicePolicy {
                    name: "alice".into(),
                    enabled: true,
                    max_sessions: 0,
                    quota_bytes: None,
                    expires_at_ms: Some(4_000),
                },
            )
            .unwrap();
        assert!(matches!(
            server.authenticate_detailed(
                &request(&device, [4; 16], 5_000, &TEST_BINDING),
                &TEST_BINDING,
                5_000
            ),
            DetailedAuthOutcome::RejectKnownDevice(r) if r.reason == RejectReason::Expired
        ));

        // Disabled.
        server
            .enroll_with_policy(
                pubkey,
                DevicePolicy {
                    enabled: false,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(matches!(
            server.authenticate_detailed(
                &request(&device, [5; 16], 5_000, &TEST_BINDING),
                &TEST_BINDING,
                5_000
            ),
            DetailedAuthOutcome::RejectKnownDevice(r) if r.reason == RejectReason::PolicyDenied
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

        // One-use self-enrollment via authenticate_with_grant.
        let device2 = key(8);
        let grant2 =
            EnrollmentGrant::issue(&key(1), verifying_key_bytes(&device2), 10_000, [3u8; 16]);
        let req2 = request(&device2, [9u8; 16], 5_000, &TEST_BINDING);
        assert!(matches!(
            server.authenticate_with_grant(&grant2.encode(), &req2, &TEST_BINDING, 5_000),
            DetailedAuthOutcome::Accepted { .. }
        ));
    }
}
