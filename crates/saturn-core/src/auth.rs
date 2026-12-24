//! Authentication primitives for SATURN.
//!
//! Uses Ed25519 only (no custom cryptography): devices sign an auth transcript bound to the
//! TLS 1.3 exporter value (RFC 8446 §7.5) with a per-device key; the server signs one-use
//! enrollment grants with its identity key.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::error::ProtocolError;
use crate::PROTOCOL_VERSION;

const AUTH_CONTEXT: &[u8] = b"saturn-auth-v2";
const ENROLL_CONTEXT: &[u8] = b"saturn-enroll-v1";
pub const ENROLLMENT_GRANT_LEN: usize = 1 + 32 + 8 + 16 + 64;

/// Generate a random Ed25519 signing key.
pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate(&mut rand_core::OsRng)
}

pub fn verifying_key_bytes(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

pub fn verifying_key_from_bytes(bytes: [u8; 32]) -> Result<VerifyingKey, ProtocolError> {
    VerifyingKey::from_bytes(&bytes).map_err(|_| ProtocolError::AuthFailed)
}

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encode a 32-byte key/digest as 64 lowercase hex characters.
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    encode_hex(bytes)
}

/// Decode a 64-character hex string into 32 bytes.
pub fn decode_hex_32(input: &str) -> Result<[u8; 32], ProtocolError> {
    let s = input.trim();
    if s.len() != 64 {
        return Err(ProtocolError::InvalidField("expected 64 hex chars"));
    }
    let raw = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(raw[i * 2])?;
        let lo = hex_val(raw[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, ProtocolError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProtocolError::InvalidField("invalid hex digit")),
    }
}

/// Build the deterministic bytes each device signs for an auth request.
///
/// Includes `channel_binding` (32 bytes exported from the TLS 1.3 session) so signatures
/// cannot be relayed or replayed across different TLS sessions or servers.
pub fn auth_transcript(
    version: u8,
    device_pubkey: &[u8; 32],
    session_nonce: &[u8; 16],
    timestamp_ms: u64,
    channel_binding: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTH_CONTEXT.len() + 1 + 32 + 16 + 8 + 32);
    out.extend_from_slice(AUTH_CONTEXT);
    out.push(version);
    out.extend_from_slice(device_pubkey);
    out.extend_from_slice(session_nonce);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(channel_binding);
    out
}

/// Sign an auth transcript with the device key; returns the raw 64-byte Ed25519 signature.
pub fn sign_auth(
    device_key: &SigningKey,
    version: u8,
    session_nonce: &[u8; 16],
    timestamp_ms: u64,
    channel_binding: &[u8; 32],
) -> [u8; 64] {
    let pubkey = verifying_key_bytes(device_key);
    let transcript = auth_transcript(
        version,
        &pubkey,
        session_nonce,
        timestamp_ms,
        channel_binding,
    );
    device_key.sign(&transcript).to_bytes()
}

/// Verify the device signature in an `AuthRequest`.
pub fn verify_auth(
    device_pubkey: &[u8; 32],
    version: u8,
    session_nonce: &[u8; 16],
    timestamp_ms: u64,
    channel_binding: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolError> {
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(version));
    }
    let key = verifying_key_from_bytes(*device_pubkey)?;
    let transcript = auth_transcript(
        version,
        device_pubkey,
        session_nonce,
        timestamp_ms,
        channel_binding,
    );
    let sig = Signature::from_bytes(signature);
    key.verify(&transcript, &sig)
        .map_err(|_| ProtocolError::AuthFailed)
}

/// Server-signed, one-use enrollment grant binding a device public key to an expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentGrant {
    pub version: u8,
    pub device_pubkey: [u8; 32],
    pub expires_at_ms: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

fn enrollment_transcript(
    version: u8,
    device_pubkey: &[u8; 32],
    expires_at_ms: u64,
    nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENROLL_CONTEXT.len() + 1 + 32 + 8 + 16);
    out.extend_from_slice(ENROLL_CONTEXT);
    out.push(version);
    out.extend_from_slice(device_pubkey);
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out.extend_from_slice(nonce);
    out
}

impl EnrollmentGrant {
    /// Issue a grant signed by the server identity key.
    pub fn issue(
        server_key: &SigningKey,
        device_pubkey: [u8; 32],
        expires_at_ms: u64,
        nonce: [u8; 16],
    ) -> Self {
        let transcript =
            enrollment_transcript(PROTOCOL_VERSION, &device_pubkey, expires_at_ms, &nonce);
        Self {
            version: PROTOCOL_VERSION,
            device_pubkey,
            expires_at_ms,
            nonce,
            signature: server_key.sign(&transcript).to_bytes(),
        }
    }

    /// Encode into the fixed 121-byte wire representation.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENROLLMENT_GRANT_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.device_pubkey);
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decode from the fixed 121-byte wire representation.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < ENROLLMENT_GRANT_LEN {
            return Err(ProtocolError::Truncated);
        }
        if bytes.len() > ENROLLMENT_GRANT_LEN {
            return Err(ProtocolError::TrailingBytes(
                bytes.len() - ENROLLMENT_GRANT_LEN,
            ));
        }
        let version = bytes[0];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let mut device_pubkey = [0u8; 32];
        device_pubkey.copy_from_slice(&bytes[1..33]);
        let expires_at_ms = u64::from_be_bytes(bytes[33..41].try_into().unwrap());
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[41..57]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[57..121]);
        Ok(Self {
            version,
            device_pubkey,
            expires_at_ms,
            nonce,
            signature,
        })
    }

    /// Verify signature, protocol version and expiry against the server identity key.
    pub fn verify(&self, server_pubkey: &[u8; 32], now_ms: u64) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if self.expires_at_ms <= now_ms {
            return Err(ProtocolError::Expired);
        }
        let key = verifying_key_from_bytes(*server_pubkey)?;
        let transcript = enrollment_transcript(
            self.version,
            &self.device_pubkey,
            self.expires_at_ms,
            &self.nonce,
        );
        let sig = Signature::from_bytes(&self.signature);
        key.verify(&transcript, &sig)
            .map_err(|_| ProtocolError::AuthFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn hex_roundtrip() {
        let orig = [0x01u8; 32];
        let hex = encode_hex_32(&orig);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_hex_32(&hex).unwrap(), orig);
        assert_eq!(decode_hex_32(&hex.to_uppercase()).unwrap(), orig);
        assert!(decode_hex_32("abcd").is_err());
        assert!(decode_hex_32(&"z".repeat(64)).is_err());
    }

    #[test]
    fn auth_signature_roundtrip() {
        let device = key(7);
        let nonce = [9u8; 16];
        let ts = 1_700_000_000_000u64;
        let binding = [0x42u8; 32];
        let pubkey = verifying_key_bytes(&device);
        let sig = sign_auth(&device, PROTOCOL_VERSION, &nonce, ts, &binding);
        assert_eq!(
            verify_auth(&pubkey, PROTOCOL_VERSION, &nonce, ts, &binding, &sig),
            Ok(())
        );
    }

    #[test]
    fn auth_rejects_tampering_wrong_key_and_wrong_channel_binding() {
        let device = key(7);
        let nonce = [9u8; 16];
        let ts = 1_700_000_000_000u64;
        let binding = [0x42u8; 32];
        let other_binding = [0x43u8; 32];
        let pubkey = verifying_key_bytes(&device);
        let sig = sign_auth(&device, PROTOCOL_VERSION, &nonce, ts, &binding);

        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert_eq!(
            verify_auth(&pubkey, PROTOCOL_VERSION, &nonce, ts, &binding, &bad_sig),
            Err(ProtocolError::AuthFailed)
        );
        assert_eq!(
            verify_auth(&pubkey, PROTOCOL_VERSION, &nonce, ts + 1, &binding, &sig),
            Err(ProtocolError::AuthFailed)
        );
        assert_eq!(
            verify_auth(&pubkey, PROTOCOL_VERSION, &nonce, ts, &other_binding, &sig),
            Err(ProtocolError::AuthFailed)
        );
        assert_eq!(
            verify_auth(
                &verifying_key_bytes(&key(8)),
                PROTOCOL_VERSION,
                &nonce,
                ts,
                &binding,
                &sig
            ),
            Err(ProtocolError::AuthFailed)
        );
        assert_eq!(
            verify_auth(&pubkey, 2, &nonce, ts, &binding, &sig),
            Err(ProtocolError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn enrollment_grant_roundtrip_wire_and_expiry() {
        let server = key(1);
        let device_pubkey = verifying_key_bytes(&key(7));
        let grant = EnrollmentGrant::issue(&server, device_pubkey, 2_000, [5u8; 16]);
        let wire = grant.encode();
        assert_eq!(wire.len(), ENROLLMENT_GRANT_LEN);
        assert_eq!(EnrollmentGrant::decode(&wire).unwrap(), grant);
        assert_eq!(
            EnrollmentGrant::decode(&wire[..10]),
            Err(ProtocolError::Truncated)
        );
        let mut extra = wire.clone();
        extra.push(0);
        assert_eq!(
            EnrollmentGrant::decode(&extra),
            Err(ProtocolError::TrailingBytes(1))
        );

        let server_pub = verifying_key_bytes(&server);
        assert_eq!(grant.verify(&server_pub, 1_999), Ok(()));
        assert_eq!(
            grant.verify(&server_pub, 2_000),
            Err(ProtocolError::Expired)
        );

        let mut tampered = grant.clone();
        tampered.device_pubkey[0] ^= 1;
        assert_eq!(
            tampered.verify(&server_pub, 1_000),
            Err(ProtocolError::AuthFailed)
        );
        assert_eq!(
            grant.verify(&verifying_key_bytes(&key(2)), 1_000),
            Err(ProtocolError::AuthFailed)
        );
    }

    #[test]
    fn random_key_generation_works() {
        let key = generate_signing_key();
        let binding = [0xAA; 32];
        let sig = sign_auth(&key, PROTOCOL_VERSION, &[1; 16], 42, &binding);
        assert_eq!(
            verify_auth(
                &verifying_key_bytes(&key),
                PROTOCOL_VERSION,
                &[1; 16],
                42,
                &binding,
                &sig
            ),
            Ok(())
        );
    }
}
