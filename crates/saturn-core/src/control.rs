//! Control-stream messages (`AuthRequest`, `AuthOk`, `AuthReject`, `EnrollRequest`, `Pad`,
//! `StatsReport`, `Ping`, `Pong`).
//!
//! Wire layout: `kind:u8 | length:u32 (BE) | payload[length]`.
//! Strings are length-prefixed UTF-8 (`u16` length). Fixed-size keys are raw bytes.

use crate::error::ProtocolError;
use crate::PROTOCOL_VERSION;

pub const MAX_CONTROL_FRAME: usize = 64 * 1024;
pub const MAX_PAD_LEN: usize = 1024;
pub const AUTH_REQUEST_LEN: usize = 1 + 32 + 16 + 8 + 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RejectReason {
    UnknownDevice = 1,
    BadSignature = 2,
    Expired = 3,
    QuotaExceeded = 4,
    UnsupportedVersion = 5,
    PolicyDenied = 6,
}

impl RejectReason {
    pub fn from_u8(v: u8) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::UnknownDevice),
            2 => Ok(Self::BadSignature),
            3 => Ok(Self::Expired),
            4 => Ok(Self::QuotaExceeded),
            5 => Ok(Self::UnsupportedVersion),
            6 => Ok(Self::PolicyDenied),
            _ => Err(ProtocolError::MalformedControl("reject reason")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    pub version: u8,
    pub device_pubkey: [u8; 32],
    pub session_nonce: [u8; 16],
    pub timestamp_ms: u64,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOk {
    pub session_id: u64,
    pub config_hash: [u8; 32],
    pub max_packet_size: u16,
    pub idle_timeout_secs: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthReject {
    pub reason: RejectReason,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Pad(Vec<u8>),
    AuthRequest(AuthRequest),
    AuthOk(AuthOk),
    AuthReject(AuthReject),
    EnrollRequest {
        grant: Vec<u8>,
        auth: AuthRequest,
    },
    StatsReport {
        bytes_up: u64,
        bytes_down: u64,
        active_streams: u32,
    },
}

impl ControlMessage {
    const KIND_PING: u8 = 0x01;
    const KIND_PONG: u8 = 0x02;
    const KIND_PAD: u8 = 0x03;
    const KIND_AUTH_REQUEST: u8 = 0x10;
    const KIND_AUTH_OK: u8 = 0x11;
    const KIND_AUTH_REJECT: u8 = 0x12;
    const KIND_ENROLL_REQUEST: u8 = 0x13;
    const KIND_STATS_REPORT: u8 = 0x20;

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<usize, ProtocolError> {
        let start = out.len();
        match self {
            Self::Ping { nonce } => write_frame(out, Self::KIND_PING, |w| w.u64(*nonce)),
            Self::Pong { nonce } => write_frame(out, Self::KIND_PONG, |w| w.u64(*nonce)),
            Self::Pad(bytes) => {
                if bytes.len() > MAX_PAD_LEN {
                    return Err(ProtocolError::MalformedControl("pad too large"));
                }
                write_frame(out, Self::KIND_PAD, |w| w.bytes(bytes))
            }
            Self::AuthRequest(req) => write_frame(out, Self::KIND_AUTH_REQUEST, |w| {
                write_auth_request(w, req);
            }),
            Self::AuthOk(ok) => write_frame(out, Self::KIND_AUTH_OK, |w| {
                w.u64(ok.session_id);
                w.bytes(&ok.config_hash);
                w.u16(ok.max_packet_size);
                w.u16(ok.idle_timeout_secs);
            }),
            Self::AuthReject(reject) => {
                let detail = reject.detail.as_bytes();
                let max_detail = (MAX_CONTROL_FRAME - 3).min(u16::MAX as usize);
                if detail.len() > max_detail {
                    return Err(ProtocolError::MalformedControl("detail too long"));
                }
                write_frame(out, Self::KIND_AUTH_REJECT, |w| {
                    w.u8(reject.reason as u8);
                    w.u16(detail.len() as u16);
                    w.bytes(detail);
                })
            }
            Self::EnrollRequest { grant, auth } => {
                if grant.len() > u16::MAX as usize
                    || grant.len() + 2 + AUTH_REQUEST_LEN > MAX_CONTROL_FRAME
                {
                    return Err(ProtocolError::MalformedControl("grant too large"));
                }
                write_frame(out, Self::KIND_ENROLL_REQUEST, |w| {
                    w.u16(grant.len() as u16);
                    w.bytes(grant);
                    write_auth_request(w, auth);
                })
            }
            Self::StatsReport {
                bytes_up,
                bytes_down,
                active_streams,
            } => write_frame(out, Self::KIND_STATS_REPORT, |w| {
                w.u64(*bytes_up);
                w.u64(*bytes_down);
                w.u32(*active_streams);
            }),
        }?;
        Ok(out.len() - start)
    }

    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        if input.len() < 5 {
            return Err(ProtocolError::Truncated);
        }
        let kind = input[0];
        let len = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize;
        if len > MAX_CONTROL_FRAME {
            return Err(ProtocolError::MalformedControl("frame too large"));
        }
        if input.len() < 5 + len {
            return Err(ProtocolError::Truncated);
        }
        if input.len() > 5 + len {
            return Err(ProtocolError::TrailingBytes(input.len() - 5 - len));
        }
        let mut r = Reader::new(&input[5..]);
        let message = match kind {
            Self::KIND_PING => Self::Ping { nonce: r.u64()? },
            Self::KIND_PONG => Self::Pong { nonce: r.u64()? },
            Self::KIND_PAD => {
                if len > MAX_PAD_LEN {
                    return Err(ProtocolError::MalformedControl("pad too large"));
                }
                Self::Pad(r.bytes(len)?.to_vec())
            }
            Self::KIND_AUTH_REQUEST => Self::AuthRequest(read_auth_request(&mut r)?),
            Self::KIND_AUTH_OK => {
                let session_id = r.u64()?;
                let config_hash = r.array::<32>()?;
                let max_packet_size = r.u16()?;
                let idle_timeout_secs = r.u16()?;
                Self::AuthOk(AuthOk {
                    session_id,
                    config_hash,
                    max_packet_size,
                    idle_timeout_secs,
                })
            }
            Self::KIND_AUTH_REJECT => {
                let reason = RejectReason::from_u8(r.u8()?)?;
                let detail_len = r.u16()? as usize;
                let detail_bytes = r.bytes(detail_len)?;
                let detail = std::str::from_utf8(detail_bytes)
                    .map_err(|_| ProtocolError::MalformedControl("detail is not utf-8"))?
                    .to_owned();
                Self::AuthReject(AuthReject { reason, detail })
            }
            Self::KIND_ENROLL_REQUEST => {
                let grant_len = r.u16()? as usize;
                let grant = r.bytes(grant_len)?.to_vec();
                let auth = read_auth_request(&mut r)?;
                Self::EnrollRequest { grant, auth }
            }
            Self::KIND_STATS_REPORT => Self::StatsReport {
                bytes_up: r.u64()?,
                bytes_down: r.u64()?,
                active_streams: r.u32()?,
            },
            other => return Err(ProtocolError::UnknownMessage(other)),
        };
        if !r.is_empty() {
            return Err(ProtocolError::TrailingBytes(r.remaining()));
        }
        Ok(message)
    }
}

fn write_auth_request(w: &mut Writer<'_>, req: &AuthRequest) {
    w.u8(req.version);
    w.bytes(&req.device_pubkey);
    w.bytes(&req.session_nonce);
    w.u64(req.timestamp_ms);
    w.bytes(&req.signature);
}

fn read_auth_request(r: &mut Reader<'_>) -> Result<AuthRequest, ProtocolError> {
    let version = r.u8()?;
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(version));
    }
    let device_pubkey = r.array::<32>()?;
    let session_nonce = r.array::<16>()?;
    let timestamp_ms = r.u64()?;
    let signature = r.array::<64>()?;
    Ok(AuthRequest {
        version,
        device_pubkey,
        session_nonce,
        timestamp_ms,
        signature,
    })
}

fn write_frame<F>(out: &mut Vec<u8>, kind: u8, fill: F) -> Result<(), ProtocolError>
where
    F: FnOnce(&mut Writer<'_>),
{
    let mut payload = Vec::new();
    fill(&mut Writer { out: &mut payload });
    if payload.len() > MAX_CONTROL_FRAME || payload.len() > u32::MAX as usize {
        return Err(ProtocolError::MalformedControl("frame too large"));
    }
    out.push(kind);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(())
}

struct Writer<'a> {
    out: &'a mut Vec<u8>,
}

impl Writer<'_> {
    fn u8(&mut self, v: u8) {
        self.out.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.out.extend_from_slice(v);
    }
}

struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.input.len() - self.pos
    }
    fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self.pos.checked_add(n).ok_or(ProtocolError::Truncated)?;
        if end > self.input.len() {
            return Err(ProtocolError::Truncated);
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let bytes = self.bytes(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(bytes);
        Ok(arr)
    }
    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_be_bytes(self.array::<2>()?))
    }
    fn u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_be_bytes(self.array::<4>()?))
    }
    fn u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(msg: &ControlMessage) -> ControlMessage {
        let mut out = Vec::new();
        msg.encode(&mut out).unwrap();
        ControlMessage::decode(&out).unwrap()
    }

    #[test]
    fn ping_pong_pad_stats_roundtrip() {
        assert_eq!(
            roundtrip(&ControlMessage::Ping { nonce: 42 }),
            ControlMessage::Ping { nonce: 42 }
        );
        assert_eq!(
            roundtrip(&ControlMessage::Pong { nonce: 42 }),
            ControlMessage::Pong { nonce: 42 }
        );
        let pad = ControlMessage::Pad(vec![0xAB; 256]);
        assert_eq!(roundtrip(&pad), pad);
        let stats = ControlMessage::StatsReport {
            bytes_up: 123_456,
            bytes_down: 789_012,
            active_streams: 17,
        };
        assert_eq!(roundtrip(&stats), stats);
    }

    #[test]
    fn auth_and_enroll_roundtrip() {
        let auth = AuthRequest {
            version: PROTOCOL_VERSION,
            device_pubkey: [7u8; 32],
            session_nonce: [9u8; 16],
            timestamp_ms: 1_700_000_000_000,
            signature: [3u8; 64],
        };
        assert_eq!(
            roundtrip(&ControlMessage::AuthRequest(auth.clone())),
            ControlMessage::AuthRequest(auth.clone())
        );

        let enroll = ControlMessage::EnrollRequest {
            grant: vec![0x55; 121],
            auth,
        };
        assert_eq!(roundtrip(&enroll), enroll);
    }

    #[test]
    fn auth_ok_roundtrip() {
        let msg = ControlMessage::AuthOk(AuthOk {
            session_id: 0xDEAD_BEEF,
            config_hash: [0xAB; 32],
            max_packet_size: 1350,
            idle_timeout_secs: 30,
        });
        assert_eq!(roundtrip(&msg), msg);
    }

    #[test]
    fn auth_reject_roundtrip() {
        let msg = ControlMessage::AuthReject(AuthReject {
            reason: RejectReason::UnknownDevice,
            detail: "device not enrolled".into(),
        });
        assert_eq!(roundtrip(&msg), msg);
    }

    #[test]
    fn rejects_malformed_and_oversized_frames() {
        assert_eq!(
            ControlMessage::decode(&[1, 0, 0]),
            Err(ProtocolError::Truncated)
        );
        assert_eq!(
            ControlMessage::Pad(vec![0; MAX_PAD_LEN + 1]).encode(&mut Vec::new()),
            Err(ProtocolError::MalformedControl("pad too large"))
        );

        let mut big_pad = vec![ControlMessage::KIND_PAD];
        big_pad.extend_from_slice(&((MAX_PAD_LEN + 1) as u32).to_be_bytes());
        big_pad.resize(5 + MAX_PAD_LEN + 1, 0);
        assert_eq!(
            ControlMessage::decode(&big_pad),
            Err(ProtocolError::MalformedControl("pad too large"))
        );

        let mut unknown = vec![0x7F, 0, 0, 0, 0];
        assert_eq!(
            ControlMessage::decode(&unknown),
            Err(ProtocolError::UnknownMessage(0x7F))
        );

        unknown.clear();
        unknown.extend_from_slice(&[ControlMessage::KIND_AUTH_REQUEST, 0, 0, 0, 8, 1]);
        unknown.push(0);
        assert_eq!(
            ControlMessage::decode(&unknown),
            Err(ProtocolError::Truncated)
        );

        let mut ping = vec![ControlMessage::KIND_PING, 0, 0, 0, 8];
        ping.extend_from_slice(&1u64.to_be_bytes());
        ping.push(0);
        assert_eq!(
            ControlMessage::decode(&ping),
            Err(ProtocolError::TrailingBytes(1))
        );

        let bad_reject = vec![ControlMessage::KIND_AUTH_REJECT, 0, 0, 0, 3, 0xEE, 0, 0];
        assert_eq!(
            ControlMessage::decode(&bad_reject),
            Err(ProtocolError::MalformedControl("reject reason"))
        );
        let mut wrong_version = vec![ControlMessage::KIND_AUTH_REQUEST, 0, 0, 0, 121, 2];
        wrong_version.resize(5 + 121, 0);
        assert_eq!(
            ControlMessage::decode(&wrong_version),
            Err(ProtocolError::UnsupportedVersion(2))
        );
    }
}
