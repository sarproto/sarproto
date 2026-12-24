//! Data-plane datagram framing (one IPv4/IPv6 packet per QUIC datagram).
//!
//! Wire layout (8-byte header, network byte order):
//! `version:u8 | flags:u8 | reserved:u16 | length:u16 | af:u8 | hop:u8 | payload[length]`

use crate::error::ProtocolError;
use crate::PROTOCOL_VERSION;

/// Maximum IP packet size carried in one datagram (conservative default from SPEC).
pub const MAX_DATAGRAM_SIZE: usize = 1350;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AddressFamily {
    Keepalive = 0,
    Ipv4 = 4,
    Ipv6 = 6,
}

impl AddressFamily {
    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0 => Ok(Self::Keepalive),
            4 => Ok(Self::Ipv4),
            6 => Ok(Self::Ipv6),
            _ => Err(ProtocolError::InvalidField("address family")),
        }
    }
}

/// Bit flags carried in the datagram header. Unknown bits are reserved and ignored on decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DatagramFlags(pub u8);

impl DatagramFlags {
    pub const DONT_FRAGMENT: u8 = 0x01;
    pub const ECN_CAPABLE: u8 = 0x02;

    pub const fn empty() -> Self {
        Self(0)
    }
    pub const fn contains(self, flag: u8) -> bool {
        self.0 & flag == flag
    }
    pub const fn with(self, flag: u8) -> Self {
        Self(self.0 | flag)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramHeader {
    pub version: u8,
    pub flags: DatagramFlags,
    pub family: AddressFamily,
    pub hop: u8,
}

impl Default for DatagramHeader {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            flags: DatagramFlags::default(),
            family: AddressFamily::Keepalive,
            hop: 0,
        }
    }
}

/// A decoded datagram. `payload` borrows from the input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub header: DatagramHeader,
    pub payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    pub fn decode(input: &'a [u8]) -> Result<Self, ProtocolError> {
        if input.len() < 8 {
            return Err(ProtocolError::Truncated);
        }
        let version = input[0];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let flags = DatagramFlags(input[1]);
        // bytes 2..4 reserved, ignored for forward compatibility
        let length = u16::from_be_bytes([input[4], input[5]]) as usize;
        let family = AddressFamily::from_u8(input[6])?;
        let hop = input[7];

        let payload = &input[8..];
        if payload.len() < length {
            return Err(ProtocolError::Truncated);
        }
        if payload.len() > length {
            return Err(ProtocolError::TrailingBytes(payload.len() - length));
        }
        let payload = &payload[..length];
        if family == AddressFamily::Keepalive && length != 0 {
            return Err(ProtocolError::InvalidField("keepalive payload"));
        }
        if matches!(family, AddressFamily::Ipv4 | AddressFamily::Ipv6) && length == 0 {
            return Err(ProtocolError::InvalidField("empty ip payload"));
        }
        if length > MAX_DATAGRAM_SIZE {
            return Err(ProtocolError::InvalidField("payload too large"));
        }
        Ok(Self {
            header: DatagramHeader {
                version,
                flags,
                family,
                hop,
            },
            payload,
        })
    }

    /// Encode into `out`, returning the number of bytes written.
    pub fn encode(
        header: &DatagramHeader,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<usize, ProtocolError> {
        if header.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(header.version));
        }
        if payload.len() > MAX_DATAGRAM_SIZE || payload.len() > u16::MAX as usize {
            return Err(ProtocolError::InvalidField("payload too large"));
        }
        if header.family == AddressFamily::Keepalive && !payload.is_empty() {
            return Err(ProtocolError::InvalidField("keepalive payload"));
        }
        if matches!(header.family, AddressFamily::Ipv4 | AddressFamily::Ipv6) && payload.is_empty()
        {
            return Err(ProtocolError::InvalidField("empty ip payload"));
        }
        let start = out.len();
        out.reserve(8 + payload.len());
        out.push(header.version);
        out.push(header.flags.0);
        out.extend_from_slice(&[0, 0]); // reserved
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.push(header.family as u8);
        out.push(header.hop);
        out.extend_from_slice(payload);
        Ok(out.len() - start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_packet(family: AddressFamily, payload: &[u8], flags: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let header = DatagramHeader {
            version: PROTOCOL_VERSION,
            flags: DatagramFlags(flags),
            family,
            hop: 3,
        };
        Datagram::encode(&header, payload, &mut out).unwrap();
        out
    }

    #[test]
    fn ipv4_roundtrip() {
        let payload = [0x45, 0, 0, 20, 1, 2, 3, 4];
        let raw = encode_packet(AddressFamily::Ipv4, &payload, DatagramFlags::DONT_FRAGMENT);
        assert_eq!(raw.len(), 8 + payload.len());
        assert_eq!(raw[0], PROTOCOL_VERSION);
        assert_eq!(u16::from_be_bytes([raw[4], raw[5]]) as usize, payload.len());
        assert_eq!(raw[6], 4);
        assert_eq!(raw[7], 3);

        let dg = Datagram::decode(&raw).unwrap();
        assert_eq!(dg.header.family, AddressFamily::Ipv4);
        assert_eq!(dg.header.flags.0, DatagramFlags::DONT_FRAGMENT);
        assert_eq!(dg.payload, payload);
    }

    #[test]
    fn ipv6_roundtrip() {
        let payload = [0x60; 40];
        let raw = encode_packet(AddressFamily::Ipv6, &payload, 0);
        let dg = Datagram::decode(&raw).unwrap();
        assert_eq!(dg.header.family, AddressFamily::Ipv6);
        assert_eq!(dg.payload.len(), 40);
    }

    #[test]
    fn keepalive_has_empty_payload() {
        let raw = encode_packet(AddressFamily::Keepalive, &[], 0);
        assert_eq!(raw.len(), 8);
        assert!(Datagram::decode(&raw).unwrap().payload.is_empty());
    }

    #[test]
    fn rejects_bad_inputs() {
        assert_eq!(
            Datagram::decode(&[1, 2, 3]).unwrap_err(),
            ProtocolError::Truncated
        );

        let mut bad_version = encode_packet(AddressFamily::Ipv4, &[0u8; 20], 0);
        bad_version[0] = 2;
        assert_eq!(
            Datagram::decode(&bad_version).unwrap_err(),
            ProtocolError::UnsupportedVersion(2)
        );

        let mut truncated = encode_packet(AddressFamily::Ipv4, &[0u8; 20], 0);
        truncated.truncate(10);
        assert_eq!(
            Datagram::decode(&truncated).unwrap_err(),
            ProtocolError::Truncated
        );

        let mut trailing = encode_packet(AddressFamily::Ipv4, &[0u8; 20], 0);
        trailing.push(0);
        assert_eq!(
            Datagram::decode(&trailing).unwrap_err(),
            ProtocolError::TrailingBytes(1)
        );

        let mut bad_family = encode_packet(AddressFamily::Ipv4, &[0u8; 20], 0);
        bad_family[6] = 9;
        assert_eq!(
            Datagram::decode(&bad_family).unwrap_err(),
            ProtocolError::InvalidField("address family")
        );

        assert_eq!(
            Datagram::encode(
                &DatagramHeader {
                    family: AddressFamily::Keepalive,
                    ..Default::default()
                },
                &[1],
                &mut Vec::new()
            ),
            Err(ProtocolError::InvalidField("keepalive payload"))
        );
        assert_eq!(
            Datagram::encode(
                &DatagramHeader {
                    family: AddressFamily::Ipv4,
                    ..Default::default()
                },
                &[],
                &mut Vec::new()
            ),
            Err(ProtocolError::InvalidField("empty ip payload"))
        );
        assert_eq!(
            Datagram::encode(
                &DatagramHeader {
                    family: AddressFamily::Ipv4,
                    ..Default::default()
                },
                &vec![0u8; MAX_DATAGRAM_SIZE + 1],
                &mut Vec::new()
            ),
            Err(ProtocolError::InvalidField("payload too large"))
        );
    }
}
