//! Stream framing, target addressing, UDP packets, and TCP/TLS fallback multiplexing frames.

use crate::error::ProtocolError;

pub const STREAM_TCP: u8 = 0x01;
pub const STREAM_UDP: u8 = 0x02;
pub const STREAM_DNS: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const MAX_MUX_PAYLOAD: usize = 32 * 1024;
pub const MAX_UDP_PACKET: usize = 65_507;

/// Destination address using RFC 1928 `ATYP` encoding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ipv4([u8; 4], u16),
    Ipv6([u8; 16], u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ipv4(ip, _) => std::net::Ipv4Addr::from(*ip).to_string(),
            Self::Ipv6(ip, _) => std::net::Ipv6Addr::from(*ip).to_string(),
            Self::Domain(name, _) => name.clone(),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        match self {
            Self::Ipv4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(name, port) => {
                let bytes = name.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(ProtocolError::InvalidField("domain length"));
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode a `TargetAddr`, returning `(addr, bytes_consumed)`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), ProtocolError> {
        if input.is_empty() {
            return Err(ProtocolError::Truncated);
        }
        match input[0] {
            ATYP_IPV4 => {
                if input.len() < 7 {
                    return Err(ProtocolError::Truncated);
                }
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&input[1..5]);
                let port = u16::from_be_bytes([input[5], input[6]]);
                Ok((Self::Ipv4(ip, port), 7))
            }
            ATYP_IPV6 => {
                if input.len() < 19 {
                    return Err(ProtocolError::Truncated);
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&input[1..17]);
                let port = u16::from_be_bytes([input[17], input[18]]);
                Ok((Self::Ipv6(ip, port), 19))
            }
            ATYP_DOMAIN => {
                if input.len() < 2 {
                    return Err(ProtocolError::Truncated);
                }
                let len = input[1] as usize;
                if len == 0 {
                    return Err(ProtocolError::InvalidField("empty domain"));
                }
                let total = 2 + len + 2;
                if input.len() < total {
                    return Err(ProtocolError::Truncated);
                }
                let name = std::str::from_utf8(&input[2..2 + len])
                    .map_err(|_| ProtocolError::InvalidField("non-utf8 domain"))?
                    .to_owned();
                let port = u16::from_be_bytes([input[2 + len], input[3 + len]]);
                Ok((Self::Domain(name, port), total))
            }
            _ => Err(ProtocolError::InvalidField("target atyp")),
        }
    }
}

/// UDP packet carried over QUIC DATAGRAM, `STREAM_UDP`, or TCP/TLS `MuxFrame::UdpDatagram`.
///
/// Wire layout: `session_id:u32(BE) | TargetAddr | payload_len:u16(BE) | payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub session_id: u32,
    pub addr: TargetAddr,
    pub payload: Vec<u8>,
}

impl UdpPacket {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        if self.payload.len() > u16::MAX as usize || self.payload.len() > MAX_UDP_PACKET {
            return Err(ProtocolError::InvalidField("udp payload too large"));
        }
        out.extend_from_slice(&self.session_id.to_be_bytes());
        self.addr.encode(out)?;
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        if input.len() < 4 {
            return Err(ProtocolError::Truncated);
        }
        let session_id = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
        let (addr, consumed) = TargetAddr::decode(&input[4..])?;
        let rest = &input[4 + consumed..];
        if rest.len() < 2 {
            return Err(ProtocolError::Truncated);
        }
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if rest.len() < 2 + len {
            return Err(ProtocolError::Truncated);
        }
        if rest.len() > 2 + len {
            return Err(ProtocolError::TrailingBytes(rest.len() - 2 - len));
        }
        Ok(Self {
            session_id,
            addr,
            payload: rest[2..2 + len].to_vec(),
        })
    }
}

/// Multiplexed frame codec for TCP/TLS 1.3 fallback transport.
///
/// Wire layout: `kind:u8 | length:u32(BE) | body[length]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxFrame {
    Open { stream_id: u32 },
    Data { stream_id: u32, payload: Vec<u8> },
    Fin { stream_id: u32 },
    Reset { stream_id: u32, code: u16 },
    WindowUpdate { stream_id: u32, increment: u32 },
    Ping { nonce: u64 },
    Pong { nonce: u64 },
    Pad { len: u16 },
    UdpDatagram { payload: Vec<u8> },
}

impl MuxFrame {
    pub const KIND_OPEN: u8 = 0x01;
    pub const KIND_DATA: u8 = 0x02;
    pub const KIND_FIN: u8 = 0x03;
    pub const KIND_RESET: u8 = 0x04;
    pub const KIND_WINDOW_UPDATE: u8 = 0x05;
    pub const KIND_PING: u8 = 0x06;
    pub const KIND_PONG: u8 = 0x07;
    pub const KIND_PAD: u8 = 0x08;
    pub const KIND_UDP_DATAGRAM: u8 = 0x09;

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        let mut body = Vec::new();
        let kind = match self {
            Self::Open { stream_id } => {
                body.extend_from_slice(&stream_id.to_be_bytes());
                Self::KIND_OPEN
            }
            Self::Data { stream_id, payload } => {
                if payload.len() > MAX_MUX_PAYLOAD {
                    return Err(ProtocolError::InvalidField("mux data too large"));
                }
                body.extend_from_slice(&stream_id.to_be_bytes());
                body.extend_from_slice(payload);
                Self::KIND_DATA
            }
            Self::Fin { stream_id } => {
                body.extend_from_slice(&stream_id.to_be_bytes());
                Self::KIND_FIN
            }
            Self::Reset { stream_id, code } => {
                body.extend_from_slice(&stream_id.to_be_bytes());
                body.extend_from_slice(&code.to_be_bytes());
                Self::KIND_RESET
            }
            Self::WindowUpdate {
                stream_id,
                increment,
            } => {
                body.extend_from_slice(&stream_id.to_be_bytes());
                body.extend_from_slice(&increment.to_be_bytes());
                Self::KIND_WINDOW_UPDATE
            }
            Self::Ping { nonce } => {
                body.extend_from_slice(&nonce.to_be_bytes());
                Self::KIND_PING
            }
            Self::Pong { nonce } => {
                body.extend_from_slice(&nonce.to_be_bytes());
                Self::KIND_PONG
            }
            Self::Pad { len } => {
                body.resize(*len as usize, 0);
                Self::KIND_PAD
            }
            Self::UdpDatagram { payload } => {
                if payload.len() > MAX_MUX_PAYLOAD {
                    return Err(ProtocolError::InvalidField("mux datagram too large"));
                }
                body.extend_from_slice(payload);
                Self::KIND_UDP_DATAGRAM
            }
        };
        out.push(kind);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        Ok(())
    }

    pub fn decode_body(kind: u8, body: &[u8]) -> Result<Self, ProtocolError> {
        match kind {
            Self::KIND_OPEN => {
                if body.len() != 4 {
                    return Err(ProtocolError::MalformedControl("mux open len"));
                }
                Ok(Self::Open {
                    stream_id: u32::from_be_bytes(body.try_into().unwrap()),
                })
            }
            Self::KIND_DATA => {
                if body.len() < 4 || body.len() > 4 + MAX_MUX_PAYLOAD {
                    return Err(ProtocolError::MalformedControl("mux data len"));
                }
                Ok(Self::Data {
                    stream_id: u32::from_be_bytes(body[..4].try_into().unwrap()),
                    payload: body[4..].to_vec(),
                })
            }
            Self::KIND_FIN => {
                if body.len() != 4 {
                    return Err(ProtocolError::MalformedControl("mux fin len"));
                }
                Ok(Self::Fin {
                    stream_id: u32::from_be_bytes(body.try_into().unwrap()),
                })
            }
            Self::KIND_RESET => {
                if body.len() != 6 {
                    return Err(ProtocolError::MalformedControl("mux reset len"));
                }
                Ok(Self::Reset {
                    stream_id: u32::from_be_bytes(body[..4].try_into().unwrap()),
                    code: u16::from_be_bytes(body[4..6].try_into().unwrap()),
                })
            }
            Self::KIND_WINDOW_UPDATE => {
                if body.len() != 8 {
                    return Err(ProtocolError::MalformedControl("mux window len"));
                }
                Ok(Self::WindowUpdate {
                    stream_id: u32::from_be_bytes(body[..4].try_into().unwrap()),
                    increment: u32::from_be_bytes(body[4..8].try_into().unwrap()),
                })
            }
            Self::KIND_PING => {
                if body.len() != 8 {
                    return Err(ProtocolError::MalformedControl("mux ping len"));
                }
                Ok(Self::Ping {
                    nonce: u64::from_be_bytes(body.try_into().unwrap()),
                })
            }
            Self::KIND_PONG => {
                if body.len() != 8 {
                    return Err(ProtocolError::MalformedControl("mux pong len"));
                }
                Ok(Self::Pong {
                    nonce: u64::from_be_bytes(body.try_into().unwrap()),
                })
            }
            Self::KIND_PAD => {
                if body.len() > u16::MAX as usize {
                    return Err(ProtocolError::MalformedControl("mux pad too large"));
                }
                Ok(Self::Pad {
                    len: body.len() as u16,
                })
            }
            Self::KIND_UDP_DATAGRAM => {
                if body.len() > MAX_MUX_PAYLOAD {
                    return Err(ProtocolError::MalformedControl("mux datagram too large"));
                }
                Ok(Self::UdpDatagram {
                    payload: body.to_vec(),
                })
            }
            other => Err(ProtocolError::UnknownMessage(other)),
        }
    }

    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        if input.len() < 5 {
            return Err(ProtocolError::Truncated);
        }
        let kind = input[0];
        let len = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize;
        if len > 4 + MAX_MUX_PAYLOAD && kind != Self::KIND_PAD {
            return Err(ProtocolError::MalformedControl("mux frame too large"));
        }
        if input.len() < 5 + len {
            return Err(ProtocolError::Truncated);
        }
        if input.len() > 5 + len {
            return Err(ProtocolError::TrailingBytes(input.len() - 5 - len));
        }
        Self::decode_body(kind, &input[5..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_addr_roundtrips() {
        for addr in [
            TargetAddr::Ipv4([1, 2, 3, 4], 443),
            TargetAddr::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 8080),
            TargetAddr::Domain("example.com".into(), 53),
        ] {
            let mut buf = Vec::new();
            addr.encode(&mut buf).unwrap();
            let (decoded, used) = TargetAddr::decode(&buf).unwrap();
            assert_eq!(used, buf.len());
            assert_eq!(decoded, addr);
        }
        assert!(TargetAddr::decode(&[]).is_err());
        assert!(TargetAddr::decode(&[ATYP_DOMAIN, 0, 0, 80]).is_err());
    }

    #[test]
    fn udp_packet_roundtrip() {
        let pkt = UdpPacket {
            session_id: 42,
            addr: TargetAddr::Domain("dns.google".into(), 53),
            payload: vec![1, 2, 3, 4, 5],
        };
        let mut buf = Vec::new();
        pkt.encode(&mut buf).unwrap();
        assert_eq!(UdpPacket::decode(&buf).unwrap(), pkt);
    }

    #[test]
    fn mux_frame_roundtrips() {
        let frames = [
            MuxFrame::Open { stream_id: 1 },
            MuxFrame::Data {
                stream_id: 1,
                payload: vec![0xAA; 128],
            },
            MuxFrame::Fin { stream_id: 1 },
            MuxFrame::Reset {
                stream_id: 2,
                code: 7,
            },
            MuxFrame::WindowUpdate {
                stream_id: 1,
                increment: 65536,
            },
            MuxFrame::Ping { nonce: 99 },
            MuxFrame::Pong { nonce: 99 },
            MuxFrame::Pad { len: 32 },
            MuxFrame::UdpDatagram {
                payload: vec![9, 8, 7],
            },
        ];
        for f in &frames {
            let mut buf = Vec::new();
            f.encode(&mut buf).unwrap();
            assert_eq!(MuxFrame::decode(&buf).unwrap(), *f);
        }
        assert!(MuxFrame::Data {
            stream_id: 1,
            payload: vec![0; MAX_MUX_PAYLOAD + 1],
        }
        .encode(&mut Vec::new())
        .is_err());
    }
}
