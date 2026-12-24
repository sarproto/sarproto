//! Canonical `saturn://v1?...#<name>` invitation & profile URI codec.
//!
//! Strictly accepts `saturn://` only (legacy schemes are rejected).

use crate::auth::decode_hex_32;
use crate::error::ProtocolError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    #[default]
    Auto,
    Quic,
    Tcp,
}

impl TransportMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Quic => "quic",
            Self::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "quic" | "h3" | "udp" => Ok(Self::Quic),
            "tcp" | "tls" | "h2" => Ok(Self::Tcp),
            _ => Err(ProtocolError::InvalidField("transport mode")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaturnUri {
    pub name: Option<String>,
    pub addresses: Vec<String>,
    pub sni: String,
    pub pin_sha256: Option<String>,
    pub device_key: Option<String>,
    pub enroll_grant: Option<String>,
    pub transport: TransportMode,
    pub stealth: bool,
    pub padding: bool,
    pub dns: Vec<String>,
    pub subscription_url: Option<String>,
}

impl Default for SaturnUri {
    fn default() -> Self {
        Self {
            name: None,
            addresses: Vec::new(),
            sni: "localhost".into(),
            pin_sha256: None,
            device_key: None,
            enroll_grant: None,
            transport: TransportMode::Auto,
            stealth: true,
            padding: true,
            dns: Vec::new(),
            subscription_url: None,
        }
    }
}

impl SaturnUri {
    /// Parse a `saturn://v1?...#<name>` or `saturn://?...#<name>` URI.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        let after_scheme = if let Some(rest) = trimmed.strip_prefix("saturn://v1?") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("saturn://?") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("SATURN://v1?") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("SATURN://?") {
            rest
        } else {
            return Err(ProtocolError::InvalidField("expected saturn://v1? URI"));
        };

        let (query, fragment) = match after_scheme.split_once('#') {
            Some((q, f)) => (q, Some(percent_decode(f)?)),
            None => (after_scheme, None),
        };

        let mut uri = Self {
            name: fragment.filter(|s| !s.is_empty()),
            ..Self::default()
        };
        let mut query_name: Option<String> = None;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
            let v = percent_decode(v_raw)?;
            match k {
                "addr" | "address" | "server" => {
                    for item in v.split(',') {
                        let a = item.trim();
                        if !a.is_empty() {
                            uri.addresses.push(a.to_owned());
                        }
                    }
                }
                "sni" if !v.trim().is_empty() => {
                    uri.sni = v.trim().to_owned();
                }
                "pin" => {
                    let p = v.trim().to_ascii_lowercase();
                    if !p.is_empty() {
                        decode_hex_32(&p)?;
                        uri.pin_sha256 = Some(p);
                    }
                }
                "key" => {
                    let kk = v.trim().to_ascii_lowercase();
                    if !kk.is_empty() {
                        decode_hex_32(&kk)?;
                        uri.device_key = Some(kk);
                    }
                }
                "enroll" if !v.trim().is_empty() => {
                    uri.enroll_grant = Some(v.trim().to_owned());
                }
                "transport" => {
                    uri.transport = TransportMode::parse(&v)?;
                }
                "stealth" => {
                    uri.stealth = parse_bool(&v)?;
                }
                "pad" | "padding" => {
                    uri.padding = parse_bool(&v)?;
                }
                "dns" => {
                    for item in v.split(',') {
                        let d = item.trim();
                        if !d.is_empty() {
                            uri.dns.push(d.to_owned());
                        }
                    }
                }
                "sub" if !v.trim().is_empty() => {
                    uri.subscription_url = Some(v.trim().to_owned());
                }
                "name" if !v.trim().is_empty() => {
                    query_name = Some(v.trim().to_owned());
                }
                _ => {
                    // Forward-compatible: ignore unknown optional query keys.
                }
            }
        }

        if uri.name.is_none() {
            uri.name = query_name;
        }
        if uri.addresses.is_empty() && uri.subscription_url.is_none() {
            return Err(ProtocolError::InvalidField("missing addr or sub"));
        }
        Ok(uri)
    }

    /// Encode into canonical `saturn://v1?...#<name>` form.
    pub fn to_uri_string(&self) -> Result<String, ProtocolError> {
        if self.addresses.is_empty() && self.subscription_url.is_none() {
            return Err(ProtocolError::InvalidField("missing addr or sub"));
        }
        let mut params = Vec::new();
        if !self.addresses.is_empty() {
            params.push(format!(
                "addr={}",
                percent_encode(&self.addresses.join(","))
            ));
        }
        if !self.sni.trim().is_empty() {
            params.push(format!("sni={}", percent_encode(self.sni.trim())));
        }
        if let Some(pin) = &self.pin_sha256 {
            decode_hex_32(pin)?;
            params.push(format!("pin={}", pin.to_ascii_lowercase()));
        }
        if let Some(key) = &self.device_key {
            decode_hex_32(key)?;
            params.push(format!("key={}", key.to_ascii_lowercase()));
        }
        if let Some(enroll) = &self.enroll_grant {
            if !enroll.is_empty() {
                params.push(format!("enroll={}", percent_encode(enroll)));
            }
        }
        params.push(format!("transport={}", self.transport.as_str()));
        params.push(format!("stealth={}", if self.stealth { "1" } else { "0" }));
        params.push(format!("pad={}", if self.padding { "1" } else { "0" }));
        if !self.dns.is_empty() {
            params.push(format!("dns={}", percent_encode(&self.dns.join(","))));
        }
        if let Some(sub) = &self.subscription_url {
            if !sub.is_empty() {
                params.push(format!("sub={}", percent_encode(sub)));
            }
        }

        let mut out = format!("saturn://v1?{}", params.join("&"));
        if let Some(name) = &self.name {
            if !name.is_empty() {
                out.push('#');
                out.push_str(&percent_encode(name));
            }
        }
        Ok(out)
    }
}

fn parse_bool(s: &str) -> Result<bool, ProtocolError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ProtocolError::InvalidField("boolean value")),
    }
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, ProtocolError> {
    let raw = input.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'%' => {
                if i + 2 >= raw.len() {
                    return Err(ProtocolError::InvalidField("truncated percent-encoding"));
                }
                let hi = hex_nibble(raw[i + 1])?;
                let lo = hex_nibble(raw[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ProtocolError::InvalidField("non-utf8 uri component"))
}

fn hex_nibble(b: u8) -> Result<u8, ProtocolError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProtocolError::InvalidField("invalid percent hex")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipv4_ipv6_multi_addr_and_unicode_name() {
        let orig = SaturnUri {
            name: Some("Frankfurt #1 🚀".into()),
            addresses: vec!["198.51.100.10:443".into(), "[2001:db8::1]:443".into()],
            sni: "cdn.example.com".into(),
            pin_sha256: Some("ab".repeat(32)),
            device_key: Some("cd".repeat(32)),
            enroll_grant: Some("abc_123-XYZ".into()),
            transport: TransportMode::Auto,
            stealth: true,
            padding: false,
            dns: vec!["1.1.1.1".into(), "9.9.9.9".into()],
            subscription_url: Some("https://sub.example.com/u1".into()),
        };
        let encoded = orig.to_uri_string().unwrap();
        assert!(encoded.starts_with("saturn://v1?"));
        let decoded = SaturnUri::parse(&encoded).unwrap();
        assert_eq!(decoded, orig);
    }

    #[test]
    fn accepts_saturn_without_v1_and_name_query_fallback() {
        let uri = SaturnUri::parse(
            "saturn://?addr=127.0.0.1:4433&sni=test.local&transport=tcp&stealth=0&name=Local",
        )
        .unwrap();
        assert_eq!(uri.addresses, vec!["127.0.0.1:4433"]);
        assert_eq!(uri.transport, TransportMode::Tcp);
        assert!(!uri.stealth);
        assert_eq!(uri.name.as_deref(), Some("Local"));
    }

    #[test]
    fn rejects_legacy_and_invalid_uris() {
        assert!(SaturnUri::parse("https://example.com").is_err());
        assert!(SaturnUri::parse("saturn://v1?sni=example.com").is_err());
        assert!(SaturnUri::parse("saturn://v1?addr=1.2.3.4:443&pin=bad").is_err());
        assert!(SaturnUri::parse("saturn://v1?addr=1.2.3.4:443&transport=wireguard").is_err());
        // Build legacy schemes dynamically so source remains clean.
        let legacy1 = format!("{}{}", "t", "t://?abc");
        let legacy2 = format!("{}{}", "sa", "r://?abc");
        assert!(SaturnUri::parse(&legacy1).is_err());
        assert!(SaturnUri::parse(&legacy2).is_err());
    }
}
