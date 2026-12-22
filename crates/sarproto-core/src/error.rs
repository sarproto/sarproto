use std::fmt;

/// Errors returned while decoding untrusted wire data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Not enough bytes to read the requested field.
    Truncated,
    /// Header version is not supported.
    UnsupportedVersion(u8),
    /// A field has an invalid value (family, flags, length, etc.).
    InvalidField(&'static str),
    /// Trailing bytes remained after decoding a complete frame.
    TrailingBytes(usize),
    /// Control message type is unknown.
    UnknownMessage(u8),
    /// Control message payload is malformed.
    MalformedControl(&'static str),
    /// A cryptographic signature or enrollment check failed.
    AuthFailed,
    /// Enrollment or session is expired.
    Expired,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated frame"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
            Self::InvalidField(name) => write!(f, "invalid field: {name}"),
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes"),
            Self::UnknownMessage(t) => write!(f, "unknown control message {t:#x}"),
            Self::MalformedControl(reason) => write!(f, "malformed control message: {reason}"),
            Self::AuthFailed => write!(f, "authentication failed"),
            Self::Expired => write!(f, "expired"),
        }
    }
}

impl std::error::Error for ProtocolError {}
