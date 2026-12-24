//! Pure-Rust IPv4/IPv6 CIDR arithmetic, route exclusion, and rule matching.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::ProtocolError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cidr {
    V4 { addr: u32, prefix: u8 },
    V6 { addr: u128, prefix: u8 },
}

impl Cidr {
    pub fn v4(addr: u32, prefix: u8) -> Result<Self, ProtocolError> {
        if prefix > 32 {
            return Err(ProtocolError::InvalidField("ipv4 prefix > 32"));
        }
        let mask = v4_mask(prefix);
        Ok(Self::V4 {
            addr: addr & mask,
            prefix,
        })
    }

    pub fn v6(addr: u128, prefix: u8) -> Result<Self, ProtocolError> {
        if prefix > 128 {
            return Err(ProtocolError::InvalidField("ipv6 prefix > 128"));
        }
        let mask = v6_mask(prefix);
        Ok(Self::V6 {
            addr: addr & mask,
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { addr, prefix }, IpAddr::V4(v4)) => {
                (u32::from(v4) & v4_mask(prefix)) == addr
            }
            (Self::V6 { addr, prefix }, IpAddr::V6(v6)) => {
                (u128::from(v6) & v6_mask(prefix)) == addr
            }
            _ => false,
        }
    }

    pub fn overlaps(&self, other: &Cidr) -> bool {
        match (*self, *other) {
            (
                Self::V4 {
                    addr: a,
                    prefix: ap,
                },
                Self::V4 {
                    addr: b,
                    prefix: bp,
                },
            ) => {
                let m = v4_mask(ap.min(bp));
                (a & m) == (b & m)
            }
            (
                Self::V6 {
                    addr: a,
                    prefix: ap,
                },
                Self::V6 {
                    addr: b,
                    prefix: bp,
                },
            ) => {
                let m = v6_mask(ap.min(bp));
                (a & m) == (b & m)
            }
            _ => false,
        }
    }

    pub fn contains_cidr(&self, other: &Cidr) -> bool {
        match (*self, *other) {
            (
                Self::V4 {
                    addr: a,
                    prefix: ap,
                },
                Self::V4 {
                    addr: b,
                    prefix: bp,
                },
            ) => ap <= bp && (b & v4_mask(ap)) == a,
            (
                Self::V6 {
                    addr: a,
                    prefix: ap,
                },
                Self::V6 {
                    addr: b,
                    prefix: bp,
                },
            ) => ap <= bp && (b & v6_mask(ap)) == a,
            _ => false,
        }
    }

    /// Split a CIDR into its two equal halves (returns `None` for `/32` or `/128`).
    fn split(self) -> Option<(Cidr, Cidr)> {
        match self {
            Self::V4 { addr, prefix } if prefix < 32 => {
                let p = prefix + 1;
                let bit = 1u32 << (32 - p);
                Some((
                    Self::V4 { addr, prefix: p },
                    Self::V4 {
                        addr: addr | bit,
                        prefix: p,
                    },
                ))
            }
            Self::V6 { addr, prefix } if prefix < 128 => {
                let p = prefix + 1;
                let bit = 1u128 << (128 - p);
                Some((
                    Self::V6 { addr, prefix: p },
                    Self::V6 {
                        addr: addr | bit,
                        prefix: p,
                    },
                ))
            }
            _ => None,
        }
    }
}

impl FromStr for Cidr {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some((ip_str, pref_str)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| ProtocolError::InvalidField("cidr ip"))?;
            let prefix: u8 = pref_str
                .parse()
                .map_err(|_| ProtocolError::InvalidField("cidr prefix"))?;
            match ip {
                IpAddr::V4(v4) => Self::v4(u32::from(v4), prefix),
                IpAddr::V6(v6) => Self::v6(u128::from(v6), prefix),
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| ProtocolError::InvalidField("cidr ip"))?;
            match ip {
                IpAddr::V4(v4) => Self::v4(u32::from(v4), 32),
                IpAddr::V6(v6) => Self::v6(u128::from(v6), 128),
            }
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { addr, prefix } => write!(f, "{}/{prefix}", Ipv4Addr::from(addr)),
            Self::V6 { addr, prefix } => write!(f, "{}/{prefix}", Ipv6Addr::from(addr)),
        }
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Subtract `excluded` CIDRs from `included` CIDRs using exact binary prefix splitting.
pub fn exclude_cidrs(included: &[Cidr], excluded: &[Cidr]) -> Vec<Cidr> {
    let mut current: Vec<Cidr> = included.to_vec();
    for ex in excluded {
        let mut next = Vec::with_capacity(current.len());
        for inc in current {
            subtract_one(inc, *ex, &mut next);
        }
        current = next;
    }
    current.sort_by_key(|c| match *c {
        Cidr::V4 { addr, prefix } => (0u8, addr as u128, prefix),
        Cidr::V6 { addr, prefix } => (1u8, addr, prefix),
    });
    current.dedup();
    current
}

fn subtract_one(inc: Cidr, ex: Cidr, out: &mut Vec<Cidr>) {
    if !inc.overlaps(&ex) {
        out.push(inc);
        return;
    }
    if ex.contains_cidr(&inc) {
        return;
    }
    if let Some((left, right)) = inc.split() {
        subtract_one(left, ex, out);
        subtract_one(right, ex, out);
    }
}

/// Matches IP addresses against include/exclude CIDR sets.
#[derive(Debug, Clone, Default)]
pub struct IpRuleMatcher {
    included: Vec<Cidr>,
    excluded: Vec<Cidr>,
}

impl IpRuleMatcher {
    pub fn new(included: Vec<Cidr>, excluded: Vec<Cidr>) -> Self {
        Self { included, excluded }
    }

    pub fn should_tunnel(&self, ip: IpAddr) -> bool {
        if self.excluded.iter().any(|c| c.contains(ip)) {
            return false;
        }
        if self.included.is_empty() {
            return true;
        }
        self.included.iter().any(|c| c.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_ipv4_and_preserves_adjacent_blocks() {
        let inc = vec!["10.0.0.0/22".parse().unwrap()];
        let exc = vec!["10.0.1.0/24".parse().unwrap()];
        let res = exclude_cidrs(&inc, &exc);
        let strs: Vec<String> = res.iter().map(|c| c.to_string()).collect();
        assert_eq!(strs, vec!["10.0.0.0/24", "10.0.2.0/23"]);
    }

    #[test]
    fn excludes_default_route_around_server_ip() {
        let inc = vec!["0.0.0.0/0".parse().unwrap()];
        let exc = vec!["198.51.100.10/32".parse().unwrap()];
        let res = exclude_cidrs(&inc, &exc);
        assert_eq!(res.len(), 32);
        let server: IpAddr = "198.51.100.10".parse().unwrap();
        let other: IpAddr = "1.1.1.1".parse().unwrap();
        assert!(!res.iter().any(|c| c.contains(server)));
        assert!(res.iter().any(|c| c.contains(other)));
    }

    #[test]
    fn excludes_ipv6_prefix() {
        let inc = vec!["2001:db8::/32".parse().unwrap()];
        let exc = vec!["2001:db8::/33".parse().unwrap()];
        let res = exclude_cidrs(&inc, &exc);
        assert_eq!(res, vec!["2001:db8:8000::/33".parse::<Cidr>().unwrap()]);
    }

    #[test]
    fn rule_matcher_works() {
        let m = IpRuleMatcher::new(
            vec!["0.0.0.0/0".parse().unwrap()],
            vec!["192.168.0.0/16".parse().unwrap()],
        );
        assert!(m.should_tunnel("8.8.8.8".parse().unwrap()));
        assert!(!m.should_tunnel("192.168.1.5".parse().unwrap()));
    }
}
