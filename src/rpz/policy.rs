use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use serde::Deserialize;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Explicit RPZ rule-matching precedence (`POL-002`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpzPrecedence {
    /// Exact QName rules beat wildcard rules across zones; ties are broken by
    /// first configured zone order (default).
    #[default]
    ExactFirst,
    /// First configured policy zone order takes priority over exact vs wildcard
    /// matching (e.g. an earlier allowlist wildcard overrides a later exact block).
    FirstZone,
}

/// Optional per-zone policy action override (`POL-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpzActionOverride {
    NxDomain,
    NoData,
    Passthru,
    Drop,
}

impl From<RpzActionOverride> for PolicyAction {
    fn from(value: RpzActionOverride) -> Self {
        match value {
            RpzActionOverride::NxDomain => PolicyAction::NxDomain,
            RpzActionOverride::NoData => PolicyAction::NoData,
            RpzActionOverride::Passthru => PolicyAction::Passthru,
            RpzActionOverride::Drop => PolicyAction::Drop,
        }
    }
}

/// RPZ policy action to apply when a rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAction {
    /// Return NXDOMAIN (block the domain)
    NxDomain,
    /// Return NODATA (empty answer, no error)
    NoData,
    /// Pass through to normal resolution (whitelist)
    Passthru,
    /// Redirect to a specific IP address
    RedirectA(Ipv4Addr),
    /// Redirect to a specific IPv6 address
    RedirectAAAA(Ipv6Addr),
    /// Redirect to a specific CNAME
    RedirectCname(DnsName),
    /// Drop the query silently (TCP RST / UDP no response)
    Drop,
}

/// IPv4/IPv6 CIDR prefix parsed from an RPZ trigger label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    pub addr: std::net::IpAddr,
    pub prefix_len: u8,
}

impl IpPrefix {
    pub fn matches(&self, ip: std::net::IpAddr) -> bool {
        match (self.addr, ip) {
            (std::net::IpAddr::V4(net), std::net::IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len > 32 {
                    return false;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (std::net::IpAddr::V6(net), std::net::IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len > 128 {
                    return false;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }

    /// Parse RPZ reversed IP trigger labels (`<prefix>.<d>.<c>.<b>.<a>` for IPv4,
    /// or `<prefix>.<labels>` with optional `zz` zero-run for IPv6).
    pub fn parse_rpz_labels(labels: &str) -> Result<Self, String> {
        let parts: Vec<&str> = labels.trim_end_matches('.').split('.').collect();
        if parts.len() < 2 {
            return Err(format!("invalid RPZ IP trigger labels: {labels:?}"));
        }
        let prefix_len: u8 = parts[0]
            .parse()
            .map_err(|_| format!("invalid RPZ prefix length: {:?}", parts[0]))?;
        let addr_parts = &parts[1..];
        let is_ipv6 = addr_parts.iter().any(|p| p.eq_ignore_ascii_case("zz"))
            || addr_parts.len() > 4
            || addr_parts.iter().any(|p| p.parse::<u8>().is_err());
        if !is_ipv6 && addr_parts.len() == 4 && prefix_len <= 32 {
            let a: u8 = addr_parts[3].parse().map_err(|_| "bad IPv4 octet")?;
            let b: u8 = addr_parts[2].parse().map_err(|_| "bad IPv4 octet")?;
            let c: u8 = addr_parts[1].parse().map_err(|_| "bad IPv4 octet")?;
            let d: u8 = addr_parts[0].parse().map_err(|_| "bad IPv4 octet")?;
            return Ok(Self {
                addr: std::net::IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
                prefix_len,
            });
        }
        if prefix_len > 128 {
            return Err(format!("RPZ IPv6 prefix length {prefix_len} exceeds 128"));
        }
        // Reversed IPv6 groups, with optional `zz` compressing zero groups.
        let mut rev: Vec<String> = Vec::with_capacity(8);
        let mut seen_zz = false;
        for p in addr_parts.iter().rev() {
            if p.eq_ignore_ascii_case("zz") {
                if seen_zz {
                    return Err("duplicate 'zz' in RPZ IPv6 trigger".into());
                }
                seen_zz = true;
                rev.push(String::new());
            } else {
                rev.push((*p).to_string());
            }
        }
        let joined = if seen_zz {
            let mut out = String::new();
            for (i, g) in rev.iter().enumerate() {
                if g.is_empty() {
                    out.push_str("::");
                } else {
                    if i > 0 && !out.ends_with(':') {
                        out.push(':');
                    }
                    out.push_str(g);
                }
            }
            out
        } else {
            rev.join(":")
        };
        let v6: Ipv6Addr = joined
            .parse()
            .map_err(|e| format!("invalid RPZ IPv6 trigger {labels:?} ({joined}): {e}"))?;
        Ok(Self {
            addr: std::net::IpAddr::V6(v6),
            prefix_len,
        })
    }
}

/// What triggers an RPZ rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpzTrigger {
    /// Match query name exactly
    QName(DnsName),
    /// Match query name as wildcard (*.domain matches all subdomains)
    QNameWildcard(DnsName),
    /// Match client source IP (`<prefix>.<rev-ip>.rpz-client-ip`)
    ClientIp(IpPrefix),
    /// Match response A/AAAA IP (`<prefix>.<rev-ip>.rpz-ip`)
    ResponseIp(IpPrefix),
    /// Match authoritative NS hostname (`<domain>.rpz-nsdname`)
    NsDname(DnsName),
    /// Match authoritative NS IP (`<prefix>.<rev-ip>.rpz-nsip`)
    NsIp(IpPrefix),
}

/// Determine the policy action from an RPZ zone record.
/// RPZ encodes actions in the RDATA:
/// - CNAME to "." → NXDOMAIN
/// - CNAME to "*." → NODATA
/// - CNAME to "rpz-passthru." → Passthru
/// - CNAME to "rpz-drop." → Drop
/// - A record → Redirect to that IP
/// - AAAA record → Redirect to that IPv6
/// - CNAME to other → Redirect via CNAME
pub fn action_from_rdata(rdata: &RData) -> PolicyAction {
    match rdata {
        RData::CNAME(name) => {
            let dotted = name.to_dotted();
            match dotted.as_str() {
                "." => PolicyAction::NxDomain,
                "*." => PolicyAction::NoData,
                "rpz-passthru." => PolicyAction::Passthru,
                "rpz-drop." => PolicyAction::Drop,
                _ => PolicyAction::RedirectCname(name.clone()),
            }
        }
        RData::A(ip) => PolicyAction::RedirectA(*ip),
        RData::AAAA(ip) => PolicyAction::RedirectAAAA(*ip),
        _ => PolicyAction::NxDomain, // Default: block
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_from_rdata() {
        assert_eq!(
            action_from_rdata(&RData::CNAME(DnsName::from_str(".").unwrap())),
            PolicyAction::NxDomain
        );
        assert_eq!(
            action_from_rdata(&RData::A(Ipv4Addr::new(127, 0, 0, 1))),
            PolicyAction::RedirectA(Ipv4Addr::new(127, 0, 0, 1))
        );
    }
}
