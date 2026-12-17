use std::net::IpAddr;

/// Canonicalize IPv4-mapped IPv6 addresses to their IPv4 equivalent.
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                ip
            }
        }
        _ => ip,
    }
}

/// A CIDR network prefix for access control.
#[derive(Debug, Clone)]
struct CidrEntry {
    addr: IpAddr,
    prefix_len: u8,
}

impl CidrEntry {
    fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX
                    .checked_shl(32 - self.prefix_len as u32)
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(addr) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(128 - self.prefix_len as u32)
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(addr) & mask
            }
            _ => false, // v4 vs v6 mismatch
        }
    }
}

/// Access control list for recursion. An empty ACL denies recursion to all
/// sources. Public recursion must be explicitly configured with a /0 network.
#[derive(Debug, Clone)]
pub struct RecursionAcl {
    entries: Vec<CidrEntry>,
}

impl RecursionAcl {
    /// Validate a single IP or CIDR string using the exact parsing rules of [`Self::from_cidrs`].
    pub fn validate_cidr(s: &str) -> Result<(), String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("CIDR entry must not be empty".to_string());
        }
        let (addr_str, prefix_len) = if let Some(idx) = s.find('/') {
            let prefix: u8 = s[idx + 1..]
                .parse()
                .map_err(|_| format!("invalid CIDR prefix length in {s:?}"))?;
            (&s[..idx], Some(prefix))
        } else {
            (s, None)
        };
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR {s:?}"))?;
        if let Some(prefix_len) = prefix_len {
            let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
            if prefix_len > max_prefix {
                return Err(format!(
                    "prefix length {prefix_len} exceeds max {max_prefix} for {s:?}"
                ));
            }
        }
        Ok(())
    }

    /// Parse an ACL from a list of CIDR strings (e.g., ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]).
    pub fn from_cidrs(cidrs: &[String]) -> Self {
        let entries = cidrs
            .iter()
            .filter_map(|s| {
                let s = s.trim();
                if s.is_empty() {
                    return None;
                }
                let (addr_str, prefix_len) = if let Some(idx) = s.find('/') {
                    let prefix: u8 = s[idx + 1..].parse().ok()?;
                    (&s[..idx], prefix)
                } else {
                    // No prefix — treat as host
                    let addr: IpAddr = s.parse().ok()?;
                    let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
                    return Some(CidrEntry {
                        addr,
                        prefix_len: max_prefix,
                    });
                };
                let addr: IpAddr = addr_str.parse().ok()?;
                // Validate prefix length for address family
                let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
                if prefix_len > max_prefix {
                    tracing::warn!(cidr = %s, "Invalid prefix length {} for {} address (max {})", prefix_len, if addr.is_ipv4() { "IPv4" } else { "IPv6" }, max_prefix);
                    return None;
                }
                Some(CidrEntry { addr, prefix_len })
            })
            .collect();
        Self { entries }
    }

    /// Check if a source IP is allowed to use recursion. An empty ACL fails closed.
    #[inline]
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        self.entries.iter().any(|e| e.contains(ip))
    }

    /// Whether the ACL has any entries configured.
    pub fn is_configured(&self) -> bool {
        !self.entries.is_empty()
    }

    /// Return the configured CIDR entries in canonical `addr/prefix` presentation.
    pub fn cidrs(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| format!("{}/{}", e.addr, e.prefix_len))
            .collect()
    }

    /// Address families explicitly opened to every source by a /0 entry.
    pub fn open_families(&self) -> (bool, bool) {
        let ipv4 = self
            .entries
            .iter()
            .any(|entry| entry.addr.is_ipv4() && entry.prefix_len == 0);
        let ipv6 = self
            .entries
            .iter()
            .any(|entry| entry.addr.is_ipv6() && entry.prefix_len == 0);
        (ipv4, ipv6)
    }

    /// Persistent diagnostics for explicitly open recursion, exposed by the
    /// management health endpoint as well as startup logs.
    pub fn health_warnings(&self) -> Vec<String> {
        let (ipv4, ipv6) = self.open_families();
        let mut warnings = Vec::with_capacity(2);
        if ipv4 {
            warnings.push("Recursive DNS is open to all IPv4 sources".to_string());
        }
        if ipv6 {
            warnings.push("Recursive DNS is open to all IPv6 sources".to_string());
        }
        warnings
    }

    #[cfg(test)]
    pub(crate) fn allow_all_for_test() -> Self {
        Self::from_cidrs(&["0.0.0.0/0".to_string(), "::/0".to_string()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn empty_acl_denies_recursion_for_ipv4_and_ipv6() {
        let acl = RecursionAcl::from_cidrs(&[]);
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!acl.is_configured());
        assert!(acl.health_warnings().is_empty());
    }

    #[test]
    fn explicit_any_networks_allow_all_and_produce_health_warnings() {
        let acl = RecursionAcl::allow_all_for_test();
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(acl.open_families(), (true, true));
        assert_eq!(
            acl.health_warnings(),
            vec![
                "Recursive DNS is open to all IPv4 sources",
                "Recursive DNS is open to all IPv6 sources"
            ]
        );
    }

    #[test]
    fn invalid_only_acl_fails_closed() {
        let acl = RecursionAcl::from_cidrs(&["not-a-network".to_string()]);
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_cidr_matching() {
        let acl = RecursionAcl::from_cidrs(&[
            "10.0.0.0/8".to_string(),
            "192.168.1.0/24".to_string(),
            "::1/128".to_string(),
        ]);

        // Allowed
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))));
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))));
        assert!(acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        // Denied
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn test_host_entry() {
        let acl = RecursionAcl::from_cidrs(&["127.0.0.1".to_string()]);
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
    }

    #[test]
    fn test_ipv6_cidr() {
        let acl = RecursionAcl::from_cidrs(&["fd00::/8".to_string()]);
        assert!(acl.is_allowed("fd00::1".parse().unwrap()));
        assert!(acl.is_allowed("fdff::1".parse().unwrap()));
        assert!(!acl.is_allowed("fe80::1".parse().unwrap()));
    }
}
