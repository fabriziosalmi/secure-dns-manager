use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use std::net::{Ipv4Addr, Ipv6Addr};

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

/// What triggers an RPZ rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpzTrigger {
    /// Match query name exactly
    QName(DnsName),
    /// Match query name as wildcard (*.domain matches all subdomains)
    QNameWildcard(DnsName),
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
