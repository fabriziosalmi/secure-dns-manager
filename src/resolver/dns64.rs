//! Which IPv6 prefix DNS64 uses for an IPv4 address (RFC 6147 §5.1.7).

use std::net::{Ipv4Addr, Ipv6Addr};

use super::recursive::Dns64Prefix;

const WELL_KNOWN_PREFIX: &str = "64:ff9b::/96";

/// Addresses that are private to a site (RFC 1918) or to a provider (RFC 6598).
const PRIVATE: [(Ipv4Addr, u8); 4] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// The other special-use addresses that are not global (RFC 6890).
const SPECIAL: [(Ipv4Addr, u8); 10] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Addresses in 192.0.0.0/24 that the Well-Known Prefix can carry: the two
/// global anycast addresses, and those of ipv4only.arpa, with which clients
/// discover the prefix (RFC 7050).
const SPECIAL_EXCEPTIONS: [Ipv4Addr; 4] = [
    Ipv4Addr::new(192, 0, 0, 9),
    Ipv4Addr::new(192, 0, 0, 10),
    Ipv4Addr::new(192, 0, 0, 170),
    Ipv4Addr::new(192, 0, 0, 171),
];

fn network_mask(length: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)
}

fn in_network((network, length): (Ipv4Addr, u8), address: Ipv4Addr) -> bool {
    (u32::from(address) ^ u32::from(network)) & network_mask(length) == 0
}

/// An IPv4 range with its own prefix, or without synthesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Dns64Range {
    network: (Ipv4Addr, u8),
    prefix: Option<Dns64Prefix>,
}

impl Dns64Range {
    /// `prefix` is an RFC 6052 prefix, or `none`.
    pub(crate) fn parse(ipv4: &str, prefix: &str) -> Option<Self> {
        let (address, length) = ipv4.trim().split_once('/')?;
        let address = address.trim().parse::<Ipv4Addr>().ok()?;
        let length = length.trim().parse::<u8>().ok().filter(|n| *n <= 32)?;
        if u32::from(address) & !network_mask(length) != 0 {
            return None;
        }
        let prefix = match prefix.trim() {
            "none" => None,
            prefix => Some(Dns64Prefix::parse(prefix)?),
        };
        Some(Self {
            network: (address, length),
            prefix,
        })
    }

    pub(crate) fn same_network(&self, other: &Self) -> bool {
        self.network == other.network
    }
}

/// The rules that go beyond the one default prefix.
#[derive(Clone, Debug, Default)]
pub(crate) struct Dns64Mapping {
    ranges: Vec<Dns64Range>,
    well_known_prefix_for_private: bool,
}

impl Dns64Mapping {
    pub(crate) fn new(mut ranges: Vec<Dns64Range>, well_known_prefix_for_private: bool) -> Self {
        // The most specific range comes first.
        ranges.sort_by_key(|range| std::cmp::Reverse(range.network.1));
        Self {
            ranges,
            well_known_prefix_for_private,
        }
    }

    /// The IPv6 address for `address`, or `None` when it gets none.
    pub(super) fn embed(&self, default: Dns64Prefix, address: Ipv4Addr) -> Option<Ipv6Addr> {
        let prefix = self
            .ranges
            .iter()
            .find(|range| in_network(range.network, address))
            .map_or(Some(default), |range| range.prefix)?;
        // RFC 6052 §3.1: the Well-Known Prefix never represents an address
        // that is not global.
        if Some(prefix) == well_known_prefix() && !self.well_known_prefix_can_carry(address) {
            return None;
        }
        Some(prefix.embed(address))
    }

    fn well_known_prefix_can_carry(&self, address: Ipv4Addr) -> bool {
        let within = |networks: &[(Ipv4Addr, u8)]| {
            networks.iter().any(|network| in_network(*network, address))
        };
        if within(&PRIVATE) {
            return self.well_known_prefix_for_private;
        }
        SPECIAL_EXCEPTIONS.contains(&address) || !within(&SPECIAL)
    }

    /// The IPv4 address in `address`, if it starts with a prefix in use here
    /// or with the Well-Known Prefix (RFC 6147 §5.3.1).
    pub(super) fn extract(&self, default: Dns64Prefix, address: Ipv6Addr) -> Option<Ipv4Addr> {
        std::iter::once(default)
            .chain(self.ranges.iter().filter_map(|range| range.prefix))
            .chain(well_known_prefix())
            .find_map(|prefix| prefix.extract(address))
    }
}

pub(crate) fn well_known_prefix() -> Option<Dns64Prefix> {
    Dns64Prefix::parse(WELL_KNOWN_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn embed(mapping: &Dns64Mapping, prefix: &str, address: &str) -> Option<String> {
        mapping
            .embed(
                Dns64Prefix::parse(prefix).unwrap(),
                address.parse().unwrap(),
            )
            .map(|address| address.to_string())
    }

    #[test]
    fn rfc6052_well_known_prefix_carries_only_global_addresses() {
        let strict = Dns64Mapping::default();
        let private = Dns64Mapping::new(Vec::new(), true);
        for address in [
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "172.31.0.1",
            "192.168.1.1",
        ] {
            assert_eq!(
                embed(&strict, WELL_KNOWN_PREFIX, address),
                None,
                "{address}"
            );
            assert!(
                embed(&private, WELL_KNOWN_PREFIX, address).is_some(),
                "{address}"
            );
        }
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert_eq!(
                embed(&strict, WELL_KNOWN_PREFIX, address),
                None,
                "{address}"
            );
            assert_eq!(
                embed(&private, WELL_KNOWN_PREFIX, address),
                None,
                "{address}"
            );
            assert!(
                embed(&strict, "2001:db8:64::/96", address).is_some(),
                "{address}"
            );
        }
        for address in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.0.1",
            "172.32.0.0",
            "192.0.0.9",
            "192.0.0.170",
            "192.0.0.171",
            "192.0.1.0",
            "223.255.255.255",
        ] {
            assert!(
                embed(&strict, WELL_KNOWN_PREFIX, address).is_some(),
                "{address}"
            );
        }
    }

    #[test]
    fn rfc6147_ipv4_ranges_select_their_own_prefix() {
        let range = |ipv4, prefix| Dns64Range::parse(ipv4, prefix).unwrap();
        let mapping = Dns64Mapping::new(
            vec![
                range("10.0.0.0/8", "2001:db8:a::/96"),
                range("10.1.0.0/16", "none"),
                range("10.1.2.3/32", "2001:db8:b::/64"),
                range("172.16.0.0/12", WELL_KNOWN_PREFIX),
            ],
            false,
        );
        let default = "2001:db8:64::/96";
        for (address, expected) in [
            ("10.2.0.1", Some("2001:db8:a::a02:1")),
            ("10.1.0.1", None),
            ("10.1.2.3", Some("2001:db8:b:0:a:102:300:0")),
            ("172.16.0.1", None),
            ("8.8.8.8", Some("2001:db8:64::808:808")),
        ] {
            assert_eq!(
                embed(&mapping, default, address).as_deref(),
                expected,
                "{address}"
            );
        }
        let default = Dns64Prefix::parse(default).unwrap();
        for (address, expected) in [
            ("2001:db8:64::808:808", Some("8.8.8.8")),
            ("2001:db8:a::a02:1", Some("10.2.0.1")),
            ("2001:db8:b:0:a:102:300:0", Some("10.1.2.3")),
            ("64:ff9b::808:808", Some("8.8.8.8")),
            // RFC 6052 §2.2: the bits after the IPv4 address are ignored.
            ("2001:db8:b:0:a:102:301:1", Some("10.1.2.3")),
            ("2001:db8:c::1", None),
        ] {
            assert_eq!(
                mapping.extract(default, address.parse().unwrap()),
                expected.map(|address| address.parse().unwrap()),
                "{address}"
            );
        }
        let everything = range("0.0.0.0/0", "none");
        assert_eq!(
            embed(
                &Dns64Mapping::new(vec![everything], false),
                WELL_KNOWN_PREFIX,
                "8.8.8.8"
            ),
            None
        );
        for (ipv4, prefix) in [
            ("10.0.0.0", "none"),
            ("10.0.0.1/8", "none"),
            ("10.0.0.0/33", "none"),
            ("10.0.0.0/8", ""),
            ("10.0.0.0/8", "2001:db8::/72"),
            ("2001:db8::/32", "none"),
        ] {
            assert_eq!(Dns64Range::parse(ipv4, prefix), None, "{ipv4} {prefix}");
        }
    }
}
