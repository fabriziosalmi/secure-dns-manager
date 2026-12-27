use super::zone::Zone;
use crate::protocol::name::DnsName;
use std::collections::HashMap;
use std::sync::Arc;

/// A tree of zones indexed by origin name for fast zone lookup.
/// Supports finding the most specific (longest matching) zone for a query name.
/// Each zone is an immutable snapshot shared by `Arc`: a reload replaces the
/// pointer, and a query keeps the snapshot it started with.
#[derive(Debug, Default)]
pub struct ZoneTree {
    zones: HashMap<DnsName, Arc<Zone>>,
    source_versions: HashMap<DnsName, ZoneSourceVersion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneSourceVersion {
    pub zone_id: i64,
    pub revision: i64,
    pub active: bool,
}

impl ZoneTree {
    pub fn new() -> Self {
        Self {
            zones: HashMap::new(),
            source_versions: HashMap::new(),
        }
    }

    /// Insert a zone into the tree.
    pub fn insert(&mut self, zone: Zone) {
        self.zones.insert(zone.origin.clone(), Arc::new(zone));
    }

    /// Remove a zone by origin name.
    pub fn remove(&mut self, origin: &DnsName) -> Option<Arc<Zone>> {
        self.zones.remove(origin)
    }

    /// Find the best matching zone for a query name.
    /// Returns the zone with the longest matching suffix.
    pub fn find_zone(&self, name: &DnsName) -> Option<&Arc<Zone>> {
        let labels = name.labels();

        // Try progressively shorter suffixes
        for i in 0..labels.len() {
            let candidate = match DnsName::from_labels(&labels[i..]) {
                Ok(name) => name,
                Err(_) => continue,
            };
            if let Some(zone) = self.zones.get(&candidate) {
                return Some(zone);
            }
        }

        // Try root zone
        self.zones.get(&DnsName::root())
    }

    /// Find the most specific strictly enclosing zone, excluding an exact
    /// zone match. This is needed for parent-side data such as DS at a child
    /// zone's apex.
    pub fn find_parent_zone(&self, name: &DnsName) -> Option<&Arc<Zone>> {
        let labels = name.labels();
        for i in 1..labels.len() {
            let candidate = match DnsName::from_labels(&labels[i..]) {
                Ok(name) => name,
                Err(_) => continue,
            };
            if let Some(zone) = self.zones.get(&candidate) {
                return Some(zone);
            }
        }

        self.zones.get(&DnsName::root())
    }

    /// The closest enclosing zone whose DNAME hides the zone `origin` from
    /// everyone who resolves its names from the parent (RFC 6672 §2.4).
    pub fn zone_with_dname_above(&self, origin: &DnsName) -> Option<&DnsName> {
        let parent = self.find_parent_zone(origin)?;
        parent.is_below_dname(origin).then_some(&parent.origin)
    }

    pub fn source_version(&self, origin: &DnsName) -> Option<ZoneSourceVersion> {
        self.source_versions.get(origin).copied()
    }

    pub fn set_source_version(&mut self, origin: DnsName, version: ZoneSourceVersion) {
        self.source_versions.insert(origin, version);
    }

    /// List all zone origins.
    pub fn zone_names(&self) -> Vec<&DnsName> {
        self.zones.keys().collect()
    }

    /// Number of zones.
    pub fn len(&self) -> usize {
        self.zones.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::SoaData;

    fn make_zone(origin: &str) -> Zone {
        let origin = DnsName::from_str(origin).unwrap();
        Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns1.example.com").unwrap(),
                rname: DnsName::from_str("admin.example.com").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            3600,
        )
    }

    #[test]
    fn test_zone_tree_find() {
        let mut tree = ZoneTree::new();
        tree.insert(make_zone("example.com"));
        tree.insert(make_zone("sub.example.com"));

        // Should find sub.example.com for www.sub.example.com
        let zone = tree.find_zone(&DnsName::from_str("www.sub.example.com").unwrap());
        assert!(zone.is_some());
        assert_eq!(zone.unwrap().origin.to_dotted(), "sub.example.com.");

        // Should find example.com for www.example.com
        let zone = tree.find_zone(&DnsName::from_str("www.example.com").unwrap());
        assert!(zone.is_some());
        assert_eq!(zone.unwrap().origin.to_dotted(), "example.com.");

        // Should return None for unrelated domain
        let zone = tree.find_zone(&DnsName::from_str("www.other.com").unwrap());
        assert!(zone.is_none());
    }

    #[test]
    fn parent_zone_lookup_excludes_exact_zone_and_returns_closest_ancestor() {
        let mut tree = ZoneTree::new();
        tree.insert(make_zone("com"));
        tree.insert(make_zone("example.com"));
        tree.insert(make_zone("child.example.com"));

        assert_eq!(
            tree.find_parent_zone(&DnsName::from_str("child.example.com").unwrap())
                .unwrap()
                .origin,
            DnsName::from_str("example.com").unwrap()
        );
        assert_eq!(
            tree.find_parent_zone(&DnsName::from_str("example.com").unwrap())
                .unwrap()
                .origin,
            DnsName::from_str("com").unwrap()
        );
    }

    #[test]
    fn rfc6672_a_dname_in_the_parent_zone_hides_a_loaded_zone() {
        let name = |text: &str| DnsName::from_str(text).unwrap();
        let mut parent = make_zone("example.com");
        let mut data = Vec::new();
        name("example.net").encode(&mut data);
        parent
            .add_record(crate::protocol::record::ResourceRecord {
                name: name("old.example.com"),
                rtype: crate::protocol::record::RecordType::DNAME,
                rclass: crate::protocol::record::RecordClass::IN,
                ttl: 300,
                rdata: crate::protocol::rdata::RData::Raw {
                    type_code: 39,
                    data,
                },
            })
            .unwrap();
        let mut tree = ZoneTree::new();
        tree.insert(parent);
        assert_eq!(
            tree.zone_with_dname_above(&name("a.b.old.example.com")),
            Some(&name("example.com"))
        );
        for visible in ["old.example.com", "new.example.com", "example.com", "org"] {
            assert_eq!(tree.zone_with_dname_above(&name(visible)), None);
        }
    }

    #[test]
    fn test_zone_tree_insert_remove() {
        let mut tree = ZoneTree::new();
        tree.insert(make_zone("example.com"));
        assert_eq!(tree.len(), 1);

        tree.remove(&DnsName::from_str("example.com").unwrap());
        assert_eq!(tree.len(), 0);
    }
}
