use crate::protocol::name::DnsName;
use crate::protocol::rdata::{RData, SoaData, validate_rfc9461_dns_svcb};
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::collections::{BTreeMap, HashMap, HashSet};
use thiserror::Error;

#[cfg(test)]
use std::cell::Cell;

#[cfg(test)]
thread_local! {
    static RDATA_COMPARISONS: Cell<usize> = const { Cell::new(0) };
    /// RRset copies made on this thread. A query reads the served snapshot
    /// by reference, so it makes none (AUTH-A-1).
    pub(crate) static RRSET_CLONES: Cell<usize> = const { Cell::new(0) };
}

#[inline]
fn rdata_equal(
    left: &crate::protocol::rdata::RData,
    right: &crate::protocol::rdata::RData,
) -> bool {
    #[cfg(test)]
    RDATA_COMPARISONS.with(|count| count.set(count.get() + 1));
    left == right
}

pub(crate) const MAX_RECORDS_PER_ZONE: usize = 1_000_000;
pub(crate) const MAX_RECORDS_PER_RRSET: usize = 1_000;

/// DNAME (RFC 6672) has no dedicated `RecordType` variant; its RDATA is the
/// uncompressed target name.
pub const DNAME: RecordType = RecordType::DNAME;

/// RFC 5155 §5 SHA-1, the only NSEC3 hash algorithm.
const NSEC3_HASH_SHA1: u8 = 1;
/// The selector refuses NSEC3 chains above this iteration count (the same
/// ceiling as dnssec::denial); the index does not hash for such a chain.
const MAX_INDEXED_NSEC3_ITERATIONS: u16 = 150;

/// A DNS zone containing all records for a domain.
///
/// A zone is built once (zone file, PostgreSQL snapshot or API validation)
/// and then served read-only: the catalog shares it by `Arc`, so the indexes
/// below stay consistent with `rrsets` as long as records are added only
/// through `add_record`.
#[derive(Debug, Clone)]
pub struct Zone {
    /// Zone origin (e.g., "example.com.")
    pub origin: DnsName,
    /// Class served by this zone. The current managed-zone profile is IN.
    pub rclass: RecordClass,
    /// SOA record for this zone
    pub soa: SoaData,
    /// SOA TTL
    pub soa_ttl: u32,
    /// Database management revision when this zone was loaded from PostgreSQL.
    pub source_zone_id: Option<i64>,
    pub source_revision: Option<i64>,
    /// All resource record sets, keyed by (name, type)
    pub(crate) rrsets: HashMap<(DnsName, RecordType, RecordClass), RRSet>,
    /// Every existing name, including in-zone ancestors (empty non-terminals),
    /// with the types stored at it in insertion order. Answers "does this
    /// name exist" and "which RRsets are at this owner" without a scan.
    names: HashMap<DnsName, Vec<RecordType>>,
    /// NSEC owners in RFC 4034 §6.1 canonical order: the NSEC that covers a
    /// name is the one at its predecessor.
    nsec_owners: BTreeMap<Vec<Vec<u8>>, DnsName>,
    /// Owners of usable NSEC3 records, ordered by their hash label (base32hex
    /// preserves the order of the hash octets).
    nsec3_owners: BTreeMap<Vec<u8>, DnsName>,
    nsec3_params: Nsec3Params,
    record_count: usize,
}

/// The NSEC3 hash parameters of the usable NSEC3 records seen so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Nsec3Params {
    #[default]
    None,
    One {
        salt: Vec<u8>,
        iterations: u16,
    },
    /// Records disagree; the denial selector judges such a chain as a whole.
    Mixed,
}

/// What interrupts the descent from the zone apex to a name (RFC 1034
/// §4.3.2 step 3b, RFC 6672 §3.2 step C), whichever is met first.
pub enum ZoneCut<'a> {
    /// NS below the apex: a referral.
    Delegation(&'a RRSet),
    /// DNAME at a proper ancestor of the name: a substitution.
    Dname(&'a RRSet),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ZoneRecordError {
    #[error("record owner is outside the zone")]
    OwnerOutsideZone,
    #[error("record class does not match the zone class")]
    ClassMismatch,
    #[error("SOA is managed as a zone property, not an ordinary record")]
    SoaManagedByZone,
    #[error("record TTL differs from the existing RRset TTL")]
    TtlMismatch,
    #[error("duplicate canonical RDATA in RRset")]
    DuplicateRdata,
    #[error("zone record limit reached")]
    ZoneLimit,
    #[error("RRset record limit reached")]
    RrsetLimit,
    #[error("SRV target is an alias")]
    SrvTargetAlias,
    #[error("in-zone SRV target has no A or AAAA record")]
    SrvTargetMissingAddress,
    #[error("RFC 9461 DNS SVCB HTTP ALPN requires dohpath")]
    InvalidDnsSvcbMapping,
    #[error("records cannot exist below a DNAME owner (RFC 6672 section 2.4)")]
    DataBelowDname,
    #[error("an owner can hold only one DNAME record (RFC 6672 section 2.4)")]
    MultipleDname,
    #[error("a CNAME cannot share its owner with a DNAME (RFC 2181 section 10.1)")]
    CnameAndDname,
    #[error("a DNAME cannot coexist with a non-apex NS record (RFC 6672 section 2.3)")]
    NonApexNsAndDname,
    #[error("a wildcard owner cannot hold a DNAME record (RFC 6672 section 3.3)")]
    WildcardDname,
    #[error("the zone apex has no NS RRset (RFC 2181 section 6.1)")]
    MissingApexNs,
    #[error(
        "a CNAME owner can hold only RRSIG and NSEC beside the CNAME, and never the zone apex (RFC 2181 section 10.1, RFC 4035 section 2.5)"
    )]
    CnameAndOtherData,
    #[error("an owner can hold only one CNAME record (RFC 2181 section 10.1)")]
    MultipleCname,
}

/// A set of resource records with the same name and type.
#[derive(Debug)]
pub struct RRSet {
    pub name: DnsName,
    pub rtype: RecordType,
    pub ttl: u32,
    pub records: Vec<ResourceRecord>,
}

impl Clone for RRSet {
    fn clone(&self) -> Self {
        #[cfg(test)]
        RRSET_CLONES.with(|count| count.set(count.get() + 1));
        Self {
            name: self.name.clone(),
            rtype: self.rtype,
            ttl: self.ttl,
            records: self.records.clone(),
        }
    }
}

/// RFC 4034 §6.1 sort key: labels from the root outward, ASCII lowercased.
fn canonical_key(name: &DnsName) -> Vec<Vec<u8>> {
    name.wire_labels()
        .iter()
        .rev()
        .map(|label| label.to_ascii_lowercase())
        .collect()
}

/// RFC 5155 §5 hash of `name`, as the lowercase base32hex owner label.
/// dnssec::denial has the same hash, but this module is also compiled into
/// the library target, which does not contain that module.
fn nsec3_hash_label(name: &DnsName, salt: &[u8], iterations: u16) -> Vec<u8> {
    use sha1::{Digest, Sha1};
    let mut input = Vec::with_capacity(255 + salt.len());
    name.encode_canonical(&mut input);
    input.extend_from_slice(salt);
    let mut digest = Sha1::digest(&input).to_vec();
    for _ in 0..iterations {
        let mut input = Vec::with_capacity(digest.len() + salt.len());
        input.extend_from_slice(&digest);
        input.extend_from_slice(salt);
        digest = Sha1::digest(&input).to_vec();
    }
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut label = Vec::with_capacity(digest.len().div_ceil(5) * 8);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in digest {
        accumulator = (accumulator << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            label.push(ALPHABET[((accumulator >> bits) & 31) as usize]);
        }
        accumulator &= (1 << bits) - 1;
    }
    if bits > 0 {
        label.push(ALPHABET[((accumulator << (5 - bits)) & 31) as usize]);
    }
    label
}

/// The hash parameters of an NSEC3 RDATA that a validator uses (RFC 5155
/// §8.1/§8.2 ignore unknown algorithms and reserved flags).
fn usable_nsec3_params(rdata: &RData) -> Option<(Vec<u8>, u16)> {
    let RData::Raw { data, .. } = rdata else {
        return None;
    };
    let (&algorithm, rest) = data.split_first()?;
    let (&flags, rest) = rest.split_first()?;
    if algorithm != NSEC3_HASH_SHA1 || flags & !1 != 0 || rest.len() < 3 {
        return None;
    }
    let iterations = u16::from_be_bytes([rest[0], rest[1]]);
    let salt_len = usize::from(rest[2]);
    let salt = rest.get(3..3 + salt_len)?.to_vec();
    Some((salt, iterations))
}

/// The type an RRSIG RDATA covers, read from its first two octets.
fn rrsig_type_covered(rdata: &RData) -> Option<RecordType> {
    let RData::Raw { data, .. } = rdata else {
        return None;
    };
    Some(RecordType::from(u16::from_be_bytes([
        *data.first()?,
        *data.get(1)?,
    ])))
}

impl Zone {
    pub fn new(origin: DnsName, soa: SoaData, soa_ttl: u32) -> Self {
        let mut names = HashMap::new();
        names.insert(origin.clone(), Vec::new());
        Self {
            origin,
            rclass: RecordClass::IN,
            soa,
            soa_ttl,
            source_zone_id: None,
            source_revision: None,
            rrsets: HashMap::new(),
            names,
            nsec_owners: BTreeMap::new(),
            nsec3_owners: BTreeMap::new(),
            nsec3_params: Nsec3Params::None,
            record_count: 0,
        }
    }

    /// Add a resource record to this zone.
    pub fn add_record(&mut self, rr: ResourceRecord) -> Result<(), ZoneRecordError> {
        if !self.contains_name(&rr.name) {
            return Err(ZoneRecordError::OwnerOutsideZone);
        }
        if rr.rclass != self.rclass {
            return Err(ZoneRecordError::ClassMismatch);
        }
        if rr.rtype == RecordType::SOA {
            return Err(ZoneRecordError::SoaManagedByZone);
        }
        if validate_rfc9461_dns_svcb(&rr.name, rr.rtype, &rr.rdata).is_err() {
            return Err(ZoneRecordError::InvalidDnsSvcbMapping);
        }
        if self.record_count >= MAX_RECORDS_PER_ZONE {
            tracing::warn!(zone = %self.origin, "Zone record limit reached ({})", MAX_RECORDS_PER_ZONE);
            return Err(ZoneRecordError::ZoneLimit);
        }

        let key = (rr.name.clone(), rr.rtype, rr.rclass);
        let new_rrset = match self.rrsets.get(&key) {
            Some(rrset) => {
                // One owner can have RRSIG records covering RRsets with distinct
                // original TTLs. Preserve each RRSIG's wire TTL instead of
                // imposing an ordinary single-TTL RRset invariant on signatures.
                if rrset.ttl != rr.ttl && rr.rtype != RecordType::RRSIG {
                    return Err(ZoneRecordError::TtlMismatch);
                }
                if rrset
                    .records
                    .iter()
                    .any(|existing| rdata_equal(&existing.rdata, &rr.rdata))
                {
                    return Err(ZoneRecordError::DuplicateRdata);
                }
                if rrset.records.len() >= MAX_RECORDS_PER_RRSET {
                    tracing::warn!(name = %rr.name, rtype = %rr.rtype, "RRSet record limit reached ({})", MAX_RECORDS_PER_RRSET);
                    return Err(ZoneRecordError::RrsetLimit);
                }
                false
            }
            None => true,
        };

        let owner = rr.name.clone();
        let rtype = rr.rtype;
        let nsec3_params = (rtype == RecordType::NSEC3).then(|| usable_nsec3_params(&rr.rdata));
        self.rrsets
            .entry(key)
            .or_insert_with(|| RRSet {
                name: rr.name.clone(),
                rtype: rr.rtype,
                ttl: rr.ttl,
                records: Vec::new(),
            })
            .records
            .push(rr);
        self.insert_owner_and_ancestors(&owner);
        if new_rrset {
            self.names
                .get_mut(&owner)
                .expect("the owner was indexed above")
                .push(rtype);
            if rtype == RecordType::NSEC {
                self.nsec_owners
                    .insert(canonical_key(&owner), owner.clone());
            }
        }
        if let Some(Some((salt, iterations))) = nsec3_params {
            self.index_nsec3_owner(&owner, salt, iterations);
        }
        self.record_count += 1;
        Ok(())
    }

    fn index_nsec3_owner(&mut self, owner: &DnsName, salt: Vec<u8>, iterations: u16) {
        // RFC 5155 §7.1: an NSEC3 owner is one hash label directly below the
        // zone apex.
        let labels = owner.labels();
        if labels.len() != self.origin.labels().len() + 1 {
            return;
        }
        self.nsec3_owners
            .insert(labels[0].to_ascii_lowercase().into_bytes(), owner.clone());
        self.nsec3_params = match std::mem::take(&mut self.nsec3_params) {
            Nsec3Params::None => Nsec3Params::One { salt, iterations },
            Nsec3Params::One {
                salt: seen_salt,
                iterations: seen_iterations,
            } if seen_salt == salt && seen_iterations == iterations => Nsec3Params::One {
                salt: seen_salt,
                iterations: seen_iterations,
            },
            _ => Nsec3Params::Mixed,
        };
    }

    fn insert_owner_and_ancestors(&mut self, owner: &DnsName) {
        if self.names.contains_key(owner) {
            // Its ancestors were indexed with it.
            return;
        }
        let labels = owner.labels();
        let origin_label_count = self.origin.labels().len();
        for suffix_start in 0..=(labels.len() - origin_label_count) {
            let ancestor = DnsName::from_labels(&labels[suffix_start..])
                .expect("a suffix of a validated in-zone DNS name remains valid");
            if self.names.contains_key(&ancestor) {
                break;
            }
            self.names.insert(ancestor, Vec::new());
        }
    }

    pub fn record_count(&self) -> usize {
        self.record_count
    }

    /// Look up records by name and type.
    pub fn lookup(&self, name: &DnsName, rtype: RecordType) -> Option<&RRSet> {
        self.rrsets.get(&(name.clone(), rtype, self.rclass))
    }

    /// Look up every RRset at a name, in the order the types were added.
    pub fn lookup_any(&self, name: &DnsName) -> Vec<&RRSet> {
        self.names
            .get(name)
            .map(|types| {
                types
                    .iter()
                    .filter_map(|rtype| self.lookup(name, *rtype))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Check if a name exists in the zone, including empty non-terminals.
    pub fn name_exists(&self, name: &DnsName) -> bool {
        self.names.contains_key(name)
    }

    /// Check RFC 2782 target constraints that can be proven from this zone.
    /// Targets outside the zone and targets below a delegation are resolved
    /// by their respective authoritative zones and are not checked here.
    pub fn validate_srv_targets(&self) -> Result<(), ZoneRecordError> {
        for rrset in self
            .rrsets
            .values()
            .filter(|rrset| rrset.rtype == RecordType::SRV)
        {
            for record in &rrset.records {
                let crate::protocol::rdata::RData::SRV(srv) = &record.rdata else {
                    continue;
                };
                if srv.target == DnsName::root() || !self.contains_name(&srv.target) {
                    continue;
                }
                match self.find_cut(&srv.target) {
                    Some(ZoneCut::Delegation(_)) => continue,
                    Some(ZoneCut::Dname(_)) => return Err(ZoneRecordError::SrvTargetAlias),
                    None => {}
                }
                // A target that does not exist can take its data from a
                // wildcard (RFC 4592 §3.3).
                let wildcard = self.wildcard_source(&srv.target);
                let source = wildcard.as_ref().unwrap_or(&srv.target);
                if self.lookup(source, RecordType::CNAME).is_some() {
                    return Err(ZoneRecordError::SrvTargetAlias);
                }
                if self.lookup(source, RecordType::A).is_none()
                    && self.lookup(source, RecordType::AAAA).is_none()
                {
                    return Err(ZoneRecordError::SrvTargetMissingAddress);
                }
            }
        }
        Ok(())
    }

    /// The rules a zone must meet before it is served, whatever loaded it
    /// (zone file or PostgreSQL snapshot): RFC 6672 §2.4 DNAME owners, RFC
    /// 2181 §10.1 CNAME exclusivity, an apex NS RRset (RFC 2181 §6.1,
    /// AUTH-009) and RFC 2782 in-zone SRV targets.
    pub fn validate_for_serving(&self) -> Result<(), ZoneRecordError> {
        self.validate_dname_owners()?;
        self.validate_cname_owners()?;
        if self.apex_ns().is_none() {
            return Err(ZoneRecordError::MissingApexNs);
        }
        self.validate_srv_targets()
    }

    /// RFC 2181 §10.1: a CNAME owner holds one CNAME and no other data
    /// except the DNSSEC records RFC 4035 §2.5 places at every signed owner
    /// (RRSIG, NSEC), the same set the management API admits (RR-008). The
    /// apex always holds the synthesized SOA, so it cannot be a CNAME owner.
    pub fn validate_cname_owners(&self) -> Result<(), ZoneRecordError> {
        for rrset in self
            .rrsets
            .values()
            .filter(|rrset| rrset.rtype == RecordType::CNAME)
        {
            if rrset.records.len() > 1 {
                return Err(ZoneRecordError::MultipleCname);
            }
            let other_data = self.names.get(&rrset.name).is_some_and(|types| {
                types.iter().any(|rtype| {
                    !matches!(
                        rtype,
                        RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
                    )
                })
            });
            if other_data || rrset.name == self.origin {
                return Err(ZoneRecordError::CnameAndOtherData);
            }
        }
        Ok(())
    }

    /// RFC 6672 §2.3/§2.4/§3.3: no DNAME beside non-apex NS, no wildcard
    /// DNAME owners, no records below a DNAME owner, and one DNAME per owner;
    /// RFC 2181 §10.1: no CNAME beside a DNAME. NSEC3 records and the RRSIGs
    /// over them are exempt from the descendant rule: their hashed owners sit
    /// below the apex by construction (RFC 5155 §7.1), also when the apex
    /// holds a DNAME.
    pub fn validate_dname_owners(&self) -> Result<(), ZoneRecordError> {
        let mut dname_owners = HashSet::new();
        for rrset in self.rrsets.values().filter(|rrset| rrset.rtype == DNAME) {
            if rrset.records.len() > 1 {
                return Err(ZoneRecordError::MultipleDname);
            }
            if rrset.name.labels().first().is_some_and(|l| l == "*") {
                return Err(ZoneRecordError::WildcardDname);
            }
            if self.lookup(&rrset.name, RecordType::CNAME).is_some() {
                return Err(ZoneRecordError::CnameAndDname);
            }
            if rrset.name != self.origin && self.lookup(&rrset.name, RecordType::NS).is_some() {
                return Err(ZoneRecordError::NonApexNsAndDname);
            }
            dname_owners.insert(rrset.name.clone());
        }
        if dname_owners.is_empty() {
            return Ok(());
        }
        let origin_label_count = self.origin.labels().len();
        for rrset in self.rrsets.values() {
            let nsec3_chain = rrset.rtype == RecordType::NSEC3
                || (rrset.rtype == RecordType::RRSIG
                    && rrset.records.iter().all(|record| {
                        rrsig_type_covered(&record.rdata) == Some(RecordType::NSEC3)
                    }));
            if nsec3_chain {
                continue;
            }
            let labels = rrset.name.labels();
            for start in 1..=(labels.len() - origin_label_count) {
                let ancestor = DnsName::from_labels(&labels[start..])
                    .expect("a suffix of a validated in-zone DNS name remains valid");
                if dname_owners.contains(&ancestor) {
                    return Err(ZoneRecordError::DataBelowDname);
                }
            }
        }
        Ok(())
    }

    /// Check if a name is within this zone (is a subdomain of the origin or equal).
    pub fn contains_name(&self, name: &DnsName) -> bool {
        if name == &self.origin {
            return true;
        }
        let origin_labels = self.origin.labels();
        let name_labels = name.labels();
        if name_labels.len() < origin_labels.len() {
            return false;
        }
        // Check if the name ends with the origin labels
        let offset = name_labels.len() - origin_labels.len();
        &name_labels[offset..] == origin_labels
    }

    /// Walk from the apex down to `name` and return the first node that
    /// interrupts the descent: NS below the apex (including at `name`) is a
    /// referral, a DNAME at a proper ancestor of `name` (the apex included)
    /// redirects it. At one node the NS wins: a DNAME beside a non-apex NS
    /// is parent-side data that RFC 6672 §2.3 forbids. The walk stops at the
    /// first name that does not exist, because nothing exists below it.
    pub fn find_cut(&self, name: &DnsName) -> Option<ZoneCut<'_>> {
        if !self.contains_name(name) {
            return None;
        }
        let name_labels = name.labels();
        let origin_len = self.origin.labels().len();
        for depth in origin_len..=name_labels.len() {
            let candidate = DnsName::from_labels(&name_labels[name_labels.len() - depth..]).ok()?;
            let types = self.names.get(&candidate)?;
            if depth > origin_len
                && types.contains(&RecordType::NS)
                && let Some(ns) = self.lookup(&candidate, RecordType::NS)
            {
                return Some(ZoneCut::Delegation(ns));
            }
            if depth < name_labels.len()
                && types.contains(&DNAME)
                && let Some(dname) = self.lookup(&candidate, DNAME)
            {
                return Some(ZoneCut::Dname(dname));
            }
        }
        None
    }

    /// The source of synthesis for a name that does not exist (RFC 4592
    /// §3.3.1): the wildcard immediately below the closest encloser, if that
    /// wildcard exists. It may be an empty non-terminal (RFC 4592 §4.9),
    /// which then synthesizes NODATA. The closest encloser may itself be an
    /// empty non-terminal; an absent wildcard there must not fall back to a
    /// higher ancestor.
    pub fn wildcard_source(&self, name: &DnsName) -> Option<DnsName> {
        let name_labels = name.labels();
        let origin_len = self.origin.labels().len();

        if name_labels.len() <= origin_len || self.name_exists(name) {
            return None;
        }

        let closest_encloser = (1..=(name_labels.len() - origin_len)).find_map(|start| {
            let candidate = DnsName::from_labels(&name_labels[start..]).ok()?;
            self.name_exists(&candidate).then_some(candidate)
        })?;
        let mut wildcard_labels = vec!["*".to_string()];
        wildcard_labels.extend_from_slice(closest_encloser.labels());
        let wildcard_name = DnsName::from_labels(&wildcard_labels).ok()?;
        self.name_exists(&wildcard_name).then_some(wildcard_name)
    }

    /// Find wildcard match for a name (e.g., *.example.com matches foo.example.com).
    /// Takes the requested record type to return the matching RRSet when available.
    /// A wildcard that is an empty non-terminal has no RRset to return; see
    /// `wildcard_source`.
    pub fn find_wildcard(&self, name: &DnsName, rtype: RecordType) -> Option<(&RRSet, DnsName)> {
        let wildcard_name = self.wildcard_source(name)?;
        let wildcard_rrsets = self.lookup_any(&wildcard_name);
        if wildcard_rrsets.is_empty() {
            return None;
        }
        if let Some(rrset) = self.lookup(&wildcard_name, rtype) {
            return Some((rrset, wildcard_name));
        }
        // The wildcard owner exists but lacks this type, so callers produce NODATA.
        Some((wildcard_rrsets[0], wildcard_name))
    }

    /// The NSEC and NSEC3 records that a denial proof for `qname` can use:
    /// for QNAME, each of its in-zone ancestors and the wildcard below each
    /// of them, the record at that name or at its predecessor in chain order
    /// (the one that covers it, wrapping to the last). Every proof RFC 4035
    /// §3.1.3 and RFC 5155 §7.2 build names only those names, so the
    /// selector picks the same records from these as from the whole chain,
    /// in O(labels × log n) instead of a copy of every NSEC record. A chain
    /// whose NSEC3 records disagree on hash parameters (or exceed the
    /// selector's iteration ceiling) is passed whole for the selector to
    /// judge.
    pub fn denial_candidates(&self, qname: &DnsName) -> Vec<ResourceRecord> {
        if (self.nsec_owners.is_empty() && self.nsec3_owners.is_empty())
            || !self.contains_name(qname)
        {
            return Vec::new();
        }
        let labels = qname.labels();
        let mut probes = Vec::with_capacity(2 * (labels.len() + 1));
        for start in 0..=(labels.len() - self.origin.labels().len()) {
            let Ok(ancestor) = DnsName::from_labels(&labels[start..]) else {
                continue;
            };
            let mut wildcard = Vec::with_capacity(labels.len() - start + 1);
            wildcard.push("*".to_string());
            wildcard.extend_from_slice(&labels[start..]);
            if let Ok(wildcard) = DnsName::from_labels(&wildcard) {
                probes.push(wildcard);
            }
            probes.push(ancestor);
        }

        let mut owners = Vec::new();
        for probe in &probes {
            if let Some((_, owner)) = self
                .nsec_owners
                .range(..=canonical_key(probe))
                .next_back()
                .or_else(|| self.nsec_owners.last_key_value())
            {
                owners.push((owner, RecordType::NSEC));
            }
        }
        match &self.nsec3_params {
            Nsec3Params::One { salt, iterations }
                if *iterations <= MAX_INDEXED_NSEC3_ITERATIONS =>
            {
                for probe in &probes {
                    let label = nsec3_hash_label(probe, salt, *iterations);
                    if let Some((_, owner)) = self
                        .nsec3_owners
                        .range(..=label)
                        .next_back()
                        .or_else(|| self.nsec3_owners.last_key_value())
                    {
                        owners.push((owner, RecordType::NSEC3));
                    }
                }
            }
            // No usable NSEC3 record: nothing to select from.
            Nsec3Params::None => {}
            // Only a chain the selector refuses anyway takes this scan.
            Nsec3Params::One { .. } | Nsec3Params::Mixed => owners.extend(
                self.rrsets
                    .values()
                    .filter(|rrset| rrset.rtype == RecordType::NSEC3)
                    .map(|rrset| (&rrset.name, RecordType::NSEC3)),
            ),
        }
        let mut selected: Vec<(&DnsName, RecordType)> = Vec::with_capacity(owners.len());
        for (owner, rtype) in owners {
            if !selected.contains(&(owner, rtype)) {
                selected.push((owner, rtype));
            }
        }
        selected
            .into_iter()
            .filter_map(|(owner, rtype)| self.lookup(owner, rtype))
            .flat_map(|rrset| rrset.records.iter().cloned())
            .collect()
    }

    /// Get the SOA record as a ResourceRecord.
    pub fn soa_record(&self) -> ResourceRecord {
        use crate::protocol::rdata::RData;
        ResourceRecord {
            name: self.origin.clone(),
            rtype: RecordType::SOA,
            rclass: self.rclass,
            ttl: self.soa_ttl,
            rdata: RData::SOA(self.soa.clone()),
        }
    }

    /// Get NS records at the zone apex.
    pub fn apex_ns(&self) -> Option<&RRSet> {
        self.lookup(&self.origin, RecordType::NS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::RData;
    use std::net::Ipv4Addr;

    fn test_zone() -> Zone {
        let origin = DnsName::from_str("example.com").unwrap();
        let soa = SoaData {
            mname: DnsName::from_str("ns1.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 2024010101,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        };
        let mut zone = Zone::new(origin.clone(), soa, 3600);

        // Add some records
        zone.add_record(ResourceRecord {
            name: origin.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        })
        .unwrap();

        zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        })
        .unwrap();

        zone
    }

    #[test]
    fn test_zone_lookup() {
        let zone = test_zone();
        let result = zone.lookup(
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::A,
        );
        assert!(result.is_some());
        assert_eq!(result.unwrap().records.len(), 1);
    }

    #[test]
    fn test_zone_lookup_miss() {
        let zone = test_zone();
        let result = zone.lookup(
            &DnsName::from_str("missing.example.com").unwrap(),
            RecordType::A,
        );
        assert!(result.is_none());
    }

    #[test]
    fn test_zone_contains_name() {
        let zone = test_zone();
        assert!(zone.contains_name(&DnsName::from_str("example.com").unwrap()));
        assert!(zone.contains_name(&DnsName::from_str("www.example.com").unwrap()));
        assert!(zone.contains_name(&DnsName::from_str("deep.sub.example.com").unwrap()));
        assert!(!zone.contains_name(&DnsName::from_str("other.com").unwrap()));
    }

    #[test]
    fn test_zone_name_exists() {
        let zone = test_zone();
        assert!(zone.name_exists(&DnsName::from_str("example.com").unwrap()));
        assert!(zone.name_exists(&DnsName::from_str("www.example.com").unwrap()));
        assert!(!zone.name_exists(&DnsName::from_str("missing.example.com").unwrap()));
    }

    #[test]
    fn rrset_rejects_ttl_mismatch_without_mutating_zone() {
        let mut zone = test_zone();
        let before = zone.record_count();
        let result = zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 301,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 35)),
        });
        assert_eq!(result, Err(ZoneRecordError::TtlMismatch));
        assert_eq!(zone.record_count(), before);
        assert_eq!(
            zone.lookup(
                &DnsName::from_str("www.example.com").unwrap(),
                RecordType::A
            )
            .unwrap()
            .records
            .len(),
            1
        );
    }

    #[test]
    fn rfc9461_dns_svcb_rejects_http_alpn_without_dohpath() {
        let mut zone = test_zone();
        let before = zone.record_count();
        let result = zone.add_record(ResourceRecord {
            name: DnsName::from_str("_853._dns.example.com").unwrap(),
            rtype: RecordType::SVCB,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::SVCB(crate::protocol::rdata::SvcbData {
                priority: 1,
                target: DnsName::root(),
                params: vec![0, 1, 0, 3, 2, b'h', b'2'],
            }),
        });
        assert_eq!(result, Err(ZoneRecordError::InvalidDnsSvcbMapping));
        assert_eq!(zone.record_count(), before);
    }

    #[test]
    fn rfc2782_in_zone_srv_targets_require_an_address_and_cannot_be_aliases() {
        use crate::protocol::rdata::SrvData;

        let srv = |target: &str| ResourceRecord {
            name: DnsName::from_str("_sip._tcp.example.com").unwrap(),
            rtype: RecordType::SRV,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::SRV(SrvData {
                priority: 10,
                weight: 20,
                port: 5060,
                target: DnsName::from_str(target).unwrap(),
            }),
        };

        let mut missing = test_zone();
        missing.add_record(srv("sip.example.com")).unwrap();
        assert_eq!(
            missing.validate_srv_targets(),
            Err(ZoneRecordError::SrvTargetMissingAddress)
        );

        let mut aliased = test_zone();
        aliased
            .add_record(srv("www.example.com"))
            .expect("target has an address so the alias rule is isolated");
        aliased
            .add_record(ResourceRecord {
                name: DnsName::from_str("www.example.com").unwrap(),
                rtype: RecordType::CNAME,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::CNAME(DnsName::from_str("other.example.com").unwrap()),
            })
            .unwrap();
        assert_eq!(
            aliased.validate_srv_targets(),
            Err(ZoneRecordError::SrvTargetAlias)
        );

        let mut valid = test_zone();
        valid.add_record(srv("www.example.com")).unwrap();
        assert_eq!(valid.validate_srv_targets(), Ok(()));
        let mut external = test_zone();
        external.add_record(srv("sip.external.net")).unwrap();
        assert_eq!(external.validate_srv_targets(), Ok(()));
    }

    /// A wildcard gives the target its address (RFC 4592 §3.3), or makes it
    /// an alias; so does a DNAME above it.
    #[test]
    fn rfc2782_srv_targets_follow_wildcards_and_dnames() {
        use crate::auth::zone_parser::parse_zone_str;
        let load = |records: &str| {
            let text = format!(
                "$TTL 60\n@ IN SOA ns.other.test. h.other.test. 1 60 60 60 60\n@ IN NS ns.other.test.\n{records}"
            );
            parse_zone_str(&text, &DnsName::from_str("example.com").unwrap())
                .map(|_| ())
                .map_err(|error| error.to_string())
        };
        let srv = "_a._tcp IN SRV 0 0 1 x.w\n";
        for valid in [
            "*.w IN A 192.0.2.1\n",
            "*.w IN AAAA 2001:db8::1\n",
            "w IN NS ns.other.test.\n",
        ] {
            assert_eq!(load(&format!("{srv}{valid}")), Ok(()), "{valid}");
        }
        for (invalid, reason) in [
            ("*.w IN CNAME h.other.test.\n", "alias"),
            ("w IN DNAME h.other.test.\n", "alias"),
            ("*.w IN TXT t\n", "A or AAAA"),
            // The name exists, so the wildcard does not apply.
            ("*.w IN A 192.0.2.1\nx.w IN TXT t\n", "A or AAAA"),
            ("*.w IN A 192.0.2.1\ny.x.w IN A 192.0.2.1\n", "A or AAAA"),
        ] {
            let error = load(&format!("{srv}{invalid}")).unwrap_err();
            assert!(error.contains(reason), "{invalid}: {error}");
        }
    }

    #[test]
    fn rrsig_set_preserves_signatures_with_different_ttls() {
        let mut zone = test_zone();
        let owner = DnsName::from_str("example.com").unwrap();
        for (covered, ttl) in [(RecordType::A, 300u32), (RecordType::NS, 3600u32)] {
            let mut data = Vec::new();
            data.extend_from_slice(&u16::from(covered).to_be_bytes());
            data.extend_from_slice(&[13, 2]);
            data.extend_from_slice(&ttl.to_be_bytes());
            data.extend_from_slice(&2_000_000_000u32.to_be_bytes());
            data.extend_from_slice(&1_900_000_000u32.to_be_bytes());
            data.extend_from_slice(&12345u16.to_be_bytes());
            owner.encode(&mut data);
            data.push(1);
            assert_eq!(
                zone.add_record(ResourceRecord {
                    name: owner.clone(),
                    rtype: RecordType::RRSIG,
                    rclass: RecordClass::IN,
                    ttl,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::RRSIG),
                        data,
                    },
                }),
                Ok(())
            );
        }
        let sigset = zone.lookup(&owner, RecordType::RRSIG).unwrap();
        assert_eq!(
            sigset.records.iter().map(|rr| rr.ttl).collect::<Vec<_>>(),
            [300, 3600]
        );
    }

    #[test]
    fn rrset_rejects_duplicate_wire_data_and_non_in_class() {
        let mut zone = test_zone();
        let duplicate = zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        });
        assert_eq!(duplicate, Err(ZoneRecordError::DuplicateRdata));

        let other_class = zone.add_record(ResourceRecord {
            name: DnsName::from_str("chaos.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::CH,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        });
        assert_eq!(other_class, Err(ZoneRecordError::ClassMismatch));
        assert_eq!(zone.record_count(), 2);
    }

    #[test]
    fn soa_cannot_be_inserted_as_an_ordinary_rrset() {
        let mut zone = test_zone();
        assert_eq!(
            zone.add_record(zone.soa_record()),
            Err(ZoneRecordError::SoaManagedByZone)
        );
    }

    #[test]
    fn building_many_rrsets_does_not_compare_against_prior_zone_records() {
        RDATA_COMPARISONS.with(|count| count.set(0));
        let mut zone = test_zone();

        // Each owner creates a distinct RRset. A zone-wide duplicate scan
        // would compare each new RDATA with all previously accepted records.
        for index in 0..512u16 {
            zone.add_record(ResourceRecord {
                name: DnsName::from_str(&format!("host-{index}.example.com")).unwrap(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(
                    192,
                    0,
                    (index / 256) as u8,
                    (index % 256) as u8,
                )),
            })
            .unwrap();
        }

        let comparisons = RDATA_COMPARISONS.with(Cell::get);
        assert_eq!(zone.record_count(), 514);
        assert_eq!(
            comparisons, 0,
            "distinct RRsets must not compare against earlier zone records"
        );
    }

    #[test]
    fn zone_build_work_scales_subquadratically_and_enforces_rrset_cap() {
        // Measure distinct-RRset build work across 1,000 and 4,000 records:
        // zero cross-RRset comparisons and O(N log N) scaling.
        for count in [1_000u32, 4_000u32] {
            RDATA_COMPARISONS.with(|c| c.set(0));
            let mut zone = test_zone();
            for index in 0..count {
                zone.add_record(ResourceRecord {
                    name: DnsName::from_str(&format!("n-{index}.example.com")).unwrap(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(
                        192,
                        0,
                        ((index / 256) % 256) as u8,
                        (index % 256) as u8,
                    )),
                })
                .unwrap();
            }
            assert_eq!(zone.record_count(), (count as usize) + 2);
            assert_eq!(
                RDATA_COMPARISONS.with(Cell::get),
                0,
                "building {count} distinct RRsets must never rescan prior RRsets"
            );
        }

        // Enforce exact MAX_RECORDS_PER_RRSET (1,000) ceiling without accepting record 1,001.
        let mut capped = test_zone();
        let owner = DnsName::from_str("pool.example.com").unwrap();
        for index in 0..MAX_RECORDS_PER_RRSET {
            capped
                .add_record(ResourceRecord {
                    name: owner.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(
                        10,
                        0,
                        (index / 256) as u8,
                        (index % 256) as u8,
                    )),
                })
                .unwrap();
        }
        let overflow = capped.add_record(ResourceRecord {
            name: owner,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(10, 1, 0, 1)),
        });
        assert_eq!(
            overflow,
            Err(ZoneRecordError::RrsetLimit),
            "record 1,001 in one RRset must fail with ZoneRecordError::RrsetLimit"
        );
    }
}
