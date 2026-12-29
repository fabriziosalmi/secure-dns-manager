use crate::dnssec::trust_anchor::ValidationStatus;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::sync::OnceLock;
use std::time::Instant;

/// Precomputed wire form of a cached response body: the question section
/// followed by the answer and (for negative entries) authority records,
/// per minimal-responses. Label compression is already resolved against the
/// canonical layout — a 12-byte header with the question starting at byte 12
/// — so the compression pointers inside are valid whenever this blob is
/// placed at buffer offset 12.
///
/// Built once, on the first cache hit for an entry, and reused for every
/// subsequent hit. Only the response header and the record TTLs change
/// between hits, so hits memcpy this blob and patch the TTL fields rather
/// than re-encoding and re-compressing every record from scratch (which
/// profiling showed was ~20% of the cached hot path's CPU).
#[derive(Debug, Clone)]
pub struct CachedWire {
    /// Body bytes: question + answer RRs + authority RRs. TTL fields are
    /// zero placeholders — the sender patches them per hit.
    pub body: Vec<u8>,
    /// Body-relative offsets of each 4-byte TTL field to patch per hit.
    pub ttl_offsets: Vec<u32>,
    /// Answer record count baked into `body`.
    pub an_count: u16,
    /// Authority record count baked into `body` (0 unless kept).
    pub ns_count: u16,
    /// Whether `body` holds DNSSEC authentication records that a DO=0
    /// client must not receive.
    pub has_dnssec_records: bool,
}

/// A cached DNS response entry.
#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// The answer records
    pub answers: Vec<ResourceRecord>,
    /// Authority section records
    pub authority: Vec<ResourceRecord>,
    /// Additional section records
    pub additional: Vec<ResourceRecord>,
    /// Whether this is a negative cache entry (NXDOMAIN or NODATA)
    pub negative: bool,
    /// Original rcode for negative entries (NxDomain vs NoError/NODATA)
    pub negative_rcode: Rcode,
    /// DNSSEC classification established before this answer entered cache.
    /// `None` means the entry was created outside the validated resolver path.
    pub validation_status: Option<ValidationStatus>,
    /// DNS64-synthesized AAAA data whose validating source proofs are no
    /// longer represented by the served answer RRsets.
    pub dns64_synthesized: bool,
    /// Earliest RRSIG expiration (RFC 4034 serial time) among the records
    /// of a validated entry. Past it, the cached validation state no longer
    /// holds and the entry is not served to a validating client.
    pub signatures_expire_at: Option<u32>,
    /// Fingerprint of the active trust anchor set when this entry was
    /// validated (`0` when unvalidated or no trust anchor was active). A
    /// mismatch invalidates cached validation state immediately without
    /// waiting for TTL expiry (REC-004).
    pub trust_anchor_fingerprint: u64,
    /// Optional RFC 7871 EDNS Client Subnet scope returned by upstream.
    pub ecs_scope: Option<crate::protocol::edns::ClientSubnet>,
    /// Original TTL in seconds (as received)
    pub original_ttl: u32,
    /// When this entry was inserted
    pub inserted_at: Instant,
    /// Lazily-built precomputed wire response body (see [`CachedWire`]).
    /// Interior-mutable so it can fill on the first hit while the entry is
    /// shared read-only behind an `Arc`.
    pub wire: OnceLock<CachedWire>,
    /// The same body without DNSSEC authentication records, for DO=0
    /// clients (RFC 4035 section 3.2.1). Built on the first such hit, and
    /// only for an entry that holds such records.
    pub wire_without_dnssec: OnceLock<CachedWire>,
    /// Conservative retained-memory accounting estimate assigned by the
    /// cache on admission. This includes the lazily materialized wire form.
    pub(crate) accounted_bytes: usize,
}

impl CacheEntry {
    /// Estimate retained bytes for the cache's aggregate memory budget.
    /// This is an accounting estimate, not a process-RSS measurement.
    pub(crate) fn estimated_cache_bytes(&self, key: &CacheKey) -> usize {
        use std::mem::{size_of, size_of_val};

        fn name_heap(name: &DnsName) -> usize {
            let mut bytes = size_of_val(name.labels()) + 16;
            for label in name.labels() {
                bytes = bytes.saturating_add(label.capacity() + 16);
            }
            let wire = name.wire_labels();
            bytes = bytes.saturating_add(size_of_val(wire) + 16);
            for label in wire {
                bytes = bytes.saturating_add(label.capacity() + 16);
            }
            bytes
        }

        fn rdata_heap(rdata: &RData) -> usize {
            match rdata {
                RData::A(_) | RData::AAAA(_) => 0,
                RData::NS(name) | RData::CNAME(name) | RData::PTR(name) => name_heap(name),
                RData::MX { exchange, .. } => name_heap(exchange),
                RData::AFSDB { hostname, .. } => name_heap(hostname),
                RData::RT {
                    intermediate_host, ..
                } => name_heap(intermediate_host),
                RData::X25(address) => address.capacity() + 16,
                RData::ISDN {
                    address,
                    subaddress,
                } => {
                    address.capacity()
                        + 16
                        + subaddress.as_ref().map_or(0, |value| value.capacity() + 16)
                }
                RData::SOA(soa) => name_heap(&soa.mname) + name_heap(&soa.rname),
                RData::TXT(strings) => {
                    strings.capacity() * size_of::<Vec<u8>>()
                        + 16
                        + strings
                            .iter()
                            .map(|value| value.capacity() + 16)
                            .sum::<usize>()
                }
                RData::SRV(srv) => name_heap(&srv.target),
                RData::CAA(caa) => caa.tag.capacity() + 16 + caa.value.capacity() + 16,
                RData::HINFO { cpu, os } => cpu.capacity() + 16 + os.capacity() + 16,
                RData::SVCB(svcb) | RData::HTTPS(svcb) => {
                    name_heap(&svcb.target) + svcb.params.capacity() + 16
                }
                RData::Raw { data, .. } => data.capacity() + 16,
            }
        }

        let mut records = self.answers.len() + self.authority.len() + self.additional.len();
        let mut bytes = size_of::<CacheEntry>()
            .saturating_add(size_of::<CacheKey>())
            // Arc control blocks and the hash-table node, plus the shared key
            // and its insertion-order element (up to two per live entry).
            .saturating_add(192)
            .saturating_add(name_heap(&key.name));
        let mut wire_bytes = key.name.wire_len().saturating_add(4);
        let mut stripped_wire_bytes = wire_bytes;
        let mut stripped_records = 0usize;
        let mut has_dnssec_records = false;

        for rrset in [&self.answers, &self.authority, &self.additional] {
            bytes = bytes.saturating_add(rrset.capacity() * size_of::<ResourceRecord>());
            for rr in rrset {
                bytes = bytes
                    .saturating_add(name_heap(&rr.name))
                    .saturating_add(rdata_heap(&rr.rdata));
                let rr_wire = rr
                    .name
                    .wire_len()
                    .saturating_add(10)
                    .saturating_add(rr.rdata.wire_len().unwrap_or(u16::MAX as usize));
                wire_bytes = wire_bytes.saturating_add(rr_wire);
                if is_dnssec_authentication_type(rr.rtype) && rr.rtype != key.rtype {
                    has_dnssec_records = true;
                } else {
                    stripped_wire_bytes = stripped_wire_bytes.saturating_add(rr_wire);
                    stripped_records += 1;
                }
            }
        }
        if has_dnssec_records {
            // CacheEntry::wire_without_dnssec may also be built for DO=0
            // clients; reserve for its body and TTL offsets too.
            wire_bytes = wire_bytes.saturating_add(stripped_wire_bytes);
            records = records.saturating_add(stripped_records);
        }

        // CacheEntry::wire may lazily retain a compressed body and one TTL
        // offset per RR, so reserve for those bytes before the first hit.
        bytes
            .saturating_add(wire_bytes)
            .saturating_add(records * size_of::<u32>() + 16)
    }

    /// `denial_proof` with TTLs adjusted to the remaining time.
    pub fn denial_proof_with_adjusted_ttl(&self) -> Vec<ResourceRecord> {
        let remaining = self.remaining_ttl();
        let mut proof = self.denial_proof();
        for record in &mut proof {
            record.ttl = remaining;
        }
        proof
    }

    /// The NSEC and NSEC3 records of the authority section and the RRSIGs
    /// that cover them: the proof of a wildcard expansion that a positive
    /// entry fetched with DO keeps.
    pub fn denial_proof(&self) -> Vec<ResourceRecord> {
        let is_denial = |rtype: RecordType| matches!(rtype, RecordType::NSEC | RecordType::NSEC3);
        self.authority
            .iter()
            .filter(|record| {
                is_denial(record.rtype)
                    || match &record.rdata {
                        RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
                            crate::dnssec::algorithms::RrsigData::from_rdata(data)
                                .is_some_and(|sig| is_denial(RecordType::from(sig.type_covered)))
                        }
                        _ => false,
                    }
            })
            .cloned()
            .collect()
    }

    /// Whether a cached signature is past its expiration at `now`: RFC 4034
    /// section 3.1.5 makes an RRSIG unusable after its Signature
    /// Expiration, compared in serial number arithmetic (RFC 1982).
    pub fn signatures_expired_at(&self, now: u32) -> bool {
        self.signatures_expire_at
            .is_some_and(|expiration| expiration.wrapping_sub(now) >= 1 << 31)
    }
}

/// DNSSEC record types that authenticate other data (RFC 4035 section 3.2.1):
/// a recursive server removes them for a client without DO unless the client
/// asked for that type explicitly.
pub fn is_dnssec_authentication_type(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::DS
            | RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::DNSKEY
            | RecordType::NSEC3
            | RecordType::Unknown(24 | 25 | 30 | 51 | 59 | 60 | 32768 | 32769)
    )
}

/// The earliest Signature Expiration among the RRSIG records in `records`,
/// ordered by the time left after `now` (RFC 4034 section 3.1.5, serial
/// number arithmetic), or `None` when there is no RRSIG.
pub fn earliest_signature_expiration<'a>(
    records: impl IntoIterator<Item = &'a ResourceRecord>,
    now: u32,
) -> Option<u32> {
    records
        .into_iter()
        .filter_map(|record| match &record.rdata {
            RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
                crate::dnssec::algorithms::RrsigData::from_rdata(data).map(|sig| sig.sig_expiration)
            }
            _ => None,
        })
        .min_by_key(|expiration| expiration.wrapping_sub(now))
}

/// Cache lookup key: (name, type, class, optional ECS prefix)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: DnsName,
    pub rtype: RecordType,
    pub rclass: RecordClass,
    scope: CacheKeyScope,
    /// Optional RFC 7871 `(family, prefix_len, masked_address)` cache partition.
    /// `None` denotes global (non-ECS or `SCOPE=0`) cache entries.
    pub ecs_prefix: Option<(u16, u8, Vec<u8>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CacheKeyScope {
    QueryType,
    NameError,
}

impl CacheKey {
    pub fn new(name: DnsName, rtype: RecordType, rclass: RecordClass) -> Self {
        Self {
            name,
            rtype,
            rclass,
            scope: CacheKeyScope::QueryType,
            ecs_prefix: None,
        }
    }

    /// RFC 2308 negative name errors are cached by QNAME and QCLASS, without
    /// QTYPE. The separate key scope prevents collision with an actual ANY RRset.
    pub fn nxdomain(name: DnsName, rclass: RecordClass) -> Self {
        Self {
            name,
            rtype: RecordType::ANY,
            rclass,
            scope: CacheKeyScope::NameError,
            ecs_prefix: None,
        }
    }

    /// Scope this cache key to an RFC 7871 ECS prefix partition.
    pub fn with_ecs_prefix(mut self, ecs_prefix: Option<(u16, u8, Vec<u8>)>) -> Self {
        self.ecs_prefix = ecs_prefix;
        self
    }
}

impl CacheEntry {
    pub fn new(
        answers: Vec<ResourceRecord>,
        authority: Vec<ResourceRecord>,
        additional: Vec<ResourceRecord>,
        ttl: u32,
        negative: bool,
        negative_rcode: Rcode,
    ) -> Self {
        Self {
            answers,
            authority,
            additional,
            negative,
            negative_rcode,
            validation_status: None,
            dns64_synthesized: false,
            signatures_expire_at: None,
            trust_anchor_fingerprint: 0,
            ecs_scope: None,
            original_ttl: ttl,
            inserted_at: Instant::now(),
            wire: OnceLock::new(),
            wire_without_dnssec: OnceLock::new(),
            accounted_bytes: 0,
        }
    }

    /// Remaining TTL in seconds. Returns 0 if expired.
    pub fn remaining_ttl(&self) -> u32 {
        let elapsed = self.inserted_at.elapsed().as_secs() as u32;
        self.original_ttl.saturating_sub(elapsed)
    }

    /// Whether this entry has expired (past its original TTL).
    pub fn is_expired(&self) -> bool {
        self.remaining_ttl() == 0
    }

    /// Seconds elapsed since this entry's original TTL ran out. Zero if the
    /// entry is still fresh. Used by the serve-stale path to decide whether
    /// an expired entry is still within the operator-configured grace
    /// window (RFC 8767).
    pub fn staleness_secs(&self) -> u32 {
        let elapsed = self.inserted_at.elapsed().as_secs() as u32;
        elapsed.saturating_sub(self.original_ttl)
    }

    /// True when the entry is expired but still within `stale_window_secs`
    /// of its original TTL. `stale_window_secs == 0` disables serve-stale.
    pub fn is_stale_usable(&self, stale_window_secs: u32) -> bool {
        stale_window_secs > 0 && self.is_expired() && self.staleness_secs() <= stale_window_secs
    }

    /// True when the entry is past `original_ttl + stale_window_secs` and
    /// should no longer be kept, even for serve-stale. Also true whenever
    /// the entry is simply expired and stale is disabled.
    pub fn is_past_stale_window(&self, stale_window_secs: u32) -> bool {
        if !self.is_expired() {
            return false;
        }
        stale_window_secs == 0 || self.staleness_secs() > stale_window_secs
    }

    /// Get the answer records with TTLs adjusted to remaining time.
    pub fn answers_with_adjusted_ttl(&self) -> Vec<ResourceRecord> {
        let remaining = self.remaining_ttl();
        self.answers
            .iter()
            .map(|rr| ResourceRecord {
                name: rr.name.clone(),
                rtype: rr.rtype,
                rclass: rr.rclass,
                ttl: remaining,
                rdata: rr.rdata.clone(),
            })
            .collect()
    }

    /// Get the authority records with TTLs adjusted to remaining time.
    pub fn authority_with_adjusted_ttl(&self) -> Vec<ResourceRecord> {
        let remaining = self.remaining_ttl();
        self.authority
            .iter()
            .map(|rr| ResourceRecord {
                name: rr.name.clone(),
                rtype: rr.rtype,
                rclass: rr.rclass,
                ttl: remaining,
                rdata: rr.rdata.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::RData;
    use std::net::Ipv4Addr;

    fn make_a_record(name: &str, ip: Ipv4Addr, ttl: u32) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::A(ip),
        }
    }

    #[test]
    fn test_cache_entry_ttl() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);

        assert!(!entry.is_expired());
        assert!(entry.remaining_ttl() <= 300);
        assert!(entry.remaining_ttl() > 295); // should still be close to 300
    }

    #[test]
    fn test_cache_entry_adjusted_ttl() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);

        let adjusted = entry.answers_with_adjusted_ttl();
        assert_eq!(adjusted.len(), 1);
        assert!(adjusted[0].ttl <= 300);
    }

    #[test]
    fn stale_disabled_evicts_immediately_on_expiry() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let mut entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        // Back-date so the entry is definitely expired.
        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(400);
        assert!(entry.is_expired());
        assert!(!entry.is_stale_usable(0));
        assert!(
            entry.is_past_stale_window(0),
            "stale disabled: past-expiry ⇒ past window"
        );
    }

    #[test]
    fn stale_window_keeps_recently_expired() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let mut entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        // 10 seconds past expiry.
        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(310);
        assert!(entry.is_expired());
        assert!(entry.is_stale_usable(86400));
        assert!(!entry.is_past_stale_window(86400));
    }

    #[test]
    fn stale_window_drops_entries_past_cap() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let mut entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        // Two days past expiry; cap is one day.
        entry.inserted_at =
            std::time::Instant::now() - std::time::Duration::from_secs(300 + 2 * 86400);
        assert!(entry.is_expired());
        assert!(!entry.is_stale_usable(86400));
        assert!(entry.is_past_stale_window(86400));
    }

    #[test]
    fn fresh_entry_never_stale() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        assert!(!entry.is_expired());
        assert!(!entry.is_stale_usable(86400));
        assert!(!entry.is_past_stale_window(86400));
    }

    #[test]
    fn test_cache_key_equality() {
        let k1 = CacheKey::new(
            DnsName::from_str("example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        let k2 = CacheKey::new(
            DnsName::from_str("EXAMPLE.COM").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        assert_eq!(k1, k2); // Case insensitive due to DnsName normalization
    }
}
