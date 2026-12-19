use crate::cache::CacheStore;
use crate::cache::entry::{CacheEntry, CacheKey};
use crate::config::{ForwardZoneConfig, ForwardZoneTransport};
use crate::dnssec::DnssecValidator;
use crate::dnssec::algorithms::{DnskeyData, RrsigData};
use crate::dnssec::anchor_update::PersistentTrustAnchorStore;
use crate::dnssec::chain::{
    self, ChainValidationError, SignedRrset, authenticate_child_dnskey_rrset,
};
use crate::dnssec::trust_anchor::{TrustAnchor, ValidationStatus, root_trust_anchors};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use crate::resolver::tcp_pool::TcpUpstreamPool;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

/// Compiled upstream transport for a per-domain forward zone.
enum ForwardZoneTarget {
    Plain(Vec<SocketAddr>),
    Dot(Vec<super::dot_upstream::DotUpstreamTarget>),
    Doh(Vec<super::doh_upstream::DohUpstreamTarget>),
    Doq(Vec<super::doq_upstream::DoqUpstreamTarget>),
}

/// A parsed forward zone: zone apex → upstream transport.
struct ForwardZone {
    /// Zone apex. A query matches it when the QNAME is the apex or lies
    /// below it on a label boundary (RFC 1034 §3.1).
    zone: DnsName,
    /// Upstream DNS transport for this zone.
    target: ForwardZoneTarget,
}

/// Bounded RFC 8109 primed root server set with TTL expiration.
struct PrimedRootHints {
    servers: Vec<SocketAddr>,
    expires_at: Instant,
}

const MAX_PRIMED_ROOT_SERVERS: usize = 32;
const MIN_PRIMED_ROOT_TTL_SECS: u64 = 300;
const MAX_PRIMED_ROOT_TTL_SECS: u64 = 86_400;

fn is_usable_root_glue_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && v6.to_ipv4_mapped().is_none()
        }
    }
}

/// The main recursive resolver.
#[derive(Clone)]
pub struct Resolver {
    inner: Arc<ResolverInner>,
}

tokio::task_local! {
    static SUPPRESS_FAILURE_CACHE: bool;
}

fn failure_cache_suppressed() -> bool {
    SUPPRESS_FAILURE_CACHE
        .try_with(|flag| *flag)
        .unwrap_or(false)
}

fn compute_trust_anchor_fingerprint(anchors: &[TrustAnchor]) -> u64 {
    if anchors.is_empty() {
        return 0;
    }
    let mut items: Vec<(u16, u8, String)> = anchors
        .iter()
        .map(|ta| {
            (
                ta.key_tag,
                u8::from(ta.algorithm),
                ta.digest_hex.to_ascii_uppercase(),
            )
        })
        .collect();
    items.sort();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (tag, alg, digest) in items {
        for byte in tag.to_be_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= u64::from(alg);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        for byte in digest.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if hash == 0 { 1 } else { hash }
}

const DEFAULT_FAILURE_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_FAILURE_CACHE_ENTRIES: usize = 4096;

struct ResolverInner {
    cache: CacheStore,
    delegation_cache: super::iterator::DelegationCache,
    /// RFC 2308 §7 bounded short-lived SERVFAIL/timeout failure cache.
    failure_cache: parking_lot::Mutex<HashMap<CacheKey, Instant>>,
    failure_cache_ttl: Duration,
    /// Tracks `cache.invalidation_epoch()` under an async lock so concurrent
    /// callers never observe pre-flush auxiliary caches while clearing runs.
    last_flush_epoch: tokio::sync::Mutex<u64>,
    forwarders: Vec<SocketAddr>,
    /// RFC 7858 DNS-over-TLS upstream targets with strict PKIX hostname verification.
    /// When non-empty, global forwarding uses TLS exclusively (no silent plaintext fallback).
    dot_forwarders: Vec<super::dot_upstream::DotUpstreamTarget>,
    /// RFC 8484 DNS-over-HTTPS upstream targets with strict PKIX hostname verification.
    doh_forwarders: Vec<super::doh_upstream::DohUpstreamTarget>,
    /// RFC 9250 DNS-over-QUIC upstream targets with strict TLS 1.3 PKIX verification.
    doq_forwarders: Vec<super::doq_upstream::DoqUpstreamTarget>,
    root_hints: Vec<SocketAddr>,
    primed_root_hints: arc_swap::ArcSwapOption<PrimedRootHints>,
    max_depth: u8,
    qname_minimization: bool,
    query_timeout: Duration,
    dnssec_validator: DnssecValidator,
    dnssec_keys: RwLock<HashMap<DnsName, CachedDnssecKeys>>,
    trust_anchors: Vec<TrustAnchor>,
    trust_anchor_store: Option<Arc<PersistentTrustAnchorStore>>,
    /// TTL sent to clients when we return a stale answer (RFC 8767 §5
    /// recommends a small value — default 30 s — so clients re-query
    /// soon and pick up fresh data once upstream recovers).
    stale_answer_ttl: u32,
    /// Bounded failure recheck state for stale-answer refresh attempts.
    stale_refresh_rechecks: Mutex<HashMap<CacheKey, StaleRefreshRecheck>>,
    /// Reusable bounded connections for UDP-truncated upstream queries.
    tcp_upstream_pool: TcpUpstreamPool,
    /// Per-domain forwarding rules (longest suffix match wins).
    forward_zones: Vec<ForwardZone>,
    /// DNS64 (RFC 6147) synthesis prefix; `None` disables synthesis.
    dns64_prefix: Option<Dns64Prefix>,
    /// Configured DNS64 exclusion ranges. The IPv4-mapped range is mandatory.
    dns64_excluded_prefixes: Vec<Dns64ExclusionPrefix>,
    /// Shared lock-free runtime metrics registry.
    telemetry: Arc<crate::telemetry::MetricsRegistry>,
}

/// RFC 6052 IPv6 prefix. Construction enforces an allowed prefix length and
/// a canonical zero suffix, so synthesis cannot accidentally retain host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Dns64Prefix {
    address: std::net::Ipv6Addr,
    length: u8,
}

impl Dns64Prefix {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let (address, length) = match value.split_once('/') {
            Some((address, length)) => (address.trim(), length.trim().parse::<u8>().ok()?),
            None => (value.trim(), 96),
        };
        if !matches!(length, 32 | 40 | 48 | 56 | 64 | 96) {
            return None;
        }
        let address = address.parse::<std::net::Ipv6Addr>().ok()?;
        let prefix_octets = usize::from(length / 8);
        if address.octets()[prefix_octets..]
            .iter()
            .any(|octet| *octet != 0)
        {
            return None;
        }
        Some(Self { address, length })
    }

    fn embed(self, address: std::net::Ipv4Addr) -> std::net::Ipv6Addr {
        let prefix_octets = usize::from(self.length / 8);
        let mut output = [0; 16];
        output[..prefix_octets].copy_from_slice(&self.address.octets()[..prefix_octets]);
        let ipv4 = address.octets();
        if self.length == 96 {
            output[12..16].copy_from_slice(&ipv4);
        } else {
            let before_u_octets = 8 - prefix_octets;
            output[prefix_octets..8].copy_from_slice(&ipv4[..before_u_octets]);
            // output[8] is the RFC 6052 reserved u octet and must be zero.
            let after_u_octets = 4 - before_u_octets;
            output[9..9 + after_u_octets].copy_from_slice(&ipv4[before_u_octets..]);
        }
        std::net::Ipv6Addr::from(output)
    }

    /// Extract the IPv4 address encoded by this RFC 6052 prefix, rejecting
    /// addresses with a different prefix, a nonzero reserved u octet, or a
    /// nonzero suffix.
    fn extract(self, address: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
        let octets = address.octets();
        let prefix_octets = usize::from(self.length / 8);
        if octets[..prefix_octets] != self.address.octets()[..prefix_octets] {
            return None;
        }
        let mut ipv4 = [0u8; 4];
        if self.length == 96 {
            ipv4.copy_from_slice(&octets[12..16]);
            return Some(ipv4.into());
        }

        if octets[8] != 0 {
            return None;
        }
        let before_u_octets = 8 - prefix_octets;
        ipv4[..before_u_octets].copy_from_slice(&octets[prefix_octets..8]);
        let after_u_octets = 4 - before_u_octets;
        ipv4[before_u_octets..].copy_from_slice(&octets[9..9 + after_u_octets]);
        if octets[9 + after_u_octets..].iter().any(|octet| *octet != 0) {
            return None;
        }
        Some(ipv4.into())
    }
}

/// An IPv6 CIDR prefix excluded from DNS64 answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Dns64ExclusionPrefix {
    address: std::net::Ipv6Addr,
    length: u8,
}

struct Dns64Synthesis {
    answers: Vec<ResourceRecord>,
    authority: Vec<ResourceRecord>,
    additional: Vec<ResourceRecord>,
    validation_status: ValidationStatus,
}

impl Dns64ExclusionPrefix {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let (address, length) = value.trim().split_once('/')?;
        let length = length.trim().parse::<u8>().ok()?;
        if length > 128 {
            return None;
        }
        let address = address.trim().parse::<std::net::Ipv6Addr>().ok()?;
        let octets = address.octets();
        let whole_bytes = usize::from(length / 8);
        let remainder = length % 8;
        if remainder != 0 {
            let host_mask = (1u8 << (8 - remainder)) - 1;
            if octets[whole_bytes] & host_mask != 0 {
                return None;
            }
        }
        let suffix_start = whole_bytes + usize::from(remainder != 0);
        if octets[suffix_start..].iter().any(|byte| *byte != 0) {
            return None;
        }
        Some(Self { address, length })
    }

    fn mapped_ipv4() -> Self {
        Self::parse("::ffff:0:0/96").expect("constant IPv4-mapped prefix is valid")
    }

    fn contains(self, address: std::net::Ipv6Addr) -> bool {
        let prefix = self.address.octets();
        let address = address.octets();
        let whole_bytes = usize::from(self.length / 8);
        if prefix[..whole_bytes] != address[..whole_bytes] {
            return false;
        }
        let remainder = self.length % 8;
        if remainder == 0 {
            return true;
        }
        let mask = 0xff << (8 - remainder);
        prefix[whole_bytes] & mask == address[whole_bytes] & mask
    }
}

#[derive(Clone)]
struct CachedDnssecKeys {
    keys: Vec<DnskeyData>,
    expires_at: Instant,
    anchor_fp: u64,
}

#[derive(Clone, Copy)]
struct StaleRefreshRecheck {
    attempted_at: Instant,
    in_flight: bool,
}

const DNSSEC_KEY_CACHE_CAPACITY: usize = 4096;
/// RFC 8767 §5 recommends giving refresh work a short chance to finish before
/// returning eligible stale data, with a client response budget near 1.8 s.
const STALE_REFRESH_RESPONSE_TIMEOUT: Duration = Duration::from_millis(1800);
/// RFC 8767 §5 recommends retrying failed refreshes no more often than this.
const STALE_REFRESH_RECHECK_INTERVAL: Duration = Duration::from_secs(30);
const STALE_REFRESH_RECHECK_CAPACITY: usize = 4096;

tokio::task_local! {
    /// Set while answering a query whose RD bit is clear.
    static CACHE_ONLY: ();
}

/// RFC 1034 §4.3.1: "the name server should never perform recursive service
/// unless asked via RD". False inside `Resolver::resolve_without_recursion`,
/// including every nested lookup it makes (DNS64 PTR, SVCB targets).
fn recursion_desired() -> bool {
    CACHE_ONLY.try_with(|()| ()).is_err()
}

impl Resolver {
    /// Override the upstream time budget of one resolution (one iteration,
    /// or one forwarded exchange with failover) before this resolver is
    /// shared with listeners or other tasks. A single server attempt inside
    /// it is capped at `UPSTREAM_ATTEMPT_TIMEOUT`.
    pub fn set_query_timeout(&mut self, timeout: Duration) -> anyhow::Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            anyhow::anyhow!("resolver query timeout must be configured before sharing the resolver")
        })?;
        inner.query_timeout = timeout;
        Ok(())
    }

    /// Configure RFC 7858 DNS-over-TLS upstream forwarders before this resolver
    /// is shared with listeners or other tasks. When non-empty, global
    /// forwarding runs exclusively over TLS with strict PKIX verification.
    pub fn set_dot_forwarders(
        &mut self,
        targets: Vec<super::dot_upstream::DotUpstreamTarget>,
    ) -> anyhow::Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            anyhow::anyhow!(
                "resolver DoT forwarders must be configured before sharing the resolver"
            )
        })?;
        inner.dot_forwarders = targets;
        Ok(())
    }

    /// Configure RFC 8484 DNS-over-HTTPS upstream forwarders before this
    /// resolver is shared with listeners or other tasks.
    pub fn set_doh_forwarders(
        &mut self,
        targets: Vec<super::doh_upstream::DohUpstreamTarget>,
    ) -> anyhow::Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            anyhow::anyhow!(
                "resolver DoH forwarders must be configured before sharing the resolver"
            )
        })?;
        inner.doh_forwarders = targets;
        Ok(())
    }

    /// Configure RFC 9250 DNS-over-QUIC upstream forwarders before this
    /// resolver is shared with listeners or other tasks.
    pub fn set_doq_forwarders(
        &mut self,
        targets: Vec<super::doq_upstream::DoqUpstreamTarget>,
    ) -> anyhow::Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            anyhow::anyhow!(
                "resolver DoQ forwarders must be configured before sharing the resolver"
            )
        })?;
        inner.doq_forwarders = targets;
        Ok(())
    }

    #[inline]
    fn has_global_forwarders(&self) -> bool {
        !self.inner.forwarders.is_empty()
            || !self.inner.dot_forwarders.is_empty()
            || !self.inner.doh_forwarders.is_empty()
            || !self.inner.doq_forwarders.is_empty()
    }

    /// Replace the root hints before this resolver is shared, so a test can
    /// point iterative resolution at its own hermetic root.
    #[cfg(test)]
    pub(crate) fn set_root_hints(&mut self, hints: Vec<SocketAddr>) -> anyhow::Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            anyhow::anyhow!("resolver root hints must be configured before sharing the resolver")
        })?;
        inner.root_hints = hints;
        Ok(())
    }

    pub(crate) fn dnssec_validation_enabled(&self) -> bool {
        self.inner.dnssec_validator.is_enabled()
    }

    /// Return the active root name server addresses: RFC 8109 primed hints
    /// while unexpired, otherwise the configured or compiled-in root hints.
    pub fn effective_root_hints(&self) -> Vec<SocketAddr> {
        if let Some(primed) = self.inner.primed_root_hints.load().as_ref()
            && !primed.servers.is_empty()
            && Instant::now() < primed.expires_at
        {
            return primed.servers.clone();
        }
        self.inner.root_hints.clone()
    }

    /// Perform an RFC 8109 root priming query (`. IN NS`) against the
    /// configured root hints and atomically store a bounded, TTL-expiring
    /// root server set when an authoritative, valid (and DNSSEC-authenticated
    /// when `dnssec = true`) response with usable A/AAAA glue is returned.
    ///
    /// On timeout, network error, non-NOERROR/non-AA response, failed DNSSEC
    /// verification, or missing usable glue, the compiled-in root hints remain
    /// active and an error description is returned.
    pub async fn prime_root_servers(&self) -> Result<usize, String> {
        if self.has_global_forwarders() {
            return Ok(0);
        }
        let hints = self.inner.root_hints.clone();
        if hints.is_empty() {
            return Err("no root hints configured".to_string());
        }

        let root = DnsName::root();
        let timeout = self.inner.query_timeout.min(Duration::from_secs(3));
        let dnssec_enabled = self.inner.dnssec_validator.is_enabled();
        let mut last_error = String::from("no root server returned usable priming glue");

        for hint in hints {
            let response = match super::iterator::query_server_with_dnssec(
                &root,
                RecordType::NS,
                hint,
                timeout,
                dnssec_enabled,
                &self.inner.tcp_upstream_pool,
            )
            .await
            {
                Ok(msg) => msg,
                Err(err) => {
                    last_error = format!("priming query to {hint} failed: {err}");
                    continue;
                }
            };
            if response.rcode_value() != 0 {
                last_error = format!(
                    "priming response from {hint} returned extended RCODE {}",
                    response.rcode_value()
                );
                continue;
            }
            if !response.header.aa {
                last_error = format!("priming response from {hint} was not authoritative (AA=0)");
                continue;
            }

            let ns_rrset: Vec<ResourceRecord> = response
                .answers
                .iter()
                .filter(|rr| {
                    rr.name == root && rr.rtype == RecordType::NS && rr.rclass == RecordClass::IN
                })
                .cloned()
                .collect();
            if ns_rrset.is_empty() {
                last_error =
                    format!("priming response from {hint} contained no root IN NS records");
                continue;
            }

            if dnssec_enabled {
                let Some(now) = unix_time() else {
                    last_error =
                        "system clock unavailable for root priming DNSSEC validation".to_string();
                    continue;
                };
                let root_keys = match self.authenticated_zone_keys(&root, now).await {
                    Ok(keys) => keys,
                    Err(err) => {
                        last_error =
                            format!("root DNSKEY authentication failed during priming: {err}");
                        continue;
                    }
                };
                let verified = response.answers.iter().any(|rr| {
                    rr.name == root
                        && rr.rtype == RecordType::RRSIG
                        && rr.rclass == RecordClass::IN
                        && chain::verify_rrset_with_trusted_keys(
                            &root,
                            &ns_rrset,
                            std::slice::from_ref(rr),
                            &root_keys,
                            now,
                        )
                        .is_ok()
                });
                if !verified {
                    last_error = format!(
                        "priming response from {hint} failed DNSSEC validation of root NS RRset"
                    );
                    continue;
                }
            }

            let ns_names: HashSet<DnsName> = ns_rrset
                .iter()
                .filter_map(|rr| match &rr.rdata {
                    RData::NS(target) => Some(target.clone()),
                    _ => None,
                })
                .collect();
            let mut min_ttl = ns_rrset
                .iter()
                .map(|rr| u64::from(rr.ttl))
                .min()
                .unwrap_or(MIN_PRIMED_ROOT_TTL_SECS);

            let mut primed = Vec::new();
            let mut seen = HashSet::new();
            for rr in &response.additional {
                if rr.rclass != RecordClass::IN || !ns_names.contains(&rr.name) {
                    continue;
                }
                let ip = match &rr.rdata {
                    RData::A(ip) => std::net::IpAddr::V4(*ip),
                    RData::AAAA(ip) => std::net::IpAddr::V6(*ip),
                    _ => continue,
                };
                if !is_usable_root_glue_ip(ip) {
                    continue;
                }
                let addr = SocketAddr::new(ip, 53);
                if seen.insert(addr) {
                    min_ttl = min_ttl.min(u64::from(rr.ttl));
                    primed.push(addr);
                    if primed.len() >= MAX_PRIMED_ROOT_SERVERS {
                        break;
                    }
                }
            }

            if !primed.is_empty() {
                let ttl_secs = min_ttl.clamp(MIN_PRIMED_ROOT_TTL_SECS, MAX_PRIMED_ROOT_TTL_SECS);
                let count = primed.len();
                self.inner
                    .primed_root_hints
                    .store(Some(Arc::new(PrimedRootHints {
                        servers: primed,
                        expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                    })));
                return Ok(count);
            }
            last_error = format!("priming response from {hint} contained no usable A/AAAA glue");
        }

        Err(last_error)
    }

    fn begin_stale_refresh(&self, key: &CacheKey) -> bool {
        let now = Instant::now();
        let Ok(mut rechecks) = self.inner.stale_refresh_rechecks.lock() else {
            return false;
        };
        if let Some(state) = rechecks.get(key) {
            if state.in_flight
                || now.saturating_duration_since(state.attempted_at)
                    < STALE_REFRESH_RECHECK_INTERVAL
            {
                return false;
            }
            rechecks.remove(key);
        }
        if rechecks.len() >= STALE_REFRESH_RECHECK_CAPACITY {
            let oldest_key = rechecks
                .iter()
                .filter(|(_, state)| !state.in_flight)
                .min_by_key(|(_, state)| state.attempted_at)
                .map(|(key, _)| key.clone());
            let Some(oldest_key) = oldest_key else {
                return false;
            };
            rechecks.remove(&oldest_key);
        }
        rechecks.insert(
            key.clone(),
            StaleRefreshRecheck {
                attempted_at: now,
                in_flight: true,
            },
        );
        true
    }

    fn finish_stale_refresh(&self, key: &CacheKey, succeeded: bool) {
        if let Ok(mut rechecks) = self.inner.stale_refresh_rechecks.lock() {
            if succeeded {
                rechecks.remove(key);
            } else if let Some(state) = rechecks.get_mut(key) {
                state.attempted_at = Instant::now();
                state.in_flight = false;
            }
        }
    }

    fn iteration_config(
        &self,
        dnssec_ok: bool,
        validate_intermediate_responses: bool,
    ) -> super::iterator::IterationConfig {
        let intermediate_response_validator = if dnssec_ok && validate_intermediate_responses {
            let resolver = self.clone();
            Some(Arc::new(move |name, rtype, response| {
                let resolver = resolver.clone();
                Box::pin(async move { resolver.validate_response(&name, rtype, &response).await })
                    as std::pin::Pin<Box<dyn std::future::Future<Output = ValidationStatus> + Send>>
            })
                as super::iterator::IntermediateResponseValidator)
        } else {
            None
        };
        super::iterator::IterationConfig {
            max_depth: self.inner.max_depth,
            timeout: self.inner.query_timeout,
            dnssec_ok,
            qname_minimization: self.inner.qname_minimization,
            delegation_cache: Some(self.inner.delegation_cache.clone()),
            answer_cache: Some(self.inner.cache.clone()),
            intermediate_response_validator,
        }
    }

    pub fn new(
        cache: CacheStore,
        forwarders: Vec<SocketAddr>,
        max_depth: u8,
        dnssec_validator: DnssecValidator,
        qname_minimization: bool,
        stale_answer_ttl: u32,
    ) -> Self {
        let delegation_cache = super::iterator::DelegationCache::with_max_ttl(cache.max_ttl());
        let flush_epoch = cache.invalidation_epoch();
        Self {
            inner: Arc::new(ResolverInner {
                cache,
                delegation_cache,
                failure_cache: parking_lot::Mutex::new(HashMap::new()),
                failure_cache_ttl: DEFAULT_FAILURE_CACHE_TTL,
                last_flush_epoch: tokio::sync::Mutex::new(flush_epoch),
                forwarders,
                dot_forwarders: Vec::new(),
                doh_forwarders: Vec::new(),
                doq_forwarders: Vec::new(),
                root_hints: super::iterator::root_hints(),
                primed_root_hints: arc_swap::ArcSwapOption::empty(),
                max_depth,
                qname_minimization,
                query_timeout: Duration::from_secs(5),
                dnssec_validator,
                dnssec_keys: RwLock::new(HashMap::new()),
                trust_anchors: root_trust_anchors(),
                trust_anchor_store: None,
                stale_answer_ttl,
                stale_refresh_rechecks: Mutex::new(HashMap::new()),
                tcp_upstream_pool: TcpUpstreamPool::new(),
                forward_zones: Vec::new(),
                dns64_prefix: None,
                dns64_excluded_prefixes: vec![Dns64ExclusionPrefix::mapped_ipv4()],
                telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
            }),
        }
    }

    /// Create a resolver with per-domain forward zones, failing closed if any
    /// encrypted forward zone (`dot_forwarders`, `doh_forwarders`, or
    /// `doq_forwarders`) cannot be initialized.
    pub fn try_with_forward_zones(
        cache: CacheStore,
        forwarders: Vec<SocketAddr>,
        max_depth: u8,
        dnssec_validator: DnssecValidator,
        qname_minimization: bool,
        stale_answer_ttl: u32,
        zones: &[ForwardZoneConfig],
    ) -> anyhow::Result<Self> {
        let mut forward_zones = Vec::with_capacity(zones.len());
        for z in zones {
            z.validate()?;
            let zone = DnsName::from_str(z.name.trim())?;
            let target = match z.transport()? {
                ForwardZoneTransport::Doq(cfgs) => {
                    let mut targets = Vec::with_capacity(cfgs.len());
                    for cfg in cfgs {
                        targets.push(super::doq_upstream::DoqUpstreamTarget::new(
                            cfg.socket_addr()?,
                            cfg.server_name.trim(),
                            cfg.ca_file.as_deref(),
                        )?);
                    }
                    ForwardZoneTarget::Doq(targets)
                }
                ForwardZoneTransport::Doh(cfgs) => {
                    let mut targets = Vec::with_capacity(cfgs.len());
                    for cfg in cfgs {
                        targets.push(super::doh_upstream::DohUpstreamTarget::new(
                            cfg.socket_addr()?,
                            cfg.server_name.trim(),
                            &cfg.path,
                            cfg.ca_file.as_deref(),
                        )?);
                    }
                    ForwardZoneTarget::Doh(targets)
                }
                ForwardZoneTransport::Dot(cfgs) => {
                    let mut targets = Vec::with_capacity(cfgs.len());
                    for cfg in cfgs {
                        targets.push(super::dot_upstream::DotUpstreamTarget::new(
                            cfg.socket_addr()?,
                            cfg.server_name.trim(),
                            cfg.ca_file.as_deref(),
                        )?);
                    }
                    ForwardZoneTarget::Dot(targets)
                }
                ForwardZoneTransport::Plain(forwarders) => {
                    let mut servers = Vec::with_capacity(forwarders.len());
                    for s in forwarders {
                        let trimmed = s.trim();
                        let addr = if let Ok(addr) = trimmed.parse::<SocketAddr>() {
                            addr
                        } else {
                            let ip: std::net::IpAddr = trimmed.parse()?;
                            SocketAddr::new(ip, 53)
                        };
                        servers.push(addr);
                    }
                    ForwardZoneTarget::Plain(servers)
                }
            };
            forward_zones.push(ForwardZone { zone, target });
        }

        if !forward_zones.is_empty() {
            tracing::info!(count = forward_zones.len(), "Forward zones configured");
        }

        let delegation_cache = super::iterator::DelegationCache::with_max_ttl(cache.max_ttl());
        let flush_epoch = cache.invalidation_epoch();
        Ok(Self {
            inner: Arc::new(ResolverInner {
                cache,
                delegation_cache,
                failure_cache: parking_lot::Mutex::new(HashMap::new()),
                failure_cache_ttl: DEFAULT_FAILURE_CACHE_TTL,
                last_flush_epoch: tokio::sync::Mutex::new(flush_epoch),
                forwarders,
                dot_forwarders: Vec::new(),
                doh_forwarders: Vec::new(),
                doq_forwarders: Vec::new(),
                root_hints: super::iterator::root_hints(),
                primed_root_hints: arc_swap::ArcSwapOption::empty(),
                max_depth,
                qname_minimization,
                query_timeout: Duration::from_secs(5),
                dnssec_validator,
                dnssec_keys: RwLock::new(HashMap::new()),
                trust_anchors: root_trust_anchors(),
                trust_anchor_store: None,
                stale_answer_ttl,
                stale_refresh_rechecks: Mutex::new(HashMap::new()),
                tcp_upstream_pool: TcpUpstreamPool::new(),
                forward_zones,
                dns64_prefix: None,
                dns64_excluded_prefixes: vec![Dns64ExclusionPrefix::mapped_ipv4()],
                telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
            }),
        })
    }

    /// Create a resolver with per-domain forward zones.
    #[cfg(test)]
    pub fn with_forward_zones(
        cache: CacheStore,
        forwarders: Vec<SocketAddr>,
        max_depth: u8,
        dnssec_validator: DnssecValidator,
        qname_minimization: bool,
        stale_answer_ttl: u32,
        zones: &[ForwardZoneConfig],
    ) -> Self {
        let forward_zones: Vec<ForwardZone> = zones
            .iter()
            .filter_map(|z| {
                let servers: Vec<SocketAddr> = z
                    .forwarders
                    .iter()
                    .filter_map(|s| {
                        if s.contains(':') {
                            s.parse().ok()
                        } else {
                            format!("{}:53", s).parse().ok()
                        }
                    })
                    .collect();
                if servers.is_empty() {
                    return None;
                }
                let zone = match DnsName::from_str(&z.name) {
                    Ok(zone) => zone,
                    Err(error) => {
                        tracing::warn!(zone = %z.name, %error, "Ignoring forward zone with an invalid name");
                        return None;
                    }
                };
                Some(ForwardZone {
                    zone,
                    target: ForwardZoneTarget::Plain(servers),
                })
            })
            .collect();

        if !forward_zones.is_empty() {
            tracing::info!(count = forward_zones.len(), "Forward zones configured");
        }

        let delegation_cache = super::iterator::DelegationCache::with_max_ttl(cache.max_ttl());
        let flush_epoch = cache.invalidation_epoch();
        Self {
            inner: Arc::new(ResolverInner {
                cache,
                delegation_cache,
                failure_cache: parking_lot::Mutex::new(HashMap::new()),
                failure_cache_ttl: DEFAULT_FAILURE_CACHE_TTL,
                last_flush_epoch: tokio::sync::Mutex::new(flush_epoch),
                forwarders,
                dot_forwarders: Vec::new(),
                doh_forwarders: Vec::new(),
                doq_forwarders: Vec::new(),
                root_hints: super::iterator::root_hints(),
                primed_root_hints: arc_swap::ArcSwapOption::empty(),
                max_depth,
                qname_minimization,
                query_timeout: Duration::from_secs(5),
                dnssec_validator,
                dnssec_keys: RwLock::new(HashMap::new()),
                trust_anchors: root_trust_anchors(),
                trust_anchor_store: None,
                stale_answer_ttl,
                stale_refresh_rechecks: Mutex::new(HashMap::new()),
                tcp_upstream_pool: TcpUpstreamPool::new(),
                forward_zones,
                dns64_prefix: None,
                dns64_excluded_prefixes: vec![Dns64ExclusionPrefix::mapped_ipv4()],
                telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
            }),
        }
    }

    /// Resolve the A records for `name` and synthesize AAAA answers from
    /// them. Return the terminal A response when synthesis is impossible so
    /// the caller can use its RCODE and negative-answer sections as required
    /// by RFC 6147 §5.1.6.
    ///
    /// Follows CNAME and DNAME chains itself (bounded): a forwarded upstream
    /// that doesn't chase aliases must still reach terminal A records before
    /// synthesis.
    /// Each hop goes through `resolve`, so it benefits from (and
    /// populates) the per-name A cache; re-entry into synthesis is
    /// impossible because the inner queries have `rtype == A`.
    async fn dns64_synthesize(
        &self,
        name: &DnsName,
        rclass: RecordClass,
        prefix: Dns64Prefix,
        ttl_ceiling: u32,
        upstream_dnssec_ok: bool,
        validate_dnssec: bool,
    ) -> Result<Dns64Synthesis, Box<Message>> {
        use crate::protocol::rdata::RData;

        const MAX_CNAME_HOPS: usize = 8;
        let mut chain: Vec<crate::protocol::record::ResourceRecord> = Vec::new();
        let mut qname = name.clone();
        let mut ttl_ceiling = ttl_ceiling;
        let mut validation_status = if validate_dnssec {
            ValidationStatus::Secure
        } else {
            ValidationStatus::Indeterminate
        };

        for _ in 0..MAX_CNAME_HOPS {
            let a_resp = if upstream_dnssec_ok {
                self.resolve_with_dnssec_ok(&qname, RecordType::A, rclass, false, true)
                    .await
            } else {
                self.resolve(&qname, RecordType::A, rclass, false).await
            };
            if validate_dnssec {
                let status = self.validate_response(&qname, RecordType::A, &a_resp).await;
                match status {
                    ValidationStatus::Secure => {}
                    ValidationStatus::Insecure => validation_status = ValidationStatus::Insecure,
                    ValidationStatus::UnsupportedNsec3Iterations
                    | ValidationStatus::ValidationLimitExceeded
                    | ValidationStatus::Bogus
                    | ValidationStatus::Indeterminate => {
                        let mut failure = self.build_servfail(name, RecordType::A, rclass);
                        add_validation_failure_ede(&mut failure, status);
                        return Err(Box::new(failure));
                    }
                }
                if let Some(signature_ttl) = dnssec_signature_ttl_ceiling(&a_resp) {
                    ttl_ceiling = ttl_ceiling.min(signature_ttl);
                }
            }
            if a_resp.header.rcode != Rcode::NoError {
                let mut terminal = a_resp;
                prepend_dns64_cname_chain(&mut terminal, &mut chain);
                return Err(Box::new(terminal));
            }
            let records = synthesize_aaaa_records(&a_resp.answers, prefix, ttl_ceiling);
            if records.iter().any(|r| r.rtype == RecordType::AAAA) {
                chain.extend(records);
                return Ok(Dns64Synthesis {
                    answers: chain,
                    authority: a_resp.authority,
                    additional: a_resp.additional,
                    validation_status,
                });
            }
            // No A records in this hop — follow the terminal CNAME, if any.
            let target = a_resp.answers.iter().rev().find_map(|rr| match &rr.rdata {
                RData::CNAME(t) => Some(t.clone()),
                _ => None,
            });
            let mut dname_match = None;
            let mut dname_error = None;
            for record in &a_resp.answers {
                match dname_target(&qname, record) {
                    Ok(Some(target)) => {
                        dname_match = Some((record, target));
                        break;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        dname_error = Some(error);
                        break;
                    }
                }
            }
            chain.extend(records);
            if let Some(target) = target {
                qname = target;
            } else if matches!(&dname_error, Some(DnameTargetError::NameTooLong)) {
                let mut response = a_resp;
                response.header.rcode = Rcode::YxDomain;
                prepend_dns64_cname_chain(&mut response, &mut chain);
                return Err(Box::new(response));
            } else if dname_error.is_some() {
                let mut response = self.build_servfail(name, RecordType::A, rclass);
                chain.clear();
                prepend_dns64_cname_chain(&mut response, &mut chain);
                return Err(Box::new(response));
            } else if let Some((dname, target)) = dname_match {
                chain.extend(
                    a_resp
                        .answers
                        .iter()
                        .filter(|record| {
                            record.name == dname.name
                                && record.rtype == RecordType::RRSIG
                                && matches!(&record.rdata, RData::Raw { data, .. }
                                    if RrsigData::from_rdata(data)
                                        .is_some_and(|sig| sig.type_covered == 39))
                        })
                        .cloned(),
                );
                chain.push(ResourceRecord {
                    name: qname,
                    rtype: RecordType::CNAME,
                    rclass: RecordClass::IN,
                    ttl: dname.ttl,
                    rdata: RData::CNAME(target.clone()),
                });
                qname = target;
            } else {
                let mut terminal = a_resp;
                prepend_dns64_cname_chain(&mut terminal, &mut chain);
                return Err(Box::new(terminal));
            }
        }
        Err(Box::new(self.build_servfail(name, RecordType::A, rclass)))
    }

    /// Enable DNS64 synthesis (RFC 6147) with the given RFC 6052 prefix.
    /// Builder-style; call right after construction (before any clone).
    pub fn with_dns64(mut self, prefix: Dns64Prefix) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.dns64_prefix = Some(prefix);
            tracing::info!(?prefix, "DNS64 synthesis enabled");
        } else {
            tracing::error!("with_dns64 called after the resolver was shared; DNS64 NOT enabled");
        }
        self
    }

    /// Add IPv6 ranges that DNS64 must treat as though their AAAA data were
    /// empty. The IPv4-mapped range remains excluded even if omitted here.
    pub fn with_dns64_exclusions(mut self, prefixes: Vec<Dns64ExclusionPrefix>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            for prefix in prefixes {
                if !inner.dns64_excluded_prefixes.contains(&prefix) {
                    inner.dns64_excluded_prefixes.push(prefix);
                }
            }
        } else {
            tracing::error!("with_dns64_exclusions called after the resolver was shared");
        }
        self
    }

    /// Enable persistent RFC 5011 trust-anchor maintenance. Call before the
    /// resolver is shared with listeners or query tasks.
    pub fn with_trust_anchor_store(mut self, store: Arc<PersistentTrustAnchorStore>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.trust_anchor_store = Some(store);
        } else {
            tracing::error!("with_trust_anchor_store called after the resolver was shared");
        }
        self
    }

    /// Attach the shared runtime telemetry registry. Call before the resolver
    /// is shared with listeners.
    pub fn with_telemetry(mut self, telemetry: Arc<crate::telemetry::MetricsRegistry>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.telemetry = telemetry;
        } else {
            tracing::error!("with_telemetry called after the resolver was shared");
        }
        self
    }

    fn record_dnssec_status(&self, status: ValidationStatus) {
        if !self.inner.dnssec_validator.is_enabled() {
            return;
        }
        use crate::telemetry::DnssecOutcome;
        let outcome = match status {
            ValidationStatus::Secure => DnssecOutcome::Secure,
            ValidationStatus::Insecure | ValidationStatus::UnsupportedNsec3Iterations => {
                DnssecOutcome::Insecure
            }
            ValidationStatus::Bogus => DnssecOutcome::Bogus,
            ValidationStatus::Indeterminate | ValidationStatus::ValidationLimitExceeded => {
                DnssecOutcome::Indeterminate
            }
        };
        self.inner.telemetry.record_dnssec_outcome(outcome);
    }

    /// Run RFC 5011 active refreshes independently of client traffic.
    pub(crate) async fn run_trust_anchor_refresh(
        self,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        run_rfc5011_refresh_schedule(shutdown, move || {
            let resolver = self.clone();
            async move { resolver.refresh_root_trust_anchors().await }
        })
        .await;
    }

    async fn refresh_root_trust_anchors(
        &self,
    ) -> Result<(Duration, Duration), ChainValidationError> {
        let now = unix_time().ok_or(ChainValidationError::TrustAnchorState)?;
        self.refresh_root_trust_anchors_at(now).await
    }

    async fn refresh_root_trust_anchors_at(
        &self,
        now: u32,
    ) -> Result<(Duration, Duration), ChainValidationError> {
        let root = DnsName::root();
        let mut config = self.iteration_config(true, false);
        config.answer_cache = None;
        let root_hints = self.effective_root_hints();
        let response = super::iterator::iterate_with_tcp_pool(
            &root,
            RecordType::DNSKEY,
            &root_hints,
            config,
            &self.inner.tcp_upstream_pool,
        )
        .await
        .map_err(|_| ChainValidationError::MissingRrset)?;
        let response_rcode = response.rcode_value();
        if response_rcode != 0 {
            return Err(ChainValidationError::UpstreamRcode(response_rcode));
        }
        let records = message_records(&response);
        let store = self
            .inner
            .trust_anchor_store
            .as_ref()
            .ok_or(ChainValidationError::TrustAnchorState)?;
        let revocations = chain::verified_root_key_revocations(&records, now)
            .map_err(|_| ChainValidationError::MalformedRrset)?;
        let observed_keys = root_dnskeys(&records);
        let now_secs = u64::from(now);
        let deleted = store
            .observe_verified_revocations(
                now_secs,
                &observed_keys,
                &revocations,
                &self.inner.trust_anchors,
            )
            .await
            .map_err(|_| ChainValidationError::TrustAnchorState)?;
        let original_ttl = records
            .iter()
            .filter(|record| record.name == root && record.rtype == RecordType::DNSKEY)
            .map(|record| record.ttl)
            .min()
            .ok_or(ChainValidationError::MissingRrset)?;
        let (next, retry) = root_refresh_intervals(&records, now, original_ttl)?;
        if deleted {
            return Ok((next, retry));
        }
        let anchors = self.current_trust_anchors().await;
        let authenticated =
            chain::authenticate_root_dnskey_rrset_with_validators(&records, &anchors, now)?;
        let keys = authenticated.keys;
        store
            .observe_validated_root_rrset(
                now_secs,
                original_ttl,
                &keys,
                &authenticated.validating_keys,
                &revocations,
                &self.inner.trust_anchors,
            )
            .await
            .map_err(|_| ChainValidationError::TrustAnchorState)?;
        let expires_at = material_expiry(&records, now);
        if let Some(expires_at) = expires_at {
            self.cache_zone_keys(
                root,
                without_verified_revocations(keys, &revocations),
                expires_at,
            )
            .await;
        }
        Ok((next, retry))
    }

    async fn current_trust_anchors(&self) -> Vec<TrustAnchor> {
        match &self.inner.trust_anchor_store {
            Some(store) => store.active_anchors(&self.inner.trust_anchors).await,
            None => self.inner.trust_anchors.clone(),
        }
    }

    async fn current_trust_anchor_fingerprint(&self) -> u64 {
        if let Some(store) = &self.inner.trust_anchor_store
            && store.trust_point_deleted(&self.inner.trust_anchors).await
        {
            return 0;
        }
        let anchors = self.current_trust_anchors().await;
        compute_trust_anchor_fingerprint(&anchors)
    }

    async fn sync_cache_flush_epoch(&self) {
        let current = self.inner.cache.invalidation_epoch();
        let mut last = self.inner.last_flush_epoch.lock().await;
        if current != *last {
            self.inner.delegation_cache.clear();
            self.inner.failure_cache.lock().clear();
            self.inner.dnssec_keys.write().await.clear();
            *last = current;
        }
    }

    fn lookup_failure_cache(&self, key: &CacheKey) -> bool {
        if !self.inner.cache.is_enabled() || self.inner.failure_cache_ttl.is_zero() {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.inner.failure_cache.lock();
        match guard.get(key) {
            Some(expires_at) if *expires_at > now => true,
            Some(_) => {
                guard.remove(key);
                false
            }
            None => false,
        }
    }

    fn record_failure_cache(&self, key: &CacheKey) {
        if !self.inner.cache.is_enabled() || self.inner.failure_cache_ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut guard = self.inner.failure_cache.lock();
        if !guard.contains_key(key) && guard.len() >= MAX_FAILURE_CACHE_ENTRIES {
            guard.retain(|_, expires_at| *expires_at > now);
            if guard.len() >= MAX_FAILURE_CACHE_ENTRIES
                && let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, expires_at)| *expires_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(key.clone(), now + self.inner.failure_cache_ttl);
    }

    fn clear_failure_cache_entry(&self, key: &CacheKey) {
        self.inner.failure_cache.lock().remove(key);
    }

    /// Find the closest enclosing forward zone for a query name: the QNAME
    /// must equal the zone or lie below it on a label boundary, so
    /// `notexample.com` never matches `example.com`. The zone with the most
    /// labels wins.
    fn match_forward_zone(&self, name: &DnsName) -> Option<&ForwardZoneTarget> {
        self.inner
            .forward_zones
            .iter()
            .filter(|fz| name.is_subdomain_of(&fz.zone))
            .max_by_key(|fz| fz.zone.labels().len())
            .map(|fz| &fz.target)
    }

    async fn forward_to_zone_target(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        target: &ForwardZoneTarget,
        dnssec_ok: bool,
        checking_disabled: bool,
    ) -> anyhow::Result<Message> {
        match target {
            ForwardZoneTarget::Plain(servers) => {
                super::forwarder::forward_with_class(
                    name,
                    rtype,
                    rclass,
                    servers,
                    self.inner.query_timeout,
                    dnssec_ok,
                    checking_disabled,
                )
                .await
            }
            ForwardZoneTarget::Dot(targets) => {
                super::dot_upstream::forward_dot(
                    name,
                    rtype,
                    rclass,
                    targets,
                    self.inner.query_timeout,
                    dnssec_ok,
                    checking_disabled,
                )
                .await
            }
            ForwardZoneTarget::Doh(targets) => {
                super::doh_upstream::forward_doh(
                    name,
                    rtype,
                    rclass,
                    targets,
                    self.inner.query_timeout,
                    dnssec_ok,
                    checking_disabled,
                )
                .await
            }
            ForwardZoneTarget::Doq(targets) => {
                super::doq_upstream::forward_doq(
                    name,
                    rtype,
                    rclass,
                    targets,
                    self.inner.query_timeout,
                    dnssec_ok,
                    checking_disabled,
                )
                .await
            }
        }
    }

    /// Resolve a DNS query. Checks cache first, then resolves recursively or forwards.
    pub fn resolve<'a>(
        &'a self,
        name: &'a DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Message> + Send + '_>> {
        self.resolve_with_dnssec_ok(name, rtype, rclass, checking_disabled, false)
    }

    /// Answer a client query that did not set RD (RFC 1034 §4.3.1) from
    /// fresh cached data only. A cache miss is answered REFUSED, as for a
    /// client the recursion ACL does not admit; no upstream query is sent,
    /// no stale refresh starts.
    pub fn resolve_without_recursion<'a>(
        &'a self,
        name: &'a DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        client_dnssec_ok: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Message> + Send + 'a>> {
        Box::pin(CACHE_ONLY.scope(
            (),
            self.resolve_with_dnssec_ok(name, rtype, rclass, checking_disabled, client_dnssec_ok),
        ))
    }

    /// Resolve a client query while preserving its EDNS DO state for
    /// RFC-specific DNSSEC behavior such as DNS64.
    pub fn resolve_with_dnssec_ok<'a>(
        &'a self,
        name: &'a DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        client_dnssec_ok: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Message> + Send + '_>> {
        Box::pin(async move {
            let resolve = async {
                let mut response = self
                    .resolve_with_shared_budget(
                        name,
                        rtype,
                        rclass,
                        checking_disabled,
                        client_dnssec_ok,
                    )
                    .await;
                if rclass == RecordClass::IN
                    && matches!(rtype, RecordType::SVCB | RecordType::HTTPS)
                    && response.header.rcode == Rcode::NoError
                {
                    self.add_svcb_service_addresses(
                        &mut response,
                        rtype,
                        checking_disabled,
                        client_dnssec_ok,
                    )
                    .await;
                }
                // AA identifies this responding server as authoritative for
                // the queried name (RFC 1035 §4.1.1). An upstream's AA bit
                // must not cross the recursive service boundary.
                response.header.aa = false;
                // RA describes this server's capability, not the upstream's
                // capability. Forwarded authoritative responses commonly
                // have RA=0; this resolver must advertise recursion to the
                // clients it serves regardless of that upstream bit.
                response.header.ra = true;
                // RFC 6147 §5.5 case 1: a validating DNS64 resolver must not
                // set AD in any response when the client sends DO=0 and CD=0.
                // DNS64 can synthesize a locally validated AAAA from a signed
                // AAAA denial and A RRset, so its AD bit must be cleared here,
                // after both cache hits and uncached recursive resolution.
                if self.inner.dns64_prefix.is_some()
                    && self.inner.dnssec_validator.is_enabled()
                    && !checking_disabled
                    && !client_dnssec_ok
                {
                    response.header.ad = false;
                }
                response
            };
            if super::iterator::has_shared_outbound_query_budget() {
                resolve.await
            } else {
                let budget = Arc::new(AtomicUsize::new(0));
                let mut response =
                    super::iterator::with_shared_outbound_query_budget(budget, resolve).await;
                if !client_dnssec_ok {
                    strip_authenticating_dnssec_rrs(&mut response, rtype);
                }
                response
            }
        })
    }

    /// RFC 9460 §4.2: attach address RRsets for ServiceMode targets to the
    /// Additional section. The resolver uses its ordinary recursive path so
    /// DNSSEC, forwarding, query budgets, and cache policy remain consistent.
    /// A bounded number of endpoints keeps a large SVCB RRset from turning a
    /// single client query into unbounded recursive work; RFC 9460 §5.2 permits
    /// incomplete responses when resource or response-size limits apply.
    async fn add_svcb_service_addresses(
        &self,
        response: &mut Message,
        rtype: RecordType,
        checking_disabled: bool,
        client_dnssec_ok: bool,
    ) {
        const MAX_ALIAS_HOPS: usize = 8;
        const MAX_TARGETS: usize = 16;
        const MAX_ADDITIONAL_RECORDS: usize = 256;

        let mut current_answers = response.answers.clone();
        let mut visited = HashSet::new();
        if let Some(question) = response.questions.first() {
            visited.insert(question.name.clone());
        }
        let mut service_targets = Vec::new();

        // RFC 9460 §4.2 steps 1-2: follow AliasMode with a hard chain bound,
        // appending each resolved SVCB RRset to Additional. Errors are
        // intentionally non-fatal to the original answer (RFC 9460 §4.2).
        for alias_hop in 0..=MAX_ALIAS_HOPS {
            let svc_records = current_answers
                .iter()
                .filter_map(|record| {
                    if record.rclass != RecordClass::IN {
                        return None;
                    }
                    match &record.rdata {
                        RData::SVCB(data) | RData::HTTPS(data) => Some((record, data)),
                        _ => None,
                    }
                })
                .collect::<Vec<_>>();
            let aliases = svc_records
                .iter()
                .filter(|(_, data)| data.priority == 0)
                .map(|(_, data)| data.target.clone())
                .collect::<Vec<_>>();
            if !aliases.is_empty() {
                if alias_hop == MAX_ALIAS_HOPS {
                    break;
                }
                let mut selection = [0u8; 8];
                let alias_index = if ring::rand::SecureRandom::fill(
                    &ring::rand::SystemRandom::new(),
                    &mut selection,
                )
                .is_ok()
                {
                    (u64::from_be_bytes(selection) as usize) % aliases.len()
                } else {
                    0
                };
                let target = &aliases[alias_index];
                if *target == DnsName::root() || !visited.insert(target.clone()) {
                    break;
                }
                let alias_response = SUPPRESS_FAILURE_CACHE
                    .scope(
                        true,
                        self.resolve_with_shared_budget(
                            target,
                            rtype,
                            RecordClass::IN,
                            checking_disabled,
                            client_dnssec_ok,
                        ),
                    )
                    .await;
                if !matches!(
                    alias_response.header.rcode,
                    Rcode::NoError | Rcode::NxDomain
                ) {
                    break;
                }
                let has_svcb_records = alias_response.answers.iter().any(|record| {
                    record.rtype == rtype
                        && matches!(&record.rdata, RData::SVCB(_) | RData::HTTPS(_))
                });
                if !has_svcb_records {
                    // RFC 9460 §4.2 step 2: an AliasMode target may have no
                    // SVCB RRset. In that case return its ordinary addresses.
                    service_targets.push((0, target.clone()));
                    break;
                }
                for record in &alias_response.answers {
                    if response.additional.len() >= MAX_ADDITIONAL_RECORDS {
                        response.header.ar_count = response.additional.len() as u16;
                        return;
                    }
                    if !client_dnssec_ok && record.rtype == RecordType::RRSIG {
                        continue;
                    }
                    if !response.additional.contains(record) {
                        response.additional.push(record.clone());
                    }
                }
                current_answers = alias_response.answers;
                continue;
            }

            service_targets = svc_records
                .into_iter()
                .filter(|(_, data)| data.priority != 0)
                .map(|(record, data)| {
                    let target = if data.target == DnsName::root() {
                        record.name.clone()
                    } else {
                        data.target.clone()
                    };
                    (data.priority, target)
                })
                .collect();
            break;
        }

        service_targets.sort_by_key(|(priority, _)| *priority);
        let mut targets = Vec::with_capacity(service_targets.len().min(MAX_TARGETS));
        for (_, target) in service_targets {
            if !targets.contains(&target) {
                targets.push(target);
                if targets.len() == MAX_TARGETS {
                    break;
                }
            }
        }

        for target in targets {
            for address_type in [RecordType::A, RecordType::AAAA] {
                if response.additional.len() >= MAX_ADDITIONAL_RECORDS {
                    response.header.ar_count = response.additional.len() as u16;
                    return;
                }
                let address_response = SUPPRESS_FAILURE_CACHE
                    .scope(
                        true,
                        self.resolve_with_shared_budget(
                            &target,
                            address_type,
                            RecordClass::IN,
                            checking_disabled,
                            client_dnssec_ok,
                        ),
                    )
                    .await;
                if address_response.header.rcode != Rcode::NoError {
                    continue;
                }
                for record in address_response.answers {
                    if response.additional.len() >= MAX_ADDITIONAL_RECORDS {
                        break;
                    }
                    if !client_dnssec_ok && record.rtype == RecordType::RRSIG {
                        continue;
                    }
                    if !response.additional.contains(&record) {
                        response.additional.push(record);
                    }
                }
            }
        }
        response.header.ar_count = response.additional.len() as u16;
    }

    async fn resolve_with_shared_budget(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        client_dnssec_ok: bool,
    ) -> Message {
        self.sync_cache_flush_epoch().await;
        let request_dnssec = self.inner.dnssec_validator.is_enabled();
        let dnssec_passthrough = client_dnssec_ok && checking_disabled;
        let dns64_forbidden = client_dnssec_ok
            && checking_disabled
            && self.inner.dns64_prefix.is_some()
            && rclass == RecordClass::IN
            && (rtype == RecordType::AAAA
                || (rtype == RecordType::PTR
                    && self
                        .inner
                        .dns64_prefix
                        .is_some_and(|prefix| dns64_ptr_target(name, prefix).is_some())));
        // This synthesized reverse alias is local DNS64 behavior and must
        // precede positive or negative cache entries under IP6.ARPA.
        if !dns64_forbidden
            && rtype == RecordType::PTR
            && rclass == RecordClass::IN
            && let Some(prefix) = self.inner.dns64_prefix
            && let Some(target) = dns64_ptr_target(name, prefix)
        {
            let mut response = self
                .resolve_with_dnssec_ok(
                    &target,
                    RecordType::PTR,
                    RecordClass::IN,
                    checking_disabled,
                    client_dnssec_ok,
                )
                .await;
            let target_has_ptr = response
                .answers
                .iter()
                .any(|record| record.name == target && record.rtype == RecordType::PTR);
            let target_has_cname = response
                .answers
                .iter()
                .any(|record| record.name == target && record.rtype == RecordType::CNAME);
            // RFC 6147 §5.3.1 recommends avoiding a synthetic alias that
            // would lengthen an existing CNAME chain or point nowhere. If
            // the IPv4 reverse name has no PTR data, continue normal handling
            // of the original IPv6 reverse query below.
            if target_has_ptr && !target_has_cname {
                response.questions = vec![crate::protocol::record::Question {
                    name: name.clone(),
                    qtype: RecordType::PTR,
                    qclass: RecordClass::IN,
                }];
                response.answers.insert(
                    0,
                    ResourceRecord {
                        name: name.clone(),
                        rtype: RecordType::CNAME,
                        rclass: RecordClass::IN,
                        ttl: 600,
                        rdata: RData::CNAME(target),
                    },
                );
                response.header.aa = false;
                response.header.ad = false;
                response.header.an_count = response.answers.len() as u16;
                response.header.qd_count = 1;
                return response;
            }
        }

        // Check cache
        let key = CacheKey::new(name.clone(), rtype, rclass);
        let nxdomain_key = CacheKey::nxdomain(name.clone(), rclass);
        // An entry fetched without DO lacks the DNSSEC records a DO=1 client
        // expects (RFC 4035 section 3.2.1); it is a miss for that client.
        let usable_for_client = |entry: &CacheEntry| !client_dnssec_ok || entry.dnssec_ok;
        let validation_required = request_dnssec && !checking_disabled && rclass == RecordClass::IN;
        let current_anchor_fp = if validation_required {
            self.current_trust_anchor_fingerprint().await
        } else {
            0
        };
        let cached_entry = if dnssec_passthrough {
            None
        } else {
            self.inner
                .cache
                .lookup_where(&key, usable_for_client)
                .or_else(|| {
                    self.inner
                        .cache
                        .lookup_where(&nxdomain_key, usable_for_client)
                })
                .or_else(|| {
                    self.cached_nxdomain_cut(
                        name,
                        rclass,
                        validation_required,
                        current_anchor_fp,
                        usable_for_client,
                    )
                })
        };
        if let Some(entry) = cached_entry {
            let mut response = self.build_cached_response(name, rtype, rclass, &entry);
            let status = if validation_required {
                if current_anchor_fp == 0 {
                    // The trust point was deleted (or no trust anchor is active),
                    // so a previously Secure cached entry must no longer set AD.
                    Some(ValidationStatus::Insecure)
                } else {
                    // The entry keeps the status established when it was
                    // validated (RFC 4035 section 4.7: a validating resolver
                    // caches validated data with its state), and its TTL is
                    // capped by its signatures (section 5.3.3). It is used
                    // within that TTL without validating it again, so a hit
                    // sends no upstream query and verifies no signature. An
                    // entry stored for a CD=1 client, whose signature has
                    // expired since, or validated under a different trust anchor
                    // set, has no usable state.
                    entry
                        .validation_status
                        .filter(|status| status.is_servable_after_validation())
                        .filter(|_| entry.trust_anchor_fingerprint == current_anchor_fp)
                        .filter(|_| {
                            unix_time().is_some_and(|now| !entry.signatures_expired_at(now))
                        })
                }
            } else {
                Some(self.inner.dnssec_validator.validate(&response))
            };
            tracing::debug!(name = %name, rtype = %rtype, ?status, "Cached DNSSEC response state");
            let Some(status) = status else {
                if !recursion_desired() {
                    // RFC 1034 section 4.3.1: RD=0 never starts upstream
                    // work, and data without a usable validation state is
                    // not served to a validating client.
                    let mut refused = self.build_servfail(name, rtype, rclass);
                    refused.header.rcode = Rcode::Refused;
                    return refused;
                }
                // RFC 4035 sections 4.7 and 5.3.3: fetch and validate again.
                return self
                    .resolve_upstream_and_cache(
                        name,
                        rtype,
                        rclass,
                        checking_disabled,
                        client_dnssec_ok,
                    )
                    .await;
            };
            self.record_dnssec_status(status);
            add_validation_ede(&mut response, status);
            DnssecValidator::set_ad_bit(&mut response, status);
            return response;
        }

        if !recursion_desired() {
            let mut refused = self.build_servfail(name, rtype, rclass);
            refused.header.rcode = Rcode::Refused;
            return refused;
        }

        // RFC 8767 §5: let a refresh run for a bounded client-response
        // interval before returning expired data. If the refresh has not
        // completed by then, detach it so it can still update the cache for
        // subsequent clients. The refresh task owns its own shared query
        // budget and cannot recursively spawn another stale-refresh task.
        let stale_entry = if dnssec_passthrough {
            None
        } else {
            self.inner
                .cache
                .lookup_stale(&key)
                .map(|entry| (entry, key.clone()))
                .or_else(|| {
                    self.inner
                        .cache
                        .lookup_stale(&nxdomain_key)
                        .map(|entry| (entry, nxdomain_key.clone()))
                })
                .filter(|(entry, _)| {
                    stale_entry_is_servable(entry, validation_required, current_anchor_fp)
                })
        };
        if let Some((stale, refresh_key)) = stale_entry {
            if !self.begin_stale_refresh(&refresh_key) {
                tracing::debug!(name = %name, rtype = %rtype, "Serving stale data during refresh recheck interval");
                return self.build_stale_response(name, rtype, rclass, &stale);
            }
            let resolver = self.clone();
            let refresh_name = name.clone();
            let refresh_cache_key = refresh_key.clone();
            let mut refresh = tokio::spawn(async move {
                super::iterator::with_shared_outbound_query_budget(
                    Arc::new(AtomicUsize::new(0)),
                    async {
                        let response = resolver
                            .resolve_upstream_and_cache(
                                &refresh_name,
                                rtype,
                                rclass,
                                checking_disabled,
                                client_dnssec_ok,
                            )
                            .await;
                        let refreshed = resolver
                            .inner
                            .cache
                            .lookup_internal(&refresh_cache_key)
                            .is_some()
                            || resolver
                                .inner
                                .cache
                                .lookup_internal(&CacheKey::nxdomain(
                                    refresh_cache_key.name.clone(),
                                    refresh_cache_key.rclass,
                                ))
                                .is_some();
                        resolver.finish_stale_refresh(&refresh_cache_key, refreshed);
                        response
                    },
                )
                .await
            });
            match tokio::time::timeout(STALE_REFRESH_RESPONSE_TIMEOUT, &mut refresh).await {
                Ok(Ok(response)) => return response,
                Ok(Err(error)) => {
                    self.finish_stale_refresh(&refresh_key, false);
                    tracing::warn!(name = %name, error = %error, "Background stale refresh task failed");
                }
                Err(_) => {
                    tracing::debug!(name = %name, rtype = %rtype, "Returning stale data while refresh continues");
                }
            }
            return self.build_stale_response(name, rtype, rclass, &stale);
        }

        if !dnssec_passthrough && !checking_disabled && self.lookup_failure_cache(&key) {
            tracing::debug!(name = %name, rtype = %rtype, "Returning cached SERVFAIL (RFC 2308 §7)");
            let mut failure = self.build_servfail(name, rtype, rclass);
            add_ede(
                &mut failure,
                crate::protocol::edns::EdeCode::CachedError,
                "",
            );
            return failure;
        }

        self.resolve_upstream_and_cache(name, rtype, rclass, checking_disabled, client_dnssec_ok)
            .await
    }

    /// RFC 8020 section 2: once a name is NXDOMAIN, "all names and types at
    /// or below that node SHOULD then be considered to be unreachable".
    /// Return the cached NXDOMAIN of the closest proper ancestor of `name`
    /// that has one. A validating client gets it only with a usable
    /// validation state: the ancestor's NSEC or NSEC3 proof also proves the
    /// descendant absent (same closest encloser, next closer name and source
    /// of synthesis), so its AD state carries over.
    fn cached_nxdomain_cut(
        &self,
        name: &DnsName,
        rclass: RecordClass,
        validation_required: bool,
        current_anchor_fp: u64,
        usable_for_client: impl Fn(&CacheEntry) -> bool,
    ) -> Option<Arc<CacheEntry>> {
        let labels = name.labels();
        for first_label in 1..labels.len() {
            let Ok(ancestor) = DnsName::from_labels(&labels[first_label..]) else {
                continue;
            };
            let Some(entry) = self
                .inner
                .cache
                .lookup_internal(&CacheKey::nxdomain(ancestor.clone(), rclass))
            else {
                continue;
            };
            let cuts = entry.negative
                && entry.negative_rcode == Rcode::NxDomain
                && entry.answers.is_empty()
                && entry.authority.iter().any(|record| {
                    record.rtype == RecordType::SOA && ancestor.is_subdomain_of(&record.name)
                })
                && usable_for_client(&entry)
                && (!validation_required
                    || current_anchor_fp == 0
                    || (entry
                        .validation_status
                        .is_some_and(ValidationStatus::is_servable_after_validation)
                        && entry.trust_anchor_fingerprint == current_anchor_fp
                        && unix_time().is_some_and(|now| !entry.signatures_expired_at(now))));
            if cuts {
                return Some(entry);
            }
        }
        None
    }

    async fn resolve_upstream_and_cache(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        client_dnssec_ok: bool,
    ) -> Message {
        let request_dnssec = self.inner.dnssec_validator.is_enabled();
        let upstream_dnssec_ok = request_dnssec || client_dnssec_ok;
        let dnssec_passthrough = client_dnssec_ok && checking_disabled;
        let dns64_forbidden = client_dnssec_ok
            && checking_disabled
            && self.inner.dns64_prefix.is_some()
            && rclass == RecordClass::IN
            && (rtype == RecordType::AAAA
                || (rtype == RecordType::PTR
                    && self
                        .inner
                        .dns64_prefix
                        .is_some_and(|prefix| dns64_ptr_target(name, prefix).is_some())));
        let key = CacheKey::new(name.clone(), rtype, rclass);
        let nxdomain_key = CacheKey::nxdomain(name.clone(), rclass);
        let validation_required = request_dnssec && !checking_disabled && rclass == RecordClass::IN;
        let current_anchor_fp = if validation_required {
            self.current_trust_anchor_fingerprint().await
        } else {
            0
        };
        // Resolve: check per-domain forward zones first, then global forwarders, then recursive.
        // Iterative root hints are defined for class IN only (RFC 1035 / RFC 6895):
        // refuse non-IN recursive queries instead of sending IN queries to root servers.
        // Only set CD=1 upstream when local validation will actually run (or client set CD=1),
        // so non-IN classes such as QCLASS=ANY do not disable upstream DNSSEC validation.
        let forward_cd = checking_disabled || validation_required;
        let result = if let Some(zone_target) = self.match_forward_zone(name) {
            tracing::debug!(name = %name, "Using forward zone");
            self.forward_to_zone_target(
                name,
                rtype,
                rclass,
                zone_target,
                upstream_dnssec_ok,
                forward_cd,
            )
            .await
        } else if !self.has_global_forwarders() {
            if rclass != RecordClass::IN {
                let mut refused = self.build_servfail(name, rtype, rclass);
                refused.header.rcode = Rcode::Refused;
                return refused;
            }
            self.resolve_recursive(
                name,
                rtype,
                upstream_dnssec_ok,
                request_dnssec && !checking_disabled,
                dnssec_passthrough,
            )
            .await
        } else {
            self.resolve_forwarded(name, rtype, rclass, forward_cd, upstream_dnssec_ok)
                .await
        };

        match result {
            Ok(mut response) if !matches!(response.rcode_value(), 0 | 3) => {
                if response.header.rcode == Rcode::ServFail {
                    self.inner
                        .telemetry
                        .record_upstream_error(crate::telemetry::UpstreamError::ServFail);
                }
                // RFC 4035 section 3.2.3: AD means this resolver validated
                // every answer and authority RRset as Secure. An error
                // response is never validated here, so the upstream's AD bit
                // (an intercepting path was measured answering SERVFAIL with
                // AA, RA and AD set) must not reach the client.
                response.header.ad = false;
                // RFC 8767: responses other than NOERROR and NXDOMAIN do
                // not refresh cached data. SERVFAIL (and other upstream
                // errors) may therefore fall back to an eligible stale
                // answer, and must never be inserted as an empty NOERROR
                // cache entry by the normal success path below.
                if !dnssec_passthrough
                    && let Some(stale) = self
                        .inner
                        .cache
                        .lookup_stale(&key)
                        .or_else(|| self.inner.cache.lookup_stale(&nxdomain_key))
                        .filter(|entry| {
                            stale_entry_is_servable(entry, validation_required, current_anchor_fp)
                        })
                {
                    tracing::info!(
                        name = %name,
                        rtype = %rtype,
                        upstream_rcode = ?response.header.rcode,
                        staleness_secs = stale.staleness_secs(),
                        "Upstream returned an error; serving stale answer"
                    );
                    return self.build_stale_response(name, rtype, rclass, &stale);
                }
                if request_dnssec
                    && !checking_disabled
                    && self.inner.dns64_prefix.is_some()
                    && rtype == RecordType::AAAA
                    && rclass == RecordClass::IN
                {
                    // RFC 6147 §5.5 requires validating the AAAA denial
                    // before querying A. An upstream error is not an
                    // authenticated denial and cannot authorize synthesis.
                    return self.build_servfail(name, rtype, rclass);
                }
                // RFC 6147 §5.1.2: an AAAA response other than NXDOMAIN is
                // treated as an empty NOERROR result for DNS64 processing.
                // Keep RFC 8767 stale data first, then try the corresponding
                // A lookup before returning the upstream error.
                if response.rcode_value() != 3
                    && !dns64_forbidden
                    && self.inner.dns64_prefix.is_some()
                    && rtype == RecordType::AAAA
                    && rclass == RecordClass::IN
                    && let Some(prefix) = self.inner.dns64_prefix
                {
                    let ttl_ceiling = dns64_synthesis_ttl(&response);
                    match self
                        .dns64_synthesize(
                            name,
                            rclass,
                            prefix,
                            ttl_ceiling,
                            upstream_dnssec_ok,
                            request_dnssec && !checking_disabled,
                        )
                        .await
                    {
                        Ok(synthesis) => {
                            response.header.rcode = Rcode::NoError;
                            response.answers = synthesis.answers;
                            response.authority = synthesis.authority;
                            response.additional = synthesis.additional;
                            response.header.an_count = response.answers.len() as u16;
                            response.header.ns_count = response.authority.len() as u16;
                            response.header.ar_count = response.additional.len() as u16;
                            // Synthetic data is unsigned; never claim AD.
                            response.header.ad = false;
                        }
                        Err(a_response) => use_dns64_a_response(&mut response, *a_response),
                    }
                    if !dnssec_passthrough {
                        self.cache_upstream_response(
                            &key,
                            &response,
                            ValidationStatus::Indeterminate,
                            false,
                            upstream_dnssec_ok,
                            0,
                        );
                    }
                    return response;
                }
                if !dnssec_passthrough
                    && !checking_disabled
                    && !failure_cache_suppressed()
                    && response.header.rcode == Rcode::ServFail
                {
                    self.record_failure_cache(&key);
                }
                response
            }
            Ok(mut response) => {
                // DNS64 (RFC 6147): a NoError AAAA answer with no AAAA
                // records is re-resolved as A and synthesized. The gate is
                // "no AAAA present", NOT "answers empty" — a name that
                // CNAMEs to a v4-only target returns the CNAME chain in
                // the answer section (RFC 6147 §5.1.6 still requires
                // synthesis there, and that shape is most CDN-hosted
                // sites). The A re-query follows the same chain, so the
                // synthesized set carries chain + AAAA records. Runs
                // BEFORE cache_response so the synthetic answer is cached
                // positively under the AAAA key — otherwise the negative
                // entry would suppress synthesis on every cache hit.
                // NXDOMAIN is never synthesized.
                // Validate the original AAAA answer or denial before applying
                // DNS64 filtering or querying A, as required by RFC 6147 §5.5.
                let mut synthesized_dns64 = false;
                let mut dns64_a_fallback = false;
                let mut dns64_validation_status = None;
                let dns64_in_scope = !dnssec_passthrough
                    && self.inner.dns64_prefix.is_some()
                    && rtype == RecordType::AAAA
                    && rclass == RecordClass::IN;
                let dns64_aaaa_status = if dns64_in_scope && request_dnssec && !checking_disabled {
                    let status = self.validate_response(name, rtype, &response).await;
                    if !matches!(
                        status,
                        ValidationStatus::Secure | ValidationStatus::Insecure
                    ) {
                        let mut failure = self.build_servfail(name, rtype, rclass);
                        add_validation_failure_ede(&mut failure, status);
                        return failure;
                    }
                    Some(status)
                } else {
                    None
                };
                if dns64_in_scope {
                    response.answers.retain(|record| {
                        !is_dns64_excluded_aaaa(record, &self.inner.dns64_excluded_prefixes)
                    });
                    response.header.an_count = response.answers.len() as u16;
                }
                let mut synthesis_ttl_ceiling = dns64_synthesis_ttl(&response);
                if request_dnssec
                    && !checking_disabled
                    && let Some(signature_ttl) = dnssec_signature_ttl_ceiling(&response)
                {
                    synthesis_ttl_ceiling = synthesis_ttl_ceiling.min(signature_ttl);
                }
                if let Some(prefix) = self.inner.dns64_prefix
                    && !dns64_forbidden
                    && rtype == RecordType::AAAA
                    && rclass == RecordClass::IN
                    && response.header.rcode == Rcode::NoError
                    && !response.answers.iter().any(|r| r.rtype == RecordType::AAAA)
                {
                    match self
                        .dns64_synthesize(
                            name,
                            rclass,
                            prefix,
                            synthesis_ttl_ceiling,
                            upstream_dnssec_ok,
                            request_dnssec && !checking_disabled,
                        )
                        .await
                    {
                        Ok(synthesis) => {
                            tracing::debug!(
                                name = %name,
                                count = synthesis.answers.len(),
                                "DNS64 synthesized AAAA"
                            );
                            response.answers = synthesis.answers;
                            response.authority = synthesis.authority;
                            response.additional = synthesis.additional;
                            response.header.ns_count = response.authority.len() as u16;
                            response.header.ar_count = response.additional.len() as u16;
                            dns64_validation_status =
                                Some(match (dns64_aaaa_status, synthesis.validation_status) {
                                    (Some(ValidationStatus::Secure), ValidationStatus::Secure) => {
                                        ValidationStatus::Secure
                                    }
                                    (Some(ValidationStatus::Insecure), _)
                                    | (_, ValidationStatus::Insecure) => ValidationStatus::Insecure,
                                    _ => ValidationStatus::Indeterminate,
                                });
                            synthesized_dns64 = true;
                        }
                        Err(a_response) => {
                            use_dns64_a_response(&mut response, *a_response);
                            dns64_a_fallback = true;
                        }
                    }
                }

                // DNSSEC validation. A DNS64 A-fallback answer was validated
                // inside dns64_synthesize, which fails closed on its own.
                let status = if dns64_a_fallback {
                    ValidationStatus::Indeterminate
                } else if synthesized_dns64 {
                    dns64_validation_status.unwrap_or(ValidationStatus::Indeterminate)
                } else if validation_required {
                    self.validate_response(name, rtype, &response).await
                } else {
                    self.inner.dnssec_validator.validate(&response)
                };
                tracing::debug!(name = %name, rtype = %rtype, ?status, "DNSSEC response validation result");
                self.record_dnssec_status(status);
                if response.header.rcode == Rcode::ServFail {
                    self.inner
                        .telemetry
                        .record_upstream_error(crate::telemetry::UpstreamError::ServFail);
                }
                // RFC 4035 sections 4.3 and 5.5: under the root trust anchor
                // a CD=0 client gets only Secure or provably Insecure data;
                // Bogus, and anything that could not be validated, is
                // SERVFAIL. CD=1 (section 3.2.2) still returns the data.
                if validation_required
                    && !dns64_a_fallback
                    && !status.is_servable_after_validation()
                {
                    let mut failure = self.build_servfail(name, rtype, rclass);
                    add_validation_failure_ede(&mut failure, status);
                    return failure;
                }
                if validation_required
                    && !dns64_a_fallback
                    && !synthesized_dns64
                    && let Some(now) = unix_time()
                {
                    cap_ttls_to_signatures(&mut response, now);
                }
                add_validation_ede(&mut response, status);
                DnssecValidator::set_ad_bit(&mut response, status);
                if dns64_a_fallback {
                    response.header.ad = false;
                }

                // Cache the response
                // A validating DNS64 answer is synthesized from two separate
                // authenticated inputs (the AAAA denial and the A answer).
                self.clear_failure_cache_entry(&key);
                if !dnssec_passthrough {
                    let anchor_fp = if validation_required {
                        self.current_trust_anchor_fingerprint().await
                    } else {
                        0
                    };
                    self.cache_upstream_response(
                        &key,
                        &response,
                        status,
                        synthesized_dns64,
                        upstream_dnssec_ok,
                        anchor_fp,
                    );
                }
                response
            }
            Err(e) => {
                let err_lower = e.to_string().to_ascii_lowercase();
                let kind = if err_lower.contains("timeout") || err_lower.contains("timed out") {
                    crate::telemetry::UpstreamError::Timeout
                } else {
                    crate::telemetry::UpstreamError::IoError
                };
                self.inner.telemetry.record_upstream_error(kind);
                // Serve-stale fallback (RFC 8767). Only activates if the
                // cache has a non-zero stale window — `lookup_stale`
                // returns None otherwise.
                if !dnssec_passthrough
                    && let Some(stale) = self
                        .inner
                        .cache
                        .lookup_stale(&key)
                        .or_else(|| self.inner.cache.lookup_stale(&nxdomain_key))
                        .filter(|entry| {
                            stale_entry_is_servable(entry, validation_required, current_anchor_fp)
                        })
                {
                    tracing::info!(
                        name = %name,
                        rtype = %rtype,
                        error = %e,
                        staleness_secs = stale.staleness_secs(),
                        "Upstream failed; serving stale answer"
                    );
                    return self.build_stale_response(name, rtype, rclass, &stale);
                }
                if request_dnssec
                    && !checking_disabled
                    && self.inner.dns64_prefix.is_some()
                    && rtype == RecordType::AAAA
                    && rclass == RecordClass::IN
                {
                    // RFC 6147 §5.1.3 maps timeout to SERVFAIL. Without an
                    // authenticated AAAA denial, do not query A or synthesize.
                    let mut failure = self.build_servfail(name, rtype, rclass);
                    let ede = match kind {
                        crate::telemetry::UpstreamError::Timeout => {
                            crate::protocol::edns::EdeCode::NoReachableAuthority
                        }
                        _ => crate::protocol::edns::EdeCode::NetworkError,
                    };
                    add_ede(&mut failure, ede, "");
                    return failure;
                }
                // RFC 6147 §5.1.3 maps an AAAA query timeout to SERVFAIL,
                // then §5.1.2 requires DNS64 processing as for other errors.
                // Reuse the same bounded A-chain lookup used for explicit
                // error RCODEs; only a positive A result can be synthesized.
                if self.inner.dns64_prefix.is_some()
                    && !dns64_forbidden
                    && rtype == RecordType::AAAA
                    && rclass == RecordClass::IN
                    && let Some(prefix) = self.inner.dns64_prefix
                {
                    let mut response = self.build_servfail(name, rtype, rclass);
                    match self
                        .dns64_synthesize(
                            name,
                            rclass,
                            prefix,
                            600,
                            upstream_dnssec_ok,
                            request_dnssec && !checking_disabled,
                        )
                        .await
                    {
                        Ok(synthesis) => {
                            response.header.rcode = Rcode::NoError;
                            response.answers = synthesis.answers;
                            response.authority = synthesis.authority;
                            response.additional = synthesis.additional;
                            response.header.an_count = response.answers.len() as u16;
                            response.header.ns_count = response.authority.len() as u16;
                            response.header.ar_count = response.additional.len() as u16;
                            response.header.ad = false;
                        }
                        Err(a_response) => use_dns64_a_response(&mut response, *a_response),
                    }
                    if !dnssec_passthrough {
                        self.cache_upstream_response(
                            &key,
                            &response,
                            ValidationStatus::Indeterminate,
                            false,
                            upstream_dnssec_ok,
                            0,
                        );
                    }
                    tracing::debug!(name = %name, "DNS64 recovered from AAAA lookup failure");
                    return response;
                }
                if !dnssec_passthrough
                    && !checking_disabled
                    && !failure_cache_suppressed()
                    && !super::iterator::is_local_budget_error(&e)
                {
                    self.record_failure_cache(&key);
                }
                tracing::warn!(name = %name, rtype = %rtype, error = %e, "Resolution failed");
                let mut failure = self.build_servfail(name, rtype, rclass);
                let ede = match kind {
                    crate::telemetry::UpstreamError::Timeout => {
                        crate::protocol::edns::EdeCode::NoReachableAuthority
                    }
                    _ => crate::protocol::edns::EdeCode::NetworkError,
                };
                add_ede(&mut failure, ede, "");
                failure
            }
        }
    }

    /// Validate a response for a client that did not set CD. Every answer and
    /// authority RRset is classified and the response takes the worst status
    /// (RFC 4035 sections 3.2.3 and 5). Under the root trust anchor the result
    /// is Secure, provably Insecure, or Bogus; the signature work it may spend
    /// is bounded per response (`chain::with_validation_budget`).
    async fn validate_response(
        &self,
        qname: &DnsName,
        qtype: RecordType,
        response: &Message,
    ) -> ValidationStatus {
        chain::with_validation_budget(self.validate_response_within_budget(qname, qtype, response))
            .await
    }

    async fn validate_response_within_budget(
        &self,
        qname: &DnsName,
        qtype: RecordType,
        response: &Message,
    ) -> ValidationStatus {
        if !self.inner.dnssec_validator.is_enabled() {
            return ValidationStatus::Insecure;
        }
        if let Some(store) = &self.inner.trust_anchor_store
            && store.trust_point_deleted(&self.inner.trust_anchors).await
        {
            return ValidationStatus::Insecure;
        }
        if response
            .answers
            .iter()
            .any(|record| dname_synthesized_cname_matches(response, record) == Some(false))
        {
            return ValidationStatus::Bogus;
        }
        let has_denial_proof = response
            .authority
            .iter()
            .any(|record| matches!(record.rtype, RecordType::NSEC | RecordType::NSEC3));
        if let Some(terminal) = negative_cname_target(response, qname, qtype)
            && (response.header.rcode == Rcode::NxDomain || has_denial_proof)
        {
            return self
                .validate_negative_response(&terminal, qtype, response)
                .await;
        }
        if response.header.rcode != Rcode::NoError || response.answers.is_empty() {
            return self
                .validate_negative_response(qname, qtype, response)
                .await;
        }
        let Some(now) = unix_time() else {
            return ValidationStatus::Bogus;
        };

        let all_records = message_records(response);
        let rrsets = group_rrsets(response);
        // RRSIG RRs are not themselves signed (RFC 4035 section 2.2), so the
        // answer to an explicit RRSIG query carries nothing to authenticate:
        // it is answered without AD. Any other RRset is still classified.
        let mut status = if qtype == RecordType::RRSIG
            && response
                .answers
                .iter()
                .all(|record| record.rtype == RecordType::RRSIG)
        {
            ValidationStatus::Insecure
        } else if rrsets.is_empty() {
            return ValidationStatus::Bogus;
        } else {
            ValidationStatus::Secure
        };

        // RFC 4035 section 3.2.3 and section 5: classify every RRset; one
        // insecure RRset never vouches for another.
        let mut wildcard_proofs = Vec::new();
        let mut denial_signers: Vec<(DnsName, RecordType, DnsName)> = Vec::new();
        for rrset in &rrsets {
            let outcome = self
                .classify_rrset(response, &all_records, rrset, now)
                .await;
            status = status.worst(outcome.status);
            if !status.is_servable_after_validation() {
                tracing::debug!(
                    owner = %rrset[0].name,
                    rtype = %rrset[0].rtype,
                    ?status,
                    "DNSSEC RRset did not validate"
                );
                return status;
            }
            let Some((signer, labels)) = outcome.verified_by else {
                continue;
            };
            if matches!(rrset[0].rtype, RecordType::NSEC | RecordType::NSEC3) {
                denial_signers.push((rrset[0].name.clone(), rrset[0].rtype, signer.clone()));
            }
            let is_answer = response
                .answers
                .iter()
                .any(|answer| answer.name == rrset[0].name && answer.rtype == rrset[0].rtype);
            if is_answer && usize::from(labels) < rrset[0].name.labels().len() {
                wildcard_proofs.push((rrset[0].name.clone(), signer, labels));
            }
        }
        for (owner, signer, labels) in wildcard_proofs {
            // RFC 4035 section 5.3.4: the proof that no closer name exists
            // must come from the zone that signed the wildcard expansion.
            let denial_records: Vec<_> = response
                .authority
                .iter()
                .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
                .filter(|rr| {
                    denial_signers.iter().any(|(name, rtype, denial_signer)| {
                        name == &rr.name && *rtype == rr.rtype && denial_signer == &signer
                    })
                })
                .cloned()
                .collect();
            match crate::dnssec::denial::prove_wildcard_expansion(
                &owner,
                &signer,
                labels,
                &denial_records,
            ) {
                crate::dnssec::denial::DenialProof::Proven => {}
                crate::dnssec::denial::DenialProof::InsecureDelegation => {
                    status = status.worst(ValidationStatus::Insecure);
                }
                crate::dnssec::denial::DenialProof::UnsupportedNsec3Iterations => {
                    status = status.worst(ValidationStatus::UnsupportedNsec3Iterations);
                }
                _ => return ValidationStatus::Bogus,
            }
        }
        status
    }

    /// Classify one answer or authority RRset. Secure needs a signature that
    /// verifies with keys authenticated from the trust anchor; Insecure needs
    /// an authenticated proof that the signer's zone is unsigned (an
    /// insecure delegation, or an authenticated DS or DNSKEY set whose
    /// algorithms or digests are all unsupported); anything else is Bogus.
    async fn classify_rrset(
        &self,
        response: &Message,
        all_records: &[ResourceRecord],
        rrset: &[ResourceRecord],
        now: u32,
    ) -> RrsetValidation {
        let owner = &rrset[0].name;
        let rtype = rrset[0].rtype;
        if rtype == RecordType::CNAME {
            let synthesis: Vec<_> = rrset
                .iter()
                .map(|record| dname_synthesized_cname_matches(response, record))
                .collect();
            if synthesis.iter().all(|matches| *matches == Some(true)) {
                // RFC 6672 defines this CNAME as unsigned synthesis from the
                // signed DNAME RRset, which is classified on its own.
                return RrsetValidation::status(ValidationStatus::Secure);
            }
            if synthesis.contains(&Some(false)) {
                // A CNAME below an answer DNAME must be exactly the result
                // of substitution; an unsigned, different target is bogus.
                return RrsetValidation::status(ValidationStatus::Bogus);
            }
        }
        if rtype == RecordType::NSEC3
            && rrset
                .iter()
                .all(crate::dnssec::denial::nsec3_record_must_be_ignored)
        {
            // RFC 5155 section 8.1: ignored, so it cannot prove anything.
            return RrsetValidation::status(ValidationStatus::Secure);
        }
        if rrset[0].rclass != RecordClass::IN {
            // The trust anchor is for class IN; an RRset of another class in
            // an IN response cannot be authenticated.
            return RrsetValidation::status(ValidationStatus::Bogus);
        }
        let signatures: Vec<_> = all_records
            .iter()
            .filter(|record| record.name == *owner && record.rtype == RecordType::RRSIG)
            .filter(|record| {
                matches!(&record.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|sig| sig.type_covered == u16::from(rtype)))
            })
            .cloned()
            .collect();
        if signatures.is_empty() {
            return RrsetValidation::status(
                if all_records
                    .iter()
                    .any(|record| record.name == *owner && record.rtype == RecordType::RRSIG)
                {
                    ValidationStatus::Bogus
                } else {
                    self.classify_unsigned_rrset(owner).await
                },
            );
        }

        let mut fallback = ValidationStatus::Bogus;
        for signature in signatures.iter().take(chain::MAX_RRSIGS_PER_RRSET) {
            let Some(signer) = chain::rrsig_signer(signature) else {
                return RrsetValidation::status(ValidationStatus::Bogus);
            };
            if !is_subdomain_or_equal(owner, &signer) {
                return RrsetValidation::status(ValidationStatus::Bogus);
            }
            // RFC 4035 §5.3.1: DS RRsets belong to the parent zone, never the
            // child zone itself; SOA and DNSKEY exist only at a zone apex;
            // NSEC3 owners must reside directly under the signing zone.
            if rtype == RecordType::DS && owner == &signer {
                return RrsetValidation::status(ValidationStatus::Bogus);
            }
            if matches!(rtype, RecordType::SOA | RecordType::DNSKEY) && owner != &signer {
                return RrsetValidation::status(ValidationStatus::Bogus);
            }
            if rtype == RecordType::NSEC3
                && crate::dnssec::denial::nsec3_owner_zone(&rrset[0]).as_ref() != Some(&signer)
            {
                return RrsetValidation::status(ValidationStatus::Bogus);
            }
            let keys = match self.authenticated_zone_keys(&signer, now).await {
                Ok(keys) => keys,
                Err(error) => {
                    let status = validation_status_for_chain_error(&error);
                    tracing::debug!(
                        owner = %owner,
                        rtype = %rtype,
                        signer = %signer,
                        error = %error,
                        ?status,
                        "DNSSEC signing-key chain did not validate"
                    );
                    match status {
                        ValidationStatus::ValidationLimitExceeded => {
                            return RrsetValidation::status(status);
                        }
                        ValidationStatus::Insecure
                        | ValidationStatus::UnsupportedNsec3Iterations
                            if fallback == ValidationStatus::Bogus =>
                        {
                            fallback = status;
                        }
                        _ => {}
                    }
                    continue;
                }
            };
            match chain::verify_rrset_with_trusted_keys(
                &signer,
                rrset,
                std::slice::from_ref(signature),
                &keys,
                now,
            ) {
                Ok(()) => {
                    if !self
                        .signer_contains_owner(response, &signer, owner, rtype, rrset)
                        .await
                    {
                        tracing::debug!(
                            owner = %owner,
                            rtype = %rtype,
                            signer = %signer,
                            "DNSSEC signer does not authoritatively contain RRset owner"
                        );
                        return RrsetValidation::status(ValidationStatus::Bogus);
                    }
                    let labels = match &signature.rdata {
                        RData::Raw { data, .. } => {
                            RrsigData::from_rdata(data).map_or(u8::MAX, |sig| sig.labels)
                        }
                        _ => u8::MAX,
                    };
                    return RrsetValidation {
                        status: ValidationStatus::Secure,
                        verified_by: Some((signer, labels)),
                    };
                }
                Err(ChainValidationError::ValidationLimitExceeded) => {
                    return RrsetValidation::status(ValidationStatus::ValidationLimitExceeded);
                }
                Err(error) => {
                    tracing::debug!(
                        owner = %owner,
                        rtype = %rtype,
                        signer = %signer,
                        error = %error,
                        "DNSSEC RRset signature candidate did not validate"
                    );
                }
            }
        }
        RrsetValidation::status(fallback)
    }

    /// RFC 4035 §5.3.1: bind the RRSIG signer to the authoritative zone that
    /// contains `owner`, rejecting ancestor signatures replayed across a known
    /// delegated zone cut (REC-004 / A-12).
    ///
    /// Per RFC 4035 §2.3, both `DS` and a parent-side delegation `NSEC`
    /// (bitmap contains `NS` and omits `SOA`) reside in the parent zone at the
    /// cut, so only proper ancestors strictly between `signer` and `owner` are
    /// checked for those types.
    async fn signer_contains_owner(
        &self,
        response: &Message,
        signer: &DnsName,
        owner: &DnsName,
        rtype: RecordType,
        rrset: &[ResourceRecord],
    ) -> bool {
        if owner == signer || rtype == RecordType::NSEC3 {
            return true;
        }
        let owner_labels = owner.labels();
        let signer_labels = signer.labels();
        let is_parent_delegation_nsec = rtype == RecordType::NSEC
            && rrset
                .first()
                .is_some_and(crate::dnssec::denial::nsec_is_parent_delegation);
        let check_up_to = if rtype == RecordType::DS || is_parent_delegation_nsec {
            owner_labels.len().saturating_sub(1)
        } else {
            owner_labels.len()
        };
        for suffix_len in (signer_labels.len() + 1)..=check_up_to {
            let Ok(sub) = DnsName::from_labels(&owner_labels[owner_labels.len() - suffix_len..])
            else {
                return false;
            };
            if self.inner.delegation_cache.contains_zone(&sub)
                || self.cached_zone_keys(&sub).await.is_some()
            {
                return false;
            }
            let cut_in_response = response
                .answers
                .iter()
                .chain(&response.authority)
                .any(|rr| {
                    rr.name == sub
                        && matches!(
                            rr.rtype,
                            RecordType::DS | RecordType::DNSKEY | RecordType::SOA | RecordType::NS
                        )
                });
            if cut_in_response {
                return false;
            }
        }
        true
    }

    /// Validate a negative answer (NXDOMAIN or NODATA, possibly after a CNAME
    /// chain). Every RRset is classified; the denial must come from
    /// authenticated NSEC or NSEC3 records of the zone that encloses QNAME,
    /// unless QNAME is provably insecure.
    async fn validate_negative_response(
        &self,
        qname: &DnsName,
        qtype: RecordType,
        response: &Message,
    ) -> ValidationStatus {
        let nxdomain = response.header.rcode == Rcode::NxDomain;
        if response.header.rcode != Rcode::NoError && !nxdomain {
            return ValidationStatus::Bogus;
        }
        if response.answers.iter().any(|rr| {
            rr.rtype != RecordType::RRSIG
                && rr.rtype != RecordType::CNAME
                && rr.rtype != RecordType::DNAME
        }) {
            return ValidationStatus::Bogus;
        }
        let Some(now) = unix_time() else {
            return ValidationStatus::Bogus;
        };
        let all_records = message_records(response);
        let denial_records: Vec<_> = response
            .authority
            .iter()
            .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
            .cloned()
            .collect();

        let mut status = ValidationStatus::Secure;
        let mut denial_signer: Option<DnsName> = None;
        let mut denial_authenticated = true;
        for rrset in group_rrsets(response) {
            let outcome = self
                .classify_rrset(response, &all_records, &rrset, now)
                .await;
            status = status.worst(outcome.status);
            if !status.is_servable_after_validation() {
                tracing::debug!(
                    owner = %rrset[0].name,
                    rtype = %rrset[0].rtype,
                    ?status,
                    "DNSSEC RRset in a negative answer did not validate"
                );
                return status;
            }
            if !matches!(rrset[0].rtype, RecordType::NSEC | RecordType::NSEC3)
                || (rrset[0].rtype == RecordType::NSEC3
                    && rrset
                        .iter()
                        .all(crate::dnssec::denial::nsec3_record_must_be_ignored))
            {
                continue;
            }
            let Some((signer, _)) = outcome.verified_by else {
                denial_authenticated = false;
                continue;
            };
            // The denial must come from the zone that encloses QNAME, and
            // one response's denial records from a single zone.
            if !is_subdomain_or_equal(qname, &signer) {
                return ValidationStatus::Bogus;
            }
            if rrset[0].rtype == RecordType::NSEC3
                && crate::dnssec::denial::nsec3_owner_zone(&rrset[0]).as_ref() != Some(&signer)
            {
                return ValidationStatus::Bogus;
            }
            if denial_signer
                .as_ref()
                .is_some_and(|previous| previous != &signer)
            {
                return ValidationStatus::Bogus;
            }
            denial_signer = Some(signer);
        }
        if denial_records.is_empty() || !denial_authenticated {
            // RFC 4035 section 5.4: without an authenticated denial a
            // negative answer is acceptable only when QNAME itself is
            // provably insecure; in a signed zone it is Bogus.
            return status.worst(self.classify_unsigned_rrset(qname).await);
        }
        match crate::dnssec::denial::prove_denial(qname, qtype, nxdomain, &denial_records) {
            crate::dnssec::denial::DenialProof::Proven
            | crate::dnssec::denial::DenialProof::ProvenDsAbsence
            | crate::dnssec::denial::DenialProof::NotDelegation => status,
            crate::dnssec::denial::DenialProof::InsecureDelegation => {
                status.worst(ValidationStatus::Insecure)
            }
            crate::dnssec::denial::DenialProof::UnsupportedNsec3Iterations => {
                status.worst(ValidationStatus::UnsupportedNsec3Iterations)
            }
            // RFC 4035 section 5.4 and RFC 5155 section 8: a denial that
            // does not prove the answer is Bogus, whatever its shape.
            crate::dnssec::denial::DenialProof::Invalid
            | crate::dnssec::denial::DenialProof::Unsupported => ValidationStatus::Bogus,
        }
    }

    /// Validate DS-absence proof records directly with the already trusted
    /// parent keys. The two special errors are control-flow outcomes consumed
    /// by chain construction: a delegation is insecure, or the queried name
    /// exists but is not itself a delegation.
    fn authenticate_ds_absence(
        parent: &DnsName,
        parent_keys: &[DnskeyData],
        child: &DnsName,
        response: &Message,
        now_unix: u32,
    ) -> Result<(), ChainValidationError> {
        if response.header.rcode != Rcode::NoError || !response.answers.is_empty() {
            return Err(ChainValidationError::MissingRrset);
        }
        let denial_records: Vec<_> = response
            .authority
            .iter()
            .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
            .cloned()
            .collect();
        if denial_records.is_empty() {
            return Err(ChainValidationError::MissingRrset);
        }
        let all_records = message_records(response);
        let mut rrsets: Vec<Vec<ResourceRecord>> = Vec::new();
        for record in &denial_records {
            if let Some(rrset) = rrsets.iter_mut().find(|rrset| {
                rrset[0].name == record.name
                    && rrset[0].rtype == record.rtype
                    && rrset[0].rclass == record.rclass
            }) {
                rrset.push(record.clone());
            } else {
                rrsets.push(vec![record.clone()]);
            }
        }
        for rrset in &rrsets {
            if rrset[0].rtype == RecordType::NSEC3
                && rrset
                    .iter()
                    .all(crate::dnssec::denial::nsec3_record_must_be_ignored)
            {
                continue;
            }
            if rrset[0].rclass != RecordClass::IN || !is_subdomain_or_equal(&rrset[0].name, parent)
            {
                return Err(ChainValidationError::MalformedRrset);
            }
            let signatures: Vec<_> = all_records
                .iter()
                .filter(|rr| rr.name == rrset[0].name && rr.rtype == RecordType::RRSIG)
                .filter(|rr| {
                    matches!(&rr.rdata, RData::Raw { data, .. }
                        if RrsigData::from_rdata(data)
                            .is_some_and(|sig| sig.type_covered == u16::from(rrset[0].rtype)))
                })
                .cloned()
                .collect();
            if signatures.is_empty() {
                return Err(ChainValidationError::MissingRrset);
            }
            let mut verified = false;
            let mut saw_unsupported = false;
            let mut saw_deprecated = false;
            let mut saw_invalid = false;
            for signature in signatures.iter().take(chain::MAX_RRSIGS_PER_RRSET) {
                let signer =
                    chain::rrsig_signer(signature).ok_or(ChainValidationError::MalformedRrset)?;
                if &signer != parent {
                    return Err(ChainValidationError::SignatureInvalid);
                }
                if rrset[0].rtype == RecordType::NSEC3
                    && crate::dnssec::denial::nsec3_owner_zone(&rrset[0]).as_ref() != Some(parent)
                {
                    return Err(ChainValidationError::MalformedRrset);
                }
                match chain::verify_rrset_with_trusted_keys(
                    parent,
                    rrset,
                    std::slice::from_ref(signature),
                    parent_keys,
                    now_unix,
                ) {
                    Ok(()) => {
                        verified = true;
                        break;
                    }
                    Err(ChainValidationError::UnsupportedAlgorithm)
                    | Err(ChainValidationError::UnsupportedDigest) => saw_unsupported = true,
                    Err(ChainValidationError::InsecureSigningAlgorithm) => saw_deprecated = true,
                    Err(ChainValidationError::SignatureInvalid) => saw_invalid = true,
                    Err(ChainValidationError::ValidationLimitExceeded) => {
                        return Err(ChainValidationError::ValidationLimitExceeded);
                    }
                    Err(_) => {}
                }
            }
            if !verified {
                return Err(match (saw_invalid, saw_deprecated, saw_unsupported) {
                    (true, _, _) => ChainValidationError::SignatureInvalid,
                    (_, true, _) => ChainValidationError::InsecureSigningAlgorithm,
                    (_, _, true) => ChainValidationError::UnsupportedAlgorithm,
                    _ => ChainValidationError::SignatureInvalid,
                });
            }
        }
        match crate::dnssec::denial::prove_denial(child, RecordType::DS, false, &denial_records) {
            crate::dnssec::denial::DenialProof::ProvenDsAbsence
            | crate::dnssec::denial::DenialProof::InsecureDelegation => {
                Err(ChainValidationError::InsecureDelegation)
            }
            crate::dnssec::denial::DenialProof::NotDelegation => {
                Err(ChainValidationError::NotDelegation)
            }
            crate::dnssec::denial::DenialProof::UnsupportedNsec3Iterations => {
                Err(ChainValidationError::UnsupportedNsec3Iterations)
            }
            crate::dnssec::denial::DenialProof::Invalid => {
                Err(ChainValidationError::SignatureInvalid)
            }
            crate::dnssec::denial::DenialProof::Proven
            | crate::dnssec::denial::DenialProof::Unsupported => {
                Err(ChainValidationError::UnsupportedDenialProof)
            }
        }
    }

    /// Classify an RRset that carries no RRSIG. It is Insecure only when the
    /// chain from the trust anchor toward its owner ends at an authenticated
    /// insecure delegation (RFC 4035 section 5.2); an owner that is, or is
    /// inside, a signed zone makes the unsigned RRset Bogus.
    async fn classify_unsigned_rrset(&self, owner: &DnsName) -> ValidationStatus {
        let Some(now) = unix_time() else {
            return ValidationStatus::Bogus;
        };
        match self.authenticated_zone_keys(owner, now).await {
            Ok(_) => ValidationStatus::Bogus,
            Err(error) => validation_status_for_chain_error(&error),
        }
    }

    /// Fetch and authenticate DNSKEY sets from the root through `zone`.
    async fn authenticated_zone_keys(
        &self,
        zone: &DnsName,
        now_unix: u32,
    ) -> Result<Vec<DnskeyData>, ChainValidationError> {
        let root = DnsName::root();
        if let Some(store) = &self.inner.trust_anchor_store
            && store.trust_point_deleted(&self.inner.trust_anchors).await
        {
            return Err(ChainValidationError::InsecureDelegation);
        }
        let (mut parent_keys, mut parent_expiry) =
            if let Some(cached) = self.cached_zone_keys(&root).await {
                (cached.keys, Some(cached.expires_at))
            } else {
                let response = self
                    .fetch_dnssec_material(&root, RecordType::DNSKEY)
                    .await?;
                let records = message_records(&response);
                // A root DNSKEY RRset delivered without its RRSIGs fails here
                // as MissingRrset, which classifies as Bogus.
                let revocations = chain::verified_root_key_revocations(&records, now_unix)?;
                if let Some(store) = &self.inner.trust_anchor_store {
                    let observed_keys = root_dnskeys(&records);
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    if store
                        .observe_verified_revocations(
                            now,
                            &observed_keys,
                            &revocations,
                            &self.inner.trust_anchors,
                        )
                        .await
                        .map_err(|_| ChainValidationError::TrustAnchorState)?
                    {
                        return Err(ChainValidationError::InsecureDelegation);
                    }
                }
                let anchors = self.current_trust_anchors().await;
                let authenticated = chain::authenticate_root_dnskey_rrset_with_validators(
                    &records, &anchors, now_unix,
                )?;
                let keys = authenticated.keys;
                if let Some(store) = &self.inner.trust_anchor_store {
                    let original_ttl = records
                        .iter()
                        .filter(|record| record.name == root && record.rtype == RecordType::DNSKEY)
                        .map(|record| record.ttl)
                        .min()
                        .ok_or(ChainValidationError::MissingRrset)?;
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    store
                        .observe_validated_root_rrset(
                            now,
                            original_ttl,
                            &keys,
                            &authenticated.validating_keys,
                            &revocations,
                            &self.inner.trust_anchors,
                        )
                        .await
                        .map_err(|_| ChainValidationError::TrustAnchorState)?;
                }
                let keys = without_verified_revocations(keys, &revocations);
                let expires_at = material_expiry(&records, now_unix);
                if let Some(expires_at) = expires_at {
                    self.cache_zone_keys(root.clone(), keys.clone(), expires_at)
                        .await;
                }
                (keys, expires_at)
            };

        // RFC 4035 section 5: the chain runs through the DS RRset at each zone
        // cut, not at each label. `parent` is the closest enclosing zone whose
        // keys are authenticated; a label inside it that is proven not to be
        // a delegation (an existing name or an empty non-terminal) keeps it.
        let mut parent = root.clone();
        let zone_labels = zone.labels().len();
        for suffix_len in 1..=zone_labels {
            let labels = &zone.labels()[zone_labels - suffix_len..];
            let child =
                DnsName::from_labels(labels).map_err(|_| ChainValidationError::MalformedRrset)?;
            if let Some(cached) = self.cached_zone_keys(&child).await {
                parent_keys = cached.keys;
                parent_expiry = Some(cached.expires_at);
                parent = child;
                continue;
            }

            let ds_response = self.fetch_dnssec_material(&child, RecordType::DS).await?;
            let ds_records = message_records(&ds_response);
            if !ds_records
                .iter()
                .any(|rr| rr.name == child && rr.rtype == RecordType::DS)
            {
                match Self::authenticate_ds_absence(
                    &parent,
                    &parent_keys,
                    &child,
                    &ds_response,
                    now_unix,
                ) {
                    Err(ChainValidationError::NotDelegation) if suffix_len < zone_labels => {
                        continue;
                    }
                    Err(error) => return Err(error),
                    Ok(()) => return Err(ChainValidationError::MissingRrset),
                }
            }
            let dnskey_response = self
                .fetch_dnssec_material(&child, RecordType::DNSKEY)
                .await?;
            let dnskey_records = message_records(&dnskey_response);
            let keys = match authenticate_child_dnskey_rrset(
                &parent,
                &parent_keys,
                SignedRrset {
                    records: &ds_records,
                    signatures: &ds_records,
                },
                &child,
                SignedRrset {
                    records: &dnskey_records,
                    signatures: &dnskey_records,
                },
                now_unix,
            ) {
                Ok(keys) => keys,
                Err(error) => {
                    tracing::debug!(
                        child = %child,
                        parent = %parent,
                        error = %error,
                        "DNSSEC delegation chain validation failed"
                    );
                    return Err(error);
                }
            };
            let records = ds_records
                .iter()
                .chain(&dnskey_records)
                .cloned()
                .collect::<Vec<_>>();
            let expires_at = parent_expiry
                .zip(material_expiry(&records, now_unix))
                .map(|(parent, child_expiry)| parent.min(child_expiry));
            if let Some(expires_at) = expires_at {
                self.cache_zone_keys(child.clone(), keys.clone(), expires_at)
                    .await;
            }
            parent_keys = keys;
            parent_expiry = expires_at;
            parent = child;
        }
        Ok(parent_keys)
    }

    /// Fetch raw DNSSEC chain material using the resolver's configured
    /// network path. Forwarders are transport only: DNSSEC is locally
    /// authenticated against the configured trust anchors, so request DO and
    /// CD to obtain signed data even when the upstream would reject it.
    async fn fetch_dnssec_material(
        &self,
        name: &DnsName,
        rtype: RecordType,
    ) -> Result<Message, ChainValidationError> {
        let response = if let Some(zone_target) = self.match_forward_zone(name) {
            self.forward_to_zone_target(name, rtype, RecordClass::IN, zone_target, true, true)
                .await
        } else if self.has_global_forwarders() {
            self.resolve_forwarded(name, rtype, RecordClass::IN, true, true)
                .await
        } else {
            let root_hints = self.effective_root_hints();
            super::iterator::iterate_with_tcp_pool(
                name,
                rtype,
                &root_hints,
                self.iteration_config(true, false),
                &self.inner.tcp_upstream_pool,
            )
            .await
        }
        .map_err(|_| ChainValidationError::UpstreamUnavailable)?;
        let response_rcode = response.rcode_value();
        if response_rcode != 0 {
            return Err(ChainValidationError::UpstreamRcode(response_rcode));
        }
        Ok(response)
    }

    async fn cached_zone_keys(&self, zone: &DnsName) -> Option<CachedDnssecKeys> {
        let anchor_fp = self.current_trust_anchor_fingerprint().await;
        let cached = self.inner.dnssec_keys.read().await.get(zone).cloned()?;
        (Instant::now() < cached.expires_at && cached.anchor_fp == anchor_fp).then_some(cached)
    }

    async fn cache_zone_keys(&self, zone: DnsName, keys: Vec<DnskeyData>, expires_at: Instant) {
        let anchor_fp = self.current_trust_anchor_fingerprint().await;
        let mut cache = self.inner.dnssec_keys.write().await;
        if !cache.contains_key(&zone) && cache.len() >= DNSSEC_KEY_CACHE_CAPACITY {
            // HashMap iteration gives an O(1) bounded-memory eviction path;
            // expired entries are rejected on lookup and may be evicted here.
            if let Some(evicted_zone) = cache.keys().next().cloned() {
                cache.remove(&evicted_zone);
            }
        }
        cache.insert(
            zone,
            CachedDnssecKeys {
                keys,
                expires_at,
                anchor_fp,
            },
        );
    }

    /// Full recursive resolution from root hints.
    async fn resolve_recursive(
        &self,
        name: &DnsName,
        rtype: RecordType,
        dnssec_ok: bool,
        validate_responses: bool,
        bypass_answer_cache: bool,
    ) -> anyhow::Result<Message> {
        let mut iteration_config = self.iteration_config(dnssec_ok, validate_responses);
        if bypass_answer_cache {
            iteration_config.answer_cache = None;
        }
        let anchor_fp = if validate_responses {
            self.current_trust_anchor_fingerprint().await
        } else {
            0
        };
        let root_hints = self.effective_root_hints();
        let response = super::iterator::with_trust_anchor_fingerprint(
            anchor_fp,
            super::iterator::iterate_with_tcp_pool(
                name,
                rtype,
                &root_hints,
                iteration_config,
                &self.inner.tcp_upstream_pool,
            ),
        )
        .await?;

        // Follow aliases one DNS lookup at a time so each target can itself
        // return another CNAME. Keep all signed CNAME RRsets for validation
        // and preserve the terminal negative proof and RCODE.
        let mut merged = response;
        for _ in 0..16 {
            let Some(cname_target) = super::iterator::follow_cnames(&merged, name, rtype) else {
                break;
            };
            tracing::debug!(
                original = %name,
                cname = %cname_target,
                "Following CNAME"
            );
            let cname_response = super::iterator::with_trust_anchor_fingerprint(
                anchor_fp,
                super::iterator::iterate_with_tcp_pool(
                    &cname_target,
                    rtype,
                    &root_hints,
                    {
                        let mut config = self.iteration_config(dnssec_ok, validate_responses);
                        if bypass_answer_cache {
                            config.answer_cache = None;
                        }
                        config
                    },
                    &self.inner.tcp_upstream_pool,
                ),
            )
            .await?;
            let target_has_answer = cname_response
                .answers
                .iter()
                .any(|rr| rr.name == cname_target && rr.rtype == rtype);
            let target_has_cname = cname_response
                .answers
                .iter()
                .any(|rr| rr.name == cname_target && rr.rtype == RecordType::CNAME);

            merged.header.rcode = cname_response.header.rcode;
            for answer in cname_response.answers {
                if !merged.answers.contains(&answer) {
                    merged.answers.push(answer);
                }
            }
            for authority in cname_response.authority {
                if !merged.authority.contains(&authority) {
                    merged.authority.push(authority);
                }
            }
            if merged.header.rcode != Rcode::NoError || (!target_has_answer && !target_has_cname) {
                break;
            }
        }
        merged.header.an_count = merged.answers.len() as u16;
        merged.header.ns_count = merged.authority.len() as u16;
        Ok(merged)
    }

    /// Forward to the configured upstream resolvers, failing over within
    /// the query timeout. Every query uses a new random source port and ID
    /// (RFC 5452 §9.2); truncated answers share the resolver's TCP pool.
    async fn resolve_forwarded(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        dnssec_ok: bool,
    ) -> anyhow::Result<Message> {
        if !self.inner.doq_forwarders.is_empty() {
            return super::doq_upstream::forward_doq(
                name,
                rtype,
                rclass,
                &self.inner.doq_forwarders,
                self.inner.query_timeout,
                dnssec_ok,
                checking_disabled,
            )
            .await;
        }
        if !self.inner.doh_forwarders.is_empty() {
            return super::doh_upstream::forward_doh(
                name,
                rtype,
                rclass,
                &self.inner.doh_forwarders,
                self.inner.query_timeout,
                dnssec_ok,
                checking_disabled,
            )
            .await;
        }
        if !self.inner.dot_forwarders.is_empty() {
            return super::dot_upstream::forward_dot(
                name,
                rtype,
                rclass,
                &self.inner.dot_forwarders,
                self.inner.query_timeout,
                dnssec_ok,
                checking_disabled,
            )
            .await;
        }
        super::forwarder::forward_with_tcp_pool(
            name,
            rtype,
            rclass,
            &self.inner.forwarders,
            self.inner.query_timeout,
            dnssec_ok,
            checking_disabled,
            &self.inner.tcp_upstream_pool,
        )
        .await
    }

    /// Cache a response fetched with DO set, as a validating resolver does.
    #[cfg(test)]
    fn cache_response(
        &self,
        key: &CacheKey,
        response: &Message,
        validation_status: ValidationStatus,
        dns64_synthesized: bool,
    ) {
        let anchor_fp = if self.inner.dnssec_validator.is_enabled() {
            compute_trust_anchor_fingerprint(&self.inner.trust_anchors)
        } else {
            0
        };
        self.cache_upstream_response(
            key,
            response,
            validation_status,
            dns64_synthesized,
            true,
            anchor_fp,
        );
    }

    /// Cache a successful DNS response with bailiwick validation.
    /// `dnssec_ok` records whether the upstream query set DO, so the entry
    /// carries the DNSSEC records a DO=1 client expects.
    fn cache_upstream_response(
        &self,
        key: &CacheKey,
        response: &Message,
        validation_status: ValidationStatus,
        dns64_synthesized: bool,
        dnssec_ok: bool,
        trust_anchor_fingerprint: u64,
    ) {
        // A zero entry or byte budget means no response can be retained. Skip
        // bailiwick walks, RRset clones, and cache invalidation in this mode;
        // the cache is empty and these allocations only create avoidable
        // transient pressure on the recursive hot path.
        if !self.inner.cache.is_enabled() {
            return;
        }

        let terminal_cname = if key.rtype == RecordType::CNAME {
            None
        } else {
            terminal_cname_target(&key.name, &response.answers)
        };
        let terminal_name = terminal_cname.as_ref().unwrap_or(&key.name);
        let negative = response.header.rcode == Rcode::NxDomain
            || (response.header.rcode == Rcode::NoError
                && !response
                    .answers
                    .iter()
                    .any(|rr| rr.name == *terminal_name && rr.rtype == key.rtype));

        // RFC 2308 §3/§5: the negative TTL is min(SOA.MINIMUM, SOA TTL).
        // Without an SOA there is no bounded negative lifetime, so do not
        // cache NXDOMAIN/NODATA. Include any CNAME answer TTL in the overall
        // response lifetime when the final target is negative.
        let negative_ttl = response
            .authority
            .iter()
            .filter_map(|rr| {
                if let crate::protocol::rdata::RData::SOA(soa) = &rr.rdata {
                    Some(rr.ttl.min(soa.minimum))
                } else {
                    None
                }
            })
            .min();
        let negative_ttl_value = if negative {
            let Some(negative_ttl) = negative_ttl else {
                self.invalidate_uncacheable_answer(key, terminal_name, response.header.rcode);
                return;
            };
            Some(negative_ttl)
        } else {
            None
        };
        let ttl = if negative {
            let negative_ttl = negative_ttl_value.unwrap_or_default();
            response
                .answers
                .iter()
                .map(|rr| rr.ttl)
                .min()
                .map_or(negative_ttl, |answer_ttl| answer_ttl.min(negative_ttl))
        } else {
            response
                .answers
                .iter()
                .map(|rr| rr.ttl)
                .min()
                .unwrap_or(300)
        };
        if ttl == 0 {
            self.invalidate_uncacheable_answer(key, terminal_name, response.header.rcode);
        }
        if ttl == 0
            && !(negative
                && terminal_cname.is_some()
                && negative_ttl_value.is_some_and(|negative_ttl| negative_ttl > 0))
        {
            return;
        }

        let negative_rcode = if response.header.rcode == Rcode::NxDomain {
            Rcode::NxDomain
        } else {
            Rcode::NoError // NODATA or positive
        };

        // Bailiwick validation: only cache records that are in-bailiwick
        // for the queried name's zone OR are part of the legitimate CNAME
        // chain starting from the query name.
        //
        // Without the CNAME-chain allowance the cache would drop the chained
        // A/AAAA record (whose owner is the CNAME's target, not the query
        // name) and only keep the CNAME itself. On the next lookup the
        // resolver returns CNAME-only and clients like pkg(8) / libfetch
        // decide there's no address — the symptom we just chased on the
        // build VM ("Address family for host not supported" from
        // pkg.FreeBSD.org despite a perfectly fine upstream reply).
        // An NXDOMAIN/NODATA after aliases refers to the final CNAME target,
        // per RFC 2308's QNAME definition. Keep a second target-only negative
        // cache entry, while retaining the complete response under the
        // original name and QTYPE so the alias itself is never marked absent.
        let authority_name = if negative {
            terminal_cname.as_ref().unwrap_or(&key.name)
        } else {
            &key.name
        };
        let query_name = &key.name;
        let chain_names: std::collections::HashSet<DnsName> = {
            let mut set = std::collections::HashSet::new();
            set.insert(query_name.clone());
            // Walk to a fixed point — answers may be in any order so a single
            // pass isn't enough. Follow DNAME substitutions as well as
            // explicit CNAMEs so both the DNAME RR and its synthesized target
            // remain cacheable parts of an alias chain. Bounded by the answer
            // count, so cheap.
            loop {
                let mut grew = false;
                let known_names: Vec<_> = set.iter().cloned().collect();
                for rr in &response.answers {
                    if set.contains(&rr.name)
                        && let crate::protocol::rdata::RData::CNAME(target) = &rr.rdata
                        && set.insert(target.clone())
                    {
                        grew = true;
                    }
                    if rr.rtype == RecordType::DNAME {
                        for current_name in &known_names {
                            if let Ok(Some(target)) = dname_target(current_name, rr) {
                                if set.insert(rr.name.clone()) {
                                    grew = true;
                                }
                                if set.insert(target) {
                                    grew = true;
                                }
                            }
                        }
                    }
                }
                if !grew {
                    break;
                }
            }
            set
        };
        let answers: Vec<_> = response
            .answers
            .iter()
            .filter(|rr| chain_names.contains(&rr.name) || is_in_bailiwick(&rr.name, query_name))
            .cloned()
            .collect();
        // RFC 4035 section 3.1.3: the NSEC or NSEC3 records that prove a
        // negative or wildcard answer travel with it. An entry this resolver
        // validated keeps them, and the RRSIGs that cover them, so a DO=1
        // client gets the proof on a cache hit as on the first answer. Their
        // owners (a covering NSEC, NSEC3 hashes) are usually not ancestors
        // of QNAME; validation has already tied them to the answering zone.
        let validated = self.inner.dnssec_validator.is_enabled()
            && validation_status.is_servable_after_validation();
        let proof_rrsets: HashSet<(DnsName, RecordType)> = if validated {
            response
                .authority
                .iter()
                .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
                .map(|rr| (rr.name.clone(), rr.rtype))
                .collect()
        } else {
            HashSet::new()
        };
        let is_proof = |rr: &ResourceRecord| {
            !proof_rrsets.is_empty()
                && match rr.rtype {
                    RecordType::NSEC | RecordType::NSEC3 => true,
                    RecordType::RRSIG => rrsig_type_covered(rr).is_some_and(|covered| {
                        proof_rrsets.contains(&(rr.name.clone(), RecordType::from(covered)))
                    }),
                    _ => false,
                }
        };
        let authority: Vec<_> = response
            .authority
            .iter()
            .filter(|rr| is_in_bailiwick_authority(&rr.name, authority_name) || is_proof(rr))
            .cloned()
            .collect();
        // RFC 4035 section 5.3.3 for the proof RRsets of a negative entry:
        // the entry is not kept longer than the proof (whose TTL the miss
        // path capped by its signatures).
        let ttl = if negative {
            authority
                .iter()
                .filter(|rr| is_proof(rr))
                .map(|rr| rr.ttl)
                .min()
                .map_or(ttl, |proof_ttl| ttl.min(proof_ttl))
        } else {
            ttl
        };
        let signatures_expire_at = if validated {
            unix_time().and_then(|now| {
                crate::cache::entry::earliest_signature_expiration(
                    answers.iter().chain(&authority),
                    now,
                )
            })
        } else {
            None
        };
        let additional: Vec<_> = response
            .additional
            .iter()
            .filter(|rr| {
                // Additional records should be glue for NS names in the authority section
                authority.iter().any(|auth| {
                    if let crate::protocol::rdata::RData::NS(ns_name) = &auth.rdata {
                        rr.name == *ns_name
                    } else {
                        false
                    }
                }) || is_in_bailiwick(&rr.name, query_name)
            })
            .cloned()
            .collect();

        let mut entry = CacheEntry::new(
            answers,
            authority.clone(),
            additional,
            ttl,
            negative,
            negative_rcode,
        );
        entry.validation_status = self
            .inner
            .dnssec_validator
            .is_enabled()
            .then_some(validation_status);
        entry.dns64_synthesized = dns64_synthesized;
        entry.dnssec_ok = dnssec_ok;
        entry.signatures_expire_at = signatures_expire_at;
        entry.trust_anchor_fingerprint = trust_anchor_fingerprint;

        // RFC 2308 NXDOMAIN state is name-wide: a newer negative answer
        // must invalidate older positive RRsets at that owner. Conversely,
        // a newer NOERROR answer proves the owner exists and invalidates an
        // older name-wide NXDOMAIN while keeping unrelated positive types.
        if response.header.rcode == Rcode::NxDomain {
            self.inner.cache.flush_name_class(terminal_name, key.rclass);
            if terminal_name != &key.name {
                self.inner
                    .cache
                    .remove(&CacheKey::nxdomain(key.name.clone(), key.rclass));
            }
        } else if response.header.rcode == Rcode::NoError {
            self.inner
                .cache
                .remove(&CacheKey::nxdomain(key.name.clone(), key.rclass));
            if terminal_name != &key.name {
                self.inner
                    .cache
                    .remove(&CacheKey::nxdomain(terminal_name.clone(), key.rclass));
            }
        }

        if negative && let Some(target) = terminal_cname {
            if ttl > 0 {
                self.inner.cache.insert_preserving_ttl(key.clone(), entry);
            }
            let Some(target_ttl) = negative_ttl_value.filter(|ttl| *ttl > 0) else {
                return;
            };
            let mut target_entry =
                CacheEntry::new(vec![], authority, vec![], target_ttl, true, negative_rcode);
            target_entry.validation_status = self
                .inner
                .dnssec_validator
                .is_enabled()
                .then_some(validation_status);
            target_entry.dnssec_ok = dnssec_ok;
            target_entry.signatures_expire_at = signatures_expire_at;
            target_entry.trust_anchor_fingerprint = trust_anchor_fingerprint;
            let target_key = if response.header.rcode == Rcode::NxDomain {
                CacheKey::nxdomain(target, key.rclass)
            } else {
                CacheKey::new(target, key.rtype, key.rclass)
            };
            self.inner
                .cache
                .insert_preserving_ttl(target_key, target_entry);
            return;
        }

        let storage_key = if response.header.rcode == Rcode::NxDomain {
            CacheKey::nxdomain(key.name.clone(), key.rclass)
        } else {
            key.clone()
        };
        // RFC 4035 section 5.3.3: the TTL of authenticated data was capped to
        // its signatures; the configured TTL floor must not extend it.
        let authenticated = self.inner.dnssec_validator.is_enabled()
            && validation_status == ValidationStatus::Secure;
        if negative || authenticated {
            self.inner.cache.insert_preserving_ttl(storage_key, entry);
        } else {
            self.inner.cache.insert(storage_key, entry);
        }
    }

    fn invalidate_uncacheable_answer(
        &self,
        key: &CacheKey,
        terminal_name: &DnsName,
        response_rcode: Rcode,
    ) {
        if response_rcode == Rcode::NxDomain {
            self.inner.cache.flush_name_class(&key.name, key.rclass);
            if terminal_name != &key.name {
                self.inner.cache.flush_name_class(terminal_name, key.rclass);
            }
            return;
        }

        for name in [&key.name, terminal_name] {
            self.inner
                .cache
                .remove(&CacheKey::new(name.clone(), key.rtype, key.rclass));
            self.inner
                .cache
                .remove(&CacheKey::nxdomain(name.clone(), key.rclass));
        }
    }

    fn build_cached_response(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        entry: &CacheEntry,
    ) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::Question;

        let mut message = Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: if entry.negative {
                    entry.negative_rcode
                } else {
                    Rcode::NoError
                },
                qd_count: 1,
                an_count: entry.answers.len() as u16,
                ns_count: entry.authority.len() as u16,
                ar_count: entry.additional.len() as u16,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: entry.answers_with_adjusted_ttl(),
            // minimal-responses: keep authority only when the client needs
            // SOA for negative caching; drop additional unconditionally. A
            // validated positive answer keeps its NSEC or NSEC3 proof (a
            // wildcard expansion, RFC 4035 section 3.1.3.3); the DO=0 strip
            // removes it for clients that did not ask for DNSSEC records.
            authority: if crate::protocol::minimal_keep_authority(entry.negative) {
                entry.authority_with_adjusted_ttl()
            } else if entry.validation_status.is_some() {
                entry.denial_proof_with_adjusted_ttl()
            } else {
                Vec::new()
            },
            additional: Vec::new(),
            edns: None,
        };
        message.header.ns_count = message.authority.len() as u16;
        message
    }

    /// Build a response from a stale cache entry (RFC 8767). Same shape as
    /// `build_cached_response` but every record's TTL is clamped to the
    /// configured stale-answer TTL so clients re-query quickly once upstream
    /// recovers instead of latching the stale data for its original TTL.
    fn build_stale_response(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        entry: &CacheEntry,
    ) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::{Question, ResourceRecord};

        // RFC 8767 requires a positive TTL on every stale record, even if a
        // resolver is constructed directly instead of through validated config.
        let stale_ttl = self.inner.stale_answer_ttl.max(1);
        let with_stale_ttl = |records: &[ResourceRecord]| -> Vec<ResourceRecord> {
            records
                .iter()
                .map(|rr| ResourceRecord {
                    name: rr.name.clone(),
                    rtype: rr.rtype,
                    rclass: rr.rclass,
                    ttl: stale_ttl,
                    rdata: rr.rdata.clone(),
                })
                .collect()
        };

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: if entry.negative {
                    entry.negative_rcode
                } else {
                    Rcode::NoError
                },
                qd_count: 1,
                an_count: entry.answers.len() as u16,
                ns_count: entry.authority.len() as u16,
                ar_count: entry.additional.len() as u16,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: with_stale_ttl(&entry.answers),
            authority: if crate::protocol::minimal_keep_authority(entry.negative) {
                with_stale_ttl(&entry.authority)
            } else {
                Vec::new()
            },
            additional: Vec::new(),
            edns: {
                let mut opt = crate::protocol::edns::EdnsOpt::default();
                let code = if entry.negative && entry.negative_rcode == Rcode::NxDomain {
                    crate::protocol::edns::EdeCode::StaleNxdomainAnswer
                } else {
                    crate::protocol::edns::EdeCode::StaleAnswer
                };
                opt.push_ede(code, "");
                Some(opt)
            },
        }
    }

    fn build_servfail(&self, name: &DnsName, rtype: RecordType, rclass: RecordClass) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::Question;

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::ServFail,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
    }
}

/// The classification of one RRset, and the signer and RRSIG label count
/// of the signature that verified it, if one did.
struct RrsetValidation {
    status: ValidationStatus,
    verified_by: Option<(DnsName, u8)>,
}

impl RrsetValidation {
    fn status(status: ValidationStatus) -> Self {
        Self {
            status,
            verified_by: None,
        }
    }
}

/// The type an RRSIG record covers, or `None` for another record or a
/// malformed RRSIG.
fn rrsig_type_covered(record: &ResourceRecord) -> Option<u16> {
    match &record.rdata {
        RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
            RrsigData::from_rdata(data).map(|sig| sig.type_covered)
        }
        _ => None,
    }
}

/// Group the answer and authority records (RRSIGs excluded) into RRsets.
fn group_rrsets(response: &Message) -> Vec<Vec<ResourceRecord>> {
    let mut rrsets: Vec<Vec<ResourceRecord>> = Vec::new();
    for record in response
        .answers
        .iter()
        .chain(&response.authority)
        .filter(|record| record.rtype != RecordType::RRSIG)
    {
        if let Some(rrset) = rrsets.iter_mut().find(|rrset| {
            rrset[0].name == record.name
                && rrset[0].rtype == record.rtype
                && rrset[0].rclass == record.rclass
        }) {
            rrset.push(record.clone());
        } else {
            rrsets.push(vec![record.clone()]);
        }
    }
    rrsets
}

/// RFC 4035 section 5.3.3: the TTL of an authenticated RRset and of its
/// RRSIGs is at most the RRSIG's Original TTL and the time left before the
/// signature expires. Applied to every signed answer and authority RRset so
/// neither the client nor the cache keeps the data past its signature.
fn cap_ttls_to_signatures(response: &mut Message, now: u32) {
    let signatures: Vec<(DnsName, u16, u32)> = response
        .answers
        .iter()
        .chain(&response.authority)
        .filter(|record| record.rtype == RecordType::RRSIG)
        .filter_map(|record| match &record.rdata {
            RData::Raw { data, .. } => RrsigData::from_rdata(data).map(|sig| {
                let remaining = sig.sig_expiration.wrapping_sub(now);
                let remaining = if remaining < (1 << 31) { remaining } else { 0 };
                (
                    record.name.clone(),
                    sig.type_covered,
                    record.ttl.min(sig.original_ttl).min(remaining),
                )
            }),
            _ => None,
        })
        .collect();
    let ceiling = |name: &DnsName, covered: u16| {
        signatures
            .iter()
            .filter(|(owner, sig_covered, _)| owner == name && *sig_covered == covered)
            .map(|(_, _, ttl)| *ttl)
            .min()
    };
    for record in response
        .answers
        .iter_mut()
        .chain(response.authority.iter_mut())
    {
        let covered = if record.rtype == RecordType::RRSIG {
            match &record.rdata {
                RData::Raw { data, .. } => RrsigData::from_rdata(data).map(|sig| sig.type_covered),
                _ => None,
            }
        } else {
            Some(u16::from(record.rtype))
        };
        if let Some(limit) = covered.and_then(|covered| ceiling(&record.name, covered)) {
            record.ttl = record.ttl.min(limit);
        }
    }
}

/// RFC 4035 section 4.7: serve-stale must not hand a client that asked for
/// validation data that was never validated Secure or Insecure (an entry
/// stored for a CD=1 client, or one that failed validation).
fn stale_entry_is_servable(
    entry: &CacheEntry,
    validation_required: bool,
    current_anchor_fp: u64,
) -> bool {
    !validation_required
        || (entry
            .validation_status
            .is_some_and(ValidationStatus::is_servable_after_validation)
            && (current_anchor_fp == 0 || entry.trust_anchor_fingerprint == current_anchor_fp))
}

fn message_records(message: &Message) -> Vec<ResourceRecord> {
    message
        .answers
        .iter()
        .chain(&message.authority)
        .chain(&message.additional)
        .cloned()
        .collect()
}

/// RFC 4035 §3.2.1: a recursive name server must remove DNSSEC
/// authentication records when the client did not set DO, while preserving
/// any DNSSEC RR type the client explicitly asked for.
fn strip_authenticating_dnssec_rrs(response: &mut Message, requested_type: RecordType) {
    let should_keep = |record: &ResourceRecord| {
        !crate::cache::entry::is_dnssec_authentication_type(record.rtype)
            || record.rtype == requested_type
    };
    response.answers.retain(should_keep);
    response.authority.retain(should_keep);
    response.additional.retain(should_keep);
    response.header.an_count = response.answers.len() as u16;
    response.header.ns_count = response.authority.len() as u16;
    response.header.ar_count = response.additional.len() as u16;
}

/// Attach an RFC 8914 Extended DNS Error option onto a resolver response.
fn add_ede(response: &mut Message, code: crate::protocol::edns::EdeCode, extra_text: &str) {
    let edns = response.edns.get_or_insert_with(Default::default);
    edns.push_ede(code, extra_text);
}

/// RFC 8914 Extended DNS Errors for servable validation outcomes (NSEC3
/// iteration limit 27 and validation work-limit 6).
fn add_validation_ede(response: &mut Message, status: ValidationStatus) {
    add_validation_ede_inner(response, status, false);
}

/// RFC 8914 Extended DNS Errors for SERVFAIL validation rejections (adds
/// EDE 6 DNSSEC Bogus and EDE 5 DNSSEC Indeterminate in addition to 27 / work-limit).
fn add_validation_failure_ede(response: &mut Message, status: ValidationStatus) {
    add_validation_ede_inner(response, status, true);
}

fn add_validation_ede_inner(response: &mut Message, status: ValidationStatus, is_failure: bool) {
    use crate::protocol::edns::EdeCode;
    let (code, extra_text): (EdeCode, &str) = match status {
        ValidationStatus::UnsupportedNsec3Iterations => (EdeCode::UnsupportedNsec3Iterations, ""),
        ValidationStatus::ValidationLimitExceeded => {
            (EdeCode::DnssecBogus, VALIDATION_LIMIT_EDE_TEXT)
        }
        ValidationStatus::Bogus if is_failure => (EdeCode::DnssecBogus, ""),
        ValidationStatus::Indeterminate if is_failure => (EdeCode::DnssecIndeterminate, ""),
        _ => return,
    };
    add_ede(response, code, extra_text);
}

/// EXTRA-TEXT of the EDE sent when validation stops at a work limit.
const VALIDATION_LIMIT_EDE_TEXT: &str = "DNSSEC validation work limit exceeded";

fn negative_cname_target(message: &Message, qname: &DnsName, qtype: RecordType) -> Option<DnsName> {
    if qtype == RecordType::CNAME {
        return None;
    }
    let mut current = qname.clone();
    let mut followed = false;
    for _ in 0..16 {
        let target = message.answers.iter().find_map(|rr| {
            if rr.name == current
                && rr.rtype == RecordType::CNAME
                && let RData::CNAME(target) = &rr.rdata
            {
                Some(target.clone())
            } else {
                None
            }
        });
        let Some(target) = target else {
            return followed.then_some(current);
        };
        if message
            .answers
            .iter()
            .any(|rr| rr.name == target && rr.rtype == qtype)
        {
            return None;
        }
        followed = true;
        current = target;
    }
    None
}

fn dname_synthesized_cname_matches(response: &Message, cname: &ResourceRecord) -> Option<bool> {
    if cname.rtype != RecordType::CNAME {
        return None;
    }
    let RData::CNAME(cname_target) = &cname.rdata else {
        return None;
    };
    response.answers.iter().find_map(|dname| {
        if dname.rtype != RecordType::DNAME
            || dname.rclass != cname.rclass
            || cname.name == dname.name
            || !cname.name.is_subdomain_of(&dname.name)
        {
            return None;
        }
        let substitution_matches = matches!(
            dname_target(&cname.name, dname),
            Ok(Some(target)) if target == *cname_target
        );
        let cname_is_signed = response.answers.iter().any(|record| {
            record.name == cname.name
                && record.rtype == RecordType::RRSIG
                && matches!(&record.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|sig| sig.type_covered == u16::from(RecordType::CNAME)))
        });
        Some(substitution_matches && !cname_is_signed)
    })
}

fn unix_time() -> Option<u32> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs() as u32)
}

fn root_dnskeys(records: &[ResourceRecord]) -> Vec<DnskeyData> {
    let root = DnsName::root();
    records
        .iter()
        .filter(|record| record.name == root && record.rtype == RecordType::DNSKEY)
        .filter_map(|record| match &record.rdata {
            RData::Raw { data, .. } => DnskeyData::from_rdata(data),
            _ => None,
        })
        .collect()
}

fn without_verified_revocations(
    keys: Vec<DnskeyData>,
    verified_revocations: &[DnskeyData],
) -> Vec<DnskeyData> {
    if verified_revocations.is_empty() {
        return keys;
    }
    keys.into_iter()
        .filter(|key| {
            !verified_revocations
                .iter()
                .any(|revoked| key.to_rdata() == revoked.to_rdata())
        })
        .collect()
}

fn root_refresh_intervals(
    records: &[ResourceRecord],
    now: u32,
    original_ttl: u32,
) -> Result<(Duration, Duration), ChainValidationError> {
    let root = DnsName::root();
    let signature_remaining = records
        .iter()
        .filter(|record| record.name == root && record.rtype == RecordType::RRSIG)
        .filter_map(|record| match &record.rdata {
            RData::Raw { data, .. } => RrsigData::from_rdata(data),
            _ => None,
        })
        .filter(|signature| signature.type_covered == u16::from(RecordType::DNSKEY))
        .map(|signature| signature.sig_expiration.wrapping_sub(now).min(1 << 31))
        .filter(|remaining| *remaining > 0)
        .min()
        .ok_or(ChainValidationError::MissingRrset)?;
    Ok(rfc5011_refresh_intervals(original_ttl, signature_remaining))
}

fn rfc5011_refresh_intervals(original_ttl: u32, signature_remaining: u32) -> (Duration, Duration) {
    let ttl = u64::from(original_ttl);
    let remaining = u64::from(signature_remaining);
    let query = (ttl / 2).min(remaining / 2).clamp(3600, 15 * 24 * 3600);
    let retry = (ttl / 10).min(remaining / 10).clamp(3600, 24 * 3600);
    (Duration::from_secs(query), Duration::from_secs(retry))
}

async fn run_rfc5011_refresh_schedule<F, Fut>(
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    refresh: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(Duration, Duration), ChainValidationError>>,
{
    run_rfc5011_refresh_schedule_observed(&mut shutdown, refresh, |_| std::future::ready(())).await;
}

async fn run_rfc5011_refresh_schedule_observed<F, Fut, H, HFut>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    mut refresh: F,
    mut on_schedule: H,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(Duration, Duration), ChainValidationError>>,
    H: FnMut(Duration) -> HFut,
    HFut: std::future::Future<Output = ()>,
{
    let mut interval = Duration::from_secs(3600);
    let mut retry_interval = interval;
    loop {
        if *shutdown.borrow() {
            break;
        }
        match refresh().await {
            Ok((next, retry)) => {
                interval = next;
                retry_interval = retry;
            }
            Err(error) => {
                tracing::warn!(%error, "RFC 5011 root DNSKEY refresh failed");
                // No authenticated lifetime is available before the first
                // successful refresh, so use RFC 5011's one-hour minimum.
                interval = retry_interval;
            }
        }
        let sleep = tokio::time::sleep(interval);
        tokio::pin!(sleep);
        on_schedule(interval).await;
        tokio::select! {
            _ = &mut sleep => {},
            changed = shutdown.changed() => if changed.is_err() || *shutdown.borrow() { break; },
        }
    }
}

fn material_expiry(records: &[ResourceRecord], now_unix: u32) -> Option<Instant> {
    let lifetime = material_expiry_lifetime(records, now_unix)?;
    Instant::now().checked_add(Duration::from_secs(lifetime))
}

fn material_expiry_lifetime(records: &[ResourceRecord], now_unix: u32) -> Option<u64> {
    let ttl = records
        .iter()
        .filter(|record| {
            matches!(
                record.rtype,
                RecordType::DNSKEY | RecordType::DS | RecordType::RRSIG
            )
        })
        .map(|record| record.ttl)
        .min()?;
    let signature_lifetime = records
        .iter()
        .filter(|record| record.rtype == RecordType::RRSIG)
        .filter_map(|record| match &record.rdata {
            RData::Raw { data, .. } => RrsigData::from_rdata(data),
            _ => None,
        })
        .map(|sig| sig.sig_expiration.wrapping_sub(now_unix))
        .filter(|remaining| *remaining < (1 << 31))
        .min()?;
    let lifetime = u64::from(ttl.min(signature_lifetime));
    (lifetime > 0).then_some(lifetime)
}

fn is_subdomain_or_equal(name: &DnsName, zone: &DnsName) -> bool {
    let name_labels = name.labels();
    let zone_labels = zone.labels();
    name_labels.len() >= zone_labels.len()
        && name_labels[name_labels.len() - zone_labels.len()..] == *zone_labels
}

fn validation_status_for_chain_error(error: &ChainValidationError) -> ValidationStatus {
    match error {
        // Authenticated evidence that the zone is unsigned: a DS absence
        // proven by the parent (RFC 4035 section 5.2), or an authenticated DS
        // or DNSKEY set whose algorithms or digests are all unsupported or
        // deprecated (RFC 4035 section 5.2, RFC 6840 section 5.2, RFC 9905).
        // The chain primitives only return the algorithm errors for
        // authenticated data, never for an RRSIG's algorithm field.
        ChainValidationError::InsecureDelegation
        | ChainValidationError::InsecureSigningAlgorithm
        | ChainValidationError::UnsupportedAlgorithm
        | ChainValidationError::UnsupportedDigest => ValidationStatus::Insecure,
        ChainValidationError::UnsupportedNsec3Iterations => {
            ValidationStatus::UnsupportedNsec3Iterations
        }
        ChainValidationError::ValidationLimitExceeded => ValidationStatus::ValidationLimitExceeded,
        // RFC 4035 section 5: below a configured trust anchor, a chain that
        // cannot be built from the data received is Bogus, and section 5.5
        // requires SERVFAIL for a recursive query. This covers DNSSEC data
        // the path did not deliver (an error RCODE, no answer, or RRsets
        // without their RRSIGs), a signer that is not a zone apex
        // (NotDelegation), a denial that proves nothing, and RFC 5011 state
        // that could not be stored.
        ChainValidationError::NotDelegation
        | ChainValidationError::UnsupportedDenialProof
        | ChainValidationError::TrustAnchorState
        | ChainValidationError::MissingRrset
        | ChainValidationError::UpstreamRcode(_)
        | ChainValidationError::UpstreamUnavailable
        | ChainValidationError::MalformedRrset
        | ChainValidationError::TrustAnchorMismatch
        | ChainValidationError::DsMismatch
        | ChainValidationError::SignatureInvalid => ValidationStatus::Bogus,
    }
}

/// Check if a record name is in-bailiwick for the query.
/// A record is in-bailiwick if it's the query name itself, or a parent/ancestor of it.
fn terminal_cname_target(query_name: &DnsName, answers: &[ResourceRecord]) -> Option<DnsName> {
    let mut current = query_name.clone();
    let mut followed = false;
    for _ in 0..16 {
        let target = answers.iter().find_map(|record| {
            if record.name == current
                && record.rtype == RecordType::CNAME
                && let RData::CNAME(target) = &record.rdata
            {
                Some(target.clone())
            } else {
                None
            }
        });
        let Some(target) = target else {
            return followed.then_some(current);
        };
        current = target;
        followed = true;
    }
    let has_more_alias = answers
        .iter()
        .any(|record| record.name == current && record.rtype == RecordType::CNAME);
    (followed && !has_more_alias).then_some(current)
}

fn is_in_bailiwick(record_name: &DnsName, query_name: &DnsName) -> bool {
    // Answer records should match the query name (or be in a CNAME chain)
    record_name == query_name || query_name.is_subdomain_of(record_name)
}

/// Check if an authority record name is in-bailiwick.
/// Authority records should be for a parent zone of the query name.
fn is_in_bailiwick_authority(record_name: &DnsName, query_name: &DnsName) -> bool {
    query_name.is_subdomain_of(record_name) || record_name == query_name
}

/// Transform an A answer set into a DNS64 AAAA answer set (RFC 6147 §5.1):
/// CNAME and DNAME chain records, and signatures covering those retained
/// records, pass through unchanged. Each A becomes a AAAA with the IPv4
/// embedded in `prefix`; unrelated records and signatures for replaced A
/// records are dropped. TTLs are preserved per record (the cache applies its
/// usual min/max clamps).
fn synthesize_aaaa_records(
    answers: &[crate::protocol::record::ResourceRecord],
    prefix: Dns64Prefix,
    ttl_ceiling: u32,
) -> Vec<crate::protocol::record::ResourceRecord> {
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(v4) => Some(ResourceRecord {
                name: rr.name.clone(),
                rtype: RecordType::AAAA,
                rclass: rr.rclass,
                ttl: rr.ttl.min(ttl_ceiling),
                rdata: RData::AAAA(prefix.embed(*v4)),
            }),
            RData::CNAME(_) => Some(rr.clone()),
            _ if rr.rtype == RecordType::DNAME => Some(rr.clone()),
            RData::Raw { data, .. }
                if rr.rtype == RecordType::RRSIG
                    && RrsigData::from_rdata(data).is_some_and(|signature| {
                        answers.iter().any(|covered| {
                            covered.name == rr.name
                                && covered.rclass == rr.rclass
                                && u16::from(covered.rtype) == signature.type_covered
                                && matches!(covered.rtype, RecordType::CNAME | RecordType::DNAME)
                        })
                    }) =>
            {
                Some(rr.clone())
            }
            _ => None,
        })
        .collect()
}

/// Return the target name produced by applying a DNAME RR to a strict
/// descendant of its owner. DNAME RDATA is stored as uncompressed type-39
/// wire data, so require a complete, valid target name before substitution.
enum DnameTargetError {
    NameTooLong,
    Malformed,
}

fn dname_target(
    name: &DnsName,
    record: &ResourceRecord,
) -> Result<Option<DnsName>, DnameTargetError> {
    if record.rtype != RecordType::DNAME
        || record.rclass != RecordClass::IN
        || name == &record.name
        || !name.is_subdomain_of(&record.name)
    {
        return Ok(None);
    }
    let RData::Raw {
        type_code: 39,
        data,
    } = &record.rdata
    else {
        return Err(DnameTargetError::Malformed);
    };
    let (target, consumed) = DnsName::decode(data, 0).map_err(|_| DnameTargetError::Malformed)?;
    if consumed != data.len() {
        return Err(DnameTargetError::Malformed);
    }
    let prefix_len = name
        .labels()
        .len()
        .checked_sub(record.name.labels().len())
        .ok_or(DnameTargetError::Malformed)?;
    let mut labels = name.labels()[..prefix_len].to_vec();
    labels.extend(target.labels().iter().cloned());
    match DnsName::from_labels(&labels) {
        Ok(target) => Ok(Some(target)),
        Err(crate::protocol::name::NameError::NameTooLong(_)) => Err(DnameTargetError::NameTooLong),
        Err(_) => Err(DnameTargetError::Malformed),
    }
}

fn prepend_dns64_cname_chain(response: &mut Message, chain: &mut Vec<ResourceRecord>) {
    chain.append(&mut response.answers);
    response.answers = std::mem::take(chain);
    response.header.an_count = response.answers.len() as u16;
}

fn use_dns64_a_response(response: &mut Message, a_response: Message) {
    response.header.rcode = a_response.header.rcode;
    response.answers = a_response.answers;
    response.authority = a_response.authority;
    response.additional = a_response.additional;
    response.header.an_count = response.answers.len() as u16;
    response.header.ns_count = response.authority.len() as u16;
    response.header.ar_count = response.additional.len() as u16;
    // DNSSEC status from an A response is not yet validated in DNS64 mode.
    response.header.ad = false;
}

fn dns64_synthesis_ttl(response: &Message) -> u32 {
    response
        .authority
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
            _ => None,
        })
        .min()
        .unwrap_or(600)
}

/// Bound cached DNS64 synthesis by the remaining lifetime of every source
/// signature. A synthesized AAAA RRset has no RRSIG of its own.
fn dnssec_signature_ttl_ceiling(response: &Message) -> Option<u32> {
    let now = unix_time()?;
    dnssec_signature_ttl_ceiling_at(response, now)
}

fn dnssec_signature_ttl_ceiling_at(response: &Message, now: u32) -> Option<u32> {
    response
        .answers
        .iter()
        .chain(&response.authority)
        .filter(|record| record.rtype == RecordType::RRSIG)
        .filter_map(|record| match &record.rdata {
            RData::Raw { data, .. } => RrsigData::from_rdata(data),
            _ => None,
        })
        .map(|signature| signature.sig_expiration.wrapping_sub(now))
        .filter(|remaining| *remaining < (1 << 31))
        .min()
}

fn is_dns64_excluded_aaaa(record: &ResourceRecord, exclusions: &[Dns64ExclusionPrefix]) -> bool {
    let RData::AAAA(address) = &record.rdata else {
        return false;
    };
    exclusions.iter().any(|prefix| prefix.contains(*address))
}

fn dns64_ptr_target(query_name: &DnsName, prefix: Dns64Prefix) -> Option<DnsName> {
    let labels = query_name.labels();
    if labels.len() != 34
        || labels[32] != "ip6"
        || labels[33] != "arpa"
        || labels[..32].iter().any(|label| label.len() != 1)
    {
        return None;
    }

    // RFC 3596 §2.5 presents IPv6 nibbles least-significant first in the
    // reverse tree; reverse them back into network order before parsing.
    let mut octets = [0u8; 16];
    for (index, label) in labels[..32].iter().rev().enumerate() {
        let nibble = u8::from_str_radix(label, 16).ok()?;
        if index % 2 == 0 {
            octets[index / 2] = nibble << 4;
        } else {
            octets[index / 2] |= nibble;
        }
    }
    let address = std::net::Ipv6Addr::from(octets);
    let ipv4 = prefix
        .extract(address)
        .or_else(|| Dns64Prefix::parse("64:ff9b::/96")?.extract(address))?;
    let mut reverse_labels = ipv4
        .octets()
        .iter()
        .rev()
        .map(u8::to_string)
        .collect::<Vec<_>>();
    reverse_labels.push("in-addr".to_string());
    reverse_labels.push("arpa".to_string());
    DnsName::from_labels(&reverse_labels).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_timeout_override_applies_before_resolver_is_shared() {
        let mut resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 3600),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        assert_eq!(resolver.inner.query_timeout, Duration::from_secs(5));
        resolver.set_query_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(resolver.inner.query_timeout, Duration::from_secs(30));

        let _shared = resolver.clone();
        assert!(resolver.set_query_timeout(Duration::from_secs(10)).is_err());
    }

    /// The chain primitives return the algorithm errors only for
    /// authenticated DS or DNSKEY data, so they mean a provably insecure
    /// zone (RFC 4035 section 5.2, RFC 6840 section 5.2, RFC 9905). Every
    /// other chain failure is Bogus: nothing maps to Indeterminate.
    #[test]
    fn rfc9905_deprecated_signing_algorithms_map_to_insecure_status() {
        for insecure in [
            ChainValidationError::InsecureSigningAlgorithm,
            ChainValidationError::UnsupportedAlgorithm,
            ChainValidationError::UnsupportedDigest,
            ChainValidationError::InsecureDelegation,
        ] {
            assert_eq!(
                validation_status_for_chain_error(&insecure),
                ValidationStatus::Insecure,
                "{insecure:?}"
            );
        }
        for bogus in [
            ChainValidationError::NotDelegation,
            ChainValidationError::UnsupportedDenialProof,
            ChainValidationError::TrustAnchorState,
            ChainValidationError::MissingRrset,
            ChainValidationError::SignatureInvalid,
        ] {
            assert_eq!(
                validation_status_for_chain_error(&bogus),
                ValidationStatus::Bogus,
                "{bogus:?}"
            );
        }
        assert_eq!(
            validation_status_for_chain_error(&ChainValidationError::ValidationLimitExceeded),
            ValidationStatus::ValidationLimitExceeded
        );
    }

    /// RFC 4035 sections 4.3 and 5.5: after validation a CD=0 client may only
    /// receive Secure or provably Insecure data (and the RFC 9276 NSEC3
    /// iteration case, which is authenticated and served as insecure).
    #[test]
    fn only_secure_or_proven_insecure_states_are_served_after_validation() {
        for (status, servable) in [
            (ValidationStatus::Secure, true),
            (ValidationStatus::Insecure, true),
            (ValidationStatus::UnsupportedNsec3Iterations, true),
            (ValidationStatus::Indeterminate, false),
            (ValidationStatus::Bogus, false),
            (ValidationStatus::ValidationLimitExceeded, false),
        ] {
            assert_eq!(
                status.is_servable_after_validation(),
                servable,
                "{status:?}"
            );
        }
        assert_eq!(
            ValidationStatus::Insecure.worst(ValidationStatus::Bogus),
            ValidationStatus::Bogus
        );
        assert_eq!(
            ValidationStatus::Secure.worst(ValidationStatus::Insecure),
            ValidationStatus::Insecure
        );
    }

    #[tokio::test]
    async fn resolver_advertises_recursion_when_forwarder_response_has_ra_clear() {
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..len]).unwrap();
            response.header.qr = true;
            response.header.ra = false;
            upstream.send_to(&response.encode(), peer).await.unwrap();
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 3600),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve(
                &DnsName::from_str("delegated.example.").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;

        assert!(
            response.header.ra,
            "RA reports this resolver's capability, not the upstream bit"
        );
        server.await.unwrap();
    }

    #[test]
    fn rfc4035_no_do_strips_authentication_but_keeps_explicit_dnssec_qtype() {
        let name = DnsName::from_str("example.com.").unwrap();
        let mut response = Message::decode(&[0; 12]).unwrap();
        response.header.id = 0x1234;
        response.answers = vec![
            ResourceRecord {
                name: name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A("192.0.2.1".parse().unwrap()),
            },
            ResourceRecord {
                name: name.clone(),
                rtype: RecordType::RRSIG,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::RRSIG),
                    data: vec![0; 18],
                },
            },
        ];
        response.authority.push(ResourceRecord {
            name: name.clone(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data: vec![0],
            },
        });
        strip_authenticating_dnssec_rrs(&mut response, RecordType::A);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.authority.len(), 0);
        assert_eq!(response.header.an_count, 1);
        assert_eq!(response.header.ns_count, 0);

        let mut explicit_rrsig = Message::decode(&[0; 12]).unwrap();
        explicit_rrsig.header.id = 0x1235;
        explicit_rrsig.answers.push(ResourceRecord {
            name,
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: vec![0; 18],
            },
        });
        strip_authenticating_dnssec_rrs(&mut explicit_rrsig, RecordType::RRSIG);
        assert_eq!(explicit_rrsig.answers.len(), 1);
        assert_eq!(explicit_rrsig.header.an_count, 1);
    }

    #[tokio::test]
    async fn dnssec_chain_material_uses_configured_forwarder_with_do_and_cd() {
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) =
                tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut packet))
                    .await
                    .expect("DNSSEC material query reaches configured forwarder")
                    .unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            assert!(query.header.cd, "forwarder query asks for unchecked data");
            assert!(query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok));
            assert_eq!(query.questions[0].name, DnsName::root());
            assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
            let mut response = query;
            response.header.qr = true;
            response.header.ra = true;
            upstream.send_to(&response.encode(), peer).await.unwrap();
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 3600),
            vec![upstream_addr],
            5,
            DnssecValidator::new(true),
            false,
            30,
        );
        let response = resolver
            .fetch_dnssec_material(&DnsName::root(), RecordType::DNSKEY)
            .await
            .unwrap();
        assert!(response.header.qr);
        server.await.unwrap();
    }

    /// How a fake forwarder degrades the DNSSEC data of a signed hierarchy.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ForwarderDnssecShape {
        /// Every RRSIG is returned: the chain validates.
        Signed,
        /// Every RRSIG is removed, as a DNSSEC-oblivious forwarder does
        /// (measured: Docker's embedded DNS under OrbStack).
        StripsSignatures,
        /// DNSKEY and DS queries are answered REFUSED.
        RefusesChainQueries,
        /// Only the parent's RRSIG over the child DS RRset is removed.
        StripsDsSignature,
        /// The chain is served intact, but the address query is answered
        /// SERVFAIL with AA, RA and AD set, as the measured intercepting path
        /// answers it.
        ServfailWithAd,
    }

    /// Resolve www.example. A through a fake forwarder serving a signed
    /// root -> example. hierarchy in the given shape. A fresh resolver is used
    /// for each query so the CD answer cannot come from the validated cache.
    async fn resolve_through_forwarder_shape(
        shape: ForwarderDnssecShape,
        checking_disabled: bool,
    ) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::Question;
        use std::collections::HashMap;
        use tokio::net::UdpSocket;

        let now = unix_time().unwrap();
        let root = DnsName::root();
        let example = DnsName::from_str("example").unwrap();
        let www = DnsName::from_str("www.example").unwrap();
        let (root_key, root_pair) = test_dnskey_pair(91, 257);
        let (example_key, example_pair) = test_dnskey_pair(92, 257);

        let mut fixtures: HashMap<(DnsName, RecordType), Vec<ResourceRecord>> = HashMap::new();
        let root_keys = vec![test_dnskey_record(&root, &root_key)];
        let mut root_answer = root_keys.clone();
        root_answer.push(test_sign_rrset(
            &root_keys, &root, &root_key, &root_pair, now,
        ));
        fixtures.insert((root.clone(), RecordType::DNSKEY), root_answer);
        let example_ds = vec![test_ds_record(&example, &example_key)];
        let mut ds_answer = example_ds.clone();
        if shape != ForwarderDnssecShape::StripsDsSignature {
            ds_answer.push(test_sign_rrset(
                &example_ds,
                &root,
                &root_key,
                &root_pair,
                now,
            ));
        }
        fixtures.insert((example.clone(), RecordType::DS), ds_answer);
        let example_keys = vec![test_dnskey_record(&example, &example_key)];
        let mut example_key_answer = example_keys.clone();
        example_key_answer.push(test_sign_rrset(
            &example_keys,
            &example,
            &example_key,
            &example_pair,
            now,
        ));
        fixtures.insert((example.clone(), RecordType::DNSKEY), example_key_answer);
        let address = vec![ResourceRecord {
            name: www.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.80".parse().unwrap()),
        }];
        let mut address_answer = address.clone();
        address_answer.push(test_sign_rrset(
            &address,
            &example,
            &example_key,
            &example_pair,
            now,
        ));
        fixtures.insert((www.clone(), RecordType::A), address_answer);

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                let question = query.questions.first().unwrap().clone();
                let refused = shape == ForwarderDnssecShape::RefusesChainQueries
                    && matches!(question.qtype, RecordType::DNSKEY | RecordType::DS);
                let servfail_with_ad = shape == ForwarderDnssecShape::ServfailWithAd
                    && question.qtype == RecordType::A;
                let mut answers = if refused || servfail_with_ad {
                    Vec::new()
                } else {
                    fixtures
                        .get(&(question.name.clone(), question.qtype))
                        .cloned()
                        .unwrap_or_default()
                };
                if shape == ForwarderDnssecShape::StripsSignatures {
                    answers.retain(|record| record.rtype != RecordType::RRSIG);
                }
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: servfail_with_ad,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: servfail_with_ad,
                        cd: query.header.cd,
                        rcode: if refused {
                            Rcode::Refused
                        } else if servfail_with_ad {
                            Rcode::ServFail
                        } else {
                            Rcode::NoError
                        },
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: vec![Question {
                        name: question.name,
                        qtype: question.qtype,
                        qclass: question.qclass,
                    }],
                    answers,
                    authority: vec![],
                    additional: vec![],
                    // A stripping forwarder does not echo DO either.
                    edns: None,
                };
                udp.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![server],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.trust_anchors = vec![test_root_anchor(&root_key)];
        let response = resolver
            .resolve(&www, RecordType::A, RecordClass::IN, checking_disabled)
            .await;
        upstream.abort();
        response
    }

    #[tokio::test]
    async fn validating_forwarder_mode_authenticates_a_fully_signed_chain() {
        let response = resolve_through_forwarder_shape(ForwarderDnssecShape::Signed, false).await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.header.ad, "the fixture chain must validate");
        assert!(
            response
                .answers
                .iter()
                .any(|record| record.rtype == RecordType::A)
        );
    }

    /// RFC 4035 section 5: below a configured trust anchor, DNSSEC data the
    /// path does not deliver makes the answer Bogus, and section 5.5 requires
    /// SERVFAIL for a recursive query. Serving it without AD would let a
    /// stripping or refusing path bypass validation. CD still answers.
    async fn assert_forwarder_shape_fails_closed(shape: ForwarderDnssecShape) {
        let response = resolve_through_forwarder_shape(shape, false).await;
        assert_eq!(
            response.header.rcode,
            Rcode::ServFail,
            "{shape:?}: an answer that cannot be validated must not be served"
        );
        assert!(!response.header.ad, "{shape:?}");
        assert!(response.answers.is_empty(), "{shape:?}");

        // CD asks the resolver not to validate (RFC 4035 section 3.2.2), so
        // the same path still answers.
        let unchecked = resolve_through_forwarder_shape(shape, true).await;
        assert_eq!(unchecked.header.rcode, Rcode::NoError, "{shape:?} with CD");
        assert!(!unchecked.header.ad, "{shape:?} with CD");
        assert!(
            unchecked
                .answers
                .iter()
                .any(|record| record.rtype == RecordType::A),
            "{shape:?} with CD"
        );
    }

    #[tokio::test]
    async fn validating_resolver_fails_closed_when_forwarder_strips_signatures() {
        assert_forwarder_shape_fails_closed(ForwarderDnssecShape::StripsSignatures).await;
    }

    #[tokio::test]
    async fn validating_resolver_fails_closed_when_forwarder_refuses_chain_queries() {
        assert_forwarder_shape_fails_closed(ForwarderDnssecShape::RefusesChainQueries).await;
    }

    #[tokio::test]
    async fn validating_resolver_fails_closed_when_ds_signature_is_missing() {
        assert_forwarder_shape_fails_closed(ForwarderDnssecShape::StripsDsSignature).await;
    }

    /// RFC 4035 section 3.2.3: AD may be set only when every answer and
    /// authority RRset was validated as Secure. A relayed upstream SERVFAIL
    /// was validated as nothing, so its AD bit must not reach the client,
    /// with or without CD; the same harness still sets AD on a Secure answer.
    #[tokio::test]
    async fn rfc4035_relayed_upstream_servfail_with_ad_reaches_the_client_with_ad_clear() {
        for checking_disabled in [false, true] {
            let relayed = resolve_through_forwarder_shape(
                ForwarderDnssecShape::ServfailWithAd,
                checking_disabled,
            )
            .await;
            assert_eq!(
                relayed.header.rcode,
                Rcode::ServFail,
                "cd={checking_disabled}"
            );
            assert!(
                !relayed.header.ad,
                "cd={checking_disabled}: an unvalidated SERVFAIL must not carry AD"
            );
            assert!(!relayed.header.aa, "cd={checking_disabled}");
            assert!(relayed.answers.is_empty(), "cd={checking_disabled}");
        }

        let secure = resolve_through_forwarder_shape(ForwarderDnssecShape::Signed, false).await;
        assert_eq!(secure.header.rcode, Rcode::NoError);
        assert!(secure.header.ad, "a validated Secure answer keeps AD");
    }

    /// The measured case: in iterative mode a network interceptor answered
    /// the root queries with SERVFAIL and AA, RA and AD set, and the client
    /// saw SERVFAIL with AD. The iterator returns that response as final, so
    /// the resolver relays it; AD must be clear whether or not it validates.
    #[tokio::test]
    async fn rfc4035_iterative_servfail_with_ad_from_an_intercepting_root_is_relayed_without_ad() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use tokio::net::UdpSocket;

        for validate in [false, true] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let root = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let seen = queries.clone();
            let interceptor = tokio::spawn(async move {
                let mut packet = [0u8; 4096];
                loop {
                    let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                    let query = Message::decode(&packet[..length]).unwrap();
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let response = Message {
                        header: Header {
                            id: query.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: true,
                            tc: false,
                            rd: query.header.rd,
                            ra: true,
                            ad: true,
                            cd: query.header.cd,
                            rcode: Rcode::ServFail,
                            qd_count: query.questions.len() as u16,
                            an_count: 0,
                            ns_count: 0,
                            ar_count: 0,
                        },
                        questions: query.questions,
                        answers: vec![],
                        authority: vec![],
                        additional: vec![],
                        edns: None,
                    };
                    socket.send_to(&response.encode(), peer).await.unwrap();
                }
            });

            let mut resolver = Resolver::new(
                CacheStore::new(32, 60, 3600, 300),
                vec![],
                16,
                DnssecValidator::new(validate),
                true,
                30,
            );
            Arc::get_mut(&mut resolver.inner).unwrap().root_hints = vec![root];
            let response = resolver
                .resolve(
                    &DnsName::from_str("www.example.com.").unwrap(),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                )
                .await;
            interceptor.abort();

            assert!(
                queries.load(std::sync::atomic::Ordering::SeqCst) > 0,
                "validate={validate}: the query must reach the fake root"
            );
            assert_eq!(
                response.header.rcode,
                Rcode::ServFail,
                "validate={validate}"
            );
            assert!(
                !response.header.ad,
                "validate={validate}: the relayed SERVFAIL must not carry AD"
            );
            assert!(!response.header.aa, "validate={validate}");
        }
    }

    #[tokio::test]
    async fn rfc2308_negative_cache_uses_name_scope_and_bounded_soa_ttl() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SoaData;
        use crate::protocol::record::Question;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_queries = Arc::new(AtomicUsize::new(0));
        let server_queries = upstream_queries.clone();
        let upstream_server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            if let Ok(Ok((len, peer))) =
                tokio::time::timeout(Duration::from_millis(300), upstream.recv_from(&mut packet))
                    .await
            {
                let mut response = Message::decode(&packet[..len]).unwrap();
                response.header.qr = true;
                response.header.ra = true;
                response.header.rcode = Rcode::ServFail;
                response.header.an_count = 0;
                response.header.ns_count = 0;
                response.answers.clear();
                response.authority.clear();
                upstream.send_to(&response.encode(), peer).await.unwrap();
                server_queries.fetch_add(1, Ordering::SeqCst);
            }
            server_queries.load(Ordering::SeqCst)
        });

        let cache = CacheStore::new(16, 60, 3600, 3600);
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let make_response = |name: &DnsName, rcode: Rcode, soa: Option<(u32, u32)>| {
            let authority = soa
                .map(|(soa_ttl, minimum)| {
                    vec![ResourceRecord {
                        name: name.clone(),
                        rtype: RecordType::SOA,
                        rclass: RecordClass::IN,
                        ttl: soa_ttl,
                        rdata: RData::SOA(SoaData {
                            mname: DnsName::from_str("ns.example.test").unwrap(),
                            rname: DnsName::from_str("hostmaster.example.test").unwrap(),
                            serial: 1,
                            refresh: 3600,
                            retry: 900,
                            expire: 604800,
                            minimum,
                        }),
                    }]
                })
                .unwrap_or_default();
            Message {
                header: Header {
                    id: 1,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: true,
                    ra: true,
                    ad: false,
                    cd: false,
                    rcode,
                    qd_count: 1,
                    an_count: 0,
                    ns_count: authority.len() as u16,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: name.clone(),
                    qtype: RecordType::A,
                    qclass: RecordClass::IN,
                }],
                answers: vec![],
                authority,
                additional: vec![],
                edns: None,
            }
        };
        let cache_negative = |name: &str, rcode: Rcode, soa: Option<(u32, u32)>| {
            let name = DnsName::from_str(name).unwrap();
            let key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
            resolver.cache_response(
                &key,
                &make_response(&name, rcode, soa),
                ValidationStatus::Insecure,
                false,
            );
            (name, key)
        };

        let absent_name = DnsName::from_str("absent.example.test").unwrap();
        let prior_aaaa = CacheKey::new(absent_name.clone(), RecordType::AAAA, RecordClass::IN);
        cache.insert(
            prior_aaaa.clone(),
            CacheEntry::new(
                vec![ResourceRecord {
                    name: absent_name.clone(),
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 600,
                    rdata: RData::AAAA("2001:db8::1".parse().unwrap()),
                }],
                vec![],
                vec![],
                600,
                false,
                Rcode::NoError,
            ),
        );
        cache_negative("absent.example.test", Rcode::NxDomain, Some((900, 300)));
        assert!(cache.lookup_internal(&prior_aaaa).is_none());
        let name_error_key = CacheKey::nxdomain(absent_name.clone(), RecordClass::IN);
        assert_eq!(
            cache.lookup_internal(&name_error_key).unwrap().original_ttl,
            300,
            "negative TTL must be bounded by SOA.MINIMUM"
        );
        let other_type = resolver
            .resolve(&absent_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(other_type.header.rcode, Rcode::NxDomain);
        assert_eq!(other_type.questions[0].qtype, RecordType::AAAA);

        let nodata_name = DnsName::from_str("nodata.example.test").unwrap();
        cache_negative("nodata.example.test", Rcode::NxDomain, Some((900, 300)));
        let (_, short_soa_ttl) =
            cache_negative("nodata.example.test", Rcode::NoError, Some((100, 300)));
        assert!(
            cache
                .lookup_internal(&CacheKey::nxdomain(nodata_name.clone(), RecordClass::IN))
                .is_none()
        );
        assert_eq!(
            cache.lookup_internal(&short_soa_ttl).unwrap().original_ttl,
            100,
            "negative TTL must also be bounded by the SOA RR TTL"
        );
        let other_type_nodata = resolver
            .resolve(&nodata_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(other_type_nodata.header.rcode, Rcode::ServFail);

        let (_, no_soa) = cache_negative("no-soa.example.test", Rcode::NxDomain, None);
        assert!(cache.lookup_internal(&no_soa).is_none());

        let (_, zero_ttl) =
            cache_negative("zero-ttl.example.test", Rcode::NxDomain, Some((0, 300)));
        assert!(cache.lookup_internal(&zero_ttl).is_none());
        assert_eq!(cache.stats().entries, 2);
        assert_eq!(
            upstream_server.await.unwrap(),
            1,
            "NXDOMAIN is reusable across QTYPEs, while NODATA triggers its own lookup"
        );
    }

    #[tokio::test]
    async fn rfc2308_negative_cache_ages_authority_soa_ttl_on_cache_hit() {
        use crate::protocol::rdata::SoaData;

        // Prediction: an NXDOMAIN cached for 300 seconds and queried again
        // after 123 seconds is returned with the same Authority SOA and a TTL
        // no greater than 177 seconds. A client must not restart the negative
        // caching lifetime when it receives a cached answer.
        let qname = DnsName::from_str("missing.example.test").unwrap();
        let zone = DnsName::from_str("example.test").unwrap();
        let cache = CacheStore::new(16, 60, 3600, 3600);
        let key = CacheKey::nxdomain(qname.clone(), RecordClass::IN);
        let soa = ResourceRecord {
            name: zone.clone(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::SOA(SoaData {
                mname: DnsName::from_str("ns.example.test").unwrap(),
                rname: DnsName::from_str("hostmaster.example.test").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            }),
        };
        let mut entry = CacheEntry::new(
            vec![],
            vec![soa.clone()],
            vec![],
            300,
            true,
            Rcode::NxDomain,
        );
        entry.inserted_at = Instant::now() - Duration::from_secs(123);
        cache.insert_preserving_ttl(key, entry);

        let resolver = Resolver::new(
            cache.clone(),
            vec![],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve(&qname, RecordType::A, RecordClass::IN, false)
            .await;

        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert_eq!(response.questions.len(), 1);
        assert_eq!(response.questions[0].name, qname);
        assert_eq!(response.authority.len(), 1);
        assert_eq!(response.authority[0].name, zone);
        assert_eq!(response.authority[0].rtype, RecordType::SOA);
        assert_eq!(response.authority[0].rdata, soa.rdata);
        assert!(
            (176..=177).contains(&response.authority[0].ttl),
            "cached negative SOA TTL must age from 300 seconds; got {}",
            response.authority[0].ttl
        );
    }

    #[tokio::test]
    #[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
    async fn rfc2308_bind_authority_interop_preserves_nxdomain_and_nodata_scope() {
        let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
            .expect("set by the pinned BIND RFC 2308 harness")
            .parse()
            .expect("BIND authority address is a SocketAddr");
        let cache = CacheStore::new(64, 1, 3600, 300);
        let resolver = Resolver::new(
            cache.clone(),
            vec![address],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let absent = DnsName::from_str("missing-negative-cache.test").unwrap();
        let nxdomain = resolver
            .resolve(&absent, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(nxdomain.header.rcode, Rcode::NxDomain);
        assert!(
            nxdomain
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        let nxdomain_other_qtype = resolver
            .resolve(&absent, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(nxdomain_other_qtype.header.rcode, Rcode::NxDomain);
        assert_eq!(nxdomain_other_qtype.questions[0].qtype, RecordType::AAAA);
        assert!(
            cache
                .lookup_internal(&CacheKey::nxdomain(absent, RecordClass::IN))
                .is_some()
        );

        let existing = DnsName::from_str("owner-with-a.test").unwrap();
        let nodata_aaaa = resolver
            .resolve(&existing, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(nodata_aaaa.header.rcode, Rcode::NoError);
        assert!(nodata_aaaa.answers.is_empty());
        assert!(
            nodata_aaaa
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        let nodata_txt = resolver
            .resolve(&existing, RecordType::TXT, RecordClass::IN, false)
            .await;
        assert_eq!(nodata_txt.header.rcode, Rcode::NoError);
        assert!(nodata_txt.answers.is_empty());
        assert!(
            nodata_txt
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        assert!(
            cache
                .lookup_internal(&CacheKey::new(
                    existing.clone(),
                    RecordType::AAAA,
                    RecordClass::IN
                ))
                .is_some()
        );
        assert!(
            cache
                .lookup_internal(&CacheKey::new(existing, RecordType::TXT, RecordClass::IN))
                .is_some()
        );
    }

    #[tokio::test]
    #[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
    async fn rfc2308_unbound_cname_negative_interop_preserves_terminal_cache_scope() {
        let address: SocketAddr = std::env::var("RDNS_RFC2308_UNBOUND_RECURSOR")
            .expect("set by the pinned Unbound/BIND RFC 2308 harness")
            .parse()
            .expect("Unbound address is a SocketAddr");
        let cache = CacheStore::new(64, 1, 3600, 300);
        let resolver = Resolver::new(
            cache.clone(),
            vec![address],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        let nx_alias = DnsName::from_str("alias-nxdomain.test").unwrap();
        let nx_target = DnsName::from_str("missing-cname-target.test").unwrap();
        let nx_response = resolver
            .resolve(&nx_alias, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(nx_response.header.rcode, Rcode::NxDomain);
        assert!(
            nx_response
                .answers
                .iter()
                .any(|rr| { rr.name == nx_alias && rr.rtype == RecordType::CNAME })
        );
        assert!(
            nx_response
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        let alias_key = CacheKey::new(nx_alias.clone(), RecordType::A, RecordClass::IN);
        let alias_entry = cache.lookup_internal(&alias_key).unwrap();
        assert_eq!(alias_entry.negative_rcode, Rcode::NxDomain);
        assert!(
            cache
                .lookup_internal(&CacheKey::nxdomain(nx_target.clone(), RecordClass::IN))
                .is_some()
        );
        assert!(
            cache
                .lookup_internal(&CacheKey::nxdomain(nx_alias.clone(), RecordClass::IN))
                .is_none()
        );
        let nx_other_type = resolver
            .resolve(&nx_target, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(nx_other_type.header.rcode, Rcode::NxDomain);

        let nodata_alias = DnsName::from_str("alias-nodata.test").unwrap();
        let nodata_target = DnsName::from_str("owner-with-a.test").unwrap();
        let nodata_response = resolver
            .resolve(&nodata_alias, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(nodata_response.header.rcode, Rcode::NoError);
        assert!(
            nodata_response
                .answers
                .iter()
                .any(|rr| { rr.name == nodata_alias && rr.rtype == RecordType::CNAME })
        );
        assert!(
            nodata_response
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        let target_aaaa = CacheKey::new(nodata_target.clone(), RecordType::AAAA, RecordClass::IN);
        assert!(cache.lookup_internal(&target_aaaa).is_some());
        assert!(
            cache
                .lookup_internal(&CacheKey::new(
                    nodata_target.clone(),
                    RecordType::TXT,
                    RecordClass::IN
                ))
                .is_none()
        );
        let nodata_other_type = resolver
            .resolve(&nodata_target, RecordType::TXT, RecordClass::IN, false)
            .await;
        assert_eq!(nodata_other_type.header.rcode, Rcode::NoError);
        assert!(nodata_other_type.answers.is_empty());
        assert!(
            cache
                .lookup_internal(&CacheKey::new(
                    nodata_target,
                    RecordType::TXT,
                    RecordClass::IN
                ))
                .is_some()
        );
    }

    #[tokio::test]
    #[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
    async fn rfc8767_bind_refused_answer_serves_stale() {
        use std::net::Ipv4Addr;

        let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
            .expect("set by the pinned BIND authority harness")
            .parse()
            .expect("BIND authority address is a SocketAddr");
        let cache = CacheStore::new(16, 1, 3600, 300);
        cache.set_stale_window(60);
        let name = DnsName::from_str("refused.other").unwrap();
        let stale_record = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 222)),
        };
        let mut stale_entry = CacheEntry::new(
            vec![stale_record],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
        cache.insert(
            CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
            stale_entry,
        );
        let resolver = Resolver::new(
            cache,
            vec![address],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        let response = resolver
            .resolve(&name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 30);
        assert_eq!(
            response.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 222))
        );
    }

    #[tokio::test]
    #[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
    async fn rfc8767_bind_nxdomain_replaces_prior_stale_answer() {
        use std::net::Ipv4Addr;

        let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
            .expect("set by the pinned BIND authority harness")
            .parse()
            .expect("BIND authority address is a SocketAddr");
        let cache = CacheStore::new(16, 1, 3600, 300);
        cache.set_stale_window(60);
        let name = DnsName::from_str("missing-negative-cache.test").unwrap();
        let stale_record = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 221)),
        };
        let mut stale_entry = CacheEntry::new(
            vec![stale_record],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
        let stale_key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
        cache.insert(stale_key.clone(), stale_entry);
        let resolver = Resolver::new(
            cache.clone(),
            vec![address],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        let response = resolver
            .resolve(&name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert!(response.answers.is_empty());
        assert!(
            response
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        assert!(cache.lookup_stale(&stale_key).is_none());
        assert!(
            cache
                .lookup_internal(&CacheKey::nxdomain(name.clone(), RecordClass::IN))
                .is_some()
        );
        let other_qtype = resolver
            .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(other_qtype.header.rcode, Rcode::NxDomain);
        assert_eq!(other_qtype.questions[0].qtype, RecordType::AAAA);
    }

    #[tokio::test]
    #[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
    async fn rfc8767_bind_nodata_replaces_prior_stale_answer() {
        let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
            .expect("set by the pinned BIND authority harness")
            .parse()
            .expect("BIND authority address is a SocketAddr");
        let cache = CacheStore::new(16, 1, 3600, 300);
        cache.set_stale_window(60);
        let name = DnsName::from_str("owner-with-a.test").unwrap();
        let stale_record = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::AAAA,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::AAAA("2001:db8::221".parse().unwrap()),
        };
        let mut stale_entry = CacheEntry::new(
            vec![stale_record],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
        let stale_key = CacheKey::new(name.clone(), RecordType::AAAA, RecordClass::IN);
        cache.insert(stale_key.clone(), stale_entry);
        let resolver = Resolver::new(
            cache.clone(),
            vec![address],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        let nodata = resolver
            .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(nodata.header.rcode, Rcode::NoError);
        assert!(nodata.answers.is_empty());
        assert!(
            nodata
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        assert!(cache.lookup_stale(&stale_key).is_none());
        assert!(cache.lookup_internal(&stale_key).is_some());

        let other_qtype = resolver
            .resolve(&name, RecordType::TXT, RecordClass::IN, false)
            .await;
        assert_eq!(other_qtype.header.rcode, Rcode::NoError);
        assert!(other_qtype.answers.is_empty());
        assert_eq!(other_qtype.questions[0].qtype, RecordType::TXT);
        assert!(
            cache
                .lookup_internal(&CacheKey::new(name, RecordType::TXT, RecordClass::IN))
                .is_some()
        );
    }

    #[tokio::test]
    async fn rfc2308_cname_terminal_negatives_are_cached_under_the_final_qname() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SoaData;
        use crate::protocol::record::Question;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_queries = Arc::new(AtomicUsize::new(0));
        let server_queries = upstream_queries.clone();
        let upstream_server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            if let Ok(Ok((len, peer))) =
                tokio::time::timeout(Duration::from_millis(300), upstream.recv_from(&mut packet))
                    .await
            {
                let mut response = Message::decode(&packet[..len]).unwrap();
                response.header.qr = true;
                response.header.ra = true;
                response.header.rcode = Rcode::ServFail;
                response.header.an_count = 0;
                response.header.ns_count = 0;
                response.answers.clear();
                response.authority.clear();
                upstream.send_to(&response.encode(), peer).await.unwrap();
                server_queries.fetch_add(1, Ordering::SeqCst);
            }
            server_queries.load(Ordering::SeqCst)
        });

        let cache = CacheStore::new(64, 1, 3600, 3600);
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let make_cname_negative =
            |alias: &DnsName, target: &DnsName, qtype: RecordType, rcode: Rcode| {
                let soa_owner = DnsName::from_str("test").unwrap();
                Message {
                    header: Header {
                        id: 1,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: true,
                        ra: true,
                        ad: false,
                        cd: false,
                        rcode,
                        qd_count: 1,
                        an_count: 1,
                        ns_count: 1,
                        ar_count: 0,
                    },
                    questions: vec![Question {
                        name: alias.clone(),
                        qtype,
                        qclass: RecordClass::IN,
                    }],
                    answers: vec![ResourceRecord {
                        name: alias.clone(),
                        rtype: RecordType::CNAME,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::CNAME(target.clone()),
                    }],
                    authority: vec![ResourceRecord {
                        name: soa_owner,
                        rtype: RecordType::SOA,
                        rclass: RecordClass::IN,
                        ttl: 900,
                        rdata: RData::SOA(SoaData {
                            mname: DnsName::from_str("ns.test").unwrap(),
                            rname: DnsName::from_str("hostmaster.test").unwrap(),
                            serial: 1,
                            refresh: 3600,
                            retry: 900,
                            expire: 604800,
                            minimum: 300,
                        }),
                    }],
                    additional: vec![],
                    edns: None,
                }
            };

        let alias_nxdomain = DnsName::from_str("alias.example.test").unwrap();
        let target_nxdomain = DnsName::from_str("missing.other.test").unwrap();
        let alias_nxdomain_key =
            CacheKey::new(alias_nxdomain.clone(), RecordType::A, RecordClass::IN);
        resolver.cache_response(
            &alias_nxdomain_key,
            &make_cname_negative(
                &alias_nxdomain,
                &target_nxdomain,
                RecordType::A,
                Rcode::NxDomain,
            ),
            ValidationStatus::Insecure,
            false,
        );
        let alias_entry = cache.lookup_internal(&alias_nxdomain_key).unwrap();
        assert_eq!(alias_entry.negative_rcode, Rcode::NxDomain);
        assert_eq!(alias_entry.answers.len(), 1);
        assert_eq!(
            alias_entry.authority[0].name,
            DnsName::from_str("test").unwrap()
        );
        assert!(
            cache
                .lookup_internal(&CacheKey::nxdomain(alias_nxdomain.clone(), RecordClass::IN,))
                .is_none()
        );
        let target_nxdomain_key = CacheKey::nxdomain(target_nxdomain.clone(), RecordClass::IN);
        let target_nxdomain_entry = cache.lookup_internal(&target_nxdomain_key).unwrap();
        assert!(target_nxdomain_entry.answers.is_empty());
        assert_eq!(target_nxdomain_entry.original_ttl, 300);
        let alias_nxdomain_response = resolver
            .resolve(&alias_nxdomain, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(alias_nxdomain_response.header.rcode, Rcode::NxDomain);
        assert_eq!(alias_nxdomain_response.answers.len(), 1);
        assert_eq!(alias_nxdomain_response.answers[0].rtype, RecordType::CNAME);
        assert_eq!(alias_nxdomain_response.authority.len(), 1);
        let target_nxdomain_response = resolver
            .resolve(&target_nxdomain, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(target_nxdomain_response.header.rcode, Rcode::NxDomain);

        let alias_nodata = DnsName::from_str("v4-only.example.test").unwrap();
        let target_nodata = DnsName::from_str("v4-only.other.test").unwrap();
        let alias_nodata_key =
            CacheKey::new(alias_nodata.clone(), RecordType::AAAA, RecordClass::IN);
        resolver.cache_response(
            &alias_nodata_key,
            &make_cname_negative(
                &alias_nodata,
                &target_nodata,
                RecordType::AAAA,
                Rcode::NoError,
            ),
            ValidationStatus::Insecure,
            false,
        );
        let alias_nodata_entry = cache.lookup_internal(&alias_nodata_key).unwrap();
        assert!(alias_nodata_entry.negative);
        assert_eq!(alias_nodata_entry.negative_rcode, Rcode::NoError);
        let target_nodata_key =
            CacheKey::new(target_nodata.clone(), RecordType::AAAA, RecordClass::IN);
        let target_nodata_entry = cache.lookup_internal(&target_nodata_key).unwrap();
        assert!(target_nodata_entry.negative);
        assert_eq!(target_nodata_entry.negative_rcode, Rcode::NoError);
        assert_eq!(target_nodata_entry.original_ttl, 300);
        assert!(
            cache
                .lookup_internal(&CacheKey::nxdomain(target_nodata.clone(), RecordClass::IN,))
                .is_none()
        );
        let alias_nodata_response = resolver
            .resolve(&alias_nodata, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(alias_nodata_response.header.rcode, Rcode::NoError);
        assert_eq!(alias_nodata_response.answers.len(), 1);
        assert_eq!(alias_nodata_response.answers[0].rtype, RecordType::CNAME);
        assert_eq!(alias_nodata_response.authority.len(), 1);
        let target_nodata_response = resolver
            .resolve(&target_nodata, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(target_nodata_response.header.rcode, Rcode::NoError);
        assert!(target_nodata_response.answers.is_empty());
        assert_eq!(upstream_server.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn rfc8767_serves_stale_only_after_upstream_failure_and_clamps_ttl() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use std::net::Ipv4Addr;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        const STALE_WINDOW: u32 = 60;
        const STALE_TTL: u32 = 30;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_requests = Arc::new(AtomicUsize::new(0));
        let server_requests = upstream_requests.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..2 {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                server_requests.fetch_add(1, Ordering::SeqCst);
                let mut response = Message::decode(&packet[..len]).unwrap();
                response.header = Header {
                    id: response.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: response.header.rd,
                    ra: true,
                    ad: false,
                    cd: response.header.cd,
                    rcode: Rcode::ServFail,
                    qd_count: response.questions.len() as u16,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                };
                response.answers.clear();
                response.authority.clear();
                response.additional.clear();
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let cache = CacheStore::new(16, 1, 3600, 300);
        cache.set_stale_window(STALE_WINDOW);
        let name = DnsName::from_str("stale.example").unwrap();
        let beyond_name = DnsName::from_str("expired.example").unwrap();
        let make_entry = |owner: &DnsName, age_secs: u64| {
            let answer = ResourceRecord {
                name: owner.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 87)),
            };
            let mut entry =
                CacheEntry::new(vec![answer], vec![], vec![], 60, false, Rcode::NoError);
            entry.inserted_at = std::time::Instant::now() - Duration::from_secs(age_secs);
            entry
        };
        cache.insert(
            CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
            make_entry(&name, 61),
        );
        cache.insert(
            CacheKey::new(beyond_name.clone(), RecordType::A, RecordClass::IN),
            make_entry(&beyond_name, 121),
        );
        let stale_entry = cache
            .lookup_stale(&CacheKey::new(name.clone(), RecordType::A, RecordClass::IN))
            .unwrap();
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            STALE_TTL,
        );

        let stale = resolver
            .resolve(&name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(stale.header.rcode, Rcode::NoError);
        assert_eq!(stale.answers.len(), 1);
        assert_eq!(stale.answers[0].ttl, STALE_TTL);
        assert!(!stale.header.ad);
        assert_eq!(upstream_requests.load(Ordering::SeqCst), 1);
        let repeated_stale = resolver
            .resolve(&name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(repeated_stale.header.rcode, Rcode::NoError);
        assert_eq!(repeated_stale.answers[0].ttl, STALE_TTL);
        assert_eq!(
            upstream_requests.load(Ordering::SeqCst),
            1,
            "failed stale refresh is not retried inside the 30-second recheck window"
        );
        let zero_ttl_resolver =
            Resolver::new(cache, vec![], 5, DnssecValidator::new(false), false, 0);
        let clamped = zero_ttl_resolver.build_stale_response(
            &name,
            RecordType::A,
            RecordClass::IN,
            &stale_entry,
        );
        assert_eq!(clamped.answers[0].ttl, 1);

        let expired = resolver
            .resolve(&beyond_name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(expired.header.rcode, Rcode::ServFail);
        assert!(expired.answers.is_empty());
        let repeated_error = resolver
            .resolve(&beyond_name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(repeated_error.header.rcode, Rcode::ServFail);
        assert!(repeated_error.answers.is_empty());
        assert_eq!(
            upstream_requests.load(Ordering::SeqCst),
            2,
            "RFC 2308 §7 failure cache suppresses immediate SERVFAIL retries"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc8767_classic_and_extended_errors_preserve_and_serve_stale_answers() {
        use crate::protocol::edns::EdnsOpt;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;

        let mut failed_rcodes = (1..=15)
            .filter(|rcode| *rcode != u8::from(Rcode::NxDomain))
            .map(|rcode| (Rcode::from(rcode), 0))
            .collect::<Vec<_>>();
        failed_rcodes.push((Rcode::NoError, 1)); // BADVERS (extended RCODE 16).
        failed_rcodes.push((Rcode::Unknown(7), 1)); // BADCOOKIE (extended RCODE 23).
        let names = (1..=failed_rcodes.len())
            .map(|index| DnsName::from_str(&format!("rcode-{index}.example")).unwrap())
            .collect::<Vec<_>>();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server_names = names.clone();
        let server_rcodes = failed_rcodes.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for (name, (rcode, extended_rcode)) in server_names.iter().zip(server_rcodes) {
                let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                assert_eq!(query.questions[0].name, *name);
                let mut response = query.clone();
                response.header = Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode,
                    qd_count: query.questions.len() as u16,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                };
                response.answers.clear();
                response.authority.clear();
                response.additional.clear();
                if extended_rcode != 0 {
                    response.edns = Some(EdnsOpt {
                        extended_rcode,
                        ..EdnsOpt::default()
                    });
                }
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let cache = CacheStore::new(32, 1, 3600, 300);
        cache.set_stale_window(60);
        let expected_addresses = (1..=names.len())
            .map(|index| Ipv4Addr::new(192, 0, 2, index as u8))
            .collect::<Vec<_>>();
        for (name, address) in names.iter().zip(&expected_addresses) {
            let record = ResourceRecord {
                name: name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(*address),
            };
            let mut entry =
                CacheEntry::new(vec![record], vec![], vec![], 60, false, Rcode::NoError);
            entry.inserted_at = Instant::now() - Duration::from_secs(61);
            cache.insert(
                CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
                entry,
            );
        }
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        for ((name, address), (rcode, extended_rcode)) in
            names.iter().zip(&expected_addresses).zip(&failed_rcodes)
        {
            let response = resolver
                .resolve(name, RecordType::A, RecordClass::IN, false)
                .await;
            let rcode_value = u16::from(*extended_rcode) << 4 | u16::from(u8::from(*rcode));
            assert_eq!(
                response.header.rcode,
                Rcode::NoError,
                "upstream RCODE {rcode_value} should fall back to a usable stale answer"
            );
            assert_eq!(response.answers.len(), 1);
            assert_eq!(response.answers[0].ttl, 30);
            assert_eq!(response.answers[0].rdata, RData::A(*address));
            assert!(
                cache
                    .lookup_stale(&CacheKey::new(name.clone(), RecordType::A, RecordClass::IN))
                    .is_some(),
                "upstream RCODE {rcode_value} must not evict prior cache state"
            );
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc9460_service_mode_adds_target_address_rrsets_to_additional() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SvcbData;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_queries = Arc::new(AtomicUsize::new(0));
        let server_queries = upstream_queries.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..3 {
                let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();
                let mut answers = match question.qtype {
                    RecordType::HTTPS => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::HTTPS,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::HTTPS(SvcbData {
                            priority: 1,
                            target: DnsName::from_str("edge.example.test").unwrap(),
                            params: vec![],
                        }),
                    }],
                    RecordType::A => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::A("192.0.2.44".parse().unwrap()),
                    }],
                    RecordType::AAAA => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::AAAA("2001:db8::44".parse().unwrap()),
                    }],
                    other => panic!("unexpected upstream query type {other:?}"),
                };
                if matches!(question.qtype, RecordType::A | RecordType::AAAA) {
                    let mut signature = vec![0; 19];
                    signature[..2].copy_from_slice(&u16::from(question.qtype).to_be_bytes());
                    answers.push(ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::RRSIG,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::Raw {
                            type_code: u16::from(RecordType::RRSIG),
                            data: signature,
                        },
                    });
                }
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                upstream.send_to(&response.encode(), peer).await.unwrap();
                server_queries.fetch_add(1, Ordering::SeqCst);
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::HTTPS,
                RecordClass::IN,
                false,
            )
            .await;

        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.additional.len(), 2);
        assert!(response.additional.iter().any(|rr| {
            rr.name == DnsName::from_str("edge.example.test").unwrap()
                && rr.rtype == RecordType::A
                && rr.rdata == RData::A("192.0.2.44".parse().unwrap())
        }));
        assert!(response.additional.iter().any(|rr| {
            rr.name == DnsName::from_str("edge.example.test").unwrap()
                && rr.rtype == RecordType::AAAA
                && rr.rdata == RData::AAAA("2001:db8::44".parse().unwrap())
        }));
        assert_eq!(response.header.ar_count, 2);
        assert!(
            response
                .additional
                .iter()
                .all(|rr| rr.rtype != RecordType::RRSIG)
        );
        assert_eq!(upstream_queries.load(Ordering::SeqCst), 3);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc9460_do_query_keeps_dnssec_signatures_for_additional_rrsets() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SvcbData;
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..3 {
                let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                assert!(query.edns.as_ref().is_some_and(|opt| opt.dnssec_ok));
                let question = query.questions[0].clone();
                let mut answers = match question.qtype {
                    RecordType::HTTPS => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::HTTPS,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::HTTPS(SvcbData {
                            priority: 1,
                            target: DnsName::from_str("edge-do.example.test").unwrap(),
                            params: vec![],
                        }),
                    }],
                    RecordType::A => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::A("192.0.2.46".parse().unwrap()),
                    }],
                    RecordType::AAAA => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::AAAA("2001:db8::46".parse().unwrap()),
                    }],
                    other => panic!("unexpected upstream query type {other:?}"),
                };
                if matches!(question.qtype, RecordType::A | RecordType::AAAA) {
                    let mut signature = vec![0; 19];
                    signature[..2].copy_from_slice(&u16::from(question.qtype).to_be_bytes());
                    answers.push(ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::RRSIG,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::Raw {
                            type_code: u16::from(RecordType::RRSIG),
                            data: signature,
                        },
                    });
                }
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve_with_dnssec_ok(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::HTTPS,
                RecordClass::IN,
                false,
                true,
            )
            .await;

        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.additional.len(), 4, "{:#?}", response.additional);
        assert_eq!(
            response
                .additional
                .iter()
                .filter(|record| record.rtype == RecordType::RRSIG)
                .count(),
            2
        );
        assert_eq!(response.header.ar_count, 4);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc9460_alias_mode_follows_target_and_resolves_dot_service_target() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SvcbData;
        use tokio::net::UdpSocket;

        let origin = DnsName::from_str("www.example.test").unwrap();
        let alias_target = DnsName::from_str("svc.example.test").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server_origin = origin.clone();
        let server_alias_target = alias_target.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..4 {
                let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();
                let answers = match question.qtype {
                    RecordType::HTTPS if question.name == server_origin => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::HTTPS,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::HTTPS(SvcbData {
                            priority: 0,
                            target: server_alias_target.clone(),
                            params: vec![],
                        }),
                    }],
                    RecordType::HTTPS => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::HTTPS,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::HTTPS(SvcbData {
                            priority: 1,
                            target: DnsName::root(),
                            params: vec![],
                        }),
                    }],
                    RecordType::A => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::A("192.0.2.45".parse().unwrap()),
                    }],
                    RecordType::AAAA => vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::AAAA("2001:db8::45".parse().unwrap()),
                    }],
                    other => panic!("unexpected upstream query type {other:?}"),
                };
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve(&origin, RecordType::HTTPS, RecordClass::IN, false)
            .await;

        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            response.answers.len(),
            1,
            "keep the original AliasMode answer"
        );
        assert_eq!(response.additional.len(), 3);
        assert!(response.additional.iter().any(|rr| {
            rr.rtype == RecordType::HTTPS
                && rr.name == alias_target
                && matches!(&rr.rdata, RData::HTTPS(data) if data.priority == 1 && data.target == DnsName::root())
        }));
        assert!(response.additional.iter().any(|rr| {
            rr.name == alias_target
                && rr.rtype == RecordType::A
                && rr.rdata == RData::A("192.0.2.45".parse().unwrap())
        }));
        assert!(response.additional.iter().any(|rr| {
            rr.name == alias_target
                && rr.rtype == RecordType::AAAA
                && rr.rdata == RData::AAAA("2001:db8::45".parse().unwrap())
        }));
        assert_eq!(response.header.ar_count, 3);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc9460_alias_without_svcb_returns_target_address_rrsets() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SvcbData;
        use tokio::net::UdpSocket;

        let origin = DnsName::from_str("origin.example.test").unwrap();
        let target = DnsName::from_str("address-only.example.test").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server_origin = origin.clone();
        let server_target = target.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..4 {
                let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();
                let (answers, rcode) = match question.qtype {
                    RecordType::HTTPS if question.name == server_origin => (
                        vec![ResourceRecord {
                            name: question.name.clone(),
                            rtype: RecordType::HTTPS,
                            rclass: RecordClass::IN,
                            ttl: 120,
                            rdata: RData::HTTPS(SvcbData {
                                priority: 0,
                                target: server_target.clone(),
                                params: vec![],
                            }),
                        }],
                        Rcode::NoError,
                    ),
                    RecordType::HTTPS => (vec![], Rcode::NoError),
                    RecordType::A => (
                        vec![ResourceRecord {
                            name: question.name.clone(),
                            rtype: RecordType::A,
                            rclass: RecordClass::IN,
                            ttl: 60,
                            rdata: RData::A("192.0.2.47".parse().unwrap()),
                        }],
                        Rcode::NoError,
                    ),
                    RecordType::AAAA => (
                        vec![ResourceRecord {
                            name: question.name.clone(),
                            rtype: RecordType::AAAA,
                            rclass: RecordClass::IN,
                            ttl: 60,
                            rdata: RData::AAAA("2001:db8::47".parse().unwrap()),
                        }],
                        Rcode::NoError,
                    ),
                    other => panic!("unexpected upstream query type {other:?}"),
                };
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve(&origin, RecordType::HTTPS, RecordClass::IN, false)
            .await;

        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.additional.len(), 2);
        assert!(response.additional.iter().any(|rr| {
            rr.name == target
                && rr.rtype == RecordType::A
                && rr.rdata == RData::A("192.0.2.47".parse().unwrap())
        }));
        assert!(response.additional.iter().any(|rr| {
            rr.name == target
                && rr.rtype == RecordType::AAAA
                && rr.rdata == RData::AAAA("2001:db8::47".parse().unwrap())
        }));
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires the pinned local BIND SVCB authority harness"]
    async fn rfc9460_bind_authority_interop_follows_aliases_and_adds_targets() {
        let server = std::env::var("RDNS_SVCB_BIND_AUTHORITY")
            .expect("set RDNS_SVCB_BIND_AUTHORITY to host:port");
        let server: SocketAddr = server.parse().expect("valid authority socket address");
        let resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![server],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        let response = resolver
            .resolve(
                &DnsName::from_str("origin.test").unwrap(),
                RecordType::HTTPS,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.answers.iter().any(|record| {
            matches!(&record.rdata, RData::HTTPS(data) if data.priority == 0 && data.target == DnsName::from_str("service.test").unwrap())
        }));
        assert!(response.additional.iter().any(|record| {
            matches!(&record.rdata, RData::HTTPS(data) if data.priority == 1 && data.target == DnsName::root())
        }));
        assert!(response.additional.iter().any(|record| {
            record.name == DnsName::from_str("service.test").unwrap()
                && record.rtype == RecordType::A
                && record.rdata == RData::A("192.0.2.80".parse().unwrap())
        }));
        assert!(response.additional.iter().any(|record| {
            record.name == DnsName::from_str("service.test").unwrap()
                && record.rtype == RecordType::AAAA
                && record.rdata == RData::AAAA("2001:db8::80".parse().unwrap())
        }));

        let fallback = resolver
            .resolve(
                &DnsName::from_str("alias-only.test").unwrap(),
                RecordType::HTTPS,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(fallback.header.rcode, Rcode::NoError);
        assert!(fallback.additional.iter().any(|record| {
            record.name == DnsName::from_str("address-only.test").unwrap()
                && record.rtype == RecordType::A
        }));
        assert!(fallback.additional.iter().any(|record| {
            record.name == DnsName::from_str("address-only.test").unwrap()
                && record.rtype == RecordType::AAAA
        }));
    }

    #[tokio::test]
    async fn rfc9460_alias_loop_keeps_original_answer_and_stops_followup_queries() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SvcbData;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        let name = DnsName::from_str("loop.example.test").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server_name = name.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = requests.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 1,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: vec![ResourceRecord {
                    name: server_name.clone(),
                    rtype: RecordType::HTTPS,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::HTTPS(SvcbData {
                        priority: 0,
                        target: server_name,
                        params: vec![],
                    }),
                }],
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
            server_requests.fetch_add(1, Ordering::SeqCst);
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve(&name, RecordType::HTTPS, RecordClass::IN, false)
            .await;

        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert!(response.additional.is_empty());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc9460_alias_followup_servfail_does_not_fail_original_response() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SvcbData;
        use tokio::net::UdpSocket;

        let origin = DnsName::from_str("origin.example.test").unwrap();
        let target = DnsName::from_str("unavailable.example.test").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server_origin = origin.clone();
        let server_target = target.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..2 {
                let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();
                let is_alias = question.name == server_origin;
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: if is_alias {
                            Rcode::NoError
                        } else {
                            Rcode::ServFail
                        },
                        qd_count: 1,
                        an_count: if is_alias { 1 } else { 0 },
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers: if is_alias {
                        vec![ResourceRecord {
                            name: server_origin.clone(),
                            rtype: RecordType::HTTPS,
                            rclass: RecordClass::IN,
                            ttl: 120,
                            rdata: RData::HTTPS(SvcbData {
                                priority: 0,
                                target: server_target.clone(),
                                params: vec![],
                            }),
                        }]
                    } else {
                        vec![]
                    },
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let response = resolver
            .resolve(&origin, RecordType::HTTPS, RecordClass::IN, false)
            .await;

        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert!(response.additional.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc8767_uncacheable_fresh_negative_evicts_prior_stale_answer() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;

        let name = DnsName::from_str("fresh-negative.example").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: vec![],
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
        });

        let cache = CacheStore::new(16, 1, 3600, 300);
        cache.set_stale_window(300);
        let stale_answer = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 99)),
        };
        let mut stale_entry = CacheEntry::new(
            vec![stale_answer],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
        let key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
        cache.insert(key.clone(), stale_entry);
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        let response = resolver
            .resolve(&name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.answers.is_empty());
        assert!(cache.lookup_stale(&key).is_none());
        upstream_server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc8767_uses_stale_after_upstream_silence_and_timeout() {
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;
        use tokio::sync::oneshot;

        let name = DnsName::from_str("silent-upstream.example").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (query_seen_tx, query_seen_rx) = oneshot::channel();
        let upstream_server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, _) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            query_seen_tx.send(query.header.id).unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        });

        let cache = CacheStore::new(16, 1, 3600, 300);
        cache.set_stale_window(60);
        let stale_record = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 123)),
        };
        let mut stale_entry = CacheEntry::new(
            vec![stale_record],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
        cache.insert(
            CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
            stale_entry,
        );
        let mut resolver = Resolver::new(
            cache,
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        Arc::get_mut(&mut resolver.inner).unwrap().query_timeout = Duration::from_millis(40);

        let started = Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            resolver.resolve(&name, RecordType::A, RecordClass::IN, false),
        )
        .await
        .expect("silence is bounded by upstream timeout and stale fallback");
        let _query_id = query_seen_rx.await.expect("refresh query reaches upstream");
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 30);
        assert!(started.elapsed() < Duration::from_secs(1));
        upstream_server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc8767_returns_stale_after_response_budget_and_keeps_refresh_running() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;
        use tokio::sync::oneshot;

        const STALE_TTL: u32 = 30;
        let name = DnsName::from_str("refresh.example").unwrap();
        let upstream_name = name.clone();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = socket.local_addr().unwrap();
        let (query_seen_tx, query_seen_rx) = oneshot::channel();
        let (release_reply_tx, release_reply_rx) = oneshot::channel();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            query_seen_tx.send(()).unwrap();
            release_reply_rx.await.unwrap();
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 1,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: vec![ResourceRecord {
                    name: upstream_name,
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::A(Ipv4Addr::new(203, 0, 113, 42)),
                }],
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        });

        let cache = CacheStore::new(16, 1, 3600, 300);
        cache.set_stale_window(60);
        let stale_record = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 42)),
        };
        let mut stale_entry = CacheEntry::new(
            vec![stale_record],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
        cache.insert(
            CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
            stale_entry,
        );
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            STALE_TTL,
        );

        let request_resolver = resolver.clone();
        let request_name = name.clone();
        let request = tokio::spawn(async move {
            request_resolver
                .resolve(&request_name, RecordType::A, RecordClass::IN, false)
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), query_seen_rx)
            .await
            .expect("refresh query reaches upstream")
            .unwrap();
        let stale_response = tokio::time::timeout(
            STALE_REFRESH_RESPONSE_TIMEOUT + Duration::from_secs(1),
            request,
        )
        .await
        .expect("client response must not wait for the upstream timeout")
        .unwrap();
        assert_eq!(stale_response.header.rcode, Rcode::NoError);
        assert_eq!(stale_response.answers.len(), 1);
        assert_eq!(stale_response.answers[0].ttl, STALE_TTL);
        assert_eq!(
            stale_response.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 42))
        );

        let coalesced_stale = tokio::time::timeout(
            Duration::from_millis(250),
            resolver.resolve(&name, RecordType::A, RecordClass::IN, false),
        )
        .await
        .expect("an in-flight refresh suppresses duplicate upstream work");
        assert_eq!(coalesced_stale.header.rcode, Rcode::NoError);
        assert_eq!(coalesced_stale.answers[0].ttl, STALE_TTL);

        release_reply_tx.send(()).unwrap();
        upstream.await.unwrap();
        let fresh_key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if cache.lookup_internal(&fresh_key).is_some_and(|entry| {
                    entry
                        .answers
                        .iter()
                        .any(|answer| answer.rdata == RData::A(Ipv4Addr::new(203, 0, 113, 42)))
                }) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background refresh updates the cache after stale response");
        let fresh_response = resolver
            .resolve(&name, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(fresh_response.answers.len(), 1);
        assert_eq!(
            fresh_response.answers[0].rdata,
            RData::A(Ipv4Addr::new(203, 0, 113, 42))
        );
    }

    #[test]
    fn rfc8767_refresh_recheck_state_expires_and_stays_bounded() {
        let resolver = Resolver::new(
            CacheStore::new(16, 1, 3600, 300),
            vec![],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let key_at = |index: usize| {
            CacheKey::new(
                DnsName::from_str(&format!("r{index}.example")).unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
        };
        let first_key = key_at(0);
        assert!(resolver.begin_stale_refresh(&first_key));
        assert!(!resolver.begin_stale_refresh(&first_key));

        for index in 1..=STALE_REFRESH_RECHECK_CAPACITY {
            let key = key_at(index);
            assert!(resolver.begin_stale_refresh(&key));
            resolver.finish_stale_refresh(&key, false);
        }
        assert_eq!(
            resolver.inner.stale_refresh_rechecks.lock().unwrap().len(),
            STALE_REFRESH_RECHECK_CAPACITY
        );

        let key = key_at(STALE_REFRESH_RECHECK_CAPACITY);
        resolver
            .inner
            .stale_refresh_rechecks
            .lock()
            .unwrap()
            .insert(
                key.clone(),
                StaleRefreshRecheck {
                    attempted_at: Instant::now()
                        - STALE_REFRESH_RECHECK_INTERVAL
                        - Duration::from_secs(1),
                    in_flight: false,
                },
            );
        assert!(resolver.begin_stale_refresh(&key));

        {
            let mut rechecks = resolver.inner.stale_refresh_rechecks.lock().unwrap();
            for state in rechecks.values_mut() {
                state.attempted_at = Instant::now();
                state.in_flight = true;
            }
        }
        assert!(!resolver.begin_stale_refresh(&key_at(STALE_REFRESH_RECHECK_CAPACITY + 1)));
        assert_eq!(
            resolver.inner.stale_refresh_rechecks.lock().unwrap().len(),
            STALE_REFRESH_RECHECK_CAPACITY,
            "in-flight refresh entries cannot be evicted to exceed the state cap"
        );
    }

    #[test]
    fn rfc5011_refresh_and_retry_intervals_follow_ttl_signature_bounds() {
        let (query, retry) = rfc5011_refresh_intervals(172_800, 1_209_600);
        assert_eq!(query, Duration::from_secs(86_400));
        assert_eq!(retry, Duration::from_secs(17_280));

        let (query, retry) = rfc5011_refresh_intervals(86_400, 5 * 86_400);
        assert_eq!(query, Duration::from_secs(43_200));
        assert_eq!(retry, Duration::from_secs(8_640));

        let (query, retry) = rfc5011_refresh_intervals(30, 120);
        assert_eq!(query, Duration::from_secs(3600));
        assert_eq!(retry, Duration::from_secs(3600));

        let (query, retry) = rfc5011_refresh_intervals(u32::MAX, u32::MAX);
        assert_eq!(query, Duration::from_secs(15 * 24 * 3600));
        assert_eq!(retry, Duration::from_secs(24 * 3600));
    }

    #[test]
    fn rfc5011_refresh_interval_handles_rrsig_expiration_across_u32_wrap() {
        let root = DnsName::root();
        let now = u32::MAX - 3600;
        let expiration = now.wrapping_add(4 * 3600);
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&u16::from(RecordType::DNSKEY).to_be_bytes());
        rdata.extend_from_slice(&[15, 0]);
        rdata.extend_from_slice(&(30 * 24 * 3600u32).to_be_bytes());
        rdata.extend_from_slice(&expiration.to_be_bytes());
        rdata.extend_from_slice(&now.wrapping_sub(3600).to_be_bytes());
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.push(0); // Root signer name.
        rdata.push(0); // Nonempty signature payload for the RRSIG wire parser.
        let signature = ResourceRecord {
            name: root,
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 30 * 24 * 3600,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: rdata,
            },
        };

        let (query, retry) = root_refresh_intervals(&[signature], now, 30 * 24 * 3600)
            .expect("the wrapped signature expiration is still in the future");

        assert_eq!(query, Duration::from_secs(2 * 3600));
        assert_eq!(retry, Duration::from_secs(3600));
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_scheduler_retries_failures_on_the_last_authenticated_retry_interval() {
        use std::sync::atomic::Ordering;

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let task_calls = calls.clone();
        let task = tokio::spawn(run_rfc5011_refresh_schedule(shutdown_rx, move || {
            let call = task_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                match call {
                    0 => Ok((Duration::from_secs(10), Duration::from_secs(3))),
                    1 => Err(ChainValidationError::MissingRrset),
                    _ => Ok((Duration::from_secs(10), Duration::from_secs(3))),
                }
            }
        }));

        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn active_dns_refresh_runs_on_schedule_retries_failure_and_recovers() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        let root = DnsName::root();
        let (key, pair) = test_dnskey_pair(116, 257);
        let mut key_record = test_dnskey_record(&root, &key);
        key_record.ttl = 86_400;
        let rrset = vec![key_record];
        let now = unix_time().unwrap();
        let mut signature = test_sign_rrset(&rrset, &root, &key, &pair, now);
        signature.ttl = 86_400;
        if let RData::Raw { data, .. } = &mut signature.rdata {
            data[8..12].copy_from_slice(&(now + 7 * 86_400).to_be_bytes());
            let parsed = RrsigData::from_rdata(data).unwrap();
            let canonical =
                crate::dnssec::rrsig::canonical_signed_data(RecordClass::IN, &rrset, &parsed)
                    .unwrap();
            let signed = pair.sign(&canonical);
            let start = data.len() - signed.as_ref().len();
            data[start..].copy_from_slice(signed.as_ref());
        }
        let mut answer_set = rrset;
        answer_set.push(signature);

        let mut revoked_key = key.clone();
        revoked_key.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
        let mut revoked_record = test_dnskey_record(&root, &revoked_key);
        revoked_record.ttl = 86_400;
        let revoked_rrset = vec![revoked_record];
        let mut revoked_signature =
            test_sign_rrset(&revoked_rrset, &root, &revoked_key, &pair, now);
        revoked_signature.ttl = 86_400;
        let revoked_answer_set = vec![revoked_rrset[0].clone(), revoked_signature];

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = requests.clone();
        let (request_observed_tx, mut request_observed_rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            for index in 0..3 {
                let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                let request_count = server_requests.fetch_add(1, Ordering::SeqCst) + 1;
                let failure = index == 1;
                let answers = if failure {
                    // A valid self-signed REVOKE RRset inside SERVFAIL must
                    // not mutate trust-anchor state.
                    revoked_answer_set.clone()
                } else {
                    answer_set.clone()
                };
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: false,
                        ad: false,
                        cd: query.header.cd,
                        rcode: if failure {
                            Rcode::ServFail
                        } else {
                            Rcode::NoError
                        },
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
                request_observed_tx.send(request_count).unwrap();
            }
        });

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-schedule-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let store =
            Arc::new(PersistentTrustAnchorStore::open(directory.join("anchors.json")).unwrap());
        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![addr];
        inner.trust_anchors = vec![test_root_anchor(&key)];
        // DNS exchanges with the mock authority run in real time. Tokio time
        // is paused only to move the refresh schedule forward: while paused,
        // an idle runtime jumps straight to the next timer, which would expire
        // a query whose real loopback reply has not arrived yet.
        inner.query_timeout = Duration::from_secs(30);
        resolver = resolver.with_trust_anchor_store(store.clone());

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (scheduled_tx, mut scheduled_rx) = tokio::sync::mpsc::unbounded_channel();
        let (refresh_result_tx, mut refresh_result_rx) = tokio::sync::mpsc::unbounded_channel();
        let schedule_resolver = resolver.clone();
        let schedule = tokio::spawn(async move {
            let mut shutdown_rx = shutdown_rx;
            run_rfc5011_refresh_schedule_observed(
                &mut shutdown_rx,
                move || {
                    let resolver = schedule_resolver.clone();
                    let refresh_result_tx = refresh_result_tx.clone();
                    async move {
                        let result = resolver.refresh_root_trust_anchors().await;
                        let _ = refresh_result_tx.send(format!("{result:?}"));
                        result
                    }
                },
                move |interval| {
                    let _ = scheduled_tx.send(interval);
                    std::future::ready(())
                },
            )
            .await;
        });

        assert_eq!(
            refresh_result_rx.recv().await.as_deref(),
            Some("Ok((43200s, 8640s))")
        );
        assert_eq!(scheduled_rx.recv().await, Some(Duration::from_secs(43_200)));
        assert_eq!(request_observed_rx.recv().await, Some(1));
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(43_199)).await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        assert_eq!(
            request_observed_rx.recv().await,
            Some(2),
            "the SERVFAIL retry query must reach the mock authority before asserting its result"
        );
        assert_eq!(
            refresh_result_rx.recv().await.as_deref(),
            Some("Err(UpstreamRcode(2))")
        );
        assert_eq!(
            store.key_status(&key).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid),
            "SERVFAIL data must not revoke a trust anchor"
        );
        assert!(
            !store.trust_point_deleted(&[test_root_anchor(&key)]).await,
            "SERVFAIL must not delete the trust point"
        );
        assert_eq!(scheduled_rx.recv().await, Some(Duration::from_secs(8_640)));
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(8_639)).await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        assert_eq!(
            request_observed_rx.recv().await,
            Some(3),
            "the recovered refresh query must reach the mock authority before asserting its result"
        );
        let third_refresh_result = refresh_result_rx.recv().await.unwrap();
        assert_eq!(
            third_refresh_result, "Ok((43200s, 8640s))",
            "third authenticated refresh should recover the regular interval"
        );
        assert_eq!(scheduled_rx.recv().await, Some(Duration::from_secs(43_200)));
        assert_eq!(requests.load(Ordering::SeqCst), 3);

        shutdown_tx.send(true).unwrap();
        schedule.await.unwrap();
        server.await.unwrap();
        drop(resolver);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn on_demand_dnssec_fetch_rejects_revocation_data_in_error_response() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use tokio::net::UdpSocket;

        let root = DnsName::root();
        let (key, pair) = test_dnskey_pair(117, 257);
        let anchors = [test_root_anchor(&key)];
        let mut revoked_key = key.clone();
        revoked_key.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
        let revoked_rrset = vec![test_dnskey_record(&root, &revoked_key)];
        let revoked_signature = test_sign_rrset(
            &revoked_rrset,
            &root,
            &revoked_key,
            &pair,
            unix_time().unwrap(),
        );
        let revoked_records = vec![revoked_rrset[0].clone(), revoked_signature];

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: query.header.rd,
                    ra: false,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::ServFail,
                    qd_count: 1,
                    an_count: revoked_records.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: revoked_records,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        });

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-on-demand-error-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store =
            Arc::new(PersistentTrustAnchorStore::open(directory.join("anchors.json")).unwrap());
        store
            .observe_validated_root_rrset(
                100,
                3600,
                std::slice::from_ref(&key),
                std::slice::from_ref(&key),
                &[],
                &anchors,
            )
            .await
            .unwrap();

        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![addr];
        inner.trust_anchors = anchors.to_vec();
        resolver = resolver.with_trust_anchor_store(store.clone());

        assert!(matches!(
            resolver
                .authenticated_zone_keys(&root, unix_time().unwrap())
                .await,
            Err(ChainValidationError::UpstreamRcode(2))
        ));
        assert_eq!(
            store.key_status(&key).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
        );
        assert!(!store.trust_point_deleted(&anchors).await);

        server.await.unwrap();
        drop(resolver);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn root_refresh_does_not_cache_a_verified_revoked_key_for_validation() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use tokio::net::UdpSocket;

        let root = DnsName::root();
        let (original, original_pair) = test_dnskey_pair(118, 257);
        let (spare, spare_pair) = test_dnskey_pair(119, 257);
        let anchors = [test_root_anchor(&original), test_root_anchor(&spare)];
        let mut revoked = original.clone();
        revoked.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
        let rrset = vec![
            test_dnskey_record(&root, &revoked),
            test_dnskey_record(&root, &spare),
        ];
        let now = unix_time().unwrap();
        let revoked_signature = test_sign_rrset(&rrset, &root, &revoked, &original_pair, now);
        let spare_signature = test_sign_rrset(&rrset, &root, &spare, &spare_pair, now);
        let mut records = rrset;
        records.extend([revoked_signature, spare_signature]);

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            for _ in 0..2 {
                let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: false,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: records.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers: records.clone(),
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-filter-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store =
            Arc::new(PersistentTrustAnchorStore::open(directory.join("anchors.json")).unwrap());
        store
            .observe_validated_root_rrset(
                100,
                120,
                &[original.clone(), spare.clone()],
                &[original.clone(), spare.clone()],
                &[],
                &anchors,
            )
            .await
            .unwrap();
        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![addr];
        inner.trust_anchors = anchors.to_vec();
        resolver = resolver.with_trust_anchor_store(store.clone());

        resolver.refresh_root_trust_anchors().await.unwrap();
        assert_eq!(
            store.key_status(&original).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::Revoked)
        );
        assert_eq!(
            store.key_status(&spare).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
        );
        let cached = resolver.cached_zone_keys(&root).await.unwrap();
        assert!(
            cached
                .keys
                .iter()
                .all(|key| key.to_rdata() != revoked.to_rdata()),
            "a self-revoked DNSKEY must not validate any RRset after its revocation"
        );

        resolver.inner.dnssec_keys.write().await.remove(&root);
        let on_demand_keys = resolver
            .authenticated_zone_keys(&root, unix_time().unwrap())
            .await
            .unwrap();
        assert!(
            on_demand_keys
                .iter()
                .all(|key| key.to_rdata() != revoked.to_rdata()),
            "on-demand root key fetches must also exclude authenticated revocations"
        );

        server.await.unwrap();
        drop(resolver);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn authenticated_root_refresh_rollover_survives_restart_and_revokes_old_anchor() {
        use crate::dnssec::anchor_update::AnchorKeyStatus;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use tokio::net::UdpSocket;

        const ADD_HOLD_DOWN_SECS: u64 = 30 * 24 * 60 * 60;
        let root = DnsName::root();
        let (old_key, old_pair) = test_dnskey_pair(201, 257);
        let (new_key, new_pair) = test_dnskey_pair(202, 257);
        let (rogue_key, rogue_pair) = test_dnskey_pair(203, 257);
        let now = unix_time().unwrap();
        let expiry = now + 90 * 86_400;
        let old_only = test_signed_root_dnskey_set(
            &[old_key.clone(), new_key.clone()],
            &[(&old_key, &old_pair)],
            now,
            expiry,
        );
        let new_only = test_signed_root_dnskey_set(
            &[old_key.clone(), new_key.clone()],
            &[(&new_key, &new_pair)],
            now,
            expiry,
        );
        let mut revoked_old = old_key.clone();
        revoked_old.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
        let revoked_old_set = test_signed_root_dnskey_set(
            &[revoked_old.clone(), new_key.clone()],
            &[(&new_key, &new_pair), (&revoked_old, &old_pair)],
            now,
            expiry,
        );
        let rogue_set = test_signed_root_dnskey_set(
            std::slice::from_ref(&rogue_key),
            &[(&rogue_key, &rogue_pair)],
            now,
            expiry,
        );
        let response_sets = [
            old_only.clone(),
            old_only.clone(),
            old_only,
            new_only,
            revoked_old_set,
            rogue_set,
        ];

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            for answers in response_sets {
                let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: false,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-wire-rollover-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let state_path = directory.join("anchors.json");
        let packaged_anchors = [test_root_anchor(&old_key)];
        let make_resolver = |store: Arc<PersistentTrustAnchorStore>| {
            let mut resolver = Resolver::new(
                CacheStore::new(100, 60, 3600, 300),
                vec![],
                16,
                DnssecValidator::new(true),
                false,
                30,
            );
            let inner = Arc::get_mut(&mut resolver.inner).unwrap();
            inner.root_hints = vec![addr];
            inner.trust_anchors = packaged_anchors.to_vec();
            resolver.with_trust_anchor_store(store)
        };

        let first_store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        let first_resolver = make_resolver(first_store.clone());
        first_resolver
            .refresh_root_trust_anchors_at(now)
            .await
            .unwrap();
        assert_eq!(
            first_store.key_status(&new_key).await,
            Some(AnchorKeyStatus::AddPending),
            "a DNSKEY learned from a cryptographically authenticated wire RRset must remain pending"
        );
        drop(first_resolver);
        drop(first_store);

        let restored_store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        assert_eq!(
            restored_store.key_status(&new_key).await,
            Some(AnchorKeyStatus::AddPending),
            "the pending candidate and its hold-down must survive a store reopen"
        );
        let resolver = make_resolver(restored_store.clone());
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 - 1)
            .await
            .unwrap();
        assert_eq!(
            restored_store.key_status(&new_key).await,
            Some(AnchorKeyStatus::AddPending),
            "the candidate must not become trusted before the exact hold-down boundary"
        );

        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32)
            .await
            .unwrap();
        assert_eq!(
            restored_store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        let active = resolver.current_trust_anchors().await;
        assert!(active.iter().any(|anchor| anchor.matches_key(&old_key)));
        assert!(active.iter().any(|anchor| anchor.matches_key(&new_key)));

        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 + 1)
            .await
            .expect("a DNSKEY RRset signed only by the newly trusted key must authenticate");
        assert_eq!(
            restored_store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );

        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 + 2)
            .await
            .expect("the surviving new anchor must authenticate a self-revocation of the old key");
        assert_eq!(
            restored_store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Revoked)
        );
        assert_eq!(
            restored_store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        let cached = resolver.cached_zone_keys(&root).await.unwrap();
        assert!(
            cached
                .keys
                .iter()
                .any(|key| key.to_rdata() == new_key.to_rdata())
        );
        assert!(
            cached
                .keys
                .iter()
                .all(|key| key.to_rdata() != old_key.to_rdata())
        );
        assert!(!restored_store.trust_point_deleted(&packaged_anchors).await);

        assert!(
            resolver
                .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 + 3)
                .await
                .is_err(),
            "a self-signed DNSKEY from an untrusted key must not authenticate its own root RRset"
        );
        assert_eq!(restored_store.key_status(&rogue_key).await, None);

        drop(resolver);
        drop(restored_store);
        server.await.unwrap();
        let reopened = PersistentTrustAnchorStore::open(&state_path).unwrap();
        assert_eq!(
            reopened.key_status(&old_key).await,
            Some(AnchorKeyStatus::Revoked)
        );
        assert_eq!(
            reopened.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires the pinned BIND RFC 5011 interoperability harness"]
    async fn bind_signed_root_dnskey_rrset_tracks_mixed_algorithm_candidates() {
        let bind_addr: std::net::SocketAddr = std::env::var("RDNS_RFC5011_BIND_ADDR")
            .expect("RFC 5011 harness must provide RDNS_RFC5011_BIND_ADDR")
            .parse()
            .expect("RFC 5011 bind address must be a socket address");
        let decode_key = |variable: &str| {
            let hex = std::env::var(variable)
                .unwrap_or_else(|_| panic!("RFC 5011 harness must provide {variable}"));
            assert_eq!(hex.len() % 2, 0, "DNSKEY RDATA hex must have even length");
            let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
            assert!(
                remainder.is_empty(),
                "DNSKEY RDATA hex must have even length"
            );
            let bytes = pairs
                .iter()
                .map(|pair| {
                    let digit = |byte: u8| match byte {
                        b'0'..=b'9' => byte - b'0',
                        b'a'..=b'f' => byte - b'a' + 10,
                        b'A'..=b'F' => byte - b'A' + 10,
                        _ => panic!("DNSKEY RDATA must be hexadecimal"),
                    };
                    (digit(pair[0]) << 4) | digit(pair[1])
                })
                .collect::<Vec<_>>();
            DnskeyData::from_rdata(&bytes).expect("harness DNSKEY RDATA must decode")
        };
        let old_key = decode_key("RDNS_RFC5011_OLD_KEY_RDATA");
        let new_key = decode_key("RDNS_RFC5011_NEW_KEY_RDATA");
        let old_algorithm: u8 = std::env::var("RDNS_RFC5011_OLD_ALGORITHM")
            .expect("RFC 5011 harness must provide RDNS_RFC5011_OLD_ALGORITHM")
            .parse()
            .expect("old algorithm must be a DNSSEC algorithm number");
        let new_algorithm: u8 = std::env::var("RDNS_RFC5011_NEW_ALGORITHM")
            .expect("RFC 5011 harness must provide RDNS_RFC5011_NEW_ALGORITHM")
            .parse()
            .expect("new algorithm must be a DNSSEC algorithm number");
        assert_eq!(
            u8::from(old_key.algorithm),
            old_algorithm,
            "old anchor must match the harness algorithm"
        );
        assert_eq!(
            u8::from(new_key.algorithm),
            new_algorithm,
            "new candidate must match the harness algorithm"
        );
        assert_eq!(old_key.flags, 257, "old anchor must be a SEP DNSKEY");
        assert_eq!(new_key.flags, 257, "new candidate must be a SEP DNSKEY");

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-bind-interop-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let state_path = directory.join("anchors.json");
        let packaged_anchors = [test_root_anchor(&old_key)];
        let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        let cache = CacheStore::new(100, 60, 3600, 300);
        let mut resolver = Resolver::new(cache, vec![], 16, DnssecValidator::new(true), false, 30);
        {
            let inner = Arc::get_mut(&mut resolver.inner).unwrap();
            inner.root_hints = vec![bind_addr];
            inner.trust_anchors = packaged_anchors.to_vec();
        }
        let resolver = resolver.with_trust_anchor_store(store.clone());

        resolver.refresh_root_trust_anchors().await.unwrap();
        assert_eq!(
            store.key_status(&old_key).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&new_key).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::AddPending),
            "BIND's DNSKEY signature made by the existing anchor must authenticate the new key without activating it"
        );
        let active = resolver.current_trust_anchors().await;
        assert!(active.iter().any(|anchor| anchor.matches_key(&old_key)));
        assert!(
            active.iter().all(|anchor| !anchor.matches_key(&new_key)),
            "the independently signed rollover candidate must remain untrusted during hold-down"
        );
        let cached = resolver.cached_zone_keys(&DnsName::root()).await.unwrap();
        assert!(
            cached
                .keys
                .iter()
                .any(|key| key.to_rdata() == old_key.to_rdata())
        );
        assert!(
            cached
                .keys
                .iter()
                .any(|key| key.to_rdata() == new_key.to_rdata())
        );

        drop(resolver);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires the pinned BIND staged RFC 5011 lifecycle harness"]
    async fn bind_staged_root_rollover_promotes_and_revokes_persistently() {
        use crate::dnssec::anchor_update::AnchorKeyStatus;

        let addr = |variable: &str| {
            std::env::var(variable)
                .unwrap_or_else(|_| panic!("RFC 5011 harness must provide {variable}"))
                .parse::<std::net::SocketAddr>()
                .unwrap_or_else(|_| panic!("{variable} must be a socket address"))
        };
        let initial_addr = addr("RDNS_RFC5011_INITIAL_ADDR");
        let promoted_addr = addr("RDNS_RFC5011_PROMOTED_ADDR");
        let revoked_addr = addr("RDNS_RFC5011_REVOKED_ADDR");
        let unauth_revoke_addr = addr("RDNS_RFC5011_UNAUTH_REVOKE_ADDR");
        let invalid_revoke_addr = addr("RDNS_RFC5011_INVALID_REVOKE_ADDR");
        let removed_addr = addr("RDNS_RFC5011_REMOVED_ADDR");
        let decode_key = |variable: &str| {
            let hex = std::env::var(variable)
                .unwrap_or_else(|_| panic!("RFC 5011 harness must provide {variable}"));
            assert_eq!(hex.len() % 2, 0, "DNSKEY RDATA hex must have even length");
            let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
            assert!(
                remainder.is_empty(),
                "DNSKEY RDATA hex must have even length"
            );
            let bytes = pairs
                .iter()
                .map(|pair| {
                    let digit = |byte: u8| match byte {
                        b'0'..=b'9' => byte - b'0',
                        b'a'..=b'f' => byte - b'a' + 10,
                        b'A'..=b'F' => byte - b'A' + 10,
                        _ => panic!("DNSKEY RDATA must be hexadecimal"),
                    };
                    (digit(pair[0]) << 4) | digit(pair[1])
                })
                .collect::<Vec<_>>();
            DnskeyData::from_rdata(&bytes).expect("harness DNSKEY RDATA must decode")
        };
        let old_key = decode_key("RDNS_RFC5011_OLD_KEY_RDATA");
        let new_key = decode_key("RDNS_RFC5011_NEW_KEY_RDATA");
        let standby_key = decode_key("RDNS_RFC5011_STANDBY_KEY_RDATA");
        let revoked_old_key = decode_key("RDNS_RFC5011_REVOKED_OLD_KEY_RDATA");
        assert_eq!(old_key.flags, 257);
        assert_eq!(new_key.flags, 257);
        assert_eq!(standby_key.flags, 257);
        assert_eq!(revoked_old_key.flags, 385);
        assert_eq!(old_key.algorithm, revoked_old_key.algorithm);
        assert_eq!(old_key.algorithm, standby_key.algorithm);
        assert_ne!(old_key.public_key, standby_key.public_key);
        assert_eq!(old_key.public_key, revoked_old_key.public_key);

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-bind-staged-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let state_path = directory.join("anchors.json");
        let packaged_anchors = [test_root_anchor(&old_key)];
        let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        let make_resolver =
            |root_addr, store: Arc<PersistentTrustAnchorStore>, anchors: &[TrustAnchor]| {
                let cache = CacheStore::new(64, 60, 3600, 300);
                let mut resolver =
                    Resolver::new(cache, vec![], 16, DnssecValidator::new(true), false, 30);
                let inner = Arc::get_mut(&mut resolver.inner).unwrap();
                inner.root_hints = vec![root_addr];
                inner.trust_anchors = anchors.to_vec();
                resolver.with_trust_anchor_store(store)
            };

        const ADD_HOLD_DOWN_SECS: u32 = 30 * 24 * 60 * 60;
        const REMOVE_HOLD_DOWN_SECS: u32 = 30 * 24 * 60 * 60;
        let now = unix_time().expect("system clock must be valid");
        let resolver = make_resolver(initial_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(now)
            .await
            .expect("initial BIND RRset must authenticate under the configured old anchor");
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::AddPending)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::AddPending)
        );
        drop(resolver);
        drop(store);

        let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::AddPending),
            "candidate state must survive a process/store reopen"
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::AddPending)
        );
        let resolver = make_resolver(initial_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS - 1)
            .await
            .expect("the old signer must continue to authenticate before hold-down expires");
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::AddPending)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::AddPending)
        );
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS)
            .await
            .expect("candidate must promote at the exact hold-down boundary");
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(resolver);

        let resolver = make_resolver(promoted_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 1)
            .await
            .expect("the post-promotion BIND RRset must validate with the new active signer");
        let active = resolver.current_trust_anchors().await;
        assert!(active.iter().any(|anchor| anchor.matches_key(&new_key)));
        drop(resolver);

        let new_only_path = directory.join("new-anchor-only.json");
        let new_only_store = Arc::new(PersistentTrustAnchorStore::open(&new_only_path).unwrap());
        let new_only_anchor = [test_root_anchor(&new_key)];
        let resolver = make_resolver(promoted_addr, new_only_store.clone(), &new_only_anchor);
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 1)
            .await
            .expect(
                "BIND's cross-algorithm DNSKEY signature must validate with only the new anchor",
            );
        assert_eq!(
            new_only_store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(resolver);
        drop(new_only_store);

        let resolver = make_resolver(unauth_revoke_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 2)
            .await
            .expect(
                "the RRset signed by active keys must authenticate without the old self-signature",
            );
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Valid),
            "a REVOKE bit without the revoked key's valid self-signature must not revoke the key"
        );
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(resolver);

        let resolver = make_resolver(invalid_revoke_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 3)
            .await
            .expect(
                "an invalid revoked-key self-signature must not invalidate other active signatures",
            );
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Valid),
            "a malformed self-signature cannot authenticate a REVOKE transition"
        );
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(resolver);

        let resolver = make_resolver(revoked_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 4)
            .await
            .expect("BIND's independently signed REVOKE RRset must be accepted");
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Revoked)
        );
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        let cached = resolver
            .cached_zone_keys(&DnsName::root())
            .await
            .expect("revocation refresh must leave a root DNSKEY cache entry");
        assert!(
            cached
                .keys
                .iter()
                .any(|key| key.to_rdata() == new_key.to_rdata())
        );
        assert!(
            cached
                .keys
                .iter()
                .all(|key| key.to_rdata() != old_key.to_rdata())
        );
        drop(resolver);
        drop(store);

        let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Revoked)
        );
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        let first_absent_at = now + ADD_HOLD_DOWN_SECS + 5;
        let resolver = make_resolver(removed_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(first_absent_at)
            .await
            .expect("the post-revocation BIND RRset must validate after the old key is removed");
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Revoked),
            "a revoked key remains tracked when first absent from the RRset"
        );
        drop(resolver);
        drop(store);

        let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        let resolver = make_resolver(removed_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(first_absent_at + REMOVE_HOLD_DOWN_SECS - 1)
            .await
            .expect("removal hold-down must remain pending one second before its boundary");
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Revoked)
        );
        resolver
            .refresh_root_trust_anchors_at(first_absent_at + REMOVE_HOLD_DOWN_SECS)
            .await
            .expect("revoked key may leave tracking after the exact remove hold-down");
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Removed)
        );
        drop(resolver);

        let resolver = make_resolver(promoted_addr, store.clone(), &packaged_anchors);
        resolver
            .refresh_root_trust_anchors_at(first_absent_at + REMOVE_HOLD_DOWN_SECS + 1)
            .await
            .expect("a previously removed key reappearing must not invalidate the active new key");
        assert_eq!(
            store.key_status(&old_key).await,
            Some(AnchorKeyStatus::Removed),
            "a removed key must not be resurrected when an old DNSKEY returns"
        );
        assert!(
            resolver
                .current_trust_anchors()
                .await
                .iter()
                .all(|anchor| !anchor.matches_key(&old_key))
        );
        assert_eq!(
            store.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            store.key_status(&standby_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(resolver);
        drop(store);

        let reopened = PersistentTrustAnchorStore::open(&state_path).unwrap();
        assert_eq!(
            reopened.key_status(&old_key).await,
            Some(AnchorKeyStatus::Removed)
        );
        assert_eq!(
            reopened.key_status(&new_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        assert_eq!(
            reopened.key_status(&standby_key).await,
            Some(AnchorKeyStatus::Valid)
        );
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn active_root_refresh_bypasses_cache_authenticates_and_persists_fixture() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use tokio::net::UdpSocket;

        let root = DnsName::root();
        let (key, pair) = test_dnskey_pair(77, 257);
        let mut key_record = test_dnskey_record(&root, &key);
        key_record.ttl = 86_400;
        let mut rrset = vec![key_record];
        let now = unix_time().unwrap();
        let mut signature = test_sign_rrset(&rrset, &root, &key, &pair, now);
        signature.ttl = 86_400;
        if let RData::Raw { data, .. } = &mut signature.rdata {
            // Extend the signature validity so the DNSKEY TTL controls scheduling.
            data[8..12].copy_from_slice(&(now + 7 * 86_400).to_be_bytes());
            let mut sig = RrsigData::from_rdata(data).unwrap();
            sig.signature.clear();
            let canonical =
                crate::dnssec::rrsig::canonical_signed_data(RecordClass::IN, &rrset, &sig).unwrap();
            let signature_bytes = pair.sign(&canonical);
            let signature_start = data.len() - signature_bytes.as_ref().len();
            data[signature_start..].copy_from_slice(signature_bytes.as_ref());
        }
        rrset.push(signature);
        let mut revoked_key = key.clone();
        revoked_key.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
        let revoked_rrset = vec![test_dnskey_record(&root, &revoked_key)];
        let revoked_signature = test_sign_rrset(&revoked_rrset, &root, &revoked_key, &pair, now);
        let mut revoked_records = revoked_rrset;
        revoked_records.push(revoked_signature);
        let response_sets = [rrset, revoked_records];
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            for answers in response_sets {
                let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: false,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let directory = std::env::temp_dir().join(format!(
            "rdns-rfc5011-refresh-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let state_path = directory.join("anchors.json");
        let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
        let cache = CacheStore::new(100, 60, 3600, 300);
        let (stale_key, stale_pair) = test_dnskey_pair(78, 257);
        let stale_set = vec![test_dnskey_record(&root, &stale_key)];
        let stale_sig = test_sign_rrset(&stale_set, &root, &stale_key, &stale_pair, now);
        let mut stale_answers = stale_set;
        stale_answers.push(stale_sig);
        cache.insert(
            CacheKey::new(root.clone(), RecordType::DNSKEY, RecordClass::IN),
            CacheEntry::new(stale_answers, vec![], vec![], 86_400, false, Rcode::NoError),
        );
        let mut resolver = Resolver::new(cache, vec![], 16, DnssecValidator::new(true), false, 30);
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![addr];
        inner.trust_anchors = vec![test_root_anchor(&key)];
        resolver = resolver.with_trust_anchor_store(store.clone());

        let (next, retry) = resolver.refresh_root_trust_anchors().await.unwrap();
        assert_eq!(next, Duration::from_secs(43_200));
        assert_eq!(retry, Duration::from_secs(8_640));
        assert_eq!(
            store.key_status(&key).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
        );
        let (delete_refresh, delete_retry) = resolver.refresh_root_trust_anchors().await.unwrap();
        assert_eq!(delete_refresh, Duration::from_secs(3600));
        assert_eq!(delete_retry, Duration::from_secs(3600));
        assert!(
            store
                .trust_point_deleted(&resolver.inner.trust_anchors)
                .await
        );
        assert!(matches!(
            resolver
                .authenticated_zone_keys(&root, unix_time().unwrap())
                .await,
            Err(ChainValidationError::InsecureDelegation)
        ));
        let (mut answer, name, _) = signed_test_answer();
        let status = resolver
            .validate_response(&name, RecordType::A, &answer)
            .await;
        assert_eq!(status, ValidationStatus::Insecure);
        DnssecValidator::set_ad_bit(&mut answer, status);
        assert!(
            !answer.header.ad,
            "deleted root trust point must not set AD"
        );
        assert!(state_path.exists());
        task.await.unwrap();
        drop(resolver);
        drop(store);
        let reopened = PersistentTrustAnchorStore::open(&state_path).unwrap();
        assert!(
            reopened
                .trust_point_deleted(&[test_root_anchor(&key)])
                .await
        );
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A local upstream that answers every query NOERROR with no records and
    /// no denial proof, as a path that withholds DNSSEC data does.
    async fn spawn_empty_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use tokio::net::UdpSocket;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: query.questions.len() as u16,
                        an_count: 0,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers: vec![],
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
        });
        (address, task)
    }

    fn signed_test_answer() -> (Message, DnsName, DnskeyData) {
        use crate::dnssec::algorithms::{Algorithm, RrsigData};
        use crate::dnssec::rrsig::canonical_signed_data;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use crate::protocol::record::RecordClass;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::net::Ipv4Addr;

        let signer = DnsName::from_str("example.test").unwrap();
        let owner = DnsName::from_str("www.example.test").unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        let answer = ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 41)),
        };
        let now = unix_time().unwrap();
        let mut signer_wire = Vec::new();
        signer.encode(&mut signer_wire);
        let mut sig = RrsigData {
            type_covered: u16::from(RecordType::A),
            algorithm: key.algorithm,
            labels: owner.labels().len() as u8,
            original_ttl: 60,
            sig_expiration: now + 600,
            sig_inception: now - 600,
            key_tag: key.key_tag(),
            signer_name: signer_wire.clone(),
            signature: Vec::new(),
        };
        let signed =
            canonical_signed_data(RecordClass::IN, std::slice::from_ref(&answer), &sig).unwrap();
        sig.signature = pair.sign(&signed).as_ref().to_vec();
        let mut sig_rdata = Vec::new();
        sig_rdata.extend_from_slice(&sig.type_covered.to_be_bytes());
        sig_rdata.push(u8::from(sig.algorithm));
        sig_rdata.push(sig.labels);
        sig_rdata.extend_from_slice(&sig.original_ttl.to_be_bytes());
        sig_rdata.extend_from_slice(&sig.sig_expiration.to_be_bytes());
        sig_rdata.extend_from_slice(&sig.sig_inception.to_be_bytes());
        sig_rdata.extend_from_slice(&sig.key_tag.to_be_bytes());
        sig_rdata.extend_from_slice(&signer_wire);
        sig_rdata.extend_from_slice(&sig.signature);
        let signature = ResourceRecord {
            name: owner,
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: sig_rdata,
            },
        };
        let response = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 2,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![answer, signature],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        (response, signer, key)
    }

    fn test_dnskey_pair(seed: u8, flags: u16) -> (DnskeyData, ring::signature::Ed25519KeyPair) {
        use crate::dnssec::algorithms::Algorithm;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let key = DnskeyData {
            flags,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        (key, pair)
    }

    fn test_dnskey_record(owner: &DnsName, key: &DnskeyData) -> ResourceRecord {
        ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::DNSKEY,
            rclass: RecordClass::IN,
            ttl: 120,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::DNSKEY),
                data: key.to_rdata(),
            },
        }
    }

    fn test_signed_root_dnskey_set(
        keys: &[DnskeyData],
        signers: &[(&DnskeyData, &ring::signature::Ed25519KeyPair)],
        now: u32,
        expiration: u32,
    ) -> Vec<ResourceRecord> {
        let root = DnsName::root();
        let mut rrset = keys
            .iter()
            .map(|key| {
                let mut record = test_dnskey_record(&root, key);
                record.ttl = 86_400;
                record
            })
            .collect::<Vec<_>>();

        let mut signatures = signers
            .iter()
            .map(|(key, pair)| {
                let mut signature = test_sign_rrset_with_validity(
                    &rrset,
                    &root,
                    key,
                    pair,
                    0,
                    now - 600,
                    expiration,
                );
                signature.ttl = 86_400;
                signature
            })
            .collect::<Vec<_>>();
        rrset.append(&mut signatures);
        rrset
    }

    fn test_ds_record(owner: &DnsName, key: &DnskeyData) -> ResourceRecord {
        use sha2::Digest;

        let mut input = Vec::new();
        owner.encode(&mut input);
        input.extend_from_slice(&key.to_rdata());
        let digest = sha2::Sha256::digest(input);
        let mut data = Vec::new();
        data.extend_from_slice(&key.key_tag().to_be_bytes());
        data.push(u8::from(key.algorithm));
        data.push(2);
        data.extend_from_slice(&digest);
        ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::DS,
            rclass: RecordClass::IN,
            ttl: 120,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::DS),
                data,
            },
        }
    }

    fn test_sign_rrset(
        rrset: &[ResourceRecord],
        signer: &DnsName,
        key: &DnskeyData,
        pair: &ring::signature::Ed25519KeyPair,
        now: u32,
    ) -> ResourceRecord {
        test_sign_rrset_with_labels(
            rrset,
            signer,
            key,
            pair,
            now,
            rrset[0].name.labels().len() as u8,
        )
    }

    fn test_sign_rrset_with_labels(
        rrset: &[ResourceRecord],
        signer: &DnsName,
        key: &DnskeyData,
        pair: &ring::signature::Ed25519KeyPair,
        now: u32,
        labels: u8,
    ) -> ResourceRecord {
        test_sign_rrset_with_validity(rrset, signer, key, pair, labels, now - 600, now + 600)
    }

    fn test_sign_rrset_with_validity(
        rrset: &[ResourceRecord],
        signer: &DnsName,
        key: &DnskeyData,
        pair: &ring::signature::Ed25519KeyPair,
        labels: u8,
        sig_inception: u32,
        sig_expiration: u32,
    ) -> ResourceRecord {
        use crate::dnssec::algorithms::RrsigData;
        use crate::dnssec::rrsig::canonical_signed_data;

        let owner = &rrset[0].name;
        let mut signer_wire = Vec::new();
        signer.encode(&mut signer_wire);
        let mut sig = RrsigData {
            type_covered: u16::from(rrset[0].rtype),
            algorithm: key.algorithm,
            labels,
            original_ttl: rrset[0].ttl,
            sig_expiration,
            sig_inception,
            key_tag: key.key_tag(),
            signer_name: signer_wire.clone(),
            signature: Vec::new(),
        };
        let signed = canonical_signed_data(RecordClass::IN, rrset, &sig).unwrap();
        sig.signature = pair.sign(&signed).as_ref().to_vec();
        let mut data = Vec::new();
        data.extend_from_slice(&sig.type_covered.to_be_bytes());
        data.push(u8::from(sig.algorithm));
        data.push(sig.labels);
        data.extend_from_slice(&sig.original_ttl.to_be_bytes());
        data.extend_from_slice(&sig.sig_expiration.to_be_bytes());
        data.extend_from_slice(&sig.sig_inception.to_be_bytes());
        data.extend_from_slice(&sig.key_tag.to_be_bytes());
        data.extend_from_slice(&signer_wire);
        data.extend_from_slice(&sig.signature);
        ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: rrset[0].ttl,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data,
            },
        }
    }

    fn test_nsec_record(owner: &str, next: &str, types: &[u16]) -> ResourceRecord {
        let mut data = Vec::new();
        DnsName::from_str(next).unwrap().encode(&mut data);
        let mut bitmap = [0u8; 32];
        let mut max_window = 0usize;
        for typ in types {
            let window = usize::from(*typ / 256);
            let bit = usize::from(*typ % 256);
            bitmap[window * 32 + bit / 8] |= 0x80 >> (bit % 8);
            max_window = max_window.max(window);
        }
        for window in 0..=max_window {
            let bytes = &bitmap[window * 32..(window + 1) * 32];
            let len = bytes
                .iter()
                .rposition(|byte| *byte != 0)
                .map_or(0, |i| i + 1);
            if len > 0 {
                data.extend_from_slice(&[window as u8, len as u8]);
                data.extend_from_slice(&bytes[..len]);
            }
        }
        ResourceRecord {
            name: DnsName::from_str(owner).unwrap(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data,
            },
        }
    }

    fn test_root_anchor(key: &DnskeyData) -> TrustAnchor {
        use sha2::Digest;

        let mut input = Vec::new();
        DnsName::root().encode(&mut input);
        input.extend_from_slice(&key.to_rdata());
        let digest = sha2::Sha256::digest(input);
        TrustAnchor {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_hex: digest.iter().map(|byte| format!("{byte:02X}")).collect(),
        }
    }

    #[tokio::test]
    async fn validating_resolver_sets_ad_only_after_positive_rrset_verification() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use tokio::net::UdpSocket;

        // A local upstream keeps the test hermetic: it records every question
        // and answers NOERROR with no records and no denial proof, which is
        // what an upstream path that withholds DNSSEC data returns.
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = socket.local_addr().unwrap();
        let questions = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = questions.clone();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();
                seen.lock()
                    .unwrap()
                    .push((question.name.clone(), question.qtype));
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: 0,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: vec![question],
                    answers: vec![],
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![upstream_addr],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let (response, signer, key) = signed_test_answer();
        let expires_at = Instant::now() + Duration::from_secs(60);
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            resolver
                .cache_zone_keys(zone, vec![key.clone()], expires_at)
                .await;
        }

        let status = resolver
            .validate_response(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::A,
                &response,
            )
            .await;
        assert_eq!(status, ValidationStatus::Secure);
        let mut verified = response.clone();
        DnssecValidator::set_ad_bit(&mut verified, status);
        assert!(verified.header.ad);

        let mut forged = response.clone();
        if let RData::Raw { data, .. } = &mut forged.answers[1].rdata {
            *data.last_mut().unwrap() ^= 1;
        }
        let status = resolver
            .validate_response(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::A,
                &forged,
            )
            .await;
        assert_eq!(status, ValidationStatus::Bogus);
        DnssecValidator::set_ad_bit(&mut forged, status);
        assert!(!forged.header.ad);

        let mut denial = response.clone();
        denial.authority.push(ResourceRecord {
            name: signer,
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data: vec![0],
            },
        });
        // DNSSEC-A-2: an NSEC in the authority section no longer stops
        // validation early; every RRset is classified, and this unsigned,
        // malformed NSEC inside the signed zone makes the response Bogus.
        assert_eq!(
            resolver
                .validate_response(
                    &DnsName::from_str("www.example.test").unwrap(),
                    RecordType::A,
                    &denial,
                )
                .await,
            ValidationStatus::Bogus
        );

        // Every key above came from the zone key cache.
        assert!(
            questions.lock().unwrap().is_empty(),
            "signed, forged and denial cases must not query upstream"
        );

        // The zone is known to be signed and no authenticated DS denial makes
        // www.example.test an insecure delegation, so an answer stripped of
        // its RRSIG is Bogus (RFC 4035 section 5), never served without AD.
        let mut unsigned = response;
        unsigned.answers.pop();
        assert_eq!(
            resolver
                .validate_response(
                    &DnsName::from_str("www.example.test").unwrap(),
                    RecordType::A,
                    &unsigned,
                )
                .await,
            ValidationStatus::Bogus
        );
        // The only upstream question is the DS lookup that looks for that
        // denial, and the upstream returned none.
        assert_eq!(
            *questions.lock().unwrap(),
            vec![(
                DnsName::from_str("www.example.test").unwrap(),
                RecordType::DS
            )]
        );
        upstream.abort();
    }

    #[tokio::test]
    async fn qname_minimization_validates_and_reuses_signed_intermediate_answers() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::RecordClass;
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;

        let (root_key, root_pair) = test_dnskey_pair(93, 257);
        let resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            true,
            30,
        );
        resolver
            .cache_zone_keys(
                DnsName::root(),
                vec![root_key.clone()],
                Instant::now() + Duration::from_secs(300),
            )
            .await;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut observed = Vec::new();
            for index in 0..4 {
                let mut packet = [0u8; 4096];
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();
                observed.push((question.name.to_dotted(), question.qtype));

                // The first run receives signed data for com. and
                // example.com.; the second run must reuse both validated
                // intermediate cache entries and ask upstream only for the
                // original full QNAME.
                let answer = ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 30,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, index + 1)),
                };
                let now = unix_time().unwrap();
                let signature = test_sign_rrset(
                    std::slice::from_ref(&answer),
                    &DnsName::root(),
                    &root_key,
                    &root_pair,
                    now,
                );
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: false,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: 2,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers: vec![answer, signature],
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
            observed
        });

        let name = DnsName::from_str("www.example.com.").unwrap();
        let first = crate::resolver::iterator::iterate_with_tcp_pool(
            &name,
            RecordType::A,
            &[server],
            resolver.iteration_config(true, true),
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();
        assert!(first.header.aa);

        for intermediate in ["com.", "example.com."] {
            let key = CacheKey::new(
                DnsName::from_str(intermediate).unwrap(),
                RecordType::A,
                RecordClass::IN,
            );
            let entry = resolver.inner.cache.lookup_internal(&key).unwrap();
            assert_eq!(entry.validation_status, Some(ValidationStatus::Secure));
        }

        let second = crate::resolver::iterator::iterate_with_tcp_pool(
            &name,
            RecordType::A,
            &[server],
            resolver.iteration_config(true, true),
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();
        assert!(second.header.aa);
        assert_eq!(
            upstream.await.unwrap(),
            vec![
                ("com.".into(), RecordType::A),
                ("example.com.".into(), RecordType::A),
                ("www.example.com.".into(), RecordType::A),
                ("www.example.com.".into(), RecordType::A),
            ]
        );
    }

    #[tokio::test]
    #[ignore = "run with the signed BIND DNSSEC QNAME-minimization harness"]
    async fn qname_minimization_validates_and_reuses_bind_signed_intermediates() {
        use crate::dnssec::algorithms::Algorithm;
        use base64::Engine as _;
        use std::net::SocketAddr;

        let server: SocketAddr = std::env::var("RDNS_QNAME_DNSSEC_SERVER")
            .expect("harness must provide RDNS_QNAME_DNSSEC_SERVER")
            .parse()
            .expect("harness server must be a socket address");
        let key_file = std::env::var("RDNS_QNAME_DNSSEC_KEYS_FILE")
            .expect("harness must provide RDNS_QNAME_DNSSEC_KEYS_FILE");
        let denial_type = match std::env::var("RDNS_QNAME_DNSSEC_DENIAL")
            .as_deref()
            .unwrap_or("NSEC")
        {
            "NSEC" => RecordType::NSEC,
            "NSEC3" => RecordType::NSEC3,
            other => panic!("unsupported harness denial type {other}"),
        };
        let has_signed_delegation = std::env::var_os("RDNS_QNAME_DNSSEC_DELEGATION").is_some();
        let key_text = std::fs::read_to_string(key_file).expect("read BIND DNSKEY fixture");
        let mut keys = Vec::new();
        for line in key_text.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            let Some(index) = fields.iter().position(|field| *field == "DNSKEY") else {
                continue;
            };
            if fields.len() < index + 5 {
                continue;
            }
            let public_key = fields[index + 4..].join("");
            keys.push(DnskeyData {
                flags: fields[index + 1].parse().expect("DNSKEY flags"),
                protocol: fields[index + 2].parse().expect("DNSKEY protocol"),
                algorithm: Algorithm::from(
                    fields[index + 3].parse::<u8>().expect("DNSKEY algorithm"),
                ),
                public_key: base64::engine::general_purpose::STANDARD
                    .decode(public_key)
                    .expect("DNSKEY public key is base64"),
            });
        }
        assert!(
            keys.iter().any(DnskeyData::is_ksk),
            "fixture must include its KSK"
        );
        assert!(
            keys.iter().any(|key| key.is_zone_key() && !key.is_ksk()),
            "fixture must include its ZSK"
        );
        let anchor_algorithm = std::env::var("RDNS_QNAME_DNSSEC_ANCHOR_ALGORITHM")
            .ok()
            .map(|value| {
                value
                    .parse::<u8>()
                    .expect("anchor algorithm must be numeric")
            });
        let ksk = keys
            .iter()
            .find(|key| {
                key.is_ksk()
                    && anchor_algorithm.is_none_or(|algorithm| u8::from(key.algorithm) == algorithm)
            })
            .expect("fixture must include a KSK for the selected trust-anchor algorithm");

        let mut resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            true,
            30,
        );
        Arc::get_mut(&mut resolver.inner)
            .expect("resolver is uniquely owned before test setup")
            .trust_anchors = vec![test_root_anchor(ksk)];
        Arc::get_mut(&mut resolver.inner)
            .expect("resolver is uniquely owned before test setup")
            .root_hints = vec![server];

        let direct_anchor_probe = std::env::var_os("RDNS_QNAME_DNSSEC_DIRECT_ANCHOR").is_some();
        let query_name = DnsName::from_str(
            &std::env::var("RDNS_QNAME_DNSSEC_NAME")
                .unwrap_or_else(|_| "www.example.com.".to_string()),
        )
        .expect("harness query name must be valid");
        let observed_validation = Arc::new(std::sync::Mutex::new(Vec::new()));
        let validator = resolver.clone();
        let observed = observed_validation.clone();
        let mut first_config = resolver.iteration_config(true, true);
        first_config.intermediate_response_validator =
            Some(Arc::new(move |name, qtype, response| {
                let validator = validator.clone();
                let observed = observed.clone();
                Box::pin(async move {
                    let status = validator.validate_response(&name, qtype, &response).await;
                    observed.lock().unwrap().push((name.to_dotted(), status));
                    status
                })
                    as std::pin::Pin<Box<dyn std::future::Future<Output = ValidationStatus> + Send>>
            }));
        let first = crate::resolver::iterator::iterate_with_tcp_pool(
            &query_name,
            RecordType::A,
            &[server],
            first_config,
            &TcpUpstreamPool::new(),
        )
        .await
        .expect("first minimized walk through BIND");
        assert!(first.header.aa);
        let first_status = resolver
            .validate_response(&query_name, RecordType::A, &first)
            .await;
        if first_status != ValidationStatus::Secure {
            let cached_root_key_count = resolver
                .cached_zone_keys(&DnsName::root())
                .await
                .map_or(0, |keys| keys.keys.len());
            let root_dnskey_diagnostic = match resolver
                .fetch_dnssec_material(&DnsName::root(), RecordType::DNSKEY)
                .await
            {
                Ok(response) => {
                    let records = message_records(&response);
                    chain::authenticate_root_dnskey_rrset_with_validators(
                        &records,
                        &resolver.inner.trust_anchors,
                        unix_time().expect("test clock must be valid"),
                    )
                    .map(|keys| format!("authenticated {} DNSKEYs", keys.keys.len()))
                    .unwrap_or_else(|error| format!("authentication error: {error}"))
                }
                Err(error) => format!("fetch error: {error}"),
            };
            eprintln!(
                "DNSSEC diagnostic: status={first_status:?}, answers={:?}, authority={:?}, cached_root_keys={cached_root_key_count}, root_dnskey={root_dnskey_diagnostic}, intermediate_statuses={:?}",
                first
                    .answers
                    .iter()
                    .map(|rr| (rr.name.to_dotted(), rr.rtype))
                    .collect::<Vec<_>>(),
                first
                    .authority
                    .iter()
                    .map(|rr| (rr.name.to_dotted(), rr.rtype))
                    .collect::<Vec<_>>(),
                observed_validation.lock().unwrap().as_slice(),
            );
        }
        assert_eq!(
            first_status,
            ValidationStatus::Secure,
            "independent BIND signature must validate through the production validator"
        );
        if direct_anchor_probe {
            assert_eq!(
                *observed_validation.lock().unwrap(),
                vec![
                    ("com.".to_string(), ValidationStatus::Secure),
                    ("example.com.".to_string(), ValidationStatus::Secure),
                ],
                "each minimized intermediate answer must validate Secure"
            );
            let authenticated_zone_keys = resolver
                .cached_zone_keys(&DnsName::root())
                .await
                .expect("root DNSKEY RRset must authenticate from the Ed448 DS anchor");
            assert!(authenticated_zone_keys.keys.iter().any(DnskeyData::is_ksk));
            assert!(
                authenticated_zone_keys.keys.iter().any(|key| {
                    key.algorithm == crate::dnssec::algorithms::Algorithm::Ed448
                        && key.is_zone_key()
                        && !key.is_ksk()
                }),
                "authenticated DNSKEY RRset must contain the Ed448 ZSK"
            );
            let second = crate::resolver::iterator::iterate_with_tcp_pool(
                &query_name,
                RecordType::A,
                &[server],
                resolver.iteration_config(true, true),
                &TcpUpstreamPool::new(),
            )
            .await
            .expect("second signed lookup with the validated Ed448 key cache");
            assert!(second.header.aa);
            assert_eq!(
                resolver
                    .validate_response(&query_name, RecordType::A, &second)
                    .await,
                ValidationStatus::Secure,
                "second Ed448-signed answer must remain Secure"
            );
            return;
        }
        let expected_intermediate_validations = if has_signed_delegation {
            vec![("example.com.".to_string(), ValidationStatus::Secure)]
        } else {
            vec![
                ("com.".to_string(), ValidationStatus::Secure),
                ("example.com.".to_string(), ValidationStatus::Secure),
            ]
        };
        assert_eq!(
            *observed_validation.lock().unwrap(),
            expected_intermediate_validations,
            "the production validator must authenticate each minimized BIND answer"
        );
        let authenticated_root_keys = resolver
            .cached_zone_keys(&DnsName::root())
            .await
            .expect("root DNSKEY RRset must be fetched and authenticated from BIND");
        assert!(authenticated_root_keys.keys.iter().any(DnskeyData::is_ksk));
        assert!(
            authenticated_root_keys
                .keys
                .iter()
                .any(|key| key.is_zone_key() && !key.is_ksk()),
            "authenticated root DNSKEY RRset must contain the signing ZSK"
        );
        if has_signed_delegation {
            let authenticated_child_keys = resolver
                .cached_zone_keys(&DnsName::from_str("com.").unwrap())
                .await
                .expect("the signed com delegation DNSKEY RRset must be authenticated");
            assert!(authenticated_child_keys.keys.iter().any(DnskeyData::is_ksk));
            assert!(
                authenticated_child_keys
                    .keys
                    .iter()
                    .any(|key| key.is_zone_key() && !key.is_ksk()),
                "authenticated child DNSKEY RRset must contain its signing ZSK"
            );
        }

        let cached_intermediates: &[&str] = if has_signed_delegation {
            assert!(
                resolver
                    .inner
                    .cache
                    .lookup_internal(&CacheKey::new(
                        DnsName::from_str("com.").unwrap(),
                        RecordType::A,
                        RecordClass::IN,
                    ))
                    .is_none(),
                "the com referral must update the delegation cache, not the answer cache"
            );
            &["example.com."]
        } else {
            &["com.", "example.com."]
        };
        for intermediate in cached_intermediates {
            let key = CacheKey::new(
                DnsName::from_str(intermediate).unwrap(),
                RecordType::A,
                RecordClass::IN,
            );
            assert_eq!(
                resolver
                    .inner
                    .cache
                    .lookup_internal(&key)
                    .unwrap()
                    .validation_status,
                Some(ValidationStatus::Secure),
                "only cryptographically validated BIND intermediates may be reused"
            );
            let entry = resolver.inner.cache.lookup_internal(&key).unwrap();
            let is_negative_intermediate = (*intermediate == "com." && !has_signed_delegation)
                || (*intermediate == "example.com." && has_signed_delegation);
            if is_negative_intermediate {
                assert!(
                    entry.negative,
                    "the selected intermediate must be cached as authenticated NODATA"
                );
                assert!(
                    entry
                        .authority
                        .iter()
                        .any(|record| record.rtype == denial_type),
                    "the cached NODATA response must retain its signed denial proof"
                );
                assert!(
                    entry.authority.iter().any(|record| {
                        record.rtype == RecordType::RRSIG
                            && matches!(&record.rdata, RData::Raw { data, .. }
                                if RrsigData::from_rdata(data)
                                    .is_some_and(|signature| signature.type_covered == u16::from(denial_type)))
                    }),
                    "the cached NODATA response must retain the denial signature"
                );
                let cached_response = resolver.build_cached_response(
                    &DnsName::from_str(intermediate).unwrap(),
                    RecordType::A,
                    RecordClass::IN,
                    &entry,
                );
                assert_eq!(
                    resolver
                        .validate_response(
                            &DnsName::from_str(intermediate).unwrap(),
                            RecordType::A,
                            &cached_response,
                        )
                        .await,
                    ValidationStatus::Secure,
                    "the cached NODATA response must remain independently revalidatable"
                );
            } else {
                assert!(
                    !entry.negative,
                    "the intermediate A response must be positive"
                );
            }
        }

        let second = crate::resolver::iterator::iterate_with_tcp_pool(
            &query_name,
            RecordType::A,
            &[server],
            resolver.iteration_config(true, true),
            &TcpUpstreamPool::new(),
        )
        .await
        .expect("second minimized walk using the validated intermediate cache");
        assert!(second.header.aa);
        assert_eq!(
            resolver
                .validate_response(&query_name, RecordType::A, &second)
                .await,
            ValidationStatus::Secure
        );
    }

    #[tokio::test]
    #[ignore = "run with the signed BIND NSEC3 Opt-Out delegation harness"]
    async fn qname_minimization_authenticates_nsec3_optout_delegation_as_insecure() {
        use crate::dnssec::algorithms::Algorithm;
        use base64::Engine as _;
        use std::net::SocketAddr;

        let server: SocketAddr = std::env::var("RDNS_QNAME_OPTOUT_SERVER")
            .expect("harness must provide RDNS_QNAME_OPTOUT_SERVER")
            .parse()
            .expect("harness server must be a socket address");
        let key_file = std::env::var("RDNS_QNAME_OPTOUT_KEYS_FILE")
            .expect("harness must provide RDNS_QNAME_OPTOUT_KEYS_FILE");
        let key_text = std::fs::read_to_string(key_file).expect("read BIND root DNSKEY fixture");
        let mut keys = Vec::new();
        for line in key_text.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            let Some(index) = fields.iter().position(|field| *field == "DNSKEY") else {
                continue;
            };
            if fields.len() < index + 5 {
                continue;
            }
            keys.push(DnskeyData {
                flags: fields[index + 1].parse().expect("DNSKEY flags"),
                protocol: fields[index + 2].parse().expect("DNSKEY protocol"),
                algorithm: Algorithm::from(
                    fields[index + 3].parse::<u8>().expect("DNSKEY algorithm"),
                ),
                public_key: base64::engine::general_purpose::STANDARD
                    .decode(fields[index + 4..].join(""))
                    .expect("DNSKEY public key is base64"),
            });
        }
        let ksk = keys
            .iter()
            .find(|key| key.is_ksk())
            .expect("fixture must include a root KSK");

        let mut resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            true,
            30,
        );
        let inner = Arc::get_mut(&mut resolver.inner)
            .expect("resolver is uniquely owned before test setup");
        inner.trust_anchors = vec![test_root_anchor(ksk)];
        inner.root_hints = vec![server];

        let query_name = DnsName::from_str("www.example.com.").unwrap();
        let response = crate::resolver::iterator::iterate_with_tcp_pool(
            &query_name,
            RecordType::A,
            &[server],
            resolver.iteration_config(true, true),
            &TcpUpstreamPool::new(),
        )
        .await
        .expect("resolve through the signed parent and unsigned Opt-Out child");

        assert_eq!(
            response.header.rcode,
            crate::protocol::rcode::Rcode::NoError
        );
        assert!(
            response.header.aa,
            "the unsigned child must answer authoritatively"
        );
        assert!(
            response.answers.iter().any(|record| {
                record.name == query_name
                    && record.rtype == RecordType::A
                    && record.rclass == RecordClass::IN
            }),
            "the unsigned child A answer must be returned"
        );
        assert!(
            !response.header.ad,
            "an NSEC3 Opt-Out proof cannot authenticate the unsigned delegation"
        );
        assert_eq!(
            resolver
                .validate_response(&query_name, RecordType::A, &response)
                .await,
            ValidationStatus::Insecure,
            "only the parent's authenticated Opt-Out DS-absence proof can classify the child Insecure"
        );
        assert!(
            resolver
                .cached_zone_keys(&DnsName::from_str("com.").unwrap())
                .await
                .is_some(),
            "the signed parent DNSKEY chain must be authenticated"
        );
        assert!(
            resolver
                .cached_zone_keys(&DnsName::from_str("example.com.").unwrap())
                .await
                .is_none(),
            "an Opt-Out insecure child must not be treated as a signed DNSKEY zone"
        );
    }

    #[tokio::test]
    #[ignore = "run with the live production-anchor QNAME-minimization harness"]
    async fn qname_minimization_validates_live_com_denial_with_packaged_root_anchor() {
        use std::net::SocketAddr;

        let server: SocketAddr = std::env::var("RDNS_PRODUCTION_ANCHOR_SERVER")
            .expect("harness must provide RDNS_PRODUCTION_ANCHOR_SERVER")
            .parse()
            .expect("harness server must be a socket address");
        let query_name = DnsName::from_str(
            &std::env::var("RDNS_PRODUCTION_ANCHOR_QNAME")
                .expect("harness must provide RDNS_PRODUCTION_ANCHOR_QNAME"),
        )
        .expect("harness QNAME must be valid");

        let mut resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            true,
            30,
        );
        Arc::get_mut(&mut resolver.inner)
            .expect("resolver is uniquely owned before test setup")
            .root_hints = vec![server];

        let mut response = resolver
            .resolve_recursive(&query_name, RecordType::A, true, true, true)
            .await
            .expect("iterative query must complete before DNSSEC assertions");
        let now = unix_time().expect("test clock must be after the Unix epoch");
        let root_keys = resolver
            .authenticated_zone_keys(&DnsName::root(), now)
            .await
            .expect("packaged production root anchor must authenticate root DNSKEYs");
        assert!(
            root_keys
                .iter()
                .any(|key| key.is_ksk() && key.key_tag() == 38696)
        );
        let com_keys = resolver
            .authenticated_zone_keys(&DnsName::from_str("com.").unwrap(), now)
            .await
            .expect("the root-signed .com DS must authenticate .com DNSKEYs");
        assert!(!com_keys.is_empty());
        let validation = resolver
            .validate_response(&query_name, RecordType::A, &response)
            .await;
        assert_eq!(
            validation,
            ValidationStatus::Insecure,
            "the .com NSEC3 Opt-Out denial is insecure (RFC 5155 section 9.2), never secure NXDOMAIN"
        );
        DnssecValidator::set_ad_bit(&mut response, validation);
        assert_eq!(
            response.header.rcode,
            crate::protocol::rcode::Rcode::NxDomain
        );
        assert!(
            response.header.aa,
            "the .com authority must answer the query"
        );
        assert!(!response.header.ad, "an Opt-Out denial must not set AD");
        assert!(response.answers.is_empty());
        assert!(
            response
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        assert!(
            response
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::NSEC3)
        );
        assert!(
            response.authority.iter().any(|rr| {
                rr.rtype == RecordType::RRSIG
                    && matches!(&rr.rdata, RData::Raw { data, .. }
                        if RrsigData::from_rdata(data)
                            .is_some_and(|signature| signature.type_covered == u16::from(RecordType::NSEC3)))
            }),
            "the authenticated NSEC3 denial signature must be present"
        );

        let root_keys = resolver
            .cached_zone_keys(&DnsName::root())
            .await
            .expect("root DNSKEY RRset must be authenticated against packaged anchors");
        assert!(
            root_keys
                .keys
                .iter()
                .any(|key| key.is_ksk() && key.key_tag() == 38696),
            "the root DNSKEY cache must contain the packaged KSK-2024 anchor"
        );
        assert!(
            resolver
                .cached_zone_keys(&DnsName::from_str("com.").unwrap())
                .await
                .is_some(),
            "the parent-signed .com DS must authenticate the .com DNSKEY RRset"
        );
    }

    #[tokio::test]
    #[ignore = "requires the isolated production-anchor signed-zone interop harness"]
    async fn qname_minimization_validates_secure_nsec3_negative_with_packaged_root_anchor() {
        use std::net::SocketAddr;

        let root_server: SocketAddr = std::env::var("RDNS_PRODUCTION_ANCHOR_SERVER")
            .expect("harness must provide RDNS_PRODUCTION_ANCHOR_SERVER")
            .parse()
            .expect("root server must be a socket address");
        let tld_name = DnsName::from_str(
            &std::env::var("RDNS_PRODUCTION_ANCHOR_TLD")
                .expect("harness must provide RDNS_PRODUCTION_ANCHOR_TLD"),
        )
        .expect("TLD name must be valid");
        let child_name = DnsName::from_str(
            &std::env::var("RDNS_PRODUCTION_ANCHOR_CHILD")
                .expect("harness must provide RDNS_PRODUCTION_ANCHOR_CHILD"),
        )
        .expect("child zone name must be valid");
        let query_name = DnsName::from_str(
            &std::env::var("RDNS_PRODUCTION_ANCHOR_QNAME")
                .expect("harness must provide RDNS_PRODUCTION_ANCHOR_QNAME"),
        )
        .expect("QNAME must be valid");
        let expect_nxdomain =
            std::env::var("RDNS_PRODUCTION_ANCHOR_EXPECT_NXDOMAIN").is_ok_and(|value| value == "1");

        let mut resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            true,
            30,
        );
        Arc::get_mut(&mut resolver.inner)
            .expect("resolver is uniquely owned before test setup")
            .root_hints = vec![root_server];

        let mut response = resolver
            .resolve_recursive(&query_name, RecordType::MX, true, true, true)
            .await
            .expect("iterative Secure NODATA query must complete");
        let now = unix_time().expect("test clock must be after the Unix epoch");
        let root_keys = resolver
            .authenticated_zone_keys(&DnsName::root(), now)
            .await
            .expect("packaged production root anchor must authenticate root DNSKEYs");
        assert!(
            root_keys
                .iter()
                .any(|key| key.is_ksk() && key.key_tag() == 38696)
        );
        let tld_keys = resolver
            .authenticated_zone_keys(&tld_name, now)
            .await
            .expect("root-signed TLD DS must authenticate TLD DNSKEYs");
        assert!(!tld_keys.is_empty());
        let child_keys = resolver
            .authenticated_zone_keys(&child_name, now)
            .await
            .expect("TLD-signed child DS must authenticate child DNSKEYs");
        assert!(!child_keys.is_empty());

        let denial_records = response
            .authority
            .iter()
            .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
            .cloned()
            .collect::<Vec<_>>();
        let nsec3_owners = denial_records
            .iter()
            .filter(|rr| rr.rtype == RecordType::NSEC3)
            .map(|rr| rr.name.clone())
            .collect::<HashSet<_>>();
        let minimum_nsec3_owners = if expect_nxdomain { 3 } else { 1 };
        assert!(
            nsec3_owners.len() >= minimum_nsec3_owners,
            "expected at least {minimum_nsec3_owners} distinct NSEC3 proof owners, got {}",
            nsec3_owners.len()
        );
        println!("negative_proof_nsec3_owner_count={}", nsec3_owners.len());
        assert_eq!(
            crate::dnssec::denial::prove_denial(
                &query_name,
                RecordType::MX,
                expect_nxdomain,
                &denial_records,
            ),
            crate::dnssec::denial::DenialProof::Proven,
            "the captured exact NSEC3 proof must prove the expected negative answer"
        );
        let validation = resolver
            .validate_response(&query_name, RecordType::MX, &response)
            .await;
        assert_eq!(validation, ValidationStatus::Secure);
        DnssecValidator::set_ad_bit(&mut response, validation);
        assert_eq!(
            response.header.rcode,
            if expect_nxdomain {
                crate::protocol::rcode::Rcode::NxDomain
            } else {
                crate::protocol::rcode::Rcode::NoError
            }
        );
        assert!(
            response.header.aa,
            "child authority must answer the final query"
        );
        assert!(response.header.ad, "authenticated denial must set AD");
        assert!(
            response.answers.is_empty(),
            "negative fixture must have an empty answer section"
        );
        assert!(
            response
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        assert!(
            response
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::NSEC3)
        );
        for covered in [RecordType::SOA, RecordType::NSEC3] {
            assert!(
                response.authority.iter().any(|rr| {
                    rr.rtype == RecordType::RRSIG
                        && matches!(&rr.rdata, RData::Raw { data, .. }
                            if RrsigData::from_rdata(data)
                                .is_some_and(|signature| signature.type_covered == u16::from(covered)))
                }),
                "authenticated denial must retain the RRSIG covering {covered}"
            );
        }
        for owner in &nsec3_owners {
            assert!(
                response.authority.iter().any(|rr| {
                    rr.rtype == RecordType::RRSIG
                        && rr.name == *owner
                        && matches!(&rr.rdata, RData::Raw { data, .. }
                            if RrsigData::from_rdata(data)
                                .is_some_and(|signature| signature.type_covered == u16::from(RecordType::NSEC3)))
                }),
                "every NSEC3 proof RRset must retain a covering signature: {owner}"
            );
        }
        assert!(
            response.authority.iter().any(|rr| {
                rr.rtype == RecordType::NSEC3
                    && matches!(&rr.rdata, RData::Raw { data, .. } if data.get(1) == Some(&0))
            }),
            "fixture must use an NSEC3 proof with Opt-Out clear"
        );
        for zone in [&tld_name, &child_name] {
            assert!(
                resolver.cached_zone_keys(zone).await.is_some(),
                "authenticated key cache must retain {zone}"
            );
        }
    }

    #[tokio::test]
    async fn validating_resolver_authenticates_nsec_nodata_before_setting_ad() {
        use crate::dnssec::algorithms::Algorithm;
        use crate::dnssec::denial::DenialProof;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let signer = DnsName::from_str("example.test").unwrap();
        let qname = DnsName::from_str("host.example.test").unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[83; 32]).unwrap();
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        let mut nsec_data = Vec::new();
        for label in DnsName::from_str("z.example.test").unwrap().labels() {
            nsec_data.push(label.len() as u8);
            nsec_data.extend_from_slice(label.as_bytes());
        }
        nsec_data.push(0);
        // A, RRSIG, NSEC. The queried AAAA and CNAME types are absent.
        nsec_data.extend_from_slice(&[0, 6, 0x40, 0, 0, 0, 0, 0x03]);
        let nsec = ResourceRecord {
            name: qname.clone(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data: nsec_data,
            },
        };
        let signature = test_sign_rrset(
            std::slice::from_ref(&nsec),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let mut response = Message {
            header: Header {
                id: 7,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        response.authority = vec![nsec, signature];
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            resolver
                .cache_zone_keys(
                    zone,
                    vec![key.clone()],
                    Instant::now() + Duration::from_secs(60),
                )
                .await;
        }

        let status = resolver
            .validate_response(&qname, RecordType::AAAA, &response)
            .await;
        assert_eq!(status, ValidationStatus::Secure);

        let delegation_name = DnsName::from_str("child.example.test").unwrap();
        let parent_delegation_nsec =
            test_nsec_record("child.example.test", "z.example.test", &[2, 46, 47]);
        let parent_delegation_signature = test_sign_rrset(
            std::slice::from_ref(&parent_delegation_nsec),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let mut parent_delegation_response = response.clone();
        parent_delegation_response.header.rcode = Rcode::NoError;
        parent_delegation_response.authority =
            vec![parent_delegation_nsec, parent_delegation_signature];
        assert_eq!(
            resolver
                .validate_negative_response(
                    &delegation_name,
                    RecordType::AAAA,
                    &parent_delegation_response,
                )
                .await,
            ValidationStatus::Bogus,
            "an authenticated parent-side delegation NSEC cannot prove child-side AAAA NODATA"
        );
        assert_eq!(
            resolver
                .validate_negative_response(
                    &delegation_name,
                    RecordType::DS,
                    &parent_delegation_response,
                )
                .await,
            ValidationStatus::Secure,
            "the same authenticated parent-side NSEC still proves DS absence"
        );

        let mut forged = response.clone();
        if let RData::Raw { data, .. } = &mut forged.authority[1].rdata {
            *data.last_mut().unwrap() ^= 1;
        }
        assert_eq!(
            resolver
                .validate_response(&qname, RecordType::AAAA, &forged)
                .await,
            ValidationStatus::Bogus
        );

        assert_eq!(
            crate::dnssec::denial::prove_nsec_denial(
                &qname,
                RecordType::A,
                false,
                &[forged.authority[0].clone()],
            ),
            DenialProof::Invalid
        );

        let nxdomain_name = DnsName::from_str("missing.branch.example.test").unwrap();
        let make_nsec = |owner: &str, next: &str| {
            let mut data = Vec::new();
            for label in DnsName::from_str(next).unwrap().labels() {
                data.push(label.len() as u8);
                data.extend_from_slice(label.as_bytes());
            }
            data.push(0);
            // The closest-encloser apex has SOA; the non-apex proof owner
            // carries only the RRSIG and NSEC records used by this fixture.
            let first_window = if owner == "example.test" { 0x02 } else { 0x00 };
            data.extend_from_slice(&[0, 6, first_window, 0, 0, 0, 0, 0x03]);
            ResourceRecord {
                name: DnsName::from_str(owner).unwrap(),
                rtype: RecordType::NSEC,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::NSEC),
                    data,
                },
            }
        };
        let nsec_closest = make_nsec("example.test", "a.example.test");
        let nsec_next_closer = make_nsec("a.example.test", "z.branch.example.test");
        let sig_closest = test_sign_rrset(
            std::slice::from_ref(&nsec_closest),
            &DnsName::from_str("example.test").unwrap(),
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let sig_next_closer = test_sign_rrset(
            std::slice::from_ref(&nsec_next_closer),
            &DnsName::from_str("example.test").unwrap(),
            &key,
            &pair,
            unix_time().unwrap(),
        );
        response.header.rcode = Rcode::NxDomain;
        response.authority = vec![nsec_closest, sig_closest, nsec_next_closer, sig_next_closer];
        assert_eq!(
            resolver
                .validate_response(&nxdomain_name, RecordType::A, &response)
                .await,
            ValidationStatus::Secure
        );
    }

    #[tokio::test]
    async fn validating_resolver_authenticates_dname_and_checks_synthesized_cname() {
        use crate::dnssec::algorithms::Algorithm;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let signer = DnsName::from_str("example.test").unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[91; 32]).unwrap();
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            resolver
                .cache_zone_keys(
                    zone,
                    vec![key.clone()],
                    Instant::now() + Duration::from_secs(60),
                )
                .await;
        }

        let qname = DnsName::from_str("host.alias.example.test").unwrap();
        let dname_owner = DnsName::from_str("alias.example.test").unwrap();
        let mapped_target = DnsName::from_str("host.mapped.example.test").unwrap();
        let mut dname_rdata = Vec::new();
        DnsName::from_str("mapped.example.test")
            .unwrap()
            .encode(&mut dname_rdata);
        let dname = ResourceRecord {
            name: dname_owner,
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: 39,
                data: dname_rdata,
            },
        };
        let dname_signature = test_sign_rrset(
            std::slice::from_ref(&dname),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let cname = ResourceRecord {
            name: qname.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(mapped_target.clone()),
        };
        let address = ResourceRecord {
            name: mapped_target.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.91".parse().unwrap()),
        };
        let address_signature = test_sign_rrset(
            std::slice::from_ref(&address),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let response = Message {
            header: Header {
                id: 91,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 5,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![dname, dname_signature, cname, address, address_signature],
            authority: vec![],
            additional: vec![],
            edns: None,
        };

        let mut dname_only = response.clone();
        dname_only.answers.truncate(2);
        assert_eq!(
            resolver
                .validate_response(&qname, RecordType::A, &dname_only)
                .await,
            ValidationStatus::Secure,
            "the DNAME RRset signature validates independently"
        );
        let mut address_only = response.clone();
        address_only.answers = response.answers[3..].to_vec();
        assert_eq!(
            resolver
                .validate_response(&mapped_target, RecordType::A, &address_only)
                .await,
            ValidationStatus::Secure,
            "the terminal target RRset signature validates independently"
        );
        assert_eq!(
            resolver
                .validate_response(&qname, RecordType::A, &response)
                .await,
            ValidationStatus::Secure,
            "the DNAME signature authenticates its unsigned synthesized CNAME"
        );

        let mut mismatched_synthesis = response.clone();
        mismatched_synthesis.answers[2].rdata =
            RData::CNAME(DnsName::from_str("forged.mapped.example.test").unwrap());
        assert_eq!(
            resolver
                .validate_response(&qname, RecordType::A, &mismatched_synthesis)
                .await,
            ValidationStatus::Bogus,
            "an unsigned CNAME that does not match DNAME substitution cannot be Secure"
        );

        let mut unsigned_dname = response.clone();
        unsigned_dname.answers.remove(1);
        assert_ne!(
            resolver
                .validate_response(&qname, RecordType::A, &unsigned_dname)
                .await,
            ValidationStatus::Secure,
            "synthesized CNAME must not bypass authentication of its DNAME"
        );
    }

    #[tokio::test]
    #[ignore = "run with the pinned BIND signed-DNAME interoperability harness"]
    async fn validating_bind_signed_dname_answer_authenticates_synthesized_cname() {
        use crate::protocol::edns::EdnsOpt;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::Question;
        use base64::Engine as _;
        use std::net::SocketAddr;
        use tokio::net::UdpSocket;

        let server: SocketAddr = std::env::var("RDNS_DNAME_DNSSEC_SERVER")
            .expect("harness must provide RDNS_DNAME_DNSSEC_SERVER")
            .parse()
            .expect("harness server must be a socket address");
        let key_file = std::env::var("RDNS_DNAME_DNSSEC_KEYS_FILE")
            .expect("harness must provide RDNS_DNAME_DNSSEC_KEYS_FILE");
        let key_text = std::fs::read_to_string(key_file).expect("read BIND DNSKEY fixture");
        let mut keys = Vec::new();
        for line in key_text.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            let Some(index) = fields.iter().position(|field| *field == "DNSKEY") else {
                continue;
            };
            if fields.len() < index + 5 {
                continue;
            }
            keys.push(DnskeyData {
                flags: fields[index + 1].parse().expect("DNSKEY flags"),
                protocol: fields[index + 2].parse().expect("DNSKEY protocol"),
                algorithm: crate::dnssec::algorithms::Algorithm::from(
                    fields[index + 3].parse::<u8>().expect("DNSKEY algorithm"),
                ),
                public_key: base64::engine::general_purpose::STANDARD
                    .decode(fields[index + 4..].join(""))
                    .expect("DNSKEY public key is base64"),
            });
        }
        let ksk = keys
            .iter()
            .find(|key| key.is_ksk())
            .expect("BIND fixture must include a KSK");
        let mut resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            5,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
        let inner = Arc::get_mut(&mut resolver.inner).expect("resolver is uniquely owned");
        inner.trust_anchors = vec![test_root_anchor(ksk)];
        inner.root_hints = vec![server];

        let qname = DnsName::from_str("host.alias.test.").unwrap();
        let query = Message {
            header: Header {
                id: 0xD4A1,
                qr: false,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: Some(EdnsOpt {
                dnssec_ok: true,
                ..EdnsOpt::default()
            }),
        };
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(server).await.unwrap();
        socket.send(&query.encode()).await.unwrap();
        let mut packet = [0u8; 4096];
        let len = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut packet))
            .await
            .expect("BIND DNAME response timed out")
            .expect("receive BIND DNAME response");
        let response = Message::decode(&packet[..len]).expect("decode BIND DNAME response");
        assert_eq!(response.questions[0].name, qname);
        assert!(
            response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::DNAME)
        );
        assert!(
            response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::CNAME)
        );
        assert!(response.answers.iter().any(|rr| {
            rr.name == DnsName::from_str("host.mapped.test.").unwrap() && rr.rtype == RecordType::A
        }));
        assert!(!response.answers.iter().any(|rr| {
            rr.name == qname
                && rr.rtype == RecordType::RRSIG
                && matches!(&rr.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|signature| signature.type_covered == u16::from(RecordType::CNAME)))
        }));
        assert_eq!(
            resolver
                .validate_response(&qname, RecordType::A, &response)
                .await,
            ValidationStatus::Secure,
            "the independent BIND DNAME signature authenticates its synthesized CNAME"
        );

        let mut forged = response.clone();
        let synthesized = forged
            .answers
            .iter_mut()
            .find(|rr| rr.rtype == RecordType::CNAME && rr.name == qname)
            .expect("BIND response contains synthesized CNAME");
        synthesized.rdata = RData::CNAME(DnsName::from_str("forged.mapped.test.").unwrap());
        assert_eq!(
            resolver
                .validate_response(&qname, RecordType::A, &forged)
                .await,
            ValidationStatus::Bogus,
            "a forged CNAME target cannot inherit the valid BIND DNAME signature"
        );

        let synthesized = resolver
            .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(synthesized.header.rcode, Rcode::NoError, "{synthesized:?}");
        assert!(
            synthesized.header.ad,
            "validated DNS64 answer should set AD"
        );
        assert!(
            synthesized.answers.iter().any(|rr| {
                rr.name == DnsName::from_str("host.mapped.test.").unwrap()
                    && rr.rtype == RecordType::AAAA
                    && rr.rdata == RData::AAAA("64:ff9b::c000:25b".parse().unwrap())
            }),
            "expected DNS64 AAAA synthesized from the signed DNAME target A: {synthesized:?}"
        );
        assert!(
            synthesized.answers.iter().any(|rr| {
                rr.rtype == RecordType::DNAME
                    && rr.name == DnsName::from_str("alias.test.").unwrap()
            }),
            "signed DNAME must remain in the synthesized answer: {synthesized:?}"
        );

        let cached_without_do = resolver
            .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, false)
            .await;
        assert_eq!(
            cached_without_do.header.rcode,
            Rcode::NoError,
            "{cached_without_do:?}"
        );
        assert!(
            !cached_without_do.header.ad,
            "RFC 6147 §5.5 requires AD clear for DO=0"
        );
        assert!(
            cached_without_do.answers.iter().any(|rr| {
                rr.name == DnsName::from_str("host.mapped.test.").unwrap()
                    && rr.rtype == RecordType::AAAA
            }),
            "cached DNS64 answer lost its synthesized AAAA: {cached_without_do:?}"
        );
        assert!(
            cached_without_do.answers.iter().any(|rr| {
                rr.rtype == RecordType::DNAME
                    && rr.name == DnsName::from_str("alias.test.").unwrap()
            }),
            "cached DNS64 answer lost its DNAME chain: {cached_without_do:?}"
        );
        assert!(
            !cached_without_do
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::RRSIG)
        );
    }

    #[tokio::test]
    async fn signed_nsec_and_nsec3_denials_reject_adversarial_proofs() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use std::time::Duration;

        let now = unix_time().unwrap();
        let root = DnsName::root();
        let test = DnsName::from_str("test").unwrap();
        let signer = DnsName::from_str("example.test").unwrap();
        let attacker = DnsName::from_str("attacker.test").unwrap();
        let nxdomain_name = DnsName::from_str("missing.example.test").unwrap();
        let nodata_name = DnsName::from_str("host.example.test").unwrap();
        let (key, pair) = test_dnskey_pair(87, 256);
        let (attacker_key, attacker_pair) = test_dnskey_pair(88, 256);
        let resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        for zone in [root, test, signer.clone(), attacker.clone()] {
            let zone_key = if zone == attacker {
                attacker_key.clone()
            } else {
                key.clone()
            };
            resolver
                .cache_zone_keys(
                    zone,
                    vec![zone_key],
                    Instant::now() + Duration::from_secs(300),
                )
                .await;
        }
        let make_response = |rcode: Rcode, authority: Vec<ResourceRecord>| Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode,
                qd_count: 0,
                an_count: 0,
                ns_count: authority.len() as u16,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![],
            authority,
            additional: vec![],
            edns: None,
        };
        let sign = |rr: &ResourceRecord| {
            test_sign_rrset(std::slice::from_ref(rr), &signer, &key, &pair, now)
        };
        let sign_nsec_set = |records: &[ResourceRecord], expired_index: Option<usize>| {
            let mut signed = Vec::new();
            for (index, record) in records.iter().enumerate() {
                signed.push(record.clone());
                let signature = if expired_index == Some(index) {
                    test_sign_rrset_with_validity(
                        std::slice::from_ref(record),
                        &signer,
                        &key,
                        &pair,
                        record.name.labels().len() as u8,
                        now.saturating_sub(600),
                        now.saturating_sub(1),
                    )
                } else {
                    sign(record)
                };
                signed.push(signature);
            }
            signed
        };
        let valid_nsec = [
            test_nsec_record("example.test", "a.example.test", &[2, 6, 46, 47, 48]),
            test_nsec_record("a.example.test", "0.example.test", &[1, 46, 47]),
        ];
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nxdomain_name,
                    RecordType::A,
                    &make_response(Rcode::NxDomain, sign_nsec_set(&valid_nsec, None)),
                )
                .await,
            ValidationStatus::Secure,
            "the signed NSEC control fixture must validate before break cases"
        );

        let wildcard_qname = DnsName::from_str("www.branch.example.test").unwrap();
        let wildcard_answer = ResourceRecord {
            name: wildcard_qname.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.55".parse().unwrap()),
        };
        let wildcard_signature = test_sign_rrset_with_labels(
            std::slice::from_ref(&wildcard_answer),
            &signer,
            &key,
            &pair,
            now,
            2,
        );
        let wildcard_conflicting_nsec = [
            test_nsec_record("a.example.test", "z.example.test", &[1, 46, 47]),
            test_nsec_record("branch.example.test", "z.example.test", &[1, 46, 47]),
        ];
        let mut wildcard_conflicting_response = make_response(
            Rcode::NoError,
            sign_nsec_set(&wildcard_conflicting_nsec, None),
        );
        wildcard_conflicting_response.answers = vec![wildcard_answer, wildcard_signature];
        assert_eq!(
            resolver
                .validate_response(
                    &wildcard_qname,
                    RecordType::A,
                    &wildcard_conflicting_response,
                )
                .await,
            ValidationStatus::Bogus,
            "an authenticated exact next-closer name contradicts wildcard synthesis"
        );

        let below_delegation = DnsName::from_str("host.child.example.test").unwrap();
        let parent_delegation_nsec =
            test_nsec_record("child.example.test", "z.example.test", &[2, 46, 47]);
        assert_eq!(
            resolver
                .validate_negative_response(
                    &below_delegation,
                    RecordType::A,
                    &make_response(
                        Rcode::NxDomain,
                        sign_nsec_set(std::slice::from_ref(&parent_delegation_nsec), None),
                    ),
                )
                .await,
            ValidationStatus::Bogus,
            "an authenticated parent-side delegation interval cannot prove anything below the cut"
        );

        let binary_label_name = DnsName::from_str("-.example.test").unwrap();
        let binary_label_nsec = [
            test_nsec_record("example.test", r"\005.example.test", &[2, 6, 46, 47]),
            test_nsec_record(r"\005.example.test", "z.example.test", &[1, 46, 47]),
        ];
        assert_eq!(
            resolver
                .validate_negative_response(
                    &binary_label_name,
                    RecordType::A,
                    &make_response(Rcode::NxDomain, sign_nsec_set(&binary_label_nsec, None)),
                )
                .await,
            ValidationStatus::Secure,
            "signed NSEC intervals must use raw DNS label octets for canonical ordering"
        );

        let mut malformed_nsec = valid_nsec.clone();
        if let RData::Raw { data, .. } = &mut malformed_nsec[0].rdata {
            *data = vec![0];
        }
        assert_eq!(
            crate::dnssec::denial::prove_nsec_denial(
                &nxdomain_name,
                RecordType::A,
                true,
                &malformed_nsec,
            ),
            crate::dnssec::denial::DenialProof::Invalid
        );
        let nsec_breaks = [
            (
                "malformed signed NSEC RDATA",
                sign_nsec_set(&malformed_nsec, None),
            ),
            ("out-of-zone signed NSEC owner", {
                let mut records = valid_nsec.clone();
                records[0].name = DnsName::from_str("example.attacker.test").unwrap();
                sign_nsec_set(&records, None)
            }),
            (
                "expired signed NSEC proof",
                sign_nsec_set(&valid_nsec, Some(1)),
            ),
            ("forged signed NSEC proof", {
                let mut records = sign_nsec_set(&valid_nsec, None);
                if let RData::Raw { data, .. } = &mut records[3].rdata {
                    *data.last_mut().unwrap() ^= 1;
                }
                records
            }),
        ];
        for (label, records) in nsec_breaks {
            assert_eq!(
                resolver
                    .validate_negative_response(
                        &nxdomain_name,
                        RecordType::A,
                        &make_response(Rcode::NxDomain, records),
                    )
                    .await,
                ValidationStatus::Bogus,
                "{label} must be Bogus and must never earn AD"
            );
        }
        let contradictory_nsec =
            test_nsec_record("host.example.test", "z.example.test", &[1, 28, 46, 47]);
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(
                        Rcode::NoError,
                        vec![contradictory_nsec.clone(), sign(&contradictory_nsec),]
                    ),
                )
                .await,
            ValidationStatus::Bogus,
            "an exact NSEC bitmap containing the queried type contradicts NODATA"
        );

        let make_nsec3 = |zone: &DnsName, owner_hash: &[u8], next_hash: &[u8], types: &[u16]| {
            let owner = DnsName::from_str(&format!(
                "{}.{}",
                crate::dnssec::denial::base32hex_encode(owner_hash),
                zone
            ))
            .unwrap();
            let mut data = vec![1, 0, 0, 0, 0, next_hash.len() as u8];
            data.extend_from_slice(next_hash);
            let mut bitmap = [0u8; 32];
            let mut max_window = 0usize;
            for typ in types {
                let window = usize::from(*typ / 256);
                let bit = usize::from(*typ % 256);
                bitmap[window * 32 + bit / 8] |= 0x80 >> (bit % 8);
                max_window = max_window.max(window);
            }
            for window in 0..=max_window {
                let bytes = &bitmap[window * 32..(window + 1) * 32];
                let length = bytes
                    .iter()
                    .rposition(|byte| *byte != 0)
                    .map_or(0, |i| i + 1);
                if length > 0 {
                    data.extend_from_slice(&[window as u8, length as u8]);
                    data.extend_from_slice(&bytes[..length]);
                }
            }
            ResourceRecord {
                name: owner,
                rtype: RecordType::NSEC3,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::NSEC3),
                    data,
                },
            }
        };
        let nsec3_hash = crate::dnssec::denial::nsec3_hash(&nodata_name, &[], 0);
        let mut next_hash = nsec3_hash.clone();
        let last_hash_byte = next_hash.len() - 1;
        next_hash[last_hash_byte] = next_hash[last_hash_byte].wrapping_add(1);
        let valid_nsec3 = make_nsec3(&signer, &nsec3_hash, &next_hash, &[1, 46, 50]);
        let sign_nsec3 = |rr: &ResourceRecord| {
            test_sign_rrset(std::slice::from_ref(rr), &signer, &key, &pair, now)
        };
        let valid_nsec3_response = vec![valid_nsec3.clone(), sign_nsec3(&valid_nsec3)];
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(Rcode::NoError, valid_nsec3_response.clone()),
                )
                .await,
            ValidationStatus::Secure,
            "the signed NSEC3 control fixture must validate before break cases"
        );

        let mut unknown_hash_nsec3 = valid_nsec3.clone();
        let mut reserved_flags_nsec3 = valid_nsec3.clone();
        if let RData::Raw { data, .. } = &mut unknown_hash_nsec3.rdata {
            data[0] = 2;
        }
        if let RData::Raw { data, .. } = &mut reserved_flags_nsec3.rdata {
            data[1] = 2;
        }
        let mixed_nsec3_rrset = vec![
            valid_nsec3.clone(),
            unknown_hash_nsec3,
            reserved_flags_nsec3,
        ];
        let mixed_nsec3_signature = test_sign_rrset(&mixed_nsec3_rrset, &signer, &key, &pair, now);
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(
                        Rcode::NoError,
                        [mixed_nsec3_rrset, vec![mixed_nsec3_signature]].concat(),
                    ),
                )
                .await,
            ValidationStatus::Secure,
            "RFC 5155 requires ignoring unknown-hash and reserved-flag NSEC3 RRs while validating a supported proof"
        );
        let mut unrelated_unsupported_nsec3 = valid_nsec3.clone();
        unrelated_unsupported_nsec3.name = DnsName::from_str("notbase32.attacker.test").unwrap();
        if let RData::Raw { data, .. } = &mut unrelated_unsupported_nsec3.rdata {
            data[0] = 2;
        }
        let mut unrelated_reserved_flags_nsec3 = unrelated_unsupported_nsec3.clone();
        unrelated_reserved_flags_nsec3.name =
            DnsName::from_str("also-notbase32.attacker.test").unwrap();
        if let RData::Raw { data, .. } = &mut unrelated_reserved_flags_nsec3.rdata {
            data[0] = 1;
            data[1] = 2;
        }
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(
                        Rcode::NoError,
                        [
                            valid_nsec3_response.clone(),
                            vec![unrelated_unsupported_nsec3, unrelated_reserved_flags_nsec3,],
                        ]
                        .concat(),
                    ),
                )
                .await,
            ValidationStatus::Secure,
            "unsupported NSEC3 RRsets outside the signer zone must be ignored when independent supported proofs validate"
        );

        let mut over_limit_nsec3 = valid_nsec3.clone();
        if let RData::Raw { data, .. } = &mut over_limit_nsec3.rdata {
            data[2..4].copy_from_slice(&151u16.to_be_bytes());
        }
        let over_limit_response = make_response(
            Rcode::NoError,
            vec![over_limit_nsec3.clone(), sign_nsec3(&over_limit_nsec3)],
        );
        let status = resolver
            .validate_negative_response(&nodata_name, RecordType::AAAA, &over_limit_response)
            .await;
        assert_eq!(
            status,
            ValidationStatus::UnsupportedNsec3Iterations,
            "the EDE path requires a cryptographically authenticated over-limit NSEC3 RRset"
        );
        let mut ede_response = over_limit_response;
        add_validation_ede(&mut ede_response, status);
        let decoded_ede = Message::decode(&ede_response.encode()).unwrap();
        assert_eq!(
            decoded_ede
                .edns
                .as_ref()
                .unwrap()
                .options
                .iter()
                .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
                .unwrap()
                .data,
            [0, 27],
            "EDE info-code 27 must survive DNS wire encoding"
        );
        let ede = ede_response
            .edns
            .as_ref()
            .unwrap()
            .options
            .iter()
            .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
            .unwrap();
        assert_eq!(ede.data, [0, 27]);

        let mut bogus_without_ede = make_response(Rcode::NoError, vec![]);
        add_validation_ede(&mut bogus_without_ede, ValidationStatus::Bogus);
        assert!(bogus_without_ede.edns.is_none());
        // DNSSEC-A-1: an unsigned NSEC3 in a signed zone is Bogus, not a
        // proof that may be served without AD. The fake upstream answers the
        // DS lookup for the NSEC3 owner with no records, which proves no
        // insecure delegation.
        let (empty_upstream, empty_upstream_task) = spawn_empty_upstream().await;
        let forwarding = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![empty_upstream],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            forwarding
                .cache_zone_keys(
                    zone,
                    vec![key.clone()],
                    Instant::now() + Duration::from_secs(300),
                )
                .await;
        }
        let unsigned_status = forwarding
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(Rcode::NoError, vec![over_limit_nsec3]),
            )
            .await;
        empty_upstream_task.abort();
        assert_eq!(unsigned_status, ValidationStatus::Bogus);
        let mut unsigned_without_ede = make_response(Rcode::NoError, vec![]);
        add_validation_ede(&mut unsigned_without_ede, unsigned_status);
        assert!(unsigned_without_ede.edns.is_none());

        let mut malformed_nsec3 = valid_nsec3.clone();
        if let RData::Raw { data, .. } = &mut malformed_nsec3.rdata {
            *data = vec![1];
        }
        let malformed_nsec3_signature = test_sign_rrset(
            std::slice::from_ref(&malformed_nsec3),
            &signer,
            &key,
            &pair,
            now,
        );
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(
                        Rcode::NoError,
                        vec![malformed_nsec3, malformed_nsec3_signature]
                    ),
                )
                .await,
            ValidationStatus::Bogus,
            "malformed signed NSEC3 RDATA must be Bogus"
        );

        let wrong_zone_nsec3 = make_nsec3(&attacker, &nsec3_hash, &next_hash, &[1, 46, 50]);
        let wrong_zone_signature = test_sign_rrset(
            std::slice::from_ref(&wrong_zone_nsec3),
            &attacker,
            &attacker_key,
            &attacker_pair,
            now,
        );
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(Rcode::NoError, vec![wrong_zone_nsec3, wrong_zone_signature]),
                )
                .await,
            ValidationStatus::Bogus,
            "an NSEC3 proof from an unrelated zone must be Bogus"
        );

        let expired_nsec3_signature = test_sign_rrset_with_validity(
            std::slice::from_ref(&valid_nsec3),
            &signer,
            &key,
            &pair,
            valid_nsec3.name.labels().len() as u8,
            now.saturating_sub(600),
            now.saturating_sub(1),
        );
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(
                        Rcode::NoError,
                        vec![valid_nsec3.clone(), expired_nsec3_signature]
                    ),
                )
                .await,
            ValidationStatus::Bogus,
            "an expired but correctly signed NSEC3 proof must be Bogus"
        );

        let contradictory_nsec3 = make_nsec3(&signer, &nsec3_hash, &next_hash, &[1, 28, 46, 50]);
        let contradictory_nsec3_signature = sign_nsec3(&contradictory_nsec3);
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(
                        Rcode::NoError,
                        vec![contradictory_nsec3, contradictory_nsec3_signature]
                    ),
                )
                .await,
            ValidationStatus::Bogus,
            "an exact NSEC3 bitmap containing the queried type contradicts NODATA"
        );

        let mut forged_nsec3_signature = sign_nsec3(&valid_nsec3);
        if let RData::Raw { data, .. } = &mut forged_nsec3_signature.rdata {
            *data.last_mut().unwrap() ^= 1;
        }
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nodata_name,
                    RecordType::AAAA,
                    &make_response(Rcode::NoError, vec![valid_nsec3, forged_nsec3_signature]),
                )
                .await,
            ValidationStatus::Bogus,
            "a forged NSEC3 signature must be Bogus"
        );
    }

    #[test]
    fn authenticated_ds_absence_requires_parent_signed_delegation_proof() {
        use crate::dnssec::algorithms::Algorithm;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let parent = DnsName::from_str("example.test").unwrap();
        let child = DnsName::from_str("child.example.test").unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[91; 32]).unwrap();
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        let mut nsec_data = Vec::new();
        for label in DnsName::from_str("z.example.test").unwrap().labels() {
            nsec_data.push(label.len() as u8);
            nsec_data.extend_from_slice(label.as_bytes());
        }
        nsec_data.push(0);
        // The parent-side delegation has NS, RRSIG, NSEC and no SOA or DS.
        nsec_data.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x03]);
        let nsec = ResourceRecord {
            name: child.clone(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data: nsec_data,
            },
        };
        let signature = test_sign_rrset(
            std::slice::from_ref(&nsec),
            &parent,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let response = Message {
            header: Header {
                id: 3,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 2,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![nsec, signature],
            additional: vec![],
            edns: None,
        };
        assert_eq!(
            Resolver::authenticate_ds_absence(
                &parent,
                std::slice::from_ref(&key),
                &child,
                &response,
                unix_time().unwrap(),
            ),
            Err(ChainValidationError::InsecureDelegation)
        );

        let mut nsec3_data = vec![1, 0];
        nsec3_data.extend_from_slice(&151u16.to_be_bytes());
        nsec3_data.extend_from_slice(&[0, 20]);
        nsec3_data.extend_from_slice(&[0x5a; 20]);
        // Bitmap contains NS, RRSIG, and NSEC3 but omits DS.
        nsec3_data.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x03]);
        let nsec3 = ResourceRecord {
            name: DnsName::from_str(&format!(
                "{}.{}",
                crate::dnssec::denial::base32hex_encode(&[0x5a; 20]),
                parent
            ))
            .unwrap(),
            rtype: RecordType::NSEC3,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC3),
                data: nsec3_data,
            },
        };
        let nsec3_signature = test_sign_rrset(
            std::slice::from_ref(&nsec3),
            &parent,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let high_iteration_response = Message {
            header: Header {
                id: 4,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 2,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![nsec3.clone(), nsec3_signature],
            additional: vec![],
            edns: None,
        };
        assert_eq!(
            Resolver::authenticate_ds_absence(
                &parent,
                std::slice::from_ref(&key),
                &child,
                &high_iteration_response,
                unix_time().unwrap(),
            ),
            Err(ChainValidationError::UnsupportedNsec3Iterations)
        );

        let mut unknown_hash_nsec3 = nsec3.clone();
        if let RData::Raw { data, .. } = &mut unknown_hash_nsec3.rdata {
            data[0] = 2;
        }
        let mixed_nsec3_rrset = vec![nsec3.clone(), unknown_hash_nsec3];
        let mixed_nsec3_signature = test_sign_rrset(
            &mixed_nsec3_rrset,
            &parent,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let mixed_nsec3_response = Message {
            header: Header {
                id: 5,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 3,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![],
            authority: [mixed_nsec3_rrset, vec![mixed_nsec3_signature]].concat(),
            additional: vec![],
            edns: None,
        };
        assert_eq!(
            Resolver::authenticate_ds_absence(
                &parent,
                std::slice::from_ref(&key),
                &child,
                &mixed_nsec3_response,
                unix_time().unwrap(),
            ),
            Err(ChainValidationError::UnsupportedNsec3Iterations),
            "the DS-absence path must authenticate the full mixed NSEC3 RRset before ignoring unknown algorithms"
        );

        let mut forged = response;
        if let RData::Raw { data, .. } = &mut forged.authority[1].rdata {
            *data.last_mut().unwrap() ^= 1;
        }
        assert_eq!(
            Resolver::authenticate_ds_absence(
                &parent,
                &[key],
                &child,
                &forged,
                unix_time().unwrap(),
            ),
            Err(ChainValidationError::SignatureInvalid)
        );
    }

    #[tokio::test]
    async fn recursive_dnssec_chain_uses_do_caches_keys_and_honors_cd() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use crate::protocol::rdata::SoaData;
        use crate::protocol::record::Question;
        use std::collections::HashMap;
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        let now = unix_time().unwrap();
        let root = DnsName::root();
        let test = DnsName::from_str("test").unwrap();
        let example = DnsName::from_str("example.test").unwrap();
        let www = DnsName::from_str("www.example.test").unwrap();
        let wildcard_qname = DnsName::from_str("www.branch.example.test").unwrap();
        let bad = DnsName::from_str("bad.example.test").unwrap();
        let insecure_www = DnsName::from_str("www.child.example.test").unwrap();
        let optout_www = DnsName::from_str("www.optout.example.test").unwrap();
        let child = DnsName::from_str("child.example.test").unwrap();
        let optout_child = DnsName::from_str("optout.example.test").unwrap();
        let high_iteration_name = DnsName::from_str("unsupported-iterations.example.test").unwrap();
        let (root_ksk, root_ksk_pair) = test_dnskey_pair(51, 257);
        let (root_zsk, root_zsk_pair) = test_dnskey_pair(52, 256);
        let (test_ksk, test_ksk_pair) = test_dnskey_pair(53, 257);
        let (test_zsk, test_zsk_pair) = test_dnskey_pair(54, 256);
        let (example_ksk, example_ksk_pair) = test_dnskey_pair(55, 257);
        let (example_zsk, example_zsk_pair) = test_dnskey_pair(56, 256);

        let mut fixtures = HashMap::new();
        let mut authority_fixtures = HashMap::new();
        let mut nxdomain_fixtures = HashSet::new();
        let root_keys = vec![
            test_dnskey_record(&root, &root_ksk),
            test_dnskey_record(&root, &root_zsk),
        ];
        let mut root_answer = root_keys.clone();
        root_answer.push(test_sign_rrset(
            &root_keys,
            &root,
            &root_ksk,
            &root_ksk_pair,
            now,
        ));
        fixtures.insert((root.clone(), RecordType::DNSKEY), root_answer);

        let test_ds = test_ds_record(&test, &test_ksk);
        fixtures.insert(
            (test.clone(), RecordType::DS),
            vec![
                test_ds.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&test_ds),
                    &root,
                    &root_zsk,
                    &root_zsk_pair,
                    now,
                ),
            ],
        );
        let test_keys = vec![
            test_dnskey_record(&test, &test_ksk),
            test_dnskey_record(&test, &test_zsk),
        ];
        let mut test_key_answer = test_keys.clone();
        test_key_answer.push(test_sign_rrset(
            &test_keys,
            &test,
            &test_ksk,
            &test_ksk_pair,
            now,
        ));
        fixtures.insert((test.clone(), RecordType::DNSKEY), test_key_answer);

        let example_ds = test_ds_record(&example, &example_ksk);
        fixtures.insert(
            (example.clone(), RecordType::DS),
            vec![
                example_ds.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&example_ds),
                    &test,
                    &test_zsk,
                    &test_zsk_pair,
                    now,
                ),
            ],
        );
        let example_keys = vec![
            test_dnskey_record(&example, &example_ksk),
            test_dnskey_record(&example, &example_zsk),
        ];
        let mut example_key_answer = example_keys.clone();
        example_key_answer.push(test_sign_rrset(
            &example_keys,
            &example,
            &example_ksk,
            &example_ksk_pair,
            now,
        ));
        fixtures.insert((example.clone(), RecordType::DNSKEY), example_key_answer);

        let answer = ResourceRecord {
            name: www.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.99".parse().unwrap()),
        };
        let mut answer_set = vec![answer.clone()];
        answer_set.push(test_sign_rrset(
            &answer_set,
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        ));
        fixtures.insert((www, RecordType::A), answer_set);

        // The answer owner is expanded, but its authenticated RRSIG labels
        // identify *.example.test as the original wildcard owner.
        let wildcard_answer = ResourceRecord {
            name: wildcard_qname.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.110".parse().unwrap()),
        };
        let wildcard_set = vec![wildcard_answer];
        let wildcard_sig = test_sign_rrset_with_labels(
            &wildcard_set,
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
            2,
        );
        let mut wildcard_response = wildcard_set;
        wildcard_response.push(wildcard_sig);
        fixtures.insert((wildcard_qname.clone(), RecordType::A), wildcard_response);
        let mut next_closer_nsec_data = Vec::new();
        for label in DnsName::from_str("z.example.test").unwrap().labels() {
            next_closer_nsec_data.push(label.len() as u8);
            next_closer_nsec_data.extend_from_slice(label.as_bytes());
        }
        next_closer_nsec_data.push(0);
        next_closer_nsec_data.extend_from_slice(&[0, 1, 0x40]);
        let next_closer_nsec = ResourceRecord {
            name: DnsName::from_str("a.example.test").unwrap(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data: next_closer_nsec_data,
            },
        };
        let next_closer_nsec_sig = test_sign_rrset(
            std::slice::from_ref(&next_closer_nsec),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        );
        authority_fixtures.insert(
            (wildcard_qname.clone(), RecordType::A),
            vec![next_closer_nsec.clone(), next_closer_nsec_sig.clone()],
        );
        let mut wildcard_nsec_data = Vec::new();
        for label in DnsName::from_str("a.example.test").unwrap().labels() {
            wildcard_nsec_data.push(label.len() as u8);
            wildcard_nsec_data.extend_from_slice(label.as_bytes());
        }
        wildcard_nsec_data.push(0);
        wildcard_nsec_data.extend_from_slice(&[0, 1, 0x40]);
        let wildcard_nsec = ResourceRecord {
            name: DnsName::from_str("*.example.test").unwrap(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data: wildcard_nsec_data,
            },
        };
        let wildcard_nsec_sig = test_sign_rrset(
            std::slice::from_ref(&wildcard_nsec),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        );
        authority_fixtures.insert(
            (
                DnsName::from_str("www.branch.example.test").unwrap(),
                RecordType::AAAA,
            ),
            vec![
                wildcard_nsec.clone(),
                wildcard_nsec_sig,
                next_closer_nsec.clone(),
                next_closer_nsec_sig,
            ],
        );
        let alias_name = DnsName::from_str("alias.example.test").unwrap();
        let missing_target = DnsName::from_str("missing.example.test").unwrap();
        let cname = ResourceRecord {
            name: alias_name.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(missing_target.clone()),
        };
        fixtures.insert(
            (alias_name.clone(), RecordType::A),
            vec![
                cname.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&cname),
                    &example,
                    &example_zsk,
                    &example_zsk_pair,
                    now,
                ),
            ],
        );
        let cname_denial = vec![
            test_nsec_record("example.test", "a.example.test", &[2, 6, 46, 47, 48]),
            test_nsec_record("a.example.test", "0.example.test", &[1, 46, 47]),
        ];
        let mut cname_denial_records = Vec::new();
        for record in cname_denial {
            cname_denial_records.push(record.clone());
            cname_denial_records.push(test_sign_rrset(
                std::slice::from_ref(&record),
                &example,
                &example_zsk,
                &example_zsk_pair,
                now,
            ));
        }
        authority_fixtures.insert(
            (missing_target, RecordType::A),
            cname_denial_records.clone(),
        );
        nxdomain_fixtures.insert(DnsName::from_str("missing.example.test").unwrap());
        let broken_alias = DnsName::from_str("broken-alias.example.test").unwrap();
        let broken_target = DnsName::from_str("broken.example.test").unwrap();
        let broken_cname = ResourceRecord {
            name: broken_alias.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(broken_target.clone()),
        };
        fixtures.insert(
            (broken_alias.clone(), RecordType::A),
            vec![
                broken_cname.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&broken_cname),
                    &example,
                    &example_zsk,
                    &example_zsk_pair,
                    now,
                ),
            ],
        );
        let mut broken_denial = cname_denial_records.clone();
        if let Some(ResourceRecord {
            rdata: RData::Raw { data, .. },
            ..
        }) = broken_denial
            .iter_mut()
            .find(|rr| rr.rtype == RecordType::RRSIG)
        {
            *data.last_mut().unwrap() ^= 1;
        }
        authority_fixtures.insert((broken_target.clone(), RecordType::A), broken_denial);
        nxdomain_fixtures.insert(broken_target);
        let cross_zone_alias = DnsName::from_str("cross-alias.example.test").unwrap();
        let second_alias = DnsName::from_str("second-alias.test").unwrap();
        let absent_target = DnsName::from_str("absent.test").unwrap();
        let first_cname = ResourceRecord {
            name: cross_zone_alias.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(second_alias.clone()),
        };
        fixtures.insert(
            (cross_zone_alias.clone(), RecordType::A),
            vec![
                first_cname.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&first_cname),
                    &example,
                    &example_zsk,
                    &example_zsk_pair,
                    now,
                ),
            ],
        );
        let second_cname = ResourceRecord {
            name: second_alias.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(absent_target.clone()),
        };
        fixtures.insert(
            (second_alias, RecordType::A),
            vec![
                second_cname.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&second_cname),
                    &test,
                    &test_zsk,
                    &test_zsk_pair,
                    now,
                ),
            ],
        );
        let test_denial = vec![
            test_nsec_record("test", "a.test", &[2, 6, 46, 47, 48]),
            test_nsec_record("a.test", "0.test", &[1, 46, 47]),
        ];
        let mut test_denial_records = Vec::new();
        for record in test_denial {
            test_denial_records.push(record.clone());
            test_denial_records.push(test_sign_rrset(
                std::slice::from_ref(&record),
                &test,
                &test_zsk,
                &test_zsk_pair,
                now,
            ));
        }
        authority_fixtures.insert((absent_target.clone(), RecordType::A), test_denial_records);
        nxdomain_fixtures.insert(absent_target);
        let nodata_alias = DnsName::from_str("nodata-alias.example.test").unwrap();
        let ipv4_only = DnsName::from_str("ipv4-only.test").unwrap();
        let nodata_cname = ResourceRecord {
            name: nodata_alias.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(ipv4_only.clone()),
        };
        fixtures.insert(
            (nodata_alias.clone(), RecordType::AAAA),
            vec![
                nodata_cname.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&nodata_cname),
                    &example,
                    &example_zsk,
                    &example_zsk_pair,
                    now,
                ),
            ],
        );
        let nodata_nsec = test_nsec_record("ipv4-only.test", "z.test", &[1, 46, 47]);
        authority_fixtures.insert(
            (ipv4_only, RecordType::AAAA),
            vec![
                nodata_nsec.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&nodata_nsec),
                    &test,
                    &test_zsk,
                    &test_zsk_pair,
                    now,
                ),
            ],
        );
        authority_fixtures.insert(
            (DnsName::from_str("ipv4-only.test").unwrap(), RecordType::DS),
            vec![
                nodata_nsec.clone(),
                test_sign_rrset(
                    std::slice::from_ref(&nodata_nsec),
                    &test,
                    &test_zsk,
                    &test_zsk_pair,
                    now,
                ),
            ],
        );

        let make_unsigned_answer = |owner: DnsName, address: [u8; 4]| {
            vec![ResourceRecord {
                name: owner,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(address.into()),
            }]
        };
        fixtures.insert(
            (insecure_www.clone(), RecordType::A),
            make_unsigned_answer(insecure_www, [192, 0, 2, 101]),
        );
        fixtures.insert(
            (optout_www.clone(), RecordType::A),
            make_unsigned_answer(optout_www, [192, 0, 2, 102]),
        );

        // A parent-signed NSEC proves the first unsigned delegation has no DS.
        let mut child_nsec_data = Vec::new();
        for label in DnsName::from_str("z.example.test").unwrap().labels() {
            child_nsec_data.push(label.len() as u8);
            child_nsec_data.extend_from_slice(label.as_bytes());
        }
        child_nsec_data.push(0);
        child_nsec_data.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x03]);
        let child_nsec = ResourceRecord {
            name: child.clone(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data: child_nsec_data,
            },
        };
        let child_nsec_sig = test_sign_rrset(
            std::slice::from_ref(&child_nsec),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        );
        authority_fixtures.insert(
            (child.clone(), RecordType::DS),
            vec![child_nsec, child_nsec_sig],
        );

        // A parent-signed NSEC3 Opt-Out interval covers the second delegation.
        // The closest encloser is present exactly; the next-closer hash is
        // bracketed by an Opt-Out NSEC3 interval.
        let apex_hash = crate::dnssec::denial::nsec3_hash(&example, &[], 0);
        let optout_hash = crate::dnssec::denial::nsec3_hash(&optout_child, &[], 0);
        let adjust_hash = |hash: &[u8], decrement: bool| {
            let mut adjusted = hash.to_vec();
            for byte in adjusted.iter_mut().rev() {
                if decrement {
                    if *byte > 0 {
                        *byte -= 1;
                        break;
                    }
                    *byte = u8::MAX;
                } else {
                    if *byte < u8::MAX {
                        *byte += 1;
                        break;
                    }
                    *byte = 0;
                }
            }
            adjusted
        };
        let bitmap = |types: &[u16]| {
            let mut bitmap = [0u8; 32];
            let mut max_window = 0usize;
            for typ in types {
                let window = usize::from(*typ / 256);
                let bit = usize::from(*typ % 256);
                bitmap[window * 32 + bit / 8] |= 0x80 >> (bit % 8);
                max_window = max_window.max(window);
            }
            let mut encoded = Vec::new();
            for window in 0..=max_window {
                let bytes = &bitmap[window * 32..(window + 1) * 32];
                let len = bytes
                    .iter()
                    .rposition(|byte| *byte != 0)
                    .map_or(0, |i| i + 1);
                if len > 0 {
                    encoded.extend_from_slice(&[window as u8, len as u8]);
                    encoded.extend_from_slice(&bytes[..len]);
                }
            }
            encoded
        };
        let make_nsec3 =
            |owner_hash: &[u8], next_hash: &[u8], flags: u8, types: &[u16], iterations: u16| {
                let owner = DnsName::from_str(&format!(
                    "{}.{}",
                    crate::dnssec::denial::base32hex_encode(owner_hash),
                    example
                ))
                .unwrap();
                let mut data = vec![1, flags];
                data.extend_from_slice(&iterations.to_be_bytes());
                data.extend_from_slice(&[0, 20]);
                data.extend_from_slice(next_hash);
                data.extend_from_slice(&bitmap(types));
                ResourceRecord {
                    name: owner,
                    rtype: RecordType::NSEC3,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::NSEC3),
                        data,
                    },
                }
            };
        let apex_nsec3 = make_nsec3(
            &apex_hash,
            &adjust_hash(&apex_hash, false),
            0,
            &[2, 6, 46, 50],
            0,
        );
        let optout_nsec3 = make_nsec3(
            &adjust_hash(&optout_hash, true),
            &adjust_hash(&optout_hash, false),
            1,
            &[50],
            0,
        );
        let apex_nsec3_sig = test_sign_rrset(
            std::slice::from_ref(&apex_nsec3),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        );
        let high_iterations = 151;
        let high_apex_hash = crate::dnssec::denial::nsec3_hash(&example, &[], high_iterations);
        let high_qname_hash =
            crate::dnssec::denial::nsec3_hash(&high_iteration_name, &[], high_iterations);
        let high_wildcard_name = DnsName::from_str("*.example.test").unwrap();
        let high_wildcard_hash =
            crate::dnssec::denial::nsec3_hash(&high_wildcard_name, &[], high_iterations);
        let high_iteration_nsec3 = vec![
            make_nsec3(
                &high_apex_hash,
                &adjust_hash(&high_apex_hash, false),
                0,
                &[2, 6, 46, 50],
                high_iterations,
            ),
            make_nsec3(
                &adjust_hash(&high_qname_hash, true),
                &adjust_hash(&high_qname_hash, false),
                0,
                &[50],
                high_iterations,
            ),
            make_nsec3(
                &adjust_hash(&high_wildcard_hash, true),
                &adjust_hash(&high_wildcard_hash, false),
                0,
                &[50],
                high_iterations,
            ),
        ];
        let mut high_iteration_authority = Vec::new();
        for proof in &high_iteration_nsec3 {
            high_iteration_authority.push(proof.clone());
            high_iteration_authority.push(test_sign_rrset(
                std::slice::from_ref(proof),
                &example,
                &example_zsk,
                &example_zsk_pair,
                now,
            ));
        }
        let negative_soa = ResourceRecord {
            name: example.clone(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::SOA(SoaData {
                mname: DnsName::from_str("ns.example.test").unwrap(),
                rname: DnsName::from_str("hostmaster.example.test").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 60,
            }),
        };
        high_iteration_authority.push(negative_soa.clone());
        high_iteration_authority.push(test_sign_rrset(
            std::slice::from_ref(&negative_soa),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        ));
        authority_fixtures.insert(
            (high_iteration_name.clone(), RecordType::A),
            high_iteration_authority,
        );
        nxdomain_fixtures.insert(high_iteration_name.clone());
        // A Secure NSEC3 NXDOMAIN (no extra iterations): the apex NSEC3
        // matches the closest encloser, two more cover the next closer name
        // and the wildcard.
        let nsec3_nx_name = DnsName::from_str("nsec3-nx.example.test").unwrap();
        let nx_qname_hash = crate::dnssec::denial::nsec3_hash(&nsec3_nx_name, &[], 0);
        let nx_wildcard_hash = crate::dnssec::denial::nsec3_hash(&high_wildcard_name, &[], 0);
        let mut nsec3_nx_authority = Vec::new();
        for proof in [
            make_nsec3(
                &apex_hash,
                &adjust_hash(&apex_hash, false),
                0,
                &[2, 6, 46, 50],
                0,
            ),
            make_nsec3(
                &adjust_hash(&nx_qname_hash, true),
                &adjust_hash(&nx_qname_hash, false),
                0,
                &[50],
                0,
            ),
            make_nsec3(
                &adjust_hash(&nx_wildcard_hash, true),
                &adjust_hash(&nx_wildcard_hash, false),
                0,
                &[50],
                0,
            ),
        ] {
            nsec3_nx_authority.push(proof.clone());
            nsec3_nx_authority.push(test_sign_rrset(
                std::slice::from_ref(&proof),
                &example,
                &example_zsk,
                &example_zsk_pair,
                now,
            ));
        }
        nsec3_nx_authority.push(negative_soa.clone());
        nsec3_nx_authority.push(test_sign_rrset(
            std::slice::from_ref(&negative_soa),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        ));
        authority_fixtures.insert((nsec3_nx_name.clone(), RecordType::A), nsec3_nx_authority);
        nxdomain_fixtures.insert(nsec3_nx_name.clone());
        let optout_nsec3_sig = test_sign_rrset(
            std::slice::from_ref(&optout_nsec3),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        );
        authority_fixtures.insert(
            (optout_child, RecordType::DS),
            vec![apex_nsec3, apex_nsec3_sig, optout_nsec3, optout_nsec3_sig],
        );

        let bad_answer = ResourceRecord {
            name: bad.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.100".parse().unwrap()),
        };
        let mut bad_set = vec![bad_answer];
        let mut bad_signature =
            test_sign_rrset(&bad_set, &example, &example_zsk, &example_zsk_pair, now);
        if let RData::Raw { data, .. } = &mut bad_signature.rdata {
            *data.last_mut().unwrap() ^= 1;
        }
        bad_set.push(bad_signature);
        fixtures.insert((bad, RecordType::A), bad_set);

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let query_count = Arc::new(AtomicUsize::new(0));
        let query_count_task = query_count.clone();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                query_count_task.fetch_add(1, Ordering::Relaxed);
                let query = Message::decode(&packet[..len]).unwrap();
                assert!(query.edns.as_ref().unwrap().dnssec_ok);
                let question = query.questions.first().unwrap();
                let mut response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: if nxdomain_fixtures.contains(&question.name) {
                            Rcode::NxDomain
                        } else {
                            Rcode::NoError
                        },
                        qd_count: 1,
                        an_count: 0,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: vec![Question {
                        name: question.name.clone(),
                        qtype: question.qtype,
                        qclass: question.qclass,
                    }],
                    answers: fixtures
                        .get(&(question.name.clone(), question.qtype))
                        .cloned()
                        .unwrap_or_default(),
                    authority: authority_fixtures
                        .get(&(question.name.clone(), question.qtype))
                        .cloned()
                        .unwrap_or_default(),
                    additional: vec![],
                    edns: None,
                };
                response.header.an_count = response.answers.len() as u16;
                response.header.ns_count = response.authority.len() as u16;
                udp.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![server];
        inner.trust_anchors = vec![test_root_anchor(&root_ksk)];

        let response = resolver
            .resolve(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.header.ad);
        assert_eq!(query_count.load(Ordering::Relaxed), 6);

        let wildcard = resolver
            .resolve(
                &DnsName::from_str("www.branch.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(wildcard.header.rcode, Rcode::NoError);
        assert!(wildcard.header.ad);
        assert_eq!(wildcard.answers.len(), 1);
        assert_eq!(wildcard.answers[0].rtype, RecordType::A);
        assert_eq!(query_count.load(Ordering::Relaxed), 7);

        let wildcard_nodata = resolver
            .resolve(
                &DnsName::from_str("www.branch.example.test").unwrap(),
                RecordType::AAAA,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(wildcard_nodata.header.rcode, Rcode::NoError);
        assert!(wildcard_nodata.header.ad);
        assert!(wildcard_nodata.answers.is_empty());
        assert_eq!(query_count.load(Ordering::Relaxed), 8);

        let cname_nxdomain = resolver
            .resolve(
                &DnsName::from_str("alias.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(cname_nxdomain.header.rcode, Rcode::NxDomain);
        assert!(cname_nxdomain.header.ad);
        assert_eq!(cname_nxdomain.answers.len(), 1);
        assert_eq!(cname_nxdomain.answers[0].rtype, RecordType::CNAME);
        assert!(cname_nxdomain.authority.is_empty());
        assert_eq!(query_count.load(Ordering::Relaxed), 10);

        let broken_cname_proof = resolver
            .resolve(
                &DnsName::from_str("broken-alias.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(broken_cname_proof.header.rcode, Rcode::ServFail);
        assert!(!broken_cname_proof.header.ad);
        assert!(broken_cname_proof.answers.is_empty());
        assert_eq!(query_count.load(Ordering::Relaxed), 12);

        let cross_zone_nxdomain = resolver
            .resolve(
                &DnsName::from_str("cross-alias.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(cross_zone_nxdomain.header.rcode, Rcode::NxDomain);
        assert!(cross_zone_nxdomain.header.ad);
        assert_eq!(cross_zone_nxdomain.answers.len(), 2);
        assert!(
            cross_zone_nxdomain
                .answers
                .iter()
                .all(|record| record.rtype == RecordType::CNAME)
        );
        assert!(cross_zone_nxdomain.authority.is_empty());
        assert_eq!(query_count.load(Ordering::Relaxed), 15);

        let cname_nodata = resolver
            .resolve(
                &DnsName::from_str("nodata-alias.example.test").unwrap(),
                RecordType::AAAA,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(cname_nodata.header.rcode, Rcode::NoError);
        assert!(cname_nodata.header.ad);
        assert_eq!(cname_nodata.answers.len(), 1);
        assert_eq!(cname_nodata.answers[0].rtype, RecordType::CNAME);
        assert!(cname_nodata.authority.is_empty());
        assert_eq!(query_count.load(Ordering::Relaxed), 17);

        let insecure = resolver
            .resolve(
                &DnsName::from_str("www.child.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(insecure.header.rcode, Rcode::NoError);
        assert!(!insecure.header.ad);
        assert_eq!(insecure.answers.len(), 1);
        assert_eq!(query_count.load(Ordering::Relaxed), 19);

        let optout = resolver
            .resolve(
                &DnsName::from_str("www.optout.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(optout.header.rcode, Rcode::NoError);
        assert!(!optout.header.ad);
        assert_eq!(optout.answers.len(), 1);
        assert_eq!(query_count.load(Ordering::Relaxed), 21);

        let cached = resolver
            .resolve(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert!(cached.header.ad);
        assert_eq!(query_count.load(Ordering::Relaxed), 21);

        let bogus = resolver
            .resolve(
                &DnsName::from_str("bad.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(bogus.header.rcode, Rcode::ServFail);
        assert!(bogus.answers.is_empty());
        assert!(!bogus.header.ad);

        let checking_disabled = resolver
            .resolve(
                &DnsName::from_str("bad.example.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                true,
            )
            .await;
        assert_eq!(checking_disabled.header.rcode, Rcode::NoError);
        assert!(!checking_disabled.header.ad);
        assert_eq!(checking_disabled.answers.len(), 1);
        assert_eq!(checking_disabled.answers[0].rtype, RecordType::A);

        let high_iteration = resolver
            .resolve_with_dnssec_ok(
                &high_iteration_name,
                RecordType::A,
                RecordClass::IN,
                false,
                true,
            )
            .await;
        assert_eq!(high_iteration.header.rcode, Rcode::NxDomain);
        assert!(
            !high_iteration.header.ad,
            "unsupported NSEC3 iterations must not authenticate NXDOMAIN"
        );
        let decoded = Message::decode(&high_iteration.encode())
            .expect("RFC 9276 EDE response must survive DNS wire encoding");
        assert!(
            decoded
                .authority
                .iter()
                .any(|record| record.rtype == RecordType::NSEC3)
        );
        assert!(
            decoded
                .authority
                .iter()
                .any(|record| record.rtype == RecordType::RRSIG)
        );
        let ede = decoded
            .edns
            .as_ref()
            .expect("DO client must receive an OPT response")
            .options
            .iter()
            .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
            .expect("authenticated high-iteration denial must carry EDE");
        assert_eq!(ede.data.get(..2), Some(&[0, 27][..]));

        // DNSSEC-A-9: a cache hit on a Secure wildcard answer, a Secure
        // NSEC3 NXDOMAIN and an over-iterated NSEC3 NXDOMAIN keeps the
        // validation state and the proof, and is not fetched again.
        let secure_nsec3 = resolver
            .resolve_with_dnssec_ok(&nsec3_nx_name, RecordType::A, RecordClass::IN, false, true)
            .await;
        assert_eq!(secure_nsec3.header.rcode, Rcode::NxDomain);
        assert!(secure_nsec3.header.ad, "a complete NSEC3 proof is Secure");
        let before_hits = query_count.load(Ordering::Relaxed);
        for round in 0..2 {
            let wildcard_hit = resolver
                .resolve_with_dnssec_ok(
                    &wildcard_qname,
                    RecordType::A,
                    RecordClass::IN,
                    false,
                    true,
                )
                .await;
            assert_eq!(wildcard_hit.header.rcode, Rcode::NoError, "round {round}");
            assert!(
                wildcard_hit.header.ad,
                "round {round}: wildcard hit keeps AD"
            );
            assert!(
                wildcard_hit
                    .answers
                    .iter()
                    .any(|record| record.rtype == RecordType::A)
            );
            assert!(
                wildcard_hit
                    .authority
                    .iter()
                    .any(|record| record.rtype == RecordType::NSEC
                        && record.name == DnsName::from_str("a.example.test").unwrap()),
                "round {round}: the next closer NSEC travels with the wildcard answer"
            );

            let nsec3_hit = resolver
                .resolve_with_dnssec_ok(&nsec3_nx_name, RecordType::A, RecordClass::IN, false, true)
                .await;
            assert_eq!(nsec3_hit.header.rcode, Rcode::NxDomain, "round {round}");
            assert!(
                nsec3_hit.header.ad,
                "round {round}: NSEC3 NXDOMAIN hit keeps AD"
            );
            assert_eq!(
                nsec3_hit
                    .authority
                    .iter()
                    .filter(|record| record.rtype == RecordType::NSEC3)
                    .count(),
                3,
                "round {round}: the NSEC3 proof travels with the NXDOMAIN"
            );

            let high_hit = resolver
                .resolve_with_dnssec_ok(
                    &high_iteration_name,
                    RecordType::A,
                    RecordClass::IN,
                    false,
                    true,
                )
                .await;
            assert_eq!(high_hit.header.rcode, Rcode::NxDomain, "round {round}");
            assert!(!high_hit.header.ad, "round {round}");
            let decoded = Message::decode(&high_hit.encode()).unwrap();
            assert!(
                decoded
                    .authority
                    .iter()
                    .any(|record| record.rtype == RecordType::NSEC3)
            );
            let ede = decoded
                .edns
                .as_ref()
                .expect("DO client must receive an OPT response")
                .options
                .iter()
                .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
                .expect("a cached over-iterated denial still carries EDE 27");
            assert_eq!(ede.data.get(..2), Some(&[0, 27][..]));
        }
        assert_eq!(
            query_count.load(Ordering::Relaxed),
            before_hits,
            "cache hits on validated answers are not fetched again"
        );
        upstream.abort();
    }

    #[test]
    fn test_dns64_embed_well_known_prefix() {
        let prefix = Dns64Prefix::parse("64:ff9b::/96").unwrap();
        assert_eq!(
            prefix.embed("192.0.2.33".parse().unwrap()),
            "64:ff9b::c000:221".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(
            prefix.embed("10.99.2.2".parse().unwrap()),
            "64:ff9b::a63:202".parse::<std::net::Ipv6Addr>().unwrap()
        );
        // Network-specific /96 uses the same low-32-bit layout.
        let nsp = Dns64Prefix::parse("2001:db8:2::/96").unwrap();
        assert_eq!(
            nsp.embed("10.99.1.1".parse().unwrap()),
            "2001:db8:2::a63:101".parse::<std::net::Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn rfc6052_embed_ipv4_for_every_allowed_prefix_length() {
        let cases = [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"),
            ("64:ff9b::/96", "64:ff9b::c000:221"),
        ];
        for (prefix, expected) in cases {
            let prefix = Dns64Prefix::parse(prefix).unwrap();
            let actual = prefix.embed("192.0.2.33".parse().unwrap());
            assert_eq!(actual, expected.parse::<std::net::Ipv6Addr>().unwrap());
            if prefix.length < 96 {
                assert_eq!(actual.octets()[8], 0, "RFC 6052 u octet must be zero");
            }
        }
    }

    #[test]
    fn rfc6147_ptr_reverse_maps_rfc6052_prefixes_to_ipv4_reverse_names() {
        let ipv4: std::net::Ipv4Addr = "192.0.2.33".parse().unwrap();
        let expected = DnsName::from_str("33.2.0.192.in-addr.arpa").unwrap();
        let cases = [
            "2001:db8::/32",
            "2001:db8:100::/40",
            "2001:db8:122::/48",
            "2001:db8:122:300::/56",
            "2001:db8:122:344::/64",
            "2001:db8:2::/96",
        ];
        for value in cases {
            let prefix = Dns64Prefix::parse(value).unwrap();
            let synthesized = prefix.embed(ipv4);
            assert_eq!(prefix.extract(synthesized), Some(ipv4));
            let reverse_name = ipv6_reverse_name(synthesized);
            assert_eq!(
                dns64_ptr_target(&reverse_name, prefix),
                Some(expected.clone())
            );
        }

        let configured = Dns64Prefix::parse("2001:db8:122:344::/64").unwrap();
        let well_known_address = Dns64Prefix::parse("64:ff9b::/96").unwrap().embed(ipv4);
        assert_eq!(
            dns64_ptr_target(&ipv6_reverse_name(well_known_address), configured),
            Some(expected)
        );
        assert_eq!(
            dns64_ptr_target(
                &ipv6_reverse_name("2001:db8::1".parse().unwrap()),
                configured
            ),
            None,
            "unrelated IPv6 addresses must not be rewritten"
        );
    }

    fn ipv6_reverse_name(address: std::net::Ipv6Addr) -> DnsName {
        let hexadecimal = format!("{:032x}", u128::from_be_bytes(address.octets()));
        let mut labels = hexadecimal
            .chars()
            .rev()
            .map(|nibble| nibble.to_string())
            .collect::<Vec<_>>();
        labels.extend(["ip6".to_string(), "arpa".to_string()]);
        DnsName::from_labels(&labels).unwrap()
    }

    #[tokio::test]
    async fn rfc6147_ptr_query_synthesizes_cname_and_resolves_ipv4_reverse_target() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::ResourceRecord;
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..length]).unwrap();
            let question = response.questions[0].clone();
            assert_eq!(
                question.name,
                DnsName::from_str("33.2.0.192.in-addr.arpa").unwrap()
            );
            assert_eq!(question.qtype, RecordType::PTR);
            response.header = Header {
                id: response.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: response.header.rd,
                ra: true,
                ad: false,
                cd: response.header.cd,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            };
            response.answers = vec![ResourceRecord {
                name: question.name,
                rtype: RecordType::PTR,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::PTR(DnsName::from_str("host.example.test").unwrap()),
            }];
            response.authority.clear();
            response.additional.clear();
            upstream.send_to(&response.encode(), peer).await.unwrap();
        });

        let prefix = Dns64Prefix::parse("2001:db8:122:344::/64").unwrap();
        let synthesized_address = prefix.embed("192.0.2.33".parse().unwrap());
        let query_name = ipv6_reverse_name(synthesized_address);
        let resolver = Resolver::new(
            CacheStore::new(8, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        )
        .with_dns64(prefix);

        let response = resolver
            .resolve(&query_name, RecordType::PTR, RecordClass::IN, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(!response.header.aa);
        assert!(!response.header.ad);
        assert_eq!(response.questions[0].name, query_name);
        assert_eq!(response.answers.len(), 2);
        assert_eq!(response.answers[0].rtype, RecordType::CNAME);
        assert_eq!(
            response.answers[0].rdata,
            RData::CNAME(DnsName::from_str("33.2.0.192.in-addr.arpa").unwrap())
        );
        assert_eq!(response.answers[1].rtype, RecordType::PTR);
        assert_eq!(
            response.answers[1].rdata,
            RData::PTR(DnsName::from_str("host.example.test").unwrap())
        );
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn rfc6147_ptr_does_not_synthesize_empty_or_existing_reverse_aliases() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::ResourceRecord;
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let prefix = Dns64Prefix::parse("64:ff9b::/96").unwrap();
        let cases = ["192.0.2.33", "192.0.2.34", "192.0.2.35"].map(|address| {
            let ipv4 = address.parse::<std::net::Ipv4Addr>().unwrap();
            let target = DnsName::from_str(&format!(
                "{}.{}.{}.{}.in-addr.arpa",
                ipv4.octets()[3],
                ipv4.octets()[2],
                ipv4.octets()[1],
                ipv4.octets()[0]
            ))
            .unwrap();
            let query_name = ipv6_reverse_name(prefix.embed(ipv4));
            (target, query_name)
        });
        let server_cases = cases.clone();
        let upstream_task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for (index, (target, original_name)) in server_cases.iter().enumerate() {
                let (length, peer) =
                    tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut packet))
                        .await
                        .expect("DNS64 PTR target query timed out")
                        .unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                assert_eq!(query.questions[0].name, *target);
                assert_eq!(query.questions[0].qtype, RecordType::PTR);
                let mut target_response = query.clone();
                target_response.header.qr = true;
                target_response.header.aa = true;
                target_response.header.ra = true;
                target_response.header.an_count = 0;

                match index {
                    0 => {
                        // NODATA: do not invent a reverse alias without PTR data.
                    }
                    1 => {
                        target_response.answers.push(ResourceRecord {
                            name: target.clone(),
                            rtype: RecordType::CNAME,
                            rclass: RecordClass::IN,
                            ttl: 60,
                            rdata: RData::CNAME(
                                DnsName::from_str("host.ptr.example.test").unwrap(),
                            ),
                        });
                    }
                    2 => {
                        let dname_owner = DnsName::from_str("2.0.192.in-addr.arpa").unwrap();
                        let dname_target = DnsName::from_str("mapped.example.test").unwrap();
                        let mut dname_rdata = Vec::new();
                        dname_target.encode(&mut dname_rdata);
                        target_response.answers.extend([
                            ResourceRecord {
                                name: dname_owner,
                                rtype: RecordType::DNAME,
                                rclass: RecordClass::IN,
                                ttl: 60,
                                rdata: RData::Raw {
                                    type_code: 39,
                                    data: dname_rdata,
                                },
                            },
                            ResourceRecord {
                                name: target.clone(),
                                rtype: RecordType::CNAME,
                                rclass: RecordClass::IN,
                                ttl: 60,
                                rdata: RData::CNAME(
                                    DnsName::from_str("35.mapped.example.test").unwrap(),
                                ),
                            },
                        ]);
                    }
                    _ => unreachable!(),
                }
                target_response.header.an_count = target_response.answers.len() as u16;
                upstream
                    .send_to(&target_response.encode(), peer)
                    .await
                    .unwrap();

                let (length, peer) =
                    tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut packet))
                        .await
                        .expect("normal IP6.ARPA fallback query timed out")
                        .unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                assert_eq!(query.questions[0].name, *original_name);
                assert_eq!(query.questions[0].qtype, RecordType::PTR);
                let mut fallback = query;
                fallback.header = Header {
                    id: fallback.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: fallback.header.rd,
                    ra: true,
                    ad: false,
                    cd: fallback.header.cd,
                    rcode: Rcode::NxDomain,
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                };
                fallback.answers.clear();
                fallback.authority.clear();
                fallback.additional.clear();
                upstream.send_to(&fallback.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        )
        .with_dns64(prefix);

        for (target, query_name) in cases {
            let response = resolver
                .resolve(&query_name, RecordType::PTR, RecordClass::IN, false)
                .await;
            assert_eq!(response.header.rcode, Rcode::NxDomain);
            assert_eq!(response.questions[0].name, query_name);
            assert!(
                !response.answers.iter().any(|record| {
                    record.name == query_name && record.rtype == RecordType::CNAME
                }),
                "do not synthesize an IP6.ARPA CNAME without a usable target PTR; target={target}, response={response:?}"
            );
        }

        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn rfc6147_dns64_preserves_dname_chain_when_synthesizing_terminal_a() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::{Question, ResourceRecord};
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let original_name = DnsName::from_str("www.alias.example.test").unwrap();
        let pre_dname_name = DnsName::from_str("www.pre.example.test").unwrap();
        let dname_owner = DnsName::from_str("pre.example.test").unwrap();
        let mapped_target = DnsName::from_str("www.ipv4.example.test").unwrap();
        let second_dname_owner = DnsName::from_str("ipv4.example.test").unwrap();
        let second_mapped_target = DnsName::from_str("www.v4.example.test").unwrap();
        let mut dname_signature_rdata = vec![0, 39, 15, 3];
        dname_signature_rdata.extend_from_slice(&180u32.to_be_bytes());
        dname_signature_rdata.extend_from_slice(&[0; 8]);
        dname_signature_rdata.extend_from_slice(&1u16.to_be_bytes());
        dname_signature_rdata.push(0); // root signer name
        dname_signature_rdata.push(0xaa); // signature octet
        let mut a_signature_rdata = dname_signature_rdata.clone();
        a_signature_rdata[1] = 1; // signatures for replaced A data must not cover synthetic AAAA
        assert_eq!(
            RrsigData::from_rdata(&dname_signature_rdata)
                .unwrap()
                .type_covered,
            39
        );
        let upstream_dname_signature_rdata = dname_signature_rdata.clone();
        let upstream_original_name = original_name.clone();
        let upstream_pre_dname_name = pre_dname_name.clone();
        let upstream_dname_owner = dname_owner.clone();
        let upstream_mapped_target = mapped_target.clone();
        let upstream_second_dname_owner = second_dname_owner.clone();
        let upstream_second_mapped_target = second_mapped_target.clone();
        let upstream_task = tokio::spawn(async move {
            for _ in 0..5 {
                let mut packet = [0u8; 2048];
                let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();

                let answers = if question.name == upstream_original_name
                    && question.qtype == RecordType::AAAA
                {
                    vec![]
                } else if question.name == upstream_original_name {
                    assert_eq!(question.qtype, RecordType::A);
                    vec![ResourceRecord {
                        name: upstream_original_name.clone(),
                        rtype: RecordType::CNAME,
                        rclass: RecordClass::IN,
                        ttl: 180,
                        rdata: RData::CNAME(upstream_pre_dname_name.clone()),
                    }]
                } else if question.name == upstream_pre_dname_name {
                    assert_eq!(question.qtype, RecordType::A);
                    let mut dname_rdata = Vec::new();
                    DnsName::from_str("ipv4.example.test")
                        .unwrap()
                        .encode(&mut dname_rdata);
                    vec![
                        ResourceRecord {
                            name: upstream_dname_owner.clone(),
                            rtype: RecordType::DNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: 39,
                                data: dname_rdata,
                            },
                        },
                        ResourceRecord {
                            name: upstream_dname_owner.clone(),
                            rtype: RecordType::RRSIG,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: u16::from(RecordType::RRSIG),
                                data: upstream_dname_signature_rdata.clone(),
                            },
                        },
                        ResourceRecord {
                            name: upstream_pre_dname_name.clone(),
                            rtype: RecordType::CNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::CNAME(upstream_mapped_target.clone()),
                        },
                    ]
                } else if question.name == upstream_mapped_target {
                    assert_eq!(question.qtype, RecordType::A);
                    let mut dname_rdata = Vec::new();
                    DnsName::from_str("v4.example.test")
                        .unwrap()
                        .encode(&mut dname_rdata);
                    vec![
                        ResourceRecord {
                            name: upstream_second_dname_owner.clone(),
                            rtype: RecordType::DNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: 39,
                                data: dname_rdata,
                            },
                        },
                        ResourceRecord {
                            name: upstream_second_dname_owner.clone(),
                            rtype: RecordType::RRSIG,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: u16::from(RecordType::RRSIG),
                                data: upstream_dname_signature_rdata.clone(),
                            },
                        },
                        ResourceRecord {
                            name: upstream_mapped_target.clone(),
                            rtype: RecordType::CNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::CNAME(upstream_second_mapped_target.clone()),
                        },
                    ]
                } else {
                    assert_eq!(question.qtype, RecordType::A);
                    assert_eq!(question.name, upstream_second_mapped_target);
                    vec![
                        ResourceRecord {
                            name: upstream_second_mapped_target.clone(),
                            rtype: RecordType::A,
                            rclass: RecordClass::IN,
                            ttl: 120,
                            rdata: RData::A("192.0.2.44".parse().unwrap()),
                        },
                        ResourceRecord {
                            name: upstream_second_mapped_target.clone(),
                            rtype: RecordType::RRSIG,
                            rclass: RecordClass::IN,
                            ttl: 120,
                            rdata: RData::Raw {
                                type_code: u16::from(RecordType::RRSIG),
                                data: a_signature_rdata.clone(),
                            },
                        },
                    ]
                };
                let mut response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: vec![Question {
                        name: question.name,
                        qtype: question.qtype,
                        qclass: question.qclass,
                    }],
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                response.header.qd_count = response.questions.len() as u16;
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let prefix = Dns64Prefix::parse("64:ff9b::/96").unwrap();
        let resolver = Resolver::new(
            CacheStore::new(8, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let resolver = resolver.with_dns64(prefix);
        let response = resolver
            .resolve_with_dnssec_ok(
                &original_name,
                RecordType::AAAA,
                RecordClass::IN,
                false,
                true,
            )
            .await;

        assert_eq!(
            response
                .answers
                .iter()
                .map(|record| record.rtype)
                .collect::<Vec<_>>(),
            vec![
                RecordType::CNAME,
                RecordType::DNAME,
                RecordType::RRSIG,
                RecordType::CNAME,
                RecordType::DNAME,
                RecordType::RRSIG,
                RecordType::CNAME,
                RecordType::AAAA,
            ],
            "RFC 6147 §5.1.5 requires the complete multi-DNAME alias chain through the terminal A and synthetic AAAA"
        );
        assert_eq!(response.answers[0].name, original_name);
        assert_eq!(
            response.answers[0].rdata,
            RData::CNAME(pre_dname_name.clone())
        );
        assert_eq!(response.answers[1].name, dname_owner);
        assert_eq!(response.answers[2].name, dname_owner);
        assert_eq!(
            response.answers[2].rdata,
            RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: dname_signature_rdata,
            }
        );
        assert_eq!(response.answers[3].name, pre_dname_name);
        assert_eq!(
            response.answers[3].rdata,
            RData::CNAME(mapped_target.clone())
        );
        assert_eq!(response.answers[4].name, second_dname_owner);
        assert_eq!(response.answers[5].name, second_dname_owner);
        assert_eq!(response.answers[6].name, mapped_target);
        assert_eq!(
            response.answers[6].rdata,
            RData::CNAME(second_mapped_target.clone())
        );
        assert_eq!(response.answers[7].name, second_mapped_target);
        assert_eq!(
            response.answers[7].rdata,
            RData::AAAA(prefix.embed("192.0.2.44".parse().unwrap()))
        );
        assert!(!response.answers.iter().any(|record| {
            record.rtype == RecordType::RRSIG
                && matches!(&record.rdata, RData::Raw { data, .. }
                if RrsigData::from_rdata(data).is_some_and(|signature| {
                    signature.type_covered == u16::from(RecordType::A)
                }))
        }));
        let no_do_response = resolver
            .resolve(&original_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert!(
            no_do_response
                .answers
                .iter()
                .any(|record| { record.rtype == RecordType::DNAME && record.name == dname_owner }),
            "no-DO cached response lost DNAME chain: {:?}",
            no_do_response
                .answers
                .iter()
                .map(|record| (record.name.to_string(), record.rtype))
                .collect::<Vec<_>>()
        );
        assert!(no_do_response.answers.iter().any(|record| {
            record.rtype == RecordType::DNAME && record.name == second_dname_owner
        }));
        assert!(
            no_do_response.answers.iter().any(|record| {
                record.rtype == RecordType::CNAME && record.name == original_name
            })
        );
        assert!(
            no_do_response.answers.iter().any(|record| {
                record.rtype == RecordType::CNAME && record.name == pre_dname_name
            })
        );
        assert!(
            no_do_response.answers.iter().any(|record| {
                record.rtype == RecordType::CNAME && record.name == mapped_target
            })
        );
        assert!(no_do_response.answers.iter().any(|record| {
            record.rtype == RecordType::AAAA && record.name == second_mapped_target
        }));
        assert!(
            no_do_response
                .answers
                .iter()
                .all(|record| record.rtype != RecordType::RRSIG)
        );
        upstream_task.await.unwrap();
    }

    #[test]
    fn test_dns64_synthesize_records() {
        use crate::protocol::rdata::RData;
        use crate::protocol::record::ResourceRecord;

        let prefix = Dns64Prefix::parse("64:ff9b::/96").unwrap();
        let name = DnsName::from_str("v4only.example.com").unwrap();
        let cname_target = DnsName::from_str("origin.example.com").unwrap();
        let answers = vec![
            ResourceRecord {
                name: name.clone(),
                rtype: RecordType::CNAME,
                rclass: RecordClass::IN,
                ttl: 120,
                rdata: RData::CNAME(cname_target.clone()),
            },
            ResourceRecord {
                name: cname_target.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A("192.0.2.7".parse().unwrap()),
            },
            // Non-address record in the answer set must be dropped, not
            // passed through into a AAAA answer.
            ResourceRecord {
                name: cname_target.clone(),
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::TXT(vec![b"x".to_vec()]),
            },
        ];

        let out = synthesize_aaaa_records(&answers, prefix, 600);
        assert_eq!(out.len(), 2, "CNAME passthrough + one synthesized AAAA");
        assert_eq!(out[0].rtype, RecordType::CNAME);
        assert_eq!(out[1].rtype, RecordType::AAAA);
        assert_eq!(out[1].ttl, 60, "AAAA keeps the A record's TTL");
        match &out[1].rdata {
            RData::AAAA(v6) => assert_eq!(
                *v6,
                "64:ff9b::c000:207".parse::<std::net::Ipv6Addr>().unwrap()
            ),
            other => panic!("expected AAAA rdata, got {other:?}"),
        }

        // A CNAME-only answer set synthesizes nothing usable.
        let cname_only = vec![answers[0].clone()];
        let out = synthesize_aaaa_records(&cname_only, prefix, 600);
        assert!(out.iter().all(|r| r.rtype != RecordType::AAAA));
    }

    #[test]
    fn dns64_cache_lifetime_is_bounded_by_source_signature_expiration() {
        let owner = DnsName::from_str("v4.example.test").unwrap();
        let record = ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 3_600,
            rdata: RData::A("192.0.2.10".parse().unwrap()),
        };
        let now = unix_time().unwrap();
        let (key, pair) = test_dnskey_pair(47, 257);
        let signature = test_sign_rrset_with_validity(
            std::slice::from_ref(&record),
            &DnsName::from_str("example.test").unwrap(),
            &key,
            &pair,
            owner.labels().len() as u8,
            now.saturating_sub(1),
            now.saturating_add(15),
        );
        let response = Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 2,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![record, signature],
            authority: vec![],
            additional: vec![],
            edns: None,
        };

        let ceiling = dnssec_signature_ttl_ceiling(&response).unwrap();
        assert!((1..=15).contains(&ceiling));
    }

    #[test]
    fn dnssec_signature_ttl_ceiling_handles_expiration_across_u32_wrap() {
        let root = DnsName::root();
        let now = u32::MAX - 3600;
        let expiration = now.wrapping_add(4 * 3600);
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        rdata.extend_from_slice(&[15, 0]);
        rdata.extend_from_slice(&(8 * 3600u32).to_be_bytes());
        rdata.extend_from_slice(&expiration.to_be_bytes());
        rdata.extend_from_slice(&now.wrapping_sub(3600).to_be_bytes());
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.push(0); // Root signer name.
        rdata.push(0); // Nonempty signature payload for the RRSIG wire parser.
        let signature = ResourceRecord {
            name: root,
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 8 * 3600,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: rdata,
            },
        };
        let response = Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![signature],
            authority: vec![],
            additional: vec![],
            edns: None,
        };

        assert_eq!(
            dnssec_signature_ttl_ceiling_at(&response, now),
            Some(4 * 3600)
        );
        assert_eq!(
            dnssec_signature_ttl_ceiling_at(&response, expiration.wrapping_add(1)),
            None,
            "an expiration just behind now must not be treated as future after wrap"
        );
    }

    #[test]
    fn cached_dnssec_material_lifetime_handles_rrsig_expiration_across_u32_wrap() {
        let root = DnsName::root();
        let now = u32::MAX - 3600;
        let expiration = now.wrapping_add(4 * 3600);
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&u16::from(RecordType::DNSKEY).to_be_bytes());
        rdata.extend_from_slice(&[15, 0]);
        rdata.extend_from_slice(&(8 * 3600u32).to_be_bytes());
        rdata.extend_from_slice(&expiration.to_be_bytes());
        rdata.extend_from_slice(&now.wrapping_sub(3600).to_be_bytes());
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.push(0); // Root signer name.
        rdata.push(0); // Nonempty signature payload for the RRSIG wire parser.
        let signature = ResourceRecord {
            name: root,
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 8 * 3600,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: rdata,
            },
        };

        assert_eq!(
            material_expiry_lifetime(std::slice::from_ref(&signature), now),
            Some(4 * 3600)
        );
        assert_eq!(
            material_expiry_lifetime(std::slice::from_ref(&signature), expiration.wrapping_add(1)),
            None,
            "expired DNSSEC material must not be retained as valid after timestamp wrap"
        );
    }

    #[tokio::test]
    async fn rfc6147_dns64_resolver_uses_non_96_prefix_and_caches_synthesis() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SoaData;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = requests.clone();
        let dnssec_query_flags = Arc::new(AtomicUsize::new(0));
        let server_dnssec_query_flags = dnssec_query_flags.clone();
        let upstream_task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            // 21 queries: the AAAA query for timeout.example.test reaches the
            // single forwarder once. It used to be sent twice (pooled, then
            // single-shot), which made this count 22.
            for _ in 0..21 {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                server_requests.fetch_add(1, Ordering::SeqCst);
                let mut response = Message::decode(&packet[..len]).unwrap();
                let question = response.questions[0].clone();
                if question.name == DnsName::from_str("v4-only.example.test").unwrap()
                    && question.qtype == RecordType::AAAA
                {
                    let do_bit = response.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                    server_dnssec_query_flags.store(
                        usize::from(do_bit) | (usize::from(response.header.cd) << 1),
                        Ordering::SeqCst,
                    );
                }
                response.header = Header {
                    id: response.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: response.header.rd,
                    ra: true,
                    ad: false,
                    cd: response.header.cd,
                    rcode: if question.qtype == RecordType::AAAA
                        && question.name == DnsName::from_str("servfail.example.test").unwrap()
                    {
                        Rcode::ServFail
                    } else if question.qtype == RecordType::A
                        && question.name == DnsName::from_str("a-nxdomain.example.test").unwrap()
                    {
                        Rcode::NxDomain
                    } else if question.qtype == RecordType::A
                        && question.name == DnsName::from_str("a-servfail.example.test").unwrap()
                    {
                        Rcode::ServFail
                    } else {
                        Rcode::NoError
                    },
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                };
                response.answers.clear();
                response.authority.clear();
                response.additional.clear();
                if question.qtype == RecordType::A {
                    if question.name != DnsName::from_str("a-nodata.example.test").unwrap()
                        && question.name != DnsName::from_str("a-nxdomain.example.test").unwrap()
                        && question.name != DnsName::from_str("a-servfail.example.test").unwrap()
                    {
                        response.answers.push(ResourceRecord {
                            name: question.name.clone(),
                            rtype: RecordType::A,
                            rclass: question.qclass,
                            ttl: 900,
                            rdata: RData::A("192.0.2.33".parse().unwrap()),
                        });
                        response.header.an_count = 1;
                    }
                    if question.name == DnsName::from_str("a-nodata.example.test").unwrap()
                        || question.name == DnsName::from_str("a-nxdomain.example.test").unwrap()
                    {
                        response.authority.push(ResourceRecord {
                            name: DnsName::from_str("test").unwrap(),
                            rtype: RecordType::SOA,
                            rclass: RecordClass::IN,
                            ttl: 45,
                            rdata: RData::SOA(SoaData {
                                mname: DnsName::from_str("ns.test").unwrap(),
                                rname: DnsName::from_str("hostmaster.test").unwrap(),
                                serial: 1,
                                refresh: 3600,
                                retry: 900,
                                expire: 604800,
                                minimum: 45,
                            }),
                        });
                        response.header.ns_count = 1;
                    }
                    if question.name == DnsName::from_str("additional.example.test").unwrap() {
                        response.additional.extend([
                            ResourceRecord {
                                name: DnsName::from_str("glue.example.test").unwrap(),
                                rtype: RecordType::A,
                                rclass: RecordClass::IN,
                                ttl: 180,
                                rdata: RData::A("192.0.2.53".parse().unwrap()),
                            },
                            ResourceRecord {
                                name: DnsName::from_str("glue.example.test").unwrap(),
                                rtype: RecordType::AAAA,
                                rclass: RecordClass::IN,
                                ttl: 240,
                                rdata: RData::AAAA("2001:db8::53".parse().unwrap()),
                            },
                            ResourceRecord {
                                name: DnsName::from_str("aux.example.test").unwrap(),
                                rtype: RecordType::A,
                                rclass: RecordClass::IN,
                                ttl: 90,
                                rdata: RData::A("192.0.2.54".parse().unwrap()),
                            },
                        ]);
                        response.header.ar_count = response.additional.len() as u16;
                    }
                } else if question.name == DnsName::from_str("mapped-only.example.test").unwrap()
                    && question.qtype == RecordType::AAAA
                {
                    response.answers.push(ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: question.qclass,
                        ttl: 60,
                        rdata: RData::AAAA("::ffff:192.0.2.99".parse().unwrap()),
                    });
                    response.header.an_count = 1;
                } else if question.name == DnsName::from_str("mixed.example.test").unwrap()
                    && question.qtype == RecordType::AAAA
                {
                    response.answers.extend([
                        ResourceRecord {
                            name: question.name.clone(),
                            rtype: RecordType::AAAA,
                            rclass: question.qclass,
                            ttl: 60,
                            rdata: RData::AAAA("::ffff:192.0.2.99".parse().unwrap()),
                        },
                        ResourceRecord {
                            name: question.name.clone(),
                            rtype: RecordType::AAAA,
                            rclass: question.qclass,
                            ttl: 60,
                            rdata: RData::AAAA("2001:db8::99".parse().unwrap()),
                        },
                    ]);
                    response.header.an_count = 2;
                } else if question.name
                    == DnsName::from_str("custom-excluded.example.test").unwrap()
                    && question.qtype == RecordType::AAAA
                {
                    response.answers.push(ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: question.qclass,
                        ttl: 60,
                        rdata: RData::AAAA("2001:db8:dead::1234".parse().unwrap()),
                    });
                    response.header.an_count = 1;
                } else if question.qtype == RecordType::AAAA && question.qclass == RecordClass::IN {
                    response.authority.push(ResourceRecord {
                        name: DnsName::from_str("test").unwrap(),
                        rtype: RecordType::SOA,
                        rclass: RecordClass::IN,
                        ttl: 30,
                        rdata: RData::SOA(SoaData {
                            mname: DnsName::from_str("ns.test").unwrap(),
                            rname: DnsName::from_str("hostmaster.test").unwrap(),
                            serial: 1,
                            refresh: 3600,
                            retry: 900,
                            expire: 604800,
                            minimum: 30,
                        }),
                    });
                    response.header.ns_count = 1;
                }
                if question.name == DnsName::from_str("timeout.example.test").unwrap()
                    && question.qtype == RecordType::AAAA
                {
                    continue;
                }
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let prefix = Dns64Prefix::parse("2001:db8:122:344::/64").unwrap();
        let cache = CacheStore::new(16, 1, 3600, 300);
        let mut resolver = Resolver::new(
            cache,
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        )
        .with_dns64(prefix)
        .with_dns64_exclusions(vec![
            Dns64ExclusionPrefix::parse("2001:db8:dead::/48").unwrap(),
        ]);
        Arc::get_mut(&mut resolver.inner).unwrap().query_timeout = Duration::from_millis(50);
        let name = DnsName::from_str("v4-only.example.test").unwrap();

        let synthesized = resolver
            .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(synthesized.header.rcode, Rcode::NoError);
        assert_eq!(synthesized.answers.len(), 1);
        assert_eq!(synthesized.answers[0].rtype, RecordType::AAAA);
        assert_eq!(synthesized.answers[0].ttl, 30);
        assert_eq!(
            synthesized.answers[0].rdata,
            RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
        );
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        let cached = resolver
            .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(cached.answers, synthesized.answers);
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        let cd_do = resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, true, true)
            .await;
        assert_eq!(cd_do.header.rcode, Rcode::NoError);
        assert!(
            cd_do.answers.is_empty(),
            "CD+DO must not receive DNS64 synthesis"
        );
        assert_eq!(cd_do.authority.len(), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        assert_eq!(
            dnssec_query_flags.load(Ordering::SeqCst),
            3,
            "CD+DO must be preserved on the upstream query"
        );
        let cached_after_cd_do = resolver
            .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(cached_after_cd_do.answers, synthesized.answers);
        assert_eq!(
            requests.load(Ordering::SeqCst),
            3,
            "CD+DO response must not overwrite the cached DNS64 answer"
        );

        let non_in = resolver
            .resolve(&name, RecordType::AAAA, RecordClass::CH, false)
            .await;
        assert!(non_in.answers.is_empty(), "DNS64 is undefined outside IN");
        assert_eq!(requests.load(Ordering::SeqCst), 4);

        let mapped_name = DnsName::from_str("mapped-only.example.test").unwrap();
        let mapped = resolver
            .resolve(&mapped_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(mapped.answers.len(), 1);
        assert_eq!(mapped.answers[0].rtype, RecordType::AAAA);
        assert_eq!(
            mapped.answers[0].ttl, 600,
            "RFC 6147 fallback TTL is capped at 600 without an SOA"
        );
        assert_eq!(
            mapped.answers[0].rdata,
            RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
        );

        let mixed_name = DnsName::from_str("mixed.example.test").unwrap();
        let mixed = resolver
            .resolve(&mixed_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(mixed.answers.len(), 1);
        assert_eq!(
            mixed.answers[0].rdata,
            RData::AAAA("2001:db8::99".parse().unwrap())
        );
        let servfail_name = DnsName::from_str("servfail.example.test").unwrap();
        let recovered = resolver
            .resolve(&servfail_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(recovered.header.rcode, Rcode::NoError);
        assert_eq!(recovered.answers.len(), 1);
        assert_eq!(recovered.answers[0].rtype, RecordType::AAAA);
        assert_eq!(
            recovered.answers[0].ttl, 30,
            "an SOA in the AAAA error response still bounds synthetic TTL"
        );
        assert_eq!(
            recovered.answers[0].rdata,
            RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
        );
        let nxdomain_name = DnsName::from_str("a-nxdomain.example.test").unwrap();
        let nxdomain = resolver
            .resolve(&nxdomain_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(nxdomain.header.rcode, Rcode::NxDomain);
        assert_eq!(nxdomain.authority.len(), 1);
        assert_eq!(nxdomain.authority[0].rtype, RecordType::SOA);

        let nodata_name = DnsName::from_str("a-nodata.example.test").unwrap();
        let nodata = resolver
            .resolve(&nodata_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(nodata.header.rcode, Rcode::NoError);
        assert!(nodata.answers.is_empty());
        assert_eq!(nodata.authority.len(), 1);
        assert_eq!(nodata.authority[0].rtype, RecordType::SOA);
        let servfail_name = DnsName::from_str("a-servfail.example.test").unwrap();
        let a_servfail = resolver
            .resolve(&servfail_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(a_servfail.header.rcode, Rcode::ServFail);
        assert!(a_servfail.answers.is_empty());

        let timeout_name = DnsName::from_str("timeout.example.test").unwrap();
        let timeout_recovered = resolver
            .resolve(&timeout_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(
            timeout_recovered.header.rcode,
            Rcode::NoError,
            "timeout fallback request count: {}",
            requests.load(Ordering::SeqCst)
        );
        assert_eq!(timeout_recovered.answers.len(), 1);
        assert_eq!(timeout_recovered.answers[0].rtype, RecordType::AAAA);

        let custom_excluded_name = DnsName::from_str("custom-excluded.example.test").unwrap();
        let custom_excluded = resolver
            .resolve(
                &custom_excluded_name,
                RecordType::AAAA,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(custom_excluded.header.rcode, Rcode::NoError);
        assert_eq!(custom_excluded.answers.len(), 1);
        assert_eq!(
            custom_excluded.answers[0].rdata,
            RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
        );

        let additional_name = DnsName::from_str("additional.example.test").unwrap();
        let additional = resolver
            .resolve(&additional_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(additional.answers.len(), 1);
        assert_eq!(additional.answers[0].rtype, RecordType::AAAA);
        assert_eq!(
            additional.additional,
            vec![
                ResourceRecord {
                    name: DnsName::from_str("glue.example.test").unwrap(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 180,
                    rdata: RData::A("192.0.2.53".parse().unwrap()),
                },
                ResourceRecord {
                    name: DnsName::from_str("glue.example.test").unwrap(),
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 240,
                    rdata: RData::AAAA("2001:db8::53".parse().unwrap()),
                },
                ResourceRecord {
                    name: DnsName::from_str("aux.example.test").unwrap(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 90,
                    rdata: RData::A("192.0.2.54".parse().unwrap()),
                },
            ],
            "RFC 6147 §5.3.2 requires copying every additional RR unchanged and in order"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 21);
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn rfc6147_validating_dns64_authenticates_aaaa_denial_and_a_data() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use ring::signature::Ed25519KeyPair;
        use tokio::net::UdpSocket;

        let (a_response, signer, key) = signed_test_answer();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
        let name = DnsName::from_str("www.example.test").unwrap();
        let nsec = test_nsec_record(
            "www.example.test",
            "z.example.test",
            &[u16::from(RecordType::A), 46, 47],
        );
        let nsec_signature = test_sign_rrset(
            std::slice::from_ref(&nsec),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let mut aaaa_queries = 0;
            for _ in 0..10 {
                let Ok(Ok((len, peer))) = tokio::time::timeout(
                    Duration::from_millis(150),
                    upstream.recv_from(&mut packet),
                )
                .await
                else {
                    break;
                };
                let query = Message::decode(&packet[..len]).unwrap();
                if query.questions[0].qtype == RecordType::AAAA {
                    aaaa_queries += 1;
                }
                if aaaa_queries >= 3 {
                    assert_eq!(
                        query.questions[0].qtype,
                        RecordType::AAAA,
                        "a Bogus AAAA denial must stop DNS64 before the A fallback"
                    );
                }
                let mut response = if query.questions[0].qtype == RecordType::AAAA {
                    let mut authority = vec![nsec.clone(), nsec_signature.clone()];
                    if aaaa_queries >= 3
                        && let RData::Raw { data, .. } = &mut authority[1].rdata
                    {
                        *data.last_mut().unwrap() ^= 1;
                    }
                    Message {
                        header: Header {
                            id: query.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: false,
                            tc: false,
                            rd: true,
                            ra: true,
                            ad: false,
                            cd: query.header.cd,
                            rcode: Rcode::NoError,
                            qd_count: 1,
                            an_count: 0,
                            ns_count: 2,
                            ar_count: 0,
                        },
                        questions: query.questions.clone(),
                        answers: vec![],
                        authority,
                        additional: vec![],
                        edns: None,
                    }
                } else {
                    let mut response = a_response.clone();
                    response.header.id = query.header.id;
                    response.header.cd = query.header.cd;
                    response.questions = query.questions.clone();
                    response
                };
                response.header.qd_count = response.questions.len() as u16;
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(32, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(true),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
        let expires_at = Instant::now() + Duration::from_secs(120);
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            resolver
                .cache_zone_keys(zone, vec![key.clone()], expires_at)
                .await;
        }

        let response = resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(
            response.header.ad,
            "AD requires validated AAAA denial and A data"
        );
        assert!(
            response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::AAAA)
        );

        // RFC 6147 §5.5 case 1: a validating DNS64 resolver MUST NOT set AD
        // when the client did not request DNSSEC records (DO=0, CD=0), even
        // when the cached synthetic answer was built from validated data.
        let no_do_response = resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, false)
            .await;
        assert_eq!(
            no_do_response.header.rcode,
            Rcode::NoError,
            "no-DO response: {no_do_response:?}"
        );
        assert!(
            no_do_response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::AAAA)
        );
        assert!(
            !no_do_response.header.ad,
            "RFC 6147 vDNS64 must clear AD for DO=0, including cached synthesis"
        );

        let no_do_resolver = Resolver::new(
            CacheStore::new(32, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(true),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
        let expires_at = Instant::now() + Duration::from_secs(120);
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            no_do_resolver
                .cache_zone_keys(zone, vec![key.clone()], expires_at)
                .await;
        }
        let no_do_uncached = no_do_resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, false)
            .await;
        assert_eq!(no_do_uncached.header.rcode, Rcode::NoError);
        assert!(
            no_do_uncached
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::AAAA)
        );
        assert!(
            !no_do_uncached.header.ad,
            "RFC 6147 vDNS64 must clear AD for an uncached DO=0 synthesized answer"
        );

        let forged_resolver = Resolver::new(
            CacheStore::new(32, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(true),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
        let expires_at = Instant::now() + Duration::from_secs(120);
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            DnsName::from_str("example.test").unwrap(),
        ] {
            forged_resolver
                .cache_zone_keys(zone, vec![key.clone()], expires_at)
                .await;
        }
        let forged = forged_resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(forged.header.rcode, Rcode::ServFail);
        assert!(forged.answers.is_empty());

        // RFC 6147 §5.5 case 5: a validating DNS64 resolver still validates
        // source data for a client that did not request DNSSEC records. A
        // forged AAAA denial must fail before the resolver asks for A.
        let forged_without_do = forged_resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, false)
            .await;
        assert_eq!(forged_without_do.header.rcode, Rcode::ServFail);
        assert!(forged_without_do.answers.is_empty());
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn rfc6147_validating_dns64_preserves_signed_dname_and_rejects_forgery() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::Question;
        use tokio::net::UdpSocket;

        let signer = DnsName::from_str("example.test").unwrap();
        let (key, pair) = test_dnskey_pair(41, 257);
        let qname = DnsName::from_str("www.alias.example.test").unwrap();
        let dname_owner = DnsName::from_str("alias.example.test").unwrap();
        let mapped_target = DnsName::from_str("www.ipv4.example.test").unwrap();
        let mut dname_rdata = Vec::new();
        DnsName::from_str("ipv4.example.test")
            .unwrap()
            .encode(&mut dname_rdata);
        let dname = ResourceRecord {
            name: dname_owner,
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: 39,
                data: dname_rdata,
            },
        };
        let dname_signature = test_sign_rrset(
            std::slice::from_ref(&dname),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let cname = ResourceRecord {
            name: qname.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(mapped_target.clone()),
        };
        let address = ResourceRecord {
            name: mapped_target.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.91".parse().unwrap()),
        };
        let address_signature = test_sign_rrset(
            std::slice::from_ref(&address),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );
        let nsec = test_nsec_record(
            "www.ipv4.example.test",
            "z.example.test",
            &[u16::from(RecordType::A), 46, 47],
        );
        let nsec_signature = test_sign_rrset(
            std::slice::from_ref(&nsec),
            &signer,
            &key,
            &pair,
            unix_time().unwrap(),
        );

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server_qname = qname.clone();
        let server_mapped_target = mapped_target.clone();
        let server_dname = dname.clone();
        let server_dname_signature = dname_signature.clone();
        let server_cname = cname.clone();
        let server_address = address.clone();
        let server_address_signature = address_signature.clone();
        let server_nsec = nsec.clone();
        let server_nsec_signature = nsec_signature.clone();
        let server_task = tokio::spawn(async move {
            let mut original_aaaa_queries = 0;
            let mut received = 0;
            let mut packet = [0u8; 4096];
            while received < 10 {
                let Ok(Ok((length, peer))) = tokio::time::timeout(
                    Duration::from_millis(200),
                    upstream.recv_from(&mut packet),
                )
                .await
                else {
                    break;
                };
                received += 1;
                let query = Message::decode(&packet[..length]).unwrap();
                let question = query.questions[0].clone();
                let (answers, authority) = if question.name == server_qname {
                    if question.qtype == RecordType::AAAA {
                        original_aaaa_queries += 1;
                    } else if original_aaaa_queries >= 2 {
                        panic!("a forged DNAME signature must stop before the A fallback");
                    }
                    assert!(matches!(question.qtype, RecordType::AAAA | RecordType::A));
                    let mut signature = server_dname_signature.clone();
                    if original_aaaa_queries >= 2
                        && let RData::Raw { data, .. } = &mut signature.rdata
                    {
                        *data.last_mut().unwrap() ^= 1;
                    }
                    let answers = vec![server_dname.clone(), signature, server_cname.clone()];
                    let authority = if question.qtype == RecordType::AAAA {
                        vec![server_nsec.clone(), server_nsec_signature.clone()]
                    } else {
                        vec![]
                    };
                    (answers, authority)
                } else {
                    assert_eq!(question.name, server_mapped_target);
                    assert_eq!(question.qtype, RecordType::A);
                    (
                        vec![server_address.clone(), server_address_signature.clone()],
                        vec![],
                    )
                };
                let mut response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: authority.len() as u16,
                        ar_count: 0,
                    },
                    questions: vec![Question {
                        name: question.name,
                        qtype: question.qtype,
                        qclass: question.qclass,
                    }],
                    answers,
                    authority,
                    additional: vec![],
                    edns: None,
                };
                response.header.qd_count = response.questions.len() as u16;
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
            received
        });

        let resolver = Resolver::new(
            CacheStore::new(32, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(true),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            resolver
                .cache_zone_keys(
                    zone,
                    vec![key.clone()],
                    Instant::now() + Duration::from_secs(120),
                )
                .await;
        }

        let dname_aaaa_answer = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 3,
                ns_count: 2,
                ar_count: 0,
            },
            questions: vec![Question {
                name: qname.clone(),
                qtype: RecordType::AAAA,
                qclass: RecordClass::IN,
            }],
            answers: vec![dname.clone(), dname_signature.clone(), cname.clone()],
            authority: vec![nsec.clone(), nsec_signature.clone()],
            additional: vec![],
            edns: None,
        };
        assert_eq!(
            resolver
                .validate_response(&qname, RecordType::AAAA, &dname_aaaa_answer)
                .await,
            ValidationStatus::Secure,
            "the DNAME RRset should authenticate an AAAA alias response"
        );

        let response = resolver
            .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(
            response.header.ad,
            "validated DNS64 source data should set AD for DO=1"
        );
        assert!(
            response
                .answers
                .iter()
                .any(|record| { record.name == dname.name && record.rtype == RecordType::DNAME })
        );
        assert!(response.answers.iter().any(|record| {
            record.name == dname.name
                && record.rtype == RecordType::RRSIG
                && matches!(&record.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|signature| signature.type_covered == 39))
        }));
        assert!(
            response
                .answers
                .iter()
                .any(|record| { record.name == qname && record.rtype == RecordType::CNAME })
        );
        assert!(response.answers.iter().any(|record| {
            record.name == mapped_target
                && record.rtype == RecordType::AAAA
                && record.rdata == RData::AAAA("64:ff9b::c000:25b".parse().unwrap())
        }));
        assert!(!response.answers.iter().any(|record| {
            record.rtype == RecordType::RRSIG
                && matches!(&record.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|signature| signature.type_covered == u16::from(RecordType::A)))
        }));

        let no_do_response = resolver
            .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, false)
            .await;
        assert_eq!(no_do_response.header.rcode, Rcode::NoError);
        assert!(!no_do_response.header.ad);
        assert!(
            no_do_response
                .answers
                .iter()
                .any(|record| { record.name == dname.name && record.rtype == RecordType::DNAME })
        );
        assert!(
            no_do_response
                .answers
                .iter()
                .all(|record| record.rtype != RecordType::RRSIG)
        );

        let forged_resolver = Resolver::new(
            CacheStore::new(32, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(true),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
        for zone in [
            DnsName::root(),
            DnsName::from_str("test").unwrap(),
            signer.clone(),
        ] {
            forged_resolver
                .cache_zone_keys(
                    zone,
                    vec![key.clone()],
                    Instant::now() + Duration::from_secs(120),
                )
                .await;
        }
        let forged = forged_resolver
            .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(forged.header.rcode, Rcode::ServFail);
        assert!(forged.answers.is_empty());
        assert_eq!(
            server_task.await.unwrap(),
            4,
            "Bogus DNAME must not trigger A fallback"
        );
    }

    #[tokio::test]
    async fn validating_dns64_does_not_synthesize_after_aaaa_error_or_timeout() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        for upstream_rcode in [
            Some(Rcode::FormErr),
            Some(Rcode::ServFail),
            Some(Rcode::NotImp),
            Some(Rcode::Refused),
            Some(Rcode::YxDomain),
            Some(Rcode::YxRrset),
            Some(Rcode::NxRrset),
            Some(Rcode::NotAuth),
            Some(Rcode::NotZone),
            // 11 is an unknown value in the 4-bit header RCODE space. Values
            // above 15 require composition with EDNS extended_rcode instead.
            Some(Rcode::Unknown(11)),
            None,
        ] {
            let simulate_timeout = upstream_rcode.is_none();
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let requests = Arc::new(AtomicUsize::new(0));
            let server_requests = requests.clone();
            let server = tokio::spawn(async move {
                let mut packet = [0u8; 2048];
                for _ in 0..4 {
                    let Ok(Ok((len, peer))) = tokio::time::timeout(
                        Duration::from_millis(150),
                        upstream.recv_from(&mut packet),
                    )
                    .await
                    else {
                        break;
                    };
                    let query = Message::decode(&packet[..len]).unwrap();
                    server_requests.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(query.questions[0].qtype, RecordType::AAAA);
                    if simulate_timeout {
                        continue;
                    }
                    let mut response = query.clone();
                    response.header = Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: true,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: upstream_rcode.unwrap_or(Rcode::ServFail),
                        qd_count: 1,
                        an_count: 0,
                        ns_count: 0,
                        ar_count: 0,
                    };
                    response.answers.clear();
                    response.authority.clear();
                    response.additional.clear();
                    upstream.send_to(&response.encode(), peer).await.unwrap();
                }
            });

            let mut resolver = Resolver::new(
                CacheStore::new(16, 1, 3600, 300),
                vec![upstream_addr],
                5,
                DnssecValidator::new(true),
                false,
                30,
            )
            .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
            Arc::get_mut(&mut resolver.inner).unwrap().query_timeout = Duration::from_millis(30);
            let name = DnsName::from_str("must-not-synthesize.example.test").unwrap();
            let response = resolver
                .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, true)
                .await;
            assert_eq!(response.header.rcode, Rcode::ServFail);
            assert!(response.answers.is_empty());
            server.await.unwrap();
            assert!(requests.load(Ordering::SeqCst) >= 1);
        }
    }

    #[tokio::test]
    async fn rfc6147_dns64_follows_dname_to_terminal_a_record() {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::ResourceRecord;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        let name = DnsName::from_str("host.alias.example.test").unwrap();
        let dname_owner = DnsName::from_str("alias.example.test").unwrap();
        let dname_target = DnsName::from_str("mapped.example.test").unwrap();
        let mut dname_rdata = Vec::new();
        dname_target.encode(&mut dname_rdata);
        let dname = ResourceRecord {
            name: dname_owner.clone(),
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl: 180,
            rdata: RData::Raw {
                type_code: 39,
                data: dname_rdata,
            },
        };
        let overflow_owner = DnsName::from_str("alias-overflow.example.test").unwrap();
        let mut overflow_name_labels = vec!["a".repeat(63), "b".repeat(63)];
        overflow_name_labels.extend(overflow_owner.labels().iter().cloned());
        let overflow_name = DnsName::from_labels(&overflow_name_labels).unwrap();
        let overflow_target = DnsName::from_labels(&[
            "c".repeat(63),
            "d".repeat(63),
            "target".to_owned(),
            "test".to_owned(),
        ])
        .unwrap();
        let mut overflow_rdata = Vec::new();
        overflow_target.encode(&mut overflow_rdata);
        let overflow_dname = ResourceRecord {
            name: overflow_owner,
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl: 180,
            rdata: RData::Raw {
                type_code: 39,
                data: overflow_rdata,
            },
        };
        let malformed_owner = DnsName::from_str("alias-malformed.example.test").unwrap();
        let malformed_name = DnsName::from_str("host.alias-malformed.example.test").unwrap();
        let malformed_dname = ResourceRecord {
            name: malformed_owner,
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl: 180,
            rdata: RData::Raw {
                type_code: 39,
                data: vec![0xc0, 0x00],
            },
        };

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = requests.clone();
        let server_name = name.clone();
        let server_dname = dname.clone();
        let server_dname_target = DnsName::from_str("host.mapped.example.test").unwrap();
        let server_overflow_name = overflow_name.clone();
        let server_overflow_dname = overflow_dname.clone();
        let server_malformed_name = malformed_name.clone();
        let server_malformed_dname = malformed_dname.clone();
        let upstream_task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..7 {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                server_requests.fetch_add(1, Ordering::SeqCst);
                let question = query.questions[0].clone();
                let answers = if question.name == server_name {
                    vec![server_dname.clone()]
                } else if question.name == server_overflow_name {
                    vec![server_overflow_dname.clone()]
                } else if question.name == server_malformed_name {
                    vec![server_malformed_dname.clone()]
                } else if question.name == server_dname_target {
                    vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::A("192.0.2.77".parse().unwrap()),
                    }]
                } else {
                    panic!("unexpected DNS64 upstream query: {}", question.name);
                };
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers,
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            CacheStore::new(32, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
        let response = resolver
            .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(
            response
                .answers
                .iter()
                .any(|record| { record.rtype == RecordType::DNAME && record.name == dname_owner })
        );
        assert!(response.answers.iter().any(|record| {
            record.rtype == RecordType::CNAME
                && record.name == name
                && record.rdata
                    == RData::CNAME(DnsName::from_str("host.mapped.example.test").unwrap())
        }));
        assert!(response.answers.iter().any(|record| {
            record.rtype == RecordType::AAAA
                && record.name == DnsName::from_str("host.mapped.example.test").unwrap()
                && record.rdata == RData::AAAA("64:ff9b::c000:24d".parse().unwrap())
        }));
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        let overflow_response = resolver
            .resolve(&overflow_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(overflow_response.header.rcode, Rcode::YxDomain);
        let malformed_response = resolver
            .resolve(&malformed_name, RecordType::AAAA, RecordClass::IN, false)
            .await;
        assert_eq!(malformed_response.header.rcode, Rcode::ServFail);
        assert!(malformed_response.answers.is_empty());
        upstream_task.await.unwrap();
    }

    #[test]
    fn dns64_dname_substitution_rejects_overflow_and_malformed_rdata() {
        let owner = DnsName::from_str("alias.test").unwrap();
        let mut qname_labels = vec!["a".repeat(63), "b".repeat(63)];
        qname_labels.extend(owner.labels().iter().cloned());
        let qname = DnsName::from_labels(&qname_labels).unwrap();
        let target = DnsName::from_labels(&[
            "c".repeat(63),
            "d".repeat(63),
            "target".to_owned(),
            "test".to_owned(),
        ])
        .unwrap();
        let mut target_wire = Vec::new();
        target.encode(&mut target_wire);
        let oversized = ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: 39,
                data: target_wire,
            },
        };
        assert!(matches!(
            dname_target(&qname, &oversized),
            Err(DnameTargetError::NameTooLong)
        ));

        let malformed = ResourceRecord {
            rdata: RData::Raw {
                type_code: 39,
                data: vec![0xc0, 0x00],
            },
            ..oversized
        };
        assert!(matches!(
            dname_target(&qname, &malformed),
            Err(DnameTargetError::Malformed)
        ));
    }

    #[test]
    fn test_resolver_creation() {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(true);
        let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);
        assert!(resolver.inner.forwarders.is_empty());
        assert_eq!(resolver.inner.root_hints.len(), 13);
    }

    #[tokio::test]
    async fn dnssec_key_cache_has_a_fixed_capacity() {
        let resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let expires_at = Instant::now() + Duration::from_secs(60);
        for index in 0..=DNSSEC_KEY_CACHE_CAPACITY {
            let zone = DnsName::from_str(&format!("z{index}.test")).unwrap();
            resolver.cache_zone_keys(zone, Vec::new(), expires_at).await;
        }
        assert_eq!(
            resolver.inner.dnssec_keys.read().await.len(),
            DNSSEC_KEY_CACHE_CAPACITY
        );
    }

    /// Regression: cache_response was filtering out CNAME-target records via
    /// the bailiwick check, leaving only the CNAME in cache. Subsequent
    /// lookups returned CNAME-only and clients (pkg(8) / libfetch) treated
    /// the host as having no address.
    #[test]
    fn test_cache_response_keeps_cname_chain() {
        use crate::cache::entry::CacheKey;
        use crate::protocol::header::Header;
        use crate::protocol::message::Message;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
        use std::net::Ipv4Addr;

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(false);
        let resolver = Resolver::new(cache.clone(), vec![], 30, validator, true, 30);

        let qname = DnsName::from_str("pkg.freebsd.org").unwrap();
        let target = DnsName::from_str("pkgmir.geo.freebsd.org").unwrap();
        let response = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 2,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![
                ResourceRecord {
                    name: qname.clone(),
                    rtype: RecordType::CNAME,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::CNAME(target.clone()),
                },
                ResourceRecord {
                    name: target.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(163, 237, 194, 42)),
                },
            ],
            authority: vec![],
            additional: vec![],
            edns: None,
        };

        let key = CacheKey::new(qname.clone(), RecordType::A, RecordClass::IN);
        resolver.cache_response(&key, &response, ValidationStatus::Insecure, false);

        let entry = cache.lookup(&key).expect("entry should be cached");
        assert_eq!(
            entry.answers.len(),
            2,
            "both CNAME and chained A must be cached"
        );
        assert!(
            entry
                .answers
                .iter()
                .any(|rr| matches!(rr.rdata, RData::A(_))),
            "chained A record must survive bailiwick filtering"
        );
    }

    #[test]
    fn cache_response_skips_admission_work_when_byte_budget_is_zero() {
        use crate::cache::entry::CacheKey;
        use crate::protocol::header::Header;
        use crate::protocol::message::Message;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
        use std::net::Ipv4Addr;

        let cache = CacheStore::with_memory_limit(100, 0, 86400, 300);
        let resolver = Resolver::new(
            cache.clone(),
            vec![],
            30,
            DnssecValidator::new(false),
            true,
            30,
        );
        let name = DnsName::from_str("zero-cache.example.").unwrap();
        let response = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![ResourceRecord {
                name: name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            }],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        let key = CacheKey::new(name, RecordType::A, RecordClass::IN);

        resolver.cache_response(&key, &response, ValidationStatus::Insecure, false);

        let stats = cache.stats();
        assert_eq!(stats.entries, 0);
        assert_eq!(stats.estimated_bytes, 0);
        assert_eq!(stats.rejected_admissions, 0);
    }

    /// Cached positive answers should ship without authority/additional —
    /// stubs never use them and carrying NS / glue fills UDP budget for
    /// nothing.
    #[test]
    fn build_cached_response_drops_authority_and_additional_on_positive() {
        use crate::cache::entry::CacheEntry;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
        use std::net::Ipv4Addr;

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(false);
        let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);

        let qname = DnsName::from_str("www.example.com").unwrap();
        let entry = CacheEntry {
            answers: vec![ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
            }],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("example.com").unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::NS(DnsName::from_str("ns.example.com").unwrap()),
            }],
            additional: vec![ResourceRecord {
                name: DnsName::from_str("ns.example.com").unwrap(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            }],
            negative: false,
            negative_rcode: Rcode::NoError,
            validation_status: None,
            dns64_synthesized: false,
            dnssec_ok: false,
            signatures_expire_at: None,
            trust_anchor_fingerprint: 0,
            original_ttl: 300,
            inserted_at: std::time::Instant::now(),
            wire: std::sync::OnceLock::new(),
            wire_without_dnssec: std::sync::OnceLock::new(),
            accounted_bytes: 0,
        };

        let msg = resolver.build_cached_response(&qname, RecordType::A, RecordClass::IN, &entry);
        assert_eq!(msg.answers.len(), 1);
        assert!(
            msg.authority.is_empty(),
            "positive response must drop authority"
        );
        assert!(
            msg.additional.is_empty(),
            "positive response must drop additional"
        );
    }

    /// Negative cached responses need the SOA in authority so downstream
    /// stubs can do negative caching per RFC 2308. Additional still gets
    /// dropped.
    #[test]
    fn build_cached_response_keeps_authority_on_negative() {
        use crate::cache::entry::CacheEntry;
        use crate::protocol::rdata::{RData, SoaData};
        use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(false);
        let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);

        let qname = DnsName::from_str("nope.example.com").unwrap();
        let entry = CacheEntry {
            answers: vec![],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("example.com").unwrap(),
                rtype: RecordType::SOA,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::SOA(SoaData {
                    mname: DnsName::from_str("ns.example.com").unwrap(),
                    rname: DnsName::from_str("admin.example.com").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                }),
            }],
            additional: vec![],
            negative: true,
            negative_rcode: Rcode::NxDomain,
            validation_status: None,
            dns64_synthesized: false,
            dnssec_ok: false,
            signatures_expire_at: None,
            trust_anchor_fingerprint: 0,
            original_ttl: 300,
            inserted_at: std::time::Instant::now(),
            wire: std::sync::OnceLock::new(),
            wire_without_dnssec: std::sync::OnceLock::new(),
            accounted_bytes: 0,
        };

        let msg = resolver.build_cached_response(&qname, RecordType::A, RecordClass::IN, &entry);
        assert!(msg.answers.is_empty());
        assert_eq!(
            msg.authority.len(),
            1,
            "negative response must keep SOA for RFC 2308"
        );
        assert!(matches!(msg.authority[0].rdata, RData::SOA(_)));
        assert!(msg.additional.is_empty());
    }

    /// Forged-response fixtures for the DNSSEC fail-open findings
    /// DNSSEC-A-1 to A-8 and A-10. Each forged shape is answered by a fake
    /// forwarder under a signed root -> example. hierarchy: a client without
    /// CD must get SERVFAIL, and a client with CD must still get the data
    /// (RFC 4035 sections 3.2.2 and 5.5).
    mod fail_closed {
        use super::*;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SoaData;
        use crate::protocol::record::Question;
        use ring::signature::Ed25519KeyPair;
        use tokio::net::UdpSocket;

        #[derive(Clone, Default)]
        struct Fixture {
            rcode: Option<Rcode>,
            answers: Vec<ResourceRecord>,
            authority: Vec<ResourceRecord>,
        }

        type Fixtures = Arc<std::sync::Mutex<HashMap<(DnsName, RecordType), Fixture>>>;

        struct Zone {
            name: DnsName,
            key: DnskeyData,
            pair: Ed25519KeyPair,
        }

        fn name(text: &str) -> DnsName {
            DnsName::from_str(text).unwrap()
        }

        fn a(owner: &str, address: &str, ttl: u32) -> ResourceRecord {
            ResourceRecord {
                name: name(owner),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl,
                rdata: RData::A(address.parse().unwrap()),
            }
        }

        fn soa(zone: &str) -> ResourceRecord {
            ResourceRecord {
                name: name(zone),
                rtype: RecordType::SOA,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::SOA(SoaData {
                    mname: name(&format!("ns.{zone}")),
                    rname: name(&format!("hostmaster.{zone}")),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 60,
                }),
            }
        }

        fn zone(text: &str, seed: u8) -> Zone {
            let (key, pair) = test_dnskey_pair(seed, 257);
            Zone {
                name: name(text),
                key,
                pair,
            }
        }

        fn with_algorithm(signature: &ResourceRecord, algorithm: u8) -> ResourceRecord {
            let mut changed = signature.clone();
            let RData::Raw { data, .. } = &mut changed.rdata else {
                unreachable!("test signatures are raw RDATA");
            };
            data[2] = algorithm;
            changed
        }

        /// Root (Ed25519 anchor) signs `example.` (secure) and proves
        /// `unsigned.` is an insecure delegation.
        struct Hierarchy {
            now: u32,
            root: Zone,
            example: Zone,
            fixtures: Fixtures,
        }

        impl Hierarchy {
            fn new() -> Self {
                let now = unix_time().unwrap();
                let root = zone(".", 101);
                let example = zone("example", 102);
                let hierarchy = Self {
                    now,
                    root,
                    example,
                    fixtures: Arc::new(std::sync::Mutex::new(HashMap::new())),
                };
                let root_keys = vec![test_dnskey_record(
                    &hierarchy.root.name,
                    &hierarchy.root.key,
                )];
                hierarchy.answer(
                    ".",
                    RecordType::DNSKEY,
                    hierarchy.signed(&root_keys, &hierarchy.root),
                );
                let ds = vec![test_ds_record(
                    &hierarchy.example.name,
                    &hierarchy.example.key,
                )];
                hierarchy.answer(
                    "example",
                    RecordType::DS,
                    hierarchy.signed(&ds, &hierarchy.root),
                );
                let example_keys = vec![test_dnskey_record(
                    &hierarchy.example.name,
                    &hierarchy.example.key,
                )];
                hierarchy.answer(
                    "example",
                    RecordType::DNSKEY,
                    hierarchy.signed(&example_keys, &hierarchy.example),
                );
                // RFC 4035 section 5.2: the root's signed NSEC proves that
                // unsigned. is a delegation without DS.
                let unsigned_nsec = vec![test_nsec_record("unsigned", ".", &[2, 46, 47])];
                hierarchy.nodata(
                    "unsigned",
                    RecordType::DS,
                    hierarchy.signed(&unsigned_nsec, &hierarchy.root),
                );
                // www.example exists and is not a delegation.
                let www_nsec = vec![test_nsec_record("www.example", "example", &[1, 46, 47])];
                hierarchy.nodata(
                    "www.example",
                    RecordType::DS,
                    hierarchy.signed(&www_nsec, &hierarchy.example),
                );
                let www = vec![a("www.example", "192.0.2.80", 60)];
                hierarchy.answer(
                    "www.example",
                    RecordType::A,
                    hierarchy.signed(&www, &hierarchy.example),
                );
                hierarchy.answer(
                    "x.unsigned",
                    RecordType::A,
                    vec![a("x.unsigned", "192.0.2.99", 60)],
                );
                hierarchy
            }

            fn signed(&self, rrset: &[ResourceRecord], zone: &Zone) -> Vec<ResourceRecord> {
                let mut records = rrset.to_vec();
                records.push(test_sign_rrset(
                    rrset, &zone.name, &zone.key, &zone.pair, self.now,
                ));
                records
            }

            fn set(&self, owner: &str, qtype: RecordType, fixture: Fixture) {
                self.fixtures
                    .lock()
                    .unwrap()
                    .insert((name(owner), qtype), fixture);
            }

            fn answer(&self, owner: &str, qtype: RecordType, answers: Vec<ResourceRecord>) {
                self.set(
                    owner,
                    qtype,
                    Fixture {
                        answers,
                        ..Fixture::default()
                    },
                );
            }

            fn nodata(&self, owner: &str, qtype: RecordType, authority: Vec<ResourceRecord>) {
                self.set(
                    owner,
                    qtype,
                    Fixture {
                        authority,
                        ..Fixture::default()
                    },
                );
            }

            fn nxdomain(&self, owner: &str, qtype: RecordType, authority: Vec<ResourceRecord>) {
                self.set(
                    owner,
                    qtype,
                    Fixture {
                        rcode: Some(Rcode::NxDomain),
                        authority,
                        ..Fixture::default()
                    },
                );
            }

            /// Replace the RRSIG served with an RRset by a copy that claims
            /// another algorithm (an on-path forgery: the RRSIG is unsigned).
            fn forge_signature_algorithm(&self, owner: &str, qtype: RecordType, algorithm: u8) {
                let mut fixtures = self.fixtures.lock().unwrap();
                let fixture = fixtures.get_mut(&(name(owner), qtype)).unwrap();
                for record in fixture.answers.iter_mut() {
                    if record.rtype == RecordType::RRSIG {
                        *record = with_algorithm(record, algorithm);
                    }
                }
            }

            async fn serve(&self) -> (SocketAddr, tokio::task::JoinHandle<()>) {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let address = udp.local_addr().unwrap();
                let fixtures = self.fixtures.clone();
                let task = tokio::spawn(async move {
                    let mut packet = [0u8; 4096];
                    loop {
                        let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                        let query = Message::decode(&packet[..length]).unwrap();
                        let question = query.questions.first().unwrap().clone();
                        let fixture = fixtures
                            .lock()
                            .unwrap()
                            .get(&(question.name.clone(), question.qtype))
                            .cloned()
                            .unwrap_or_default();
                        let response = Message {
                            header: Header {
                                id: query.header.id,
                                qr: true,
                                opcode: Opcode::Query,
                                aa: false,
                                tc: false,
                                rd: query.header.rd,
                                ra: true,
                                ad: false,
                                cd: query.header.cd,
                                rcode: fixture.rcode.unwrap_or(Rcode::NoError),
                                qd_count: 1,
                                an_count: fixture.answers.len() as u16,
                                ns_count: fixture.authority.len() as u16,
                                ar_count: 0,
                            },
                            questions: vec![Question {
                                name: question.name,
                                qtype: question.qtype,
                                qclass: question.qclass,
                            }],
                            answers: fixture.answers,
                            authority: fixture.authority,
                            additional: vec![],
                            edns: None,
                        };
                        udp.send_to(&response.encode(), peer).await.unwrap();
                    }
                });
                (address, task)
            }

            fn resolver(&self, forwarder: SocketAddr, cache: CacheStore) -> Resolver {
                let mut resolver = Resolver::new(
                    cache,
                    vec![forwarder],
                    16,
                    DnssecValidator::new(true),
                    false,
                    30,
                );
                Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
                    vec![test_root_anchor(&self.root.key)];
                resolver
            }

            /// Resolve with a fresh resolver, so a CD answer never comes
            /// from a cache filled by a validated query.
            async fn resolve(&self, qname: &str, qtype: RecordType, cd: bool) -> Message {
                let (forwarder, task) = self.serve().await;
                let resolver = self.resolver(forwarder, CacheStore::new(100, 0, 3600, 300));
                let response = resolver
                    .resolve(&name(qname), qtype, RecordClass::IN, cd)
                    .await;
                task.abort();
                response
            }

            /// RFC 4035 section 5.5: SERVFAIL without CD; the data with CD.
            async fn assert_fails_closed(&self, qname: &str, qtype: RecordType, label: &str) {
                let validated = self.resolve(qname, qtype, false).await;
                assert_eq!(validated.header.rcode, Rcode::ServFail, "{label}: CD=0");
                assert!(!validated.header.ad, "{label}: CD=0");
                assert!(validated.answers.is_empty(), "{label}: CD=0");
                let unchecked = self.resolve(qname, qtype, true).await;
                assert_ne!(unchecked.header.rcode, Rcode::ServFail, "{label}: CD=1");
                assert!(!unchecked.header.ad, "{label}: CD=1");
            }
        }

        fn forged_www(hierarchy: &Hierarchy, extra_answers: Vec<ResourceRecord>) {
            let mut answers = vec![a("www.example", "192.0.2.66", 60)];
            answers.extend(extra_answers);
            hierarchy.answer("www.example", RecordType::A, answers);
        }

        fn has_address(response: &Message, address: &str) -> bool {
            response.answers.iter().any(
                |record| matches!(&record.rdata, RData::A(found) if found.to_string() == address),
            )
        }

        /// Controls: a genuine Secure answer, a genuine answer below an
        /// authenticated insecure delegation, and genuine signed negative
        /// answers still validate after the fail-closed changes.
        #[tokio::test]
        async fn genuine_secure_insecure_and_negative_answers_still_validate() {
            let hierarchy = Hierarchy::new();
            let secure = hierarchy.resolve("www.example", RecordType::A, false).await;
            assert_eq!(secure.header.rcode, Rcode::NoError);
            assert!(secure.header.ad, "the signed answer is Secure");
            assert!(has_address(&secure, "192.0.2.80"));

            let insecure = hierarchy.resolve("x.unsigned", RecordType::A, false).await;
            assert_eq!(insecure.header.rcode, Rcode::NoError);
            assert!(
                !insecure.header.ad,
                "an authenticated insecure delegation has no AD"
            );
            assert!(has_address(&insecure, "192.0.2.99"));

            // Genuine NXDOMAIN: example. -> www.example. covers nx.example and
            // the wildcard *.example.
            let apex_nsec = vec![test_nsec_record(
                "example",
                "www.example",
                &[2, 6, 46, 47, 48],
            )];
            let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
            authority.extend(hierarchy.signed(&apex_nsec, &hierarchy.example));
            hierarchy.nxdomain("nx.example", RecordType::A, authority);
            let nxdomain = hierarchy.resolve("nx.example", RecordType::A, false).await;
            assert_eq!(nxdomain.header.rcode, Rcode::NxDomain);
            assert!(nxdomain.header.ad, "a complete signed NSEC proof is Secure");

            // Genuine NODATA at an empty non-terminal: a.example. ->
            // z.branch.example. spans branch.example.
            let ent_nsec = vec![test_nsec_record(
                "a.example",
                "z.branch.example",
                &[1, 46, 47],
            )];
            let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
            authority.extend(hierarchy.signed(&ent_nsec, &hierarchy.example));
            hierarchy.nodata("branch.example", RecordType::TXT, authority);
            let nodata = hierarchy
                .resolve("branch.example", RecordType::TXT, false)
                .await;
            assert_eq!(nodata.header.rcode, Rcode::NoError);
            assert!(
                nodata.header.ad,
                "NODATA at an empty non-terminal is Secure"
            );
        }

        /// DNSSEC-A-2: one NSEC in the authority section used to stop
        /// validation before any signature was checked.
        #[tokio::test]
        async fn nsec_in_authority_cannot_carry_a_forged_answer() {
            let hierarchy = Hierarchy::new();
            hierarchy.set(
                "www.example",
                RecordType::A,
                Fixture {
                    answers: vec![a("www.example", "192.0.2.66", 60)],
                    authority: vec![test_nsec_record("www.example", "example", &[1, 46, 47])],
                    ..Fixture::default()
                },
            );
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "NSEC-in-authority decoy")
                .await;
            let unchecked = hierarchy.resolve("www.example", RecordType::A, true).await;
            assert!(has_address(&unchecked, "192.0.2.66"));
        }

        /// DNSSEC-A-1: an RRSIG with an algorithm the resolver does not
        /// implement used to make the answer Indeterminate, which was served.
        #[tokio::test]
        async fn unknown_algorithm_rrsig_cannot_carry_a_forged_answer() {
            let hierarchy = Hierarchy::new();
            let genuine =
                hierarchy.signed(&[a("www.example", "192.0.2.80", 60)], &hierarchy.example);
            forged_www(&hierarchy, vec![with_algorithm(&genuine[1], 253)]);
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "unknown-algorithm RRSIG")
                .await;
        }

        /// DNSSEC-A-1: an RRSIG whose signer is the owner name (not a zone
        /// apex) used to end in NotDelegation, mapped to Indeterminate.
        #[tokio::test]
        async fn rrsig_whose_signer_is_its_owner_cannot_carry_a_forged_answer() {
            let hierarchy = Hierarchy::new();
            let attacker = zone("www.example", 103);
            let forged = vec![a("www.example", "192.0.2.66", 60)];
            hierarchy.answer(
                "www.example",
                RecordType::A,
                hierarchy.signed(&forged, &attacker),
            );
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "signer equal to owner")
                .await;
        }

        /// DNSSEC-A-1: an unsigned NSEC in a negative answer used to be
        /// Indeterminate, so NXDOMAIN could be forged for any signed name.
        #[tokio::test]
        async fn unsigned_nsec_cannot_forge_nxdomain_in_a_signed_zone() {
            let hierarchy = Hierarchy::new();
            hierarchy.nxdomain(
                "www.example",
                RecordType::A,
                vec![
                    soa("example"),
                    test_nsec_record("example", "zzz.example", &[2, 6, 46, 47, 48]),
                ],
            );
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "unsigned NSEC NXDOMAIN")
                .await;
        }

        /// DNSSEC-A-1 (RFC 6840 section 4.1): a genuine parent-side
        /// delegation NSEC cannot prove a name error below the cut; it used
        /// to be Unsupported, hence Indeterminate and served.
        #[tokio::test]
        async fn ancestor_delegation_nsec_cannot_forge_nxdomain_below_the_cut() {
            let hierarchy = Hierarchy::new();
            let delegation_nsec = vec![test_nsec_record(
                "child.example",
                "www.example",
                &[2, 46, 47],
            )];
            let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
            authority.extend(hierarchy.signed(&delegation_nsec, &hierarchy.example));
            hierarchy.nxdomain("host.child.example", RecordType::A, authority);
            hierarchy
                .assert_fails_closed(
                    "host.child.example",
                    RecordType::A,
                    "ancestor delegation NSEC",
                )
                .await;
        }

        /// DNSSEC-A-3: the first unsigned RRset that was provably insecure
        /// used to return Insecure for the whole response.
        #[tokio::test]
        async fn insecure_decoy_rrset_does_not_vouch_for_a_forged_answer() {
            let hierarchy = Hierarchy::new();
            hierarchy.answer(
                "www.example",
                RecordType::A,
                vec![
                    a("x.unsigned", "192.0.2.99", 60),
                    a("www.example", "192.0.2.66", 60),
                ],
            );
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "insecure decoy RRset first")
                .await;
            let unchecked = hierarchy.resolve("www.example", RecordType::A, true).await;
            assert!(has_address(&unchecked, "192.0.2.66"));
        }

        /// DNSSEC-A-4: an RRSIG copied with algorithm 5 or 7 on the root
        /// DNSKEY, the DS or the child DNSKEY RRset used to downgrade the
        /// zone to Insecure, after which an unsigned forged answer was
        /// served. The algorithm field of an RRSIG is not authenticated.
        #[tokio::test]
        async fn forged_legacy_algorithm_rrsig_on_chain_material_cannot_downgrade_the_zone() {
            for (owner, qtype) in [
                (".", RecordType::DNSKEY),
                ("example", RecordType::DS),
                ("example", RecordType::DNSKEY),
            ] {
                for algorithm in [5, 7] {
                    let hierarchy = Hierarchy::new();
                    hierarchy.forge_signature_algorithm(owner, qtype, algorithm);
                    forged_www(&hierarchy, vec![]);
                    hierarchy
                        .assert_fails_closed(
                            "www.example",
                            RecordType::A,
                            &format!("algorithm {algorithm} RRSIG over {owner} {qtype}"),
                        )
                        .await;
                }
            }
        }

        /// DNSSEC-A-5: replayed genuine NSECs whose next name is below
        /// branch.example used to prove NXDOMAIN, with AD, for
        /// z.branch.example, a name that exists.
        #[tokio::test]
        async fn replayed_empty_non_terminal_nsec_cannot_deny_an_existing_name() {
            let hierarchy = Hierarchy::new();
            let apex_nsec = vec![test_nsec_record(
                "example",
                "a.example",
                &[2, 6, 46, 47, 48],
            )];
            let ent_nsec = vec![test_nsec_record(
                "a.example",
                "z.branch.example",
                &[1, 46, 47],
            )];
            let mut replayed = hierarchy.signed(&[soa("example")], &hierarchy.example);
            replayed.extend(hierarchy.signed(&apex_nsec, &hierarchy.example));
            replayed.extend(hierarchy.signed(&ent_nsec, &hierarchy.example));
            hierarchy.nxdomain("z.branch.example", RecordType::A, replayed);
            hierarchy
                .assert_fails_closed("z.branch.example", RecordType::A, "replayed ENT NSEC")
                .await;

            // Control: the same signed NSEC proves a name that really does
            // not exist below the empty non-terminal.
            let mut genuine = hierarchy.signed(&[soa("example")], &hierarchy.example);
            genuine.extend(hierarchy.signed(&ent_nsec, &hierarchy.example));
            hierarchy.nxdomain("m.branch.example", RecordType::A, genuine);
            let control = hierarchy
                .resolve("m.branch.example", RecordType::A, false)
                .await;
            assert_eq!(control.header.rcode, Rcode::NxDomain);
            assert!(control.header.ad);
        }

        /// A DNSKEY with an arbitrary Ed25519 public key whose key tag is
        /// `tag` (the last two public-key octets are solved for it).
        fn colliding_key(seed: u16, tag: u16) -> DnskeyData {
            let mut key = DnskeyData {
                flags: 256,
                protocol: 3,
                algorithm: crate::dnssec::algorithms::Algorithm::Ed25519,
                public_key: (0..32)
                    .map(|index| (seed as usize * 31 + index * 7) as u8)
                    .collect(),
            };
            for value in 0..=u16::MAX {
                key.public_key[30] = (value >> 8) as u8;
                key.public_key[31] = value as u8;
                if key.key_tag() == tag {
                    return key;
                }
            }
            unreachable!("every key tag is reachable by the last two octets")
        }

        /// DNSSEC-A-6 (KeyTrap class, CVE-2023-50387): a signed zone that
        /// publishes many DNSKEYs sharing one key tag, and an answer with
        /// many RRSIGs claiming that tag, used to cost RRSIGs x keys
        /// signature verifications. Validation now stops at the per-response
        /// failure limit, answers SERVFAIL with EDE 6, and does it quickly.
        #[tokio::test]
        async fn keytrap_colliding_key_tags_fail_closed_within_the_work_limit() {
            const COLLIDING_KEYS: u16 = 24;
            const FORGED_RRSIGS: u8 = 24;
            let hierarchy = Hierarchy::new();
            let trap = zone("trap", 104);
            let tag = trap.key.key_tag();
            let ds = vec![test_ds_record(&trap.name, &trap.key)];
            hierarchy.answer(
                "trap",
                RecordType::DS,
                hierarchy.signed(&ds, &hierarchy.root),
            );
            let mut keys = vec![test_dnskey_record(&trap.name, &trap.key)];
            keys.extend(
                (0..COLLIDING_KEYS)
                    .map(|seed| test_dnskey_record(&trap.name, &colliding_key(seed, tag))),
            );
            hierarchy.answer("trap", RecordType::DNSKEY, hierarchy.signed(&keys, &trap));
            let address = vec![a("www.trap", "192.0.2.104", 60)];
            let genuine =
                test_sign_rrset(&address, &trap.name, &trap.key, &trap.pair, hierarchy.now);
            let mut answer = address.clone();
            answer.extend((0..FORGED_RRSIGS).map(|index| {
                let mut forged = genuine.clone();
                let RData::Raw { data, .. } = &mut forged.rdata else {
                    unreachable!();
                };
                *data.last_mut().unwrap() ^= index | 1;
                forged
            }));
            hierarchy.answer("www.trap", RecordType::A, answer);

            let (forwarder, task) = hierarchy.serve().await;
            let resolver = hierarchy.resolver(forwarder, CacheStore::new(100, 0, 3600, 300));
            let budget = Arc::new(chain::ValidationBudget::default());
            let started = Instant::now();
            let response = chain::with_observed_validation_budget(
                budget.clone(),
                resolver.resolve(&name("www.trap"), RecordType::A, RecordClass::IN, false),
            )
            .await;
            let elapsed = started.elapsed();
            task.abort();

            assert_eq!(response.header.rcode, Rcode::ServFail);
            assert!(response.answers.is_empty());
            let ede = response
                .edns
                .as_ref()
                .and_then(|edns| {
                    edns.options.iter().find(|option| {
                        option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR
                    })
                })
                .expect("the work-limit SERVFAIL carries an Extended DNS Error");
            assert_eq!(&ede.data[..2], &6u16.to_be_bytes());
            assert_eq!(&ede.data[2..], VALIDATION_LIMIT_EDE_TEXT.as_bytes());
            // Root DNSKEY, trap DS and trap DNSKEY verify once each; the
            // answer then stops at the failure limit of 16. The bound is a
            // literal so that raising any limit fails this test.
            let bound = 3 + 16 + 1;
            assert!(
                budget.verifications() <= bound,
                "{} verifications for {} RRSIGs x {} colliding keys (bound {bound})",
                budget.verifications(),
                FORGED_RRSIGS,
                COLLIDING_KEYS + 1
            );
            assert!(
                elapsed < Duration::from_secs(5),
                "validation took {elapsed:?}"
            );

            let unchecked = hierarchy.resolve("www.trap", RecordType::A, true).await;
            assert_eq!(unchecked.header.rcode, Rcode::NoError);
        }

        /// REC-005: adversarial Bogus and Indeterminate DNSSEC matrix verifying
        /// fail-closed rejection (SERVFAIL, AD=0) and CD=1 bypass discipline
        /// across tampered RDATA, expired RRSIG, future-inception RRSIG,
        /// stripped signatures, broken DS->DNSKEY digest, revoked KSK, and
        /// provably insecure delegation (AD=0, NOERROR).
        #[tokio::test]
        async fn rec005_adversarial_bogus_and_indeterminate_validation_matrix() {
            // 1. Tampered A RDATA after signing -> Bogus (SERVFAIL, AD=0); CD=1 returns answer with AD=0.
            {
                let hierarchy = Hierarchy::new();
                let mut signed =
                    hierarchy.signed(&[a("www.example", "192.0.2.80", 60)], &hierarchy.example);
                signed[0] = a("www.example", "192.0.2.66", 60);
                hierarchy.answer("www.example", RecordType::A, signed);
                hierarchy
                    .assert_fails_closed("www.example", RecordType::A, "tampered A RDATA")
                    .await;
                let cd_resp = hierarchy.resolve("www.example", RecordType::A, true).await;
                assert_eq!(cd_resp.header.rcode, Rcode::NoError);
                assert!(!cd_resp.header.ad, "CD=1 bypass must never set AD=1");
                assert!(has_address(&cd_resp, "192.0.2.66"));
            }

            // 2. Expired RRSIG (expiration in the past) -> Bogus (SERVFAIL, AD=0).
            {
                let hierarchy = Hierarchy::new();
                let rrset = vec![a("www.example", "192.0.2.80", 60)];
                let expired_sig = test_sign_rrset_with_validity(
                    &rrset,
                    &hierarchy.example.name,
                    &hierarchy.example.key,
                    &hierarchy.example.pair,
                    2,
                    hierarchy.now - 7200,
                    hierarchy.now - 3600,
                );
                let mut answer = rrset;
                answer.push(expired_sig);
                hierarchy.answer("www.example", RecordType::A, answer);
                hierarchy
                    .assert_fails_closed("www.example", RecordType::A, "expired RRSIG")
                    .await;
            }

            // 3. Future-inception RRSIG (not yet valid) -> Bogus (SERVFAIL, AD=0).
            {
                let hierarchy = Hierarchy::new();
                let rrset = vec![a("www.example", "192.0.2.80", 60)];
                let future_sig = test_sign_rrset_with_validity(
                    &rrset,
                    &hierarchy.example.name,
                    &hierarchy.example.key,
                    &hierarchy.example.pair,
                    2,
                    hierarchy.now + 3600,
                    hierarchy.now + 7200,
                );
                let mut answer = rrset;
                answer.push(future_sig);
                hierarchy.answer("www.example", RecordType::A, answer);
                hierarchy
                    .assert_fails_closed("www.example", RecordType::A, "future-inception RRSIG")
                    .await;
            }

            // 4. Stripped RRSIG in a signed zone -> Bogus (SERVFAIL, AD=0).
            {
                let hierarchy = Hierarchy::new();
                hierarchy.answer(
                    "www.example",
                    RecordType::A,
                    vec![a("www.example", "192.0.2.80", 60)],
                );
                hierarchy
                    .assert_fails_closed("www.example", RecordType::A, "stripped RRSIG")
                    .await;
            }

            // 5. Broken DS->DNSKEY chain (corrupted DS digest) -> Bogus (SERVFAIL, AD=0).
            {
                let hierarchy = Hierarchy::new();
                let mut bad_ds = test_ds_record(&hierarchy.example.name, &hierarchy.example.key);
                if let RData::Raw { data, .. } = &mut bad_ds.rdata {
                    *data.last_mut().unwrap() ^= 0xff;
                }
                hierarchy.answer(
                    "example",
                    RecordType::DS,
                    hierarchy.signed(&[bad_ds], &hierarchy.root),
                );
                hierarchy
                    .assert_fails_closed("www.example", RecordType::A, "broken DS digest")
                    .await;
            }

            // 6. Revoked child KSK (REVOKE flag 0x0080 set) cannot authenticate zone -> Bogus.
            {
                let hierarchy = Hierarchy::new();
                let mut revoked_key = hierarchy.example.key.clone();
                revoked_key.flags |= 0x0080;
                let revoked_dnskey = test_dnskey_record(&hierarchy.example.name, &revoked_key);
                hierarchy.answer(
                    "example",
                    RecordType::DNSKEY,
                    hierarchy.signed(&[revoked_dnskey], &hierarchy.example),
                );
                hierarchy
                    .assert_fails_closed("www.example", RecordType::A, "revoked child KSK")
                    .await;
            }

            // 7. Authenticated unsigned delegation remains Insecure (NOERROR, AD=0).
            {
                let hierarchy = Hierarchy::new();
                let insecure = hierarchy.resolve("x.unsigned", RecordType::A, false).await;
                assert_eq!(insecure.header.rcode, Rcode::NoError);
                assert!(!insecure.header.ad);
                assert!(has_address(&insecure, "192.0.2.99"));
            }
        }

        /// RFC 4035 section 5: the chain follows DS RRsets at zone cuts. A
        /// signed zone delegated across an empty non-terminal (a.b.example
        /// from example, with b.example an ENT) used to stop at the ENT and
        /// stay Indeterminate; now it validates with AD.
        #[tokio::test]
        async fn signed_zone_delegated_across_an_empty_non_terminal_is_secure() {
            let hierarchy = Hierarchy::new();
            let child = zone("a.b.example", 105);
            let ent_nsec = vec![test_nsec_record(
                "example",
                "a.b.example",
                &[2, 6, 46, 47, 48],
            )];
            hierarchy.nodata(
                "b.example",
                RecordType::DS,
                hierarchy.signed(&ent_nsec, &hierarchy.example),
            );
            let ds = vec![test_ds_record(&child.name, &child.key)];
            hierarchy.answer(
                "a.b.example",
                RecordType::DS,
                hierarchy.signed(&ds, &hierarchy.example),
            );
            let keys = vec![test_dnskey_record(&child.name, &child.key)];
            hierarchy.answer(
                "a.b.example",
                RecordType::DNSKEY,
                hierarchy.signed(&keys, &child),
            );
            let address = vec![a("www.a.b.example", "192.0.2.105", 60)];
            hierarchy.answer(
                "www.a.b.example",
                RecordType::A,
                hierarchy.signed(&address, &child),
            );

            let response = hierarchy
                .resolve("www.a.b.example", RecordType::A, false)
                .await;
            assert_eq!(response.header.rcode, Rcode::NoError);
            assert!(
                response.header.ad,
                "the chain crosses the ENT to the child DS"
            );
            assert!(has_address(&response, "192.0.2.105"));
        }

        /// DNSSEC-A-8, RFC 4035 section 5.3.3: the TTL of validated data is
        /// at most the RRSIG Original TTL and the time left before the
        /// signature expires, on the first answer and on a cache hit.
        #[tokio::test]
        async fn rfc4035_validated_ttl_is_capped_by_original_ttl_and_signature_expiration() {
            let hierarchy = Hierarchy::new();
            // Original TTL 300, served with TTL 86400.
            let signed = vec![a("www.example", "192.0.2.80", 300)];
            let mut answer = hierarchy.signed(&signed, &hierarchy.example);
            for record in &mut answer {
                record.ttl = 86_400;
            }
            hierarchy.answer("www.example", RecordType::A, answer);
            // Original TTL 3600, signature expiring in 120 seconds.
            let expiring = vec![a("short.example", "192.0.2.81", 3600)];
            let mut answer = expiring.clone();
            answer.push(test_sign_rrset_with_validity(
                &expiring,
                &hierarchy.example.name,
                &hierarchy.example.key,
                &hierarchy.example.pair,
                2,
                hierarchy.now - 600,
                hierarchy.now + 120,
            ));
            hierarchy.answer("short.example", RecordType::A, answer);

            let (forwarder, task) = hierarchy.serve().await;
            let resolver = hierarchy.resolver(forwarder, CacheStore::new(100, 0, 86_400, 300));
            for (qname, ceiling) in [("www.example", 300), ("short.example", 120)] {
                for pass in ["miss", "hit"] {
                    let response = resolver
                        .resolve(&name(qname), RecordType::A, RecordClass::IN, false)
                        .await;
                    assert_eq!(response.header.rcode, Rcode::NoError, "{qname} {pass}");
                    assert!(response.header.ad, "{qname} {pass}");
                    for record in &response.answers {
                        assert!(
                            record.ttl <= ceiling,
                            "{qname} {pass}: TTL {} above {ceiling}",
                            record.ttl
                        );
                    }
                }
            }
            task.abort();
        }

        /// DNSSEC-A-8: a cached answer whose RRSIG has expired is fetched and
        /// validated again instead of answering SERVFAIL until its TTL ends.
        #[tokio::test]
        async fn cached_answer_with_an_expired_signature_is_refetched() {
            let hierarchy = Hierarchy::new();
            let (forwarder, task) = hierarchy.serve().await;
            let resolver = hierarchy.resolver(forwarder, CacheStore::new(100, 0, 86_400, 300));
            let stale_rrset = vec![a("www.example", "192.0.2.80", 3600)];
            let mut cached = Message::decode(&[0; 12]).unwrap();
            cached.header.qr = true;
            cached.answers = stale_rrset.clone();
            cached.answers.push(test_sign_rrset_with_validity(
                &stale_rrset,
                &hierarchy.example.name,
                &hierarchy.example.key,
                &hierarchy.example.pair,
                2,
                hierarchy.now - 1200,
                hierarchy.now - 600,
            ));
            cached.header.an_count = cached.answers.len() as u16;
            let key = CacheKey::new(name("www.example"), RecordType::A, RecordClass::IN);
            resolver.cache_response(&key, &cached, ValidationStatus::Secure, false);
            assert!(resolver.inner.cache.lookup(&key).is_some());

            let response = resolver
                .resolve_with_dnssec_ok(
                    &name("www.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                    true,
                )
                .await;
            task.abort();
            assert_eq!(response.header.rcode, Rcode::NoError);
            assert!(response.header.ad, "the refetched answer validates");
            // The served RRSIG is the fresh one, not the expired cached copy.
            let expirations: Vec<u32> = response
                .answers
                .iter()
                .filter_map(|record| match &record.rdata {
                    RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
                        RrsigData::from_rdata(data).map(|sig| sig.sig_expiration)
                    }
                    _ => None,
                })
                .collect();
            assert!(
                !expirations.is_empty()
                    && expirations
                        .iter()
                        .all(|expiration| *expiration > hierarchy.now),
                "an expired cached signature is never served: {expirations:?}"
            );
        }

        /// DNSSEC-A-10, RFC 4035 section 4.7: serve-stale must not return
        /// data that was never validated (cached for a CD=1 client) to a
        /// client that did not set CD. A validated entry is still served.
        #[tokio::test]
        async fn serve_stale_never_returns_unvalidated_data_to_a_validating_client() {
            let hierarchy = Hierarchy::new();
            hierarchy.set(
                "forged.example",
                RecordType::A,
                Fixture {
                    answers: vec![a("forged.example", "192.0.2.66", 60)],
                    authority: vec![test_nsec_record(
                        "forged.example",
                        "www.example",
                        &[1, 46, 47],
                    )],
                    ..Fixture::default()
                },
            );
            let (forwarder, task) = hierarchy.serve().await;
            let cache = CacheStore::new(100, 0, 3600, 300);
            cache.set_stale_window(3600);
            let resolver = hierarchy.resolver(forwarder, cache.clone());

            // A CD=1 client caches the forged, unvalidated answer; a CD=0
            // client caches the genuine, validated one.
            let unchecked = resolver
                .resolve(
                    &name("forged.example"),
                    RecordType::A,
                    RecordClass::IN,
                    true,
                )
                .await;
            assert!(has_address(&unchecked, "192.0.2.66"));
            let validated = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert!(validated.header.ad);

            // Both entries expire, and the upstream starts failing.
            for owner in ["forged.example", "www.example"] {
                let key = CacheKey::new(name(owner), RecordType::A, RecordClass::IN);
                let mut entry = (*cache.lookup_internal(&key).unwrap()).clone();
                entry.inserted_at = std::time::Instant::now() - Duration::from_secs(120);
                entry.wire = Default::default();
                cache.insert_preserving_ttl(key, entry);
                hierarchy.set(
                    owner,
                    RecordType::A,
                    Fixture {
                        rcode: Some(Rcode::ServFail),
                        ..Fixture::default()
                    },
                );
            }

            let forged = resolver
                .resolve(
                    &name("forged.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_eq!(forged.header.rcode, Rcode::ServFail);
            assert!(
                forged.answers.is_empty(),
                "unvalidated stale data must not be served"
            );

            let stale = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            task.abort();
            assert_eq!(stale.header.rcode, Rcode::NoError);
            assert!(
                has_address(&stale, "192.0.2.80"),
                "validated stale data is served"
            );
        }

        /// REC-A-5, RFC 4035 section 4.7, the other serve-stale paths: the
        /// upstream stops answering (transport failure, not an RCODE), and a
        /// second query arrives inside the RFC 8767 recheck interval, where
        /// stale data is served without a refresh. A CD=0 client never gets
        /// the entry stored for a CD=1 client on either query; the validated
        /// entry is served stale, without AD.
        #[tokio::test]
        async fn serve_stale_with_a_dead_upstream_never_returns_unvalidated_data() {
            let hierarchy = Hierarchy::new();
            hierarchy.answer(
                "forged.example",
                RecordType::A,
                vec![a("forged.example", "192.0.2.66", 60)],
            );
            let (forwarder, task) = hierarchy.serve().await;
            let cache = CacheStore::new(100, 0, 3600, 300);
            cache.set_stale_window(3600);
            let mut resolver = hierarchy.resolver(forwarder, cache.clone());
            resolver
                .set_query_timeout(Duration::from_millis(300))
                .unwrap();

            let unchecked = resolver
                .resolve(
                    &name("forged.example"),
                    RecordType::A,
                    RecordClass::IN,
                    true,
                )
                .await;
            assert!(has_address(&unchecked, "192.0.2.66"));
            let validated = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert!(validated.header.ad);

            for owner in ["forged.example", "www.example"] {
                let key = CacheKey::new(name(owner), RecordType::A, RecordClass::IN);
                let mut entry = (*cache.lookup_internal(&key).unwrap()).clone();
                entry.inserted_at = std::time::Instant::now() - Duration::from_secs(120);
                entry.wire = Default::default();
                entry.wire_without_dnssec = Default::default();
                cache.insert_preserving_ttl(key, entry);
            }
            // The upstream goes away: queries fail at the transport.
            task.abort();
            let _ = task.await;

            for attempt in ["first", "recheck interval"] {
                let forged = resolver
                    .resolve(
                        &name("forged.example"),
                        RecordType::A,
                        RecordClass::IN,
                        false,
                    )
                    .await;
                assert_eq!(forged.header.rcode, Rcode::ServFail, "{attempt}");
                assert!(
                    !has_address(&forged, "192.0.2.66"),
                    "{attempt}: unvalidated stale data must not be served"
                );

                let stale = resolver
                    .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                    .await;
                assert_eq!(stale.header.rcode, Rcode::NoError, "{attempt}");
                assert!(has_address(&stale, "192.0.2.80"), "{attempt}");
                assert!(!stale.header.ad, "{attempt}: stale data carries no AD");
            }
        }

        /// REC-004 / A-12, RFC 4035 §5.3.1: an RRSIG signed by an ancestor zone
        /// must not validate RRsets across a known delegated zone cut, a child
        /// zone must not self-sign its own DS, and an ancestor must not sign a
        /// delegated child's SOA.
        #[tokio::test]
        async fn ancestor_signer_cannot_forge_rrset_across_delegated_zone_cut() {
            let hierarchy = Hierarchy::new();
            let child_zone = zone("child.example", 201);
            // Delegate child.example under example (signed DS + DNSKEY).
            let child_ds = vec![test_ds_record(&child_zone.name, &child_zone.key)];
            hierarchy.answer(
                "child.example",
                RecordType::DS,
                hierarchy.signed(&child_ds, &hierarchy.example),
            );
            hierarchy.answer(
                "child.example",
                RecordType::DNSKEY,
                hierarchy.signed(
                    &[test_dnskey_record(&child_zone.name, &child_zone.key)],
                    &child_zone,
                ),
            );
            // Forged A for www.child.example signed with example.'s key instead
            // of child.example.'s key.
            let forged_a = vec![a("www.child.example", "192.0.2.250", 60)];
            hierarchy.answer(
                "www.child.example",
                RecordType::A,
                hierarchy.signed(&forged_a, &hierarchy.example),
            );
            // Forged SOA for child.example signed with example.'s key.
            let forged_soa = vec![soa("child.example")];
            hierarchy.answer(
                "child.example",
                RecordType::SOA,
                hierarchy.signed(&forged_soa, &hierarchy.example),
            );

            let (server, task) = hierarchy.serve().await;
            let cache = CacheStore::new(100, 0, 3600, 300);
            let resolver = hierarchy.resolver(server, cache);

            // Populate child.example's authenticated zone keys so the cut is known.
            let child_keys = resolver
                .authenticated_zone_keys(&name("child.example"), hierarchy.now)
                .await
                .expect("child.example DS/DNSKEY chain authenticates");
            assert!(!child_keys.is_empty());

            // 1. Ancestor-signed A across the child.example zone cut is Bogus.
            let forged = resolver
                .resolve(
                    &name("www.child.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_eq!(
                forged.header.rcode,
                Rcode::ServFail,
                "ancestor signature across delegated zone cut must fail closed"
            );
            assert!(!forged.header.ad);
            let cd = resolver
                .resolve(
                    &name("www.child.example"),
                    RecordType::A,
                    RecordClass::IN,
                    true,
                )
                .await;
            assert_eq!(cd.header.rcode, Rcode::NoError);
            assert!(has_address(&cd, "192.0.2.250"));

            // 2. Ancestor-signed SOA for child.example is Bogus (owner != signer).
            let soa = resolver
                .resolve(
                    &name("child.example"),
                    RecordType::SOA,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_eq!(
                soa.header.rcode,
                Rcode::ServFail,
                "SOA signed by parent zone must be rejected"
            );

            // 3. Direct self-signed DS (owner == signer) is Bogus.
            let self_signed_ds_rrset = vec![test_ds_record(&child_zone.name, &child_zone.key)];
            let self_signed_ds_msg = Message {
                header: Header {
                    id: 7,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: true,
                    ra: true,
                    ad: false,
                    cd: false,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 2,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: name("child.example"),
                    qtype: RecordType::DS,
                    qclass: RecordClass::IN,
                }],
                answers: hierarchy.signed(&self_signed_ds_rrset, &child_zone),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            };
            assert_eq!(
                resolver
                    .validate_response(&name("child.example"), RecordType::DS, &self_signed_ds_msg)
                    .await,
                ValidationStatus::Bogus,
                "child zone must not validate its own DS RRset"
            );

            task.abort();
        }

        /// REC-004: removing or changing the active trust anchors immediately
        /// invalidates cached Secure state without waiting for TTL expiry.
        #[tokio::test]
        async fn cached_secure_entry_loses_ad_when_trust_anchor_changes_or_is_removed() {
            let hierarchy = Hierarchy::new();
            let (server, task) = hierarchy.serve().await;
            let cache = CacheStore::new(100, 0, 3600, 300);
            let mut resolver = Resolver::new(
                cache.clone(),
                vec![server],
                16,
                DnssecValidator::new(true),
                false,
                30,
            );
            Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
                vec![test_root_anchor(&hierarchy.root.key)];

            let secure = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(secure.header.rcode, Rcode::NoError);
            assert!(secure.header.ad, "initial lookup validates as Secure");

            // Case 1: trust anchor removed (empty trust anchors) on the same cache.
            let mut removed_anchor_resolver = Resolver::new(
                cache.clone(),
                vec![server],
                16,
                DnssecValidator::new(true),
                false,
                30,
            );
            Arc::get_mut(&mut removed_anchor_resolver.inner)
                .unwrap()
                .trust_anchors = Vec::new();
            let after_removal = removed_anchor_resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(after_removal.header.rcode, Rcode::NoError);
            assert!(
                !after_removal.header.ad,
                "removing the trust anchor must clear AD on cached Secure entries immediately"
            );

            // Case 2: trust anchor rotated to a different key invalidates the
            // cached validation state, forcing revalidation (which fails with
            // the mismatched anchor).
            let (other_key, _) = test_dnskey_pair(209, 257);
            let mut rotated_resolver = Resolver::new(
                cache,
                vec![server],
                16,
                DnssecValidator::new(true),
                false,
                30,
            );
            Arc::get_mut(&mut rotated_resolver.inner)
                .unwrap()
                .trust_anchors = vec![test_root_anchor(&other_key)];
            let after_rotation = rotated_resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(
                after_rotation.header.rcode,
                Rcode::ServFail,
                "rotating to a non-matching trust anchor must not reuse old Secure cache state"
            );
            assert!(!after_rotation.header.ad);

            task.abort();
        }

        /// REC-004, RFC 4035 §2.2/§5.5: an explicit QTYPE=RRSIG response carries
        /// no covered RRset to authenticate and must never set AD=1.
        #[tokio::test]
        async fn explicit_rrsig_query_never_sets_ad_bit() {
            let hierarchy = Hierarchy::new();
            let www = vec![a("www.example", "192.0.2.80", 60)];
            let sig = test_sign_rrset(
                &www,
                &hierarchy.example.name,
                &hierarchy.example.key,
                &hierarchy.example.pair,
                hierarchy.now,
            );
            hierarchy.answer("www.example", RecordType::RRSIG, vec![sig]);
            let (server, task) = hierarchy.serve().await;
            let cache = CacheStore::new(100, 0, 3600, 300);
            let resolver = hierarchy.resolver(server, cache);

            let response = resolver
                .resolve_with_dnssec_ok(
                    &name("www.example"),
                    RecordType::RRSIG,
                    RecordClass::IN,
                    false,
                    true,
                )
                .await;
            assert_eq!(response.header.rcode, Rcode::NoError);
            assert!(
                !response.header.ad,
                "RRSIG-only response to explicit RRSIG query must never set AD"
            );
            assert!(
                response
                    .answers
                    .iter()
                    .any(|rr| rr.rtype == RecordType::RRSIG)
            );
            task.abort();
        }

        /// REC-003 / A-21, RFC 2308 §7: repeated queries after SERVFAIL are
        /// answered from the bounded failure cache without hammering upstream,
        /// and recover once the failure TTL expires or the cache is flushed.
        #[tokio::test]
        async fn rfc2308_failure_cache_suppresses_repeated_servfail_and_recovers_after_ttl() {
            use std::sync::atomic::Ordering;
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let server_calls = Arc::clone(&calls);
            let server_fail = Arc::clone(&fail_mode);
            let task = tokio::spawn(async move {
                let mut packet = [0u8; 2048];
                loop {
                    let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                    server_calls.fetch_add(1, Ordering::SeqCst);
                    let req = Message::decode(&packet[..len]).unwrap();
                    let q = req.questions[0].clone();
                    let failing = server_fail.load(Ordering::SeqCst);
                    let answers = if failing {
                        Vec::new()
                    } else {
                        vec![a(&q.name.to_dotted(), "192.0.2.210", 60)]
                    };
                    let reply = Message {
                        header: Header {
                            id: req.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: false,
                            tc: false,
                            rd: req.header.rd,
                            ra: true,
                            ad: false,
                            cd: req.header.cd,
                            rcode: if failing {
                                Rcode::ServFail
                            } else {
                                Rcode::NoError
                            },
                            qd_count: 1,
                            an_count: answers.len() as u16,
                            ns_count: 0,
                            ar_count: 0,
                        },
                        questions: vec![q],
                        answers,
                        authority: Vec::new(),
                        additional: Vec::new(),
                        edns: None,
                    };
                    upstream.send_to(&reply.encode(), peer).await.unwrap();
                }
            });

            let cache = CacheStore::new(64, 0, 3600, 300);
            let mut resolver = Resolver::new(
                cache.clone(),
                vec![upstream_addr],
                5,
                DnssecValidator::new(false),
                false,
                30,
            );
            Arc::get_mut(&mut resolver.inner).unwrap().failure_cache_ttl =
                Duration::from_millis(80);
            let target = name("flaky.example");

            let first = resolver
                .resolve(&target, RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(first.header.rcode, Rcode::ServFail);
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            let cached_fail = resolver
                .resolve(&target, RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(cached_fail.header.rcode, Rcode::ServFail);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "failure cache must suppress immediate upstream retry"
            );

            // Cache flush clears the failure cache immediately.
            fail_mode.store(false, Ordering::SeqCst);
            cache.flush();
            let recovered_via_flush = resolver
                .resolve(&target, RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(recovered_via_flush.header.rcode, Rcode::NoError);
            assert!(has_address(&recovered_via_flush, "192.0.2.210"));
            assert_eq!(calls.load(Ordering::SeqCst), 2);

            // Now verify TTL-based expiry recovery on a second name.
            let target2 = name("flaky2.example");
            fail_mode.store(true, Ordering::SeqCst);
            let fail2 = resolver
                .resolve(&target2, RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(fail2.header.rcode, Rcode::ServFail);
            assert_eq!(calls.load(Ordering::SeqCst), 3);

            fail_mode.store(false, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let recovered_via_ttl = resolver
                .resolve(&target2, RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(recovered_via_ttl.header.rcode, Rcode::NoError);
            assert!(has_address(&recovered_via_ttl, "192.0.2.210"));
            assert_eq!(calls.load(Ordering::SeqCst), 4);

            task.abort();
        }

        /// REC-007, RFC 8767 §§4-6: after serving stale during an upstream
        /// outage, recovery refreshes the cache with fresh data and TTL.
        #[tokio::test]
        async fn rfc8767_stale_recovers_when_upstream_returns_fresh_data() {
            use std::sync::atomic::Ordering;
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let server_healthy = Arc::clone(&healthy);
            let task = tokio::spawn(async move {
                let mut packet = [0u8; 2048];
                loop {
                    let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                    let req = Message::decode(&packet[..len]).unwrap();
                    let q = req.questions[0].clone();
                    let is_healthy = server_healthy.load(Ordering::SeqCst);
                    let answers = if is_healthy {
                        vec![a(&q.name.to_dotted(), "192.0.2.222", 120)]
                    } else {
                        Vec::new()
                    };
                    let reply = Message {
                        header: Header {
                            id: req.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: false,
                            tc: false,
                            rd: req.header.rd,
                            ra: true,
                            ad: false,
                            cd: req.header.cd,
                            rcode: if is_healthy {
                                Rcode::NoError
                            } else {
                                Rcode::ServFail
                            },
                            qd_count: 1,
                            an_count: answers.len() as u16,
                            ns_count: 0,
                            ar_count: 0,
                        },
                        questions: vec![q],
                        answers,
                        authority: Vec::new(),
                        additional: Vec::new(),
                        edns: None,
                    };
                    upstream.send_to(&reply.encode(), peer).await.unwrap();
                }
            });

            let cache = CacheStore::new(64, 0, 3600, 300);
            cache.set_stale_window(300);
            let target = name("recover.example");
            let mut expired_entry = CacheEntry::new(
                vec![a("recover.example", "192.0.2.111", 60)],
                Vec::new(),
                Vec::new(),
                60,
                false,
                Rcode::NoError,
            );
            expired_entry.inserted_at = std::time::Instant::now() - Duration::from_secs(75);
            cache.insert_preserving_ttl(
                CacheKey::new(target.clone(), RecordType::A, RecordClass::IN),
                expired_entry,
            );

            let resolver = Resolver::new(
                cache,
                vec![upstream_addr],
                5,
                DnssecValidator::new(false),
                false,
                30,
            );

            // Outage: serves stale IP 192.0.2.111 with clamped TTL 30.
            let during_outage = resolver
                .resolve(&target, RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(during_outage.header.rcode, Rcode::NoError);
            assert!(has_address(&during_outage, "192.0.2.111"));
            assert_eq!(during_outage.answers[0].ttl, 30);

            // Upstream recovers and the recheck window passes: fresh data replaces stale.
            healthy.store(true, Ordering::SeqCst);
            resolver
                .inner
                .stale_refresh_rechecks
                .lock()
                .unwrap()
                .clear();
            let recovered = resolver
                .resolve(&target, RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(recovered.header.rcode, Rcode::NoError);
            assert!(has_address(&recovered, "192.0.2.222"));
            assert!(recovered.answers[0].ttl > 30);

            task.abort();
        }

        /// Security audit Finding #2: best-effort SVCB additional lookups or
        /// local shared outbound-budget exhaustion must never poison the
        /// global RFC 2308 §7 failure cache for victim domains.
        #[tokio::test]
        async fn svcb_budget_exhaustion_cannot_poison_failure_cache_for_victim_domains() {
            use std::sync::atomic::Ordering;

            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let victim_hits = Arc::new(AtomicUsize::new(0));
            let server_victim_hits = Arc::clone(&victim_hits);
            let task = tokio::spawn(async move {
                let mut packet = [0u8; 2048];
                loop {
                    let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                    let req = Message::decode(&packet[..len]).unwrap();
                    let q = req.questions[0].clone();
                    let asked = q.name.to_dotted();
                    let (rcode, answers) = if asked == "victim.example." {
                        server_victim_hits.fetch_add(1, Ordering::SeqCst);
                        (Rcode::NoError, vec![a("victim.example", "192.0.2.199", 60)])
                    } else {
                        (Rcode::ServFail, Vec::new())
                    };
                    let reply = Message {
                        header: Header {
                            id: req.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: false,
                            tc: false,
                            rd: req.header.rd,
                            ra: true,
                            ad: false,
                            cd: req.header.cd,
                            rcode,
                            qd_count: 1,
                            an_count: answers.len() as u16,
                            ns_count: 0,
                            ar_count: 0,
                        },
                        questions: vec![q],
                        answers,
                        authority: Vec::new(),
                        additional: Vec::new(),
                        edns: None,
                    };
                    upstream.send_to(&reply.encode(), peer).await.unwrap();
                }
            });

            let cache = CacheStore::new(64, 0, 3600, 300);
            let resolver = Resolver::new(
                cache,
                vec![upstream_addr],
                5,
                DnssecValidator::new(false),
                false,
                30,
            );

            // Simulate an HTTPS additional lookup failing under SUPPRESS_FAILURE_CACHE.
            let mut svcb_response = Message {
                header: Header {
                    id: 1,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: true,
                    ra: true,
                    ad: false,
                    cd: false,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 1,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: name("evil.example"),
                    qtype: RecordType::HTTPS,
                    qclass: RecordClass::IN,
                }],
                answers: vec![ResourceRecord {
                    name: name("evil.example"),
                    rtype: RecordType::HTTPS,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::HTTPS(crate::protocol::rdata::SvcbData {
                        priority: 1,
                        target: name("fail-target.example"),
                        params: Vec::new(),
                    }),
                }],
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            };
            resolver
                .add_svcb_service_addresses(&mut svcb_response, RecordType::HTTPS, false, false)
                .await;
            assert!(
                !resolver.lookup_failure_cache(&CacheKey::new(
                    name("fail-target.example"),
                    RecordType::A,
                    RecordClass::IN
                )),
                "best-effort SVCB target lookup must not populate failure_cache"
            );

            // Simulate exhausted shared outbound budget on iterative resolver:
            // victim.example fails locally with budget error and must NOT be
            // written to failure_cache.
            let iter_resolver = Resolver::new(
                CacheStore::new(64, 0, 3600, 300),
                Vec::new(),
                5,
                DnssecValidator::new(false),
                false,
                30,
            );
            let exhausted_budget = Arc::new(AtomicUsize::new(100));
            let _ = crate::resolver::iterator::with_shared_outbound_query_budget(
                exhausted_budget,
                iter_resolver.resolve_with_shared_budget(
                    &name("victim.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                    false,
                ),
            )
            .await;
            assert!(
                !iter_resolver.lookup_failure_cache(&CacheKey::new(
                    name("victim.example"),
                    RecordType::A,
                    RecordClass::IN
                )),
                "local outbound budget exhaustion must not poison failure_cache"
            );

            // Normal client query for victim.example succeeds.
            let ok = resolver
                .resolve(
                    &name("victim.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_eq!(ok.header.rcode, Rcode::NoError);
            assert!(has_address(&ok, "192.0.2.199"));
            assert_eq!(victim_hits.load(Ordering::SeqCst), 1);

            task.abort();
        }

        /// Security audit Finding #3 & #9: rotating trust anchors invalidates
        /// `dnssec_keys`, cached Secure entries, and serve-stale eligibility
        /// on the same Resolver instance without requiring a manual flush.
        #[tokio::test]
        async fn dnssec_keys_and_stale_entries_invalidate_on_trust_anchor_rotation() {
            let hierarchy = Hierarchy::new();
            let (server, task) = hierarchy.serve().await;
            let cache = CacheStore::new(100, 0, 3600, 300);
            cache.set_stale_window(300);
            let mut resolver = Resolver::new(
                cache.clone(),
                vec![server],
                16,
                DnssecValidator::new(true),
                false,
                30,
            );
            Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
                vec![test_root_anchor(&hierarchy.root.key)];

            // Populate both answer cache and dnssec_keys under the initial anchor.
            let initial = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(initial.header.rcode, Rcode::NoError);
            assert!(initial.header.ad);
            assert!(resolver.cached_zone_keys(&DnsName::root()).await.is_some());
            assert!(resolver.cached_zone_keys(&name("example")).await.is_some());

            // Rotate trust_anchors in place on the SAME Resolver instance (so
            // dnssec_keys still holds the old root & example entries).
            let (other_key, _) = test_dnskey_pair(211, 257);
            Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
                vec![test_root_anchor(&other_key)];

            assert!(
                resolver.cached_zone_keys(&DnsName::root()).await.is_none(),
                "rotating trust anchors must invalidate cached root dnssec_keys"
            );
            assert!(
                resolver.cached_zone_keys(&name("example")).await.is_none(),
                "rotating trust anchors must invalidate cached child dnssec_keys"
            );

            // Re-resolving must fail closed (SERVFAIL) rather than reusing old
            // dnssec_keys or old Secure cache state.
            let after_rotation = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(after_rotation.header.rcode, Rcode::ServFail);
            assert!(!after_rotation.header.ad);

            // Even if the entry expires into serve-stale and upstream dies,
            // stale data validated under the old anchor must not be served.
            let key = CacheKey::new(name("www.example"), RecordType::A, RecordClass::IN);
            let mut entry = (*cache.lookup_internal(&key).unwrap()).clone();
            entry.inserted_at = std::time::Instant::now() - Duration::from_secs(120);
            entry.wire = Default::default();
            entry.wire_without_dnssec = Default::default();
            cache.insert_preserving_ttl(key, entry);
            task.abort();
            let _ = task.await;

            let stale_after_rotation = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(
                stale_after_rotation.header.rcode,
                Rcode::ServFail,
                "serve-stale must not serve data validated only under a rotated trust anchor"
            );
        }

        /// Security audit Finding #4: RFC 4035 §2.3 parent-signed delegation
        /// NSEC (`NS` present, `SOA` absent) must remain Secure even after the
        /// delegated child zone cut is cached in `dnssec_keys` / `delegation_cache`.
        #[tokio::test]
        async fn parent_signed_delegation_nsec_remains_secure_after_child_cut_is_cached() {
            let hierarchy = Hierarchy::new();
            let child_zone = zone("child.example", 212);
            let child_ds = vec![test_ds_record(&child_zone.name, &child_zone.key)];
            hierarchy.answer(
                "child.example",
                RecordType::DS,
                hierarchy.signed(&child_ds, &hierarchy.example),
            );
            hierarchy.answer(
                "child.example",
                RecordType::DNSKEY,
                hierarchy.signed(
                    &[test_dnskey_record(&child_zone.name, &child_zone.key)],
                    &child_zone,
                ),
            );
            // Valid NXDOMAIN in example. for d.example. whose covering NSEC is
            // the parent-signed delegation NSEC at child.example. (NS DS RRSIG NSEC).
            let delegation_nsec = vec![test_nsec_record(
                "child.example",
                "www.example",
                &[2, 43, 46, 47],
            )];
            let apex_nsec = vec![test_nsec_record(
                "example",
                "child.example",
                &[2, 6, 46, 47, 48],
            )];
            let mut auth = hierarchy.signed(&[soa("example")], &hierarchy.example);
            auth.extend(hierarchy.signed(&delegation_nsec, &hierarchy.example));
            auth.extend(hierarchy.signed(&apex_nsec, &hierarchy.example));
            hierarchy.nxdomain("d.example", RecordType::A, auth);

            let (server, task) = hierarchy.serve().await;
            let cache = CacheStore::new(100, 0, 3600, 300);
            let resolver = hierarchy.resolver(server, cache);

            // Cache child.example in dnssec_keys first.
            let keys = resolver
                .authenticated_zone_keys(&name("child.example"), hierarchy.now)
                .await
                .expect("child.example authenticates");
            assert!(!keys.is_empty());

            let nx = resolver
                .resolve(&name("d.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(
                nx.header.rcode,
                Rcode::NxDomain,
                "parent-signed delegation NSEC must validate as Secure after child cut is cached"
            );
            assert!(nx.header.ad);

            task.abort();
        }

        /// Security audit Finding #8: zero-capacity cache disables failure
        /// caching, and per-name `flush_name` clears failure cache entries.
        #[tokio::test]
        async fn zero_capacity_cache_disables_failure_cache_and_name_flush_clears_it() {
            let zero_cache = CacheStore::new(0, 0, 3600, 300);
            let zero_resolver = Resolver::new(
                zero_cache,
                Vec::new(),
                5,
                DnssecValidator::new(false),
                false,
                30,
            );
            let key = CacheKey::new(name("nocache.example"), RecordType::A, RecordClass::IN);
            zero_resolver.record_failure_cache(&key);
            assert!(
                !zero_resolver.lookup_failure_cache(&key),
                "zero-capacity cache must disable failure_cache admission"
            );

            let cache = CacheStore::new(64, 0, 3600, 300);
            let resolver = Resolver::new(
                cache.clone(),
                Vec::new(),
                5,
                DnssecValidator::new(false),
                false,
                30,
            );
            resolver.record_failure_cache(&key);
            assert!(resolver.lookup_failure_cache(&key));
            cache.flush_name(&name("nocache.example"));
            resolver.sync_cache_flush_epoch().await;
            assert!(
                !resolver.lookup_failure_cache(&key),
                "per-name flush_name must synchronize and clear failure_cache"
            );
        }
    }

    /// Cache hits on validated data (issues #47, #66, #70): a hit uses the
    /// validation state established on the miss, keeps the NSEC proof, and
    /// sends nothing upstream; a cached NXDOMAIN cuts its subtree (RFC 8020).
    ///
    /// One hermetic authoritative server on loopback answers for every zone
    /// (AA set), so the same fixture serves as forwarder or as the only root
    /// hint:
    ///   .              signed, trust anchor
    ///   test.          signed, DS at the root; NSEC chain
    ///                  test -> unsigned.test -> *.wild.test -> www.test -> test
    ///   unsigned.test. insecure delegation (test.-signed NSEC, no DS bit)
    ///   www.test. A    signed
    ///   *.wild.test. A signed wildcard, expanded for any name below wild.test
    ///   nx.test.       NXDOMAIN for itself and every descendant
    mod validated_cache {
        use super::*;
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::SoaData;
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        #[derive(Clone, Default)]
        struct Reply {
            rcode: Option<Rcode>,
            answers: Vec<ResourceRecord>,
            authority: Vec<ResourceRecord>,
        }

        fn name(text: &str) -> DnsName {
            DnsName::from_str(text).unwrap()
        }

        fn a(owner: &str, address: &str) -> ResourceRecord {
            ResourceRecord {
                name: name(owner),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(address.parse().unwrap()),
            }
        }

        fn soa(zone: &str) -> ResourceRecord {
            ResourceRecord {
                name: name(zone),
                rtype: RecordType::SOA,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::SOA(SoaData {
                    mname: name(&format!("ns.{zone}")),
                    rname: name(&format!("hostmaster.{zone}")),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 60,
                }),
            }
        }

        struct Fixture {
            replies: HashMap<(DnsName, RecordType), Reply>,
            nxdomain: Reply,
            wildcard: Reply,
            root_key: DnskeyData,
            log: Arc<std::sync::Mutex<Vec<(String, RecordType)>>>,
            count: Arc<AtomicUsize>,
        }

        impl Fixture {
            fn new() -> Self {
                let now = unix_time().unwrap();
                let root = DnsName::root();
                let test = name("test");
                let (root_key, root_pair) = test_dnskey_pair(211, 257);
                let (test_key, test_pair) = test_dnskey_pair(212, 257);
                let root_signed = |rrset: Vec<ResourceRecord>| {
                    let mut records = rrset.clone();
                    records.push(test_sign_rrset(&rrset, &root, &root_key, &root_pair, now));
                    records
                };
                let test_signed = |rrset: Vec<ResourceRecord>| {
                    let mut records = rrset.clone();
                    records.push(test_sign_rrset(&rrset, &test, &test_key, &test_pair, now));
                    records
                };
                let mut replies = HashMap::new();
                let mut answer = |owner: &str, qtype, answers| {
                    replies.insert(
                        (name(owner), qtype),
                        Reply {
                            answers,
                            ..Reply::default()
                        },
                    );
                };
                answer(
                    ".",
                    RecordType::DNSKEY,
                    root_signed(vec![test_dnskey_record(&root, &root_key)]),
                );
                answer(
                    "test",
                    RecordType::DS,
                    root_signed(vec![test_ds_record(&test, &test_key)]),
                );
                answer(
                    "test",
                    RecordType::DNSKEY,
                    test_signed(vec![test_dnskey_record(&test, &test_key)]),
                );
                answer(
                    "www.test",
                    RecordType::A,
                    test_signed(vec![a("www.test", "192.0.2.80")]),
                );
                answer(
                    "cd.test",
                    RecordType::A,
                    test_signed(vec![a("cd.test", "192.0.2.81")]),
                );
                for owner in ["unsigned.test", "a.b.unsigned.test"] {
                    answer(owner, RecordType::A, vec![a(owner, "192.0.2.90")]);
                }
                let apex_nsec = test_signed(vec![test_nsec_record(
                    "test",
                    "unsigned.test",
                    &[2, 6, 46, 47, 48],
                )]);
                let delegation_nsec = test_signed(vec![test_nsec_record(
                    "unsigned.test",
                    "*.wild.test",
                    &[2, 46, 47],
                )]);
                let wildcard_nsec = test_signed(vec![test_nsec_record(
                    "*.wild.test",
                    "www.test",
                    &[1, 46, 47],
                )]);
                // RFC 4035 section 5.2: unsigned.test. is a delegation (NS)
                // without DS.
                let mut ds_denial = test_signed(vec![soa("test")]);
                ds_denial.extend(delegation_nsec);
                replies.insert(
                    (name("unsigned.test"), RecordType::DS),
                    Reply {
                        authority: ds_denial,
                        ..Reply::default()
                    },
                );
                // test. has no A RRset (NODATA, for minimised queries).
                let mut apex_nodata = test_signed(vec![soa("test")]);
                apex_nodata.extend(apex_nsec.clone());
                replies.insert(
                    (test.clone(), RecordType::A),
                    Reply {
                        authority: apex_nodata,
                        ..Reply::default()
                    },
                );
                // NXDOMAIN at and below nx.test.: test. -> unsigned.test.
                // covers nx.test. (and every descendant) and *.test.
                let mut nxdomain_authority = test_signed(vec![soa("test")]);
                nxdomain_authority.extend(apex_nsec);
                let nxdomain = Reply {
                    rcode: Some(Rcode::NxDomain),
                    authority: nxdomain_authority,
                    ..Reply::default()
                };
                // *.wild.test. -> www.test. covers the next closer name of
                // any expansion below wild.test.
                let wildcard_rrset = vec![a("*.wild.test", "192.0.2.70")];
                let wildcard_signature = test_sign_rrset_with_labels(
                    &wildcard_rrset,
                    &test,
                    &test_key,
                    &test_pair,
                    now,
                    2,
                );
                let wildcard = Reply {
                    answers: vec![wildcard_rrset[0].clone(), wildcard_signature],
                    authority: wildcard_nsec,
                    ..Reply::default()
                };
                Self {
                    replies,
                    nxdomain,
                    wildcard,
                    root_key,
                    log: Arc::new(std::sync::Mutex::new(Vec::new())),
                    count: Arc::new(AtomicUsize::new(0)),
                }
            }

            /// Serve the zones. With `honor_do`, a query without DO gets no
            /// RRSIG or NSEC records, as from a real authoritative server.
            async fn serve(&self, honor_do: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let address = udp.local_addr().unwrap();
                let replies = self.replies.clone();
                let nxdomain = self.nxdomain.clone();
                let wildcard = self.wildcard.clone();
                let log = self.log.clone();
                let count = self.count.clone();
                let task = tokio::spawn(async move {
                    let mut packet = [0u8; 4096];
                    loop {
                        let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                        let query = Message::decode(&packet[..length]).unwrap();
                        let question = query.questions.first().unwrap().clone();
                        count.fetch_add(1, Ordering::Relaxed);
                        log.lock()
                            .unwrap()
                            .push((question.name.to_dotted(), question.qtype));
                        let mut reply = if let Some(reply) =
                            replies.get(&(question.name.clone(), question.qtype))
                        {
                            reply.clone()
                        } else if question.name.is_subdomain_of(&name("nx.test")) {
                            nxdomain.clone()
                        } else if question.name.is_subdomain_of(&name("wild.test"))
                            && question.name != name("wild.test")
                            && question.qtype == RecordType::A
                        {
                            let mut reply = wildcard.clone();
                            for record in &mut reply.answers {
                                record.name = question.name.clone();
                            }
                            reply
                        } else {
                            Reply::default()
                        };
                        if honor_do && !query.edns.as_ref().is_some_and(|opt| opt.dnssec_ok) {
                            for section in [&mut reply.answers, &mut reply.authority] {
                                section.retain(|record| {
                                    !matches!(record.rtype, RecordType::RRSIG | RecordType::NSEC)
                                });
                            }
                        }
                        let response = Message {
                            header: Header {
                                id: query.header.id,
                                qr: true,
                                opcode: Opcode::Query,
                                aa: true,
                                tc: false,
                                rd: query.header.rd,
                                ra: true,
                                ad: false,
                                cd: query.header.cd,
                                rcode: reply.rcode.unwrap_or(Rcode::NoError),
                                qd_count: 1,
                                an_count: reply.answers.len() as u16,
                                ns_count: reply.authority.len() as u16,
                                ar_count: 0,
                            },
                            questions: vec![question],
                            answers: reply.answers,
                            authority: reply.authority,
                            additional: vec![],
                            edns: None,
                        };
                        udp.send_to(&response.encode(), peer).await.unwrap();
                    }
                });
                (address, task)
            }

            fn resolver(
                &self,
                server: SocketAddr,
                iterative: bool,
                qname_minimization: bool,
                validating: bool,
            ) -> Resolver {
                let forwarders = if iterative { vec![] } else { vec![server] };
                let mut resolver = Resolver::new(
                    CacheStore::new(1000, 0, 3600, 300),
                    forwarders,
                    16,
                    DnssecValidator::new(validating),
                    qname_minimization,
                    30,
                );
                let inner = Arc::get_mut(&mut resolver.inner).unwrap();
                inner.trust_anchors = vec![test_root_anchor(&self.root_key)];
                if iterative {
                    inner.root_hints = vec![server];
                }
                resolver
            }

            fn upstream_queries(&self) -> usize {
                self.count.load(Ordering::Relaxed)
            }

            fn take_log(&self) -> Vec<(String, RecordType)> {
                std::mem::take(&mut *self.log.lock().unwrap())
            }
        }

        async fn resolve_do(resolver: &Resolver, qname: &str, qtype: RecordType) -> Message {
            resolver
                .resolve_with_dnssec_ok(&name(qname), qtype, RecordClass::IN, false, true)
                .await
        }

        fn has_type(records: &[ResourceRecord], rtype: RecordType) -> bool {
            records.iter().any(|record| record.rtype == rtype)
        }

        /// The names of the scenario, the answer each must get, and whether
        /// a DO=1 answer carries an NSEC proof in the authority section.
        const NAMES: [(&str, Rcode, bool, bool); 5] = [
            // (qname, rcode, AD, NSEC proof)
            ("unsigned.test", Rcode::NoError, false, false),
            ("a.b.unsigned.test", Rcode::NoError, false, false),
            ("www.test", Rcode::NoError, true, false),
            ("host.wild.test", Rcode::NoError, true, true),
            ("nx.test", Rcode::NxDomain, true, true),
        ];

        fn assert_answer(response: &Message, expected: (&str, Rcode, bool, bool), label: &str) {
            let (qname, rcode, ad, proof) = expected;
            assert_eq!(
                response.header.rcode, rcode,
                "{label} {qname}: {response:?}"
            );
            assert_eq!(response.header.ad, ad, "{label} {qname}: AD");
            if proof {
                assert!(
                    has_type(&response.authority, RecordType::NSEC)
                        && has_type(&response.authority, RecordType::RRSIG),
                    "{label} {qname}: a DO=1 answer carries its signed NSEC proof: {:?}",
                    response.authority
                );
            }
        }

        /// DNSSEC-A-9 and the cost measured in issue #47: with DO=1 and
        /// CD=0, a cache hit on a validated answer (Secure, wildcard,
        /// NXDOMAIN, or below an insecure delegation proven by a signed NSEC
        /// DS denial) sends no upstream query and keeps its AD state and its
        /// proof. Forwarding and iterative modes.
        #[tokio::test]
        async fn warm_cache_hits_on_validated_answers_send_no_upstream_query() {
            let fixture = Fixture::new();
            let (server, task) = fixture.serve(false).await;
            for iterative in [false, true] {
                let mode = if iterative { "iterative" } else { "forwarding" };
                let resolver = fixture.resolver(server, iterative, false, true);
                for expected in NAMES {
                    let primed = resolve_do(&resolver, expected.0, RecordType::A).await;
                    assert_answer(&primed, expected, &format!("{mode} miss"));
                }
                fixture.take_log();
                let before = fixture.upstream_queries();
                for round in 0..5 {
                    for expected in NAMES {
                        let hit = resolve_do(&resolver, expected.0, RecordType::A).await;
                        assert_answer(&hit, expected, &format!("{mode} hit {round}"));
                    }
                }
                assert_eq!(
                    fixture.upstream_queries() - before,
                    0,
                    "{mode}: warm hits sent upstream queries: {:?}",
                    fixture.take_log()
                );
            }
            task.abort();
        }

        /// REC-002 gap: an RD=0 query answered from a validated cache entry
        /// sends nothing upstream, even when the DNSSEC keys that validated
        /// it are no longer in the key cache. An entry stored for a CD=1
        /// client has no validation state, so a validating RD=0 client gets
        /// REFUSED (as for a miss), also without an upstream query.
        #[tokio::test]
        async fn rd_clear_hits_on_validated_answers_send_no_upstream_query() {
            let fixture = Fixture::new();
            let (server, task) = fixture.serve(false).await;
            for iterative in [false, true] {
                let mode = if iterative { "iterative" } else { "forwarding" };
                let resolver = fixture.resolver(server, iterative, false, true);
                for expected in NAMES {
                    resolve_do(&resolver, expected.0, RecordType::A).await;
                }
                // Stored for a CD=1, DO=0 client (CD=1 with DO=1 bypasses
                // the cache): never validated.
                let unchecked = resolver
                    .resolve_with_dnssec_ok(
                        &name("cd.test"),
                        RecordType::A,
                        RecordClass::IN,
                        true,
                        false,
                    )
                    .await;
                assert_eq!(unchecked.header.rcode, Rcode::NoError, "{mode}");
                assert!(!unchecked.header.ad, "{mode}");
                resolver.inner.dnssec_keys.write().await.clear();
                fixture.take_log();
                let before = fixture.upstream_queries();
                for expected in NAMES {
                    let hit = resolver
                        .resolve_without_recursion(
                            &name(expected.0),
                            RecordType::A,
                            RecordClass::IN,
                            false,
                            true,
                        )
                        .await;
                    assert_answer(&hit, expected, &format!("{mode} RD=0"));
                }
                let unvalidated = resolver
                    .resolve_without_recursion(
                        &name("cd.test"),
                        RecordType::A,
                        RecordClass::IN,
                        false,
                        true,
                    )
                    .await;
                assert_eq!(unvalidated.header.rcode, Rcode::Refused, "{mode}");
                assert!(unvalidated.answers.is_empty(), "{mode}");
                assert_eq!(
                    fixture.upstream_queries() - before,
                    0,
                    "{mode}: RD=0 hits sent upstream queries: {:?}",
                    fixture.take_log()
                );
            }
            task.abort();
        }

        /// REC-A-12, RFC 8020 section 2: a cached, validated NXDOMAIN makes
        /// every name below it NXDOMAIN without an upstream query, whatever
        /// the QTYPE, with the AD state and proof of the cached denial.
        /// Forwarding (the client asked the cut name itself) and iterative
        /// with QNAME minimisation (the minimised query found the cut).
        #[tokio::test]
        async fn rfc8020_validated_nxdomain_cuts_its_subtree() {
            let fixture = Fixture::new();
            let (server, task) = fixture.serve(false).await;
            for (iterative, first) in [(false, "nx.test"), (true, "x.nx.test")] {
                let mode = if iterative { "iterative" } else { "forwarding" };
                let resolver = fixture.resolver(server, iterative, iterative, true);
                let denied = resolve_do(&resolver, first, RecordType::A).await;
                assert_eq!(denied.header.rcode, Rcode::NxDomain, "{mode}");
                assert!(denied.header.ad, "{mode}");
                fixture.take_log();
                let before = fixture.upstream_queries();
                for (qname, qtype) in [
                    ("y.nx.test", RecordType::MX),
                    ("a.y.nx.test", RecordType::TXT),
                    ("x.nx.test", RecordType::AAAA),
                ] {
                    let cut = resolve_do(&resolver, qname, qtype).await;
                    assert_answer(&cut, (qname, Rcode::NxDomain, true, true), mode);
                    assert_eq!(cut.questions[0].name, name(qname), "{mode}");
                    assert_eq!(cut.questions[0].qtype, qtype, "{mode}");
                }
                assert_eq!(
                    fixture.upstream_queries() - before,
                    0,
                    "{mode}: names below a cached NXDOMAIN were queried: {:?}",
                    fixture.take_log()
                );
                // A name beside the cut is still resolved.
                let beside = resolve_do(&resolver, "www.test", RecordType::A).await;
                assert_eq!(beside.header.rcode, Rcode::NoError, "{mode}");
            }
            task.abort();
        }

        /// REC-A-12, RFC 8020 with RFC 4035 section 4.7: only a cached
        /// NXDOMAIN with a usable validation state cuts its subtree for a
        /// validating client. An NXDOMAIN cached without one (stored for a
        /// CD=1 client, or Bogus) must not answer names below it: they are
        /// fetched and validated, so an unvalidated denial cannot hide a
        /// whole subtree.
        #[tokio::test]
        async fn rfc8020_cut_never_uses_an_nxdomain_without_a_usable_validation_state() {
            let fixture = Fixture::new();
            let (server, task) = fixture.serve(false).await;
            for status in [ValidationStatus::Indeterminate, ValidationStatus::Bogus] {
                for iterative in [false, true] {
                    let mode = format!(
                        "{} with a cached {status:?} NXDOMAIN",
                        if iterative { "iterative" } else { "forwarding" }
                    );
                    let resolver = fixture.resolver(server, iterative, iterative, true);
                    let key = CacheKey::nxdomain(name("nx.test"), RecordClass::IN);
                    let mut denial = Message::decode(&[0; 12]).unwrap();
                    denial.header.qr = true;
                    denial.header.rcode = Rcode::NxDomain;
                    denial.authority = vec![soa("test")];
                    denial.header.ns_count = 1;
                    resolver.cache_response(&key, &denial, status, false);
                    let planted = resolver.inner.cache.lookup_internal(&key);
                    assert!(
                        planted.as_ref().is_some_and(
                            |entry| entry.negative && entry.negative_rcode == Rcode::NxDomain
                        ),
                        "{mode}: the unvalidated denial is in the cache"
                    );
                    fixture.take_log();
                    let before = fixture.upstream_queries();
                    let below = resolve_do(&resolver, "y.nx.test", RecordType::MX).await;
                    assert!(
                        fixture.upstream_queries() > before,
                        "{mode}: a name below an unvalidated NXDOMAIN was answered from the cut"
                    );
                    assert_eq!(below.header.rcode, Rcode::NxDomain, "{mode}");
                    assert!(below.header.ad, "{mode}: the fetched denial is validated");
                }
            }
            task.abort();
        }

        /// DNSSEC-A-8 in both modes: a cached Secure entry whose RRSIG has
        /// expired is fetched again and validated, not served. In iterative
        /// mode the iterator reads the same cache; it must not hand the
        /// expired entry back as the "fetched" answer.
        #[tokio::test]
        async fn cached_entry_with_an_expired_signature_is_fetched_again_in_both_modes() {
            let fixture = Fixture::new();
            let (server, task) = fixture.serve(false).await;
            let now = unix_time().unwrap();
            let test = name("test");
            let (test_key, test_pair) = test_dnskey_pair(212, 257);
            let rrset = vec![a("www.test", "192.0.2.80")];
            let mut cached = Message::decode(&[0; 12]).unwrap();
            cached.header.qr = true;
            cached.answers = rrset.clone();
            cached.answers.push(test_sign_rrset_with_validity(
                &rrset,
                &test,
                &test_key,
                &test_pair,
                2,
                now - 1200,
                now - 600,
            ));
            cached.header.an_count = cached.answers.len() as u16;
            for iterative in [false, true] {
                let mode = if iterative { "iterative" } else { "forwarding" };
                let resolver = fixture.resolver(server, iterative, false, true);
                let key = CacheKey::new(name("www.test"), RecordType::A, RecordClass::IN);
                resolver.cache_response(&key, &cached, ValidationStatus::Secure, false);
                assert!(
                    resolver.inner.cache.lookup_internal(&key).is_some(),
                    "{mode}"
                );

                let response = resolve_do(&resolver, "www.test", RecordType::A).await;
                assert_eq!(
                    response.header.rcode,
                    Rcode::NoError,
                    "{mode}: {response:?}"
                );
                assert!(response.header.ad, "{mode}");
                let expirations: Vec<u32> = response
                    .answers
                    .iter()
                    .filter_map(|record| match &record.rdata {
                        RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
                            RrsigData::from_rdata(data).map(|sig| sig.sig_expiration)
                        }
                        _ => None,
                    })
                    .collect();
                assert!(
                    !expirations.is_empty()
                        && expirations.iter().all(|expiration| *expiration > now),
                    "{mode}: an expired cached signature is never served: {expirations:?}"
                );
            }
            task.abort();
        }

        /// REC-A-17 on the resolver path of a non-validating resolver: an
        /// entry fetched without DO (no RRSIGs) is not served to a DO=1
        /// client, who gets the data fetched again with DO; that entry then
        /// serves both kinds of client, without RRSIGs for DO=0.
        #[tokio::test]
        async fn non_validating_cache_entry_fetched_without_do_is_refetched_for_do_clients() {
            let fixture = Fixture::new();
            let (server, task) = fixture.serve(true).await;
            let resolver = fixture.resolver(server, false, false, false);
            let resolve = |dnssec_ok: bool| {
                let resolver = resolver.clone();
                async move {
                    resolver
                        .resolve_with_dnssec_ok(
                            &name("www.test"),
                            RecordType::A,
                            RecordClass::IN,
                            false,
                            dnssec_ok,
                        )
                        .await
                }
            };
            let plain = resolve(false).await;
            assert!(!has_type(&plain.answers, RecordType::RRSIG));
            assert_eq!(fixture.upstream_queries(), 1);

            let signed = resolve(true).await;
            assert!(
                has_type(&signed.answers, RecordType::RRSIG),
                "a DO=1 client gets the RRSIG: {:?}",
                signed.answers
            );
            assert_eq!(fixture.upstream_queries(), 2, "fetched again with DO");

            let plain_hit = resolve(false).await;
            assert!(!has_type(&plain_hit.answers, RecordType::RRSIG));
            let signed_hit = resolve(true).await;
            assert!(has_type(&signed_hit.answers, RecordType::RRSIG));
            assert_eq!(fixture.upstream_queries(), 2, "both served from the cache");
            task.abort();
        }
    }

    #[tokio::test]
    async fn root_priming_updates_effective_root_hints_and_retains_fallback_on_failure() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use tokio::net::UdpSocket;

        // 1. Valid RFC 8109 priming response with root NS + A/AAAA glue.
        let mock_root = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_root.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (len, from) = mock_root.recv_from(&mut buf).await.unwrap();
            let req = Message::decode(&buf[..len]).unwrap();
            assert_eq!(req.questions.len(), 1);
            assert!(req.questions[0].name.is_root());
            assert_eq!(req.questions[0].qtype, RecordType::NS);
            assert!(!req.header.rd, "RFC 8109 priming query sends RD=0");

            let mut resp = Message::servfail(&req);
            resp.header.rcode = Rcode::NoError;
            resp.header.aa = true;
            let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
            let ns_b = DnsName::from_str("b.root-servers.net.").unwrap();
            resp.answers.push(ResourceRecord {
                name: DnsName::root(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 518400,
                rdata: RData::NS(ns_a.clone()),
            });
            resp.answers.push(ResourceRecord {
                name: DnsName::root(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 518400,
                rdata: RData::NS(ns_b.clone()),
            });
            resp.additional.push(ResourceRecord {
                name: ns_a,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 518400,
                rdata: RData::A(Ipv4Addr::new(198, 41, 0, 4)),
            });
            resp.additional.push(ResourceRecord {
                name: ns_b,
                rtype: RecordType::AAAA,
                rclass: RecordClass::IN,
                ttl: 518400,
                rdata: RData::AAAA(Ipv6Addr::new(0x2001, 0x503, 0xba3e, 0, 0, 0, 2, 0x30)),
            });
            // Unrelated glue must be ignored.
            resp.additional.push(ResourceRecord {
                name: DnsName::from_str("evil.example.").unwrap(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(203, 0, 113, 99)),
            });
            let wire = resp.encode();
            mock_root.send_to(&wire, from).await.unwrap();
        });

        let mut resolver = Resolver::new(
            CacheStore::new(64, 60, 86400, 60),
            vec![],
            16,
            DnssecValidator::new(false),
            true,
            30,
        );
        resolver.set_root_hints(vec![mock_addr]).unwrap();

        let count = resolver
            .prime_root_servers()
            .await
            .expect("priming should succeed against valid mock root");
        assert_eq!(count, 2);
        let primed = resolver.effective_root_hints();
        assert_eq!(
            primed,
            vec![
                "198.41.0.4:53".parse::<SocketAddr>().unwrap(),
                "[2001:503:ba3e::2:30]:53".parse::<SocketAddr>().unwrap(),
            ]
        );
        responder.await.unwrap();

        // 2. Failing root responder (SERVFAIL) must retain existing compiled root hints.
        let failing_root = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let failing_addr = failing_root.local_addr().unwrap();
        let fail_responder = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (len, from) = failing_root.recv_from(&mut buf).await.unwrap();
            let req = Message::decode(&buf[..len]).unwrap();
            let resp = Message::servfail(&req);
            let wire = resp.encode();
            failing_root.send_to(&wire, from).await.unwrap();
        });

        let mut fallback_resolver = Resolver::new(
            CacheStore::new(64, 60, 86400, 60),
            vec![],
            16,
            DnssecValidator::new(false),
            true,
            30,
        );
        fallback_resolver
            .set_root_hints(vec![failing_addr])
            .unwrap();
        assert!(fallback_resolver.prime_root_servers().await.is_err());
        assert_eq!(fallback_resolver.effective_root_hints(), vec![failing_addr]);
        fail_responder.await.unwrap();
    }

    #[tokio::test]
    async fn root_priming_rejects_unauthenticated_non_aa_bogon_glue_and_expires_to_fallback() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use tokio::net::UdpSocket;

        // 1. Glue IP filter must reject loopback, unspecified, private, link-local, multicast, doc, mapped.
        assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
            10, 0, 0, 1
        ))));
        assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 1, 1
        ))));
        assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
            192, 0, 2, 1
        ))));
        assert!(!is_usable_root_glue_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_usable_root_glue_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(!is_usable_root_glue_ip(
            "::ffff:198.41.0.4".parse().unwrap()
        ));
        assert!(is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
            198, 41, 0, 4
        ))));
        assert!(is_usable_root_glue_ip(
            "2001:503:ba3e::2:30".parse().unwrap()
        ));

        // 2. AA=0 response must be rejected even with valid public glue.
        let non_aa_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let non_aa_addr = non_aa_sock.local_addr().unwrap();
        let non_aa_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (len, from) = non_aa_sock.recv_from(&mut buf).await.unwrap();
            let req = Message::decode(&buf[..len]).unwrap();
            let mut resp = Message::servfail(&req);
            resp.header.rcode = Rcode::NoError;
            resp.header.aa = false;
            let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
            resp.answers.push(ResourceRecord {
                name: DnsName::root(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::NS(ns_a.clone()),
            });
            resp.additional.push(ResourceRecord {
                name: ns_a,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::A(Ipv4Addr::new(198, 41, 0, 4)),
            });
            non_aa_sock.send_to(&resp.encode(), from).await.unwrap();
        });
        let mut r1 = Resolver::new(
            CacheStore::new(64, 60, 86400, 60),
            vec![],
            16,
            DnssecValidator::new(false),
            true,
            30,
        );
        r1.set_root_hints(vec![non_aa_addr]).unwrap();
        assert!(r1.prime_root_servers().await.is_err());
        assert_eq!(r1.effective_root_hints(), vec![non_aa_addr]);
        non_aa_task.await.unwrap();

        // 3. AA=1 with only loopback glue must be rejected.
        let bogon_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bogon_addr = bogon_sock.local_addr().unwrap();
        let bogon_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (len, from) = bogon_sock.recv_from(&mut buf).await.unwrap();
            let req = Message::decode(&buf[..len]).unwrap();
            let mut resp = Message::servfail(&req);
            resp.header.rcode = Rcode::NoError;
            resp.header.aa = true;
            let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
            resp.answers.push(ResourceRecord {
                name: DnsName::root(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::NS(ns_a.clone()),
            });
            resp.additional.push(ResourceRecord {
                name: ns_a,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::A(Ipv4Addr::LOCALHOST),
            });
            bogon_sock.send_to(&resp.encode(), from).await.unwrap();
        });
        let mut r2 = Resolver::new(
            CacheStore::new(64, 60, 86400, 60),
            vec![],
            16,
            DnssecValidator::new(false),
            true,
            30,
        );
        r2.set_root_hints(vec![bogon_addr]).unwrap();
        assert!(r2.prime_root_servers().await.is_err());
        assert_eq!(r2.effective_root_hints(), vec![bogon_addr]);
        bogon_task.await.unwrap();

        // 4. Unsigned priming response must be rejected when dnssec=true.
        let unsigned_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let unsigned_addr = unsigned_sock.local_addr().unwrap();
        let unsigned_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // Answer both NS and any DNSKEY query with unsigned/empty data so validation fails closed.
            for _ in 0..2 {
                let Ok(Ok((len, from))) =
                    tokio::time::timeout(Duration::from_secs(2), unsigned_sock.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                let req = Message::decode(&buf[..len]).unwrap();
                let mut resp = Message::servfail(&req);
                resp.header.rcode = Rcode::NoError;
                resp.header.aa = true;
                if req.questions[0].qtype == RecordType::NS {
                    let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
                    resp.answers.push(ResourceRecord {
                        name: DnsName::root(),
                        rtype: RecordType::NS,
                        rclass: RecordClass::IN,
                        ttl: 3600,
                        rdata: RData::NS(ns_a.clone()),
                    });
                    resp.additional.push(ResourceRecord {
                        name: ns_a,
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 3600,
                        rdata: RData::A(Ipv4Addr::new(198, 41, 0, 4)),
                    });
                }
                unsigned_sock.send_to(&resp.encode(), from).await.unwrap();
            }
        });
        let mut r3 = Resolver::new(
            CacheStore::new(64, 60, 86400, 60),
            vec![],
            16,
            DnssecValidator::new(true),
            true,
            30,
        );
        r3.set_root_hints(vec![unsigned_addr]).unwrap();
        assert!(
            r3.prime_root_servers().await.is_err(),
            "unsigned root priming must fail closed when dnssec=true"
        );
        assert_eq!(r3.effective_root_hints(), vec![unsigned_addr]);
        unsigned_task.abort();

        // 5. Expired primed hints must automatically fall back to compiled-in root_hints.
        r1.inner
            .primed_root_hints
            .store(Some(Arc::new(PrimedRootHints {
                servers: vec!["198.41.0.4:53".parse().unwrap()],
                expires_at: Instant::now() - Duration::from_secs(1),
            })));
        assert_eq!(r1.effective_root_hints(), vec![non_aa_addr]);
    }
}
