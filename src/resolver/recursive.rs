use super::dns64::Dns64Mapping;
use crate::cache::CacheStore;
use crate::cache::entry::{CacheEntry, CacheKey};
use crate::config::{ForwardZoneConfig, ForwardZoneTransport};
use crate::dnssec::DnssecValidator;
use crate::dnssec::algorithms::{DnskeyData, RrsigData};
use crate::dnssec::anchor_update::PersistentTrustAnchorStore;
use crate::dnssec::chain::{
    self, ChainValidationError, SignedRrset, authenticate_child_dnskey_rrset,
};
use crate::dnssec::trust_anchor::{
    ConfiguredTrustAnchors, TrustAnchor, ValidationStatus, root_trust_anchors,
};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use crate::resolver::dname::{
    DnameTargetError, complete_dname_answer, dname_overflows, dname_target,
};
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
    /// The configuration this was built from. An update keeps the entries
    /// whose configuration did not change, with their upstream connections.
    config: ForwardZoneConfig,
    /// Zone apex. A query matches it when the QNAME is the apex or lies
    /// below it on a label boundary (RFC 1034 §3.1).
    zone: DnsName,
    /// Upstream DNS transport for this zone.
    target: ForwardZoneTarget,
    /// `false` serves the zone's data as Insecure instead of validating it
    /// (RFC 7646 negative trust anchor).
    dnssec: bool,
}

impl ForwardZone {
    fn compile(z: &ForwardZoneConfig, dnssec_validator: &DnssecValidator) -> anyhow::Result<Self> {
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
                    let addr = crate::config::plain_forwarder_addr(s)
                        .ok_or_else(|| anyhow::anyhow!("invalid forwarder address {s:?}"))?;
                    servers.push(addr);
                }
                ForwardZoneTarget::Plain(servers)
            }
        };
        if !z.dnssec && dnssec_validator.is_enabled() {
            tracing::warn!(zone = %zone, "DNSSEC validation is off for this forward zone");
        }
        Ok(Self {
            config: z.clone(),
            zone,
            target,
            dnssec: z.dnssec,
        })
    }
}

/// Every forward zone in force at one moment.
type ForwardZoneSet = Vec<Arc<ForwardZone>>;

/// Longest time a forward zone update waits for the queries that started
/// before it. Client queries are bounded well below it.
const FORWARD_ZONE_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

tokio::task_local! {
    /// The forward zones one client query uses from start to end, so that an
    /// update cannot give it two different upstream paths.
    static QUERY_FORWARD_ZONES: Arc<ForwardZoneSet>;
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

/// A zone below the root with configured trust anchors.
struct ZoneTrustPoint {
    zone: DnsName,
    configured: Vec<TrustAnchor>,
    /// The anchors in force: the configured ones, as changed by RFC 5011.
    /// None are left when every anchor was revoked, and then the zone is
    /// judged as if it had never had any (RFC 5011 section 5).
    current: arc_swap::ArcSwap<Vec<TrustAnchor>>,
    store: Option<Arc<PersistentTrustAnchorStore>>,
}

impl ZoneTrustPoint {
    fn new(zone: DnsName, configured: Vec<TrustAnchor>) -> Self {
        Self {
            zone,
            current: arc_swap::ArcSwap::from_pointee(configured.clone()),
            configured,
            store: None,
        }
    }

    fn is_deleted(&self) -> bool {
        self.current.load().is_empty()
    }
}

/// The keys that a DNSKEY response of a trust point authenticates.
struct TrustPointKeys {
    keys: Vec<DnskeyData>,
    original_ttl: u32,
}

fn compute_trust_anchor_fingerprint(root: &[TrustAnchor], zones: &[ZoneTrustPoint]) -> u64 {
    if root.is_empty() && zones.is_empty() {
        return 0;
    }
    let zones: Vec<_> = zones
        .iter()
        .map(|point| (&point.zone, point.current.load_full()))
        .collect();
    let mut items: Vec<(String, u16, u8, String)> = root
        .iter()
        .map(|anchor| (String::new(), anchor))
        .chain(
            zones
                .iter()
                .flat_map(|(zone, anchors)| anchors.iter().map(|a| (zone.to_dotted(), a))),
        )
        .map(|(zone, ta)| {
            (
                zone,
                ta.key_tag,
                u8::from(ta.algorithm),
                ta.digest_hex.to_ascii_uppercase(),
            )
        })
        .collect();
    items.sort();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (zone, tag, alg, digest) in items {
        for byte in zone.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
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
    /// The root trust anchors.
    trust_anchors: Vec<TrustAnchor>,
    /// Configured trust anchors of zones below the root.
    zone_trust_points: Vec<ZoneTrustPoint>,
    trust_anchor_store: Option<Arc<PersistentTrustAnchorStore>>,
    /// TTL sent to clients when we return a stale answer (RFC 8767 §5
    /// recommends a small value — default 30 s — so clients re-query
    /// soon and pick up fresh data once upstream recovers).
    stale_answer_ttl: u32,
    /// How long a client waits for fresh data before it gets expired data.
    stale_response_timeout: Duration,
    /// Bounded failure recheck state for stale-answer refresh attempts.
    stale_refresh_rechecks: Mutex<HashMap<CacheKey, StaleRefreshRecheck>>,
    /// Reusable bounded connections for UDP-truncated upstream queries.
    tcp_upstream_pool: TcpUpstreamPool,
    /// Per-domain forwarding rules (longest suffix match wins).
    /// Replaced as a whole by `Resolver::set_forward_zones`.
    forward_zones: arc_swap::ArcSwap<ForwardZoneSet>,
    /// DNS64 (RFC 6147) synthesis prefix; `None` disables synthesis.
    dns64_prefix: Option<Dns64Prefix>,
    /// IPv4 ranges with their own prefix, and the limits of the Well-Known
    /// Prefix.
    dns64_mapping: Dns64Mapping,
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

    pub(super) fn embed(self, address: std::net::Ipv4Addr) -> std::net::Ipv6Addr {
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

    /// Whether bits 64 to 71 of a /96 prefix are zero (RFC 6052 §2.2).
    pub(crate) fn has_zero_u_octet(self) -> bool {
        self.address.octets()[8] == 0
    }

    /// Extract the IPv4 address encoded by this RFC 6052 prefix, rejecting
    /// addresses with a different prefix or a nonzero reserved u octet. The
    /// bits after the IPv4 address are ignored (RFC 6052 §2.2).
    pub(super) fn extract(self, address: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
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

struct StaleRefreshRecheck {
    attempted_at: Instant,
    /// Set while the refresh runs. Dropping it wakes the clients that wait.
    in_flight: Option<tokio::sync::watch::Sender<()>>,
}

/// What a client does that finds only expired data.
enum StaleRefresh {
    /// Ask upstream: no attempt was made lately.
    Start,
    /// Another client is asking: wait for it, for the rest of the time that
    /// the first one waits.
    Join(tokio::sync::watch::Receiver<()>, Duration),
    /// An attempt failed lately: serve the expired data.
    Serve,
}

const DNSSEC_KEY_CACHE_CAPACITY: usize = 4096;
/// RFC 8767 §5 recommends giving refresh work a short chance to finish before
/// returning eligible stale data, with a client response budget near 1.8 s.
pub const DEFAULT_STALE_RESPONSE_TIMEOUT: Duration = Duration::from_millis(1800);
/// RFC 8767 §5 recommends retrying failed refreshes no more often than this.
const STALE_REFRESH_RECHECK_INTERVAL: Duration = Duration::from_secs(30);
const STALE_REFRESH_RECHECK_CAPACITY: usize = 4096;

tokio::task_local! {
    /// Set while answering a query whose RD bit is clear.
    static CACHE_ONLY: ();
    /// Privacy-clamped RFC 7871 EDNS Client Subnet for the current query.
    static QUERY_ECS: Option<crate::protocol::edns::ClientSubnet>;
    /// Granular RFC 8914 DNSSEC failure EDE recorded during validation.
    static LAST_DNSSEC_EDE: std::cell::Cell<Option<crate::protocol::edns::EdeCode>>;
    /// Optional RPZ engine + recorded hit for `rpz-nsdname` / `rpz-nsip` triggers during iteration.
    static QUERY_NS_RPZ: (
        crate::rpz::RpzEngine,
        std::cell::RefCell<Option<crate::rpz::policy::PolicyAction>>,
    );
}

/// Scope an RPZ engine across iterative resolution to enforce `rpz-nsdname` and `rpz-nsip`.
pub(crate) async fn with_ns_rpz<F, T>(
    rpz: crate::rpz::RpzEngine,
    fut: F,
) -> (T, Option<crate::rpz::policy::PolicyAction>)
where
    F: std::future::Future<Output = T>,
{
    QUERY_NS_RPZ
        .scope((rpz, std::cell::RefCell::new(None)), async move {
            let out = fut.await;
            let hit = QUERY_NS_RPZ.with(|(_, slot)| slot.borrow_mut().take());
            (out, hit)
        })
        .await
}

/// Check `rpz-nsdname` and `rpz-nsip` triggers against a referral's NS records and IPs.
/// Returns `true` if resolution must stop due to a blocking policy action.
pub(crate) fn check_ns_rpz(
    qname: &DnsName,
    ns_names: &[DnsName],
    ns_ips: &[std::net::IpAddr],
) -> bool {
    QUERY_NS_RPZ
        .try_with(|(rpz, slot)| {
            let hit = rpz
                .check_nsdname(qname, ns_names)
                .or_else(|| rpz.check_nsip(qname, ns_ips));
            if let Some(action) = hit
                && action != crate::rpz::policy::PolicyAction::Passthru
            {
                slot.replace(Some(action));
                return true;
            }
            false
        })
        .unwrap_or(false)
}

fn record_dnssec_ede(code: crate::protocol::edns::EdeCode) {
    let _ = LAST_DNSSEC_EDE.try_with(|slot| {
        if slot.get().is_none() {
            slot.set(Some(code));
        }
    });
}

fn take_dnssec_ede() -> Option<crate::protocol::edns::EdeCode> {
    LAST_DNSSEC_EDE
        .try_with(std::cell::Cell::take)
        .ok()
        .flatten()
}

/// Returns the active outbound RFC 7871 ECS option for the current task, if any.
pub(crate) fn current_query_ecs() -> Option<crate::protocol::edns::ClientSubnet> {
    QUERY_ECS.try_with(Clone::clone).ok().flatten()
}

/// Propagate the current task's RFC 7871 `QUERY_ECS` across `tokio::spawn`.
pub(crate) fn inherit_query_ecs<F>(fut: F) -> impl std::future::Future<Output = F::Output>
where
    F: std::future::Future,
{
    let ecs = current_query_ecs();
    QUERY_ECS.scope(ecs, fut)
}

/// Extract an RFC 7871 ECS option from an upstream DNS response, if present.
pub(crate) fn extract_response_ecs(msg: &Message) -> Option<crate::protocol::edns::ClientSubnet> {
    let opt = msg.edns.as_ref()?;
    opt.options
        .iter()
        .find(|o| o.code == crate::protocol::edns::opt_code::CLIENT_SUBNET)
        .and_then(|o| crate::protocol::edns::ClientSubnet::decode(&o.data).ok())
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

    /// Set the RFC 8767 §5 client response timer before this resolver is
    /// shared with listeners or other tasks.
    pub fn set_stale_response_timeout(&mut self, timeout: Duration) -> anyhow::Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            anyhow::anyhow!("stale response timeout must be configured before sharing the resolver")
        })?;
        inner.stale_response_timeout = timeout;
        Ok(())
    }

    /// Choose the addresses and ports that plain DNS queries leave from,
    /// before this resolver is shared with listeners or other tasks.
    pub fn set_sources(&mut self, sources: super::outgoing::Sources) -> anyhow::Result<()> {
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            anyhow::anyhow!("query sources must be configured before sharing the resolver")
        })?;
        inner.tcp_upstream_pool = TcpUpstreamPool::with_sources(sources);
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

    /// The expired entry for `key`, unless a newer answer for another type
    /// showed that the name became an alias (RFC 8767 §7).
    fn lookup_stale_answer(&self, key: &CacheKey) -> Option<Arc<CacheEntry>> {
        let is_alias = |entry: &CacheEntry| {
            entry
                .answers
                .iter()
                .any(|record| record.rtype == RecordType::CNAME && record.name == key.name)
        };
        let cache = &self.inner.cache;
        let stale = cache.lookup_stale(key)?;
        let replaced = !is_alias(&stale)
            && [
                RecordType::A,
                RecordType::AAAA,
                RecordType::HTTPS,
                RecordType::CNAME,
            ]
            .into_iter()
            .filter(|rtype| *rtype != key.rtype)
            .any(|rtype| {
                let other = CacheKey::new(key.name.clone(), rtype, key.rclass);
                cache
                    .lookup_internal(&other)
                    .or_else(|| cache.lookup_stale(&other))
                    .is_some_and(|entry| entry.inserted_at > stale.inserted_at && is_alias(&entry))
            });
        (!replaced).then_some(stale)
    }

    fn begin_stale_refresh(&self, key: &CacheKey) -> StaleRefresh {
        let now = Instant::now();
        let Ok(mut rechecks) = self.inner.stale_refresh_rechecks.lock() else {
            return StaleRefresh::Serve;
        };
        if let Some(state) = rechecks.get(key) {
            let elapsed = now.saturating_duration_since(state.attempted_at);
            if let Some(in_flight) = &state.in_flight {
                let left = self.inner.stale_response_timeout.saturating_sub(elapsed);
                return StaleRefresh::Join(in_flight.subscribe(), left);
            }
            if elapsed < STALE_REFRESH_RECHECK_INTERVAL {
                return StaleRefresh::Serve;
            }
            rechecks.remove(key);
        }
        if rechecks.len() >= STALE_REFRESH_RECHECK_CAPACITY {
            let oldest_key = rechecks
                .iter()
                .filter(|(_, state)| state.in_flight.is_none())
                .min_by_key(|(_, state)| state.attempted_at)
                .map(|(key, _)| key.clone());
            let Some(oldest_key) = oldest_key else {
                return StaleRefresh::Serve;
            };
            rechecks.remove(&oldest_key);
        }
        rechecks.insert(
            key.clone(),
            StaleRefreshRecheck {
                attempted_at: now,
                in_flight: Some(tokio::sync::watch::Sender::new(())),
            },
        );
        StaleRefresh::Start
    }

    fn finish_stale_refresh(&self, key: &CacheKey, succeeded: bool) {
        if let Ok(mut rechecks) = self.inner.stale_refresh_rechecks.lock() {
            if succeeded {
                rechecks.remove(key);
            } else if let Some(state) = rechecks.get_mut(key) {
                state.attempted_at = Instant::now();
                state.in_flight = None;
            }
        }
    }

    fn iteration_config(
        &self,
        validating: bool,
        validate_intermediate_responses: bool,
    ) -> super::iterator::IterationConfig {
        let intermediate_response_validator = if validating && validate_intermediate_responses {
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
            validating,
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
                zone_trust_points: Vec::new(),
                trust_anchor_store: None,
                stale_answer_ttl,
                stale_response_timeout: DEFAULT_STALE_RESPONSE_TIMEOUT,
                stale_refresh_rechecks: Mutex::new(HashMap::new()),
                tcp_upstream_pool: TcpUpstreamPool::new(),
                forward_zones: arc_swap::ArcSwap::default(),
                dns64_prefix: None,
                dns64_mapping: Dns64Mapping::default(),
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
            forward_zones.push(Arc::new(ForwardZone::compile(z, &dnssec_validator)?));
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
                zone_trust_points: Vec::new(),
                trust_anchor_store: None,
                stale_answer_ttl,
                stale_response_timeout: DEFAULT_STALE_RESPONSE_TIMEOUT,
                stale_refresh_rechecks: Mutex::new(HashMap::new()),
                tcp_upstream_pool: TcpUpstreamPool::new(),
                forward_zones: arc_swap::ArcSwap::from_pointee(forward_zones),
                dns64_prefix: None,
                dns64_mapping: Dns64Mapping::default(),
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
        let forward_zones: ForwardZoneSet = zones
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
                Some(Arc::new(ForwardZone {
                    config: z.clone(),
                    zone,
                    target: ForwardZoneTarget::Plain(servers),
                    dnssec: z.dnssec,
                }))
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
                zone_trust_points: Vec::new(),
                trust_anchor_store: None,
                stale_answer_ttl,
                stale_response_timeout: DEFAULT_STALE_RESPONSE_TIMEOUT,
                stale_refresh_rechecks: Mutex::new(HashMap::new()),
                tcp_upstream_pool: TcpUpstreamPool::new(),
                forward_zones: arc_swap::ArcSwap::from_pointee(forward_zones),
                dns64_prefix: None,
                dns64_mapping: Dns64Mapping::default(),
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
    /// Follows alias chains itself (bounded): a forwarded upstream that
    /// doesn't chase aliases must still reach terminal A records before
    /// synthesis. A DNAME already has its synthesized CNAME here.
    /// Each hop goes through `resolve`, so it benefits from (and
    /// populates) the per-name A cache; re-entry into synthesis is
    /// impossible because the inner queries have `rtype == A`.
    async fn dns64_synthesize(
        &self,
        name: &DnsName,
        rclass: RecordClass,
        prefix: Dns64Prefix,
        ttl_ceiling: u32,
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
            let a_resp = self
                .resolve_with_dnssec_ok(&qname, RecordType::A, rclass, false, true)
                .await;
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
            let records = synthesize_aaaa_records(&a_resp.answers, ttl_ceiling, |address| {
                self.inner.dns64_mapping.embed(prefix, address)
            });
            if records.iter().any(|r| r.rtype == RecordType::AAAA) {
                chain.extend(records);
                return Ok(Dns64Synthesis {
                    answers: chain,
                    authority: a_resp.authority,
                    additional: a_resp.additional,
                    validation_status,
                });
            }
            if a_resp.answers.iter().any(|rr| rr.rtype == RecordType::A) {
                // None of the addresses can be represented: no AAAA data.
                let mut terminal = a_resp;
                terminal.answers = records;
                prepend_dns64_cname_chain(&mut terminal, &mut chain);
                return Err(Box::new(terminal));
            }
            // No A records in this hop — follow the terminal CNAME, if any.
            let target = a_resp.answers.iter().rev().find_map(|rr| match &rr.rdata {
                RData::CNAME(t) => Some(t.clone()),
                _ => None,
            });
            chain.extend(records);
            if let Some(target) = target {
                qname = target;
            } else if a_resp.answers.iter().any(|record| {
                matches!(
                    dname_target(&qname, record),
                    Err(DnameTargetError::Malformed)
                )
            }) {
                let mut response = self.build_servfail(name, RecordType::A, rclass);
                chain.clear();
                prepend_dns64_cname_chain(&mut response, &mut chain);
                return Err(Box::new(response));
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

    /// Give IPv4 ranges their own DNS64 prefix. Builder-style, like
    /// [`Self::with_dns64`].
    pub fn with_dns64_mapping(mut self, mapping: Dns64Mapping) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.dns64_mapping = mapping;
        } else {
            tracing::error!("with_dns64_mapping called after the resolver was shared");
        }
        self
    }

    /// The IN-ADDR.ARPA name for a name in IP6.ARPA whose address DNS64 made.
    fn dns64_ptr_target(&self, name: &DnsName) -> Option<DnsName> {
        let prefix = self.inner.dns64_prefix?;
        dns64_ptr_target(name, |address| {
            self.inner.dns64_mapping.extract(prefix, address)
        })
    }

    /// Whether a trust anchor proves that `name` is in an unsigned zone, so
    /// that no AAAA denial for it could be validated.
    async fn is_proven_unsigned(&self, name: &DnsName) -> bool {
        let mut unproven = self.build_servfail(name, RecordType::AAAA, RecordClass::IN);
        unproven.header.rcode = Rcode::NoError;
        self.validate_response(name, RecordType::AAAA, &unproven)
            .await
            == ValidationStatus::Insecure
    }

    /// RFC 6147 §5.1.2 and §5.1.3: an AAAA lookup that failed counts as an
    /// empty answer. `response` is the failure. A validating resolver comes
    /// here only for a name in an unsigned zone.
    async fn dns64_after_failure(
        &self,
        key: &CacheKey,
        mut response: Message,
        prefix: Dns64Prefix,
        dnssec_passthrough: bool,
        validating: bool,
    ) -> Message {
        let ttl_ceiling = dns64_synthesis_ttl(&response);
        let synthesized = match self
            .dns64_synthesize(&key.name, key.rclass, prefix, ttl_ceiling, validating)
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
                true
            }
            Err(a_response) => {
                use_dns64_a_response(&mut response, *a_response);
                false
            }
        };
        if !dnssec_passthrough {
            let (status, anchor_fp) = if validating {
                (
                    ValidationStatus::Insecure,
                    self.current_trust_anchor_fingerprint().await,
                )
            } else {
                (ValidationStatus::Indeterminate, 0)
            };
            self.cache_upstream_response(
                key,
                &response,
                status,
                validating && synthesized,
                anchor_fp,
            );
        }
        response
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

    /// Maintain the configured trust anchors of zones below the root too, each
    /// with the store that `open` gives. Call after `with_trust_anchors` and
    /// before the resolver is shared with listeners or query tasks.
    pub async fn with_zone_trust_anchor_stores<E>(
        mut self,
        open: impl Fn(&DnsName) -> Result<PersistentTrustAnchorStore, E>,
    ) -> Result<Self, E> {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            for point in &mut inner.zone_trust_points {
                let store = open(&point.zone)?;
                store
                    .publish_active_anchors(&point.configured, |anchors| {
                        point.current.store(Arc::new(anchors));
                    })
                    .await;
                point.store = Some(Arc::new(store));
            }
        } else {
            tracing::error!("with_zone_trust_anchor_stores called after the resolver was shared");
        }
        Ok(self)
    }

    /// Use configured trust anchors (RFC 4035 §4.4). Call before the resolver
    /// is shared with listeners or query tasks.
    pub fn with_trust_anchors(mut self, configured: ConfiguredTrustAnchors) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            if !configured.root.is_empty() {
                inner.trust_anchors = configured.root;
            }
            inner.zone_trust_points = configured
                .zones
                .into_iter()
                .map(|(zone, anchors)| ZoneTrustPoint::new(zone, anchors))
                .collect();
        } else {
            tracing::error!("with_trust_anchors called after the resolver was shared");
        }
        self
    }

    /// The configured trust anchor closest to `name`, at or above it. It
    /// decides alone about the name: neither the root nor a parent zone can
    /// vouch for it or deny it (RFC 6840 Appendix C.1).
    fn zone_trust_point(&self, name: &DnsName) -> Option<&ZoneTrustPoint> {
        self.inner
            .zone_trust_points
            .iter()
            .filter(|point| is_subdomain_or_equal(name, &point.zone) && !point.is_deleted())
            .max_by_key(|point| point.zone.labels().len())
    }

    /// Whether `name` has a configured trust anchor and `zone` is above it.
    fn is_above_trust_anchor(&self, zone: &DnsName, name: &DnsName) -> bool {
        self.zone_trust_point(name)
            .is_some_and(|point| !is_subdomain_or_equal(zone, &point.zone))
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

    /// Run RFC 5011 active refreshes independently of client traffic, each
    /// trust point on its own schedule (section 2.3).
    pub(crate) async fn run_trust_anchor_refresh(
        self,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut zones = vec![DnsName::root()];
        zones.extend(
            self.inner
                .zone_trust_points
                .iter()
                .filter(|point| point.store.is_some())
                .map(|point| point.zone.clone()),
        );
        let mut schedules = tokio::task::JoinSet::new();
        for zone in zones {
            let resolver = self.clone();
            let shutdown = shutdown.clone();
            schedules.spawn(async move {
                run_rfc5011_refresh_schedule(shutdown, move || {
                    let resolver = resolver.clone();
                    let zone = zone.clone();
                    async move { resolver.refresh_trust_point(&zone).await }
                })
                .await;
            });
        }
        while schedules.join_next().await.is_some() {}
    }

    /// Ask for the DNSKEY RRset of a trust point, on the path that queries for
    /// its zone take, and apply what it says about the trust anchors.
    async fn refresh_trust_point(
        &self,
        zone: &DnsName,
    ) -> Result<(Duration, Duration), ChainValidationError> {
        let now = unix_time().ok_or(ChainValidationError::TrustAnchorState)?;
        self.refresh_trust_point_at(zone, now).await
    }

    async fn refresh_trust_point_at(
        &self,
        zone: &DnsName,
        now: u32,
    ) -> Result<(Duration, Duration), ChainValidationError> {
        let result = async {
            let response = self
                .fetch_dnssec_material_from(zone, RecordType::DNSKEY, true)
                .await?;
            let records = message_records(&response);
            match self.apply_trust_point_keys(zone, &records, now).await? {
                Some(TrustPointKeys { original_ttl, .. }) => {
                    trust_point_refresh_intervals(zone, &records, now, original_ttl)
                }
                // Every anchor is revoked, and nothing can add one again. The
                // queries go on, to see the revoked keys leave.
                None => trust_point_refresh_intervals(zone, &records, now, 0),
            }
        }
        .await;
        if let Err(error) = &result {
            tracing::warn!(zone = %zone, %error, "RFC 5011 DNSKEY refresh failed");
        }
        result
    }

    #[cfg(test)]
    async fn refresh_root_trust_anchors(
        &self,
    ) -> Result<(Duration, Duration), ChainValidationError> {
        self.refresh_trust_point(&DnsName::root()).await
    }

    #[cfg(test)]
    async fn refresh_root_trust_anchors_at(
        &self,
        now: u32,
    ) -> Result<(Duration, Duration), ChainValidationError> {
        self.refresh_trust_point_at(&DnsName::root(), now).await
    }

    /// Authenticate the DNSKEY RRset of a trust point with its current trust
    /// anchors, record what RFC 5011 makes of it, and cache the keys. `None`
    /// means that every trust anchor is revoked.
    async fn apply_trust_point_keys(
        &self,
        zone: &DnsName,
        records: &[ResourceRecord],
        now_unix: u32,
    ) -> Result<Option<TrustPointKeys>, ChainValidationError> {
        let point = self
            .inner
            .zone_trust_points
            .iter()
            .find(|point| point.zone == *zone);
        let (configured, store) = match point {
            Some(point) => (&point.configured, &point.store),
            None => (&self.inner.trust_anchors, &self.inner.trust_anchor_store),
        };
        let publish = async || {
            if let (Some(point), Some(store)) = (point, store) {
                store
                    .publish_active_anchors(configured, |anchors| {
                        point.current.store(Arc::new(anchors));
                    })
                    .await;
            }
        };
        // A DNSKEY RRset delivered without its RRSIGs fails here as
        // MissingRrset, which classifies as Bogus.
        let revocations = chain::verified_key_revocations(zone, records, now_unix)?;
        let now = u64::from(now_unix);
        if let Some(store) = store {
            let deleted = store
                .observe_verified_revocations(
                    now,
                    &zone_dnskeys(zone, records),
                    &revocations,
                    configured,
                )
                .await
                .map_err(|_| ChainValidationError::TrustAnchorState)?;
            publish().await;
            if deleted {
                return Ok(None);
            }
        }
        let anchors = match point {
            Some(point) => point.current.load_full(),
            None => Arc::new(self.current_trust_anchors().await),
        };
        let authenticated =
            chain::authenticate_anchored_dnskey_rrset(zone, records, &anchors, now_unix)?;
        if let Some(store) = store {
            store
                .observe_validated_root_rrset(
                    now,
                    authenticated.original_ttl,
                    &authenticated.keys,
                    &authenticated.validating_keys,
                    &revocations,
                    configured,
                )
                .await
                .map_err(|_| ChainValidationError::TrustAnchorState)?;
            publish().await;
        }
        let keys = without_verified_revocations(authenticated.keys, &revocations);
        if let Some(expires_at) = material_expiry(records, now_unix) {
            self.cache_zone_keys(zone.clone(), keys.clone(), expires_at)
                .await;
        }
        Ok(Some(TrustPointKeys {
            keys,
            original_ttl: authenticated.original_ttl,
        }))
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
            return compute_trust_anchor_fingerprint(&[], &self.inner.zone_trust_points);
        }
        let anchors = self.current_trust_anchors().await;
        compute_trust_anchor_fingerprint(&anchors, &self.inner.zone_trust_points)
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

    /// The forward zones of the current query or, outside one, those in force.
    fn forward_zones(&self) -> Arc<ForwardZoneSet> {
        QUERY_FORWARD_ZONES
            .try_with(Arc::clone)
            .unwrap_or_else(|_| self.inner.forward_zones.load_full())
    }

    /// Replace the forward zones without a restart. Returns whether anything
    /// changed; on an error nothing did.
    ///
    /// The cache may hold answers from the previous upstream path, including
    /// a denial of a zone that is now forwarded, so it is flushed. A query
    /// that started before the change can still store such an answer: when
    /// there are any, the cache is flushed again after the last one ends.
    pub(crate) fn set_forward_zones(&self, zones: &[ForwardZoneConfig]) -> anyhow::Result<bool> {
        let current = self.inner.forward_zones.load_full();
        if current.iter().map(|zone| &zone.config).eq(zones) {
            return Ok(false);
        }
        let next = zones
            .iter()
            .map(
                |config| match current.iter().find(|zone| zone.config == *config) {
                    Some(unchanged) => Ok(unchanged.clone()),
                    None => {
                        ForwardZone::compile(config, &self.inner.dnssec_validator).map(Arc::new)
                    }
                },
            )
            .collect::<anyhow::Result<ForwardZoneSet>>()?;
        drop(current);
        tracing::info!(count = next.len(), "Forward zones updated");
        let previous = self.inner.forward_zones.swap(Arc::new(next));
        let queries_in_flight = Arc::strong_count(&previous) > 1;
        self.inner.cache.flush();
        if queries_in_flight {
            let cache = self.inner.cache.clone();
            tokio::spawn(async move {
                let deadline = Instant::now() + FORWARD_ZONE_DRAIN_TIMEOUT;
                while Arc::strong_count(&previous) > 1 && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                cache.flush();
            });
        }
        Ok(true)
    }

    /// Check that a forward zone can be put in force, without doing it.
    pub(crate) fn check_forward_zone(&self, zone: &ForwardZoneConfig) -> anyhow::Result<()> {
        ForwardZone::compile(zone, &self.inner.dnssec_validator).map(drop)
    }

    /// Find the closest enclosing forward zone for a query name: the QNAME
    /// must equal the zone or lie below it on a label boundary, so
    /// `notexample.com` never matches `example.com`. The zone with the most
    /// labels wins.
    fn match_forward_zone(&self, name: &DnsName) -> Option<Arc<ForwardZone>> {
        self.forward_zones()
            .iter()
            .filter(|fz| name.is_subdomain_of(&fz.zone))
            .max_by_key(|fz| fz.zone.labels().len())
            .cloned()
    }

    /// Whether the same upstream path answers for both names: the same
    /// forward zone, or the global path for both. Names on different paths
    /// may live in different namespaces, so data learned for one proves
    /// nothing about the other.
    fn same_upstream_path(&self, left: &DnsName, right: &DnsName) -> bool {
        match (
            self.match_forward_zone(left),
            self.match_forward_zone(right),
        ) {
            (Some(left), Some(right)) => Arc::ptr_eq(&left, &right),
            (None, None) => true,
            _ => false,
        }
    }

    /// Whether `owner`, in a response to a query for `qname`, is exempt from
    /// validation: both belong to one forward zone with `dnssec = false`.
    /// Data for that zone from any other path, and data for other names from
    /// that zone's forwarders, is still validated.
    fn is_validation_exempt(&self, qname: &DnsName, owner: &DnsName) -> bool {
        self.match_forward_zone(qname).is_some_and(|fz| !fz.dnssec)
            && self.same_upstream_path(qname, owner)
    }

    async fn forward_to_zone_target(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        target: &ForwardZoneTarget,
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
                    true,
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
                    true,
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
                    true,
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
                    true,
                    checking_disabled,
                )
                .await
            }
        }
    }

    /// Resolve a query of a client that did not set DO.
    #[cfg(test)]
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
    #[cfg(test)]
    pub fn resolve_without_recursion<'a>(
        &'a self,
        name: &'a DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        client_dnssec_ok: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Message> + Send + 'a>> {
        self.resolve_without_recursion_with_ecs(
            name,
            rtype,
            rclass,
            checking_disabled,
            client_dnssec_ok,
            None,
        )
    }

    /// Same as [`Self::resolve_without_recursion`], scoped to an optional
    /// privacy-clamped RFC 7871 ECS prefix.
    pub fn resolve_without_recursion_with_ecs<'a>(
        &'a self,
        name: &'a DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        client_dnssec_ok: bool,
        client_ecs: Option<crate::protocol::edns::ClientSubnet>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Message> + Send + 'a>> {
        Box::pin(QUERY_ECS.scope(
            client_ecs,
            CACHE_ONLY.scope(
                (),
                self.resolve_with_dnssec_ok(
                    name,
                    rtype,
                    rclass,
                    checking_disabled,
                    client_dnssec_ok,
                ),
            ),
        ))
    }

    /// Resolve a client query while preserving its EDNS DO state and optional
    /// privacy-clamped RFC 7871 ECS option.
    pub fn resolve_with_ecs<'a>(
        &'a self,
        name: &'a DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        checking_disabled: bool,
        client_dnssec_ok: bool,
        client_ecs: Option<crate::protocol::edns::ClientSubnet>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Message> + Send + '_>> {
        Box::pin(QUERY_ECS.scope(
            client_ecs,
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
        Box::pin(LAST_DNSSEC_EDE.scope(
            std::cell::Cell::new(None),
            QUERY_FORWARD_ZONES.scope(self.forward_zones(), async move {
                let for_client = !super::iterator::has_shared_outbound_query_budget();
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
                    // Without DO the client cannot see NXNAME in the denial.
                    if for_client && !client_dnssec_ok && response.header.ad {
                        set_compact_denial_rcode(&mut response, true);
                    }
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
                if !for_client {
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
            }),
        ))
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
                // RFC 9460 §4.3: with DO=1, what proves a record from a
                // wildcard comes with it.
                let proofs = alias_response.authority.iter().filter(|record| {
                    client_dnssec_ok && crate::dnssec::denial::is_denial_record(record)
                });
                for record in alias_response.answers.iter().chain(proofs) {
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
                if address_response.header.rcode != Rcode::NoError
                    || address_response.answers.is_empty()
                {
                    continue;
                }
                let proofs = address_response.authority.into_iter().filter(|record| {
                    client_dnssec_ok && crate::dnssec::denial::is_denial_record(record)
                });
                for record in address_response.answers.into_iter().chain(proofs) {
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
                || (rtype == RecordType::PTR && self.dns64_ptr_target(name).is_some()));
        // This synthesized reverse alias is local DNS64 behavior and must
        // precede positive or negative cache entries under IP6.ARPA.
        if !dns64_forbidden
            && rtype == RecordType::PTR
            && rclass == RecordClass::IN
            && let Some(target) = self.dns64_ptr_target(name)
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
        let validation_required = request_dnssec && !checking_disabled && rclass == RecordClass::IN;
        let current_anchor_fp = if validation_required {
            self.current_trust_anchor_fingerprint().await
        } else {
            0
        };
        let cached_entry = if dnssec_passthrough {
            None
        } else {
            let query_ecs = current_query_ecs();
            let ecs_scoped = query_ecs.as_ref().and_then(|q| {
                for prefix in (1..=q.source_prefix_len).rev() {
                    let pk = Some(q.prefix_key(prefix));
                    let hit = self
                        .inner
                        .cache
                        .lookup(&key.clone().with_ecs_prefix(pk.clone()))
                        .or_else(|| {
                            self.inner
                                .cache
                                .lookup(&nxdomain_key.clone().with_ecs_prefix(pk))
                        })
                        .filter(|entry| {
                            entry.ecs_scope.as_ref().is_none_or(|scope| scope.covers(q))
                        });
                    if hit.is_some() {
                        return hit;
                    }
                }
                None
            });
            ecs_scoped
                .or_else(|| {
                    self.inner
                        .cache
                        .lookup(&key)
                        .or_else(|| self.inner.cache.lookup(&nxdomain_key))
                        .filter(|entry| match (&query_ecs, &entry.ecs_scope) {
                            (Some(q), Some(scope)) => scope.covers(q),
                            (None, Some(scope)) => scope.scope_prefix_len == 0,
                            _ => true,
                        })
                })
                .or_else(|| {
                    self.cached_nxdomain_cut(name, rclass, validation_required, current_anchor_fp)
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
            self.lookup_stale_answer(&key)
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
            match self.begin_stale_refresh(&refresh_key) {
                StaleRefresh::Start => {}
                StaleRefresh::Join(mut refresh, left) => {
                    // The sender sends nothing: the end of the refresh drops it.
                    if tokio::time::timeout(left, refresh.changed()).await.is_ok() {
                        return Box::pin(self.resolve_with_shared_budget(
                            name,
                            rtype,
                            rclass,
                            checking_disabled,
                            client_dnssec_ok,
                        ))
                        .await;
                    }
                    return self.build_stale_response(name, rtype, rclass, &stale);
                }
                StaleRefresh::Serve => {
                    tracing::debug!(name = %name, rtype = %rtype, "Serving stale data during refresh recheck interval");
                    return self.build_stale_response(name, rtype, rclass, &stale);
                }
            }
            let resolver = self.clone();
            let refresh_name = name.clone();
            let refresh_cache_key = refresh_key.clone();
            let mut refresh = tokio::spawn(inherit_query_ecs(QUERY_FORWARD_ZONES.scope(
                self.forward_zones(),
                async move {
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
                },
            )));
            match tokio::time::timeout(self.inner.stale_response_timeout, &mut refresh).await {
                // An error is a failure to refresh, also when it is this
                // resolver's own because the new data failed validation: the
                // expired data was valid.
                Ok(Ok(response)) if matches!(response.rcode_value(), 0 | 3) => return response,
                Ok(Ok(_)) => {}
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
    ) -> Option<Arc<CacheEntry>> {
        let labels = name.labels();
        for first_label in 1..labels.len() {
            let Ok(ancestor) = DnsName::from_labels(&labels[first_label..]) else {
                continue;
            };
            if !self.same_upstream_path(name, &ancestor)
                || self.is_above_trust_anchor(&ancestor, name)
            {
                // Above the forward zone's apex, or above the trust anchor
                // that decides about the name: another namespace.
                break;
            }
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

    /// RFC 6672 §3.4.1 step 1: the DNAME of the closest ancestor of `name`
    /// that has one in the cache, with the CNAME synthesized from it. Only a
    /// record that this resolver validated as Secure is used: a DNAME speaks
    /// for every name below it, so a forged one would do more harm than any
    /// other record (§3.4).
    fn cached_dname_answer(
        &self,
        name: &DnsName,
        rtype: RecordType,
        current_anchor_fp: u64,
    ) -> Option<Message> {
        let labels = name.labels();
        for first_label in 1..labels.len() {
            let owner = DnsName::from_labels(&labels[first_label..]).ok()?;
            if !self.same_upstream_path(name, &owner) || self.is_above_trust_anchor(&owner, name) {
                return None;
            }
            let key = CacheKey::new(owner.clone(), RecordType::DNAME, RecordClass::IN);
            let Some(entry) = self.inner.cache.lookup_internal(&key).filter(|entry| {
                !entry.negative
                    && entry.validation_status == Some(ValidationStatus::Secure)
                    && entry.trust_anchor_fingerprint == current_anchor_fp
                    && unix_time().is_some_and(|now| !entry.signatures_expired_at(now))
            }) else {
                continue;
            };
            let mut response = self.build_cached_response(name, rtype, RecordClass::IN, &entry);
            response
                .answers
                .retain(|record| is_dname_or_its_signature(record, &owner));
            response.authority.clear();
            complete_dname_answer(&mut response, name);
            response.header.ns_count = 0;
            let redirects = is_dname_overflow(&response)
                || response
                    .answers
                    .iter()
                    .any(|record| record.name == *name && record.rtype == RecordType::CNAME);
            return redirects.then_some(response);
        }
        None
    }

    /// Cache each DNAME of a validated answer under its own name, so that it
    /// redirects the other names below it (RFC 6672 §3.4). A DNAME that is not
    /// Secure stays part of the answer it came with, and one that was expanded
    /// from a wildcard says nothing about other names (§3.3).
    async fn cache_validated_dnames(
        &self,
        asked: &DnsName,
        response: &Message,
        trust_anchor_fingerprint: u64,
    ) {
        if !self.inner.cache.is_enabled() {
            return;
        }
        let Some(now) = unix_time() else {
            return;
        };
        for rrset in group_rrsets(response) {
            if rrset[0].rtype != RecordType::DNAME || rrset[0].ttl == 0 {
                continue;
            }
            let owner = rrset[0].name.clone();
            let key = CacheKey::new(owner.clone(), RecordType::DNAME, RecordClass::IN);
            let known = self.inner.cache.lookup_internal(&key).is_some_and(|entry| {
                entry.validation_status == Some(ValidationStatus::Secure)
                    && entry.trust_anchor_fingerprint == trust_anchor_fingerprint
                    && !entry.signatures_expired_at(now)
                    && entry
                        .answers
                        .iter()
                        .any(|record| record.rdata == rrset[0].rdata)
            });
            if known {
                continue;
            }
            let all_records = message_records(response);
            let outcome = chain::with_validation_budget(self.classify_rrset(
                asked,
                response,
                &all_records,
                &rrset,
                now,
            ))
            .await;
            let verified = outcome.status == ValidationStatus::Secure
                && outcome.verified_by.is_some_and(|(_, labels)| {
                    !crate::dnssec::denial::is_wildcard_expansion(&owner, labels)
                });
            if !verified {
                continue;
            }
            let answers: Vec<_> = response
                .answers
                .iter()
                .filter(|record| is_dname_or_its_signature(record, &owner))
                .cloned()
                .collect();
            let ttl = answers.iter().map(|record| record.ttl).min().unwrap_or(0);
            if ttl == 0 {
                continue;
            }
            let signatures_expire_at =
                crate::cache::entry::earliest_signature_expiration(answers.iter(), now);
            let mut entry = CacheEntry::new(answers, vec![], vec![], ttl, false, Rcode::NoError);
            entry.validation_status = Some(ValidationStatus::Secure);
            entry.signatures_expire_at = signatures_expire_at;
            entry.trust_anchor_fingerprint = trust_anchor_fingerprint;
            self.inner
                .cache
                .remove(&CacheKey::nxdomain(owner, RecordClass::IN));
            self.inner.cache.insert_preserving_ttl(key, entry);
        }
    }

    /// Send one client question upstream: to the forward zone that holds the
    /// name, else to the global forwarders, else to the authoritative servers.
    /// `cached_dname` is the redirection that the cache already gives.
    async fn query_upstream(
        &self,
        question: &CacheKey,
        checking_disabled: bool,
        validation_required: bool,
        dnssec_passthrough: bool,
        cached_dname: Option<Message>,
    ) -> anyhow::Result<Message> {
        let (name, rtype, rclass) = (&question.name, question.rtype, question.rclass);
        // Only set CD=1 upstream when local validation will actually run (or client set CD=1),
        // so non-IN classes such as QCLASS=ANY do not disable upstream DNSSEC validation.
        let ask_upstream = async |name: &DnsName| {
            let forward_cd = checking_disabled
                || (validation_required && !self.is_validation_exempt(name, name));
            if let Some(forward_zone) = self.match_forward_zone(name) {
                tracing::debug!(name = %name, "Using forward zone");
                self.forward_to_zone_target(name, rtype, rclass, &forward_zone.target, forward_cd)
                    .await
            } else if !self.has_global_forwarders() {
                self.resolve_recursive(
                    name,
                    rtype,
                    self.inner.dnssec_validator.is_enabled() && !checking_disabled,
                    dnssec_passthrough,
                )
                .await
            } else {
                self.resolve_forwarded(name, rtype, rclass, forward_cd)
                    .await
            }
        };
        let ask = async |name: &DnsName| {
            let mut response = ask_upstream(name).await?;
            complete_dname_answer(&mut response, name);
            Ok::<_, anyhow::Error>(response)
        };
        let mut response = match cached_dname {
            Some(alias) => match alias_left_open(&alias, name, rtype) {
                Some(target) => {
                    let next = ask(&target).await?;
                    if answers_alias(&next) {
                        let mut response = alias;
                        append_alias_answer(&mut response, next);
                        response
                    } else {
                        ask(name).await?
                    }
                }
                // The name is too long after the substitution.
                None => alias,
            },
            None => ask(name).await?,
        };
        // An authoritative server used as a forwarder follows an alias only
        // inside its own zones. Ask for the rest of the chain here, each name
        // on its own path. If that fails, the answer stays as it was.
        for _ in 0..MAX_FORWARDED_ALIASES {
            let Some(target) = alias_left_open(&response, name, rtype) else {
                break;
            };
            tracing::debug!(original = %name, target = %target, "Following an alias that the forwarder left open");
            match ask(&target).await {
                Ok(next) if answers_alias(&next) => append_alias_answer(&mut response, next),
                _ => break,
            }
        }
        super::attribute_upstream_edes(&mut response);
        // RFC 2181 §§5, 5.2: a response is never sent on, or cached, with
        // RRsets whose TTLs differ or whose records repeat.
        for section in [
            &mut response.answers,
            &mut response.authority,
            &mut response.additional,
        ] {
            crate::protocol::record::unify_rrsets(section);
        }
        response.header.an_count = response.answers.len() as u16;
        response.header.ns_count = response.authority.len() as u16;
        response.header.ar_count = response.additional.len() as u16;
        Ok(response)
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
        let dnssec_passthrough = client_dnssec_ok && checking_disabled;
        let dns64_forbidden = client_dnssec_ok
            && checking_disabled
            && self.inner.dns64_prefix.is_some()
            && rclass == RecordClass::IN
            && (rtype == RecordType::AAAA
                || (rtype == RecordType::PTR && self.dns64_ptr_target(name).is_some()));
        let key = CacheKey::new(name.clone(), rtype, rclass);
        let nxdomain_key = CacheKey::nxdomain(name.clone(), rclass);
        let validation_required = request_dnssec && !checking_disabled && rclass == RecordClass::IN;
        let current_anchor_fp = if validation_required {
            self.current_trust_anchor_fingerprint().await
        } else {
            0
        };
        // Iterative root hints are defined for class IN only (RFC 1035 / RFC 6895):
        // refuse non-IN recursive queries instead of sending IN queries to root servers.
        if rclass != RecordClass::IN
            && self.match_forward_zone(name).is_none()
            && !self.has_global_forwarders()
        {
            let mut refused = self.build_servfail(name, rtype, rclass);
            refused.header.rcode = Rcode::Refused;
            return refused;
        }
        // RFC 6672 §3.4.1 step 1: a validated DNAME in the cache redirects the
        // names below it without asking for them.
        let cached_dname = (validation_required && current_anchor_fp != 0)
            .then(|| self.cached_dname_answer(name, rtype, current_anchor_fp))
            .flatten();
        let ask = |cached_dname| {
            self.query_upstream(
                &key,
                checking_disabled,
                validation_required,
                dnssec_passthrough,
                cached_dname,
            )
        };
        let ask_and_validate = async |cached_dname| {
            let result = ask(cached_dname).await;
            let status = match &result {
                Ok(response)
                    if matches!(response.rcode_value(), 0 | 3) || is_dname_overflow(response) =>
                {
                    Some(self.validate_response(name, rtype, response).await)
                }
                _ => None,
            };
            (result, status)
        };
        let (result, validated) = if validation_required {
            let first_attempt = super::resend::FirstAttempt::default();
            let mut outcome = Box::pin(first_attempt.observe(ask_and_validate(cached_dname))).await;
            // RFC 4035 §5.4: a denial proof may be incomplete because of the
            // server or the path, so ask again, once.
            if outcome.1 == Some(ValidationStatus::Bogus) {
                tracing::debug!(name = %name, rtype = %rtype, "Response did not validate; asking again");
                let second = Box::pin(first_attempt.resend(ask_and_validate(None))).await;
                if second
                    .1
                    .is_some_and(ValidationStatus::is_servable_after_validation)
                {
                    outcome = second;
                }
            }
            outcome
        } else {
            (ask(None).await, None)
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
                if let Some(status) = validated
                    && !status.is_servable_after_validation()
                {
                    self.record_dnssec_status(status);
                    let mut failure = self.build_servfail(name, rtype, rclass);
                    add_validation_failure_ede(&mut failure, status);
                    return failure;
                }
                // RFC 8767: responses other than NOERROR and NXDOMAIN do
                // not refresh cached data. SERVFAIL (and other upstream
                // errors) may therefore fall back to an eligible stale
                // answer, and must never be inserted as an empty NOERROR
                // cache entry by the normal success path below.
                if !dnssec_passthrough
                    && let Some(stale) = self
                        .lookup_stale_answer(&key)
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
                // RFC 6672 §2.2: the name has no data of any type, so there is
                // nothing for DNS64 to look up either.
                if is_dname_overflow(&response) {
                    if let Some(status) = validated {
                        self.record_dnssec_status(status);
                        if let Some(now) = unix_time() {
                            cap_ttls_to_signatures(&mut response, now);
                        }
                        self.cache_validated_dnames(name, &response, current_anchor_fp)
                            .await;
                    }
                    return response;
                }
                if request_dnssec
                    && !checking_disabled
                    && self.inner.dns64_prefix.is_some()
                    && rtype == RecordType::AAAA
                    && rclass == RecordClass::IN
                    && !self.is_proven_unsigned(name).await
                {
                    // RFC 6147 §5.5 requires validating the AAAA denial
                    // before querying A. An upstream error is not an
                    // authenticated denial and cannot authorize synthesis,
                    // except where the zone has no signatures at all.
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
                    return self
                        .dns64_after_failure(
                            &key,
                            response,
                            prefix,
                            dnssec_passthrough,
                            request_dnssec && !checking_disabled,
                        )
                        .await;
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
                    let status = validated.unwrap_or(ValidationStatus::Indeterminate);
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
                let excluded_aaaa = dns64_in_scope
                    && response.answers.iter().any(|record| {
                        is_dns64_excluded_aaaa(record, &self.inner.dns64_excluded_prefixes)
                    });
                if excluded_aaaa {
                    if validation_required && let Some(now) = unix_time() {
                        cap_ttls_to_signatures(&mut response, now);
                    }
                    // The signatures cover the whole RRset, not what is left.
                    response.answers.retain(|record| {
                        !is_dns64_excluded_aaaa(record, &self.inner.dns64_excluded_prefixes)
                            && !is_rrsig_over_aaaa(record)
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
                        // RFC 6147 §5.4: without an A record either, the
                        // client gets the answer to its own question, whose
                        // proof covers AAAA.
                        Err(a_response)
                            if a_response.header.rcode == Rcode::NoError && !excluded_aaaa => {}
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
                } else if let Some(status) = validated {
                    status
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
                    complete_dname_answer(&mut response, name);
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
                        anchor_fp,
                    );
                    if validation_required && anchor_fp != 0 && !dns64_a_fallback {
                        self.cache_validated_dnames(name, &response, anchor_fp)
                            .await;
                    }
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
                        .lookup_stale_answer(&key)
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
                    && !self.is_proven_unsigned(name).await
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
                    let failure = self.build_servfail(name, rtype, rclass);
                    let response = self
                        .dns64_after_failure(
                            &key,
                            failure,
                            prefix,
                            dnssec_passthrough,
                            request_dnssec && !checking_disabled,
                        )
                        .await;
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
            && self.inner.zone_trust_points.is_empty()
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
        // RFC 6672 §2.2: YXDOMAIN needs no proof of absence. The DNAME, which
        // is validated below, shows that the name cannot exist.
        let overflow = is_dname_overflow(response);
        if overflow && !dname_overflows(&response.answers, qname) {
            return ValidationStatus::Bogus;
        }
        if !overflow
            && let Some(terminal) = negative_cname_target(response, qname, qtype)
            && (response.header.rcode == Rcode::NxDomain || has_denial_proof)
        {
            return self
                .validate_denial(qname, &terminal, qtype, response)
                .await;
        }
        if (response.header.rcode != Rcode::NoError && !overflow) || response.answers.is_empty() {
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
        let mut expansions = Vec::new();
        let mut denials: Vec<(DnsName, Vec<ResourceRecord>)> = Vec::new();
        for rrset in &rrsets {
            let outcome = self
                .classify_rrset(qname, response, &all_records, rrset, now)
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
            let expanded = crate::dnssec::denial::is_wildcard_expansion(&rrset[0].name, labels);
            if matches!(rrset[0].rtype, RecordType::NSEC | RecordType::NSEC3) && !expanded {
                denials.push((signer.clone(), rrset.clone()));
            }
            let is_answer = response
                .answers
                .iter()
                .any(|answer| answer.name == rrset[0].name && answer.rtype == rrset[0].rtype);
            if is_answer && expanded {
                expansions.push((rrset[0].name.clone(), signer, labels));
            }
        }
        status = status.worst(Self::classify_wildcard_expansions(&expansions, &denials));
        // A chain of aliases that ends without data is NODATA for its last
        // target. If the aliases are Secure, a missing proof is as wrong as
        // it is without aliases (RFC 4035 section 5.4).
        if status == ValidationStatus::Secure
            && !overflow
            && qtype != RecordType::ANY
            && let Some(terminal) = negative_cname_target(response, qname, qtype)
        {
            return if self.is_validation_exempt(qname, &terminal) {
                ValidationStatus::Insecure
            } else {
                self.classify_unsigned_rrset(&terminal).await
            };
        }
        status
    }

    /// RFC 4035 section 5.3.4: an RRset expanded from a wildcard needs the
    /// proof that no closer name exists, from the zone that signed it.
    /// `denials` holds the authenticated NSEC and NSEC3 RRsets by signer.
    fn classify_wildcard_expansions(
        expansions: &[(DnsName, DnsName, u8)],
        denials: &[(DnsName, Vec<ResourceRecord>)],
    ) -> ValidationStatus {
        let mut status = ValidationStatus::Secure;
        for (owner, signer, labels) in expansions {
            let denial_records: Vec<_> = denials
                .iter()
                .filter(|(denial_signer, _)| denial_signer == signer)
                .flat_map(|(_, rrset)| rrset.iter().cloned())
                .collect();
            match crate::dnssec::denial::prove_wildcard_expansion(
                owner,
                signer,
                *labels,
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
    /// `asked` is the name the response's query was sent for.
    async fn classify_rrset(
        &self,
        asked: &DnsName,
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
        if self.is_validation_exempt(asked, owner) {
            return RrsetValidation::status(ValidationStatus::Insecure);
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
            if self
                .inner
                .zone_trust_points
                .iter()
                .any(|point| point.zone == sub && !point.is_deleted())
                || self.inner.delegation_cache.contains_zone(&sub)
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

    /// Validate a negative answer whose denied name is the one queried.
    async fn validate_negative_response(
        &self,
        qname: &DnsName,
        qtype: RecordType,
        response: &Message,
    ) -> ValidationStatus {
        self.validate_denial(qname, qname, qtype, response).await
    }

    /// Validate a negative answer (NXDOMAIN or NODATA, possibly after a CNAME
    /// chain). Every RRset is classified; the denial must come from
    /// authenticated NSEC or NSEC3 records of the zone that encloses QNAME,
    /// unless QNAME is provably insecure. Aliases expanded from a wildcard
    /// need their own proof, which can come from another zone. `qname` is the name denied, at the
    /// end of the chain; `asked` is the name the query was sent for.
    async fn validate_denial(
        &self,
        asked: &DnsName,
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
        let mut status = ValidationStatus::Secure;
        let mut expansions = Vec::new();
        let mut denials: Vec<(DnsName, Vec<ResourceRecord>)> = Vec::new();
        for rrset in group_rrsets(response) {
            let outcome = self
                .classify_rrset(asked, response, &all_records, &rrset, now)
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
            let Some((signer, labels)) = outcome.verified_by else {
                continue;
            };
            let expanded = crate::dnssec::denial::is_wildcard_expansion(&rrset[0].name, labels);
            if !matches!(rrset[0].rtype, RecordType::NSEC | RecordType::NSEC3) {
                if expanded {
                    expansions.push((rrset[0].name.clone(), signer, labels));
                }
                continue;
            }
            if rrset[0].rtype == RecordType::NSEC3
                && crate::dnssec::denial::nsec3_owner_zone(&rrset[0]).as_ref() != Some(&signer)
            {
                return ValidationStatus::Bogus;
            }
            // The NSEC record of a wildcard, replayed at a name that the
            // wildcard would match, says nothing about that name.
            if !expanded {
                denials.push((signer, rrset));
            }
        }
        status = status.worst(Self::classify_wildcard_expansions(&expansions, &denials));
        if !status.is_servable_after_validation() {
            return status;
        }
        // The denial must come from the zone that encloses QNAME. Another
        // zone can only have contributed the proof of an expanded alias.
        let denial_signer = denials
            .iter()
            .map(|(signer, _)| signer)
            .filter(|signer| is_subdomain_or_equal(qname, signer))
            .max_by_key(|signer| signer.labels().len())
            .cloned();
        if denials.iter().any(|(signer, _)| {
            Some(signer) != denial_signer.as_ref()
                && !expansions
                    .iter()
                    .any(|(_, expansion_signer, _)| expansion_signer == signer)
        }) {
            return ValidationStatus::Bogus;
        }
        let Some(denial_signer) = denial_signer else {
            // RFC 4035 section 5.4: without an authenticated denial a
            // negative answer is acceptable only when QNAME itself is
            // provably insecure; in a signed zone it is Bogus.
            if self.is_validation_exempt(asked, qname) {
                return status.worst(ValidationStatus::Insecure);
            }
            return status.worst(self.classify_unsigned_rrset(qname).await);
        };
        // A zone above the trust anchor of QNAME can deny only its DS.
        if self.is_above_trust_anchor(&denial_signer, qname)
            && !(qtype == RecordType::DS
                && self
                    .zone_trust_point(qname)
                    .is_some_and(|point| point.zone == *qname))
        {
            return ValidationStatus::Bogus;
        }
        let denial_records: Vec<_> = denials
            .into_iter()
            .filter(|(signer, _)| *signer == denial_signer)
            .flat_map(|(_, rrset)| rrset)
            .collect();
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
                // Nor can the NSEC record of a wildcard, replayed at a name
                // that it would match, prove anything about that name.
                let expanded = matches!(&signature.rdata, RData::Raw { data, .. }
                if RrsigData::from_rdata(data).is_some_and(|parsed| {
                    crate::dnssec::denial::is_wildcard_expansion(&rrset[0].name, parsed.labels)
                }));
                if &signer != parent || expanded {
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

    /// The keys of a trust point, and their expiry. It is an insecure
    /// delegation when every trust anchor is revoked.
    async fn trust_point_keys(
        &self,
        zone: &DnsName,
        now_unix: u32,
    ) -> Result<(Vec<DnskeyData>, Option<Instant>), ChainValidationError> {
        if zone.is_root()
            && let Some(store) = &self.inner.trust_anchor_store
            && store.trust_point_deleted(&self.inner.trust_anchors).await
        {
            return Err(ChainValidationError::InsecureDelegation);
        }
        if let Some(cached) = self.cached_zone_keys(zone).await {
            return Ok((cached.keys, Some(cached.expires_at)));
        }
        let response = self.fetch_dnssec_material(zone, RecordType::DNSKEY).await?;
        let records = message_records(&response);
        let authenticated = self
            .apply_trust_point_keys(zone, &records, now_unix)
            .await?
            .ok_or(ChainValidationError::InsecureDelegation)?;
        Ok((authenticated.keys, material_expiry(&records, now_unix)))
    }

    /// Fetch and authenticate DNSKEY sets from the closest trust anchor
    /// through `zone`.
    async fn authenticated_zone_keys(
        &self,
        zone: &DnsName,
        now_unix: u32,
    ) -> Result<Vec<DnskeyData>, ChainValidationError> {
        let (mut parent, (mut parent_keys, mut parent_expiry)) = loop {
            let anchored = self.zone_trust_point(zone);
            let trust_point = anchored.map_or_else(DnsName::root, |point| point.zone.clone());
            match self.trust_point_keys(&trust_point, now_unix).await {
                // Its last anchor has just been revoked: the next trust point
                // above it decides (RFC 5011 section 5).
                Err(ChainValidationError::InsecureDelegation)
                    if anchored.is_some_and(ZoneTrustPoint::is_deleted) => {}
                keys => break (trust_point, keys?),
            }
        };

        // RFC 4035 section 5: the chain runs through the DS RRset at each zone
        // cut, not at each label. `parent` is the closest enclosing zone whose
        // keys are authenticated; a label inside it that is proven not to be
        // a delegation (an existing name or an empty non-terminal) keeps it.
        let zone_labels = zone.labels().len();
        for suffix_len in parent.labels().len() + 1..=zone_labels {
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
        self.fetch_dnssec_material_from(name, rtype, false).await
    }

    /// `fresh` leaves the answers in this resolver's own cache aside.
    async fn fetch_dnssec_material_from(
        &self,
        name: &DnsName,
        rtype: RecordType,
        fresh: bool,
    ) -> Result<Message, ChainValidationError> {
        let response = if let Some(forward_zone) = self.match_forward_zone(name) {
            self.forward_to_zone_target(name, rtype, RecordClass::IN, &forward_zone.target, true)
                .await
        } else if self.has_global_forwarders() {
            self.resolve_forwarded(name, rtype, RecordClass::IN, true)
                .await
        } else {
            let root_hints = self.effective_root_hints();
            let mut config = self.iteration_config(true, false);
            if fresh {
                config.answer_cache = None;
            }
            super::iterator::iterate_with_tcp_pool(
                name,
                rtype,
                &root_hints,
                config,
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
        validate_responses: bool,
        bypass_answer_cache: bool,
    ) -> anyhow::Result<Message> {
        let validating = self.inner.dnssec_validator.is_enabled();
        let mut iteration_config = self.iteration_config(validating, validate_responses);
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
            if merged.header.rcode == Rcode::YxDomain {
                break;
            }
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
                        let mut config = self.iteration_config(validating, validate_responses);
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

            append_alias_answer(&mut merged, cname_response);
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
    ) -> anyhow::Result<Message> {
        let has_encrypted = !self.inner.doq_forwarders.is_empty()
            || !self.inner.doh_forwarders.is_empty()
            || !self.inner.dot_forwarders.is_empty();
        if has_encrypted {
            let deadline = tokio::time::Instant::now() + self.inner.query_timeout;
            let mut last_err = None;
            let mut error_response = None;
            if !self.inner.doq_forwarders.is_empty() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !remaining.is_zero() {
                    match super::doq_upstream::forward_doq(
                        name,
                        rtype,
                        rclass,
                        &self.inner.doq_forwarders,
                        remaining,
                        true,
                        checking_disabled,
                    )
                    .await
                    {
                        Ok(resp) if matches!(resp.rcode_value(), 0 | 3) => return Ok(resp),
                        Ok(resp) => {
                            error_response.get_or_insert(resp);
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "DoQ forwarders failed; failing over to next encrypted transport");
                            last_err = Some(e);
                        }
                    }
                }
            }
            if !self.inner.doh_forwarders.is_empty() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !remaining.is_zero() {
                    match super::doh_upstream::forward_doh(
                        name,
                        rtype,
                        rclass,
                        &self.inner.doh_forwarders,
                        remaining,
                        true,
                        checking_disabled,
                    )
                    .await
                    {
                        Ok(resp) if matches!(resp.rcode_value(), 0 | 3) => return Ok(resp),
                        Ok(resp) => {
                            error_response.get_or_insert(resp);
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "DoH forwarders failed; failing over to next encrypted transport");
                            last_err = Some(e);
                        }
                    }
                }
            }
            if !self.inner.dot_forwarders.is_empty() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !remaining.is_zero() {
                    match super::dot_upstream::forward_dot(
                        name,
                        rtype,
                        rclass,
                        &self.inner.dot_forwarders,
                        remaining,
                        true,
                        checking_disabled,
                    )
                    .await
                    {
                        Ok(resp) if matches!(resp.rcode_value(), 0 | 3) => return Ok(resp),
                        Ok(resp) => {
                            error_response.get_or_insert(resp);
                        }
                        Err(e) => {
                            last_err = Some(e);
                        }
                    }
                }
            }
            if let Some(resp) = error_response {
                return Ok(resp);
            }
            return Err(
                last_err.unwrap_or_else(|| anyhow::anyhow!("encrypted forwarder query timed out"))
            );
        }
        super::forwarder::forward_with_tcp_pool(
            name,
            rtype,
            rclass,
            &self.inner.forwarders,
            self.inner.query_timeout,
            true,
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
            compute_trust_anchor_fingerprint(
                &self.inner.trust_anchors,
                &self.inner.zone_trust_points,
            )
        } else {
            0
        };
        self.cache_upstream_response(
            key,
            response,
            validation_status,
            dns64_synthesized,
            anchor_fp,
        );
    }

    /// Cache a successful DNS response with bailiwick validation.
    /// The entry keeps the DNSSEC records, for the clients that set DO.
    fn cache_upstream_response(
        &self,
        key: &CacheKey,
        response: &Message,
        validation_status: ValidationStatus,
        dns64_synthesized: bool,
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
        // cache NXDOMAIN/NODATA. An SOA of another zone does not count: §6
        // wants the SOA in every answer from the cache, and that one is not
        // about the name. Include any CNAME answer TTL in the overall
        // response lifetime when the final target is negative.
        let negative_ttl = response
            .authority
            .iter()
            .filter_map(|rr| {
                if let crate::protocol::rdata::RData::SOA(soa) = &rr.rdata
                    && rr.rclass == key.rclass
                    && is_in_bailiwick_authority(&rr.name, terminal_name)
                {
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
        // RFC 2308 §§5, 6: without validation the proof stays as well, for the
        // DO=1 clients that validate it. A signature must place it in a zone
        // that contains a name of the answer.
        let relayed = !self.inner.dnssec_validator.is_enabled();
        let signed_in_answering_zone = |proof: &ResourceRecord| {
            response.authority.iter().any(|rr| {
                rr.name == proof.name
                    && rrsig_type_covered(rr) == Some(u16::from(proof.rtype))
                    && rrsig_signer(rr).is_some_and(|zone| {
                        proof.name.is_subdomain_of(&zone)
                            && chain_names.iter().any(|name| name.is_subdomain_of(&zone))
                    })
            })
        };
        let proof_rrsets: HashSet<(DnsName, RecordType)> = response
            .authority
            .iter()
            .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
            .filter(|rr| validated || (relayed && signed_in_answering_zone(rr)))
            .map(|rr| (rr.name.clone(), rr.rtype))
            .collect();
        let is_proof = |rr: &ResourceRecord| {
            !proof_rrsets.is_empty()
                && match rr.rtype {
                    RecordType::NSEC | RecordType::NSEC3 => {
                        proof_rrsets.contains(&(rr.name.clone(), rr.rtype))
                    }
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
        let proof_ttl = authority
            .iter()
            .filter(|rr| negative && is_proof(rr))
            .map(|rr| rr.ttl)
            .min()
            .unwrap_or(u32::MAX);
        let ttl = ttl.min(proof_ttl);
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

        let upstream_ecs = extract_response_ecs(response);
        let query_ecs = current_query_ecs();
        let storage_ecs_prefix = match (&query_ecs, &upstream_ecs) {
            (_, Some(u)) if u.scope_prefix_len == 0 => None,
            (_, Some(u)) => Some(u.scope_prefix_key()),
            (Some(q), None) => Some(q.source_prefix_key()),
            (None, None) => None,
        };
        let mut entry = CacheEntry::new(
            answers,
            authority.clone(),
            additional,
            ttl,
            negative,
            negative_rcode,
        );
        entry.ecs_scope = upstream_ecs;
        entry.validation_status = self
            .inner
            .dnssec_validator
            .is_enabled()
            .then_some(validation_status);
        entry.dns64_synthesized = dns64_synthesized;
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
            if !self.same_upstream_path(&key.name, &target) {
                return;
            }
            let target_ttl = negative_ttl_value.unwrap_or_default().min(proof_ttl);
            if target_ttl == 0 {
                return;
            }
            let mut target_entry =
                CacheEntry::new(vec![], authority, vec![], target_ttl, true, negative_rcode);
            target_entry.validation_status = self
                .inner
                .dnssec_validator
                .is_enabled()
                .then_some(validation_status);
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
        }
        .with_ecs_prefix(storage_ecs_prefix);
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
            } else {
                entry.denial_proof_with_adjusted_ttl()
            },
            additional: Vec::new(),
            edns: entry
                .ecs_scope
                .as_ref()
                .map(|ecs| crate::protocol::edns::EdnsOpt {
                    options: vec![crate::protocol::edns::EdnsOption::client_subnet(ecs)],
                    ..crate::protocol::edns::EdnsOpt::default()
                }),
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

/// The zone that made the RRSIG `record`.
fn rrsig_signer(record: &ResourceRecord) -> Option<DnsName> {
    match &record.rdata {
        RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
            let signer = RrsigData::from_rdata(data)?.signer_name;
            DnsName::decode_uncompressed(&signer, 0)
                .ok()
                .map(|(name, _)| name)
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
/// any DNSSEC RR type the client explicitly asked for. ANY asks for all the
/// types in the answer section (RFC 3225 §3).
fn strip_authenticating_dnssec_rrs(response: &mut Message, requested_type: RecordType) {
    let should_keep = |record: &ResourceRecord| {
        !crate::cache::entry::is_dnssec_authentication_type(record.rtype)
            || record.rtype == requested_type
    };
    if requested_type != RecordType::ANY {
        response.answers.retain(should_keep);
    }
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
        ValidationStatus::Bogus if is_failure => {
            (take_dnssec_ede().unwrap_or(EdeCode::DnssecBogus), "")
        }
        ValidationStatus::Indeterminate if is_failure => (EdeCode::DnssecIndeterminate, ""),
        _ => return,
    };
    add_ede(response, code, extra_text);
}

/// EXTRA-TEXT of the EDE sent when validation stops at a work limit.
const VALIDATION_LIMIT_EDE_TEXT: &str = "DNSSEC validation work limit exceeded";

/// How many aliases one answer of a forwarder may leave to the resolver.
const MAX_FORWARDED_ALIASES: usize = 8;

/// The last target of a chain of aliases that the response neither answers
/// nor denies. An SOA, NSEC or NSEC3 record in the authority section says
/// that there is no data (RFC 2308 section 2.2).
fn alias_left_open(response: &Message, qname: &DnsName, qtype: RecordType) -> Option<DnsName> {
    let denied = response.authority.iter().any(|record| {
        matches!(
            record.rtype,
            RecordType::SOA | RecordType::NSEC | RecordType::NSEC3
        )
    });
    if response.header.rcode != Rcode::NoError || denied {
        return None;
    }
    super::iterator::follow_cnames(response, qname, qtype)
}

/// Whether a response says something about the target of an alias.
fn answers_alias(response: &Message) -> bool {
    matches!(response.header.rcode, Rcode::NoError | Rcode::NxDomain)
        && !(response.answers.is_empty() && response.authority.is_empty())
        || is_dname_overflow(response)
}

/// Whether the response is the YXDOMAIN of a DNAME (RFC 6672 section 2.2), as
/// opposed to an error of the server.
fn is_dname_overflow(response: &Message) -> bool {
    response.rcode_value() == 6
        && response
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::DNAME)
}

fn is_dname_or_its_signature(record: &ResourceRecord, owner: &DnsName) -> bool {
    record.name == *owner
        && (record.rtype == RecordType::DNAME
            || rrsig_type_covered(record) == Some(u16::from(RecordType::DNAME)))
}

/// Add the answer for the target of an alias to the answer with the alias.
fn append_alias_answer(response: &mut Message, next: Message) {
    response.header.rcode = next.header.rcode;
    for (section, records) in [
        (&mut response.answers, next.answers),
        (&mut response.authority, next.authority),
    ] {
        for record in records {
            if !section.contains(&record) {
                section.push(record);
            }
        }
    }
}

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

fn zone_dnskeys(zone: &DnsName, records: &[ResourceRecord]) -> Vec<DnskeyData> {
    records
        .iter()
        .filter(|record| record.name == *zone && record.rtype == RecordType::DNSKEY)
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

fn trust_point_refresh_intervals(
    zone: &DnsName,
    records: &[ResourceRecord],
    now: u32,
    original_ttl: u32,
) -> Result<(Duration, Duration), ChainValidationError> {
    let signature_remaining = records
        .iter()
        .filter(|record| record.name == *zone && record.rtype == RecordType::RRSIG)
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
                tracing::debug!(%error, "RFC 5011 refresh will be retried");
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
        ChainValidationError::NotDelegation => {
            record_dnssec_ede(crate::protocol::edns::EdeCode::DnssecBogus);
            ValidationStatus::Bogus
        }
        ChainValidationError::UnsupportedDenialProof => {
            record_dnssec_ede(crate::protocol::edns::EdeCode::NsecMissing);
            ValidationStatus::Bogus
        }
        ChainValidationError::MissingRrset => {
            record_dnssec_ede(crate::protocol::edns::EdeCode::RrsigsMissing);
            ValidationStatus::Bogus
        }
        ChainValidationError::TrustAnchorMismatch | ChainValidationError::DsMismatch => {
            record_dnssec_ede(crate::protocol::edns::EdeCode::DnskeyMissing);
            ValidationStatus::Bogus
        }
        ChainValidationError::TrustAnchorState
        | ChainValidationError::UpstreamRcode(_)
        | ChainValidationError::UpstreamUnavailable
        | ChainValidationError::MalformedRrset
        | ChainValidationError::SignatureInvalid => {
            record_dnssec_ede(crate::protocol::edns::EdeCode::DnssecBogus);
            ValidationStatus::Bogus
        }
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
/// embedded by `embed`, which can leave an address out; unrelated records and signatures for replaced A
/// records are dropped. TTLs are preserved per record (the cache applies its
/// usual min/max clamps).
fn synthesize_aaaa_records(
    answers: &[crate::protocol::record::ResourceRecord],
    ttl_ceiling: u32,
    embed: impl Fn(std::net::Ipv4Addr) -> Option<std::net::Ipv6Addr>,
) -> Vec<crate::protocol::record::ResourceRecord> {
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(v4) => embed(*v4).map(|v6| ResourceRecord {
                name: rr.name.clone(),
                rtype: RecordType::AAAA,
                rclass: rr.rclass,
                ttl: rr.ttl.min(ttl_ceiling),
                rdata: RData::AAAA(v6),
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

/// RFC 9824 section 5: a compact answer says NOERROR for a name that does not
/// exist, and NXNAME in its NSEC. Give such a response the RCODE NXDOMAIN when
/// `restore` is set, else NOERROR. The caller has validated the response or
/// leaves that to the client.
pub(crate) fn set_compact_denial_rcode(response: &mut Message, restore: bool) {
    if !matches!(response.header.rcode, Rcode::NoError | Rcode::NxDomain) {
        return;
    }
    let Some(question) = response.questions.first() else {
        return;
    };
    // The denied name is at the end of the CNAME chain.
    let mut denied = &question.name;
    for _ in 0..response.answers.len() {
        let next = response
            .answers
            .iter()
            .find_map(|record| match &record.rdata {
                RData::CNAME(target) if record.name == *denied => Some(target),
                _ => None,
            });
        let Some(next) = next else { break };
        denied = next;
    }
    if response
        .authority
        .iter()
        .any(|record| crate::dnssec::denial::nsec_says_nxname(record, denied))
    {
        response.header.rcode = if restore {
            Rcode::NxDomain
        } else {
            Rcode::NoError
        };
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

fn is_rrsig_over_aaaa(record: &ResourceRecord) -> bool {
    matches!(&record.rdata, RData::Raw { data, .. }
        if record.rtype == RecordType::RRSIG
            && RrsigData::from_rdata(data)
                .is_some_and(|signature| signature.type_covered == u16::from(RecordType::AAAA)))
}

fn dns64_ptr_target(
    query_name: &DnsName,
    extract: impl Fn(std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr>,
) -> Option<DnsName> {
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
    let ipv4 = extract(address)?;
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
#[path = "recursive_tests.rs"]
mod tests;
