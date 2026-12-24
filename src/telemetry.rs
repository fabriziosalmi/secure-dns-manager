//! Lock-free, bounded-cardinality DNS runtime telemetry (`OPS-001`, `OPS-002`).
//!
//! Every counter and histogram bucket on the packet hot path is a fixed-size
//! `AtomicU64` updated with `Ordering::Relaxed`: zero heap allocations, zero
//! locks, and zero per-client or per-QNAME labels.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Hard ceiling on tracked authoritative zones in per-zone runtime stats (`OPS-001`, `MGMT-017`).
const MAX_TRACKED_ZONE_STATS: usize = 4_096;

/// DNS listener transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Transport {
    Udp = 0,
    Tcp = 1,
    Dot = 2,
    Doh = 3,
    Doq = 4,
}

impl Transport {
    pub const COUNT: usize = 5;
    pub const ALL: [Self; Self::COUNT] = [Self::Udp, Self::Tcp, Self::Dot, Self::Doh, Self::Doq];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }
}

/// Bounded RCODE classification for Prometheus counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum RcodeClass {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
    BadVers = 6,
    Other = 7,
}

impl RcodeClass {
    pub const COUNT: usize = 8;
    pub const ALL: [Self; Self::COUNT] = [
        Self::NoError,
        Self::FormErr,
        Self::ServFail,
        Self::NxDomain,
        Self::NotImp,
        Self::Refused,
        Self::BadVers,
        Self::Other,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::NoError => "NOERROR",
            Self::FormErr => "FORMERR",
            Self::ServFail => "SERVFAIL",
            Self::NxDomain => "NXDOMAIN",
            Self::NotImp => "NOTIMP",
            Self::Refused => "REFUSED",
            Self::BadVers => "BADVERS",
            Self::Other => "OTHER",
        }
    }

    #[inline]
    pub const fn from_rcode(code: u16) -> Self {
        match code {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            16 => Self::BadVers,
            _ => Self::Other,
        }
    }

    /// Extract the effective RCODE (including EDNS0 extended BADVERS=16) from a
    /// raw wire DNS response without allocating.
    #[inline]
    pub fn from_wire_response(resp: &[u8]) -> Self {
        if resp.len() < 12 {
            return Self::Other;
        }
        let low = (resp[3] & 0x0F) as u16;
        // Fast path: non-zero low nibble or no additional records means BADVERS (16 = 1<<4 | 0)
        // cannot be encoded in OPT.
        let ar_count = u16::from_be_bytes([resp[10], resp[11]]);
        if low == 0 && ar_count > 0 && has_badvers_opt(resp) {
            return Self::BadVers;
        }
        Self::from_rcode(low)
    }
}

/// Minimal zero-allocation scan for an OPT record carrying extended-rcode = 1
/// (BADVERS = 16 when header RCODE is 0).
fn has_badvers_opt(wire: &[u8]) -> bool {
    if wire.len() < 12 {
        return false;
    }
    let qd = u16::from_be_bytes([wire[4], wire[5]]);
    let an = u16::from_be_bytes([wire[6], wire[7]]);
    let ns = u16::from_be_bytes([wire[8], wire[9]]);
    let ar = u16::from_be_bytes([wire[10], wire[11]]);

    let mut pos = 12usize;
    for _ in 0..qd {
        pos = match skip_dns_name(wire, pos) {
            Some(next) if next + 4 <= wire.len() => next + 4,
            _ => return false,
        };
    }
    for _ in 0..(an as usize + ns as usize) {
        pos = match skip_rr(wire, pos) {
            Some(next) => next,
            None => return false,
        };
    }
    for _ in 0..ar {
        let name_start = pos;
        let Some(after_name) = skip_dns_name(wire, pos) else {
            return false;
        };
        if after_name + 10 > wire.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
        let rdlen = u16::from_be_bytes([wire[after_name + 8], wire[after_name + 9]]) as usize;
        if rtype == 41 && wire.get(name_start) == Some(&0) {
            // OPT TTL high byte is the extended RCODE.
            let ext_rcode = wire[after_name + 4];
            if ext_rcode == 1 {
                return true;
            }
        }
        pos = match after_name
            .checked_add(10)
            .and_then(|p| p.checked_add(rdlen))
        {
            Some(next) if next <= wire.len() => next,
            _ => return false,
        };
    }
    false
}

fn skip_dns_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while pos < wire.len() {
        let len = wire[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= wire.len()).then_some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

fn skip_rr(wire: &[u8], pos: usize) -> Option<usize> {
    let after_name = skip_dns_name(wire, pos)?;
    if after_name + 10 > wire.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([wire[after_name + 8], wire[after_name + 9]]) as usize;
    let next = after_name.checked_add(10)?.checked_add(rdlen)?;
    (next <= wire.len()).then_some(next)
}

/// Resolution / handling path taken for a client query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum QueryPath {
    Authoritative = 0,
    CacheHit = 1,
    Recursive = 2,
    Rpz = 3,
    RefusedAcl = 4,
    RateLimited = 5,
    RrlDropped = 6,
    RrlSlipped = 7,
    Malformed = 8,
}

impl QueryPath {
    pub const COUNT: usize = 9;
    pub const ALL: [Self; Self::COUNT] = [
        Self::Authoritative,
        Self::CacheHit,
        Self::Recursive,
        Self::Rpz,
        Self::RefusedAcl,
        Self::RateLimited,
        Self::RrlDropped,
        Self::RrlSlipped,
        Self::Malformed,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Authoritative => "authoritative",
            Self::CacheHit => "cache_hit",
            Self::Recursive => "recursive",
            Self::Rpz => "rpz",
            Self::RefusedAcl => "refused_acl",
            Self::RateLimited => "rate_limited",
            Self::RrlDropped => "rrl_dropped",
            Self::RrlSlipped => "rrl_slipped",
            Self::Malformed => "malformed",
        }
    }
}

/// DNSSEC validation classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DnssecOutcome {
    Secure = 0,
    Insecure = 1,
    Bogus = 2,
    Indeterminate = 3,
}

impl DnssecOutcome {
    pub const COUNT: usize = 4;
    pub const ALL: [Self; Self::COUNT] = [
        Self::Secure,
        Self::Insecure,
        Self::Bogus,
        Self::Indeterminate,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Upstream resolution error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum UpstreamError {
    Timeout = 0,
    IoError = 1,
    ServFail = 2,
}

impl UpstreamError {
    pub const COUNT: usize = 3;
    pub const ALL: [Self; Self::COUNT] = [Self::Timeout, Self::IoError, Self::ServFail];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::IoError => "io_error",
            Self::ServFail => "servfail",
        }
    }
}

/// Stream-oriented DNS transport (TCP, DoT, DoH, or DoQ).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum StreamTransport {
    Tcp = 0,
    Dot = 1,
    Doh = 2,
    Doq = 3,
}

impl StreamTransport {
    pub const COUNT: usize = 4;
    pub const ALL: [Self; Self::COUNT] = [Self::Tcp, Self::Dot, Self::Doh, Self::Doq];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }
}

/// Which capacity ceiling rejected a stream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum StreamRejectScope {
    Listener = 0,
    Process = 1,
    PerSource = 2,
}

impl StreamRejectScope {
    pub const COUNT: usize = 3;
    pub const ALL: [Self; Self::COUNT] = [Self::Listener, Self::Process, Self::PerSource];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Listener => "listener",
            Self::Process => "process",
            Self::PerSource => "per_source",
        }
    }
}

/// The COOKIE option of a query (RFC 7873 §§5.2.2-5.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum CookieRequest {
    Malformed = 0,
    ClientOnly = 1,
    Invalid = 2,
    Valid = 3,
}

impl CookieRequest {
    pub const COUNT: usize = 4;
    pub const ALL: [Self; Self::COUNT] = [
        Self::Malformed,
        Self::ClientOnly,
        Self::Invalid,
        Self::Valid,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::ClientOnly => "client_only",
            Self::Invalid => "invalid",
            Self::Valid => "valid",
        }
    }
}

/// DoT TLS handshake outcome (`WIRE-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DotHandshakeOutcome {
    Ok = 0,
    Failed = 1,
    Timeout = 2,
}

impl DotHandshakeOutcome {
    pub const COUNT: usize = 3;
    pub const ALL: [Self; Self::COUNT] = [Self::Ok, Self::Failed, Self::Timeout];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Timeout => "timeout",
        }
    }
}

/// Hot-reloadable subsystem identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ReloadComponent {
    Rpz = 0,
    Tls = 1,
    Zones = 2,
}

impl ReloadComponent {
    pub const COUNT: usize = 3;
    pub const ALL: [Self; Self::COUNT] = [Self::Rpz, Self::Tls, Self::Zones];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Rpz => "rpz",
            Self::Tls => "tls",
            Self::Zones => "zones",
        }
    }
}

/// Fixed nanosecond histogram bounds (0.1 ms to 3 s).
pub const LATENCY_BUCKETS_NS: [u64; 12] = [
    100_000,       // 0.0001 s
    250_000,       // 0.00025 s
    500_000,       // 0.0005 s
    1_000_000,     // 0.001 s
    2_500_000,     // 0.0025 s
    5_000_000,     // 0.005 s
    10_000_000,    // 0.01 s
    25_000_000,    // 0.025 s
    50_000_000,    // 0.05 s
    100_000_000,   // 0.1 s
    500_000_000,   // 0.5 s
    3_000_000_000, // 3.0 s
];

pub const LATENCY_BUCKET_LABELS: [&str; 12] = [
    "0.0001", "0.00025", "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1",
    "0.5", "3",
];

/// Lock-free fixed-bucket latency histogram using integer nanosecond bounds.
pub struct LatencyHistogram {
    /// Non-cumulative per-bucket counts (last slot is overflow > 3 s).
    buckets: [AtomicU64; 13],
    sum_ns: AtomicU64,
    count: AtomicU64,
}

impl LatencyHistogram {
    const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; 13],
            sum_ns: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn observe(&self, duration: Duration) {
        let ns = duration.as_nanos().min(u64::MAX as u128) as u64;
        let idx = LATENCY_BUCKETS_NS
            .iter()
            .position(|&bound| ns <= bound)
            .unwrap_or(LATENCY_BUCKETS_NS.len());
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.sum_ns.fetch_add(ns, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot cumulative Prometheus bucket counts, total count, and sum in seconds.
    pub fn snapshot(&self) -> ([u64; 12], u64, f64) {
        let mut cumulative = [0u64; 12];
        let mut running = 0u64;
        for (i, slot) in cumulative.iter_mut().enumerate() {
            running += self.buckets[i].load(Ordering::Relaxed);
            *slot = running;
        }
        let overflow = self.buckets[12].load(Ordering::Relaxed);
        let total = running + overflow;
        let recorded = self.count.load(Ordering::Relaxed).max(total);
        let sum_secs = self.sum_ns.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        (cumulative, recorded, sum_secs)
    }
}

/// Point-in-time UDP budget and timeout snapshot (kept compatible with API/control/metrics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpCountersSnapshot {
    pub inflight_rejections: u64,
    pub resolution_timeouts: u64,
    pub inflight_limit: usize,
}

/// Point-in-time per-zone authoritative query counter snapshot (`MGMT-017`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZoneQueryCountersSnapshot {
    pub queries_total: u64,
    pub noerror_total: u64,
    pub nxdomain_total: u64,
    pub nodata_total: u64,
}

#[derive(Default)]
struct ZoneQueryCounters {
    queries_total: AtomicU64,
    noerror_total: AtomicU64,
    nxdomain_total: AtomicU64,
    nodata_total: AtomicU64,
}

/// Process-wide, lock-free DNS telemetry registry injected across all runtime components.
pub struct MetricsRegistry {
    queries: [[AtomicU64; RcodeClass::COUNT]; Transport::COUNT],
    query_paths: [AtomicU64; QueryPath::COUNT],
    dnssec_outcomes: [AtomicU64; DnssecOutcome::COUNT],
    upstream_errors: [AtomicU64; UpstreamError::COUNT],
    latency: [LatencyHistogram; Transport::COUNT],
    udp_inflight_limit: AtomicUsize,
    udp_inflight_rejections: AtomicU64,
    udp_resolution_timeouts: AtomicU64,
    stream_connections_active: [AtomicU64; StreamTransport::COUNT],
    stream_rejections: [[AtomicU64; StreamRejectScope::COUNT]; StreamTransport::COUNT],
    reloads_ok: [AtomicU64; ReloadComponent::COUNT],
    reloads_err: [AtomicU64; ReloadComponent::COUNT],
    last_reload_unix_secs: [AtomicU64; ReloadComponent::COUNT],
    dot_handshakes: [AtomicU64; DotHandshakeOutcome::COUNT],
    cookie_requests: [AtomicU64; CookieRequest::COUNT],
    badcookie_responses: AtomicU64,
    dot_cert_not_after_unix_secs: AtomicU64,
    zone_queries: RwLock<HashMap<String, Arc<ZoneQueryCounters>>>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::with_udp_inflight_limit(crate::config::DEFAULT_UDP_MAX_INFLIGHT)
    }

    pub fn with_udp_inflight_limit(limit: usize) -> Self {
        Self {
            queries: [const { [const { AtomicU64::new(0) }; RcodeClass::COUNT] }; Transport::COUNT],
            query_paths: [const { AtomicU64::new(0) }; QueryPath::COUNT],
            dnssec_outcomes: [const { AtomicU64::new(0) }; DnssecOutcome::COUNT],
            upstream_errors: [const { AtomicU64::new(0) }; UpstreamError::COUNT],
            latency: [const { LatencyHistogram::new() }; Transport::COUNT],
            udp_inflight_limit: AtomicUsize::new(limit),
            udp_inflight_rejections: AtomicU64::new(0),
            udp_resolution_timeouts: AtomicU64::new(0),
            stream_connections_active: [const { AtomicU64::new(0) }; StreamTransport::COUNT],
            stream_rejections: [const { [const { AtomicU64::new(0) }; StreamRejectScope::COUNT] };
                StreamTransport::COUNT],
            reloads_ok: [const { AtomicU64::new(0) }; ReloadComponent::COUNT],
            reloads_err: [const { AtomicU64::new(0) }; ReloadComponent::COUNT],
            last_reload_unix_secs: [const { AtomicU64::new(0) }; ReloadComponent::COUNT],
            dot_handshakes: [const { AtomicU64::new(0) }; DotHandshakeOutcome::COUNT],
            cookie_requests: [const { AtomicU64::new(0) }; CookieRequest::COUNT],
            badcookie_responses: AtomicU64::new(0),
            dot_cert_not_after_unix_secs: AtomicU64::new(0),
            zone_queries: RwLock::new(HashMap::new()),
        }
    }

    #[inline]
    pub fn record_query_response(
        &self,
        transport: Transport,
        rcode: RcodeClass,
        duration: Duration,
    ) {
        self.queries[transport as usize][rcode as usize].fetch_add(1, Ordering::Relaxed);
        self.latency[transport as usize].observe(duration);
    }

    #[inline]
    pub fn record_query_path(&self, path: QueryPath) {
        self.query_paths[path as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_dnssec_outcome(&self, outcome: DnssecOutcome) {
        self.dnssec_outcomes[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_upstream_error(&self, kind: UpstreamError) {
        self.upstream_errors[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_udp_inflight_rejection(&self) {
        self.udp_inflight_rejections.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_udp_resolution_timeout(&self) {
        self.udp_resolution_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_counters(&self) -> UdpCountersSnapshot {
        UdpCountersSnapshot {
            inflight_rejections: self.udp_inflight_rejections.load(Ordering::Relaxed),
            resolution_timeouts: self.udp_resolution_timeouts.load(Ordering::Relaxed),
            inflight_limit: self.udp_inflight_limit.load(Ordering::Relaxed),
        }
    }

    #[inline]
    pub fn stream_connection_opened(&self, transport: StreamTransport) {
        self.stream_connections_active[transport as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn stream_connection_closed(&self, transport: StreamTransport) {
        self.stream_connections_active[transport as usize].fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_stream_rejection(&self, transport: StreamTransport, scope: StreamRejectScope) {
        self.stream_rejections[transport as usize][scope as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_reload(&self, component: ReloadComponent, ok: bool) {
        let idx = component as usize;
        if ok {
            self.reloads_ok[idx].fetch_add(1, Ordering::Relaxed);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.last_reload_unix_secs[idx].store(now, Ordering::Relaxed);
        } else {
            self.reloads_err[idx].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn queries_count(&self, transport: Transport, rcode: RcodeClass) -> u64 {
        self.queries[transport as usize][rcode as usize].load(Ordering::Relaxed)
    }

    pub fn query_path_count(&self, path: QueryPath) -> u64 {
        self.query_paths[path as usize].load(Ordering::Relaxed)
    }

    pub fn dnssec_outcome_count(&self, outcome: DnssecOutcome) -> u64 {
        self.dnssec_outcomes[outcome as usize].load(Ordering::Relaxed)
    }

    pub fn upstream_error_count(&self, kind: UpstreamError) -> u64 {
        self.upstream_errors[kind as usize].load(Ordering::Relaxed)
    }

    pub fn latency_snapshot(&self, transport: Transport) -> ([u64; 12], u64, f64) {
        self.latency[transport as usize].snapshot()
    }

    pub fn stream_connections_active(&self, transport: StreamTransport) -> u64 {
        self.stream_connections_active[transport as usize].load(Ordering::Relaxed)
    }

    pub fn stream_rejections(&self, transport: StreamTransport, scope: StreamRejectScope) -> u64 {
        self.stream_rejections[transport as usize][scope as usize].load(Ordering::Relaxed)
    }

    /// Count a query with a COOKIE option and whether it got BADCOOKIE.
    pub fn record_cookie_request(&self, request: CookieRequest, refused: bool) {
        self.cookie_requests[request as usize].fetch_add(1, Ordering::Relaxed);
        if refused {
            self.badcookie_responses.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn cookie_requests_count(&self, request: CookieRequest) -> u64 {
        self.cookie_requests[request as usize].load(Ordering::Relaxed)
    }

    pub fn badcookie_responses_count(&self) -> u64 {
        self.badcookie_responses.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn record_dot_handshake(&self, outcome: DotHandshakeOutcome) {
        self.dot_handshakes[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn dot_handshakes_count(&self, outcome: DotHandshakeOutcome) -> u64 {
        self.dot_handshakes[outcome as usize].load(Ordering::Relaxed)
    }

    pub fn set_dot_cert_not_after(&self, unix_secs: u64) {
        self.dot_cert_not_after_unix_secs
            .store(unix_secs, Ordering::Relaxed);
    }

    pub fn dot_cert_not_after(&self) -> u64 {
        self.dot_cert_not_after_unix_secs.load(Ordering::Relaxed)
    }

    /// Record an authoritative query against a known served zone (`MGMT-017`).
    ///
    /// Bounded to `MAX_TRACKED_ZONE_STATS` unique authoritative zone origins so
    /// arbitrary internet QNAMEs can never cause unbounded memory growth.
    pub fn record_zone_query(&self, zone_origin: &str, rcode: RcodeClass, is_nodata: bool) {
        let counters = {
            let guard = self.zone_queries.read();
            guard.get(zone_origin).cloned()
        };
        let counters = match counters {
            Some(c) => c,
            None => {
                let mut guard = self.zone_queries.write();
                if let Some(existing) = guard.get(zone_origin) {
                    existing.clone()
                } else if guard.len() < MAX_TRACKED_ZONE_STATS {
                    let created = Arc::new(ZoneQueryCounters::default());
                    guard.insert(zone_origin.to_ascii_lowercase(), created.clone());
                    created
                } else {
                    return;
                }
            }
        };
        counters.queries_total.fetch_add(1, Ordering::Relaxed);
        match rcode {
            RcodeClass::NoError if is_nodata => {
                counters.nodata_total.fetch_add(1, Ordering::Relaxed);
            }
            RcodeClass::NoError => {
                counters.noerror_total.fetch_add(1, Ordering::Relaxed);
            }
            RcodeClass::NxDomain => {
                counters.nxdomain_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    pub fn zone_query_counters(&self, zone_origin: &str) -> ZoneQueryCountersSnapshot {
        let key = zone_origin.to_ascii_lowercase();
        let guard = self.zone_queries.read();
        let Some(c) = guard.get(&key) else {
            return ZoneQueryCountersSnapshot::default();
        };
        ZoneQueryCountersSnapshot {
            queries_total: c.queries_total.load(Ordering::Relaxed),
            noerror_total: c.noerror_total.load(Ordering::Relaxed),
            nxdomain_total: c.nxdomain_total.load(Ordering::Relaxed),
            nodata_total: c.nodata_total.load(Ordering::Relaxed),
        }
    }

    pub fn reloads(&self, component: ReloadComponent) -> (u64, u64, u64) {
        let idx = component as usize;
        (
            self.reloads_ok[idx].load(Ordering::Relaxed),
            self.reloads_err[idx].load(Ordering::Relaxed),
            self.last_reload_unix_secs[idx].load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rcode_class_decodes_standard_and_extended_badvers_without_allocating() {
        let mut wire = vec![0u8; 12];
        wire[3] = 3; // NXDOMAIN
        assert_eq!(RcodeClass::from_wire_response(&wire), RcodeClass::NxDomain);

        // Header RCODE=0, ARCOUNT=1, root OPT RR with extended-rcode=1 -> BADVERS (16).
        let badvers_wire = [
            0x12, 0x34, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 1,    // header
            0x00, // root name
            0x00, 0x29, // TYPE OPT (41)
            0x04, 0xd0, // UDP payload 1232
            0x01, 0x00, 0x00, 0x00, // ext-rcode=1, version=0, flags=0
            0x00, 0x00, // rdlen=0
        ];
        assert_eq!(
            RcodeClass::from_wire_response(&badvers_wire),
            RcodeClass::BadVers
        );
    }

    #[test]
    fn latency_histogram_buckets_are_cumulative_and_accurate() {
        let reg = MetricsRegistry::new();
        reg.record_query_response(
            Transport::Udp,
            RcodeClass::NoError,
            Duration::from_micros(50),
        );
        reg.record_query_response(
            Transport::Udp,
            RcodeClass::NoError,
            Duration::from_millis(2),
        );
        reg.record_query_response(Transport::Udp, RcodeClass::ServFail, Duration::from_secs(5));

        let (buckets, count, sum_secs) = reg.latency_snapshot(Transport::Udp);
        assert_eq!(count, 3);
        assert_eq!(buckets[0], 1); // <= 0.1 ms
        assert_eq!(buckets[4], 2); // <= 2.5 ms
        assert_eq!(buckets[11], 2); // <= 3.0 s (5 s goes to +Inf)
        assert!(sum_secs > 5.0);
        assert_eq!(reg.queries_count(Transport::Udp, RcodeClass::NoError), 2);
        assert_eq!(reg.queries_count(Transport::Udp, RcodeClass::ServFail), 1);
    }

    #[test]
    fn registries_are_isolated_per_instance_with_no_global_bleed() {
        let first = MetricsRegistry::with_udp_inflight_limit(128);
        let second = MetricsRegistry::with_udp_inflight_limit(256);

        first.record_udp_inflight_rejection();
        first.record_query_path(QueryPath::RateLimited);
        first.record_dnssec_outcome(DnssecOutcome::Bogus);
        first.record_upstream_error(UpstreamError::Timeout);
        first.record_reload(ReloadComponent::Tls, true);

        assert_eq!(first.udp_counters().inflight_limit, 128);
        assert_eq!(first.udp_counters().inflight_rejections, 1);
        assert_eq!(second.udp_counters().inflight_limit, 256);
        assert_eq!(second.udp_counters().inflight_rejections, 0);
        assert_eq!(second.query_path_count(QueryPath::RateLimited), 0);
        assert_eq!(second.dnssec_outcome_count(DnssecOutcome::Bogus), 0);
        assert_eq!(second.upstream_error_count(UpstreamError::Timeout), 0);
        assert_eq!(second.reloads(ReloadComponent::Tls).0, 0);
    }
}
