use crate::cache::CacheStore;
use crate::cache::entry::{CacheEntry, CacheKey};
use crate::dnssec::trust_anchor::ValidationStatus;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType};
use crate::resolver::dname::{
    DnameTargetError, complete_dname_answer, dname_overflows, dname_target,
};
use crate::resolver::tcp_pool::TcpUpstreamPool;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Root DNS server hints (IANA root servers). Built from const IPv4 literals
/// so there is no runtime parsing that could ever panic.
pub fn root_hints() -> Vec<SocketAddr> {
    const ROOT_V4: &[Ipv4Addr] = &[
        Ipv4Addr::new(198, 41, 0, 4),     // a.root-servers.net
        Ipv4Addr::new(170, 247, 170, 2),  // b.root-servers.net
        Ipv4Addr::new(192, 33, 4, 12),    // c.root-servers.net
        Ipv4Addr::new(199, 7, 91, 13),    // d.root-servers.net
        Ipv4Addr::new(192, 203, 230, 10), // e.root-servers.net
        Ipv4Addr::new(192, 5, 5, 241),    // f.root-servers.net
        Ipv4Addr::new(192, 112, 36, 4),   // g.root-servers.net
        Ipv4Addr::new(198, 97, 190, 53),  // h.root-servers.net
        Ipv4Addr::new(192, 36, 148, 17),  // i.root-servers.net
        Ipv4Addr::new(192, 58, 128, 30),  // j.root-servers.net
        Ipv4Addr::new(193, 0, 14, 129),   // k.root-servers.net
        Ipv4Addr::new(199, 7, 83, 42),    // l.root-servers.net
        Ipv4Addr::new(202, 12, 27, 33),   // m.root-servers.net
    ];
    ROOT_V4
        .iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(*ip), 53))
        .collect()
}

/// Send a DNS query to a specific server and wait for a response.
#[allow(dead_code)]
pub async fn query_server(
    question_name: &DnsName,
    question_type: RecordType,
    server: SocketAddr,
    timeout: Duration,
) -> anyhow::Result<Message> {
    let tcp_pool = TcpUpstreamPool::new();
    query_server_with_dnssec(
        question_name,
        question_type,
        server,
        timeout,
        false,
        &tcp_pool,
    )
    .await
}

pub(crate) fn should_fallback_without_edns(response: &Message) -> bool {
    // RFC 6891 §§6.2.2 and 7: retry plain DNS without OPT when a server
    // rejects EDNS with FORMERR (1), NOTIMP (4), or extended BADVERS (16).
    matches!(response.rcode_value(), 1 | 4 | 16)
}

async fn exchange_server_query(
    query: Message,
    server: SocketAddr,
    timeout: Duration,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    let deadline = tokio::time::Instant::now() + timeout;
    if super::resend::prefers_tcp() {
        // Half of the time stays for a server without TCP.
        let id = query.header.id;
        match tcp_pool.query(server, query.clone(), timeout / 2).await {
            Ok(response) if response.header.id == id && !response.header.tc => {
                return Ok(response);
            }
            result => {
                tracing::debug!(%server, error = ?result.err(), "Second query over TCP failed; using UDP");
            }
        }
        if !SHARED_OUTBOUND_QUERY_BUDGET
            .try_with(|budget| reserve_outbound_query_attempt(budget))
            .unwrap_or(true)
        {
            anyhow::bail!(
                "Maximum outbound DNS query attempts ({MAX_OUTBOUND_QUERY_ATTEMPTS}) exceeded"
            );
        }
    }
    let exchange = async |query| exchange_with_server(query, server, deadline, tcp_pool).await;
    tcp_pool
        .outstanding()
        .ask(query, server, deadline, exchange)
        .await
}

async fn exchange_with_server(
    query: Message,
    server: SocketAddr,
    deadline: tokio::time::Instant,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    let exchange = super::cookies::exchange_udp(query, server, deadline, tcp_pool, || {
        SHARED_OUTBOUND_QUERY_BUDGET
            .try_with(|budget| reserve_outbound_query_attempt(budget))
            .unwrap_or(true)
    })
    .await?;
    if let Some(response) = exchange.response {
        return Ok(response);
    }

    // RFC 7766: ask again over DNS/TCP before using a truncated UDP response,
    // staying strictly within the remaining per-attempt deadline.
    let tcp_timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
    if tcp_timeout.is_zero() {
        anyhow::bail!("upstream TCP retry timed out");
    }
    let id = exchange.query.header.id;
    let tcp = tcp_pool.query(server, exchange.query, tcp_timeout).await?;
    if tcp.header.id != id {
        anyhow::bail!(
            "TCP response ID mismatch: expected {}, got {}",
            id,
            tcp.header.id
        );
    }
    if tcp.header.tc {
        anyhow::bail!("upstream TCP DNS response is also truncated");
    }
    tcp_pool
        .cookies()
        .judge_tcp(server, exchange.cookie, &tcp)?;
    Ok(tcp)
}

pub(super) async fn query_server_with_dnssec(
    question_name: &DnsName,
    question_type: RecordType,
    server: SocketAddr,
    timeout: Duration,
    dnssec_ok: bool,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    #[cfg(test)]
    let server = test_network_address(server)?;
    let deadline = tokio::time::Instant::now() + timeout;

    let query = build_query(rand_id(), question_name, question_type, dnssec_ok);
    let response = exchange_server_query(query, server, timeout, tcp_pool).await?;

    if should_fallback_without_edns(&response) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let budget_allows = SHARED_OUTBOUND_QUERY_BUDGET
            .try_with(|budget| reserve_outbound_query_attempt(budget))
            .unwrap_or(true);
        if !remaining.is_zero() && budget_allows {
            tracing::debug!(
                %server,
                rcode = response.rcode_value(),
                "Authoritative server rejected EDNS; retrying without OPT"
            );
            let plain_query = build_query_without_edns(rand_id(), question_name, question_type);
            if let Ok(plain_response) =
                exchange_server_query(plain_query, server, remaining, tcp_pool).await
            {
                return Ok(plain_response);
            }
        }
    }

    Ok(response)
}

/// Iterative resolution with optional DNSSEC and RFC 9156 QNAME minimisation.
#[cfg(test)]
pub async fn iterate_with_dnssec_and_qname_minimization(
    question_name: &DnsName,
    question_type: RecordType,
    start_servers: &[SocketAddr],
    max_depth: u8,
    timeout: Duration,
    dnssec_ok: bool,
    qname_minimization: bool,
) -> anyhow::Result<Message> {
    let tcp_pool = TcpUpstreamPool::new();
    iterate_with_tcp_pool(
        question_name,
        question_type,
        start_servers,
        IterationConfig {
            max_depth,
            timeout,
            validating: dnssec_ok,
            qname_minimization,
            delegation_cache: None,
            answer_cache: None,
            intermediate_response_validator: None,
        },
        &tcp_pool,
    )
    .await
}

#[derive(Clone)]
pub(crate) struct IterationConfig {
    pub(crate) max_depth: u8,
    /// Wall-clock budget for the whole iteration, including any glueless NS
    /// lookups it starts. One server attempt is capped at
    /// `UPSTREAM_ATTEMPT_TIMEOUT` inside this budget.
    pub(crate) timeout: Duration,
    /// Only answers validated Secure or Insecure may come from, or enter, the
    /// answer cache. Every query sets DO either way (RFC 3225 §3).
    pub(crate) validating: bool,
    pub(crate) qname_minimization: bool,
    pub(crate) delegation_cache: Option<DelegationCache>,
    pub(crate) answer_cache: Option<CacheStore>,
    pub(crate) intermediate_response_validator: Option<IntermediateResponseValidator>,
}

pub(crate) type IntermediateResponseValidator = Arc<
    dyn Fn(DnsName, RecordType, Message) -> Pin<Box<dyn Future<Output = ValidationStatus> + Send>>
        + Send
        + Sync,
>;

const MAX_CACHED_DELEGATIONS: usize = 4096;
const MAX_REFERRAL_SERVERS_PER_ZONE: usize = 64;

/// Most servers whose round-trip time and failures are remembered.
const MAX_TRACKED_SERVERS: usize = 4096;
/// A remembered round-trip time or failure is forgotten after this long, so
/// a server that recovered is tried again on equal terms.
const SERVER_HEALTH_LIFETIME: Duration = Duration::from_secs(900);
/// Assumed round-trip time of a server that has not been measured yet.
const UNKNOWN_SERVER_RTT_MS: u32 = 200;
/// A failed attempt counts as at least this round-trip time.
const FAILED_SERVER_RTT_MS: u32 = 1000;
/// Upper bound of the failure penalty.
const MAX_SERVER_PENALTY_MS: u32 = 10_000;
/// Servers whose round-trip times fall in the same band are tried in random
/// order, so the choice among comparable servers stays unpredictable.
const SERVER_RTT_BAND_MS: u32 = 100;

const DEFAULT_DELEGATION_MAX_TTL: u32 = 86_400;

#[derive(Clone)]
pub(crate) struct DelegationCache {
    entries: Arc<RwLock<HashMap<DnsName, CachedDelegation>>>,
    /// Smoothed round-trip time per authoritative server, raised on every
    /// failed or lame answer (RFC 1034 §5.3.3 step 3, RFC 1035 §7.2).
    server_health: Arc<RwLock<HashMap<SocketAddr, ServerHealth>>>,
    /// Upper bound on cached delegation lifetime, matching the resolver cache's
    /// configured `max_ttl` (REC-003, RFC 2181 §8).
    max_ttl: u32,
}

impl Default for DelegationCache {
    fn default() -> Self {
        Self::with_max_ttl(DEFAULT_DELEGATION_MAX_TTL)
    }
}

#[derive(Clone)]
struct CachedDelegation {
    servers: Vec<SocketAddr>,
    expires_at: tokio::time::Instant,
}

#[derive(Clone, Copy)]
struct ServerHealth {
    srtt_ms: u32,
    updated_at: tokio::time::Instant,
}

impl DelegationCache {
    pub(crate) fn with_max_ttl(max_ttl: u32) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            server_health: Arc::new(RwLock::new(HashMap::new())),
            max_ttl,
        }
    }

    pub(crate) fn clear(&self) {
        self.entries.write().clear();
        self.server_health.write().clear();
    }

    pub(crate) fn contains_zone(&self, zone: &DnsName) -> bool {
        let now = tokio::time::Instant::now();
        self.entries
            .read()
            .get(zone)
            .is_some_and(|delegation| delegation.expires_at > now)
    }

    /// Order servers for one zone: random order first, then a stable sort by
    /// round-trip-time band, so measured fast servers come first, servers
    /// that recently failed come last, and ties stay random.
    fn rank_servers(&self, servers: &mut [SocketAddr]) {
        shuffle(servers);
        let now = tokio::time::Instant::now();
        let health = self.server_health.read();
        servers.sort_by_key(|server| {
            let srtt = health
                .get(server)
                .filter(|entry| {
                    now.saturating_duration_since(entry.updated_at) < SERVER_HEALTH_LIFETIME
                })
                .map_or(UNKNOWN_SERVER_RTT_MS, |entry| entry.srtt_ms);
            srtt / SERVER_RTT_BAND_MS
        });
    }

    fn update_server_health(&self, server: SocketAddr, update: impl FnOnce(Option<u32>) -> u32) {
        let now = tokio::time::Instant::now();
        let mut health = self.server_health.write();
        let previous = health
            .get(&server)
            .filter(|entry| {
                now.saturating_duration_since(entry.updated_at) < SERVER_HEALTH_LIFETIME
            })
            .map(|entry| entry.srtt_ms);
        if previous.is_none()
            && !health.contains_key(&server)
            && health.len() >= MAX_TRACKED_SERVERS
        {
            health.retain(|_, entry| {
                now.saturating_duration_since(entry.updated_at) < SERVER_HEALTH_LIFETIME
            });
            if health.len() >= MAX_TRACKED_SERVERS
                && let Some(oldest) = health
                    .iter()
                    .min_by_key(|(_, entry)| entry.updated_at)
                    .map(|(server, _)| *server)
            {
                health.remove(&oldest);
            }
        }
        health.insert(
            server,
            ServerHealth {
                srtt_ms: update(previous).max(1),
                updated_at: now,
            },
        );
    }

    /// Record a useful answer and its round-trip time.
    pub(crate) fn record_server_success(&self, server: SocketAddr, rtt: Duration) {
        let sample = u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX);
        self.update_server_health(server, |previous| match previous {
            Some(srtt) => ((u64::from(srtt) * 7 + u64::from(sample)) / 8) as u32,
            None => sample,
        });
    }

    /// Record a timeout, an error RCODE, a lame or a malformed answer.
    pub(crate) fn record_server_failure(&self, server: SocketAddr) {
        self.update_server_health(server, |previous| {
            previous
                .unwrap_or(UNKNOWN_SERVER_RTT_MS)
                .saturating_mul(2)
                .clamp(FAILED_SERVER_RTT_MS, MAX_SERVER_PENALTY_MS)
        });
    }

    /// Add addresses learned for a zone's name servers (for example by
    /// resolving glueless NS names) to the cached delegation. The entry never
    /// outlives the shorter of the existing entry and the new TTL.
    fn extend(&self, zone: DnsName, servers: Vec<SocketAddr>, ttl: u32) {
        if ttl == 0 || servers.is_empty() {
            return;
        }
        let now = tokio::time::Instant::now();
        let (merged, ttl) = {
            let entries = self.entries.read();
            match entries.get(&zone).filter(|entry| entry.expires_at > now) {
                Some(existing) => {
                    let mut merged = existing.servers.clone();
                    for server in servers {
                        if !merged.contains(&server) {
                            merged.push(server);
                        }
                    }
                    merged.truncate(MAX_REFERRAL_SERVERS_PER_ZONE);
                    let remaining =
                        u32::try_from(existing.expires_at.duration_since(now).as_secs())
                            .unwrap_or(u32::MAX);
                    (merged, ttl.min(remaining))
                }
                None => (servers, ttl),
            }
        };
        self.insert(zone, merged, ttl);
    }

    fn closest(&self, name: &DnsName, qtype: RecordType) -> Option<(DnsName, Vec<SocketAddr>)> {
        self.closest_above(name, qtype, None)
    }

    /// Like `closest`, but only for cuts above `failed`.
    fn closest_above(
        &self,
        name: &DnsName,
        qtype: RecordType,
        failed: Option<&DnsName>,
    ) -> Option<(DnsName, Vec<SocketAddr>)> {
        let parent_side_query = is_parent_side_qtype(qtype);
        let now = tokio::time::Instant::now();
        let entries = self.entries.read();
        let labels = name.labels();
        for suffix_len in (0..=labels.len()).rev() {
            let zone = if suffix_len == 0 {
                DnsName::root()
            } else {
                DnsName::from_labels(&labels[labels.len() - suffix_len..]).ok()?
            };
            if (parent_side_query && name == &zone)
                || failed.is_some_and(|failed| zone.is_subdomain_of(failed))
            {
                continue;
            }
            if let Some(delegation) = entries.get(&zone)
                && delegation.expires_at > now
            {
                return Some((zone, delegation.servers.clone()));
            }
        }
        None
    }

    fn insert(&self, zone: DnsName, servers: Vec<SocketAddr>, ttl: u32) {
        let ttl = ttl.min(self.max_ttl);
        if ttl == 0 || servers.is_empty() {
            return;
        }
        let mut entries = self.entries.write();
        let now = tokio::time::Instant::now();
        entries.retain(|_, delegation| delegation.expires_at > now);
        if !entries.contains_key(&zone)
            && entries.len() >= MAX_CACHED_DELEGATIONS
            && let Some(expired_first) = entries
                .iter()
                .min_by_key(|(_, delegation)| delegation.expires_at)
                .map(|(zone, _)| zone.clone())
        {
            entries.remove(&expired_first);
        }
        entries.insert(
            zone,
            CachedDelegation {
                servers,
                expires_at: now + Duration::from_secs(u64::from(ttl)),
            },
        );
    }

    fn store_referral(&self, response: &Message, zone: &DnsName, parent_zone: &DnsName) {
        if let Some((servers, ttl)) = extract_cacheable_referral(response, zone, parent_zone) {
            self.insert(zone.clone(), servers, ttl);
        }
    }
}

/// DS is the only type whose authority lies at the parent side of a zone cut
/// (RFC 4035 section 2.4, RFC 9156 section 3 step 1a).
fn is_parent_side_qtype(qtype: RecordType) -> bool {
    qtype == RecordType::DS
}

fn cached_iteration_response(name: &DnsName, qtype: RecordType, entry: &CacheEntry) -> Message {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::Question;

    let authority = if entry.negative && crate::protocol::minimal_keep_authority(true) {
        entry.authority_with_adjusted_ttl()
    } else {
        Vec::new()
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
            ad: entry.validation_status == Some(ValidationStatus::Secure),
            cd: false,
            rcode: if entry.negative {
                entry.negative_rcode
            } else {
                Rcode::NoError
            },
            qd_count: 1,
            an_count: entry.answers.len() as u16,
            ns_count: authority.len() as u16,
            ar_count: 0,
        },
        questions: vec![Question {
            name: name.clone(),
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: entry.answers_with_adjusted_ttl(),
        authority,
        additional: Vec::new(),
        edns: None,
    }
}

/// Whether a cached entry may answer an iteration: any entry when this
/// resolver does not validate; else only one validated Secure or Insecure whose signatures have not
/// expired since (RFC 4035 section 5.3.3), so a refetch of an expired entry
/// really reaches the upstream.
fn cached_entry_usable(entry: &CacheEntry, validating: bool) -> bool {
    if !validating {
        return true;
    }
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    let active_fp = active_trust_anchor_fingerprint();
    let anchor_matches = active_fp == 0 || entry.trust_anchor_fingerprint == active_fp;
    matches!(
        entry.validation_status,
        Some(ValidationStatus::Secure | ValidationStatus::Insecure)
    ) && anchor_matches
        && !entry.signatures_expired_at(now.as_secs() as u32)
}

fn cached_negative_has_enclosing_soa(name: &DnsName, entry: &CacheEntry) -> bool {
    entry.authority.iter().any(|record| {
        record.rtype == RecordType::SOA
            && record.rclass == RecordClass::IN
            && name.is_subdomain_of(&record.name)
    })
}

/// Whether the SOA of a cached NODATA answer belongs to `zone` or to a zone
/// above it: the name was then answered without crossing a cut below `zone`.
fn cached_nodata_is_inside_zone(zone: &DnsName, entry: &CacheEntry) -> bool {
    entry.negative
        && entry
            .authority
            .iter()
            .any(|record| record.rtype == RecordType::SOA && zone.is_subdomain_of(&record.name))
}

/// Restore DNAME processing to the original client QNAME after a minimized
/// query receives a DNAME answer.
enum MinimizedDnameResult {
    NoMatch,
    Rewritten(Message),
    YxDomain(Message),
}

fn restore_minimized_dname_response(
    response: &Message,
    original_name: &DnsName,
    original_type: RecordType,
    minimized_name: &DnsName,
) -> MinimizedDnameResult {
    use crate::protocol::record::{Question, ResourceRecord};

    let Some(dname) = response.answers.iter().find(|record| {
        record.rtype == RecordType::DNAME
            && record.rclass == RecordClass::IN
            && minimized_name.is_subdomain_of(&record.name)
            && original_name != &record.name
            && original_name.is_subdomain_of(&record.name)
    }) else {
        return MinimizedDnameResult::NoMatch;
    };
    let rewritten_name = match dname_target(original_name, dname) {
        Ok(Some(name)) => name,
        Err(DnameTargetError::NameTooLong) => {
            let mut response = response.clone();
            response.questions = vec![Question {
                name: original_name.clone(),
                qtype: original_type,
                qclass: RecordClass::IN,
            }];
            response.header.qd_count = 1;
            response.header.rcode = Rcode::YxDomain;
            return MinimizedDnameResult::YxDomain(response);
        }
        Ok(None) | Err(DnameTargetError::Malformed) => return MinimizedDnameResult::NoMatch,
    };

    let mut restored = response.clone();
    restored
        .answers
        .retain(|record| !(record.rtype == RecordType::CNAME && record.name == *minimized_name));
    restored.answers.push(ResourceRecord {
        name: original_name.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: dname.ttl,
        rdata: RData::CNAME(rewritten_name),
    });
    restored.questions = vec![Question {
        name: original_name.clone(),
        qtype: original_type,
        qclass: RecordClass::IN,
    }];
    restored.header.qd_count = 1;
    restored.header.an_count = restored.answers.len() as u16;
    MinimizedDnameResult::Rewritten(restored)
}

/// Store an authoritative non-referral answer produced during minimization.
/// A DNSSEC classification is retained when available; an unvalidated entry
/// is usable only when DNSSEC validation is disabled. Its TTL is never raised
/// to the cache's configured positive floor, and a validated entry lives no
/// longer than its signatures. An NXDOMAIN is stored under the name-wide
/// RFC 2308 key, where every later query for the name or a descendant
/// (RFC 8020) finds it whatever its QTYPE.
fn cache_intermediate_response(
    cache: &CacheStore,
    name: &DnsName,
    qtype: RecordType,
    response: &Message,
    validation_status: Option<ValidationStatus>,
) {
    if !response.header.aa || !matches!(response.header.rcode, Rcode::NoError | Rcode::NxDomain) {
        return;
    }
    if validation_status.is_some_and(|status| {
        !matches!(
            status,
            ValidationStatus::Secure | ValidationStatus::Insecure
        )
    }) {
        return;
    }

    let mut chain_names = std::collections::HashSet::new();
    chain_names.insert(name.clone());
    loop {
        let mut grew = false;
        for rr in &response.answers {
            if !chain_names.contains(&rr.name) {
                continue;
            }
            if let RData::CNAME(target) = &rr.rdata
                && chain_names.insert(target.clone())
            {
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    let answers: Vec<_> = response
        .answers
        .iter()
        .filter(|rr| rr.rclass == RecordClass::IN && chain_names.contains(&rr.name))
        .cloned()
        .collect();
    if !response.answers.is_empty() && answers.is_empty() {
        return;
    }

    let soa = response.authority.iter().find(|rr| {
        rr.rtype == RecordType::SOA
            && rr.rclass == RecordClass::IN
            && name.is_subdomain_of(&rr.name)
    });
    let negative = response.header.rcode == Rcode::NxDomain || answers.is_empty();
    if negative && soa.is_none() {
        return;
    }
    if !negative && answers.is_empty() {
        return;
    }
    let ttl = if negative {
        let Some(rr) = soa else { return };
        let RData::SOA(data) = &rr.rdata else {
            return;
        };
        rr.ttl.min(data.minimum).min(
            answers
                .iter()
                .map(|answer| answer.ttl)
                .min()
                .unwrap_or(u32::MAX),
        )
    } else {
        answers.iter().map(|rr| rr.ttl).min().unwrap_or(0)
    };
    if ttl == 0 {
        return;
    }

    // A negative entry keeps its SOA and denial proof; a positive
    // entry keeps the NSEC or NSEC3 proof of a wildcard expansion, so a DO=1
    // client gets it on a cache hit (RFC 4035 section 3.1.3.3).
    let kept_types: &[RecordType] = if negative {
        &[RecordType::SOA, RecordType::NSEC, RecordType::NSEC3]
    } else {
        &[RecordType::NSEC, RecordType::NSEC3]
    };
    let authority = if !kept_types.is_empty() {
        let proof_rrsets: std::collections::HashSet<_> = response
            .authority
            .iter()
            .filter(|rr| rr.rclass == RecordClass::IN && kept_types.contains(&rr.rtype))
            .map(|rr| (rr.name.clone(), rr.rtype))
            .collect();
        response
            .authority
            .iter()
            .filter(|rr| {
                if rr.rclass != RecordClass::IN {
                    return false;
                }
                if kept_types.contains(&rr.rtype) {
                    return proof_rrsets.contains(&(rr.name.clone(), rr.rtype));
                }
                if rr.rtype != RecordType::RRSIG {
                    return false;
                }
                matches!(&rr.rdata, RData::Raw { data, .. }
                    if crate::dnssec::algorithms::RrsigData::from_rdata(data)
                        .is_some_and(|sig| proof_rrsets.contains(&(rr.name.clone(), RecordType::from(sig.type_covered)))))
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let negative_rcode = if response.header.rcode == Rcode::NxDomain {
        Rcode::NxDomain
    } else {
        Rcode::NoError
    };
    let signatures_expire_at = validation_status.and_then(|_| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as u32;
        crate::cache::entry::earliest_signature_expiration(answers.iter().chain(&authority), now)
            .map(|expiration| (expiration, now))
    });
    // RFC 4035 section 5.3.3: not past the signature expiration.
    let ttl = match signatures_expire_at {
        Some((expiration, now)) => {
            let remaining = expiration.wrapping_sub(now);
            ttl.min(if remaining < 1 << 31 { remaining } else { 0 })
        }
        None => ttl,
    };
    if ttl == 0 {
        return;
    }
    let mut entry = CacheEntry::new(
        answers,
        authority,
        Vec::new(),
        ttl,
        negative,
        negative_rcode,
    );
    entry.validation_status = validation_status;
    entry.signatures_expire_at = signatures_expire_at.map(|(expiration, _)| expiration);
    entry.trust_anchor_fingerprint = active_trust_anchor_fingerprint();
    let key = if negative_rcode == Rcode::NxDomain {
        CacheKey::nxdomain(name.clone(), RecordClass::IN)
    } else {
        CacheKey::new(name.clone(), qtype, RecordClass::IN)
    };
    cache.insert_preserving_ttl(key, entry);
}

/// Most glueless NS names resolved for one zone cut. BIND uses the same
/// bound per referral since CVE-2020-8616 (NXNSAttack).
const MAX_GLUELESS_NS_PER_ZONE: usize = 5;
/// Most glueless NS name lookups for one client request, across every zone
/// cut, CNAME hop and nested lookup that shares the request budget.
const MAX_NS_LOOKUPS_PER_REQUEST: usize = 16;
/// Most nested glueless lookups: resolving an NS name may itself need an NS
/// name resolved, and so on, at most this deep.
const MAX_GLUELESS_DEPTH: usize = 3;

/// The servers known for one zone cut: addresses ready to query, and NS
/// names whose addresses still have to be resolved.
struct ZoneServers {
    addresses: Vec<SocketAddr>,
    glueless: Vec<DnsName>,
    ns_ttl: u32,
}

/// A referral toward the queried name (RFC 1034 §4.3.2 step 3b).
struct Referral {
    zone: DnsName,
    addresses: Vec<SocketAddr>,
    glueless: Vec<DnsName>,
    ns_ttl: u32,
    response: Message,
}

enum Classified {
    /// A response the iterator can use for this question.
    Answer(Message),
    Referral(Referral),
    /// The server failed this question; the next candidate is tried.
    Failure(&'static str),
}

enum ZoneOutcome {
    Answer(Message),
    Referral(Referral),
    /// Every candidate failed. `responded` is true when at least one server
    /// answered (with an error, a lame or a malformed response) rather than
    /// timing out.
    Exhausted {
        error: anyhow::Error,
        responded: bool,
    },
}

/// State shared by one iteration and the glueless NS lookups it starts.
struct IterationContext {
    root_servers: Vec<SocketAddr>,
    deadline: tokio::time::Instant,
    outbound_budget: Arc<AtomicUsize>,
    ns_lookup_budget: Arc<AtomicUsize>,
    /// NS names being resolved by enclosing iterations, for loop detection.
    ns_lookup_stack: Vec<DnsName>,
}

pub(crate) async fn iterate_with_tcp_pool(
    question_name: &DnsName,
    question_type: RecordType,
    start_servers: &[SocketAddr],
    config: IterationConfig,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    let context = IterationContext {
        root_servers: start_servers.to_vec(),
        deadline: tokio::time::Instant::now() + config.timeout,
        outbound_budget: SHARED_OUTBOUND_QUERY_BUDGET
            .try_with(Arc::clone)
            .unwrap_or_else(|_| Arc::new(AtomicUsize::new(0))),
        ns_lookup_budget: SHARED_NS_LOOKUP_BUDGET
            .try_with(Arc::clone)
            .unwrap_or_else(|_| Arc::new(AtomicUsize::new(0))),
        ns_lookup_stack: Vec::new(),
    };
    iterate_in_context(question_name, question_type, &config, tcp_pool, &context).await
}

fn iterate_in_context<'a>(
    question_name: &'a DnsName,
    question_type: RecordType,
    config: &'a IterationConfig,
    tcp_pool: &'a TcpUpstreamPool,
    context: &'a IterationContext,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Message>> + Send + 'a>> {
    Box::pin(async move {
        let validating = config.validating;
        let delegation_cache = config.delegation_cache.as_ref();
        let answer_cache = config.answer_cache.as_ref();
        let mut zone_servers = ZoneServers {
            addresses: context.root_servers.clone(),
            glueless: Vec::new(),
            ns_ttl: 0,
        };
        let mut depth = 0;
        let mut minimization_step = 0usize;
        let mut current_zone = DnsName::root();
        // The zone whose servers came from the cache, not from a referral.
        let mut cached_zone = None;
        // A cached delegation that failed, with the servers that were asked.
        let mut failed: Option<(DnsName, Vec<SocketAddr>)> = None;
        if let Some((zone, cached_servers)) =
            delegation_cache.and_then(|cache| cache.closest(question_name, question_type))
        {
            zone_servers.addresses = cached_servers;
            cached_zone = Some(zone.clone());
            current_zone = zone;
        }

        loop {
            // Counts zone cuts. The questions within one zone are bounded by
            // `MAX_QNAME_MINIMIZATION_STEPS` and the request budget.
            if depth >= config.max_depth {
                anyhow::bail!("Max recursion depth ({}) exceeded", config.max_depth);
            }
            let (query_name, query_type, final_query) = minimized_question_from_zone(
                question_name,
                question_type,
                minimization_step,
                &current_zone,
                config.qname_minimization,
            )?;

            // RFC 8020 section 2: a cached NXDOMAIN for this name (an
            // ancestor of the client's QNAME while minimising) makes every
            // name at or below it unreachable, whatever the QTYPE.
            if let Some(entry) = answer_cache.and_then(|cache| {
                cache.lookup_internal(&CacheKey::nxdomain(query_name.clone(), RecordClass::IN))
            }) && entry.negative
                && entry.negative_rcode == Rcode::NxDomain
                && entry.answers.is_empty()
                && cached_entry_usable(&entry, validating)
                && cached_negative_has_enclosing_soa(&query_name, &entry)
            {
                let mut response = cached_iteration_response(question_name, question_type, &entry);
                response.header.qd_count = 1;
                return Ok(response);
            }

            // RFC 9156 §3 step 5 checks CHILD using the client's original QTYPE,
            // even though the upstream minimization QTYPE may be A or AAAA.
            if let Some(entry) = answer_cache.and_then(|cache| {
                cache.lookup_internal(&CacheKey::new(
                    query_name.clone(),
                    question_type,
                    RecordClass::IN,
                ))
            }) && cached_entry_usable(&entry, validating)
            {
                if entry.negative && entry.negative_rcode == Rcode::NxDomain {
                    if cached_negative_has_enclosing_soa(&query_name, &entry) {
                        let mut response =
                            cached_iteration_response(question_name, question_type, &entry);
                        response.questions = vec![crate::protocol::record::Question {
                            name: question_name.clone(),
                            qtype: question_type,
                            qclass: RecordClass::IN,
                        }];
                        response.header.qd_count = 1;
                        return Ok(response);
                    }
                } else if entry.negative_rcode == Rcode::NoError
                    && (!entry.negative || cached_negative_has_enclosing_soa(&query_name, &entry))
                {
                    // The question itself, also when this step would still
                    // hide its type.
                    if query_name == *question_name {
                        return Ok(cached_iteration_response(
                            question_name,
                            question_type,
                            &entry,
                        ));
                    }
                    if !entry.negative || cached_nodata_is_inside_zone(&current_zone, &entry) {
                        minimization_step += 1;
                        continue;
                    }
                }
            }

            // The same step for the answer to an earlier minimised question.
            // NODATA from the current zone shows that no cut is here. An
            // address does not, so it only saves the question that hides the
            // client's type, not one that keeps labels from a parent zone.
            if !final_query
                && query_type != question_type
                && let Some(entry) = answer_cache.and_then(|cache| {
                    cache.lookup_internal(&CacheKey::new(
                        query_name.clone(),
                        query_type,
                        RecordClass::IN,
                    ))
                })
                && cached_entry_usable(&entry, validating)
                && entry.negative_rcode == Rcode::NoError
                && if entry.negative {
                    cached_nodata_is_inside_zone(&current_zone, &entry)
                } else {
                    query_name == *question_name
                }
            {
                minimization_step += 1;
                continue;
            }

            let resp = match query_zone(
                &query_name,
                query_type,
                final_query,
                &current_zone,
                &zone_servers,
                config,
                tcp_pool,
                context,
            )
            .await?
            {
                ZoneOutcome::Answer(response) => response,
                ZoneOutcome::Referral(referral) => {
                    let ns_names: Vec<DnsName> = referral
                        .response
                        .authority
                        .iter()
                        .filter_map(|rr| match &rr.rdata {
                            RData::NS(target) => Some(target.clone()),
                            _ => None,
                        })
                        .collect();
                    let ns_ips: Vec<std::net::IpAddr> =
                        referral.addresses.iter().map(SocketAddr::ip).collect();
                    if super::recursive::check_ns_rpz(question_name, &ns_names, &ns_ips) {
                        return Err(anyhow::anyhow!("blocked by RPZ NS policy trigger"));
                    }
                    tracing::debug!(
                        depth,
                        zone = %referral.zone,
                        servers = ?referral.addresses,
                        glueless = ?referral.glueless,
                        "Following referral"
                    );
                    depth += 1;
                    if let Some(cache) = delegation_cache {
                        cache.store_referral(&referral.response, &referral.zone, &current_zone);
                    }
                    current_zone = referral.zone;
                    cached_zone = None;
                    zone_servers = ZoneServers {
                        addresses: referral.addresses,
                        glueless: referral.glueless,
                        ns_ttl: referral.ns_ttl,
                    };
                    if let Some((zone, asked)) = &failed
                        && *zone == current_zone
                    {
                        // Do not ask again the servers that just failed.
                        zone_servers
                            .addresses
                            .retain(|server| !asked.contains(server));
                    }
                    // Use a deeper cut already learned (for example by a
                    // concurrent query), or addresses learned earlier for this
                    // cut. An ancestor returned because this referral was not
                    // cacheable is never used: that would query the parent
                    // again and loop until `max_depth`.
                    let failed_zone = failed.as_ref().map(|(zone, _)| zone);
                    if let Some((zone, cached_servers)) = delegation_cache.and_then(|cache| {
                        cache.closest_above(question_name, question_type, failed_zone)
                    }) {
                        if zone == current_zone {
                            for server in cached_servers {
                                if !zone_servers.addresses.contains(&server) {
                                    zone_servers.addresses.push(server);
                                }
                            }
                        } else if zone.is_subdomain_of(&current_zone) {
                            cached_zone = Some(zone.clone());
                            current_zone = zone;
                            zone_servers = ZoneServers {
                                addresses: cached_servers,
                                glueless: Vec::new(),
                                ns_ttl: 0,
                            };
                        }
                    }
                    minimization_step = 0;
                    continue;
                }
                ZoneOutcome::Exhausted { error, responded } => {
                    // RFC 8767 §5: the zone may have moved since its
                    // delegation was cached. Ask the parent again, once.
                    if failed.is_none()
                        && (final_query || !responded)
                        && cached_zone.as_ref() == Some(&current_zone)
                        && current_zone != DnsName::root()
                    {
                        tracing::debug!(zone = %current_zone, %error, "Refreshing a failed cached delegation");
                        let (zone, addresses) = delegation_cache
                            .and_then(|cache| {
                                cache.closest_above(
                                    question_name,
                                    question_type,
                                    Some(&current_zone),
                                )
                            })
                            .unwrap_or_else(|| (DnsName::root(), context.root_servers.clone()));
                        depth += 1;
                        failed = Some((current_zone, zone_servers.addresses));
                        cached_zone = None;
                        current_zone = zone;
                        zone_servers = ZoneServers {
                            addresses,
                            glueless: Vec::new(),
                            ns_ttl: 0,
                        };
                        minimization_step = 0;
                        continue;
                    }
                    if !responded {
                        return Err(error);
                    }
                    if !final_query {
                        // Some servers answer minimised questions wrongly.
                        // Ask the full question once before giving up
                        // (RFC 9156 §3 step 6 and §4).
                        minimization_step = FULL_QUESTION_STEP;
                        continue;
                    }
                    // Every server answered and every answer failed: report
                    // SERVFAIL for the client's question. No record of the
                    // failed responses is carried, and their RCODEs (REFUSED,
                    // NOTIMP, ...) describe the server, not the name, so
                    // they never reach the client.
                    tracing::debug!(name = %question_name, %error, "Every server failed the question");
                    return Ok(servfail_response(question_name, question_type));
                }
            };

            // RFC 9156 §3 step 6b: an intermediate DNAME is an alias for the
            // client's original QNAME. Restore that name in the response and let
            // recursive CNAME handling restart minimization for the rewritten
            // target.
            if !final_query {
                match restore_minimized_dname_response(
                    &resp,
                    question_name,
                    question_type,
                    &query_name,
                ) {
                    MinimizedDnameResult::NoMatch => {}
                    MinimizedDnameResult::Rewritten(response)
                    | MinimizedDnameResult::YxDomain(response) => return Ok(response),
                }
            }

            if final_query {
                // `classify_response` admitted only an authoritative answer,
                // NODATA, NXDOMAIN or the YXDOMAIN of a DNAME, scrubbed to the
                // zone's bailiwick.
                let mut resp = resp;
                complete_dname_answer(&mut resp, question_name);
                return Ok(resp);
            }

            if resp.header.rcode == Rcode::NxDomain {
                // RFC 9156 §3 step 6d: an authoritative NXDOMAIN for an
                // intermediate minimized name cuts off that name and every
                // descendant under RFC 8020. Require a matching enclosing
                // SOA so a non-authoritative or malformed negative response
                // cannot suppress the full-name lookup.
                if resp.header.aa
                    && resp.authority.iter().any(|record| {
                        record.rtype == RecordType::SOA && query_name.is_subdomain_of(&record.name)
                    })
                {
                    if let Some(cache) = answer_cache {
                        // A validating resolver caches only an NXDOMAIN that
                        // is Secure or Insecure.
                        let validation_status = if !validating {
                            None
                        } else if let Some(validate) =
                            config.intermediate_response_validator.as_ref()
                        {
                            Some(validate(query_name.clone(), query_type, resp.clone()).await)
                        } else {
                            None
                        };
                        if !validating
                            || matches!(
                                validation_status,
                                Some(ValidationStatus::Secure | ValidationStatus::Insecure)
                            )
                        {
                            cache_intermediate_response(
                                cache,
                                &query_name,
                                query_type,
                                &resp,
                                validation_status,
                            );
                        }
                    }
                    let mut response = resp;
                    response.questions = vec![crate::protocol::record::Question {
                        name: question_name.clone(),
                        qtype: question_type,
                        qclass: crate::protocol::record::RecordClass::IN,
                    }];
                    response.header.qd_count = 1;
                    return Ok(response);
                }
                minimization_step += 1;
                continue;
            }

            // Intermediate minimized answers (including NODATA) only locate
            // the next possible zone cut; they are not the answer to the
            // client's original question.
            if resp.header.aa
                && let Some(cache) = answer_cache
            {
                let validation_status = if !validating {
                    None
                } else if !matches!(
                    question_type,
                    RecordType::DS
                        | RecordType::DNSKEY
                        | RecordType::RRSIG
                        | RecordType::NSEC
                        | RecordType::NSEC3
                ) {
                    if let Some(validate) = config.intermediate_response_validator.as_ref() {
                        Some(validate(query_name.clone(), query_type, resp.clone()).await)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if matches!(
                    validation_status,
                    Some(ValidationStatus::Secure | ValidationStatus::Insecure)
                ) || (!validating && validation_status.is_none())
                {
                    cache_intermediate_response(
                        cache,
                        &query_name,
                        query_type,
                        &resp,
                        validation_status,
                    );
                }
            }
            minimization_step += 1;
        }
    })
}

/// Ask the servers of one zone cut until one gives a usable response
/// (RFC 1034 §5.3.3 step 4): a timeout, an error RCODE, a lame, a malformed
/// or an out-of-bailiwick response removes that server and the next one is
/// tried. Glueless NS names are resolved only when no known address is left.
#[allow(clippy::too_many_arguments)]
async fn query_zone(
    query_name: &DnsName,
    query_type: RecordType,
    final_query: bool,
    zone: &DnsName,
    servers: &ZoneServers,
    config: &IterationConfig,
    tcp_pool: &TcpUpstreamPool,
    context: &IterationContext,
) -> anyhow::Result<ZoneOutcome> {
    let mut candidates = servers.addresses.clone();
    let mut glueless = servers.glueless.clone();
    // Without server-selection state (direct unit-test calls) the given
    // order is kept; the resolver always supplies it.
    if let Some(cache) = config.delegation_cache.as_ref() {
        cache.rank_servers(&mut candidates);
        shuffle(&mut glueless);
    }
    super::resend::order_servers(&mut candidates, query_name, query_type, |server| *server);
    // `pop` takes from the end; keep the ranked or given order.
    glueless.reverse();
    let attempt_cap = config.timeout.min(super::UPSTREAM_ATTEMPT_TIMEOUT);
    let mut glueless_lookups = 0usize;
    let mut next = 0usize;
    let mut last_error = None;
    let mut responded = false;

    loop {
        if next == candidates.len() {
            let mut added = false;
            while !added && glueless_lookups < MAX_GLUELESS_NS_PER_ZONE {
                let Some(ns_name) = glueless.pop() else {
                    break;
                };
                glueless_lookups += 1;
                let Some((addresses, ttl)) =
                    resolve_ns_addresses(&ns_name, config, tcp_pool, context).await
                else {
                    continue;
                };
                let fresh: Vec<_> = addresses
                    .into_iter()
                    .filter(|address| !candidates.contains(address))
                    .collect();
                if let Some(cache) = config.delegation_cache.as_ref() {
                    cache.extend(zone.clone(), fresh.clone(), ttl.min(servers.ns_ttl));
                }
                if !fresh.is_empty() {
                    candidates.extend(fresh);
                    added = true;
                }
            }
            if !added {
                return Ok(ZoneOutcome::Exhausted {
                    error: last_error.unwrap_or_else(|| {
                        anyhow::anyhow!("No usable name server for zone {zone}")
                    }),
                    responded,
                });
            }
        }
        let server = candidates[next];
        next += 1;

        if !reserve_outbound_query_attempt(&context.outbound_budget) {
            anyhow::bail!(
                "Maximum outbound DNS query attempts ({}) exceeded",
                MAX_OUTBOUND_QUERY_ATTEMPTS
            );
        }
        let started = tokio::time::Instant::now();
        let Some(remaining) = context
            .deadline
            .checked_duration_since(started)
            .filter(|remaining| !remaining.is_zero())
        else {
            anyhow::bail!("Resolution time budget ({:?}) exhausted", config.timeout);
        };
        match query_server_with_dnssec(
            query_name,
            query_type,
            server,
            remaining.min(attempt_cap),
            true,
            tcp_pool,
        )
        .await
        {
            Err(error) => {
                tracing::debug!(%server, %error, "Query to server failed");
                if let Some(cache) = config.delegation_cache.as_ref() {
                    cache.record_server_failure(server);
                }
                last_error = Some(error);
            }
            Ok(response) => {
                responded = true;
                let outcome = match classify_response(response, query_name, final_query, zone) {
                    Classified::Failure(reason) => {
                        tracing::debug!(%server, zone = %zone, reason, "Server failed the question");
                        if let Some(cache) = config.delegation_cache.as_ref() {
                            cache.record_server_failure(server);
                        }
                        last_error = Some(anyhow::anyhow!("{server}: {reason}"));
                        continue;
                    }
                    Classified::Answer(response) => ZoneOutcome::Answer(response),
                    Classified::Referral(referral) => ZoneOutcome::Referral(referral),
                };
                if let Some(cache) = config.delegation_cache.as_ref() {
                    cache.record_server_success(server, started.elapsed());
                }
                super::resend::record_answer(server, query_name, query_type);
                return Ok(outcome);
            }
        }
    }
}

/// Resolve the IPv4 and IPv6 addresses of a name server named by a delegation
/// without in-bailiwick glue (RFC 1034 §5.3.3 step 2). The lookup shares the
/// request's outbound and time budgets, is bounded in depth and count, and
/// never starts while the same NS name is already being resolved.
async fn resolve_ns_addresses(
    ns_name: &DnsName,
    config: &IterationConfig,
    tcp_pool: &TcpUpstreamPool,
    context: &IterationContext,
) -> Option<(Vec<SocketAddr>, u32)> {
    if context.ns_lookup_stack.len() >= MAX_GLUELESS_DEPTH
        || context.ns_lookup_stack.contains(ns_name)
    {
        tracing::debug!(%ns_name, "Glueless NS lookup skipped: loop or depth limit");
        return None;
    }
    if let Some(cache) = config.answer_cache.as_ref() {
        let mut cached_addresses = Vec::new();
        let mut cached_ttl = u32::MAX;
        for qtype in [RecordType::A, RecordType::AAAA] {
            let key = CacheKey::new(ns_name.clone(), qtype, RecordClass::IN);
            if let Some(entry) = cache.lookup_internal(&key).filter(|entry| !entry.negative) {
                let addresses = ns_addresses(ns_name, &entry.answers);
                if !addresses.is_empty() {
                    cached_addresses.extend(addresses);
                    cached_ttl = cached_ttl.min(entry.remaining_ttl());
                }
            }
        }
        cached_addresses.sort_unstable();
        cached_addresses.dedup();
        cached_addresses.truncate(MAX_REFERRAL_SERVERS_PER_ZONE);
        if !cached_addresses.is_empty() {
            return Some((cached_addresses, cached_ttl));
        }
    }
    if !reserve_attempt(&context.ns_lookup_budget, MAX_NS_LOOKUPS_PER_REQUEST) {
        tracing::debug!(%ns_name, "Glueless NS lookup skipped: request limit reached");
        return None;
    }
    // The addresses only carry queries; the data received from them is
    // validated on its own. The lookup therefore does not validate, and does
    // not write the client-visible answer cache.
    let lookup_config = IterationConfig {
        validating: false,
        answer_cache: None,
        intermediate_response_validator: None,
        ..config.clone()
    };
    let mut ns_lookup_stack = context.ns_lookup_stack.clone();
    ns_lookup_stack.push(ns_name.clone());
    let lookup_context = IterationContext {
        root_servers: context.root_servers.clone(),
        deadline: context.deadline,
        outbound_budget: Arc::clone(&context.outbound_budget),
        ns_lookup_budget: Arc::clone(&context.ns_lookup_budget),
        ns_lookup_stack,
    };
    let mut qtype = RecordType::A;
    loop {
        if tokio::time::Instant::now() >= context.deadline {
            break;
        }
        let response =
            match iterate_in_context(ns_name, qtype, &lookup_config, tcp_pool, &lookup_context)
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    tracing::debug!(%ns_name, %qtype, %error, "Glueless NS lookup failed");
                    break;
                }
            };
        let addresses = ns_addresses(ns_name, &response.answers);
        if !addresses.is_empty() {
            let ttl = response
                .answers
                .iter()
                .filter(|record| record.name == *ns_name && record.rtype == qtype)
                .map(|record| record.ttl)
                .min()
                .unwrap_or(0);
            return Some((addresses, ttl));
        }
        // Only fall back from A to AAAA when the NS owner exists without an A
        // RRset (NOERROR/NODATA, i.e. an IPv6-only nameserver); NXDOMAIN or
        // error responses mean no AAAA can exist either.
        if qtype == RecordType::A && response.header.rcode == Rcode::NoError {
            qtype = RecordType::AAAA;
        } else {
            break;
        }
    }
    None
}

fn servfail_response(name: &DnsName, qtype: RecordType) -> Message {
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
            rd: false,
            ra: false,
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
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
}

fn ns_addresses(
    ns_name: &DnsName,
    records: &[crate::protocol::record::ResourceRecord],
) -> Vec<SocketAddr> {
    let mut addresses: Vec<_> = records
        .iter()
        .filter(|record| record.name == *ns_name && record.rclass == RecordClass::IN)
        .filter_map(|record| match record.rdata {
            RData::A(ip) => Some(SocketAddr::new(ip.into(), 53)),
            RData::AAAA(ip) => Some(SocketAddr::new(ip.into(), 53)),
            _ => None,
        })
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses.truncate(MAX_REFERRAL_SERVERS_PER_ZONE);
    addresses
}

/// Decide what a server's response means for this question.
///
/// - An RCODE other than NOERROR or NXDOMAIN (REFUSED, SERVFAIL, NOTIMP,
///   FORMERR, ...) fails the server (RFC 1034 §5.3.3 step 4d).
/// - A referral must move strictly closer to the queried name; its glue is
///   used only when named by the NS RRset and inside the parent's bailiwick.
/// - Everything else is scrubbed to the zone the server was asked about
///   (RFC 2181 §5.4.1): answer records only for the queried name and the
///   aliases it leads to inside that zone, authority records only inside the
///   zone, and no additional records. A CNAME target outside the zone is
///   therefore resolved again from its own servers.
/// - The final answer must carry AA. A non-authoritative final response that
///   is not a referral toward the name is lame.
fn classify_response(
    response: Message,
    query_name: &DnsName,
    final_query: bool,
    zone: &DnsName,
) -> Classified {
    // RFC 6672 §2.2: YXDOMAIN is an answer when a DNAME makes a name that is
    // too long.
    let overflow = response.rcode_value() == 6;
    if !matches!(response.rcode_value(), 0 | 3) && !overflow {
        return Classified::Failure("error RCODE");
    }
    if !overflow && let Some(child) = closest_referral_owner(&response, query_name, zone) {
        return match referral_from_response(response, child, zone) {
            Some(referral) => Classified::Referral(referral),
            None => Classified::Failure("referral without a usable name server"),
        };
    }
    let had_answers = !response.answers.is_empty();
    let response = scrub_response(response, query_name, zone);
    if overflow && !dname_overflows(&response.answers, query_name) {
        return Classified::Failure("error RCODE");
    }
    if final_query {
        if !response.header.aa {
            return Classified::Failure(
                "lame: neither authoritative nor a referral toward the name",
            );
        }
        if had_answers && response.answers.is_empty() && response.header.rcode == Rcode::NoError {
            return Classified::Failure("answer records outside the server's bailiwick");
        }
    }
    Classified::Answer(response)
}

fn referral_from_response(
    response: Message,
    zone: DnsName,
    parent_zone: &DnsName,
) -> Option<Referral> {
    let addresses = extract_referral_addresses_for_zone(&response, &zone, parent_zone);
    let mut glueless = Vec::new();
    for ns_name in extract_ns_names(&response, &zone) {
        let has_glue = response.additional.iter().any(|record| {
            record.name == ns_name
                && record.rclass == RecordClass::IN
                && record.name.is_subdomain_of(parent_zone)
                && matches!(record.rdata, RData::A(_) | RData::AAAA(_))
        });
        // A name server inside the delegated zone can be reached only
        // through glue; resolving it would need this very delegation.
        if !has_glue && !ns_name.is_subdomain_of(&zone) && !glueless.contains(&ns_name) {
            glueless.push(ns_name);
        }
    }
    glueless.truncate(MAX_REFERRAL_SERVERS_PER_ZONE);
    if addresses.is_empty() && glueless.is_empty() {
        return None;
    }
    let ns_ttl = response
        .authority
        .iter()
        .filter(|record| record.rtype == RecordType::NS && record.name == zone)
        .map(|record| record.ttl)
        .min()
        .unwrap_or(0);
    Some(Referral {
        zone,
        addresses,
        glueless,
        ns_ttl,
        response,
    })
}

/// Keep only the records the responding server is authoritative for:
/// answer records owned by the queried name, the aliases it leads to and the
/// DNAMEs above it, all inside `zone`; authority records inside `zone`; no
/// additional records (RFC 2181 §5.4.1, RFC 5452 §9.1).
fn scrub_response(mut response: Message, query_name: &DnsName, zone: &DnsName) -> Message {
    let mut chain = std::collections::HashSet::new();
    chain.insert(query_name.clone());
    let mut dname_owners = std::collections::HashSet::new();
    loop {
        let mut grew = false;
        for record in &response.answers {
            if !record.name.is_subdomain_of(zone) {
                continue;
            }
            if let RData::CNAME(target) = &record.rdata
                && chain.contains(&record.name)
                && chain.insert(target.clone())
            {
                grew = true;
            }
            if record.rtype == RecordType::DNAME
                && !dname_owners.contains(&record.name)
                && chain
                    .iter()
                    .any(|name| name != &record.name && name.is_subdomain_of(&record.name))
            {
                dname_owners.insert(record.name.clone());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    response.answers.retain(|record| {
        record.name.is_subdomain_of(zone)
            && (chain.contains(&record.name) || dname_owners.contains(&record.name))
    });
    response
        .authority
        .retain(|record| record.name.is_subdomain_of(zone));
    response.additional.clear();
    response.header.an_count = response.answers.len() as u16;
    response.header.ns_count = response.authority.len() as u16;
    response.header.ar_count = 0;
    response
}

fn random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_ok() {
        return u32::from_ne_bytes(bytes);
    }
    (u32::from(rand_id()) << 16) | u32::from(rand_id())
}

/// Fisher-Yates shuffle with the OS random source.
fn shuffle<T>(items: &mut [T]) {
    for index in (1..items.len()).rev() {
        let other = random_u32() as usize % (index + 1);
        items.swap(index, other);
    }
}

fn reserve_attempt(budget: &AtomicUsize, limit: usize) -> bool {
    let mut attempts = budget.load(Ordering::Relaxed);
    loop {
        if attempts >= limit {
            return false;
        }
        match budget.compare_exchange_weak(
            attempts,
            attempts + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(current) => attempts = current,
        }
    }
}

fn reserve_outbound_query_attempt(budget: &AtomicUsize) -> bool {
    reserve_attempt(budget, MAX_OUTBOUND_QUERY_ATTEMPTS)
}

const MAX_QNAME_MINIMIZATION_STEPS: usize = 10;
const MINIMISE_ONE_LAB: usize = 4;
/// The step at which the client's question is sent as it is. One step more
/// than the minimised ones: the last of those has the full name and type A.
const FULL_QUESTION_STEP: usize = MAX_QNAME_MINIMIZATION_STEPS;
const MAX_OUTBOUND_QUERY_ATTEMPTS: usize = 100;

tokio::task_local! {
    static SHARED_OUTBOUND_QUERY_BUDGET: Arc<AtomicUsize>;
    static SHARED_NS_LOOKUP_BUDGET: Arc<AtomicUsize>;
    static ACTIVE_TRUST_ANCHOR_FINGERPRINT: u64;
}

pub(crate) async fn with_trust_anchor_fingerprint<F>(fingerprint: u64, future: F) -> F::Output
where
    F: std::future::Future,
{
    ACTIVE_TRUST_ANCHOR_FINGERPRINT
        .scope(fingerprint, future)
        .await
}

fn active_trust_anchor_fingerprint() -> u64 {
    ACTIVE_TRUST_ANCHOR_FINGERPRINT
        .try_with(|fp| *fp)
        .unwrap_or(0)
}

/// Distinguish local per-request budget or deadline exhaustion from an upstream
/// server failure so local limits cannot poison the shared RFC 2308 §7 failure
/// cache for other domains or clients.
pub(crate) fn is_local_budget_error(error: &anyhow::Error) -> bool {
    let message = error.to_string();
    message.starts_with("Maximum outbound DNS query attempts")
        || message.starts_with("Resolution time budget")
}

/// Run `future` with one outbound-query budget and one glueless NS lookup
/// budget for every iteration it starts (RFC 9156 §2.3: a limit on the
/// outgoing queries per user request).
pub(crate) async fn with_shared_outbound_query_budget<F>(
    budget: Arc<AtomicUsize>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    SHARED_OUTBOUND_QUERY_BUDGET
        .scope(
            budget,
            SHARED_NS_LOOKUP_BUDGET.scope(Arc::new(AtomicUsize::new(0)), future),
        )
        .await
}

pub(crate) fn has_shared_outbound_query_budget() -> bool {
    SHARED_OUTBOUND_QUERY_BUDGET.try_with(|_| ()).is_ok()
}

#[cfg(test)]
tokio::task_local! {
    static TEST_NETWORK: Arc<HashMap<SocketAddr, SocketAddr>>;
}

/// Run `future` on a hermetic test network: every upstream address the
/// iterator queries is translated through `routes` (for example a root or
/// glue address on port 53 to a loopback test server), and an address
/// outside `routes` fails at once, so no test can reach the internet.
#[cfg(test)]
pub(crate) async fn with_test_network<F>(
    routes: HashMap<SocketAddr, SocketAddr>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    TEST_NETWORK.scope(Arc::new(routes), future).await
}

#[cfg(test)]
fn test_network_address(server: SocketAddr) -> anyhow::Result<SocketAddr> {
    match TEST_NETWORK.try_with(|routes| routes.get(&server).copied()) {
        Ok(Some(address)) => Ok(address),
        Ok(None) => anyhow::bail!("{server} is outside the hermetic test network"),
        Err(_) => Ok(server),
    }
}

#[cfg(test)]
fn minimized_question(
    original_name: &DnsName,
    original_type: RecordType,
    step: usize,
    enabled: bool,
) -> anyhow::Result<(DnsName, RecordType, bool)> {
    minimized_question_from_zone(
        original_name,
        original_type,
        step,
        &DnsName::root(),
        enabled,
    )
}

fn minimized_question_from_zone(
    original_name: &DnsName,
    original_type: RecordType,
    step: usize,
    known_zone: &DnsName,
    enabled: bool,
) -> anyhow::Result<(DnsName, RecordType, bool)> {
    let labels = original_name.labels();
    if !enabled || labels.is_empty() {
        return Ok((original_name.clone(), original_type, true));
    }

    // Start with the closest known delegation as the already-exposed suffix.
    // A stale or unrelated cache entry is never allowed to alter the QNAME.
    let known_labels = if original_name.is_subdomain_of(known_zone) {
        known_zone.labels().len().min(labels.len())
    } else {
        0
    };
    let labels_beyond_zone = labels.len() - known_labels;
    if labels_beyond_zone == 0 || step >= FULL_QUESTION_STEP {
        return Ok((original_name.clone(), original_type, true));
    }

    // RFC 9156 recommends at most ten minimisation iterations and four
    // one-label iterations. Divide labels beyond the closest known
    // delegation over the remaining iterations; put any remainder last.
    let newly_exposed = if labels_beyond_zone <= MAX_QNAME_MINIMIZATION_STEPS {
        (step + 1).min(labels_beyond_zone)
    } else if step < MINIMISE_ONE_LAB {
        step + 1
    } else if step + 1 >= MAX_QNAME_MINIMIZATION_STEPS {
        labels_beyond_zone
    } else {
        let remaining_labels = labels_beyond_zone - MINIMISE_ONE_LAB;
        let remaining_steps = MAX_QNAME_MINIMIZATION_STEPS - MINIMISE_ONE_LAB;
        let completed_steps = step + 1 - MINIMISE_ONE_LAB;
        let labels_per_step = remaining_labels / remaining_steps;
        let remainder = remaining_labels % remaining_steps;
        let extra_labels_in_last_steps =
            completed_steps.saturating_sub(remaining_steps - remainder);
        (MINIMISE_ONE_LAB + labels_per_step * completed_steps + extra_labels_in_last_steps)
            .min(labels_beyond_zone)
    };
    let mut exposed = known_labels + newly_exposed;
    // RFC 9156 section 2.3: labels with a leading underscore are not taken as
    // zone boundaries. Once the name below them is known, the rest is the
    // client's question.
    let underscored = labels
        .iter()
        .take_while(|label| label.starts_with('_'))
        .count();
    let service_name = underscored < labels.len() && exposed + underscored > labels.len();
    if service_name {
        exposed = labels.len();
    }
    let query_name = DnsName::from_labels(&labels[labels.len() - exposed..])?;
    // The server asked now may be the parent of a zone at the full name, and
    // must not learn the client's QTYPE (section 2, table 2). A hides itself,
    // and DS is a question for the parent.
    let hide_type = !service_name
        && original_type != RecordType::A
        && !is_parent_side_qtype(original_type)
        && step < labels_beyond_zone;
    let final_query = exposed == labels.len() && !hide_type;
    let query_type = if final_query {
        original_type
    } else {
        RecordType::A
    };
    Ok((query_name, query_type, final_query))
}

/// Extract IP addresses from the additional section for NS records in the authority section.
///
/// Bailiwick rules applied:
/// - NS records: the owner name must be a parent of (or equal to) the query name
///   (i.e. the parent we just queried is authoritative for that zone cut).
/// - Glue records: the owner name must match one of the NS targets we are about
///   to follow. Sibling-domain glue is legitimate and common — the root zone,
///   for example, answers `com.` delegations with `a.gtld-servers.net.` glue.
///   Rejecting out-of-zone glue breaks real-world recursion from root hints.
fn extract_referral_addresses_for_zone(
    response: &Message,
    zone: &DnsName,
    parent_zone: &DnsName,
) -> Vec<SocketAddr> {
    let ns_names: Vec<_> = response
        .authority
        .iter()
        .filter_map(|rr| {
            if rr.name == *zone
                && rr.rtype == RecordType::NS
                && rr.rclass == RecordClass::IN
                && let RData::NS(target) = &rr.rdata
            {
                return Some(target);
            }
            None
        })
        .collect();
    let mut addrs = Vec::new();
    for rr in &response.additional {
        if !ns_names.contains(&&rr.name)
            || rr.rclass != RecordClass::IN
            || !rr.name.is_subdomain_of(parent_zone)
        {
            continue;
        }
        match &rr.rdata {
            RData::A(ip) => addrs.push(SocketAddr::new((*ip).into(), 53)),
            RData::AAAA(ip) => addrs.push(SocketAddr::new((*ip).into(), 53)),
            _ => {}
        }
    }
    addrs.sort_unstable();
    addrs.dedup();
    addrs.truncate(MAX_REFERRAL_SERVERS_PER_ZONE);
    addrs
}

fn closest_referral_owner(
    response: &Message,
    query_name: &DnsName,
    current_zone: &DnsName,
) -> Option<DnsName> {
    if response.header.rcode != Rcode::NoError || response.header.aa || !response.answers.is_empty()
    {
        return None;
    }
    response
        .authority
        .iter()
        .filter(|rr| rr.rtype == RecordType::NS && rr.rclass == RecordClass::IN)
        .filter(|rr| {
            rr.name != *current_zone
                && rr.name.is_subdomain_of(current_zone)
                && query_name.is_subdomain_of(&rr.name)
        })
        .max_by_key(|rr| rr.name.labels().len())
        .map(|rr| rr.name.clone())
}

/// Return only glue that is both named by the delegation and in-bailiwick
/// for the parent authority that supplied the referral. The cache never
/// extends either the NS or address TTL.
fn extract_cacheable_referral(
    response: &Message,
    zone: &DnsName,
    parent_zone: &DnsName,
) -> Option<(Vec<SocketAddr>, u32)> {
    let ns_records: Vec<_> = response
        .authority
        .iter()
        .filter(|rr| {
            rr.rtype == RecordType::NS
                && rr.rclass == RecordClass::IN
                && rr.name == *zone
                && rr.name.is_subdomain_of(parent_zone)
        })
        .collect();
    if ns_records.is_empty() {
        return None;
    }

    let ns_targets: Vec<_> = ns_records
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::NS(target) => Some(target),
            _ => None,
        })
        .collect();
    let mut servers = Vec::new();
    let mut ttl = ns_records.iter().map(|rr| rr.ttl).min().unwrap_or(0);
    for rr in &response.additional {
        if !ns_targets.contains(&&rr.name) || !rr.name.is_subdomain_of(parent_zone) {
            continue;
        }
        let address = match &rr.rdata {
            RData::A(ip) => Some(SocketAddr::new((*ip).into(), 53)),
            RData::AAAA(ip) => Some(SocketAddr::new((*ip).into(), 53)),
            _ => None,
        };
        if let Some(address) = address {
            servers.push(address);
            ttl = ttl.min(rr.ttl);
        }
    }
    servers.sort_unstable();
    servers.dedup();
    servers.truncate(MAX_REFERRAL_SERVERS_PER_ZONE);
    (ttl > 0 && !servers.is_empty()).then_some((servers, ttl))
}

/// Extract NS target names from the authority section.
fn extract_ns_names(response: &Message, referral_zone: &DnsName) -> Vec<DnsName> {
    response
        .authority
        .iter()
        .filter(|rr| {
            rr.rtype == RecordType::NS && rr.rclass == RecordClass::IN && rr.name == *referral_zone
        })
        .filter_map(|rr| match &rr.rdata {
            RData::NS(name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// The name at which resolution of `original_type` goes on, if the response
/// has aliases and no data for the last target. A query for CNAME or ANY is
/// about the alias itself (RFC 1034 section 3.6.2), unless a DNAME made it.
pub fn follow_cnames(
    response: &Message,
    original_name: &DnsName,
    original_type: RecordType,
) -> Option<DnsName> {
    let mut current = original_name.clone();

    for _ in 0..16 {
        // Max CNAME chain length
        let cname_target = response.answers.iter().find_map(|rr| {
            if rr.name == current
                && rr.rtype == RecordType::CNAME
                && let RData::CNAME(target) = &rr.rdata
            {
                return Some(target.clone());
            }
            None
        });

        if matches!(original_type, RecordType::CNAME | RecordType::ANY)
            && !response.answers.iter().any(|rr| {
                rr.rtype == RecordType::DNAME
                    && current != rr.name
                    && current.is_subdomain_of(&rr.name)
            })
        {
            return None;
        }

        match cname_target {
            Some(target) => {
                // Check if we have an answer for the CNAME target
                let has_answer = response
                    .answers
                    .iter()
                    .any(|rr| rr.name == target && rr.rtype == original_type);
                if has_answer {
                    return None; // Answer already present, no further resolution needed
                }
                current = target;
            }
            None => {
                if current != *original_name {
                    return Some(current); // Need to resolve this CNAME target
                }
                return None;
            }
        }
    }

    None // Chain too long
}

pub(super) fn build_query(id: u16, name: &DnsName, rtype: RecordType, dnssec_ok: bool) -> Message {
    build_query_with_edns(id, name, rtype, Some(dnssec_ok))
}

fn build_query_without_edns(id: u16, name: &DnsName, rtype: RecordType) -> Message {
    build_query_with_edns(id, name, rtype, None)
}

fn build_query_with_edns(
    id: u16,
    name: &DnsName,
    rtype: RecordType,
    edns_dnssec_ok: Option<bool>,
) -> Message {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::Question;

    Message {
        header: Header {
            id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: false, // Don't set RD when doing iterative resolution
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
            name: name.clone(),
            qtype: rtype,
            qclass: RecordClass::IN,
        }],
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: edns_dnssec_ok.map(super::outbound_query_edns),
    }
}

/// Generate a cryptographically random DNS transaction ID using `getrandom`.
/// Fails closed if the OS CSPRNG cannot supply entropy after bounded retries,
/// rather than emitting predictable transaction IDs vulnerable to spoofing.
pub(crate) fn rand_id() -> u16 {
    let mut buf = [0u8; 2];
    for attempt in 0..3 {
        if getrandom::fill(&mut buf).is_ok() {
            return u16::from_ne_bytes(buf);
        }
        if attempt < 2 {
            std::hint::spin_loop();
        }
    }
    panic!("OS CSPRNG must supply DNS query transaction ID (getrandom failed)");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::{RData, SoaData};
    use crate::protocol::record::{RecordClass, ResourceRecord};
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn udp_responses_must_come_from_the_queried_port_and_match_the_query() {
        use tokio::net::UdpSocket;

        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = server_socket.local_addr().unwrap();
        let other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let answer = |query: &Message, address: Ipv4Addr| {
            let mut response = query.clone();
            response.header.qr = true;
            response.answers.push(ResourceRecord {
                name: query.questions[0].name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(address),
            });
            response.encode()
        };
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            let (len, peer) = server_socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            // Same address and port, wrong ID: must be discarded, not fatal.
            let mut wrong_id = query.clone();
            wrong_id.header.id = query.header.id.wrapping_add(1);
            server_socket
                .send_to(&answer(&wrong_id, Ipv4Addr::new(198, 51, 100, 65)), peer)
                .await
                .unwrap();
            // Right source and ID, another question.
            let changes: [fn(&mut Message); 4] = [
                |m| m.questions[0].name = DnsName::from_str("other.example.").unwrap(),
                |m| m.questions[0].qtype = RecordType::AAAA,
                |m| m.questions[0].qclass = RecordClass::CH,
                |m| m.questions.clear(),
            ];
            for change in changes {
                let forged = answer(&query, Ipv4Addr::new(198, 51, 100, 67));
                let mut forged = Message::decode(&forged).unwrap();
                change(&mut forged);
                server_socket.send_to(&forged.encode(), peer).await.unwrap();
            }
            // The same port of another address.
            let other_address = UdpSocket::bind(("127.0.0.2", server.port())).await.unwrap();
            other_address
                .send_to(&answer(&query, Ipv4Addr::new(198, 51, 100, 68)), peer)
                .await
                .unwrap();
            // Same IP, different port, matching ID: an off-path spoof.
            other_port
                .send_to(&answer(&query, Ipv4Addr::new(198, 51, 100, 66)), peer)
                .await
                .unwrap();
            server_socket
                .send_to(&answer(&query, Ipv4Addr::new(192, 0, 2, 1)), peer)
                .await
                .unwrap();
        });

        let response = query_server_with_dnssec(
            &DnsName::from_str("www.example.").unwrap(),
            RecordType::A,
            server,
            Duration::from_secs(2),
            false,
            &TcpUpstreamPool::new(),
        )
        .await
        .expect("the genuine response must be accepted");
        upstream.await.unwrap();
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 1))
        );
    }

    /// A loopback TCP listener and a UDP socket on the same port. The UDP
    /// port of that number may belong to another parallel test; retry then.
    async fn bind_tcp_and_udp() -> (
        tokio::net::TcpListener,
        tokio::net::UdpSocket,
        std::net::SocketAddr,
    ) {
        loop {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = tcp.local_addr().unwrap();
            if let Ok(udp) = tokio::net::UdpSocket::bind(server).await {
                return (tcp, udp, server);
            }
        }
    }

    fn soa_nxdomain(mut response: Message, authoritative: bool) -> Message {
        response.header.qr = true;
        response.header.aa = authoritative;
        response.header.rcode = Rcode::NxDomain;
        response.authority.push(ResourceRecord {
            name: DnsName::from_str(".").unwrap(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::SOA(SoaData {
                mname: DnsName::from_str("a.root-servers.net.").unwrap(),
                rname: DnsName::from_str("nstld.verisign-grs.com.").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 60,
            }),
        });
        response.header.ns_count = response.authority.len() as u16;
        response
    }

    fn referral_message(zone: &str, target: &str, ns_ttl: u32, glue_ttl: u32) -> Message {
        let target_name = DnsName::from_str(target).unwrap();
        Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 1,
                ar_count: 1,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![ResourceRecord {
                name: DnsName::from_str(zone).unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: ns_ttl,
                rdata: RData::NS(target_name.clone()),
            }],
            additional: vec![ResourceRecord {
                name: target_name,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: glue_ttl,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 53)),
            }],
            edns: None,
        }
    }

    #[test]
    fn qname_minimization_reveals_one_suffix_label_per_step_then_original_question() {
        let original = DnsName::from_str("www.example.com.").unwrap();
        // The last name is asked twice: the server may turn out to be the
        // parent of a zone there (RFC 9156 table 2).
        let expected = [
            "com.",
            "example.com.",
            "www.example.com.",
            "www.example.com.",
        ];
        for (step, expected_name) in expected.into_iter().enumerate() {
            let (name, qtype, final_query) =
                minimized_question(&original, RecordType::MX, step, true).unwrap();
            assert_eq!(name.to_dotted(), expected_name);
            assert_eq!(
                qtype,
                if final_query {
                    RecordType::MX
                } else {
                    RecordType::A
                }
            );
            assert_eq!(final_query, step == 3);
        }

        // A hides itself, DS is for the parent, and no zone is expected at an
        // underscored name.
        for (name, qtype, final_step) in [
            ("www.example.com.", RecordType::A, 2),
            ("www.example.com.", RecordType::DS, 2),
            ("_dmarc.example.com.", RecordType::TXT, 2),
            ("_25._tcp.example.com.", RecordType::from(52), 2),
            ("_x.a._y.example.com.", RecordType::TXT, 4),
            ("_tcp.", RecordType::TXT, 1),
        ] {
            let original = DnsName::from_str(name).unwrap();
            let steps: Vec<_> = (0..=final_step)
                .map(|step| minimized_question(&original, qtype, step, true).unwrap())
                .collect();
            assert_eq!(
                steps.iter().position(|(_, _, last)| *last),
                Some(final_step),
                "{name} {qtype:?}: {steps:?}"
            );
            assert_eq!(steps[final_step], (original, qtype, true));
        }
    }

    #[test]
    fn qname_minimization_is_bounded_for_deep_names_and_has_a_break_test() {
        let original = DnsName::from_str("a.b.c.d.e.f.g.h.i.j.k.example.").unwrap();
        let (bounded_name, bounded_type, final_query) =
            minimized_question(&original, RecordType::TXT, 9, true).unwrap();
        assert_eq!(bounded_name, original);
        assert_eq!(bounded_type, RecordType::A);
        assert!(!final_query);
        let (bounded_name, bounded_type, final_query) =
            minimized_question(&original, RecordType::TXT, 10, true).unwrap();
        assert_eq!(bounded_name, original);
        assert_eq!(bounded_type, RecordType::TXT);
        assert!(final_query);

        // Break condition: disabling the feature exposes the original name
        // and type immediately, so the query-sequence assertion above fails.
        let (unminimized_name, unminimized_type, unminimized_final) =
            minimized_question(&original, RecordType::TXT, 0, false).unwrap();
        assert_eq!(unminimized_name, original);
        assert_eq!(unminimized_type, RecordType::TXT);
        assert!(unminimized_final);
    }

    #[test]
    fn qname_minimization_distributes_deep_name_labels_over_ten_queries() {
        let dotted = (0..18)
            .map(|index| format!("l{index}"))
            .collect::<Vec<_>>()
            .join(".");
        let original = DnsName::from_str(&format!("{dotted}.")).unwrap();
        let expected_exposed_labels = [1, 2, 3, 4, 6, 8, 10, 12, 15, 18, 18];

        for (step, expected_count) in expected_exposed_labels.into_iter().enumerate() {
            let (name, qtype, final_query) =
                minimized_question(&original, RecordType::MX, step, true).unwrap();
            assert_eq!(name.labels().len(), expected_count, "step {step}");
            assert_eq!(
                qtype,
                if step == 10 {
                    RecordType::MX
                } else {
                    RecordType::A
                }
            );
            assert_eq!(final_query, step == 10);
        }

        let known_zone = DnsName::from_str("l16.l17.").unwrap();
        let expected_from_cached_cut = [3, 4, 5, 6, 8, 10, 12, 14, 16, 18];
        for (step, expected_count) in expected_from_cached_cut.into_iter().enumerate() {
            let (name, _, _) =
                minimized_question_from_zone(&original, RecordType::MX, step, &known_zone, true)
                    .unwrap();
            assert_eq!(name.labels().len(), expected_count, "cached step {step}");
        }
    }

    #[test]
    fn delegation_cache_selects_the_closest_cut_and_parent_side_queries_skip_exact_cut() {
        let cache = DelegationCache::default();
        let root = DnsName::root();
        let com = DnsName::from_str("com.").unwrap();
        let example = DnsName::from_str("example.com.").unwrap();
        let sub = DnsName::from_str("sub.example.com.").unwrap();
        let root_server = "127.0.0.1:53001".parse().unwrap();
        let com_server = "127.0.0.1:53002".parse().unwrap();
        let example_server = "127.0.0.1:53003".parse().unwrap();
        let sub_server = "127.0.0.1:53004".parse().unwrap();
        cache.insert(root, vec![root_server], 300);
        cache.insert(com, vec![com_server], 300);
        cache.insert(example.clone(), vec![example_server], 300);
        cache.insert(sub.clone(), vec![sub_server], 300);

        assert_eq!(
            cache.closest(
                &DnsName::from_str("www.sub.example.com.").unwrap(),
                RecordType::MX
            ),
            Some((sub.clone(), vec![sub_server]))
        );
        assert_eq!(
            cache.closest(&sub, RecordType::DS),
            Some((example.clone(), vec![example_server]))
        );
        for qtype in [RecordType::NSEC, RecordType::ANY, RecordType::DNSKEY] {
            assert_eq!(
                cache.closest(&sub, qtype),
                Some((sub.clone(), vec![sub_server])),
                "{qtype:?} belongs to the zone itself"
            );
        }
        assert_eq!(
            cache.closest(
                &DnsName::from_str("www.sub.example.com.").unwrap(),
                RecordType::DS
            ),
            Some((sub, vec![sub_server]))
        );
    }

    #[test]
    fn delegation_cache_ignores_expired_entries_and_does_not_cache_zero_ttl() {
        let cache = DelegationCache::default();
        let zone = DnsName::from_str("example.com.").unwrap();
        let server = "127.0.0.1:53003".parse().unwrap();
        cache.insert(zone.clone(), vec![server], 0);
        assert!(cache.closest(&zone, RecordType::A).is_none());
        cache.entries.write().insert(
            zone.clone(),
            CachedDelegation {
                servers: vec![server],
                expires_at: tokio::time::Instant::now() - Duration::from_secs(1),
            },
        );
        assert!(cache.closest(&zone, RecordType::A).is_none());
    }

    /// RFC 1034 §5.3.3 step 3: servers are ranked by measured round-trip
    /// time, a server that failed goes last, and unmeasured servers are
    /// tried in random order rather than by address.
    #[test]
    fn server_ranking_prefers_measured_fast_servers_and_moves_failed_servers_last() {
        let cache = DelegationCache::default();
        let servers: Vec<SocketAddr> = (1..=8)
            .map(|octet| SocketAddr::new(Ipv4Addr::new(192, 0, 2, octet).into(), 53))
            .collect();
        let fast = servers[5];
        let failed = servers[0];
        cache.record_server_success(fast, Duration::from_millis(5));
        cache.record_server_failure(failed);

        let mut first_unmeasured = std::collections::HashSet::new();
        for _ in 0..64 {
            let mut ranked = servers.clone();
            cache.rank_servers(&mut ranked);
            assert_eq!(ranked[0], fast, "the measured fast server is tried first");
            assert_eq!(ranked[7], failed, "the failed server is tried last");
            first_unmeasured.insert(ranked[1]);
        }
        assert!(
            first_unmeasured.len() > 1,
            "unmeasured servers must not always be tried in the same order"
        );

        // A server that keeps failing is penalised further, up to the cap.
        for _ in 0..16 {
            cache.record_server_failure(failed);
        }
        assert_eq!(
            cache.server_health.read().get(&failed).unwrap().srtt_ms,
            MAX_SERVER_PENALTY_MS
        );
    }

    #[test]
    fn delegation_cache_has_a_hard_entry_cap() {
        let cache = DelegationCache::default();
        let server = "127.0.0.1:53003".parse().unwrap();
        for index in 0..=MAX_CACHED_DELEGATIONS {
            let zone = DnsName::from_str(&format!("n{index}.example.")).unwrap();
            cache.insert(zone, vec![server], 300);
        }
        assert_eq!(cache.entries.read().len(), MAX_CACHED_DELEGATIONS);
    }

    /// REC-003 / A-19: delegation cache entries must respect the configured
    /// `max_ttl` ceiling and never outlive it.
    #[test]
    fn delegation_cache_caps_ttl_at_configured_max_ttl() {
        let zone = DnsName::from_str("capped.example.").unwrap();
        let server = "127.0.0.1:53004".parse().unwrap();

        let zero_cap = DelegationCache::with_max_ttl(0);
        zero_cap.insert(zone.clone(), vec![server], 86_400);
        assert!(
            !zero_cap.contains_zone(&zone),
            "max_ttl=0 must not retain delegation entries"
        );

        let cap_secs = 60u32;
        let capped = DelegationCache::with_max_ttl(cap_secs);
        let before = tokio::time::Instant::now();
        capped.insert(zone.clone(), vec![server], 86_400);
        let entry = capped
            .entries
            .read()
            .get(&zone)
            .cloned()
            .expect("delegation entry inserted");
        let remaining = entry.expires_at.saturating_duration_since(before);
        assert!(
            remaining <= Duration::from_secs(u64::from(cap_secs) + 1),
            "delegation TTL {remaining:?} exceeded max_ttl={cap_secs}s"
        );
        capped.clear();
        assert!(!capped.contains_zone(&zone));
    }

    #[tokio::test]
    async fn cached_delegation_starts_at_closest_zone_and_preserves_original_qtype() {
        let root_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let unused_root = root_socket.local_addr().unwrap();
        let tld_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tld_server = tld_socket.local_addr().unwrap();
        let example_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let example_server = example_socket.local_addr().unwrap();

        let example_task = tokio::spawn(async move {
            for expected in [RecordType::A, RecordType::MX] {
                let mut packet = [0u8; 2048];
                let (len, peer) = example_socket.recv_from(&mut packet).await.unwrap();
                let mut response = Message::decode(&packet[..len]).unwrap();
                assert_eq!(response.questions[0].name.to_dotted(), "www.example.com.");
                assert_eq!(response.questions[0].qtype, expected);
                response.header.qr = true;
                response.header.aa = true;
                example_socket
                    .send_to(&response.encode(), peer)
                    .await
                    .unwrap();
            }
        });

        let cache = DelegationCache::default();
        cache.insert(DnsName::from_str("com.").unwrap(), vec![tld_server], 300);
        cache.insert(
            DnsName::from_str("example.com.").unwrap(),
            vec![example_server],
            300,
        );
        let query_name = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &query_name,
            RecordType::MX,
            &[unused_root],
            IterationConfig {
                max_depth: 5,
                timeout: Duration::from_secs(1),
                validating: false,
                qname_minimization: true,
                delegation_cache: Some(cache),
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();
        assert!(response.header.aa);
        example_task.await.unwrap();
        assert!(
            matches!(
                tld_socket.try_recv_from(&mut [0u8; 2048]),
                Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
            ),
            "the less-specific cut must not be queried"
        );
        assert!(
            matches!(
                root_socket.try_recv_from(&mut [0u8; 2048]),
                Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
            ),
            "the root hints must not be queried when a cached cut is usable"
        );
    }

    #[tokio::test]
    async fn cached_ds_at_cut_is_queried_at_parent_authority() {
        let parent_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let parent_server = parent_socket.local_addr().unwrap();
        let child_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let child_server = child_socket.local_addr().unwrap();
        let parent_task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = parent_socket.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..len]).unwrap();
            assert_eq!(response.questions[0].name.to_dotted(), "example.com.");
            assert_eq!(response.questions[0].qtype, RecordType::DS);
            response.header.qr = true;
            response.header.aa = true;
            parent_socket
                .send_to(&response.encode(), peer)
                .await
                .unwrap();
        });
        let cache = DelegationCache::default();
        cache.insert(DnsName::from_str("com.").unwrap(), vec![parent_server], 300);
        cache.insert(
            DnsName::from_str("example.com.").unwrap(),
            vec![child_server],
            300,
        );
        let query_name = DnsName::from_str("example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &query_name,
            RecordType::DS,
            &[child_server],
            IterationConfig {
                max_depth: 5,
                timeout: Duration::from_secs(1),
                validating: false,
                qname_minimization: true,
                delegation_cache: Some(cache),
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();
        assert!(response.header.aa);
        parent_task.await.unwrap();
        assert!(
            matches!(
                child_socket.try_recv_from(&mut [0u8; 2048]),
                Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
            ),
            "DS at a delegation is parent-side data"
        );
    }

    #[tokio::test]
    async fn dnssec_validated_intermediate_answers_enter_the_reusable_cache() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut seen = Vec::new();
            for index in 0..3 {
                let mut packet = [0u8; 2048];
                let (len, peer) = upstream_socket.recv_from(&mut packet).await.unwrap();
                let mut response = Message::decode(&packet[..len]).unwrap();
                let question = response.questions[0].clone();
                seen.push((question.name.to_dotted(), question.qtype));
                response.header.qr = true;
                response.header.aa = true;
                response.answers.push(ResourceRecord {
                    name: question.name,
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 30,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, index + 1)),
                });
                upstream_socket
                    .send_to(&response.encode(), peer)
                    .await
                    .unwrap();
            }
            seen
        });

        let cache = CacheStore::new(32, 60, 86400, 300);
        let validated_status: IntermediateResponseValidator =
            Arc::new(|_, _, _| Box::pin(async { ValidationStatus::Secure }));
        let original = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &original,
            RecordType::A,
            &[server],
            IterationConfig {
                max_depth: 5,
                timeout: Duration::from_secs(1),
                validating: true,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: Some(cache.clone()),
                intermediate_response_validator: Some(validated_status),
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert!(response.header.aa);
        assert_eq!(
            upstream.await.unwrap(),
            vec![
                ("com.".into(), RecordType::A),
                ("example.com.".into(), RecordType::A),
                ("www.example.com.".into(), RecordType::A),
            ]
        );
        for name in ["com.", "example.com."] {
            let entry = cache
                .lookup_internal(&CacheKey::new(
                    DnsName::from_str(name).unwrap(),
                    RecordType::A,
                    RecordClass::IN,
                ))
                .unwrap();
            assert_eq!(entry.validation_status, Some(ValidationStatus::Secure));
            assert_eq!(entry.original_ttl, 30);
        }
        assert_eq!(cache.stats().hits, 0);
        assert_eq!(cache.stats().misses, 0);
    }

    #[test]
    fn bogus_or_indeterminate_intermediate_responses_are_never_cached() {
        let name = DnsName::from_str("com.").unwrap();
        for status in [ValidationStatus::Bogus, ValidationStatus::Indeterminate] {
            let cache = CacheStore::new(32, 60, 86400, 300);
            let response = soa_nxdomain(
                Message {
                    header: crate::protocol::header::Header {
                        id: 1,
                        qr: true,
                        opcode: crate::protocol::opcode::Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: true,
                        ra: false,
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
                },
                true,
            );
            cache_intermediate_response(&cache, &name, RecordType::A, &response, Some(status));
            assert!(
                cache
                    .lookup_internal(&CacheKey::new(name.clone(), RecordType::A, RecordClass::IN,))
                    .is_none(),
                "{status:?} intermediate data must not enter the cache"
            );
        }
    }

    #[tokio::test]
    async fn qname_minimization_reuses_cached_intermediate_answer_without_upstream_query() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let mut packet = [0u8; 2048];
                let (len, peer) = upstream_socket.recv_from(&mut packet).await.unwrap();
                let mut query = Message::decode(&packet[..len]).unwrap();
                seen.push((
                    query.questions[0].name.to_dotted(),
                    query.questions[0].qtype,
                ));
                query.header.qr = true;
                query.header.aa = true;
                upstream_socket
                    .send_to(&query.encode(), peer)
                    .await
                    .unwrap();
            }
            seen
        });

        let cache = CacheStore::new(32, 60, 86400, 300);
        let cached_name = DnsName::from_str("com.").unwrap();
        let entry = CacheEntry::new(
            vec![ResourceRecord {
                name: cached_name.clone(),
                rtype: RecordType::MX,
                rclass: RecordClass::IN,
                ttl: 30,
                rdata: RData::MX {
                    preference: 10,
                    exchange: DnsName::from_str("mail.com.").unwrap(),
                },
            }],
            vec![],
            vec![],
            30,
            false,
            Rcode::NoError,
        );
        cache.insert_preserving_ttl(
            CacheKey::new(cached_name, RecordType::MX, RecordClass::IN),
            entry,
        );

        let original = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[server],
            IterationConfig {
                max_depth: 5,
                timeout: Duration::from_secs(1),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: Some(cache),
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert_eq!(response.questions[0].name, original);
        assert_eq!(response.questions[0].qtype, RecordType::MX);
        assert_eq!(
            upstream.await.unwrap(),
            vec![
                ("example.com.".into(), RecordType::A),
                ("www.example.com.".into(), RecordType::A),
                ("www.example.com.".into(), RecordType::MX),
            ],
            "cached com MX answer must suppress the minimized com A query"
        );
    }

    #[tokio::test]
    async fn qname_minimization_uses_cached_authoritative_nxdomain_cut() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let cache = CacheStore::new(32, 60, 86400, 300);
        let cached_name = DnsName::from_str("com.").unwrap();
        let entry = CacheEntry::new(
            vec![],
            vec![ResourceRecord {
                name: DnsName::root(),
                rtype: RecordType::SOA,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::SOA(SoaData {
                    mname: DnsName::from_str("a.root-servers.net.").unwrap(),
                    rname: DnsName::from_str("hostmaster.root.").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 60,
                }),
            }],
            vec![],
            60,
            true,
            Rcode::NxDomain,
        );
        // REC-A-12: an NXDOMAIN is cached under the name-wide RFC 2308 key,
        // which the resolver and the iterator both write.
        cache.insert_preserving_ttl(CacheKey::nxdomain(cached_name, RecordClass::IN), entry);

        let original = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[server],
            IterationConfig {
                max_depth: 5,
                timeout: Duration::from_secs(1),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: Some(cache),
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert_eq!(response.questions[0].name, original);
        assert_eq!(response.questions[0].qtype, RecordType::MX);
        assert!(response.header.ra);
        assert_eq!(response.authority.len(), 1);
        assert!(matches!(
            upstream_socket.try_recv_from(&mut [0u8; 2048]),
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    #[tokio::test]
    async fn qname_minimization_restores_original_name_for_intermediate_dname() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut seen = Vec::new();
            for index in 0..2 {
                let mut packet = [0u8; 2048];
                let (len, peer) = upstream_socket.recv_from(&mut packet).await.unwrap();
                let mut response = Message::decode(&packet[..len]).unwrap();
                seen.push((
                    response.questions[0].name.to_dotted(),
                    response.questions[0].qtype,
                ));
                response.header.qr = true;
                response.header.aa = index == 1;
                if index == 1 {
                    let owner = DnsName::from_str("example.com.").unwrap();
                    let target = DnsName::from_str("example.net.").unwrap();
                    let mut wire_target = Vec::new();
                    target.encode(&mut wire_target);
                    response.answers.push(ResourceRecord {
                        name: owner,
                        rtype: RecordType::DNAME,
                        rclass: RecordClass::IN,
                        ttl: 300,
                        rdata: RData::Raw {
                            type_code: 39,
                            data: wire_target,
                        },
                    });
                }
                upstream_socket
                    .send_to(&response.encode(), peer)
                    .await
                    .unwrap();
            }
            seen
        });

        let original = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[server],
            IterationConfig {
                max_depth: 5,
                timeout: Duration::from_secs(1),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert_eq!(
            upstream.await.unwrap(),
            vec![
                ("com.".into(), RecordType::A),
                ("example.com.".into(), RecordType::A),
            ]
        );
        assert_eq!(response.questions[0].name, original);
        assert_eq!(response.questions[0].qtype, RecordType::MX);
        assert!(response.answers.iter().any(|record| {
            record.name == original
                && record.rtype == RecordType::CNAME
                && record.rdata == RData::CNAME(DnsName::from_str("www.example.net.").unwrap())
        }));
        assert!(response.answers.iter().any(|record| {
            record.rtype == RecordType::DNAME
                && record.name == DnsName::from_str("example.com.").unwrap()
        }));
        assert_eq!(
            follow_cnames(&response, &original, RecordType::MX),
            Some(DnsName::from_str("www.example.net.").unwrap()),
            "the recursive resolver must restart resolution at the DNAME target"
        );
        // Without the DNAME the CNAME is a stored one: the answer to a
        // query for it, and an alias for every other type.
        let mut alias = response;
        alias
            .answers
            .retain(|record| record.rtype == RecordType::CNAME);
        assert!(follow_cnames(&alias, &original, RecordType::MX).is_some());
        assert_eq!(follow_cnames(&alias, &original, RecordType::CNAME), None);
        assert_eq!(follow_cnames(&alias, &original, RecordType::ANY), None);
    }

    #[tokio::test]
    async fn outbound_attempt_budget_is_shared_across_nested_iterations() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream_socket = Arc::new(upstream_socket);
        let server_socket = Arc::clone(&upstream_socket);
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = server_socket.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..len]).unwrap();
            response.header.qr = true;
            response.header.aa = true;
            server_socket
                .send_to(&response.encode(), peer)
                .await
                .unwrap();
        });

        let name = DnsName::from_str("budget.example.").unwrap();
        let budget = Arc::new(AtomicUsize::new(MAX_OUTBOUND_QUERY_ATTEMPTS - 1));
        with_shared_outbound_query_budget(budget, async {
            let first = iterate_with_tcp_pool(
                &name,
                RecordType::A,
                &[server],
                IterationConfig {
                    max_depth: 2,
                    timeout: Duration::from_secs(1),
                    validating: false,
                    qname_minimization: false,
                    delegation_cache: None,
                    answer_cache: None,
                    intermediate_response_validator: None,
                },
                &TcpUpstreamPool::new(),
            )
            .await;
            assert!(first.is_ok(), "the last available attempt must be usable");

            let second = iterate_with_tcp_pool(
                &name,
                RecordType::A,
                &[server],
                IterationConfig {
                    max_depth: 2,
                    timeout: Duration::from_secs(1),
                    validating: false,
                    qname_minimization: false,
                    delegation_cache: None,
                    answer_cache: None,
                    intermediate_response_validator: None,
                },
                &TcpUpstreamPool::new(),
            )
            .await;
            assert!(second.is_err());
            assert!(
                second
                    .unwrap_err()
                    .to_string()
                    .contains("Maximum outbound DNS query attempts")
            );
        })
        .await;

        upstream.await.unwrap();
        assert!(matches!(
            upstream_socket.try_recv_from(&mut [0u8; 2048]),
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn minimized_dname_name_overflow_returns_yxdomain_for_original_question() {
        let long_label = "a".repeat(63);
        let prefix = vec![long_label.clone(), long_label.clone(), long_label.clone()];
        let mut original_labels = prefix.clone();
        original_labels.push("com".into());
        let original = DnsName::from_labels(&original_labels).unwrap();
        let target =
            DnsName::from_labels(&[long_label.clone(), long_label.clone(), long_label]).unwrap();
        let mut wire_target = Vec::new();
        target.encode(&mut wire_target);
        let owner = DnsName::from_str("com.").unwrap();
        let response = Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: true,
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
            answers: vec![ResourceRecord {
                name: owner.clone(),
                rtype: RecordType::DNAME,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::Raw {
                    type_code: 39,
                    data: wire_target,
                },
            }],
            authority: vec![],
            additional: vec![],
            edns: None,
        };

        let result = restore_minimized_dname_response(&response, &original, RecordType::MX, &owner);
        let MinimizedDnameResult::YxDomain(yxdomain) = result else {
            panic!("an overlong DNAME substitution must return YXDOMAIN");
        };
        assert_eq!(yxdomain.header.rcode, Rcode::YxDomain);
        assert_eq!(yxdomain.questions[0].name, original);
        assert_eq!(yxdomain.questions[0].qtype, RecordType::MX);
    }

    #[tokio::test]
    async fn qname_minimization_does_not_reuse_unvalidated_cache_when_dnssec_is_requested() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = upstream_socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            let seen = query.questions[0].clone();
            let mut response = soa_nxdomain(query, true);
            response.header.ad = false;
            upstream_socket
                .send_to(&response.encode(), peer)
                .await
                .unwrap();
            seen
        });

        let cache = CacheStore::new(32, 60, 86400, 300);
        let cached_name = DnsName::from_str("com.").unwrap();
        let mut entry = CacheEntry::new(
            vec![],
            vec![ResourceRecord {
                name: DnsName::root(),
                rtype: RecordType::SOA,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::SOA(SoaData {
                    mname: DnsName::from_str("a.root-servers.net.").unwrap(),
                    rname: DnsName::from_str("hostmaster.root.").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 60,
                }),
            }],
            vec![],
            60,
            true,
            Rcode::NxDomain,
        );
        entry.validation_status = None;
        cache.insert_preserving_ttl(
            CacheKey::new(cached_name, RecordType::MX, RecordClass::IN),
            entry,
        );

        let original = DnsName::from_str("www.example.com.").unwrap();
        let _ = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[server],
            IterationConfig {
                max_depth: 5,
                timeout: Duration::from_secs(1),
                validating: true,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: Some(cache),
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        let seen = upstream.await.unwrap();
        assert_eq!(seen.name, DnsName::from_str("com.").unwrap());
        assert_eq!(seen.qtype, RecordType::A);
    }

    #[tokio::test]
    async fn iterative_resolution_sends_minimized_wire_questions_before_original_type() {
        use tokio::net::UdpSocket;

        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut questions = Vec::new();
            for index in 0..4 {
                let mut packet = [0u8; 2048];
                let (len, peer) = upstream_socket.recv_from(&mut packet).await.unwrap();
                let mut message = Message::decode(&packet[..len]).unwrap();
                let question = message.questions[0].clone();
                questions.push((question.name.to_dotted(), question.qtype));
                message.header.qr = true;
                message.header.aa = index == 3;
                upstream_socket
                    .send_to(&message.encode(), peer)
                    .await
                    .unwrap();
            }
            questions
        });

        let name = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_dnssec_and_qname_minimization(
            &name,
            RecordType::MX,
            &[server],
            10,
            Duration::from_secs(1),
            false,
            true,
        )
        .await
        .unwrap();
        assert!(response.header.aa);
        assert_eq!(
            upstream.await.unwrap(),
            vec![
                ("com.".into(), RecordType::A),
                ("example.com.".into(), RecordType::A),
                ("www.example.com.".into(), RecordType::A),
                ("www.example.com.".into(), RecordType::MX),
            ]
        );
    }

    #[tokio::test]
    async fn authoritative_soa_nxdomain_cuts_minimized_name_and_restores_client_question() {
        use tokio::net::UdpSocket;

        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = upstream_socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            assert_eq!(query.questions[0].name.to_dotted(), "invalid-example.");
            assert_eq!(query.questions[0].qtype, RecordType::A);
            upstream_socket
                .send_to(&soa_nxdomain(query, true).encode(), peer)
                .await
                .unwrap();

            tokio::time::timeout(Duration::from_millis(30), async {
                let mut unexpected = [0u8; 2048];
                upstream_socket.recv_from(&mut unexpected).await
            })
            .await
            .is_err()
        });

        let name = DnsName::from_str("www.invalid-example.").unwrap();
        let response = iterate_with_dnssec_and_qname_minimization(
            &name,
            RecordType::MX,
            &[server],
            10,
            Duration::from_secs(1),
            false,
            true,
        )
        .await
        .unwrap();

        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert!(response.header.aa);
        assert_eq!(response.questions[0].name, name);
        assert_eq!(response.questions[0].qtype, RecordType::MX);
        assert!(
            upstream.await.unwrap(),
            "NXDOMAIN cut must stop extra queries"
        );
    }

    #[tokio::test]
    async fn non_authoritative_minimized_nxdomain_does_not_cut_original_query() {
        use tokio::net::UdpSocket;

        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream_socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut questions = Vec::new();
            for index in 0..3 {
                let mut packet = [0u8; 2048];
                let (len, peer) = upstream_socket.recv_from(&mut packet).await.unwrap();
                let mut query = Message::decode(&packet[..len]).unwrap();
                questions.push((
                    query.questions[0].name.to_dotted(),
                    query.questions[0].qtype,
                ));
                if index == 0 {
                    upstream_socket
                        .send_to(&soa_nxdomain(query, false).encode(), peer)
                        .await
                        .unwrap();
                } else {
                    query.header.qr = true;
                    query.header.aa = true;
                    upstream_socket
                        .send_to(&query.encode(), peer)
                        .await
                        .unwrap();
                }
            }
            questions
        });

        let name = DnsName::from_str("www.invalid-example.").unwrap();
        let response = iterate_with_dnssec_and_qname_minimization(
            &name,
            RecordType::MX,
            &[server],
            10,
            Duration::from_secs(1),
            false,
            true,
        )
        .await
        .unwrap();

        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            upstream.await.unwrap(),
            vec![
                ("invalid-example.".to_string(), RecordType::A),
                ("www.invalid-example.".to_string(), RecordType::A),
                ("www.invalid-example.".to_string(), RecordType::MX),
            ]
        );
    }

    #[tokio::test]
    async fn iterative_query_sets_do_when_dnssec_is_enabled() {
        use tokio::net::UdpSocket;

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..len]).unwrap();
            assert!(response.edns.as_ref().unwrap().dnssec_ok);
            response.header.qr = true;
            udp.send_to(&response.encode(), peer).await.unwrap();
        });

        let name = DnsName::from_str("example.test").unwrap();
        let tcp_pool = TcpUpstreamPool::new();
        query_server_with_dnssec(
            &name,
            RecordType::A,
            server,
            Duration::from_secs(1),
            true,
            &tcp_pool,
        )
        .await
        .unwrap();
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn truncated_udp_answer_retries_over_tcp() {
        use crate::protocol::record::RecordClass;

        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let names = [
            DnsName::from_str("example.test").unwrap(),
            DnsName::from_str("second.example.test").unwrap(),
        ];
        let upstream_names = names.clone();

        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut truncated = Message::decode(&packet[..len]).unwrap();
            truncated.header.qr = true;
            truncated.header.tc = true;
            udp.send_to(&truncated.encode(), peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            for (index, upstream_name) in upstream_names.into_iter().enumerate() {
                if index > 0 {
                    let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                    let mut truncated = Message::decode(&packet[..len]).unwrap();
                    truncated.header.qr = true;
                    truncated.header.tc = true;
                    udp.send_to(&truncated.encode(), peer).await.unwrap();
                }

                let size = stream.read_u16().await.unwrap() as usize;
                let mut query = vec![0; size];
                stream.read_exact(&mut query).await.unwrap();
                let mut response = Message::decode(&query).unwrap();
                response.header.qr = true;
                response.header.aa = true;
                if index == 0 {
                    response.answers.push(ResourceRecord {
                        name: upstream_name,
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 42)),
                    });
                }
                let wire = response.encode();
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(&wire).await.unwrap();
            }
            1
        });

        let tcp_pool = TcpUpstreamPool::new();
        let response = query_server_with_dnssec(
            &names[0],
            RecordType::A,
            server,
            Duration::from_secs(2),
            false,
            &tcp_pool,
        )
        .await
        .unwrap();
        assert!(!response.header.tc);
        assert_eq!(response.answers.len(), 1);
        assert!(
            matches!(response.answers[0].rdata, RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 42))
        );

        let second_response = query_server_with_dnssec(
            &names[1],
            RecordType::A,
            server,
            Duration::from_secs(2),
            false,
            &tcp_pool,
        )
        .await
        .unwrap();
        assert!(second_response.header.aa);
        assert!(second_response.answers.is_empty());
        assert_eq!(
            upstream.await.unwrap(),
            1,
            "only one TCP connection accepted"
        );
    }

    #[tokio::test]
    async fn udp_response_with_wrong_id_is_rejected() {
        use tokio::net::UdpSocket;

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..len]).unwrap();
            response.header.qr = true;
            response.header.id = response.header.id.wrapping_add(1);
            udp.send_to(&response.encode(), peer).await.unwrap();
        });

        let name = DnsName::from_str("example.test").unwrap();
        // The mismatched datagram is discarded; with no matching response the
        // query ends at its timeout instead of on the first stray packet.
        let error = query_server(&name, RecordType::A, server, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(
            error
                .downcast_ref::<tokio::time::error::Elapsed>()
                .is_some(),
            "{error}"
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn truncated_udp_retries_and_decodes_maximum_size_tcp_dns_message() {
        use crate::protocol::record::RecordClass;

        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let name = DnsName::from_str("maximum-message.example.test.").unwrap();

        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut truncated = Message::decode(&packet[..len]).unwrap();
            truncated.header.qr = true;
            truncated.header.tc = true;
            udp.send_to(&truncated.encode(), peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let query_len = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; query_len];
            stream.read_exact(&mut query).await.unwrap();
            let mut response = Message::decode(&query).unwrap();
            response.header.qr = true;
            response.header.aa = true;
            response.answers.push(ResourceRecord {
                name: response.questions[0].name.clone(),
                rtype: RecordType::from(65000),
                rclass: RecordClass::IN,
                ttl: 0,
                rdata: RData::Raw {
                    type_code: 65000,
                    data: Vec::new(),
                },
            });
            let base_len = response.encode().len();
            let rdata_len = u16::MAX as usize - base_len;
            response.answers[0].rdata = RData::Raw {
                type_code: 65000,
                data: vec![0xa5; rdata_len],
            };
            let wire = response.encode();
            assert_eq!(wire.len(), u16::MAX as usize);
            stream.write_u16(u16::MAX).await.unwrap();
            stream.write_all(&wire).await.unwrap();
            rdata_len
        });

        let response = query_server_with_dnssec(
            &name,
            RecordType::from(65000),
            server,
            Duration::from_secs(2),
            false,
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert!(!response.header.tc);
        assert!(response.header.aa);
        assert_eq!(response.questions[0].name, name);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].name, name);
        let expected_rdata_len = upstream.await.unwrap();
        assert!(matches!(
            &response.answers[0].rdata,
            RData::Raw { type_code: 65000, data } if data.len() == expected_rdata_len
        ));
    }

    #[tokio::test]
    async fn concurrent_tc_fallback_correlates_maximum_and_small_tcp_answers() {
        use crate::protocol::record::RecordClass;

        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let large_name = DnsName::from_str("maximum-message.example.test.").unwrap();
        let small_name = DnsName::from_str("small-sibling.example.test.").unwrap();
        let upstream_large_name = large_name.clone();
        let upstream_small_name = small_name.clone();

        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..2 {
                let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                let mut truncated = Message::decode(&packet[..len]).unwrap();
                truncated.header.qr = true;
                truncated.header.tc = true;
                udp.send_to(&truncated.encode(), peer).await.unwrap();
            }

            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut queries = Vec::with_capacity(2);
            for _ in 0..2 {
                let query_len = stream.read_u16().await.unwrap() as usize;
                let mut query = vec![0; query_len];
                stream.read_exact(&mut query).await.unwrap();
                queries.push(Message::decode(&query).unwrap());
            }
            let (large_query, small_query) = if queries[0].questions[0].name == upstream_large_name
            {
                (queries.remove(0), queries.remove(0))
            } else {
                (queries.remove(1), queries.remove(0))
            };

            let mut large_response = large_query;
            large_response.header.qr = true;
            large_response.header.aa = true;
            large_response.answers.push(ResourceRecord {
                name: upstream_large_name,
                rtype: RecordType::from(65000),
                rclass: RecordClass::IN,
                ttl: 0,
                rdata: RData::Raw {
                    type_code: 65000,
                    data: Vec::new(),
                },
            });
            let base_len = large_response.encode().len();
            let large_rdata_len = u16::MAX as usize - base_len;
            large_response.answers[0].rdata = RData::Raw {
                type_code: 65000,
                data: vec![0xa5; large_rdata_len],
            };
            let large_wire = large_response.encode();
            assert_eq!(large_wire.len(), u16::MAX as usize);

            let mut small_response = small_query;
            small_response.header.qr = true;
            small_response.header.aa = true;
            small_response.answers.push(ResourceRecord {
                name: upstream_small_name,
                rtype: RecordType::from(65000),
                rclass: RecordClass::IN,
                ttl: 0,
                rdata: RData::Raw {
                    type_code: 65000,
                    data: vec![0x5a],
                },
            });
            let small_wire = small_response.encode();

            // Complete the small sibling first to verify ID/question correlation
            // while the maximum-sized frame is still pending on the same pool.
            stream.write_u16(small_wire.len() as u16).await.unwrap();
            stream.write_all(&small_wire).await.unwrap();
            stream.write_u16(u16::MAX).await.unwrap();
            stream.write_all(&large_wire).await.unwrap();
            large_rdata_len
        });

        let tcp_pool = TcpUpstreamPool::new();
        let large_pool = tcp_pool.clone();
        let large_task_name = large_name.clone();
        let large_task = tokio::spawn(async move {
            query_server_with_dnssec(
                &large_task_name,
                RecordType::from(65000),
                server,
                Duration::from_secs(3),
                false,
                &large_pool,
            )
            .await
        });
        let small_pool = tcp_pool;
        let small_task_name = small_name.clone();
        let small_task = tokio::spawn(async move {
            query_server_with_dnssec(
                &small_task_name,
                RecordType::from(65000),
                server,
                Duration::from_secs(3),
                false,
                &small_pool,
            )
            .await
        });

        let (large_result, small_result) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(large_task, small_task)
        })
        .await
        .expect("both concurrent TC fallback queries should finish");
        let large = large_result.unwrap().unwrap();
        let small = small_result.unwrap().unwrap();
        let expected_large_rdata_len = upstream.await.unwrap();

        assert!(!large.header.tc);
        assert_eq!(large.questions[0].name, large_name);
        assert_eq!(large.answers[0].name, large_name);
        assert!(matches!(
            &large.answers[0].rdata,
            RData::Raw { type_code: 65000, data } if data.len() == expected_large_rdata_len
        ));
        assert!(!small.header.tc);
        assert_eq!(small.questions[0].name, small_name);
        assert_eq!(small.answers[0].name, small_name);
        assert!(matches!(
            &small.answers[0].rdata,
            RData::Raw { type_code: 65000, data } if data == &[0x5a]
        ));
    }

    #[tokio::test]
    async fn unanswered_udp_query_times_out() {
        use tokio::net::UdpSocket;

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            udp.recv_from(&mut packet).await.unwrap();
        });

        let name = DnsName::from_str("example.test").unwrap();
        let error = query_server(&name, RecordType::A, server, Duration::from_millis(20))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("deadline has elapsed"));
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn truncated_tcp_response_is_rejected() {
        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..len]).unwrap();
            response.header.qr = true;
            response.header.tc = true;
            udp.send_to(&response.encode(), peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let size = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; size];
            stream.read_exact(&mut query).await.unwrap();
            let mut response = Message::decode(&query).unwrap();
            response.header.qr = true;
            response.header.tc = true;
            let wire = response.encode();
            stream.write_u16(wire.len() as u16).await.unwrap();
            stream.write_all(&wire).await.unwrap();

            // A TC response on TCP is terminal for this exchange. It must not
            // trigger another TCP retry or fall back to another UDP query.
            let next_tcp_frame =
                tokio::time::timeout(Duration::from_millis(30), stream.read_u16()).await;
            assert!(
                !matches!(next_tcp_frame, Ok(Ok(_))),
                "a TCP TC response must not trigger another TCP query"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(30), udp.recv_from(&mut packet))
                    .await
                    .is_err(),
                "a TCP TC response must not restart the UDP exchange"
            );
        });

        let name = DnsName::from_str("example.test").unwrap();
        let error = query_server(&name, RecordType::A, server, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("upstream TCP DNS response is also truncated")
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn persistent_tcp_tc_is_bounded_and_iteration_uses_next_authority() {
        use tokio::net::UdpSocket;

        // The first authority returns TC over UDP and continues returning TC
        // over one persistent TCP connection. The iterator must treat that as
        // a failed server attempt, query the next authority, and avoid either
        // retrying the truncated TCP response or opening another TCP session.
        let (bad_tcp, bad_udp, bad_server) = bind_tcp_and_udp().await;
        let bad_upstream = tokio::spawn(async move {
            let query_count = 2;
            let mut packet = [0u8; 4096];
            let mut udp_queries = 0;
            for _ in 0..query_count {
                let (len, peer) = bad_udp.recv_from(&mut packet).await.unwrap();
                let mut response = Message::decode(&packet[..len]).unwrap();
                response.header.qr = true;
                response.header.tc = true;
                bad_udp.send_to(&response.encode(), peer).await.unwrap();
                udp_queries += 1;
            }

            let (mut stream, _) = bad_tcp.accept().await.unwrap();
            let mut tcp_responses = Vec::new();
            for _ in 0..query_count {
                let size = stream.read_u16().await.unwrap() as usize;
                let mut query = vec![0; size];
                stream.read_exact(&mut query).await.unwrap();
                let mut response = Message::decode(&query).unwrap();
                response.header.qr = true;
                response.header.tc = true;
                tcp_responses.push(response.encode());
            }
            for wire in tcp_responses.into_iter().rev() {
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(&wire).await.unwrap();
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), stream.read_u16())
                    .await
                    .is_err(),
                "persistent TCP TC must not trigger an extra query on the connection"
            );
            (udp_queries, query_count)
        });

        let good_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good_server = good_udp.local_addr().unwrap();
        let good_upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            let mut names = Vec::new();
            for _ in 0..2 {
                let (len, peer) = good_udp.recv_from(&mut packet).await.unwrap();
                let mut response = Message::decode(&packet[..len]).unwrap();
                let name = response.questions[0].name.clone();
                names.push(name.clone());
                response.header.qr = true;
                response.header.aa = true;
                response.answers.push(ResourceRecord {
                    name,
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, 42)),
                });
                good_udp.send_to(&response.encode(), peer).await.unwrap();
            }
            names
        });

        let pool = TcpUpstreamPool::new();
        let tasks: Vec<_> = ["alpha.test.", "beta.test."]
            .into_iter()
            .map(|name| {
                let pool = pool.clone();
                tokio::spawn(async move {
                    let question = DnsName::from_str(name).unwrap();
                    let response = iterate_with_tcp_pool(
                        &question,
                        RecordType::A,
                        &[bad_server, good_server],
                        IterationConfig {
                            max_depth: 2,
                            timeout: Duration::from_secs(1),
                            validating: false,
                            qname_minimization: false,
                            delegation_cache: None,
                            answer_cache: None,
                            intermediate_response_validator: None,
                        },
                        &pool,
                    )
                    .await
                    .unwrap();
                    (question, response)
                })
            })
            .collect();
        for task in tasks {
            let (question, response) = task.await.unwrap();
            assert!(response.header.aa);
            assert!(!response.header.tc);
            assert_eq!(response.answers.len(), 1);
            assert_eq!(response.answers[0].name, question);
            assert!(matches!(
                response.answers[0].rdata,
                RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 42)
            ));
        }

        assert_eq!(bad_upstream.await.unwrap(), (2, 2));
        let mut answered_names: Vec<_> = good_upstream
            .await
            .unwrap()
            .into_iter()
            .map(|name| name.to_dotted())
            .collect();
        answered_names.sort();
        assert_eq!(
            answered_names,
            vec!["alpha.test.".to_string(), "beta.test.".to_string()]
        );
    }

    #[test]
    fn test_root_hints() {
        let hints = root_hints();
        assert_eq!(hints.len(), 13);
        assert!(hints.iter().all(|s| s.port() == 53));
        assert!(hints.iter().all(|s| s.is_ipv4()));
    }

    #[test]
    fn test_rand_id_does_not_panic_and_is_distributed() {
        // Calls in the thousands must not panic and must produce more than
        // a handful of distinct values -- guards against a degenerate
        // fallback path returning a constant.
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for _ in 0..1000 {
            seen.insert(rand_id());
        }
        assert!(
            seen.len() > 100,
            "rand_id distribution too narrow: only {} unique values",
            seen.len()
        );
    }

    #[test]
    fn test_build_query() {
        let name = DnsName::from_str("example.com").unwrap();
        let msg = build_query(0x1234, &name, RecordType::A, false);

        assert_eq!(msg.header.id, 0x1234);
        assert!(!msg.header.qr);
        assert!(!msg.header.rd);
        assert_eq!(msg.questions.len(), 1);
        assert_eq!(msg.questions[0].qtype, RecordType::A);
    }

    #[test]
    fn test_build_query_includes_outbound_opt() {
        // Outbound iterative queries advertise EDNS so upstream servers know
        // we can accept responses larger than 512 bytes. DO is opt-in.
        let name = DnsName::from_str("com").unwrap();
        let msg = build_query(1, &name, RecordType::NS, false);
        let opt = msg.edns.as_ref().expect("outbound query must carry OPT");
        assert_eq!(
            opt.udp_payload_size,
            crate::protocol::edns::runtime().udp_payload_size
        );
        assert_eq!(opt.version, 0);
        assert!(!opt.dnssec_ok);

        let dnssec_msg = build_query(2, &name, RecordType::DNSKEY, true);
        assert!(dnssec_msg.edns.as_ref().unwrap().dnssec_ok);

        // Wire-level sanity: re-encode, re-decode, OPT survives.
        let wire = msg.encode();
        let decoded = crate::protocol::message::Message::decode(&wire).unwrap();
        assert!(decoded.edns.is_some());
    }

    #[test]
    fn test_extract_referral_addresses() {
        let ns_name = DnsName::from_str("ns1.example.com").unwrap();
        let response = Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 1,
                ar_count: 1,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("example.com").unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::NS(ns_name.clone()),
            }],
            additional: vec![ResourceRecord {
                name: ns_name,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            }],
            edns: None,
        };

        // Query for www.example.com — NS at example.com is in-bailiwick
        let query_name = DnsName::from_str("www.example.com").unwrap();
        let zone = closest_referral_owner(&response, &query_name, &DnsName::root()).unwrap();
        let addrs = extract_referral_addresses_for_zone(&response, &zone, &DnsName::root());
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 53)
        );

        // Query for www.other.com — NS at example.com is out-of-bailiwick
        let other_name = DnsName::from_str("www.other.com").unwrap();
        assert!(closest_referral_owner(&response, &other_name, &DnsName::root()).is_none());
    }

    #[test]
    fn cached_referral_uses_minimum_ttl_and_rejects_out_of_bailiwick_glue() {
        let response = referral_message("com.", "a.gtld-servers.net.", 3600, 1800);
        let query_name = DnsName::from_str("example.com.").unwrap();
        let zone = closest_referral_owner(&response, &query_name, &DnsName::root()).unwrap();
        let (servers, ttl) =
            extract_cacheable_referral(&response, &zone, &DnsName::root()).unwrap();
        assert_eq!(zone, DnsName::from_str("com.").unwrap());
        assert_eq!(ttl, 1800);
        assert_eq!(servers.len(), 1);
        assert_eq!(
            extract_referral_addresses_for_zone(&response, &zone, &DnsName::root()).len(),
            1,
            "root-supplied sibling glue is in-bailiwick for the root authority"
        );
        let cache = DelegationCache::default();
        cache.store_referral(&response, &zone, &DnsName::root());
        assert_eq!(
            cache.closest(&query_name, RecordType::MX),
            Some((zone, servers))
        );

        let mut oversized = response.clone();
        for index in 1..=80u8 {
            let target = DnsName::from_str(&format!("ns{index}.gtld-servers.net.")).unwrap();
            oversized.authority.push(ResourceRecord {
                name: DnsName::from_str("com.").unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::NS(target.clone()),
            });
            oversized.additional.push(ResourceRecord {
                name: target,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::A(Ipv4Addr::new(198, 51, 100, index)),
            });
        }
        assert_eq!(
            extract_referral_addresses_for_zone(
                &oversized,
                &DnsName::from_str("com.").unwrap(),
                &DnsName::root()
            )
            .len(),
            MAX_REFERRAL_SERVERS_PER_ZONE
        );

        let poisoned = referral_message("child.example.com.", "ns.attacker.net.", 3600, 3600);
        let child = DnsName::from_str("child.example.com.").unwrap();
        let parent = DnsName::from_str("example.com.").unwrap();
        assert!(extract_cacheable_referral(&poisoned, &child, &parent).is_none());
        assert!(extract_referral_addresses_for_zone(&poisoned, &child, &parent).is_empty());
    }

    /// Regression: the root zone delegates `com.` with glue hosted under
    /// `gtld-servers.net.`. That glue is out-of-bailiwick for `com.` but is the
    /// standard and correct way for the root to deliver the delegation. A prior
    /// over-strict filter rejected it and left full recursion from root hints
    /// unable to follow any TLD referral.
    #[test]
    fn test_accepts_sibling_glue_in_delegation() {
        let gtld = DnsName::from_str("a.gtld-servers.net").unwrap();
        let response = Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 1,
                ar_count: 1,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("com").unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 172800,
                rdata: RData::NS(gtld.clone()),
            }],
            additional: vec![ResourceRecord {
                name: gtld,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 172800,
                rdata: RData::A(Ipv4Addr::new(192, 5, 6, 30)),
            }],
            edns: None,
        };

        let query = DnsName::from_str("google.com").unwrap();
        let zone = closest_referral_owner(&response, &query, &DnsName::root()).unwrap();
        let addrs = extract_referral_addresses_for_zone(&response, &zone, &DnsName::root());
        assert_eq!(addrs.len(), 1, "sibling glue must be accepted");
        assert_eq!(
            addrs[0],
            SocketAddr::new(Ipv4Addr::new(192, 5, 6, 30).into(), 53)
        );
    }

    #[tokio::test]
    #[ignore = "run with recursive TCP interop harnesses under tests/conformance/"]
    async fn resolver_upstream_interop_retries_truncated_answers_over_shared_tcp() {
        let server = std::env::var("RDNS_INTEROP_SERVER")
            .expect("interop harness must configure the upstream address")
            .parse::<SocketAddr>()
            .expect("interop harness must provide a valid upstream socket address");
        let recursive_upstream =
            std::env::var("RDNS_INTEROP_RECURSIVE_UPSTREAM").is_ok_and(|value| value == "true");
        let expect_persistent_tcp_tc =
            std::env::var("RDNS_INTEROP_EXPECT_PERSISTENT_TC").is_ok_and(|value| value == "true");
        assert!(
            !recursive_upstream || !expect_persistent_tcp_tc,
            "persistent TCP TC interop must use the iterative query path"
        );
        let query_count = std::env::var("RDNS_INTEROP_QUERY_COUNT")
            .map(|value| {
                value
                    .parse::<usize>()
                    .expect("interop query count must be an integer")
            })
            .unwrap_or(2);
        assert!((2..=26).contains(&query_count));
        eprintln!("interop_query_count={query_count}");
        let expected_answer_count = std::env::var("RDNS_INTEROP_EXPECT_ANSWERS")
            .map(|value| {
                value
                    .parse::<usize>()
                    .expect("interop expected answer count must be an integer")
            })
            .unwrap_or(8);
        assert!((1..=255).contains(&expected_answer_count));
        eprintln!("interop_expected_answer_count={expected_answer_count}");
        let query_timeout_secs = std::env::var("RDNS_INTEROP_QUERY_TIMEOUT_SECS")
            .map(|value| {
                value
                    .parse::<u64>()
                    .expect("interop query timeout must be an integer")
            })
            .unwrap_or(3);
        assert!((3..=30).contains(&query_timeout_secs));
        let query_timeout = Duration::from_secs(query_timeout_secs);
        eprintln!("interop_query_timeout_secs={query_timeout_secs}");
        let pool_count = std::env::var("RDNS_INTEROP_POOL_COUNT")
            .map(|value| {
                value
                    .parse::<usize>()
                    .expect("interop pool count must be an integer")
            })
            .unwrap_or(1);
        assert!((1..=query_count).contains(&pool_count));
        eprintln!("interop_pool_count={pool_count}");
        let pools: Vec<_> = (0..pool_count).map(|_| TcpUpstreamPool::new()).collect();
        let queries: Vec<_> = (b'a'..)
            .take(query_count)
            .map(|suffix| format!("large-{}.test.", char::from(suffix)))
            .collect();
        let tasks: Vec<_> = queries
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, name)| {
                let pool = pools[index % pool_count].clone();
                tokio::spawn(async move {
                    let name = DnsName::from_str(&name).unwrap();
                    if expect_persistent_tcp_tc {
                        query_server_with_dnssec(
                            &name,
                            RecordType::TXT,
                            server,
                            query_timeout,
                            false,
                            &pool,
                        )
                        .await
                    } else if recursive_upstream {
                        crate::resolver::forwarder::query_forwarder(
                            &name,
                            RecordType::TXT,
                            RecordClass::IN,
                            server,
                            query_timeout,
                            false,
                            false,
                            &pool,
                        )
                        .await
                    } else {
                        iterate_with_tcp_pool(
                            &name,
                            RecordType::TXT,
                            &[server],
                            IterationConfig {
                                max_depth: 2,
                                timeout: query_timeout,
                                validating: false,
                                qname_minimization: false,
                                delegation_cache: None,
                                answer_cache: None,
                                intermediate_response_validator: None,
                            },
                            &pool,
                        )
                        .await
                    }
                })
            })
            .collect();

        for (task, expected_name) in tasks.into_iter().zip(queries) {
            let result = task.await.unwrap();
            if expect_persistent_tcp_tc {
                let Err(error) = result else {
                    panic!("persistent TCP TC from {expected_name} must terminate the exchange");
                };
                assert!(
                    error
                        .to_string()
                        .contains("upstream TCP DNS response is also truncated"),
                    "unexpected persistent-TC result for {expected_name}: {error}"
                );
                continue;
            }
            let response = result.unwrap();
            assert!(response.header.qr);
            let expect_authoritative = std::env::var("RDNS_INTEROP_EXPECT_AA")
                .map(|value| value != "false")
                .unwrap_or(true);
            if expect_authoritative {
                assert!(response.header.aa);
            } else {
                assert!(!response.header.aa);
                assert!(response.header.ra);
            }
            assert!(!response.header.tc);
            assert_eq!(response.questions[0].name.to_dotted(), expected_name);
            assert_eq!(response.answers.len(), expected_answer_count);
            assert!(
                response
                    .answers
                    .iter()
                    .all(|record| record.rtype == RecordType::TXT)
            );
        }
    }

    #[tokio::test]
    #[ignore = "run with RFC 9156 authoritative interop harness under tests/conformance/"]
    async fn qname_minimization_interop_cuts_authoritative_root_nxdomain() {
        let server = std::env::var("RDNS_QNAME_INTEROP_SERVER")
            .expect("QNAME interop harness must configure the root authority")
            .parse::<SocketAddr>()
            .expect("QNAME interop server must be a valid socket address");
        let original = DnsName::from_str("www.no-such-tld-qname-test.").unwrap();
        let response = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[server],
            IterationConfig {
                max_depth: 10,
                timeout: Duration::from_secs(3),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert!(response.header.aa);
        assert_eq!(response.questions[0].name, original);
        assert_eq!(response.questions[0].qtype, RecordType::MX);
        assert!(response.authority.iter().any(|record| {
            record.rtype == RecordType::SOA && record.name == DnsName::from_str(".").unwrap()
        }));
    }

    #[tokio::test]
    #[ignore = "run with RFC 9156 BIND authority harness under tests/conformance/"]
    async fn qname_minimization_interop_restores_dname_to_original_name() {
        let server = std::env::var("RDNS_QNAME_INTEROP_SERVER")
            .expect("QNAME interop harness must configure the root authority")
            .parse::<SocketAddr>()
            .expect("QNAME interop server must be a valid local socket address");
        let original = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[server],
            IterationConfig {
                max_depth: 10,
                timeout: Duration::from_secs(3),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert_eq!(response.questions[0].name, original);
        assert_eq!(response.questions[0].qtype, RecordType::MX);
        assert!(response.answers.iter().any(|record| {
            record.rtype == RecordType::DNAME
                && record.name == DnsName::from_str("example.com.").unwrap()
        }));
        assert!(response.answers.iter().any(|record| {
            record.name == original
                && record.rtype == RecordType::CNAME
                && record.rdata == RData::CNAME(DnsName::from_str("www.example.net.").unwrap())
        }));
    }

    #[tokio::test]
    #[ignore = "run with multi-authority RFC 9156 BIND interop harness"]
    async fn qname_minimization_interop_learns_referrals_across_delegations() {
        let root = std::env::var("RDNS_QNAME_INTEROP_SERVER")
            .expect("QNAME interop harness must configure a root authority")
            .parse::<SocketAddr>()
            .expect("QNAME interop server must be a valid socket address");
        let original = DnsName::from_str("www.example.com.").unwrap();
        let response = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[root],
            IterationConfig {
                max_depth: 10,
                timeout: Duration::from_secs(3),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();

        assert_eq!(response.header.rcode, Rcode::NoError);
        // The iterator returns the terminal authoritative answer as received.
        assert!(response.header.aa);
        assert_eq!(response.questions[0].name, original);
        assert_eq!(response.questions[0].qtype, RecordType::MX);
        assert!(response.answers.iter().any(|record| {
            record.name == original
                && record.rtype == RecordType::MX
                && record.rdata
                    == RData::MX {
                        preference: 10,
                        exchange: DnsName::from_str("mail.example.com.").unwrap(),
                    }
        }));

        // DS belongs to the parent side of the delegation: the resolver must
        // ask .com directly for example.com DS and must not follow the child
        // referral to the example.com authority.
        let delegation = DnsName::from_str("example.com.").unwrap();
        let ds_response = iterate_with_tcp_pool(
            &delegation,
            RecordType::DS,
            &[root],
            IterationConfig {
                max_depth: 10,
                timeout: Duration::from_secs(3),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();
        assert_eq!(ds_response.header.rcode, Rcode::NoError);
        assert_eq!(ds_response.questions[0].name, delegation);
        assert_eq!(ds_response.questions[0].qtype, RecordType::DS);
        assert!(ds_response.answers.is_empty());

        // BIND must return NODATA for the empty non-terminal
        // foo.example.com. The iterator caches/continues through that
        // intermediate NOERROR response and still asks for the full client
        // name and MX type at the authoritative server.
        let original = DnsName::from_str("www.foo.example.com.").unwrap();
        let nodata_response = iterate_with_tcp_pool(
            &original,
            RecordType::MX,
            &[root],
            IterationConfig {
                max_depth: 10,
                timeout: Duration::from_secs(3),
                validating: false,
                qname_minimization: true,
                delegation_cache: None,
                answer_cache: None,
                intermediate_response_validator: None,
            },
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();
        assert_eq!(nodata_response.header.rcode, Rcode::NoError);
        assert!(nodata_response.header.aa);
        assert_eq!(nodata_response.questions[0].name, original);
        assert_eq!(nodata_response.questions[0].qtype, RecordType::MX);
        assert!(nodata_response.answers.is_empty());
        assert!(
            nodata_response
                .authority
                .iter()
                .any(|record| record.rtype == RecordType::SOA)
        );
    }
}
