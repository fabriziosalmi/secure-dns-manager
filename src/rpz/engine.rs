use super::events::{BlockEvent, BlockEvents};
use super::policy::{IpPrefix, PolicyAction, RpzPrecedence, RpzTrigger, action_from_rdata};
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Per-zone hit counter shared across all rules belonging to the zone.
type ZoneCounter = Arc<AtomicU64>;

/// Snapshot of statistics for a single RPZ zone.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ZoneStat {
    pub name: String,
    pub rules: u64,
    pub hits: u64,
}

/// Snapshot of cumulative RPZ matches broken down by bounded policy action (`POL-003`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ActionStats {
    pub nxdomain: u64,
    pub nodata: u64,
    pub passthru: u64,
    pub drop: u64,
    pub redirect: u64,
}

#[derive(Default)]
struct ActionCounters {
    nxdomain: AtomicU64,
    nodata: AtomicU64,
    passthru: AtomicU64,
    drop: AtomicU64,
    redirect: AtomicU64,
}

impl ActionCounters {
    fn record(&self, action: &PolicyAction) {
        let counter = match action {
            PolicyAction::NxDomain => &self.nxdomain,
            PolicyAction::NoData => &self.nodata,
            PolicyAction::Passthru => &self.passthru,
            PolicyAction::Drop => &self.drop,
            PolicyAction::RedirectA(_)
            | PolicyAction::RedirectAAAA(_)
            | PolicyAction::RedirectCname(_) => &self.redirect,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> ActionStats {
        ActionStats {
            nxdomain: self.nxdomain.load(Ordering::Relaxed),
            nodata: self.nodata.load(Ordering::Relaxed),
            passthru: self.passthru.load(Ordering::Relaxed),
            drop: self.drop.load(Ordering::Relaxed),
            redirect: self.redirect.load(Ordering::Relaxed),
        }
    }
}

/// Persistent record of a loaded zone — survives `clear()` and reloads,
/// keyed by zone name. Holds the source path so [`reload_all`] can rebuild.
#[derive(Clone)]
struct ZoneInfo {
    name: String,
    /// Registration order; the first registered zone wins a shared trigger.
    order: usize,
    rules: u64,
    counter: ZoneCounter,
    source_path: Option<PathBuf>,
    action_override: Option<PolicyAction>,
}

/// Rule payload stored alongside each match key.
/// Hot path: match → counter.fetch_add → return action.
#[derive(Clone)]
struct RuleEntry {
    action: PolicyAction,
    counter: ZoneCounter,
    zone_name: Arc<str>,
    zone_order: usize,
}

/// RPZ engine. Cheap to clone — internally `Arc`s.
#[derive(Clone)]
pub struct RpzEngine {
    /// Lock-free hot read path via ArcSwap. Writers serialize on `write_lock`.
    inner: Arc<ArcSwap<RpzState>>,
    write_lock: Arc<Mutex<()>>,
    /// Persistent zone registry. Counters in here outlive the rule state.
    zones: Arc<RwLock<HashMap<String, ZoneInfo>>>,
    /// Persistent per-action match counters (`POL-003`).
    action_counters: Arc<ActionCounters>,
    /// Optional event sink for live block streaming.
    events: Arc<RwLock<Option<BlockEvents>>>,
    /// Explicit rule-matching precedence (`POL-002`).
    precedence: RpzPrecedence,
}

#[derive(Clone, Default)]
struct RpzState {
    /// Exact QName matches for O(1) lookup.
    exact_rules: HashMap<DnsName, RuleEntry>,
    /// Wildcard rules stored as (base domain -> entry) for suffix matching.
    wildcard_rules: Vec<(DnsName, RuleEntry)>,
    /// Client IP triggers (`rpz-client-ip`).
    client_ip_rules: Vec<(IpPrefix, RuleEntry)>,
    /// Response IP triggers (`rpz-ip`).
    ip_rules: Vec<(IpPrefix, RuleEntry)>,
    /// NS domain name triggers (`rpz-nsdname`).
    nsdname_rules: Vec<(DnsName, RuleEntry)>,
    /// NS IP triggers (`rpz-nsip`).
    nsip_rules: Vec<(IpPrefix, RuleEntry)>,
}

impl RpzState {
    fn total_rules(&self) -> usize {
        self.exact_rules.len()
            + self.wildcard_rules.len()
            + self.client_ip_rules.len()
            + self.ip_rules.len()
            + self.nsdname_rules.len()
            + self.nsip_rules.len()
    }

    fn merge(&mut self, parsed: ParsedRules) {
        for (name, entry) in parsed.exact {
            self.exact_rules.entry(name).or_insert(entry);
        }
        self.wildcard_rules.extend(parsed.wild);
        self.client_ip_rules.extend(parsed.client_ip);
        self.ip_rules.extend(parsed.ip);
        self.nsdname_rules.extend(parsed.nsdname);
        self.nsip_rules.extend(parsed.nsip);
    }
}

impl Default for RpzEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RpzEngine {
    pub fn new() -> Self {
        Self::with_precedence(RpzPrecedence::default())
    }

    pub fn with_precedence(precedence: RpzPrecedence) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(RpzState::default())),
            write_lock: Arc::new(Mutex::new(())),
            zones: Arc::new(RwLock::new(HashMap::new())),
            action_counters: Arc::new(ActionCounters::default()),
            events: Arc::new(RwLock::new(None)),
            precedence,
        }
    }

    /// Install a [`BlockEvents`] sink. Subsequent matches will be recorded.
    pub fn set_event_sink(&self, sink: BlockEvents) {
        *self.events.write() = Some(sink);
    }

    /// Look up (or create) the persistent counter and registration order for a zone name.
    fn zone_counter_and_order(&self, zone_name: &str) -> (ZoneCounter, usize) {
        let mut zones = self.zones.write();
        let next_order = zones.len();
        let info = zones
            .entry(zone_name.to_string())
            .or_insert_with(|| ZoneInfo {
                name: zone_name.to_string(),
                order: next_order,
                rules: 0,
                counter: Arc::new(AtomicU64::new(0)),
                source_path: None,
                action_override: None,
            });
        (info.counter.clone(), info.order)
    }

    fn set_zone_meta(
        &self,
        zone_name: &str,
        rules: u64,
        source_path: Option<PathBuf>,
        action_override: Option<PolicyAction>,
    ) {
        let mut zones = self.zones.write();
        if let Some(info) = zones.get_mut(zone_name) {
            info.rules = rules;
            if source_path.is_some() {
                info.source_path = source_path;
            }
            info.action_override = action_override;
        }
    }

    /// Load an RPZ zone file. Records the path so [`reload_all`] can rebuild.
    #[cfg(test)]
    pub fn load_zone_file(&self, path: &Path, zone_name: &DnsName) -> anyhow::Result<usize> {
        self.load_zone_file_with_override(path, zone_name, None)
    }

    /// Load an RPZ zone file with an optional per-zone action override (`POL-002`).
    pub fn load_zone_file_with_override(
        &self,
        path: &Path,
        zone_name: &DnsName,
        action_override: Option<PolicyAction>,
    ) -> anyhow::Result<usize> {
        let content = std::fs::read_to_string(path)?;
        let count = self.load_zone_inner(
            &content,
            zone_name,
            Some(path.to_path_buf()),
            action_override,
        )?;
        tracing::info!(
            zone = %zone_name,
            rules = count,
            path = %path.display(),
            "Loaded RPZ zone"
        );
        Ok(count)
    }

    /// Load RPZ rules from a string (no source path tracked — used by tests).
    #[cfg(test)]
    pub fn load_zone_str(&self, content: &str, zone_name: &DnsName) -> anyhow::Result<usize> {
        self.load_zone_inner(content, zone_name, None, None)
    }

    fn load_zone_inner(
        &self,
        content: &str,
        zone_name: &DnsName,
        source_path: Option<PathBuf>,
        action_override: Option<PolicyAction>,
    ) -> anyhow::Result<usize> {
        let zone_name_str = zone_name.to_dotted();
        let zone_arc: Arc<str> = Arc::from(zone_name_str.as_str());
        // Parse and validate before registering the zone or mutating live state.
        let placeholder_counter = Arc::new(AtomicU64::new(0));
        let mut parsed = parse_rpz(
            content,
            zone_name,
            &placeholder_counter,
            &zone_arc,
            0,
            action_override.as_ref(),
        )?;
        let (counter, order) = self.zone_counter_and_order(&zone_name_str);
        parsed.assign_zone(counter, order);
        let count = parsed.len();

        // Serialize writers; copy-on-write the state and atomic-swap.
        let _g = self.write_lock.lock();
        let mut next: RpzState = (**self.inner.load()).clone();
        next.merge(parsed);
        self.inner.store(Arc::new(next));

        self.set_zone_meta(&zone_name_str, count as u64, source_path, action_override);
        Ok(count)
    }

    /// Rebuild the entire RPZ state from disk by re-reading every zone whose
    /// `source_path` is known. Counters and zone registry are preserved.
    /// Every file is read before anything is published: if one cannot be
    /// read, the reload fails and the last good policy keeps serving.
    /// Returns total rule count after reload.
    pub fn reload_all(&self) -> anyhow::Result<usize> {
        let pairs: Vec<(PathBuf, String, ZoneCounter, usize, Option<PolicyAction>)> = {
            let zones = self.zones.read();
            let mut ordered: Vec<&ZoneInfo> = zones.values().collect();
            ordered.sort_by_key(|z| z.order);
            ordered
                .into_iter()
                .filter_map(|z| {
                    z.source_path.clone().map(|p| {
                        (
                            p,
                            z.name.clone(),
                            z.counter.clone(),
                            z.order,
                            z.action_override.clone(),
                        )
                    })
                })
                .collect()
        };

        let mut next = RpzState::default();
        let mut totals: Vec<(String, u64)> = Vec::with_capacity(pairs.len());

        for (path, zone_name_str, counter, order, action_override) in pairs {
            let content = std::fs::read_to_string(&path).map_err(|e| {
                anyhow::anyhow!(
                    "RPZ zone {zone_name_str}: cannot read {}: {e}; keeping the current policy",
                    path.display()
                )
            })?;
            let zone_name = DnsName::from_str(zone_name_str.trim_end_matches('.'))
                .map_err(|e| anyhow::anyhow!("RPZ zone name {zone_name_str} is invalid: {e}"))?;
            let zone_arc: Arc<str> = Arc::from(zone_name_str.as_str());
            let parsed = parse_rpz(
                &content,
                &zone_name,
                &counter,
                &zone_arc,
                order,
                action_override.as_ref(),
            )?;
            let z_total = parsed.len() as u64;
            next.merge(parsed);
            totals.push((zone_name_str, z_total));
        }

        let total: usize = next.total_rules();

        let _g = self.write_lock.lock();
        self.inner.store(Arc::new(next));

        // Update per-zone rule counts.
        {
            let mut zones = self.zones.write();
            for z in zones.values_mut() {
                z.rules = 0;
            }
            for (name, n) in totals {
                if let Some(z) = zones.get_mut(&name) {
                    z.rules = n;
                }
            }
        }

        tracing::info!(rules = total, "RPZ state reloaded");
        Ok(total)
    }

    /// Check a query name against all RPZ rules.
    /// On match: bump zone counter, record event, return cloned action.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn check(&self, qname: &DnsName) -> Option<PolicyAction> {
        self.check_client_ip(qname, None)
    }

    /// Check `rpz-client-ip` triggers (if `client_ip` is present) and then
    /// QNAME / wildcard triggers.
    pub fn check_client_ip(
        &self,
        qname: &DnsName,
        client_ip: Option<std::net::IpAddr>,
    ) -> Option<PolicyAction> {
        let state = self.inner.load();
        if let Some(ip) = client_ip
            && let Some((_, entry)) = state
                .client_ip_rules
                .iter()
                .filter(|(prefix, _)| prefix.matches(ip))
                .max_by_key(|(prefix, _)| prefix.prefix_len)
        {
            entry.counter.fetch_add(1, Ordering::Relaxed);
            self.action_counters.record(&entry.action);
            self.notify(qname, &entry.action, &entry.zone_name);
            return Some(entry.action.clone());
        }

        let exact_match = state.exact_rules.get(qname);
        let wildcard_match = state
            .wildcard_rules
            .iter()
            .find(|(base, _)| qname.is_subdomain_of(base) && qname != base)
            .map(|(_, entry)| entry);

        let chosen = match self.precedence {
            RpzPrecedence::ExactFirst => exact_match.or(wildcard_match),
            RpzPrecedence::FirstZone => match (exact_match, wildcard_match) {
                (Some(exact), Some(wild)) => {
                    if wild.zone_order < exact.zone_order {
                        Some(wild)
                    } else {
                        Some(exact)
                    }
                }
                (Some(exact), None) => Some(exact),
                (None, Some(wild)) => Some(wild),
                (None, None) => None,
            },
        };

        if let Some(entry) = chosen {
            entry.counter.fetch_add(1, Ordering::Relaxed);
            self.action_counters.record(&entry.action);
            self.notify(qname, &entry.action, &entry.zone_name);
            return Some(entry.action.clone());
        }

        None
    }

    /// Check `rpz-ip` triggers against every A/AAAA record in a DNS response.
    pub fn check_response_ip(&self, qname: &DnsName, response: &Message) -> Option<PolicyAction> {
        let state = self.inner.load();
        if state.ip_rules.is_empty() {
            return None;
        }
        let mut best: Option<(u8, &RuleEntry)> = None;
        for rr in &response.answers {
            let ip = match rr.rdata {
                RData::A(v4) => std::net::IpAddr::V4(v4),
                RData::AAAA(v6) => std::net::IpAddr::V6(v6),
                _ => continue,
            };
            if let Some((prefix, entry)) = state
                .ip_rules
                .iter()
                .filter(|(p, _)| p.matches(ip))
                .max_by_key(|(p, _)| p.prefix_len)
                && best.is_none_or(|(bp, _)| prefix.prefix_len > bp)
            {
                best = Some((prefix.prefix_len, entry));
            }
        }
        if let Some((_, entry)) = best {
            entry.counter.fetch_add(1, Ordering::Relaxed);
            self.action_counters.record(&entry.action);
            self.notify(qname, &entry.action, &entry.zone_name);
            return Some(entry.action.clone());
        }
        None
    }

    /// Check `rpz-nsdname` triggers against authoritative nameserver hostnames.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn check_nsdname(&self, qname: &DnsName, ns_names: &[DnsName]) -> Option<PolicyAction> {
        let state = self.inner.load();
        if state.nsdname_rules.is_empty() {
            return None;
        }
        for ns in ns_names {
            if let Some((_, entry)) = state
                .nsdname_rules
                .iter()
                .find(|(domain, _)| ns == domain || ns.is_subdomain_of(domain))
            {
                entry.counter.fetch_add(1, Ordering::Relaxed);
                self.action_counters.record(&entry.action);
                self.notify(qname, &entry.action, &entry.zone_name);
                return Some(entry.action.clone());
            }
        }
        None
    }

    /// Check `rpz-nsip` triggers against authoritative nameserver IP addresses.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn check_nsip(&self, qname: &DnsName, ns_ips: &[std::net::IpAddr]) -> Option<PolicyAction> {
        let state = self.inner.load();
        if state.nsip_rules.is_empty() {
            return None;
        }
        for &ip in ns_ips {
            if let Some((_, entry)) = state
                .nsip_rules
                .iter()
                .filter(|(prefix, _)| prefix.matches(ip))
                .max_by_key(|(prefix, _)| prefix.prefix_len)
            {
                entry.counter.fetch_add(1, Ordering::Relaxed);
                self.action_counters.record(&entry.action);
                self.notify(qname, &entry.action, &entry.zone_name);
                return Some(entry.action.clone());
            }
        }
        None
    }

    fn notify(&self, qname: &DnsName, action: &PolicyAction, zone: &Arc<str>) {
        let guard = self.events.read();
        let Some(events) = guard.as_ref() else { return };
        let action_str = match action {
            PolicyAction::NxDomain => "nxdomain",
            PolicyAction::NoData => "nodata",
            PolicyAction::Passthru => "passthru",
            PolicyAction::Drop => "drop",
            PolicyAction::RedirectA(_)
            | PolicyAction::RedirectAAAA(_)
            | PolicyAction::RedirectCname(_) => "redirect",
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        events.record(BlockEvent {
            ts,
            qname: qname.to_dotted(),
            action: action_str,
            zone: zone.to_string(),
        });
    }

    /// Build a DNS response based on the RPZ policy action.
    pub fn apply_action(&self, action: &PolicyAction, query: &Message) -> Option<Message> {
        let q = query.questions.first()?;
        match action {
            PolicyAction::NxDomain => Some(empty_response(query, Rcode::NxDomain)),
            PolicyAction::NoData => Some(empty_response(query, Rcode::NoError)),
            PolicyAction::Passthru => None,
            PolicyAction::Drop => None,
            PolicyAction::RedirectA(ip) => Some(redirect_response(
                query,
                ResourceRecord {
                    name: q.name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A(*ip),
                },
            )),
            PolicyAction::RedirectAAAA(ip) => Some(redirect_response(
                query,
                ResourceRecord {
                    name: q.name.clone(),
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::AAAA(*ip),
                },
            )),
            PolicyAction::RedirectCname(target) => Some(redirect_response(
                query,
                ResourceRecord {
                    name: q.name.clone(),
                    rtype: RecordType::CNAME,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::CNAME(target.clone()),
                },
            )),
        }
    }

    pub fn rule_count(&self) -> usize {
        let state = self.inner.load();
        state.exact_rules.len() + state.wildcard_rules.len()
    }

    pub fn zone_count(&self) -> usize {
        self.zones.read().len()
    }

    pub fn zone_stats(&self) -> Vec<ZoneStat> {
        let zones = self.zones.read();
        let mut out: Vec<ZoneStat> = zones
            .values()
            .map(|z| ZoneStat {
                name: z.name.clone(),
                rules: z.rules,
                hits: z.counter.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn action_stats(&self) -> ActionStats {
        self.action_counters.snapshot()
    }

    pub fn total_hits(&self) -> u64 {
        self.zones
            .read()
            .values()
            .map(|z| z.counter.load(Ordering::Relaxed))
            .sum()
    }

    #[cfg(test)]
    pub fn clear(&self) {
        let _g = self.write_lock.lock();
        self.inner.store(Arc::new(RpzState::default()));
        let mut zones = self.zones.write();
        for z in zones.values_mut() {
            z.rules = 0;
        }
    }
}

fn empty_response(query: &Message, rcode: Rcode) -> Message {
    Message {
        header: Header {
            id: query.header.id,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: query.header.rd,
            ra: true,
            ad: false,
            cd: false,
            rcode,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: query.questions.clone(),
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: None,
    }
}

fn redirect_response(query: &Message, answer: ResourceRecord) -> Message {
    Message {
        header: Header {
            id: query.header.id,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: query.header.rd,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 1,
            ns_count: 0,
            ar_count: 0,
        },
        questions: query.questions.clone(),
        answers: vec![answer],
        authority: vec![],
        additional: vec![],
        edns: None,
    }
}

/// Parsed RPZ rules grouped by trigger kind.
#[derive(Default)]
struct ParsedRules {
    exact: Vec<(DnsName, RuleEntry)>,
    wild: Vec<(DnsName, RuleEntry)>,
    client_ip: Vec<(IpPrefix, RuleEntry)>,
    ip: Vec<(IpPrefix, RuleEntry)>,
    nsdname: Vec<(DnsName, RuleEntry)>,
    nsip: Vec<(IpPrefix, RuleEntry)>,
}

impl ParsedRules {
    fn len(&self) -> usize {
        self.exact.len()
            + self.wild.len()
            + self.client_ip.len()
            + self.ip.len()
            + self.nsdname.len()
            + self.nsip.len()
    }

    fn assign_zone(&mut self, counter: ZoneCounter, order: usize) {
        for (_, e) in &mut self.exact {
            e.counter = counter.clone();
            e.zone_order = order;
        }
        for (_, e) in &mut self.wild {
            e.counter = counter.clone();
            e.zone_order = order;
        }
        for (_, e) in &mut self.client_ip {
            e.counter = counter.clone();
            e.zone_order = order;
        }
        for (_, e) in &mut self.ip {
            e.counter = counter.clone();
            e.zone_order = order;
        }
        for (_, e) in &mut self.nsdname {
            e.counter = counter.clone();
            e.zone_order = order;
        }
        for (_, e) in &mut self.nsip {
            e.counter = counter.clone();
            e.zone_order = order;
        }
    }
}

fn parse_rpz(
    content: &str,
    zone_name: &DnsName,
    counter: &ZoneCounter,
    zone_arc: &Arc<str>,
    zone_order: usize,
    action_override: Option<&PolicyAction>,
) -> anyhow::Result<ParsedRules> {
    let zone_suffix = format!(".{}", zone_name.to_dotted().trim_end_matches('.'));
    let mut parsed = ParsedRules::default();

    for (index, raw_line) in content.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.split(';').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('$') {
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            anyhow::bail!(
                "RPZ zone {zone_name} line {line_no}: expected '<owner> [ttl] [class] <type> <rdata>'"
            );
        }

        if tokens.iter().any(|t| t.eq_ignore_ascii_case("SOA"))
            || tokens.iter().enumerate().any(|(i, t)| {
                i > 0 && t.eq_ignore_ascii_case("NS") && !tokens[0].eq_ignore_ascii_case("NS")
            })
        {
            continue;
        }

        let owner = tokens[0];
        if owner == "@" {
            continue;
        }

        let (rtype_idx, _rtype) = tokens
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, t)| matches!(t.to_uppercase().as_str(), "CNAME" | "A" | "AAAA" | "TXT"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "RPZ zone {zone_name} line {line_no}: unsupported or missing RPZ record type"
                )
            })?;

        if rtype_idx + 1 >= tokens.len() {
            anyhow::bail!("RPZ zone {zone_name} line {line_no}: missing RDATA after record type");
        }

        let rtype_str = tokens[rtype_idx].to_uppercase();
        let rdata_str = tokens[rtype_idx + 1];

        let trigger_name = if owner.ends_with(&zone_suffix) {
            owner.strip_suffix(&zone_suffix).unwrap_or(owner)
        } else {
            owner
        };

        let trigger_clean = trigger_name.trim_end_matches('.');
        let trigger = if let Some(rest) = trigger_clean
            .strip_suffix(".rpz-client-ip")
            .or_else(|| trigger_clean.strip_suffix(".RPZ-CLIENT-IP"))
        {
            let prefix = IpPrefix::parse_rpz_labels(rest)
                .map_err(|e| anyhow::anyhow!("RPZ zone {zone_name} line {line_no}: {e}"))?;
            RpzTrigger::ClientIp(prefix)
        } else if let Some(rest) = trigger_clean
            .strip_suffix(".rpz-ip")
            .or_else(|| trigger_clean.strip_suffix(".RPZ-IP"))
        {
            let prefix = IpPrefix::parse_rpz_labels(rest)
                .map_err(|e| anyhow::anyhow!("RPZ zone {zone_name} line {line_no}: {e}"))?;
            RpzTrigger::ResponseIp(prefix)
        } else if let Some(rest) = trigger_clean
            .strip_suffix(".rpz-nsip")
            .or_else(|| trigger_clean.strip_suffix(".RPZ-NSIP"))
        {
            let prefix = IpPrefix::parse_rpz_labels(rest)
                .map_err(|e| anyhow::anyhow!("RPZ zone {zone_name} line {line_no}: {e}"))?;
            RpzTrigger::NsIp(prefix)
        } else if let Some(rest) = trigger_clean
            .strip_suffix(".rpz-nsdname")
            .or_else(|| trigger_clean.strip_suffix(".RPZ-NSDNAME"))
        {
            let rest = rest.strip_prefix("*.").unwrap_or(rest);
            let name = DnsName::from_str(rest).map_err(|e| {
                anyhow::anyhow!(
                    "RPZ zone {zone_name} line {line_no}: invalid rpz-nsdname {owner:?}: {e}"
                )
            })?;
            RpzTrigger::NsDname(name)
        } else if let Some(stripped) = trigger_name.strip_prefix("*.") {
            let name = DnsName::from_str(stripped).map_err(|e| {
                anyhow::anyhow!(
                    "RPZ zone {zone_name} line {line_no}: invalid wildcard owner {owner:?}: {e}"
                )
            })?;
            RpzTrigger::QNameWildcard(name)
        } else {
            let name = DnsName::from_str(trigger_name).map_err(|e| {
                anyhow::anyhow!("RPZ zone {zone_name} line {line_no}: invalid owner {owner:?}: {e}")
            })?;
            RpzTrigger::QName(name)
        };

        let action = match rtype_str.as_str() {
            "CNAME" => {
                if rtype_idx + 2 != tokens.len() {
                    anyhow::bail!(
                        "RPZ zone {zone_name} line {line_no}: unexpected trailing tokens on CNAME rule"
                    );
                }
                let target = DnsName::from_str(rdata_str).map_err(|e| {
                    anyhow::anyhow!(
                        "RPZ zone {zone_name} line {line_no}: invalid CNAME target {rdata_str:?}: {e}"
                    )
                })?;
                action_from_rdata(&RData::CNAME(target))
            }
            "A" => {
                if rtype_idx + 2 != tokens.len() {
                    anyhow::bail!(
                        "RPZ zone {zone_name} line {line_no}: unexpected trailing tokens on A rule"
                    );
                }
                let ip = rdata_str.parse().map_err(|e| {
                    anyhow::anyhow!(
                        "RPZ zone {zone_name} line {line_no}: invalid IPv4 address {rdata_str:?}: {e}"
                    )
                })?;
                PolicyAction::RedirectA(ip)
            }
            "AAAA" => {
                if rtype_idx + 2 != tokens.len() {
                    anyhow::bail!(
                        "RPZ zone {zone_name} line {line_no}: unexpected trailing tokens on AAAA rule"
                    );
                }
                let ip = rdata_str.parse().map_err(|e| {
                    anyhow::anyhow!(
                        "RPZ zone {zone_name} line {line_no}: invalid IPv6 address {rdata_str:?}: {e}"
                    )
                })?;
                PolicyAction::RedirectAAAA(ip)
            }
            "TXT" => continue,
            _ => unreachable!("matched record types above"),
        };

        let action = action_override.cloned().unwrap_or(action);

        let entry = RuleEntry {
            action,
            counter: counter.clone(),
            zone_name: zone_arc.clone(),
            zone_order,
        };

        match trigger {
            RpzTrigger::QName(name) => parsed.exact.push((name, entry)),
            RpzTrigger::QNameWildcard(name) => parsed.wild.push((name, entry)),
            RpzTrigger::ClientIp(prefix) => parsed.client_ip.push((prefix, entry)),
            RpzTrigger::ResponseIp(prefix) => parsed.ip.push((prefix, entry)),
            RpzTrigger::NsDname(name) => parsed.nsdname.push((name, entry)),
            RpzTrigger::NsIp(prefix) => parsed.nsip.push((prefix, entry)),
        }
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::record::Question;

    #[test]
    fn test_rpz_load_and_check() {
        let engine = RpzEngine::new();
        let zone_name = DnsName::from_str("rpz.local").unwrap();

        let rpz_content = r#"
$TTL 300
@   SOA localhost. admin.localhost. 1 3600 900 604800 300
@   NS  localhost.
ads.example.com CNAME .
*.tracking.com CNAME .
malware.com A 127.0.0.1
safe.tracking.com CNAME rpz-passthru.
"#;

        let count = engine.load_zone_str(rpz_content, &zone_name).unwrap();
        assert_eq!(count, 4);

        assert_eq!(
            engine.check(&DnsName::from_str("ads.example.com").unwrap()),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("foo.tracking.com").unwrap()),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("deep.sub.tracking.com").unwrap()),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("tracking.com").unwrap()),
            None
        );
        assert_eq!(
            engine.check(&DnsName::from_str("malware.com").unwrap()),
            Some(PolicyAction::RedirectA(std::net::Ipv4Addr::new(
                127, 0, 0, 1
            )))
        );
        assert_eq!(
            engine.check(&DnsName::from_str("safe.tracking.com").unwrap()),
            Some(PolicyAction::Passthru)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("clean.example.com").unwrap()),
            None
        );
    }

    #[test]
    fn test_rpz_apply_nxdomain() {
        let engine = RpzEngine::new();
        let query = Message {
            header: Header {
                id: 0x1234,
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
                name: DnsName::from_str("blocked.com").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        };

        let response = engine
            .apply_action(&PolicyAction::NxDomain, &query)
            .unwrap();
        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert_eq!(response.header.id, 0x1234);
        assert!(response.header.rd);
    }

    #[test]
    fn test_per_zone_hit_counters() {
        let engine = RpzEngine::new();
        let ads = DnsName::from_str("ads.local").unwrap();
        let mal = DnsName::from_str("mal.local").unwrap();

        engine
            .load_zone_str("a.example.com CNAME .\n", &ads)
            .unwrap();
        engine
            .load_zone_str("b.example.com CNAME .\n*.tracker.com CNAME .\n", &mal)
            .unwrap();

        engine.check(&DnsName::from_str("a.example.com").unwrap());
        engine.check(&DnsName::from_str("b.example.com").unwrap());
        engine.check(&DnsName::from_str("x.tracker.com").unwrap());
        engine.check(&DnsName::from_str("y.tracker.com").unwrap());
        engine.check(&DnsName::from_str("nope.example.com").unwrap());

        let stats = engine.zone_stats();
        assert_eq!(stats.len(), 2);
        let ads_stat = stats.iter().find(|s| s.name == "ads.local.").unwrap();
        let mal_stat = stats.iter().find(|s| s.name == "mal.local.").unwrap();
        assert_eq!(ads_stat.hits, 1);
        assert_eq!(ads_stat.rules, 1);
        assert_eq!(mal_stat.hits, 3);
        assert_eq!(mal_stat.rules, 2);
        assert_eq!(engine.total_hits(), 4);
    }

    #[test]
    fn test_counters_persist_across_clear() {
        let engine = RpzEngine::new();
        let zone = DnsName::from_str("test.zone").unwrap();
        engine
            .load_zone_str("blocked.com CNAME .\n", &zone)
            .unwrap();
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        assert_eq!(engine.total_hits(), 2);

        engine.clear();
        assert_eq!(engine.rule_count(), 0);
        let stats = engine.zone_stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].rules, 0);
        assert_eq!(stats[0].hits, 2);

        engine
            .load_zone_str("blocked.com CNAME .\n", &zone)
            .unwrap();
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        assert_eq!(engine.total_hits(), 3);
    }

    #[test]
    fn test_reload_all_from_files() {
        let engine = RpzEngine::new();
        let dir = tempdir();
        let zone_path = dir.join("test.rpz");
        std::fs::write(&zone_path, "blocked.com CNAME .\n").unwrap();
        let zone_name = DnsName::from_str("file.test").unwrap();
        engine.load_zone_file(&zone_path, &zone_name).unwrap();
        assert_eq!(engine.rule_count(), 1);

        // Bump counter so we can confirm it survives reload.
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        assert_eq!(engine.total_hits(), 1);

        // Edit on disk → reload → rules update, counters retained.
        std::fs::write(&zone_path, "blocked.com CNAME .\nalso.com CNAME .\n").unwrap();
        let total = engine.reload_all().unwrap();
        assert_eq!(total, 2);
        assert_eq!(engine.total_hits(), 1);
        assert!(
            engine
                .check(&DnsName::from_str("also.com").unwrap())
                .is_some()
        );
        assert_eq!(engine.total_hits(), 2);

        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn reload_keeps_last_good_policy_when_a_zone_file_cannot_be_read() {
        let engine = RpzEngine::new();
        let dir = tempdir();
        let ads_path = dir.join("ads.rpz");
        let malware_path = dir.join("malware.rpz");
        std::fs::write(&ads_path, "ads.example CNAME .\n").unwrap();
        std::fs::write(&malware_path, "malware.example CNAME .\n").unwrap();
        engine
            .load_zone_file(&ads_path, &DnsName::from_str("ads.rpz").unwrap())
            .unwrap();
        engine
            .load_zone_file(&malware_path, &DnsName::from_str("malware.rpz").unwrap())
            .unwrap();

        std::fs::write(&ads_path, "ads.example CNAME .\nnew-ad.example CNAME .\n").unwrap();
        std::fs::remove_file(&malware_path).unwrap();

        assert!(engine.reload_all().is_err());
        let malware = DnsName::from_str("malware.example").unwrap();
        assert_eq!(engine.check(&malware), Some(PolicyAction::NxDomain));
        assert_eq!(
            engine.check(&DnsName::from_str("new-ad.example").unwrap()),
            None,
            "a failed reload must not publish part of the new policy"
        );
        assert_eq!(engine.rule_count(), 2);
        let rules: Vec<(String, u64)> = engine
            .zone_stats()
            .into_iter()
            .map(|zone| (zone.name, zone.rules))
            .collect();
        assert_eq!(
            rules,
            vec![("ads.rpz.".to_string(), 1), ("malware.rpz.".to_string(), 1)]
        );

        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn first_configured_zone_wins_for_the_same_trigger_before_and_after_reload() {
        let engine = RpzEngine::new();
        let dir = tempdir();
        let names = ["z0", "z1", "z2", "z3", "z4", "z5", "z6", "z7"];
        for (index, name) in names.iter().enumerate() {
            let path = dir.join(format!("{name}.rpz"));
            std::fs::write(
                &path,
                format!(
                    "dup.example A 127.0.0.{}\n*.wild.example A 127.0.1.{}\n",
                    index + 1,
                    index + 1
                ),
            )
            .unwrap();
            engine
                .load_zone_file(&path, &DnsName::from_str(&format!("{name}.rpz")).unwrap())
                .unwrap();
        }
        let exact = DnsName::from_str("dup.example").unwrap();
        let wildcard = DnsName::from_str("host.wild.example").unwrap();
        let first_exact = Some(PolicyAction::RedirectA(std::net::Ipv4Addr::new(
            127, 0, 0, 1,
        )));
        let first_wildcard = Some(PolicyAction::RedirectA(std::net::Ipv4Addr::new(
            127, 0, 1, 1,
        )));

        assert_eq!(engine.check(&exact), first_exact);
        assert_eq!(engine.check(&wildcard), first_wildcard);
        for _ in 0..16 {
            engine.reload_all().unwrap();
            assert_eq!(engine.check(&exact), first_exact);
            assert_eq!(engine.check(&wildcard), first_wildcard);
        }
        std::fs::remove_dir_all(dir).ok();
    }

    /// A directory unique to this call: parallel tests must not share one,
    /// because each removes its directory when it finishes.
    fn tempdir() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "rdns-rpz-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_event_sink_records_block() {
        let engine = RpzEngine::new();
        let sink = BlockEvents::new();
        engine.set_event_sink(sink.clone());
        let z = DnsName::from_str("z.local").unwrap();
        engine.load_zone_str("blocked.com CNAME .\n", &z).unwrap();
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        let recent = sink.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].qname, "blocked.com.");
        assert_eq!(recent[0].action, "nxdomain");
        assert_eq!(recent[0].zone, "z.local.");
    }

    #[test]
    fn malformed_rpz_lines_are_rejected_and_keep_last_good_policy_on_reload() {
        let engine = RpzEngine::new();
        let zone = DnsName::from_str("strict.rpz").unwrap();

        for bad in [
            "truncated-line\n",
            "bad..owner CNAME .\n",
            "example.com A not-an-ip\n",
            "example.com AAAA not-ipv6\n",
            "example.com CNAME bad..target\n",
            "example.com UNKNOWN 127.0.0.1\n",
            "example.com A 127.0.0.1 extra-token\n",
        ] {
            assert!(
                engine.load_zone_str(bad, &zone).is_err(),
                "malformed RPZ rule must fail: {bad:?}"
            );
        }
        assert_eq!(engine.rule_count(), 0);
        assert_eq!(engine.zone_count(), 0);

        let dir = tempdir();
        let path = dir.join("strict.rpz");
        std::fs::write(&path, "blocked.example CNAME .\n").unwrap();
        engine.load_zone_file(&path, &zone).unwrap();
        assert_eq!(
            engine.check(&DnsName::from_str("blocked.example").unwrap()),
            Some(PolicyAction::NxDomain)
        );

        std::fs::write(&path, "new.example CNAME .\nbroken.example A not-an-ip\n").unwrap();
        assert!(engine.reload_all().is_err());
        assert_eq!(
            engine.check(&DnsName::from_str("blocked.example").unwrap()),
            Some(PolicyAction::NxDomain),
            "last-known-good rule must keep serving after malformed reload"
        );
        assert_eq!(
            engine.check(&DnsName::from_str("new.example").unwrap()),
            None,
            "partial rules from a malformed reload must never be published"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn test_per_action_hit_counters() {
        let engine = RpzEngine::new();
        let zone = DnsName::from_str("actions.rpz").unwrap();
        engine
            .load_zone_str(
                "nx.example CNAME .\n\
                 nd.example CNAME *.\n\
                 pt.example CNAME rpz-passthru.\n\
                 dr.example CNAME rpz-drop.\n\
                 rd.example A 192.0.2.55\n",
                &zone,
            )
            .unwrap();

        assert_eq!(
            engine.check(&DnsName::from_str("nx.example").unwrap()),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("nx.example").unwrap()),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("nd.example").unwrap()),
            Some(PolicyAction::NoData)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("pt.example").unwrap()),
            Some(PolicyAction::Passthru)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("dr.example").unwrap()),
            Some(PolicyAction::Drop)
        );
        assert!(
            engine
                .check(&DnsName::from_str("rd.example").unwrap())
                .is_some()
        );

        let stats = engine.action_stats();
        assert_eq!(
            stats,
            ActionStats {
                nxdomain: 2,
                nodata: 1,
                passthru: 1,
                drop: 1,
                redirect: 1,
            }
        );
    }

    #[test]
    fn rpz_precedence_first_zone_lets_earlier_wildcard_override_later_exact() {
        let allow_zone = DnsName::from_str("allow.rpz").unwrap();
        let block_zone = DnsName::from_str("block.rpz").unwrap();
        let allow_rules = "*.corp.example CNAME rpz-passthru.\n";
        let block_rules = "app.corp.example CNAME .\n";

        // Default ExactFirst: exact rule in later zone beats wildcard in earlier zone.
        let exact_first = RpzEngine::with_precedence(RpzPrecedence::ExactFirst);
        exact_first.load_zone_str(allow_rules, &allow_zone).unwrap();
        exact_first.load_zone_str(block_rules, &block_zone).unwrap();
        assert_eq!(
            exact_first.check(&DnsName::from_str("app.corp.example").unwrap()),
            Some(PolicyAction::NxDomain)
        );

        // FirstZone: earlier zone's wildcard takes priority over later zone's exact rule.
        let first_zone = RpzEngine::with_precedence(RpzPrecedence::FirstZone);
        first_zone.load_zone_str(allow_rules, &allow_zone).unwrap();
        first_zone.load_zone_str(block_rules, &block_zone).unwrap();
        assert_eq!(
            first_zone.check(&DnsName::from_str("app.corp.example").unwrap()),
            Some(PolicyAction::Passthru)
        );
        // Unmatched name still returns None (negative test).
        assert_eq!(
            first_zone.check(&DnsName::from_str("unrelated.example").unwrap()),
            None
        );
    }

    #[test]
    fn rpz_action_override_rewrites_zone_actions_and_persists_across_reload() {
        let dir = tempdir();
        let path = dir.join("override.rpz");
        std::fs::write(&path, "ads.example CNAME .\n*.track.example CNAME *.\n").unwrap();

        let engine = RpzEngine::new();
        let zone = DnsName::from_str("override.rpz").unwrap();
        engine
            .load_zone_file_with_override(&path, &zone, Some(PolicyAction::Drop))
            .unwrap();

        assert_eq!(
            engine.check(&DnsName::from_str("ads.example").unwrap()),
            Some(PolicyAction::Drop)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("a.track.example").unwrap()),
            Some(PolicyAction::Drop)
        );

        // Reload with new rule must preserve the per-zone action override.
        std::fs::write(
            &path,
            "ads.example CNAME .\nnew.example CNAME rpz-passthru.\n",
        )
        .unwrap();
        engine.reload_all().unwrap();
        assert_eq!(
            engine.check(&DnsName::from_str("new.example").unwrap()),
            Some(PolicyAction::Drop),
            "per-zone action_override must remain active after reload_all"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn test_rpz_additional_triggers_client_ip_response_ip_nsdname_nsip() {
        let engine = RpzEngine::new();
        let zone = DnsName::from_str("rpz.local").unwrap();
        let rpz = r#"
$TTL 300
@ SOA localhost. admin.localhost. 1 3600 900 604800 300
@ NS localhost.
24.0.100.51.198.rpz-client-ip CNAME .
32.42.100.51.198.rpz-client-ip CNAME rpz-passthru.
32.zz.db8.2001.rpz-ip CNAME rpz-drop.
24.0.113.0.203.rpz-ip CNAME .
*.badns.example.rpz-nsdname CNAME .
24.0.2.0.192.rpz-nsip CNAME rpz-drop.
"#;
        let count = engine.load_zone_str(rpz, &zone).unwrap();
        assert_eq!(count, 6);

        let q = DnsName::from_str("app.example.").unwrap();
        // client-ip longest-prefix: /32 passthru beats /24 nxdomain.
        assert_eq!(
            engine.check_client_ip(&q, Some("198.51.100.1".parse().unwrap())),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check_client_ip(&q, Some("198.51.100.42".parse().unwrap())),
            Some(PolicyAction::Passthru)
        );
        assert_eq!(
            engine.check_client_ip(&q, Some("192.0.2.5".parse().unwrap())),
            None
        );

        // response-ip (IPv4 + IPv6 zz).
        let msg_v4 = Message {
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
                name: q.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![ResourceRecord {
                name: q.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A("203.0.113.9".parse().unwrap()),
            }],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        assert_eq!(
            engine.check_response_ip(&q, &msg_v4),
            Some(PolicyAction::NxDomain)
        );
        let mut msg_v6 = msg_v4;
        msg_v6.answers[0].rtype = RecordType::AAAA;
        msg_v6.answers[0].rdata = RData::AAAA("2001:db8::42".parse().unwrap());
        assert_eq!(
            engine.check_response_ip(&q, &msg_v6),
            Some(PolicyAction::Drop)
        );

        // nsdname + nsip.
        assert_eq!(
            engine.check_nsdname(&q, &[DnsName::from_str("ns1.badns.example.").unwrap()]),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check_nsdname(&q, &[DnsName::from_str("ns1.good.example.").unwrap()]),
            None
        );
        assert_eq!(
            engine.check_nsip(&q, &["192.0.2.88".parse().unwrap()]),
            Some(PolicyAction::Drop)
        );
        assert_eq!(
            engine.check_nsip(&q, &["198.51.100.1".parse().unwrap()]),
            None
        );
    }
}
