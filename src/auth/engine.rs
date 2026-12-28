use super::catalog::ZoneCatalog;
use super::secondary::{SecondaryWakeup, SecondaryZoneSpec};
use super::transfer::TransferPolicy;
use super::zone::{DNAME, Zone, ZoneCut};
use crate::dnssec::algorithms::RrsigData;
use crate::dnssec::denial::is_denial_record;
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use std::sync::Arc;

/// Default TTL in seconds of the HINFO record that answers QTYPE=ANY.
pub const DEFAULT_ANY_HINFO_TTL: u32 = 3789;

/// Compiled RFC 7871 subnet-aware authoritative answer rule.
#[derive(Debug, Clone)]
pub struct EcsViewRule {
    pub name: DnsName,
    pub rtype: RecordType,
    pub subnet: crate::protocol::edns::ClientSubnet,
    pub values: Vec<RData>,
    pub ttl: u32,
    pub scope_prefix_len: u8,
}

impl EcsViewRule {
    pub fn from_config(cfg: &crate::config::EcsViewConfig) -> anyhow::Result<Self> {
        let name = DnsName::from_str(&cfg.name)?;
        let subnet = crate::protocol::edns::ClientSubnet::from_cidr(&cfg.subnet)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let (rtype, values) = match cfg.rtype.to_ascii_uppercase().as_str() {
            "A" => {
                let mut vals = Vec::with_capacity(cfg.values.len());
                for v in &cfg.values {
                    vals.push(RData::A(v.parse::<std::net::Ipv4Addr>()?));
                }
                (RecordType::A, vals)
            }
            "AAAA" => {
                let mut vals = Vec::with_capacity(cfg.values.len());
                for v in &cfg.values {
                    vals.push(RData::AAAA(v.parse::<std::net::Ipv6Addr>()?));
                }
                (RecordType::AAAA, vals)
            }
            other => anyhow::bail!("unsupported ECS view rtype: {other}"),
        };
        let scope_prefix_len = cfg.scope_prefix_len.unwrap_or(subnet.source_prefix_len);
        Ok(Self {
            name,
            rtype,
            subnet,
            values,
            ttl: cfg.ttl,
            scope_prefix_len,
        })
    }
}

/// The authoritative DNS engine. Answers queries from loaded zones.
#[derive(Clone)]
pub struct AuthEngine {
    catalog: ZoneCatalog,
    transfer_policy: Arc<TransferPolicy>,
    secondary_zones: Arc<Vec<SecondaryZoneSpec>>,
    secondary_notify_tx: Option<tokio::sync::mpsc::Sender<SecondaryWakeup>>,
    update_store: Option<Arc<dyn super::ddns::UpdateStore>>,
    any_hinfo_ttl: u32,
    ecs_views: Arc<Vec<EcsViewRule>>,
}

/// Result of an authoritative query.
pub enum AuthResult {
    /// Authoritative answer found
    Answer(Message),
    /// Name is not in any of our zones — not authoritative
    NotAuthoritative,
}

/// One lookup inside a zone (RFC 1034 §4.3.2 step 3): the response, and the
/// wildcard owner its answer was synthesized from, if any, which the DNSSEC
/// pass needs for the expanded RRSIGs and the no-closer-match proof.
struct Step {
    message: Message,
    wildcard: Option<DnsName>,
}

impl Step {
    fn exact(message: Message) -> Self {
        Self {
            message,
            wildcard: None,
        }
    }
}

/// The records of a wildcard RRset with the owner replaced by QNAME (RFC
/// 4592 §3.3.3).
fn synthesize(rrset: &super::zone::RRSet, name: &DnsName) -> Vec<ResourceRecord> {
    rrset
        .records
        .iter()
        .map(|rr| ResourceRecord {
            name: name.clone(),
            rtype: rr.rtype,
            rclass: rr.rclass,
            ttl: rr.ttl,
            rdata: rr.rdata.clone(),
        })
        .collect()
}

impl AuthEngine {
    pub fn new(catalog: ZoneCatalog) -> Self {
        Self {
            catalog,
            transfer_policy: Arc::new(TransferPolicy::disabled()),
            secondary_zones: Arc::new(Vec::new()),
            secondary_notify_tx: None,
            update_store: None,
            any_hinfo_ttl: DEFAULT_ANY_HINFO_TTL,
            ecs_views: Arc::new(Vec::new()),
        }
    }

    /// Configure RFC 7871 subnet-aware authoritative answer overrides.
    pub fn with_ecs_views(mut self, rules: Vec<EcsViewRule>) -> Self {
        self.ecs_views = Arc::new(rules);
        self
    }

    /// Apply RFC 7871 subnet-aware answer overrides to an authoritative response
    /// when `[edns].ecs_enabled = true`. Returns the ECS option to echo back to
    /// the client (only when the client sent an ECS option).
    pub fn apply_ecs_views(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        client_ecs: Option<&crate::protocol::edns::ClientSubnet>,
        client_ip: Option<std::net::IpAddr>,
        response: &mut Message,
    ) -> Option<crate::protocol::edns::ClientSubnet> {
        if self.ecs_views.is_empty()
            || rclass != RecordClass::IN
            || !response.header.aa
            || response.header.rcode != Rcode::NoError
            || !matches!(rtype, RecordType::A | RecordType::AAAA)
        {
            return client_ecs.map(crate::protocol::edns::ClientSubnet::to_global_scope_response);
        }

        let candidates: Vec<&EcsViewRule> = self
            .ecs_views
            .iter()
            .filter(|rule| rule.rtype == rtype && &rule.name == name)
            .collect();
        if candidates.is_empty() {
            return client_ecs.map(crate::protocol::edns::ClientSubnet::to_global_scope_response);
        }

        // RFC 7871 §7.1.2: source_prefix_len == 0 is an explicit privacy opt-out;
        // serve the default answer with global scope 0.
        if let Some(ecs) = client_ecs
            && ecs.source_prefix_len == 0
        {
            return Some(ecs.to_global_scope_response());
        }

        // Find the longest-prefix matching rule.
        let matched = if let Some(ecs) = client_ecs {
            candidates
                .iter()
                .filter(|rule| rule.subnet.matches_subnet(ecs))
                .max_by_key(|rule| rule.subnet.source_prefix_len)
                .copied()
        } else if let Some(ip) = client_ip {
            candidates
                .iter()
                .filter(|rule| rule.subnet.matches_ip(ip))
                .max_by_key(|rule| rule.subnet.source_prefix_len)
                .copied()
        } else {
            None
        };

        if let Some(rule) = matched {
            response
                .answers
                .retain(|rr| !(rr.rtype == rtype && &rr.name == name));
            for rdata in &rule.values {
                response.answers.push(ResourceRecord {
                    name: name.clone(),
                    rtype,
                    rclass: RecordClass::IN,
                    ttl: rule.ttl,
                    rdata: rdata.clone(),
                });
            }
            response.header.an_count = response.answers.len() as u16;
            return client_ecs.map(|ecs| ecs.with_scope(rule.scope_prefix_len));
        }

        // No rule matched, but subnet-specific rules exist for this (name, rtype):
        // set SCOPE PREFIX-LENGTH to the longest rule prefix for this family so
        // downstream caches do not serve the default answer to matching subnets.
        client_ecs.map(|ecs| {
            let max_rule_prefix = candidates
                .iter()
                .filter(|rule| rule.subnet.family == ecs.family)
                .map(|rule| rule.subnet.source_prefix_len)
                .max()
                .unwrap_or(0);
            ecs.with_scope(max_rule_prefix)
        })
    }

    /// Set the TTL of the HINFO record that answers QTYPE=ANY.
    pub fn with_any_hinfo_ttl(mut self, ttl: u32) -> Self {
        self.any_hinfo_ttl = ttl;
        self
    }

    /// Store RFC 2136 updates here before they are acknowledged (RFC 2136 §3.5).
    pub fn with_update_store(mut self, store: Arc<dyn super::ddns::UpdateStore>) -> Self {
        self.update_store = Some(store);
        self
    }

    pub fn update_store(&self) -> Option<&Arc<dyn super::ddns::UpdateStore>> {
        self.update_store.as_ref()
    }

    pub fn with_transfer_policy(mut self, policy: Arc<TransferPolicy>) -> Self {
        self.transfer_policy = policy;
        self
    }

    pub fn with_secondary_zones(
        mut self,
        specs: Vec<SecondaryZoneSpec>,
        notify_tx: tokio::sync::mpsc::Sender<SecondaryWakeup>,
    ) -> Self {
        self.secondary_zones = Arc::new(specs);
        self.secondary_notify_tx = Some(notify_tx);
        self
    }

    pub fn transfer_policy(&self) -> &TransferPolicy {
        &self.transfer_policy
    }

    pub fn secondary_zones(&self) -> &[SecondaryZoneSpec] {
        &self.secondary_zones
    }

    /// Queue an immediate AXFR/IXFR pull wakeup for a configured secondary zone.
    pub fn trigger_secondary_refresh(&self, origin: &DnsName) -> bool {
        if !self.secondary_zones.iter().any(|s| s.origin == *origin) {
            return false;
        }
        self.secondary_notify_tx.as_ref().is_some_and(|tx| {
            tx.try_send(SecondaryWakeup {
                origin: origin.clone(),
                source: None,
            })
            .is_ok()
        })
    }

    pub fn catalog(&self) -> &ZoneCatalog {
        &self.catalog
    }

    /// Longest matching authoritative zone origin for `name`, if any (`MGMT-017`).
    pub fn zone_origin_for(&self, name: &DnsName) -> Option<DnsName> {
        self.catalog.find_zone_origin(name)
    }

    /// The served snapshot that answers `name`. It is shared, never copied:
    /// the whole query, CNAME and DNAME restarts included, reads this one
    /// revision even if a reload replaces it meanwhile.
    fn zone_for_query(&self, name: &DnsName, rtype: RecordType) -> Option<Arc<Zone>> {
        let zone = self.catalog.find_zone(name)?;
        if rtype == RecordType::DS
            && name == &zone.origin
            && let Some(parent) = self.catalog.find_parent_zone(name)
            && parent.is_delegation_point(name)
        {
            return Some(parent);
        }
        Some(zone)
    }

    /// Process an authoritative query.
    pub fn query(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        dnssec_ok: bool,
    ) -> AuthResult {
        self.query_with_recursion(name, rtype, rclass, dnssec_ok, false)
    }

    /// Process an authoritative query, allowing the caller to fall through
    /// to recursion when parent-side DS data is not locally authoritative.
    pub fn query_with_recursion(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        dnssec_ok: bool,
        recursion_available: bool,
    ) -> AuthResult {
        // Find the authoritative zone for this name
        let zone = match self.zone_for_query(name, rtype) {
            Some(z) => z,
            None => return AuthResult::NotAuthoritative,
        };
        let Some(mut response) =
            self.resolve_in_zone(&zone, name, rtype, rclass, dnssec_ok, recursion_available)
        else {
            return AuthResult::NotAuthoritative;
        };
        if matches!(rtype, RecordType::SVCB | RecordType::HTTPS) && response.header.aa {
            self.add_service_targets(&zone, rtype, rclass, dnssec_ok, &mut response);
        }
        AuthResult::Answer(response)
    }

    /// The answer from `zone`, with the DNSSEC records and the CNAME chain.
    fn resolve_in_zone(
        &self,
        zone: &Zone,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        dnssec_ok: bool,
        recursion_available: bool,
    ) -> Option<Message> {
        let Step {
            message: mut response,
            wildcard,
        } = self.answer_from_zone(zone, name, rtype, rclass, dnssec_ok, recursion_available)?;
        if dnssec_ok {
            add_dnssec_records(zone, name, rtype, &mut response, wildcard.as_ref());
        }
        self.chase_cname_chain(
            zone,
            name,
            rtype,
            rclass,
            dnssec_ok,
            recursion_available,
            &mut response,
        );
        Some(response)
    }

    /// Whether `name` is in `zone` and not in a nested zone of this server.
    fn is_served_from(&self, zone: &Zone, name: &DnsName) -> bool {
        zone.contains_name(name)
            && self.catalog.find_zone_origin(name).as_ref() == Some(&zone.origin)
    }

    /// RFC 9460 §4.1: add what a client looks up next for the targets of SVCB
    /// and HTTPS records that are in the zone: their addresses, and for
    /// AliasMode the records of the same type. A target can be an alias or
    /// come from a wildcard. With DO=1 the signatures come along (§4.3), and
    /// after everything else the proofs for what does not exist.
    fn add_service_targets(
        &self,
        zone: &Zone,
        rtype: RecordType,
        rclass: RecordClass,
        dnssec_ok: bool,
        response: &mut Message,
    ) {
        let mut asked: std::collections::HashSet<(DnsName, RecordType)> = response
            .answers
            .iter()
            .map(|record| (record.name.clone(), record.rtype))
            .collect();
        let mut targets = std::collections::VecDeque::from(service_targets(&response.answers));
        let mut proofs = Vec::new();
        for _ in 0..MAX_SERVICE_TARGETS {
            let Some((target, is_alias)) = targets.pop_front() else {
                break;
            };
            if !self.is_served_from(zone, &target) {
                continue;
            }
            for wanted in [rtype, RecordType::A, RecordType::AAAA] {
                if (wanted == rtype && !is_alias) || !asked.insert((target.clone(), wanted)) {
                    continue;
                }
                let Some(found) =
                    self.resolve_in_zone(zone, &target, wanted, rclass, dnssec_ok, false)
                else {
                    continue;
                };
                if !found.header.aa {
                    continue;
                }
                if response.additional.len() + found.answers.len() > MAX_SERVICE_RECORDS {
                    break;
                }
                if wanted == rtype {
                    targets.extend(service_targets(&found.answers));
                }
                for record in found.answers {
                    if !response.answers.contains(&record) && !response.additional.contains(&record)
                    {
                        response.additional.push(record);
                    }
                }
                for record in found.authority {
                    if is_denial_record(&record) && !proofs.contains(&record) {
                        proofs.push(record);
                    }
                }
            }
        }
        response.additional.extend(proofs);
        response.header.ar_count = response.additional.len() as u16;
    }

    /// RFC 1034 §4.3.2 step 3a: when the answer at QNAME is a CNAME and
    /// QTYPE is not CNAME, copy the CNAME into the answer and restart the
    /// lookup at the canonical name. RFC 6672 §3.2 step C: a DNAME above the
    /// name is copied with the CNAME synthesized from it, and the lookup
    /// restarts at the substituted name whatever the QTYPE ("Go back to step
    /// 1"). Both restarts share one loop and hop bound. The restart stays
    /// inside the zone that
    /// answered QNAME, from the same zone snapshot: a target in another zone
    /// (out of zone, below a delegation or in a nested zone this server loads)
    /// is left to the resolver, which treats data outside the queried zone as
    /// out of bailiwick anyway (RFC 2181 §5.4.1). RFC 6604 §3: the RCODE is
    /// the one of the last lookup in the chain, and AA stays set because this
    /// server is authoritative for QNAME, the first owner in the answer.
    #[allow(clippy::too_many_arguments)]
    fn chase_cname_chain(
        &self,
        zone: &Zone,
        qname: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        dnssec_ok: bool,
        recursion_available: bool,
        response: &mut Message,
    ) {
        if !response.header.aa {
            return;
        }
        let mut visited = std::collections::HashSet::from([qname.clone()]);
        let mut owner = qname.clone();
        let mut step_answers = response.answers.clone();
        for _ in 0..MAX_CNAME_RESTARTS {
            let Some(target) = restart_target(&step_answers, &owner, rtype) else {
                return;
            };
            // A CNAME loop ends the chain with what has been collected.
            if !visited.insert(target.clone())
                || (rtype == RecordType::DS && target == zone.origin)
                || !self.is_served_from(zone, &target)
            {
                return;
            }
            let Some(Step {
                message: mut step,
                wildcard,
            }) =
                self.answer_from_zone(zone, &target, rtype, rclass, dnssec_ok, recursion_available)
            else {
                return;
            };
            // A referral below a zone cut: the resolver follows the CNAME.
            if !step.header.aa {
                return;
            }
            if dnssec_ok {
                add_dnssec_records(zone, &target, rtype, &mut step, wildcard.as_ref());
            }
            response.answers.extend(step.answers.iter().cloned());
            response.header.rcode = step.header.rcode;
            // The authority section is the last lookup's, but the proofs of
            // earlier wildcard expansions in the chain stay (RFC 4035
            // §3.1.3.3): each synthesized CNAME needs its own.
            let earlier = std::mem::replace(&mut response.authority, step.authority);
            for record in earlier {
                if is_denial_record(&record) && !response.authority.contains(&record) {
                    response.authority.push(record);
                }
            }
            for record in step.additional {
                if !response.additional.contains(&record) {
                    response.additional.push(record);
                }
            }
            step_answers = step.answers;
            owner = target;
        }
    }

    fn answer_from_zone(
        &self,
        zone: &Zone,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        dnssec_ok: bool,
        recursion_available: bool,
    ) -> Option<Step> {
        // Verify the name is within the zone
        if !zone.contains_name(name) || rclass != zone.rclass {
            return None;
        }

        // A child zone does not contain its delegation DS. If its parent
        // zone is not loaded, let an available recursive resolver obtain the
        // parent-side answer. With recursion unavailable, the child remains
        // authoritative for the name and returns apex NODATA.
        if rtype == RecordType::DS
            && name == &zone.origin
            && self
                .catalog
                .find_parent_zone(name)
                .is_none_or(|parent| !parent.is_delegation_point(name))
            && recursion_available
        {
            return None;
        }

        // SOA is a synthesized zone property, never an ordinary RRset.
        if rtype == RecordType::SOA && name == &zone.origin {
            return Some(Step::exact(self.build_answer(
                name,
                rtype,
                rclass,
                vec![zone.soa_record()],
                zone,
            )));
        }

        // DS belongs to the parent zone at the delegation owner. Answer it
        // authoritatively before the ordinary delegation path returns a
        // referral; an unsigned delegation is authoritative NODATA instead.
        if rtype == RecordType::DS && name != &zone.origin && zone.is_delegation_point(name) {
            if let Some(ds_rrset) = zone.lookup(name, RecordType::DS) {
                return Some(Step::exact(self.build_answer(
                    name,
                    rtype,
                    rclass,
                    ds_rrset.records.clone(),
                    zone,
                )));
            }
            return Some(Step::exact(self.build_nodata(name, rtype, rclass, zone)));
        }

        // Descend from the apex: a delegation (RFC 1034 §4.3.2 step 3b) or a
        // DNAME above QNAME (RFC 6672 §3.2 step C), whichever comes first.
        match zone.find_cut(name) {
            Some(ZoneCut::Delegation(ns_rrset)) => {
                return Some(Step::exact(
                    self.build_referral(name, rtype, rclass, ns_rrset, zone, dnssec_ok),
                ));
            }
            Some(ZoneCut::Dname(dname_rrset)) => {
                return Some(Step::exact(self.build_dname_answer(
                    name,
                    rtype,
                    rclass,
                    dname_rrset,
                    zone,
                )));
            }
            None => {}
        }

        if rtype == RecordType::ANY
            && let Some(step) = self.answer_any(zone, name, rclass, dnssec_ok)
        {
            return Some(step);
        }

        // Look up exact match. NSEC3 records and their signatures have an
        // owner that does not exist as a name (RFC 5155 §7.2.8).
        if zone.name_exists(name)
            && let Some(rrset) = zone.lookup(name, rtype)
        {
            return Some(Step::exact(self.build_answer(
                name,
                rtype,
                rclass,
                rrset.records.clone(),
                zone,
            )));
        }

        // Check for CNAME at this name
        if rtype != RecordType::CNAME
            && let Some(cname_rrset) = zone.lookup(name, RecordType::CNAME)
        {
            return Some(Step::exact(self.build_answer(
                name,
                rtype,
                rclass,
                cname_rrset.records.clone(),
                zone,
            )));
        }

        // Check if name exists but no records of the requested type (NODATA)
        if zone.name_exists(name) {
            return Some(Step::exact(self.build_nodata(name, rtype, rclass, zone)));
        }

        // RFC 4592 §3.3.3 / RFC 1034 §4.3.3: the wildcard supplies the QTYPE
        // RRset, or its CNAME for any other QTYPE, which the caller then
        // chases like an ordinary CNAME. A wildcard without either, including
        // one that is an empty non-terminal (RFC 4592 §4.9), is NODATA.
        if let Some(source) = zone.wildcard_source(name) {
            let rrset = zone.lookup(&source, rtype).or_else(|| {
                (rtype != RecordType::CNAME)
                    .then(|| zone.lookup(&source, RecordType::CNAME))
                    .flatten()
            });
            let message = match rrset {
                Some(rrset) => {
                    self.build_answer(name, rtype, rclass, synthesize(rrset, name), zone)
                }
                None => self.build_nodata(name, rtype, rclass, zone),
            };
            return Some(Step {
                message,
                wildcard: Some(source),
            });
        }

        // NXDOMAIN — name does not exist
        Some(Step::exact(self.build_nxdomain(name, rtype, rclass, zone)))
    }

    /// RFC 8482: answer QTYPE=ANY with one RRset, or with a synthesized HINFO
    /// (§4.2) that tells the client so. `None` when neither QNAME nor the
    /// wildcard that covers it has records, for the ordinary NODATA or
    /// NXDOMAIN answer.
    fn answer_any(
        &self,
        zone: &Zone,
        name: &DnsName,
        rclass: RecordClass,
        dnssec_ok: bool,
    ) -> Option<Step> {
        let wildcard = if zone.name_exists(name) {
            None
        } else {
            Some(zone.wildcard_source(name)?)
        };
        let owner = wildcard.as_ref().unwrap_or(name);
        if owner != &zone.origin && zone.lookup_any(owner).is_empty() {
            return None;
        }
        // A CNAME is the answer to every type (§4.2). The answer to DO=1 must
        // be signed if the zone is; the DNSSEC pass adds the RRSIG. A zone can
        // have a DNSKEY before it has signatures, and then answers as unsigned.
        let rrset = zone
            .lookup(owner, RecordType::CNAME)
            .or_else(|| {
                dnssec_ok
                    .then(|| smallest_rrset(owner, zone, true))
                    .flatten()
            })
            .or_else(|| match wildcard {
                Some(_) => smallest_rrset(owner, zone, false),
                // §6: a synthesized HINFO must not hide a real one in caches.
                None => zone.lookup(owner, RecordType::HINFO),
            });
        let Some(rrset) = rrset else {
            return Some(Step::exact(self.build_any_hinfo(name, rclass)));
        };
        let records = match wildcard {
            Some(_) => synthesize(rrset, name),
            None => rrset.records.clone(),
        };
        Some(Step {
            message: self.build_answer(name, RecordType::ANY, rclass, records, zone),
            wildcard,
        })
    }

    fn build_answer(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        answers: Vec<ResourceRecord>,
        zone: &Zone,
    ) -> Message {
        // RFC 2181 §9, minimal positive responses: an authoritative positive
        // answer no longer carries the apex NS RRset in the authority section.
        let authority = Vec::new();

        // RFC 1035 specifies A additional processing for MX, NS, and SRV;
        // RFC 3596 extends those lookups to AAAA. RFC 1183 specifies A for
        // AFSDB and A/X25/ISDN for RT. The address may come from a wildcard.
        // Only in-zone names are eligible: a resolver discards the data of
        // another zone (RFC 2181 §5.4.1), and BIND does not send it either.
        let mut additional = Vec::new();
        let mut seen_additional = std::collections::HashSet::new();
        for rr in &answers {
            let mailbox_host;
            let (hostname, types): (&DnsName, &[RecordType]) = match &rr.rdata {
                RData::MX { exchange, .. } | RData::NS(exchange) => {
                    (exchange, &[RecordType::A, RecordType::AAAA])
                }
                RData::SRV(data) if data.target != DnsName::root() => {
                    (&data.target, &[RecordType::A, RecordType::AAAA])
                }
                RData::AFSDB { hostname, .. } => (hostname, &[RecordType::A]),
                RData::RT {
                    intermediate_host, ..
                } => (
                    intermediate_host,
                    &[RecordType::A, RecordType::X25, RecordType::ISDN],
                ),
                // MD, MF and MB (RFC 1035 sections 3.3.3 to 3.3.5).
                RData::Raw {
                    type_code: 3 | 4 | 7,
                    data,
                } => match DnsName::decode_uncompressed(data, 0) {
                    Ok((name, _)) => {
                        mailbox_host = name;
                        (&mailbox_host, &[RecordType::A, RecordType::AAAA])
                    }
                    Err(_) => continue,
                },
                _ => continue,
            };
            // A host below a DNAME has no addresses of its own.
            if !zone.contains_name(hostname) || zone.is_below_dname(hostname) {
                continue;
            }
            for additional_type in types {
                if !seen_additional.insert((hostname.clone(), *additional_type)) {
                    continue;
                }
                if let Some(rrset) = zone.lookup(hostname, *additional_type) {
                    additional.extend(rrset.records.clone());
                } else if zone.find_cut(hostname).is_none()
                    && let Some(source) = zone.wildcard_source(hostname)
                    && let Some(rrset) = zone.lookup(&source, *additional_type)
                {
                    additional.extend(synthesize(rrset, hostname));
                }
            }
        }

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true, // Authoritative
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: answers.len() as u16,
                ns_count: authority.len() as u16,
                ar_count: additional.len() as u16,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers,
            authority,
            additional,
            edns: None,
        }
    }

    fn build_nxdomain(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        zone: &Zone,
    ) -> Message {
        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NxDomain,
                qd_count: 1,
                an_count: 0,
                ns_count: 1,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority: vec![negative_soa_record(zone)],
            additional: vec![],
            edns: None,
        }
    }

    fn build_nodata(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        zone: &Zone,
    ) -> Message {
        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 1,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority: vec![negative_soa_record(zone)],
            additional: vec![],
            edns: None,
        }
    }

    fn build_any_hinfo(&self, name: &DnsName, rclass: RecordClass) -> Message {
        let hinfo = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::HINFO,
            rclass,
            ttl: self.any_hinfo_ttl,
            rdata: RData::HINFO {
                cpu: b"RFC8482".to_vec(),
                os: Vec::new(),
            },
        };
        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: RecordType::ANY,
                qclass: rclass,
            }],
            answers: vec![hinfo],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
    }

    /// RFC 6672 §3.2 step C: copy the DNAME into the answer and add the
    /// CNAME synthesized from it (§2.2): owner QNAME, target QNAME with the
    /// DNAME owner suffix replaced by the DNAME target, TTL of the DNAME
    /// (§3.1). The synthesized CNAME is not signed (§3.1, RFC 4035): with
    /// DO=1 only the DNAME's stored RRSIG is added. A substituted name
    /// longer than 255 octets is YXDOMAIN with the DNAME as its proof (§2.2).
    fn build_dname_answer(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        dname_rrset: &super::zone::RRSet,
        zone: &Zone,
    ) -> Message {
        let dname = dname_rrset.records.clone();
        let target = dname.first().and_then(|record| match &record.rdata {
            RData::Raw { data, .. } => DnsName::decode_uncompressed(data, 0)
                .ok()
                .filter(|(_, consumed)| *consumed == data.len())
                .map(|(target, _)| target),
            _ => None,
        });
        let substituted = target.and_then(|target| name.replace_suffix(&dname_rrset.name, &target));
        let Some(substituted) = substituted else {
            // Stored DNAME RDATA is validated on every write path; a target
            // that does not decode is a server fault, not an answer.
            let mut failure = self.build_answer(name, rtype, rclass, Vec::new(), zone);
            failure.authority.clear();
            failure.additional.clear();
            failure.header.rcode = Rcode::ServFail;
            failure.header.aa = false;
            failure.header.ns_count = 0;
            failure.header.ar_count = 0;
            return failure;
        };
        let Ok(substituted) = substituted else {
            let mut overflow = self.build_answer(name, rtype, rclass, dname, zone);
            overflow.header.rcode = Rcode::YxDomain;
            return overflow;
        };
        let mut answers = dname;
        answers.push(ResourceRecord {
            name: name.clone(),
            rtype: RecordType::CNAME,
            rclass: zone.rclass,
            ttl: dname_rrset.ttl,
            rdata: RData::CNAME(substituted),
        });
        self.build_answer(name, rtype, rclass, answers, zone)
    }

    fn build_referral(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        ns_rrset: &super::zone::RRSet,
        zone: &Zone,
        dnssec_ok: bool,
    ) -> Message {
        let mut authority = ns_rrset.records.clone();
        if dnssec_ok {
            if let Some(ds_rrset) = zone.lookup(&ns_rrset.name, RecordType::DS) {
                authority.extend(ds_rrset.records.clone());
            } else if zone.lookup(&zone.origin, RecordType::DNSKEY).is_some() {
                let denial_records = zone.denial_candidates(&ns_rrset.name);
                if let Some(proofs) = crate::dnssec::denial::select_denial_proofs(
                    &ns_rrset.name,
                    RecordType::DS,
                    false,
                    &denial_records,
                ) {
                    authority.extend(proofs);
                }
            }
        }

        // RFC 9471 §3: all the glue that this zone has. Glue of name servers
        // inside the delegated zone goes first, so that a message that is
        // too large loses the other glue before it.
        let (in_domain, sibling): (Vec<&DnsName>, Vec<&DnsName>) = ns_rrset
            .records
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::NS(server) if zone.contains_name(server) && !zone.is_below_dname(server) => {
                    Some(server)
                }
                _ => None,
            })
            .partition(|server| server.is_subdomain_of(&ns_rrset.name));
        let additional: Vec<ResourceRecord> = in_domain
            .into_iter()
            .chain(sibling)
            .flat_map(|server| {
                [RecordType::A, RecordType::AAAA]
                    .into_iter()
                    .filter_map(|rtype| zone.lookup(server, rtype))
            })
            .flat_map(|rrset| rrset.records.iter().cloned())
            .collect();

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false, // Not authoritative — this is a referral
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: authority.len() as u16,
                ar_count: additional.len() as u16,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority,
            additional,
            edns: None,
        }
    }
}

/// Targets of SVCB and HTTPS records looked up for one answer, the ones that
/// AliasMode records lead to included (RFC 9460 §2.4.2 asks for a limit).
const MAX_SERVICE_TARGETS: usize = 16;

/// Records of those targets in one answer, without the denial proofs.
const MAX_SERVICE_RECORDS: usize = 256;

/// Upper bound on lookups restarted at a CNAME target (RFC 1034 §4.3.2
/// step 3a). With the initial lookup, an answer holds at most nine CNAME
/// RRsets plus the final RRset; a longer chain is returned as far as this
/// bound and the resolver continues from its last target.
const MAX_CNAME_RESTARTS: usize = 8;

/// The name to restart at after one lookup at `owner`, if its answers are
/// a CNAME RRset at `owner` (plus signatures) or a DNAME above `owner` with
/// the CNAME synthesized from it. A stored CNAME is not followed for QTYPE
/// CNAME, ANY, RRSIG or NSEC: RRSIG and NSEC may sit at a CNAME owner (RFC
/// 4035 §2.5, RFC 2181 §10.1), so a query for them asks about the owner
/// itself. A DNAME substitution restarts for every QTYPE (RFC 6672 §3.2
/// step C: "Go back to step 1").
fn restart_target(
    answers: &[ResourceRecord],
    owner: &DnsName,
    rtype: RecordType,
) -> Option<DnsName> {
    let data: Vec<&ResourceRecord> = answers
        .iter()
        .filter(|record| !matches!(record.rtype, RecordType::RRSIG | RecordType::NSEC))
        .collect();
    let (cname, substituted) = match data.as_slice() {
        [dname, cname]
            if dname.rtype == DNAME
                && &dname.name != owner
                && owner.is_subdomain_of(&dname.name) =>
        {
            (*cname, true)
        }
        [cname] => (*cname, false),
        _ => return None,
    };
    if cname.rtype != RecordType::CNAME || &cname.name != owner {
        return None;
    }
    if !substituted
        && matches!(
            rtype,
            RecordType::CNAME | RecordType::ANY | RecordType::RRSIG | RecordType::NSEC
        )
    {
        return None;
    }
    match &cname.rdata {
        RData::CNAME(target) => Some(target.clone()),
        _ => None,
    }
}

/// The names that the SVCB or HTTPS records in `answers` point to, the most
/// preferred first, and whether they are AliasMode targets. RFC 9460 §2.4.1:
/// next to an AliasMode record the ServiceMode records do not count.
/// §2.5: "." is the owner itself in ServiceMode, and no service in AliasMode.
fn service_targets(answers: &[ResourceRecord]) -> Vec<(DnsName, bool)> {
    let mut records: Vec<(u16, &DnsName, &DnsName)> = answers
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::SVCB(data) | RData::HTTPS(data) => {
                Some((data.priority, &data.target, &record.name))
            }
            _ => None,
        })
        .collect();
    records.sort_by_key(|(priority, ..)| *priority);
    let is_alias = records.first().is_some_and(|(priority, ..)| *priority == 0);
    records
        .into_iter()
        .filter(|(priority, ..)| (*priority == 0) == is_alias)
        .filter_map(|(_, target, owner)| {
            if *target != DnsName::root() {
                Some((target.clone(), is_alias))
            } else {
                (!is_alias).then(|| (owner.clone(), false))
            }
        })
        .collect()
}

/// Add the DNSSEC records of one lookup: denial proofs for a negative answer,
/// the stored RRSIGs covering every RRset in the message, and for an answer
/// synthesized from `wildcard` the expanded RRSIGs (owner QNAME, the stored
/// labels field) and the NSEC or NSEC3 proving that no closer match exists
/// (RFC 4035 §3.1.3.3, RFC 5155 §7.2.6).
fn add_dnssec_records(
    zone: &Zone,
    name: &DnsName,
    rtype: RecordType,
    response: &mut Message,
    wildcard: Option<&DnsName>,
) {
    let is_referral = !response.header.aa
        && response
            .authority
            .iter()
            .any(|record| record.rtype == RecordType::NS);
    let negative = !is_referral
        && response.answers.is_empty()
        && matches!(response.header.rcode, Rcode::NoError | Rcode::NxDomain);
    if negative {
        let denial_records = zone.denial_candidates(name);
        if response.header.rcode == Rcode::NxDomain
            && crate::dnssec::denial::nsec3_matches(name, &denial_records)
        {
            // RFC 5155 §7.2.9: a hash collision, or an NSEC3 record that
            // stayed when its name was removed.
            response.header.rcode = Rcode::ServFail;
            response.header.aa = false;
            response.authority.clear();
            return;
        }
        if let Some(proofs) = crate::dnssec::denial::select_denial_proofs(
            name,
            rtype,
            response.header.rcode == Rcode::NxDomain,
            &denial_records,
        ) {
            response.authority.extend(proofs);
        }
    } else if let Some(source) = wildcard
        && !response.answers.is_empty()
    {
        let encloser = DnsName::from_labels(&source.labels()[1..])
            .expect("a suffix of a validated in-zone DNS name remains valid");
        let denial_records = zone.denial_candidates(name);
        if let Some(proofs) =
            crate::dnssec::denial::select_wildcard_answer_proofs(name, &encloser, &denial_records)
        {
            response.authority.extend(proofs);
        }
    }
    append_signatures(
        zone,
        &mut response.answers,
        wildcard.map(|source| (name, source)),
    );
    append_signatures(zone, &mut response.authority, None);
    append_signatures(zone, &mut response.additional, None);
    cap_denial_ttls(zone, &mut response.answers);
    cap_denial_ttls(zone, &mut response.authority);
}

/// RFC 9077 §3: the TTL of a returned NSEC or NSEC3 RR, and of the RRSIG
/// over it, is the lesser of the SOA MINIMUM and the SOA TTL. Stored TTLs
/// are only ever lowered, never raised.
fn cap_denial_ttls(zone: &Zone, records: &mut [ResourceRecord]) {
    let cap = zone.soa_ttl.min(zone.soa.minimum);
    for record in records.iter_mut().filter(|record| is_denial_record(record)) {
        record.ttl = record.ttl.min(cap);
    }
}

/// The smallest RRset at `owner`, for `signed` among those with an RRSIG.
/// DNSSEC records come last: an NSEC record says nothing to who asks for ANY.
fn smallest_rrset<'a>(
    owner: &DnsName,
    zone: &'a Zone,
    signed: bool,
) -> Option<&'a crate::auth::zone::RRSet> {
    let signatures = zone
        .lookup(owner, RecordType::RRSIG)
        .map_or(&[][..], |rrset| &rrset.records[..]);
    zone.lookup_any(owner)
        .into_iter()
        .filter(|rrset| !matches!(rrset.rtype, RecordType::RRSIG | RecordType::OPT))
        .filter(|rrset| {
            !signed
                || signatures.iter().any(|signature| {
                    let RData::Raw { data, .. } = &signature.rdata else {
                        return false;
                    };
                    RrsigData::from_rdata(data)
                        .is_some_and(|parsed| parsed.type_covered == u16::from(rrset.rtype))
                })
        })
        .min_by_key(|rrset| {
            let size = rrset
                .records
                .iter()
                .map(|record| {
                    let mut owner_wire = Vec::new();
                    record.name.encode(&mut owner_wire);
                    let mut rdata_wire = Vec::new();
                    record.rdata.encode(&mut rdata_wire);
                    owner_wire.len() + 10 + rdata_wire.len()
                })
                .sum::<usize>();
            let dnssec = matches!(
                rrset.rtype,
                RecordType::NSEC | RecordType::NSEC3 | RecordType::DNSKEY
            );
            (dnssec, size, u16::from(rrset.rtype))
        })
}

/// Append the stored RRSIGs covering each RRset in `records`, once per
/// RRset. With `synthesized = (qname, wildcard)`, the RRsets at QNAME were
/// expanded from the wildcard: their RRSIGs are the wildcard's, with the
/// owner replaced and the labels field kept (RFC 4035 §3.1.3.3, RFC 4034
/// §3.1.3).
fn append_signatures(
    zone: &Zone,
    records: &mut Vec<ResourceRecord>,
    synthesized: Option<(&DnsName, &DnsName)>,
) {
    let mut rrsets: Vec<(DnsName, RecordType)> = Vec::new();
    for record in records
        .iter()
        .filter(|rr| rr.rtype != RecordType::RRSIG && rr.rtype != RecordType::OPT)
    {
        if !rrsets
            .iter()
            .any(|(owner, rtype)| *owner == record.name && *rtype == record.rtype)
        {
            rrsets.push((record.name.clone(), record.rtype));
        }
    }
    let mut signatures = Vec::new();
    for (owner, covered_type) in rrsets {
        let source = match synthesized {
            Some((qname, wildcard)) if *qname == owner => Some(wildcard.clone()),
            // An additional address that comes from a wildcard.
            _ => zone.wildcard_source(&owner),
        };
        let source = source.as_ref().unwrap_or(&owner);
        let Some(rrset) = zone.lookup(source, RecordType::RRSIG) else {
            continue;
        };
        signatures.extend(rrset.records.iter().filter_map(|signature| {
            let RData::Raw { data, .. } = &signature.rdata else {
                return None;
            };
            let parsed = RrsigData::from_rdata(data)?;
            if parsed.type_covered != u16::from(covered_type) {
                return None;
            }
            let mut signature = signature.clone();
            signature.name = owner.clone();
            if covered_type == RecordType::SOA
                && let Some(soa) = records
                    .iter()
                    .find(|record| record.name == owner && record.rtype == RecordType::SOA)
            {
                signature.ttl = signature.ttl.min(soa.ttl);
            }
            Some(signature)
        }));
    }
    records.extend(signatures);
}

fn negative_soa_record(zone: &Zone) -> ResourceRecord {
    let mut soa = zone.soa_record();
    // RFC 2308 §§3 and 5 define the negative-cache lifetime as
    // min(SOA.MINIMUM, SOA RR TTL), carried in the authority SOA TTL.
    soa.ttl = soa.ttl.min(zone.soa.minimum);
    soa
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::zone_parser::parse_zone_str;

    fn test_engine() -> AuthEngine {
        let zone_content = r#"
$TTL 3600
@   IN  SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 300
@   IN  NS  ns1.example.com.
@   IN  NS  ns2.example.com.
@   IN  A   93.184.216.34
www IN  A   93.184.216.34
www IN  A   93.184.216.35
mail IN A   93.184.216.36
@   IN  MX  10 mail.example.com.
alias IN CNAME www.example.com.
*.wild IN A 1.2.3.4
ns1 IN  A   192.0.2.1
ns2 IN  A   192.0.2.2
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        let catalog = ZoneCatalog::new();
        catalog.insert(zone);

        AuthEngine::new(catalog)
    }

    #[test]
    fn test_exact_match() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert!(msg.header.aa);
                assert_eq!(msg.answers.len(), 2);
            }
            AuthResult::NotAuthoritative => panic!("Expected authoritative answer"),
        }
    }

    #[test]
    fn rfc1035_mailbox_records_bring_the_address_of_their_host() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ IN SOA ns hostmaster 1 3600 900 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\nns IN AAAA 2001:db8::53\nm MB ns\nm MD ns\nm MF ns\nm MG ns\nm MR ns\nm MINFO ns ns\nx MB ns.example.net.\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        for (owner, code, addresses) in [
            ("m", 7, 2),
            ("m", 3, 2),
            ("m", 4, 2),
            ("m", 8, 0),
            ("m", 9, 0),
            ("m", 14, 0),
            ("x", 7, 0),
        ] {
            let name = DnsName::from_str(&format!("{owner}.example.com.")).unwrap();
            let AuthResult::Answer(response) =
                engine.query(&name, RecordType::from(code), RecordClass::IN, false)
            else {
                panic!("expected an authoritative answer");
            };
            assert_eq!(response.answers.len(), 1, "{owner} {code}");
            assert_eq!(response.additional.len(), addresses, "{owner} {code}");
        }
    }

    #[test]
    fn rfc1183_afsdb_answer_includes_in_zone_a_additional_processing() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns.example.com.\nns IN A 192.0.2.53\ncell IN AFSDB 1 server.example.com.\nserver IN A 192.0.2.80\nserver IN AAAA 2001:db8::80\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);

        let AuthResult::Answer(response) = engine.query(
            &DnsName::from_str("cell.example.com.").unwrap(),
            RecordType::AFSDB,
            RecordClass::IN,
            false,
        ) else {
            panic!("expected authoritative AFSDB answer");
        };
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].rtype, RecordType::AFSDB);
        assert_eq!(
            response.additional.len(),
            1,
            "AFSDB requests A-only additional processing"
        );
        assert_eq!(response.additional[0].rtype, RecordType::A);
        assert_eq!(
            response.additional[0].name.to_dotted(),
            "server.example.com."
        );
        assert_eq!(
            response.additional[0].rdata,
            RData::A("192.0.2.80".parse().unwrap())
        );
    }

    #[test]
    fn rfc1183_rt_additional_processing_includes_only_in_zone_a_x25_and_isdn() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns.example.com.\nns IN A 192.0.2.53\nservice IN RT 2 relay.example.com.\nservice IN RT 10 relay.example.com.\nrelay IN A 192.0.2.80\nrelay IN AAAA 2001:db8::80\nrelay IN X25 \"311061700956\"\nrelay IN ISDN 150862028003217 004\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);

        let AuthResult::Answer(response) = engine.query(
            &DnsName::from_str("service.example.com.").unwrap(),
            RecordType::RT,
            RecordClass::IN,
            false,
        ) else {
            panic!("expected authoritative RT answer");
        };
        assert_eq!(response.answers.len(), 2);
        assert_eq!(
            response.additional.len(),
            3,
            "duplicate RT targets are coalesced"
        );
        assert_eq!(
            response
                .additional
                .iter()
                .map(|rr| rr.rtype)
                .collect::<Vec<_>>(),
            [RecordType::A, RecordType::X25, RecordType::ISDN]
        );
        assert!(
            response
                .additional
                .iter()
                .all(|rr| rr.name == DnsName::from_str("relay.example.com.").unwrap())
        );
    }

    #[test]
    fn rfc1035_and_rfc3596_ns_mx_srv_additional_processing_includes_a_and_aaaa() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns.example.com.\nns IN A 192.0.2.53\nns IN AAAA 2001:db8::53\nmail IN MX 10 relay.example.com.\n_sip._tcp IN SRV 1 2 5060 relay.example.com.\n_unavailable._tcp IN SRV 0 0 0 .\nrelay IN A 192.0.2.80\nrelay IN AAAA 2001:db8::80\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);

        for (owner, rtype, target) in [
            ("example.com.", RecordType::NS, "ns.example.com."),
            ("mail.example.com.", RecordType::MX, "relay.example.com."),
            (
                "_sip._tcp.example.com.",
                RecordType::SRV,
                "relay.example.com.",
            ),
        ] {
            let AuthResult::Answer(response) = engine.query(
                &DnsName::from_str(owner).unwrap(),
                rtype,
                RecordClass::IN,
                false,
            ) else {
                panic!("expected authoritative {rtype} answer");
            };
            assert_eq!(response.answers[0].rtype, rtype);
            assert_eq!(response.additional.len(), 2, "{rtype} target {target}");
            assert_eq!(
                response
                    .additional
                    .iter()
                    .map(|rr| rr.rtype)
                    .collect::<Vec<_>>(),
                [RecordType::A, RecordType::AAAA]
            );
            assert!(
                response
                    .additional
                    .iter()
                    .all(|rr| { rr.name == DnsName::from_str(target).unwrap() })
            );
        }

        let AuthResult::Answer(root_target) = engine.query(
            &DnsName::from_str("_unavailable._tcp.example.com.").unwrap(),
            RecordType::SRV,
            RecordClass::IN,
            false,
        ) else {
            panic!("expected authoritative SRV answer");
        };
        assert!(root_target.additional.is_empty());
    }

    /// RFC 3596 §3: the relevant addresses the zone has, also when the target
    /// takes them from a wildcard (RFC 4592 §3.3).
    #[test]
    fn rfc3596_additional_addresses_can_come_from_a_wildcard() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let mut zone = parse_zone_str(
            "$TTL 300\n@ IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n*.hosts IN A 192.0.2.80\n*.hosts IN AAAA 2001:db8::80\nnone.hosts IN TXT x\n_sip._tcp IN SRV 1 2 5060 a.hosts\nmail IN MX 10 none.hosts\nmail IN MX 20 below.none.hosts\n",
            &origin,
        )
        .unwrap();
        let mut signature = vec![0; 40];
        signature[1] = 1; // covers A
        signature[3] = 3; // labels
        signature[18] = 0; // signer: the root
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("*.hosts.example.com.").unwrap(),
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: signature,
            },
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let additional = |owner: &str, rtype, dnssec_ok| {
            let name = DnsName::from_str(owner).unwrap();
            match engine.query(&name, rtype, RecordClass::IN, dnssec_ok) {
                AuthResult::Answer(response) => response
                    .additional
                    .iter()
                    .map(|rr| (rr.name.to_dotted(), rr.rtype))
                    .collect::<Vec<_>>(),
                AuthResult::NotAuthoritative => panic!("not authoritative"),
            }
        };
        let target = |rtype| ("a.hosts.example.com.".to_string(), rtype);
        assert_eq!(
            additional("_sip._tcp.example.com.", RecordType::SRV, false),
            [target(RecordType::A), target(RecordType::AAAA)]
        );
        assert_eq!(
            additional("_sip._tcp.example.com.", RecordType::SRV, true),
            [
                target(RecordType::A),
                target(RecordType::AAAA),
                target(RecordType::RRSIG)
            ]
        );
        // A name that exists hides the wildcard, for itself and below it.
        assert_eq!(additional("mail.example.com.", RecordType::MX, false), []);
    }

    /// RFC 9460 §4.1: what a client looks up next comes with the answer, for
    /// targets in the zone.
    #[test]
    fn rfc9460_answers_bring_the_records_of_their_targets() {
        let zone = |origin: &str, text: &str| {
            parse_zone_str(text, &DnsName::from_str(origin).unwrap()).unwrap()
        };
        let catalog = ZoneCatalog::new();
        catalog.insert(zone(
            "example.com.",
            "$TTL 300\n@ IN SOA ns hostmaster 1 3600 900 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n\
             @ IN HTTPS 0 pool\n\
             pool IN HTTPS 2 second\npool IN HTTPS 1 .\npool IN HTTPS 3 first\npool IN A 192.0.2.1\n\
             first IN A 192.0.2.2\nsecond IN CNAME real\nreal IN AAAA 2001:db8::3\n\
             mixed IN HTTPS 0 first\nmixed IN HTTPS 1 pool\n\
             other IN SVCB 0 pool\n\
             gone IN HTTPS 0 .\n\
             *.wild IN HTTPS 1 .\n*.wild IN A 192.0.2.4\n\
             loop IN HTTPS 0 loop2\nloop2 IN HTTPS 0 loop\n\
             away IN HTTPS 1 www.example.net.\naway IN HTTPS 1 a.sub\naway IN HTTPS 1 a.nested\n\
             away IN HTTPS 1 missing\nsub IN NS ns.sub\nns.sub IN A 192.0.2.5\na.sub IN A 192.0.2.6\n\
             chain IN CNAME @\n",
        ));
        catalog.insert(zone(
            "nested.example.com.",
            "$TTL 300\n@ IN SOA ns hostmaster 1 3600 900 604800 300\n@ IN NS ns\nns IN A 192.0.2.54\na IN A 192.0.2.7\n",
        ));
        let engine = AuthEngine::new(catalog);
        let pool = [
            "pool A 192.0.2.1",
            "second CNAME real.example.com.",
            "real AAAA 2001:db8::3",
            "first A 192.0.2.2",
        ];
        let through_pool = ["pool HTTPS", "pool HTTPS", "pool HTTPS"]
            .into_iter()
            .chain(pool)
            .collect::<Vec<_>>();
        for (owner, rtype, expected) in [
            ("pool", RecordType::HTTPS, pool.to_vec()),
            ("@", RecordType::HTTPS, through_pool.clone()),
            ("chain", RecordType::HTTPS, through_pool),
            ("mixed", RecordType::HTTPS, vec!["first A 192.0.2.2"]),
            // SVCB leads to SVCB records only.
            ("other", RecordType::SVCB, vec!["pool A 192.0.2.1"]),
            ("gone", RecordType::HTTPS, vec![]),
            ("a.wild", RecordType::HTTPS, vec!["a.wild A 192.0.2.4"]),
            ("loop", RecordType::HTTPS, vec!["loop2 HTTPS"]),
            ("away", RecordType::HTTPS, vec![]),
            ("pool", RecordType::A, vec![]),
        ] {
            let name = match owner {
                "@" => "example.com.".to_string(),
                owner => format!("{owner}.example.com."),
            };
            let name = DnsName::from_str(&name).unwrap();
            let AuthResult::Answer(response) = engine.query(&name, rtype, RecordClass::IN, false)
            else {
                panic!("expected an authoritative answer");
            };
            let additional: Vec<String> = response
                .additional
                .iter()
                .map(|rr| {
                    let owner = rr.name.to_dotted().replace(".example.com.", "");
                    match &rr.rdata {
                        RData::A(address) => format!("{owner} A {address}"),
                        RData::AAAA(address) => format!("{owner} AAAA {address}"),
                        RData::CNAME(target) => format!("{owner} CNAME {}", target.to_dotted()),
                        _ => format!("{owner} {}", rr.rtype),
                    }
                })
                .collect();
            assert_eq!(additional, expected, "{owner} {rtype}");
            assert_eq!(usize::from(response.header.ar_count), additional.len());
        }
    }

    #[test]
    fn rfc9460_target_records_are_bounded() {
        let mut text = "$TTL 300\n@ IN SOA ns hostmaster 1 3600 900 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n".to_string();
        for i in 1..=40 {
            text += &format!("@ IN HTTPS {i} t{i}\nt{i} IN A 192.0.2.{i}\n");
            text += &format!("c{i} IN HTTPS 0 c{}\n", i + 1);
        }
        for i in 1..=300 {
            text += &format!("big IN A 10.0.{}.{}\n", i / 256, i % 256);
        }
        text += "large IN HTTPS 1 big\n";
        let origin = DnsName::from_str("example.com.").unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(parse_zone_str(&text, &origin).unwrap());
        let engine = AuthEngine::new(catalog);
        for (owner, count) in [
            ("", MAX_SERVICE_TARGETS),
            ("c1.", MAX_SERVICE_TARGETS),
            ("large.", 0),
        ] {
            let name = DnsName::from_str(&format!("{owner}example.com.")).unwrap();
            let AuthResult::Answer(response) =
                engine.query(&name, RecordType::HTTPS, RecordClass::IN, false)
            else {
                panic!("expected an authoritative answer");
            };
            assert_eq!(response.additional.len(), count, "{owner}");
        }
    }

    #[test]
    fn test_nxdomain() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("nonexistent.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NxDomain);
                assert!(msg.header.aa);
                // Should have SOA in authority
                assert_eq!(msg.authority.len(), 1);
                assert_eq!(msg.authority[0].rtype, RecordType::SOA);
            }
            AuthResult::NotAuthoritative => panic!("Expected NXDOMAIN"),
        }
    }

    #[test]
    fn test_nodata() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::MX, // No MX for www
            RecordClass::IN,
            false,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert!(msg.header.aa);
                assert_eq!(msg.answers.len(), 0);
                assert_eq!(msg.authority.len(), 1); // SOA
            }
            AuthResult::NotAuthoritative => panic!("Expected NODATA"),
        }
    }

    #[test]
    fn negative_soa_ttls_are_capped_by_minimum_and_soa_ttl() {
        for (soa_ttl, minimum, expected_ttl) in [(3600, 300, 300), (180, 600, 180)] {
            let origin = DnsName::from_str("example.com.").unwrap();
            let zone_text = format!(
                "$TTL {soa_ttl}\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 {minimum}\n@ NS ns.example.com.\n@ RRSIG SOA 15 2 3600 20280101000000 20270101000000 12345 example.com. AQID\nns A 192.0.2.53\n"
            );
            let zone = parse_zone_str(&zone_text, &origin).unwrap();
            let engine = AuthEngine::new({
                let catalog = ZoneCatalog::new();
                catalog.insert(zone);
                catalog
            });

            for (owner, qtype, rcode) in [
                ("absent.example.com.", RecordType::A, Rcode::NxDomain),
                ("ns.example.com.", RecordType::AAAA, Rcode::NoError),
            ] {
                let AuthResult::Answer(response) = engine.query(
                    &DnsName::from_str(owner).unwrap(),
                    qtype,
                    RecordClass::IN,
                    true,
                ) else {
                    panic!("expected authoritative negative response for {owner} {qtype}");
                };
                assert_eq!(response.header.rcode, rcode);
                assert!(response.header.aa);
                let soa = response
                    .authority
                    .iter()
                    .find(|record| record.rtype == RecordType::SOA)
                    .expect("negative response includes SOA");
                assert_eq!(soa.ttl, expected_ttl, "{owner} {qtype}");
                let soa_signature = response
                    .authority
                    .iter()
                    .find(|record| record.rtype == RecordType::RRSIG)
                    .expect("signed negative response includes SOA RRSIG");
                assert_eq!(
                    soa_signature.ttl, expected_ttl,
                    "SOA RRSIG for {owner} {qtype}"
                );
            }
        }
    }

    #[test]
    fn test_cname() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("alias.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                // RFC 1034 §4.3.2 step 3a: the in-zone target RRset follows.
                assert_eq!(
                    msg.answers.iter().map(|rr| rr.rtype).collect::<Vec<_>>(),
                    [RecordType::CNAME, RecordType::A, RecordType::A]
                );
            }
            AuthResult::NotAuthoritative => panic!("Expected CNAME answer"),
        }
    }

    // ---- RFC 1034 §4.3.2 step 3a: in-zone CNAME chains ----

    fn chase_zone_text() -> String {
        let mut text = String::from(
            "$TTL 300
@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 60
@ NS ns.example.com.
ns A 192.0.2.53
@ A 192.0.2.10
@ MX 10 mail.example.com.
mail A 192.0.2.25
www CNAME example.com.
two CNAME hop.example.com.
hop CNAME example.com.
nodata CNAME ns.example.com.
dangling CNAME missing.example.com.
loop-a CNAME loop-b.example.com.
loop-b CNAME loop-a.example.com.
self CNAME self.example.com.
external CNAME target.example.net.
deleg CNAME host.child.example.com.
child NS ns.child.example.com.
nested-alias CNAME www.nested.example.com.
*.wild CNAME www.example.com.
",
        );
        for index in 0..20 {
            text.push_str(&format!(
                "chain{index} CNAME chain{}.example.com.\n",
                index + 1
            ));
        }
        text.push_str("chain20 A 192.0.2.20\n");
        text
    }

    fn chase_engine() -> AuthEngine {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(&chase_zone_text(), &origin).unwrap();
        let nested_origin = DnsName::from_str("nested.example.com.").unwrap();
        let nested = parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 60\n@ NS ns.example.com.\nwww A 198.51.100.7\n",
            &nested_origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        catalog.insert(nested);
        AuthEngine::new(catalog)
    }

    fn chase(engine: &AuthEngine, name: &str, rtype: RecordType, dnssec_ok: bool) -> Message {
        let AuthResult::Answer(response) = engine.query(
            &DnsName::from_str(name).unwrap(),
            rtype,
            RecordClass::IN,
            dnssec_ok,
        ) else {
            panic!("{name} {rtype} must be answered authoritatively");
        };
        response
    }

    fn answer_chain(response: &Message) -> Vec<(String, RecordType, String)> {
        response
            .answers
            .iter()
            .map(|rr| {
                let data = match &rr.rdata {
                    RData::CNAME(target) => target.to_dotted(),
                    RData::A(address) => address.to_string(),
                    RData::MX { exchange, .. } => exchange.to_dotted(),
                    _ => String::new(),
                };
                (rr.name.to_dotted(), rr.rtype, data)
            })
            .collect()
    }

    fn cname(owner: &str, target: &str) -> (String, RecordType, String) {
        (owner.into(), RecordType::CNAME, target.into())
    }

    fn a(owner: &str, address: &str) -> (String, RecordType, String) {
        (owner.into(), RecordType::A, address.into())
    }

    #[test]
    fn rfc1034_in_zone_cname_is_followed_to_the_target_rrset() {
        let engine = chase_engine();
        let response = chase(&engine, "www.example.com.", RecordType::A, false);
        assert!(response.header.aa);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            answer_chain(&response),
            [
                cname("www.example.com.", "example.com."),
                a("example.com.", "192.0.2.10")
            ]
        );
        assert_eq!(response.questions[0].name.to_dotted(), "www.example.com.");
        assert!(
            response
                .authority
                .iter()
                .all(|rr| rr.rtype == RecordType::NS)
        );
        // Additional processing applies to the RRset found at the target.
        let mx = chase(&engine, "www.example.com.", RecordType::MX, false);
        assert_eq!(
            answer_chain(&mx),
            [
                cname("www.example.com.", "example.com."),
                (
                    "example.com.".into(),
                    RecordType::MX,
                    "mail.example.com.".into()
                )
            ]
        );
        assert_eq!(
            mx.additional
                .iter()
                .map(|rr| (rr.name.to_dotted(), rr.rtype))
                .collect::<Vec<_>>(),
            [("mail.example.com.".to_string(), RecordType::A)]
        );
    }

    #[test]
    fn rfc1034_two_hop_chain_carries_every_cname_in_order() {
        let response = chase(&chase_engine(), "two.example.com.", RecordType::A, false);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            answer_chain(&response),
            [
                cname("two.example.com.", "hop.example.com."),
                cname("hop.example.com.", "example.com."),
                a("example.com.", "192.0.2.10")
            ]
        );
    }

    #[test]
    fn rfc2308_chain_ending_in_nodata_carries_the_chain_and_negative_soa() {
        let response = chase(
            &chase_engine(),
            "nodata.example.com.",
            RecordType::MX,
            false,
        );
        assert!(response.header.aa);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            answer_chain(&response),
            [cname("nodata.example.com.", "ns.example.com.")]
        );
        assert_eq!(response.authority.len(), 1);
        assert_eq!(response.authority[0].rtype, RecordType::SOA);
        // RFC 2308 §5: min(SOA TTL, SOA.MINIMUM).
        assert_eq!(response.authority[0].ttl, 60);
    }

    #[test]
    fn rfc6604_chain_ending_in_a_missing_in_zone_name_is_nxdomain() {
        let response = chase(
            &chase_engine(),
            "dangling.example.com.",
            RecordType::A,
            false,
        );
        // RFC 6604 §3: RCODE from the last name; AA because the server is
        // authoritative for QNAME, the first owner in the answer.
        assert!(response.header.aa);
        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert_eq!(
            answer_chain(&response),
            [cname("dangling.example.com.", "missing.example.com.")]
        );
        assert_eq!(response.authority.len(), 1);
        assert_eq!(response.authority[0].rtype, RecordType::SOA);
        assert_eq!(response.authority[0].ttl, 60);
    }

    #[test]
    fn cname_loops_end_with_the_chain_collected_so_far() {
        // A broken loop guard must fail this test, not hang the suite.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let engine = chase_engine();
            let pair = chase(&engine, "loop-a.example.com.", RecordType::A, false);
            let own = chase(&engine, "self.example.com.", RecordType::A, false);
            let _ = sender.send((pair, own));
        });
        let (pair, own) = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a CNAME loop must terminate");
        assert_eq!(pair.header.rcode, Rcode::NoError);
        assert_eq!(
            answer_chain(&pair),
            [
                cname("loop-a.example.com.", "loop-b.example.com."),
                cname("loop-b.example.com.", "loop-a.example.com.")
            ]
        );
        assert_eq!(own.header.rcode, Rcode::NoError);
        assert_eq!(
            answer_chain(&own),
            [cname("self.example.com.", "self.example.com.")]
        );
    }

    #[test]
    fn long_chains_stop_after_the_restart_bound() {
        let response = chase(&chase_engine(), "chain0.example.com.", RecordType::A, false);
        assert_eq!(response.header.rcode, Rcode::NoError);
        let chain = answer_chain(&response);
        assert_eq!(chain.len(), MAX_CNAME_RESTARTS + 1);
        assert!(
            chain
                .iter()
                .all(|(_, rtype, _)| *rtype == RecordType::CNAME)
        );
        assert_eq!(
            chain.last().unwrap(),
            &cname("chain8.example.com.", "chain9.example.com.")
        );
        // The bound keeps the wire response small.
        let wire = response.encode();
        assert!(wire.len() < 512, "{}", wire.len());
        // A chain within the bound reaches its data.
        let within = chase(
            &chase_engine(),
            "chain12.example.com.",
            RecordType::A,
            false,
        );
        let within = answer_chain(&within);
        assert_eq!(within.len(), 9);
        assert_eq!(
            within.last().unwrap(),
            &a("chain20.example.com.", "192.0.2.20")
        );
    }

    #[test]
    fn targets_outside_the_zone_or_below_a_cut_return_the_cname_only() {
        let engine = chase_engine();
        for (owner, target) in [
            ("external.example.com.", "target.example.net."),
            ("deleg.example.com.", "host.child.example.com."),
            ("nested-alias.example.com.", "www.nested.example.com."),
        ] {
            let response = chase(&engine, owner, RecordType::A, false);
            assert!(response.header.aa, "{owner}");
            assert_eq!(response.header.rcode, Rcode::NoError, "{owner}");
            assert_eq!(answer_chain(&response), [cname(owner, target)], "{owner}");
            assert!(
                response
                    .authority
                    .iter()
                    .all(|rr| rr.rtype == RecordType::NS && rr.name.to_dotted() == "example.com."),
                "{owner}"
            );
        }
    }

    #[test]
    fn cname_and_any_queries_are_not_chased() {
        let engine = chase_engine();
        let response = chase(&engine, "www.example.com.", RecordType::CNAME, false);
        assert_eq!(
            answer_chain(&response),
            [cname("www.example.com.", "example.com.")]
        );
        let any = chase(&engine, "www.example.com.", RecordType::ANY, false);
        assert_eq!(
            answer_chain(&any),
            [cname("www.example.com.", "example.com.")]
        );
        // RRSIG and NSEC may coexist with a CNAME: a query for them at an
        // owner that has none answers the CNAME, NOERROR, without following
        // it to the missing target.
        for rtype in [RecordType::RRSIG, RecordType::NSEC] {
            let response = chase(&engine, "dangling.example.com.", rtype, false);
            assert_eq!(response.header.rcode, Rcode::NoError, "{rtype}");
            assert_eq!(
                answer_chain(&response),
                [cname("dangling.example.com.", "missing.example.com.")],
                "{rtype}"
            );
        }
    }

    #[test]
    fn rfc4592_wildcard_cname_is_synthesized_and_chased() {
        let engine = chase_engine();
        let response = chase(&engine, "host.wild.example.com.", RecordType::A, false);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            answer_chain(&response),
            [
                cname("host.wild.example.com.", "www.example.com."),
                cname("www.example.com.", "example.com."),
                a("example.com.", "192.0.2.10")
            ]
        );
        // QTYPE CNAME at a wildcard without a CNAME is NODATA, not the
        // wildcard's other RRsets.
        let nodata = chase(
            &test_engine(),
            "x.wild.example.com.",
            RecordType::CNAME,
            false,
        );
        assert_eq!(nodata.header.rcode, Rcode::NoError);
        assert!(nodata.answers.is_empty());
        assert_eq!(nodata.authority[0].rtype, RecordType::SOA);
    }

    #[test]
    fn dnssec_chain_carries_the_signature_of_every_rrset_and_the_final_denial() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let sig = |covered: &str, labels: u8| {
            format!(
                "RRSIG {covered} 15 {labels} 300 20280201000000 20280101000000 12345 example.com. AQID"
            )
        };
        let text = format!(
            "$TTL 300
@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 60
@ NS ns.example.com.
@ DNSKEY 257 3 15 AQID
@ A 192.0.2.10
@ {}
@ {}
@ NSEC alias.example.com. A NS SOA RRSIG NSEC DNSKEY
alias CNAME example.com.
alias {}
alias NSEC dangling.example.com. CNAME RRSIG NSEC
dangling CNAME missing.example.com.
dangling {}
dangling NSEC ns.example.com. CNAME RRSIG NSEC
ns A 192.0.2.53
ns NSEC example.com. A RRSIG NSEC
",
            sig("SOA", 2),
            sig("A", 2),
            sig("CNAME", 3),
            sig("CNAME", 3),
        );
        let zone = parse_zone_str(&text, &origin).unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let covered = |rr: &ResourceRecord| match &rr.rdata {
            RData::Raw { data, .. } if rr.rtype == RecordType::RRSIG => {
                RecordType::from(RrsigData::from_rdata(data).unwrap().type_covered)
            }
            _ => rr.rtype,
        };

        let positive = chase(&engine, "alias.example.com.", RecordType::A, true);
        assert_eq!(positive.header.rcode, Rcode::NoError);
        assert_eq!(
            positive
                .answers
                .iter()
                .map(|rr| (rr.name.to_dotted(), rr.rtype, covered(rr)))
                .collect::<Vec<_>>(),
            [
                (
                    "alias.example.com.".to_string(),
                    RecordType::CNAME,
                    RecordType::CNAME
                ),
                (
                    "alias.example.com.".to_string(),
                    RecordType::RRSIG,
                    RecordType::CNAME
                ),
                ("example.com.".to_string(), RecordType::A, RecordType::A),
                ("example.com.".to_string(), RecordType::RRSIG, RecordType::A),
            ]
        );
        let unsigned = chase(&engine, "alias.example.com.", RecordType::A, false);
        assert!(
            unsigned
                .answers
                .iter()
                .all(|rr| rr.rtype != RecordType::RRSIG)
        );

        let negative = chase(&engine, "dangling.example.com.", RecordType::A, true);
        assert_eq!(negative.header.rcode, Rcode::NxDomain);
        assert_eq!(
            negative
                .answers
                .iter()
                .map(|rr| (rr.rtype, covered(rr)))
                .collect::<Vec<_>>(),
            [
                (RecordType::CNAME, RecordType::CNAME),
                (RecordType::RRSIG, RecordType::CNAME)
            ]
        );
        assert!(
            negative
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
        assert!(
            negative
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::RRSIG && covered(rr) == RecordType::SOA)
        );
        assert!(
            negative.authority.iter().any(|rr| {
                rr.rtype == RecordType::NSEC && rr.name.to_dotted() == "dangling.example.com."
            }),
            "the NSEC covering the missing target proves the final NXDOMAIN"
        );
    }

    #[test]
    fn test_wildcard() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("anything.wild.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert_eq!(msg.answers.len(), 1);
                // Wildcard should synthesize with the queried name
                assert_eq!(
                    msg.answers[0].name,
                    DnsName::from_str("anything.wild.example.com").unwrap()
                );
            }
            AuthResult::NotAuthoritative => panic!("Expected wildcard answer"),
        }
    }

    #[test]
    fn empty_nonterminals_block_wildcard_fallback_and_return_nodata() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns.example.com.\nns IN A 192.0.2.53\n*.example.com. IN A 192.0.2.99\nbranch.leaf IN TXT \"descendant\"\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);

        let AuthResult::Answer(empty_nonterminal) = engine.query(
            &DnsName::from_str("leaf.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("expected authoritative empty-nonterminal NODATA");
        };
        assert!(empty_nonterminal.header.aa);
        assert_eq!(empty_nonterminal.header.rcode, Rcode::NoError);
        assert!(empty_nonterminal.answers.is_empty());
        assert!(
            empty_nonterminal
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );

        let AuthResult::Answer(below_empty_nonterminal) = engine.query(
            &DnsName::from_str("missing.leaf.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("expected authoritative NXDOMAIN below the empty nonterminal");
        };
        assert!(below_empty_nonterminal.header.aa);
        assert_eq!(below_empty_nonterminal.header.rcode, Rcode::NxDomain);
        assert!(below_empty_nonterminal.answers.is_empty());

        let AuthResult::Answer(wildcard_answer) = engine.query(
            &DnsName::from_str("missing.other.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("expected wildcard synthesis under the closest existing apex");
        };
        assert_eq!(wildcard_answer.header.rcode, Rcode::NoError);
        assert_eq!(wildcard_answer.answers.len(), 1);
        assert_eq!(
            wildcard_answer.answers[0].name,
            DnsName::from_str("missing.other.example.com.").unwrap()
        );
    }

    /// Issue #35, RFC 4592 §4.9: `sub.*.example.com` makes the wildcard
    /// `*.example.com` an empty non-terminal. It is still the source of
    /// synthesis for a name that does not exist, and an empty source gives
    /// NOERROR with no answer, for ANY too, never NXDOMAIN.
    #[test]
    fn rfc4592_empty_non_terminal_wildcard_answers_nodata() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 60\n@ NS ns.example.com.\nns A 192.0.2.53\nsub.*.example.com. A 192.0.2.1\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        for qtype in [RecordType::A, RecordType::TXT, RecordType::ANY] {
            let AuthResult::Answer(response) = engine.query(
                &DnsName::from_str("foo.example.com.").unwrap(),
                qtype,
                RecordClass::IN,
                false,
            ) else {
                panic!("foo.example.com is in the zone");
            };
            assert_eq!(response.header.rcode, Rcode::NoError, "{qtype}");
            assert!(response.header.aa);
            assert!(response.answers.is_empty(), "{qtype}");
            assert_eq!(response.authority.len(), 1);
            assert_eq!(response.authority[0].rtype, RecordType::SOA);
            assert_eq!(response.authority[0].ttl, 60);
        }
        // The data below the wildcard is still served as ordinary data.
        let AuthResult::Answer(below) = engine.query(
            &DnsName::from_str("sub.*.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("sub.*.example.com is in the zone");
        };
        assert_eq!(below.answers.len(), 1);
    }

    #[test]
    fn nested_active_zone_owns_positive_and_negative_answers_except_parent_ds() {
        let parent_origin = DnsName::from_str("example.com.").unwrap();
        let child_origin = DnsName::from_str("child.example.com.").unwrap();
        let parent = parse_zone_str(
            "$TTL 300\n@ IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ IN NS ns.example.com.\nns IN A 192.0.2.53\n*.example.com. IN A 192.0.2.99\nchild IN NS ns.child.example.com.\nchild IN DS 12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n",
            &parent_origin,
        )
        .unwrap();
        let child = parse_zone_str(
            "$TTL 120\n@ IN SOA ns.child.example.com. hostmaster.child.example.com. 2 3600 900 604800 60\n@ IN NS ns.child.example.com.\n@ IN A 192.0.2.10\nns IN A 192.0.2.11\n",
            &child_origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(parent);
        catalog.insert(child);
        let engine = AuthEngine::new(catalog);

        let AuthResult::Answer(child_positive) =
            engine.query(&child_origin, RecordType::A, RecordClass::IN, false)
        else {
            panic!("child apex must be answered by the active child zone");
        };
        assert!(child_positive.header.aa);
        assert!(matches!(
            child_positive.answers[0].rdata,
            RData::A(address) if address.octets() == [192, 0, 2, 10]
        ));

        let missing = DnsName::from_str("absent.child.example.com.").unwrap();
        let AuthResult::Answer(child_negative) =
            engine.query(&missing, RecordType::A, RecordClass::IN, false)
        else {
            panic!("negative answer below child cut remains authoritative");
        };
        assert!(child_negative.header.aa);
        assert_eq!(child_negative.header.rcode, Rcode::NxDomain);
        let negative_soa = child_negative
            .authority
            .iter()
            .find(|record| record.rtype == RecordType::SOA)
            .expect("child negative answer includes SOA");
        assert_eq!(negative_soa.name, child_origin);
        assert_eq!(negative_soa.ttl, 60);

        let AuthResult::Answer(child_nodata) =
            engine.query(&child_origin, RecordType::MX, RecordClass::IN, false)
        else {
            panic!("child apex NODATA remains authoritative");
        };
        assert_eq!(child_nodata.header.rcode, Rcode::NoError);
        assert_eq!(child_nodata.authority[0].name, child_origin);
        assert_eq!(child_nodata.authority[0].ttl, 60);

        let AuthResult::Answer(parent_ds) =
            engine.query(&child_origin, RecordType::DS, RecordClass::IN, false)
        else {
            panic!("DS at the child apex belongs to its parent zone");
        };
        assert!(parent_ds.header.aa);
        assert!(
            parent_ds
                .answers
                .iter()
                .any(|record| record.rtype == RecordType::DS)
        );
        assert_eq!(parent_ds.answers[0].name, child_origin);
    }

    #[test]
    fn test_any_query_rfc8482() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("example.com").unwrap(),
            RecordType::ANY,
            RecordClass::IN,
            false,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert!(msg.header.aa);
                assert_eq!(msg.answers.len(), 1);
                assert_eq!(msg.answers[0].rtype, RecordType::HINFO);
                match &msg.answers[0].rdata {
                    RData::HINFO { cpu, .. } => assert_eq!(cpu, b"RFC8482"),
                    other => panic!("expected HINFO, got {:?}", other),
                }
                assert_eq!(msg.answers[0].ttl, DEFAULT_ANY_HINFO_TTL);
                assert!(msg.authority.is_empty());
            }
            AuthResult::NotAuthoritative => panic!("Expected RFC 8482 ANY answer"),
        }
    }

    #[test]
    fn any_query_for_nonexistent_name_returns_nxdomain() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("absent.example.com").unwrap(),
            RecordType::ANY,
            RecordClass::IN,
            false,
        );
        let AuthResult::Answer(response) = result else {
            panic!("expected authoritative NXDOMAIN")
        };
        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert!(response.answers.is_empty());
        assert_eq!(response.authority[0].rtype, RecordType::SOA);
    }

    /// The answer types of an ANY query, without RRSIG, and the first TTL.
    fn any_types(engine: &AuthEngine, name: &str, dnssec_ok: bool) -> (Vec<RecordType>, u32) {
        let name = DnsName::from_str(name).unwrap();
        let AuthResult::Answer(response) =
            engine.query(&name, RecordType::ANY, RecordClass::IN, dnssec_ok)
        else {
            panic!("expected an authoritative answer")
        };
        assert_eq!(response.header.rcode, Rcode::NoError);
        let ttl = response.answers.first().map_or(0, |record| record.ttl);
        let types = response.answers.iter().map(|record| record.rtype);
        (types.filter(|t| *t != RecordType::RRSIG).collect(), ttl)
    }

    #[test]
    fn any_query_follows_the_zone_content() {
        let origin = DnsName::from_str("example.com").unwrap();
        // A DNSKEY without signatures: a zone before it is signed.
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\n@ DNSKEY 257 3 15 AQID\nns A 192.0.2.53\na.ent A 192.0.2.1\nhost A 192.0.2.2\nhost HINFO CPU OS\n*.wild TXT \"a text longer than the address\"\n*.wild A 192.0.2.3\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog).with_any_hinfo_ttl(60);
        for dnssec_ok in [false, true] {
            let types = |name| any_types(&engine, name, dnssec_ok);
            assert_eq!(types("example.com"), (vec![RecordType::HINFO], 60));
            assert_eq!(types("ns.example.com"), (vec![RecordType::HINFO], 60));
            // RFC 8482 §6: the record of the zone, not a synthesized one.
            assert_eq!(types("host.example.com"), (vec![RecordType::HINFO], 300));
            assert_eq!(types("ent.example.com"), (vec![], 0));
            assert_eq!(types("x.wild.example.com"), (vec![RecordType::A], 300));
        }
    }

    #[test]
    fn dnssec_any_wildcard_response_prefers_data_to_nsec() {
        let origin = DnsName::from_str("example.com").unwrap();
        let signature =
            |t| format!("*.wild RRSIG {t} 15 3 300 20280201000000 20280101000000 1 @ AQID\n");
        let zone = parse_zone_str(
            &format!(
                "$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\n@ DNSKEY 257 3 15 AQID\nns A 192.0.2.53\n*.wild TXT \"{}\"\n*.wild NSEC @ TXT RRSIG NSEC\n{}{}",
                "x".repeat(200),
                signature("TXT"),
                signature("NSEC"),
            ),
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        for dnssec_ok in [false, true] {
            let types = any_types(&engine, "x.wild.example.com", dnssec_ok).0;
            assert_eq!(types, [RecordType::TXT]);
        }
    }

    #[test]
    fn any_query_uses_wildcard_rrset_for_nonexistent_name() {
        let engine = test_engine();
        let owner = DnsName::from_str("anything.wild.example.com").unwrap();
        let AuthResult::Answer(response) =
            engine.query(&owner, RecordType::ANY, RecordClass::IN, false)
        else {
            panic!("expected authoritative wildcard ANY response")
        };
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].name, owner);
        assert_eq!(response.answers[0].rtype, RecordType::A);
    }

    #[test]
    fn dnssec_any_wildcard_response_includes_synthesized_owner_signature() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ NS ns.example.com.\n@ DNSKEY 257 3 15 AQID\nns A 192.0.2.53\n*.wild A 192.0.2.10\n*.wild RRSIG A 15 3 300 20280201000000 20280101000000 12345 example.com. AQID\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let owner = DnsName::from_str("host.wild.example.com").unwrap();
        let AuthResult::Answer(response) =
            engine.query(&owner, RecordType::ANY, RecordClass::IN, true)
        else {
            panic!("expected authoritative wildcard ANY response")
        };
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(
            response
                .answers
                .iter()
                .any(|record| { record.rtype == RecordType::A && record.name == owner })
        );
        let signature = response
            .answers
            .iter()
            .find(|record| record.rtype == RecordType::RRSIG)
            .expect("DO response includes wildcard signature");
        assert_eq!(signature.name, owner);
        let RData::Raw { data, .. } = &signature.rdata else {
            panic!("RRSIG must retain its wire data")
        };
        assert_eq!(RrsigData::from_rdata(data).unwrap().labels, 3);
    }

    #[test]
    fn any_query_at_cname_owner_returns_cname_and_dnssec_signature() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ NS ns.example.com.\nns A 192.0.2.53\nalias CNAME target.example.com.\nalias RRSIG CNAME 15 2 300 20280201000000 20280101000000 12345 example.com. AQID\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let owner = DnsName::from_str("alias.example.com").unwrap();

        let AuthResult::Answer(response) =
            engine.query(&owner, RecordType::ANY, RecordClass::IN, true)
        else {
            panic!("expected authoritative ANY response")
        };
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers.len(), 2);
        assert!(response.answers.iter().any(|record| {
            record.rtype == RecordType::CNAME
                && record.rdata == RData::CNAME(DnsName::from_str("target.example.com").unwrap())
        }));
        let signature = response
            .answers
            .iter()
            .find(|record| record.rtype == RecordType::RRSIG)
            .expect("DO response includes the CNAME signature");
        let RData::Raw { data, .. } = &signature.rdata else {
            panic!("RRSIG must retain its wire data")
        };
        assert_eq!(
            RrsigData::from_rdata(data).unwrap().type_covered,
            u16::from(RecordType::CNAME)
        );
    }

    // ---- Phase 4: per-record-type query path coverage ----

    fn full_test_engine() -> AuthEngine {
        use crate::auth::zone::Zone;
        use crate::protocol::rdata::{CaaData, SoaData, SrvData, SvcbData};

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
        let mut zone = Zone::new(origin.clone(), soa, 300);
        let push = |zone: &mut Zone, name: &str, rtype, rdata| {
            zone.add_record(ResourceRecord {
                name: DnsName::from_str(name).unwrap(),
                rtype,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata,
            })
            .expect("valid IN test fixture record");
        };

        // Apex
        push(
            &mut zone,
            "example.com",
            RecordType::NS,
            RData::NS(DnsName::from_str("ns1.example.com").unwrap()),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::A,
            RData::A("93.184.216.34".parse().unwrap()),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::AAAA,
            RData::AAAA("2001:db8::34".parse().unwrap()),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::MX,
            RData::MX {
                preference: 10,
                exchange: DnsName::from_str("mail.example.com").unwrap(),
            },
        );
        push(
            &mut zone,
            "example.com",
            RecordType::TXT,
            RData::TXT(vec![b"v=spf1 -all".to_vec()]),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::CAA,
            RData::CAA(CaaData {
                flags: 0,
                tag: "issue".into(),
                value: b"letsencrypt.org".to_vec(),
            }),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::DNSKEY,
            RData::Raw {
                type_code: u16::from(RecordType::DNSKEY),
                data: vec![1, 1, 3, 15, 1, 2, 3],
            },
        );
        push(
            &mut zone,
            "example.com",
            RecordType::DS,
            RData::Raw {
                type_code: u16::from(RecordType::DS),
                data: vec![0x30, 0x39, 15, 2, 0, 1, 2, 3],
            },
        );
        let mut rrsig = vec![0, 1, 15, 2];
        rrsig.extend_from_slice(&300u32.to_be_bytes());
        rrsig.extend_from_slice(&1_706_745_600u32.to_be_bytes());
        rrsig.extend_from_slice(&1_704_067_200u32.to_be_bytes());
        rrsig.extend_from_slice(&12345u16.to_be_bytes());
        DnsName::from_str("example.com").unwrap().encode(&mut rrsig);
        rrsig.extend_from_slice(&[1, 2, 3]);
        push(
            &mut zone,
            "example.com",
            RecordType::RRSIG,
            RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: rrsig,
            },
        );

        // Labels
        push(
            &mut zone,
            "www.example.com",
            RecordType::A,
            RData::A("93.184.216.34".parse().unwrap()),
        );
        push(
            &mut zone,
            "www.example.com",
            RecordType::AAAA,
            RData::AAAA("2001:db8::1".parse().unwrap()),
        );
        push(
            &mut zone,
            "mail.example.com",
            RecordType::A,
            RData::A("93.184.216.35".parse().unwrap()),
        );
        push(
            &mut zone,
            "_sip._tcp.example.com",
            RecordType::SRV,
            RData::SRV(SrvData {
                priority: 10,
                weight: 60,
                port: 5060,
                target: DnsName::from_str("sipserver.example.com").unwrap(),
            }),
        );
        push(
            &mut zone,
            "alias.example.com",
            RecordType::CNAME,
            RData::CNAME(DnsName::from_str("www.example.com").unwrap()),
        );
        push(
            &mut zone,
            "svc.example.com",
            RecordType::HTTPS,
            RData::HTTPS(SvcbData {
                priority: 1,
                target: DnsName::from_str("www.example.com").unwrap(),
                params: vec![0x00, 0x01, 0x00, 0x03, 0x02, b'h', b'2'],
            }),
        );
        push(
            &mut zone,
            "svc.example.com",
            RecordType::SVCB,
            RData::SVCB(SvcbData {
                priority: 2,
                target: DnsName::from_str("www.example.com").unwrap(),
                params: Vec::new(),
            }),
        );

        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        AuthEngine::new(catalog)
    }

    fn assert_answered(engine: &AuthEngine, name: &str, rtype: RecordType) -> Message {
        let n = DnsName::from_str(name).unwrap();
        match engine.query(&n, rtype, RecordClass::IN, false) {
            AuthResult::Answer(m) => m,
            AuthResult::NotAuthoritative => panic!("not authoritative for {} {:?}", name, rtype),
        }
    }

    #[test]
    fn test_every_type_query() {
        let e = full_test_engine();

        let m = assert_answered(&e, "example.com", RecordType::NS);
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers[0].rtype, RecordType::NS);

        let m = assert_answered(&e, "example.com", RecordType::SOA);
        assert_eq!(m.answers[0].rtype, RecordType::SOA);

        let m = assert_answered(&e, "www.example.com", RecordType::A);
        assert_eq!(m.answers[0].rtype, RecordType::A);

        let m = assert_answered(&e, "www.example.com", RecordType::AAAA);
        assert_eq!(m.answers[0].rtype, RecordType::AAAA);

        let m = assert_answered(&e, "example.com", RecordType::MX);
        assert_eq!(m.answers[0].rtype, RecordType::MX);

        let m = assert_answered(&e, "example.com", RecordType::TXT);
        assert_eq!(m.answers[0].rtype, RecordType::TXT);

        let m = assert_answered(&e, "example.com", RecordType::CAA);
        assert_eq!(m.answers[0].rtype, RecordType::CAA);

        let m = assert_answered(&e, "_sip._tcp.example.com", RecordType::SRV);
        assert_eq!(m.answers[0].rtype, RecordType::SRV);

        let m = assert_answered(&e, "alias.example.com", RecordType::A);
        assert_eq!(m.answers[0].rtype, RecordType::CNAME);

        let m = assert_answered(&e, "svc.example.com", RecordType::HTTPS);
        assert_eq!(m.answers[0].rtype, RecordType::HTTPS);

        let m = assert_answered(&e, "svc.example.com", RecordType::SVCB);
        assert_eq!(m.answers[0].rtype, RecordType::SVCB);
    }

    #[test]
    fn rfc1035_mailbox_rrsets_load_from_master_file_and_round_trip_on_wire() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\nns A 192.0.2.1\nmail MD target\nmail MF target\nmail MB target\nmail MG target\nmail MR target\nmail MINFO responsible errors\nmail RP hostmaster contact\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let owner = DnsName::from_str("mail.example.com.").unwrap();

        for code in [3, 4, 7, 8, 9] {
            let rtype = RecordType::from(code);
            let AuthResult::Answer(response) = engine.query(&owner, rtype, RecordClass::IN, false)
            else {
                panic!("expected answer for TYPE{code}");
            };
            let mut expected = Vec::new();
            DnsName::from_str("target.example.com.")
                .unwrap()
                .encode(&mut expected);
            assert_eq!(
                response.answers[0].rdata,
                RData::Raw {
                    type_code: code,
                    data: expected,
                }
            );
            let decoded = Message::decode(&response.encode()).unwrap();
            assert_eq!(decoded.answers[0].rdata, response.answers[0].rdata);
        }

        let AuthResult::Answer(response) =
            engine.query(&owner, RecordType::from(14), RecordClass::IN, false)
        else {
            panic!("expected MINFO answer");
        };
        let mut expected = Vec::new();
        DnsName::from_str("responsible.example.com.")
            .unwrap()
            .encode(&mut expected);
        DnsName::from_str("errors.example.com.")
            .unwrap()
            .encode(&mut expected);
        assert_eq!(
            response.answers[0].rdata,
            RData::Raw {
                type_code: 14,
                data: expected,
            }
        );
        let decoded = Message::decode(&response.encode()).unwrap();
        assert_eq!(decoded.answers[0].rdata, response.answers[0].rdata);

        let AuthResult::Answer(response) =
            engine.query(&owner, RecordType::from(17), RecordClass::IN, false)
        else {
            panic!("expected RP answer");
        };
        let mut expected = Vec::new();
        DnsName::from_str("hostmaster.example.com.")
            .unwrap()
            .encode(&mut expected);
        DnsName::from_str("contact.example.com.")
            .unwrap()
            .encode(&mut expected);
        assert_eq!(
            response.answers[0].rdata,
            RData::Raw {
                type_code: 17,
                data: expected
            }
        );
        assert!(response.header.aa);
        let decoded = Message::decode(&response.encode()).unwrap();
        assert_eq!(decoded.answers[0].rdata, response.answers[0].rdata);
    }

    #[test]
    fn rfc1876_loc_record_is_served_with_exact_wire_octets() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\nns A 192.0.2.1\ngeo LOC 42 21 54 N 71 6 18 W -24m 30m 10000m 10m\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let AuthResult::Answer(response) = engine.query(
            &DnsName::from_str("geo.example.com.").unwrap(),
            RecordType::from(29),
            RecordClass::IN,
            false,
        ) else {
            panic!("expected LOC authoritative answer");
        };
        assert!(response.header.aa);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers[0].rtype, RecordType::from(29));
        assert_eq!(
            response.answers[0].rdata,
            RData::Raw {
                type_code: 29,
                data: vec![
                    0, 0x33, 0x16, 0x13, 0x89, 0x17, 0x2d, 0xd0, 0x70, 0xbe, 0x15, 0xf0, 0x00,
                    0x98, 0x8d, 0x20
                ],
            }
        );
        let decoded = Message::decode(&response.encode()).unwrap();
        assert_eq!(decoded.answers[0].rdata, response.answers[0].rdata);
    }

    #[test]
    fn rfc7477_csync_record_is_served_with_exact_wire_octets() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\nns A 192.0.2.1\n@ CSYNC 66 3 A NS AAAA\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let AuthResult::Answer(response) =
            engine.query(&origin, RecordType::from(62), RecordClass::IN, false)
        else {
            panic!("expected CSYNC authoritative answer");
        };
        assert!(response.header.aa);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(response.answers[0].rtype, RecordType::from(62));
        assert_eq!(
            response.answers[0].rdata,
            RData::Raw {
                type_code: 62,
                data: vec![0, 0, 0, 0x42, 0, 3, 0, 4, 0x60, 0, 0, 8],
            }
        );
        let decoded = Message::decode(&response.encode()).unwrap();
        assert_eq!(decoded.answers[0].rdata, response.answers[0].rdata);
    }

    #[test]
    fn rfc1035_wks_named_zone_records_are_answered_authoritatively() {
        let origin = DnsName::from_str("wks.test.").unwrap();
        let zone = parse_zone_str(
            "$TTL 60\n@ IN SOA ns hostmaster 1 3600 900 604800 60\n@ IN NS ns\nns A 192.0.2.53\nweb WKS 192.0.2.25 TCP SMTP HTTP domain\ndns WKS 192.0.2.53 UDP domain\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let AuthResult::Answer(response) = engine.query(
            &DnsName::from_str("web.wks.test.").unwrap(),
            RecordType::from(11),
            RecordClass::IN,
            false,
        ) else {
            panic!("WKS query was not answered authoritatively");
        };
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.header.aa);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].rtype, RecordType::from(11));
        assert_eq!(
            response.answers[0].rdata,
            RData::Raw {
                type_code: 11,
                data: vec![192, 0, 2, 25, 6, 0, 0, 0, 0x40, 0, 0, 4, 0, 0, 0, 0x80,],
            }
        );

        let AuthResult::Answer(response) = engine.query(
            &DnsName::from_str("dns.wks.test.").unwrap(),
            RecordType::from(11),
            RecordClass::IN,
            false,
        ) else {
            panic!("UDP WKS query was not answered authoritatively");
        };
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.header.aa);
        assert_eq!(
            response.answers[0].rdata,
            RData::Raw {
                type_code: 11,
                data: vec![192, 0, 2, 53, 17, 0, 0, 0, 0, 0, 0, 4],
            }
        );
    }

    #[test]
    fn dnssec_ok_returns_only_matching_rrset_signatures() {
        let engine = full_test_engine();
        let owner = DnsName::from_str("example.com").unwrap();

        let AuthResult::Answer(plain) = engine.query(&owner, RecordType::A, RecordClass::IN, false)
        else {
            panic!("expected authoritative answer without DO");
        };
        assert!(plain.answers.iter().all(|rr| rr.rtype != RecordType::RRSIG));

        let AuthResult::Answer(signed) = engine.query(&owner, RecordType::A, RecordClass::IN, true)
        else {
            panic!("expected authoritative answer with DO");
        };
        let signatures: Vec<_> = signed
            .answers
            .iter()
            .filter(|rr| rr.rtype == RecordType::RRSIG)
            .collect();
        assert_eq!(signatures.len(), 1);
        let RData::Raw { data, .. } = &signatures[0].rdata else {
            panic!("RRSIG must be raw wire RDATA");
        };
        assert_eq!(
            RrsigData::from_rdata(data).unwrap().type_covered,
            u16::from(RecordType::A)
        );
    }

    #[test]
    fn test_any_query_on_full_zone() {
        let e = full_test_engine();
        let m = assert_answered(&e, "example.com", RecordType::ANY);
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].rtype, RecordType::HINFO);
    }

    #[test]
    fn test_response_wire_encode_every_type() {
        // Proves each authoritative response round-trips through the wire format.
        let e = full_test_engine();
        let cases: &[(&str, RecordType)] = &[
            ("example.com", RecordType::NS),
            ("example.com", RecordType::SOA),
            ("www.example.com", RecordType::A),
            ("www.example.com", RecordType::AAAA),
            ("example.com", RecordType::MX),
            ("example.com", RecordType::TXT),
            ("example.com", RecordType::CAA),
            ("example.com", RecordType::DS),
            ("example.com", RecordType::DNSKEY),
            ("example.com", RecordType::RRSIG),
            ("_sip._tcp.example.com", RecordType::SRV),
            ("alias.example.com", RecordType::A),
            ("svc.example.com", RecordType::HTTPS),
            ("svc.example.com", RecordType::SVCB),
            ("example.com", RecordType::ANY),
        ];
        for (name, qtype) in cases {
            let msg = assert_answered(&e, name, *qtype);
            let wire = msg.encode();
            let decoded = Message::decode(&wire).expect("decode response");
            assert_eq!(decoded.header.rcode, msg.header.rcode);
            assert_eq!(decoded.answers.len(), msg.answers.len());
            if matches!(
                qtype,
                RecordType::DS | RecordType::DNSKEY | RecordType::RRSIG
            ) {
                assert_eq!(decoded.answers[0].rdata, msg.answers[0].rdata);
            }
        }
    }

    #[test]
    fn serves_dnssec_records_loaded_from_signed_zone_text() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\n@ DNSKEY 257 3 15 AQID\n@ DS 12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n@ RRSIG DNSKEY 15 2 300 20240201000000 20240101000000 12345 example.com. AQID\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);

        for qtype in [RecordType::DNSKEY, RecordType::DS, RecordType::RRSIG] {
            let response = assert_answered(&engine, "example.com", qtype);
            assert_eq!(response.answers[0].rtype, qtype);
            let decoded =
                Message::decode(&response.encode()).expect("decode authoritative DNSSEC response");
            assert_eq!(decoded.answers[0].rtype, qtype);
            assert_eq!(decoded.answers[0].rdata, response.answers[0].rdata);
        }

        let any = engine.query(
            &DnsName::from_str("example.com").unwrap(),
            RecordType::ANY,
            RecordClass::IN,
            true,
        );
        let AuthResult::Answer(any) = any else {
            panic!("expected authoritative DNSSEC ANY answer")
        };
        assert_eq!(any.answers.len(), 2);
        assert!(any.answers.iter().any(|rr| rr.rtype == RecordType::DNSKEY));
        assert!(any.answers.iter().any(|rr| {
            if rr.rtype != RecordType::RRSIG {
                return false;
            }
            let RData::Raw { data, .. } = &rr.rdata else {
                return false;
            };
            RrsigData::from_rdata(data)
                .is_some_and(|signature| signature.type_covered == u16::from(RecordType::DNSKEY))
        }));
    }

    #[test]
    fn ds_query_at_delegation_is_authoritative_while_other_types_get_referrals() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ NS ns.example.com.\nns A 192.0.2.53\nchild NS ns.child.example.com.\nchild DS 12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\nchild RRSIG DS 15 3 300 20271028000000 20261028000000 12345 example.com. AQID\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let child = DnsName::from_str("child.example.com").unwrap();

        let ds_response = engine.query(&child, RecordType::DS, RecordClass::IN, false);
        let AuthResult::Answer(ds_response) = ds_response else {
            panic!("parent zone must answer a DS query at a delegation");
        };
        assert!(
            ds_response.header.aa,
            "DS answer at a delegation must be authoritative"
        );
        assert_eq!(ds_response.answers.len(), 1);
        assert_eq!(ds_response.answers[0].rtype, RecordType::DS);
        assert!(
            ds_response
                .authority
                .iter()
                .all(|rr| rr.rtype != RecordType::NS || rr.name == origin)
        );

        let ds_dnssec_response = engine.query(&child, RecordType::DS, RecordClass::IN, true);
        let AuthResult::Answer(ds_dnssec_response) = ds_dnssec_response else {
            panic!("parent zone must answer a DNSSEC DS query at a delegation");
        };
        assert!(ds_dnssec_response.header.aa);
        assert!(
            ds_dnssec_response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::DS)
        );
        assert!(
            ds_dnssec_response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::RRSIG)
        );

        let unsigned = DnsName::from_str("unsigned.example.com").unwrap();
        let unsigned_zone = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ NS ns.example.com.\nunsigned NS ns.unsigned.example.com.\n",
            &origin,
        )
        .unwrap();
        let unsigned_catalog = ZoneCatalog::new();
        unsigned_catalog.insert(unsigned_zone);
        let unsigned_engine = AuthEngine::new(unsigned_catalog);
        let unsigned_ds = unsigned_engine.query(&unsigned, RecordType::DS, RecordClass::IN, false);
        let AuthResult::Answer(unsigned_ds) = unsigned_ds else {
            panic!("parent zone must answer DS absence at an insecure delegation");
        };
        assert!(unsigned_ds.header.aa);
        assert!(unsigned_ds.answers.is_empty());
        assert!(
            unsigned_ds
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );

        let referral = engine.query(&child, RecordType::A, RecordClass::IN, false);
        let AuthResult::Answer(referral) = referral else {
            panic!("query below a delegation must return its referral");
        };
        assert!(!referral.header.aa);
        assert!(referral.answers.is_empty());
        assert!(
            referral
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::NS)
        );
    }

    #[test]
    fn dnssec_referrals_include_parent_ds_or_signed_ds_absence_proof() {
        let origin = DnsName::from_str("example.com").unwrap();
        let secure_parent = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ NS ns.example.com.\n@ DNSKEY 257 3 15 AQID\nns A 192.0.2.53\nchild NS ns.child.example.com.\nchild DS 12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\nchild RRSIG DS 15 3 300 20271028000000 20261028000000 12345 example.com. AQID\n",
            &origin,
        )
        .unwrap();
        let secure_catalog = ZoneCatalog::new();
        secure_catalog.insert(secure_parent);
        let secure_engine = AuthEngine::new(secure_catalog);
        let qname = DnsName::from_str("www.child.example.com").unwrap();

        let AuthResult::Answer(secure_referral) =
            secure_engine.query(&qname, RecordType::A, RecordClass::IN, true)
        else {
            panic!("signed parent must return a referral");
        };
        assert!(!secure_referral.header.aa);
        assert_eq!(secure_referral.answers.len(), 0);
        assert_eq!(secure_referral.authority[0].rtype, RecordType::NS);
        assert!(
            secure_referral
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::DS
                    && rr.name == DnsName::from_str("child.example.com").unwrap())
        );
        assert!(secure_referral.authority.iter().any(|rr| {
            rr.rtype == RecordType::RRSIG
                && rr.name == DnsName::from_str("child.example.com").unwrap()
                && matches!(&rr.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|sig| sig.type_covered == u16::from(RecordType::DS)))
        }));
        let secure_wire = secure_referral.encode();
        assert_eq!(
            u16::from_be_bytes([secure_wire[8], secure_wire[9]]) as usize,
            secure_referral.authority.len(),
            "wire NSCOUNT must include every authority RR"
        );
        let secure_decoded = Message::decode(&secure_wire).expect("decode DS referral");
        assert_eq!(secure_decoded.authority, secure_referral.authority);

        let AuthResult::Answer(secure_referral_without_do) =
            secure_engine.query(&qname, RecordType::A, RecordClass::IN, false)
        else {
            panic!("unsigned referral query must return a referral");
        };
        assert!(
            secure_referral_without_do
                .authority
                .iter()
                .all(|rr| !matches!(rr.rtype, RecordType::DS | RecordType::RRSIG))
        );

        let insecure_parent = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 2 3600 900 604800 300\n@ NS ns.example.com.\n@ DNSKEY 257 3 15 AQID\nns A 192.0.2.53\nchild NS ns.child.example.com.\nchild NSEC next.example.com. NS RRSIG NSEC\nchild RRSIG NSEC 15 3 300 20271028000000 20261028000000 12345 example.com. AQID\n",
            &origin,
        )
        .unwrap();
        let insecure_catalog = ZoneCatalog::new();
        insecure_catalog.insert(insecure_parent);
        let insecure_engine = AuthEngine::new(insecure_catalog);
        let AuthResult::Answer(insecure_referral) =
            insecure_engine.query(&qname, RecordType::A, RecordClass::IN, true)
        else {
            panic!("signed parent must return an insecure-delegation referral");
        };
        assert_eq!(insecure_referral.authority[0].rtype, RecordType::NS);
        let nsec_index = insecure_referral
            .authority
            .iter()
            .position(|rr| {
                rr.rtype == RecordType::NSEC
                    && rr.name == DnsName::from_str("child.example.com").unwrap()
            })
            .expect("referral must include the parent-side NSEC proof of DS absence");
        assert!(
            insecure_referral.authority[..nsec_index]
                .iter()
                .any(|rr| rr.rtype == RecordType::NS)
        );
        assert!(insecure_referral.authority.iter().any(|rr| {
            rr.rtype == RecordType::RRSIG
                && matches!(&rr.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|sig| sig.type_covered == u16::from(RecordType::NSEC)))
        }));
        let insecure_decoded =
            Message::decode(&insecure_referral.encode()).expect("decode NSEC DS-absence referral");
        assert_eq!(insecure_decoded.authority, insecure_referral.authority);

        let apex_hash = crate::dnssec::denial::base32hex_encode(
            &crate::dnssec::denial::nsec3_hash(&origin, &[], 0),
        );
        let zero_hash = crate::dnssec::denial::base32hex_encode(&[0; 20]);
        let max_hash = crate::dnssec::denial::base32hex_encode(&[0xff; 20]);
        let nsec3_zone = format!(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 3 3600 900 604800 300\n@ NS ns.example.com.\n@ DNSKEY 257 3 15 AQID\nns A 192.0.2.53\nchild NS ns.child.example.com.\n{apex_hash}.example.com. NSEC3 1 0 0 - {max_hash} NS SOA RRSIG DNSKEY NSEC3\n{zero_hash}.example.com. NSEC3 1 1 0 - {max_hash} RRSIG NSEC3\n{zero_hash}.example.com. RRSIG NSEC3 15 3 300 20271028000000 20261028000000 12345 example.com. AQID\n"
        );
        let nsec3_parent = crate::auth::zone_parser::parse_zone_str(&nsec3_zone, &origin).unwrap();
        let nsec3_catalog = ZoneCatalog::new();
        nsec3_catalog.insert(nsec3_parent);
        let nsec3_engine = AuthEngine::new(nsec3_catalog);
        let AuthResult::Answer(nsec3_referral) =
            nsec3_engine.query(&qname, RecordType::A, RecordClass::IN, true)
        else {
            panic!("signed NSEC3 parent must return an opt-out delegation referral");
        };
        assert_eq!(nsec3_referral.authority[0].rtype, RecordType::NS);
        let nsec3_index = nsec3_referral
            .authority
            .iter()
            .position(|rr| {
                rr.rtype == RecordType::NSEC3 && rr.name.to_dotted().starts_with(&zero_hash)
            })
            .expect("referral must include the NSEC3 Opt-Out proof for DS absence");
        assert!(
            nsec3_referral.authority[..nsec3_index]
                .iter()
                .any(|rr| rr.rtype == RecordType::NS)
        );
        assert!(nsec3_referral.authority.iter().any(|rr| {
            rr.rtype == RecordType::RRSIG
                && matches!(&rr.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|sig| sig.type_covered == u16::from(RecordType::NSEC3)))
        }));
        let nsec3_decoded = Message::decode(&nsec3_referral.encode())
            .expect("decode NSEC3 Opt-Out DS-absence referral");
        assert_eq!(nsec3_decoded.authority, nsec3_referral.authority);
    }

    #[test]
    fn ds_query_for_loaded_child_zone_is_answered_by_parent_zone() {
        let parent_origin = DnsName::from_str("example.com").unwrap();
        let parent = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 300\n@ NS ns.example.com.\nns A 192.0.2.53\nchild NS ns.child.example.com.\nchild DS 12345 15 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\nchild RRSIG DS 15 3 300 20271028000000 20261028000000 12345 example.com. AQID\n",
            &parent_origin,
        )
        .unwrap();
        let child_origin = DnsName::from_str("child.example.com").unwrap();
        let child = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.child.example.com. hostmaster.child.example.com. 1 3600 900 604800 300\n@ NS ns.child.example.com.\n@ A 192.0.2.55\nns A 192.0.2.54\n@ DNSKEY 257 3 15 AQID\n",
            &child_origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(parent);
        catalog.insert(child);
        let engine = AuthEngine::new(catalog);

        for dnssec_ok in [false, true] {
            let AuthResult::Answer(response) =
                engine.query(&child_origin, RecordType::DS, RecordClass::IN, dnssec_ok)
            else {
                panic!("parent zone must answer DS for a loaded child zone");
            };
            assert!(response.header.aa, "parent-side DS answer is authoritative");
            assert!(
                response.answers.iter().any(|rr| rr.rtype == RecordType::DS),
                "DS at a child-zone apex must come from the parent zone"
            );
            if dnssec_ok {
                assert!(
                    response.answers.iter().any(|rr| {
                        rr.rtype == RecordType::RRSIG
                            && matches!(&rr.rdata, RData::Raw { data, .. }
                            if RrsigData::from_rdata(data)
                                .is_some_and(|sig| sig.type_covered == u16::from(RecordType::DS)))
                    }),
                    "DNSSEC response must attach the parent-side DS signature"
                );
            }
        }

        let AuthResult::Answer(child_a) =
            engine.query(&child_origin, RecordType::A, RecordClass::IN, false)
        else {
            panic!("ordinary child-apex data must still come from the child zone");
        };
        assert!(child_a.header.aa);
        assert_eq!(child_a.answers[0].name, child_origin);
        assert!(matches!(
            child_a.answers[0].rdata,
            RData::A(address) if address.octets() == [192, 0, 2, 55]
        ));

        let unsigned_parent = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.example.com. hostmaster.example.com. 2 3600 900 604800 300\n@ NS ns.example.com.\nns A 192.0.2.53\nchild NS ns.child.example.com.\n",
            &parent_origin,
        )
        .unwrap();
        let unsigned_child = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.child.example.com. hostmaster.child.example.com. 2 3600 900 604800 300\n@ NS ns.child.example.com.\nns A 192.0.2.54\n",
            &child_origin,
        )
        .unwrap();
        let unsigned_catalog = ZoneCatalog::new();
        unsigned_catalog.insert(unsigned_parent);
        unsigned_catalog.insert(unsigned_child);
        let unsigned_engine = AuthEngine::new(unsigned_catalog);
        let AuthResult::Answer(unsigned_response) =
            unsigned_engine.query(&child_origin, RecordType::DS, RecordClass::IN, true)
        else {
            panic!("the parent zone must authoritatively deny DS for an insecure child");
        };
        assert!(unsigned_response.header.aa);
        assert!(unsigned_response.answers.is_empty());
        assert!(
            unsigned_response
                .authority
                .iter()
                .any(|rr| { rr.rtype == RecordType::SOA && rr.name == parent_origin })
        );
    }

    #[test]
    fn ds_at_child_apex_falls_through_to_recursion_without_parent_zone() {
        let child_origin = DnsName::from_str("child.example.com").unwrap();
        let child = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns.child.example.com. hostmaster.child.example.com. 1 3600 900 604800 300\n@ NS ns.child.example.com.\nns A 192.0.2.54\n",
            &child_origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(child);
        let engine = AuthEngine::new(catalog);

        assert!(matches!(
            engine
                .query_with_recursion(&child_origin, RecordType::DS, RecordClass::IN, true, true,),
            AuthResult::NotAuthoritative
        ));

        let AuthResult::Answer(no_recursion) =
            engine.query(&child_origin, RecordType::DS, RecordClass::IN, true)
        else {
            panic!("child-only authoritative service must answer without recursion");
        };
        assert!(no_recursion.header.aa);
        assert!(no_recursion.answers.is_empty());
        assert!(
            no_recursion
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA && rr.name == child_origin)
        );
    }

    #[test]
    fn test_not_authoritative() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("www.other.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        );

        matches!(result, AuthResult::NotAuthoritative);
    }

    #[test]
    fn zone_does_not_answer_a_different_dns_class() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::A,
            RecordClass::CH,
            false,
        );
        assert!(matches!(result, AuthResult::NotAuthoritative));
    }

    #[test]
    fn rfc9471_referral_has_all_glue_with_in_domain_glue_first() {
        let zone = crate::auth::zone_parser::parse_zone_str(
            "\
$TTL 300
@ SOA ns1 hostmaster 1 3600 900 604800 120
@ NS ns1
ns1 A 192.0.2.1
del NS ns.sibling
del NS ns1
del NS ns.elsewhere.test.
del NS noglue.del
del NS del
del NS NS2.DEL
del A 192.0.2.10
ns2.del A 192.0.2.20
ns2.del A 192.0.2.21
ns2.del AAAA 2001:db8::20
sibling NS ns.sibling
ns.sibling A 192.0.2.30
ns.sibling AAAA 2001:db8::30
unrelated.del A 192.0.2.99
",
            &DnsName::from_str("example.com").unwrap(),
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        for qtype in [RecordType::A, RecordType::NS, RecordType::ANY] {
            let AuthResult::Answer(referral) = engine.query(
                &DnsName::from_str("del.example.com").unwrap(),
                qtype,
                RecordClass::IN,
                false,
            ) else {
                panic!("a zone cut gives a referral");
            };
            assert!(!referral.header.aa);
            assert!(referral.answers.is_empty());
            assert_eq!(referral.authority.len(), 6);
            let mut glue: Vec<(String, RecordType)> = referral
                .additional
                .iter()
                .map(|record| (record.name.to_dotted(), record.rtype))
                .collect();
            assert_eq!(usize::from(referral.header.ar_count), glue.len());
            glue[..4].sort_by_key(|(name, rtype)| (name.clone(), u16::from(*rtype)));
            glue[4..].sort_by_key(|(name, rtype)| (name.clone(), u16::from(*rtype)));
            let expected = [
                ("del.example.com.", RecordType::A),
                ("ns2.del.example.com.", RecordType::A),
                ("ns2.del.example.com.", RecordType::A),
                ("ns2.del.example.com.", RecordType::AAAA),
                ("ns.sibling.example.com.", RecordType::A),
                ("ns.sibling.example.com.", RecordType::AAAA),
                ("ns1.example.com.", RecordType::A),
            ]
            .map(|(name, rtype)| (name.to_string(), rtype));
            assert_eq!(glue, expected);
        }
    }

    #[test]
    fn auth001_nested_zones_ent_refused_and_rfc9471_referral_matrix() {
        let parent_origin = DnsName::from_str("example.com").unwrap();
        let child_origin = DnsName::from_str("sub.example.com").unwrap();
        let parent = crate::auth::zone_parser::parse_zone_str(
            "\
$TTL 300
@ SOA ns1.example.com. hostmaster.example.com. 1 3600 900 604800 120
@ NS ns1.example.com.
ns1 A 192.0.2.1
deep.mid.ancestor A 192.0.2.10
del NS ns1.del.example.com.
del NS ns2.del.example.com.
ns1.del A 192.0.2.21
ns2.del AAAA 2001:db8::22
sub NS ns1.sub.example.com.
ns1.sub A 192.0.2.30
",
            &parent_origin,
        )
        .unwrap();
        let child = crate::auth::zone_parser::parse_zone_str(
            "\
$TTL 300
@ SOA ns1.sub.example.com. hostmaster.sub.example.com. 1 3600 900 604800 90
@ NS ns1.sub.example.com.
ns1 A 192.0.2.30
app A 192.0.2.31
",
            &child_origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(parent);
        catalog.insert(child);
        let engine = AuthEngine::new(catalog);

        // Longest matching active nested zone owns answers and negative SOA.
        let AuthResult::Answer(child_ans) = engine.query(
            &DnsName::from_str("app.sub.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("nested child zone must answer app.sub.example.com");
        };
        assert!(child_ans.header.aa);
        assert_eq!(child_ans.header.rcode, Rcode::NoError);
        assert_eq!(child_ans.answers.len(), 1);

        let AuthResult::Answer(child_nx) = engine.query(
            &DnsName::from_str("missing.sub.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("nested child zone must own negative answers below its apex");
        };
        assert!(child_nx.header.aa);
        assert_eq!(child_nx.header.rcode, Rcode::NxDomain);
        assert_eq!(child_nx.authority[0].name, child_origin);

        // Ancestor-only Empty Non-Terminals return authoritative NODATA (never NXDOMAIN).
        for ent in ["ancestor.example.com", "mid.ancestor.example.com"] {
            let AuthResult::Answer(resp) = engine.query(
                &DnsName::from_str(ent).unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            ) else {
                panic!("ENT {ent} must be answered authoritatively");
            };
            assert!(resp.header.aa);
            assert_eq!(
                resp.header.rcode,
                Rcode::NoError,
                "ENT {ent} must be NODATA"
            );
            assert!(resp.answers.is_empty());
            assert_eq!(resp.authority[0].rtype, RecordType::SOA);
        }

        // Delegation referral includes all in-domain glue (A and AAAA) with AA=0 (RFC 9471 §3.1).
        let AuthResult::Answer(referral) = engine.query(
            &DnsName::from_str("host.del.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("delegated zone cut must produce a referral");
        };
        assert!(!referral.header.aa);
        assert_eq!(referral.header.rcode, Rcode::NoError);
        assert_eq!(referral.authority.len(), 2);
        assert!(
            referral.additional.iter().any(
                |rr| rr.rtype == RecordType::A && rr.name.to_dotted() == "ns1.del.example.com."
            ),
            "referral must carry in-domain A glue"
        );
        assert!(
            referral
                .additional
                .iter()
                .any(|rr| rr.rtype == RecordType::AAAA
                    && rr.name.to_dotted() == "ns2.del.example.com."),
            "referral must carry in-domain AAAA glue"
        );

        // Out-of-zone name and non-IN class return NotAuthoritative (-> REFUSED AA=0 RA=0 in listener).
        assert!(matches!(
            engine.query(
                &DnsName::from_str("outside.invalid").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            ),
            AuthResult::NotAuthoritative
        ));
        assert!(matches!(
            engine.query(
                &DnsName::from_str("app.sub.example.com").unwrap(),
                RecordType::A,
                RecordClass::CH,
                false,
            ),
            AuthResult::NotAuthoritative
        ));
    }

    #[test]
    fn rfc7871_authoritative_ecs_views_longest_prefix_scope_and_opt_out() {
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = parse_zone_str(
            r#"
$TTL 300
@   IN SOA ns1.example.com. hostmaster.example.com. 1 3600 600 86400 300
@   IN NS  ns1.example.com.
ns1 IN A   192.0.2.1
www IN A   192.0.2.10
other IN A 192.0.2.20
"#,
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let rule_wide = EcsViewRule::from_config(&crate::config::EcsViewConfig {
            name: "www.example.com.".into(),
            rtype: "A".into(),
            subnet: "198.51.0.0/16".into(),
            values: vec!["203.0.113.16".into()],
            ttl: 120,
            scope_prefix_len: None,
        })
        .unwrap();
        let rule_narrow = EcsViewRule::from_config(&crate::config::EcsViewConfig {
            name: "www.example.com.".into(),
            rtype: "A".into(),
            subnet: "198.51.100.0/24".into(),
            values: vec!["203.0.113.24".into()],
            ttl: 60,
            scope_prefix_len: Some(24),
        })
        .unwrap();
        let engine = AuthEngine::new(catalog).with_ecs_views(vec![rule_wide, rule_narrow]);
        let www = DnsName::from_str("www.example.com.").unwrap();

        // 1. Longest-prefix match via ECS option (/24 beats /16).
        let AuthResult::Answer(mut resp) =
            engine.query(&www, RecordType::A, RecordClass::IN, false)
        else {
            panic!("expected answer");
        };
        let ecs_24 = crate::protocol::edns::ClientSubnet::from_cidr("198.51.100.0/24").unwrap();
        let out_ecs = engine
            .apply_ecs_views(
                &www,
                RecordType::A,
                RecordClass::IN,
                Some(&ecs_24),
                None,
                &mut resp,
            )
            .expect("should echo ECS");
        assert_eq!(out_ecs.scope_prefix_len, 24);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].ttl, 60);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A("203.0.113.24".parse().unwrap())
        );

        // 2. Broader ECS matching /16 gets the /16 rule and scope 16.
        let AuthResult::Answer(mut resp) =
            engine.query(&www, RecordType::A, RecordClass::IN, false)
        else {
            panic!("expected answer");
        };
        let ecs_16 = crate::protocol::edns::ClientSubnet::from_cidr("198.51.200.0/24").unwrap();
        let out_ecs = engine
            .apply_ecs_views(
                &www,
                RecordType::A,
                RecordClass::IN,
                Some(&ecs_16),
                None,
                &mut resp,
            )
            .unwrap();
        assert_eq!(out_ecs.scope_prefix_len, 16);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A("203.0.113.16".parse().unwrap())
        );

        // 3. Non-matching ECS keeps default answer but sets scope to max rule prefix (24)
        //    so downstream caches do not poison matching subnets.
        let AuthResult::Answer(mut resp) =
            engine.query(&www, RecordType::A, RecordClass::IN, false)
        else {
            panic!("expected answer");
        };
        let ecs_miss = crate::protocol::edns::ClientSubnet::from_cidr("192.0.2.0/24").unwrap();
        let out_ecs = engine
            .apply_ecs_views(
                &www,
                RecordType::A,
                RecordClass::IN,
                Some(&ecs_miss),
                None,
                &mut resp,
            )
            .unwrap();
        assert_eq!(out_ecs.scope_prefix_len, 24);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A("192.0.2.10".parse().unwrap())
        );

        // 4. Privacy opt-out 0.0.0.0/0 gets default answer with global scope 0.
        let AuthResult::Answer(mut resp) =
            engine.query(&www, RecordType::A, RecordClass::IN, false)
        else {
            panic!("expected answer");
        };
        let ecs_zero = crate::protocol::edns::ClientSubnet::from_cidr("0.0.0.0/0").unwrap();
        let out_ecs = engine
            .apply_ecs_views(
                &www,
                RecordType::A,
                RecordClass::IN,
                Some(&ecs_zero),
                None,
                &mut resp,
            )
            .unwrap();
        assert_eq!(out_ecs.scope_prefix_len, 0);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A("192.0.2.10".parse().unwrap())
        );

        // 5. Client without ECS option matched by source IP gets tailored answer
        //    and NO unsolicited ECS option.
        let AuthResult::Answer(mut resp) =
            engine.query(&www, RecordType::A, RecordClass::IN, false)
        else {
            panic!("expected answer");
        };
        let out_ecs = engine.apply_ecs_views(
            &www,
            RecordType::A,
            RecordClass::IN,
            None,
            Some("198.51.100.77".parse().unwrap()),
            &mut resp,
        );
        assert!(out_ecs.is_none());
        assert_eq!(
            resp.answers[0].rdata,
            RData::A("203.0.113.24".parse().unwrap())
        );

        // 6. Name with no rules returns default answer and global scope 0.
        let other = DnsName::from_str("other.example.com.").unwrap();
        let AuthResult::Answer(mut resp) =
            engine.query(&other, RecordType::A, RecordClass::IN, false)
        else {
            panic!("expected answer");
        };
        let out_ecs = engine
            .apply_ecs_views(
                &other,
                RecordType::A,
                RecordClass::IN,
                Some(&ecs_24),
                None,
                &mut resp,
            )
            .unwrap();
        assert_eq!(out_ecs.scope_prefix_len, 0);
    }
}
