//! RFC 2136 Dynamic Updates in the Domain Name System (DDNS), Wave 6B.
//!
//! Supports authenticated (`RFC 8945 TSIG` + per-zone `allow_update` CIDR ACL)
//! atomic DNS updates over UDP, TCP, and DoT:
//! - Zone Section (`ZOCOUNT = 1`, `ZTYPE = SOA`, `ZCLASS = IN`)
//! - Prerequisite Section (`PRCOUNT`): `YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET`
//! - Update Section (`UPCOUNT`): add RR, delete specific RR, delete RRset, delete
//!   all RRsets at owner (preserving apex `SOA` and apex `NS`), `NOTZONE` check
//! - RFC 2136 §3.4.2.2 CNAME rules and the RFC 6672 DNAME rules: an update RR
//!   that would break them is ignored, as RFC 2136 ignores a conflicting CNAME
//! - Automatic SOA serial increment (RFC 2136 §3.6)
//!
//! [`plan_update`] evaluates an update against a zone without side effects.
//! An [`UpdateStore`] applies the plan to stable storage before the reply is
//! sent (RFC 2136 §3.5): with `source = "database"` that is one PostgreSQL
//! transaction. A server without a store answers NOTIMP. Updates for a
//! secondary zone go on to its primary (`update_forward`).

use super::cds;
use super::engine::AuthEngine;
use super::transfer::{TransferPolicy, serial_gt, zone_non_soa_records_sorted};
use super::zone::Zone;
use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use crate::protocol::tsig::{TsigResponseSigner, VerifiedTsig};
use crate::protocol::{Opcode, Rcode};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

/// RFC 2136 CLASS = NONE (254).
const CLASS_NONE: u16 = 254;
/// RFC 2136 CLASS = ANY (255).
const CLASS_ANY: u16 = 255;
/// RFC 1035 TYPE = ANY (255).
const TYPE_ANY: u16 = 255;

#[derive(Debug, Clone)]
struct UpdateRr {
    name: DnsName,
    rtype: RecordType,
    rclass_raw: u16,
    ttl: u32,
    rdlength: u16,
    rdata: Option<RData>,
}

#[derive(Debug)]
pub(super) struct ParsedUpdate {
    header: Header,
    pub(super) zone: Question,
    prerequisites: Vec<UpdateRr>,
    updates: Vec<UpdateRr>,
    /// Offset and type of the last record of the message, if it is in the
    /// additional section: the place of an OPT or a SIG(0).
    pub(super) last_additional: Option<(usize, RecordType)>,
}

fn decode_update_rr(buf: &[u8], offset: usize) -> Result<(UpdateRr, usize), Rcode> {
    let (name, name_len) = DnsName::decode(buf, offset).map_err(|_| Rcode::FormErr)?;
    let pos = offset.checked_add(name_len).ok_or(Rcode::FormErr)?;
    if pos + 10 > buf.len() {
        return Err(Rcode::FormErr);
    }
    let rtype_raw = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let rclass_raw = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
    let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]);
    let rdata_start = pos + 10;
    let rdata_end = rdata_start
        .checked_add(rdlength as usize)
        .ok_or(Rcode::FormErr)?;
    if rdata_end > buf.len() {
        return Err(Rcode::FormErr);
    }

    let rtype = RecordType::from(rtype_raw);
    let rdata = if rdlength == 0 {
        None
    } else {
        Some(
            RData::decode(rtype, buf, rdata_start, rdlength as usize)
                .map_err(|_| Rcode::FormErr)?,
        )
    };

    Ok((
        UpdateRr {
            name,
            rtype,
            rclass_raw,
            ttl,
            rdlength,
            rdata,
        },
        rdata_end - offset,
    ))
}

pub(super) fn parse_rfc2136_update(unsigned_wire: &[u8]) -> Result<ParsedUpdate, Rcode> {
    let header = Header::decode(unsigned_wire).map_err(|_| Rcode::FormErr)?;
    if header.opcode != Opcode::Update || header.qd_count != 1 {
        return Err(Rcode::FormErr);
    }
    let mut offset = HEADER_SIZE;
    let (zone, q_len) = Question::decode(unsigned_wire, offset).map_err(|_| Rcode::FormErr)?;
    offset += q_len;
    if zone.qtype != RecordType::SOA {
        return Err(Rcode::FormErr);
    }

    let mut prerequisites = Vec::with_capacity((header.an_count as usize).min(64));
    for _ in 0..header.an_count {
        let (rr, consumed) = decode_update_rr(unsigned_wire, offset)?;
        offset += consumed;
        prerequisites.push(rr);
    }

    let mut updates = Vec::with_capacity((header.ns_count as usize).min(64));
    for _ in 0..header.ns_count {
        let (rr, consumed) = decode_update_rr(unsigned_wire, offset)?;
        offset += consumed;
        updates.push(rr);
    }

    // Consume additional section (e.g. OPT); reject trailing garbage.
    let mut last_additional = None;
    for _ in 0..header.ar_count {
        let (rr, consumed) = decode_update_rr(unsigned_wire, offset)?;
        last_additional = Some((offset, rr.rtype));
        offset += consumed;
    }
    if offset != unsigned_wire.len() {
        return Err(Rcode::FormErr);
    }

    Ok(ParsedUpdate {
        header,
        zone,
        prerequisites,
        updates,
        last_additional,
    })
}

pub(super) fn build_update_response(
    req_header: &Header,
    zone: Option<&Question>,
    rcode: Rcode,
    verified_tsig: Option<&VerifiedTsig>,
    opt: Option<&EdnsOpt>,
) -> Vec<u8> {
    let questions = zone.cloned().into_iter().collect::<Vec<_>>();
    let mut wire = Message {
        header: Header {
            id: req_header.id,
            qr: true,
            opcode: Opcode::Update,
            aa: false,
            tc: false,
            rd: req_header.rd,
            ra: false,
            ad: false,
            cd: req_header.cd,
            rcode,
            qd_count: questions.len() as u16,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions,
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: opt.cloned(),
    }
    .encode();
    if let Some(v) = verified_tsig {
        let mut signer = TsigResponseSigner::from_verified(v);
        if let Err(err) = signer.sign_next(&mut wire) {
            tracing::error!(error = %err, "failed to TSIG-sign RFC 2136 UPDATE response; dropping unsigned frame");
            return Vec::new();
        }
    }
    wire
}

fn zone_has_owner(zone: &Zone, owner: &DnsName) -> bool {
    if *owner == zone.origin {
        return true;
    }
    zone.rrsets.keys().any(|(n, _, _)| n == owner)
}

fn zone_rrset_records(zone: &Zone, owner: &DnsName, rtype: RecordType) -> Vec<RData> {
    if *owner == zone.origin && rtype == RecordType::SOA {
        return vec![RData::SOA(zone.soa.clone())];
    }
    zone.lookup(owner, rtype)
        .map(|rrset| rrset.records.iter().map(|r| r.rdata.clone()).collect())
        .unwrap_or_default()
}

fn evaluate_prerequisites(zone: &Zone, prereqs: &[UpdateRr]) -> Result<(), Rcode> {
    let zclass_raw = u16::from(zone.rclass);
    // Group value-dependent prerequisites by (owner, rtype) for exact RRset match (RFC 2136 §3.2.5).
    let mut value_dependent: Vec<(DnsName, RecordType, Vec<RData>)> = Vec::new();

    for pr in prereqs {
        if !pr.name.is_subdomain_of(&zone.origin) {
            return Err(Rcode::NotZone);
        }
        let rtype_raw = u16::from(pr.rtype);
        if pr.rclass_raw == CLASS_ANY {
            if pr.ttl != 0 || pr.rdlength != 0 {
                return Err(Rcode::FormErr);
            }
            if rtype_raw == TYPE_ANY {
                // RFC 2136 §2.4.4: Name is in use.
                if !zone_has_owner(zone, &pr.name) {
                    return Err(Rcode::NxDomain);
                }
            } else {
                // RFC 2136 §2.4.1: RRset exists (value independent).
                if zone_rrset_records(zone, &pr.name, pr.rtype).is_empty() {
                    return Err(Rcode::NxRrset);
                }
            }
        } else if pr.rclass_raw == CLASS_NONE {
            if pr.ttl != 0 || pr.rdlength != 0 {
                return Err(Rcode::FormErr);
            }
            if rtype_raw == TYPE_ANY {
                // RFC 2136 §2.4.5: Name is NOT in use.
                if zone_has_owner(zone, &pr.name) {
                    return Err(Rcode::YxDomain);
                }
            } else {
                // RFC 2136 §2.4.3: RRset does NOT exist.
                if !zone_rrset_records(zone, &pr.name, pr.rtype).is_empty() {
                    return Err(Rcode::YxRrset);
                }
            }
        } else if pr.rclass_raw == zclass_raw {
            if pr.ttl != 0 || rtype_raw == TYPE_ANY {
                return Err(Rcode::FormErr);
            }
            let Some(ref rdata) = pr.rdata else {
                return Err(Rcode::FormErr);
            };
            if let Some(entry) = value_dependent
                .iter_mut()
                .find(|(n, t, _)| *n == pr.name && *t == pr.rtype)
            {
                // RFC 2136 §3.2.3 compares sets: a repeated RR counts once.
                if !entry.2.contains(rdata) {
                    entry.2.push(rdata.clone());
                }
            } else {
                value_dependent.push((pr.name.clone(), pr.rtype, vec![rdata.clone()]));
            }
        } else {
            return Err(Rcode::FormErr);
        }
    }

    for (owner, rtype, expected) in value_dependent {
        let actual = zone_rrset_records(zone, &owner, rtype);
        if actual.len() != expected.len()
            || !expected.iter().all(|e| actual.contains(e))
            || !actual.iter().all(|a| expected.contains(a))
        {
            return Err(Rcode::NxRrset);
        }
    }

    Ok(())
}

/// RFC 2136 §3.4.1: every update RR is inside the zone and well formed for
/// its CLASS before anything is applied.
fn prescan_updates(zone: &Zone, updates: &[UpdateRr]) -> Result<(), Rcode> {
    let zclass_raw = u16::from(zone.rclass);
    for up in updates {
        if !up.name.is_subdomain_of(&zone.origin) {
            return Err(Rcode::NotZone);
        }
        let rtype_raw = u16::from(up.rtype);
        let well_formed = if up.rclass_raw == zclass_raw {
            // RFC 2136 §3.4.1.2 & RFC 6895: reject ANY, meta/query, and reserved RRTYPEs on add.
            rtype_raw != TYPE_ANY
                && up.rtype.is_zone_data_type()
                && up.rdlength != 0
                && up.rdata.as_ref().is_none_or(|rdata| {
                    crate::auth::zone_parser::validate_new_rdata(up.rtype, rdata).is_ok()
                })
        } else if up.rclass_raw == CLASS_ANY {
            up.ttl == 0
                && up.rdlength == 0
                && (rtype_raw == TYPE_ANY || up.rtype.is_zone_data_type())
        } else if up.rclass_raw == CLASS_NONE {
            up.ttl == 0 && rtype_raw != TYPE_ANY && up.rtype.is_zone_data_type()
        } else {
            false
        };
        if !well_formed {
            return Err(Rcode::FormErr);
        }
    }
    Ok(())
}

/// DNSSEC records RFC 4035 §2.5 places at every signed owner, also beside a
/// CNAME (the same exemption as `Zone::validate_cname_owners`).
fn is_owner_dnssec_type(rtype: RecordType) -> bool {
    matches!(rtype, RecordType::RRSIG | RecordType::NSEC)
}

/// Address and protocol of a WKS record (RFC 1035 §3.4.2). RFC 2136 §3.4.2.2:
/// a WKS update RR replaces the one with the same address and protocol.
fn wks_service(rtype: RecordType, rdata: &RData) -> Option<&[u8]> {
    match rdata {
        RData::Raw { data, .. } if rtype == RecordType::Unknown(11) => data.get(..5),
        _ => None,
    }
}

/// Why adding an RR of `rtype` at `owner` would break the CNAME (RFC 2136
/// §3.4.2.2, RFC 2181 §10.1) or DNAME (RFC 6672) rules of the working zone,
/// if it would. RFC 2136 ignores such an update RR; the rest of the update
/// is applied. An existing CNAME or DNAME at `owner` is replaced, not a
/// conflict, so it is not counted here. A DNAME above existing names is not a
/// conflict either: it hides them (RFC 6672 §5.2).
fn add_conflict(
    working: &[ResourceRecord],
    origin: &DnsName,
    owner: &DnsName,
    rtype: RecordType,
) -> Option<&'static str> {
    let at_owner = |pred: &dyn Fn(RecordType) -> bool| {
        working
            .iter()
            .any(|record| record.name == *owner && pred(record.rtype))
    };
    if rtype == RecordType::CNAME {
        if owner == origin {
            return Some("a CNAME cannot be added at the zone apex");
        }
        if at_owner(&|t| t != RecordType::CNAME && !is_owner_dnssec_type(t)) {
            return Some("a CNAME cannot be added beside other data (RFC 2136 section 3.4.2.2)");
        }
    } else if !is_owner_dnssec_type(rtype) && at_owner(&|t| t == RecordType::CNAME) {
        return Some("data cannot be added beside a CNAME (RFC 2136 section 3.4.2.2)");
    }
    let hashed_or_signature = matches!(rtype, RecordType::NSEC3 | RecordType::RRSIG);
    if !hashed_or_signature
        && working.iter().any(|record| {
            record.rtype == RecordType::DNAME
                && record.name != *owner
                && owner.is_subdomain_of(&record.name)
        })
    {
        return Some("data cannot be added below a DNAME (RFC 6672 section 2.4)");
    }
    if rtype == RecordType::DNAME {
        if owner.labels().first().is_some_and(|label| label == "*") {
            return Some("a wildcard owner cannot hold a DNAME (RFC 6672 section 3.3)");
        }
        if owner != origin && at_owner(&|t| t == RecordType::NS) {
            return Some("a DNAME cannot be added beside a non-apex NS (RFC 6672 section 2.3)");
        }
    }
    if rtype == RecordType::NS && owner != origin && at_owner(&|t| t == RecordType::DNAME) {
        return Some("a non-apex NS cannot be added beside a DNAME (RFC 6672 section 2.3)");
    }
    None
}

/// Evaluate `update` against `zone` without side effects (RFC 2136 §3.2 to
/// §3.6). `Ok(None)` means the update changes nothing; `Ok(Some(zone))` is
/// the complete next version of the zone, with the SOA serial already
/// advanced, which the loader would accept (`Zone::validate_for_serving`).
pub fn plan_update(zone: &Zone, update: &PreparedUpdate) -> Result<Option<Zone>, Rcode> {
    // 1. Evaluate all prerequisites atomically before any mutation (RFC 2136 §3.2).
    evaluate_prerequisites(zone, &update.prerequisites)?;
    // 2. Prescan all update records for zone containment and syntax (RFC 2136 §3.4.1).
    prescan_updates(zone, &update.updates)?;

    // 3. Apply updates to a working copy of non-SOA records + SOA (RFC 2136 §3.4.2).
    let zclass_raw = u16::from(zone.rclass);
    let mut working = zone_non_soa_records_sorted(zone);
    let mut new_soa = zone.soa.clone();
    let mut new_soa_ttl = zone.soa_ttl;
    let mut explicit_soa_update = false;
    let mut mutated = false;

    for up in &update.updates {
        let rtype_raw = u16::from(up.rtype);
        if up.rclass_raw == zclass_raw {
            // Add RR (RFC 2136 §3.4.2.2).
            let Some(ref rdata) = up.rdata else {
                continue;
            };
            if up.rtype == RecordType::SOA {
                if up.name == zone.origin
                    && let RData::SOA(ref candidate_soa) = *rdata
                    && serial_gt(candidate_soa.serial, new_soa.serial)
                {
                    new_soa = candidate_soa.clone();
                    new_soa_ttl = up.ttl;
                    explicit_soa_update = true;
                    mutated = true;
                }
                continue;
            }
            if let Some(reason) = add_conflict(&working, &zone.origin, &up.name, up.rtype) {
                tracing::info!(
                    zone = %zone.origin,
                    owner = %up.name,
                    rtype = ?up.rtype,
                    reason,
                    "Ignored an RFC 2136 update RR"
                );
                continue;
            }
            if matches!(up.rtype, cds::CDS_TYPE | cds::CDNSKEY_TYPE)
                && cds::mixes_delete(
                    working
                        .iter()
                        .filter(|r| r.name == up.name && r.rtype == up.rtype && r.rdata != *rdata)
                        .map(|r| &r.rdata)
                        .chain(std::iter::once(rdata)),
                )
            {
                tracing::info!(
                    zone = %zone.origin,
                    owner = %up.name,
                    rtype = ?up.rtype,
                    reason = "a delete signal is the only record of its RRset (RFC 8078 section 4)",
                    "Ignored an RFC 2136 update RR"
                );
                continue;
            }
            if let Some(service) = wks_service(up.rtype, rdata) {
                working.retain(|r| {
                    r.name != up.name
                        || r.rdata == *rdata
                        || wks_service(r.rtype, &r.rdata) != Some(service)
                });
            }
            let singleton = matches!(up.rtype, RecordType::CNAME | RecordType::DNAME);
            let duplicate = working
                .iter()
                .any(|r| r.name == up.name && r.rtype == up.rtype && r.rdata == *rdata);
            if singleton && !duplicate {
                // One CNAME or DNAME per owner: the update RR replaces it.
                working.retain(|r| !(r.name == up.name && r.rtype == up.rtype));
            }
            // RFC 2136 §3.4.2.2 replaces a duplicate RR with the update RR,
            // and RFC 2181 §5.2 gives the whole RRset one TTL.
            for existing in &mut working {
                if existing.name == up.name
                    && existing.rtype == up.rtype
                    && up.rtype != RecordType::RRSIG
                    && existing.ttl != up.ttl
                {
                    existing.ttl = up.ttl;
                    mutated = true;
                }
            }
            if !duplicate {
                working.push(ResourceRecord {
                    name: up.name.clone(),
                    rtype: up.rtype,
                    rclass: RecordClass::from(zclass_raw),
                    ttl: up.ttl,
                    rdata: rdata.clone(),
                });
                mutated = true;
            }
        } else if up.rclass_raw == CLASS_ANY {
            if rtype_raw == TYPE_ANY {
                // Delete all RRsets at owner, preserving apex SOA & NS (RFC 2136 §3.4.2.3).
                let before = working.len();
                working.retain(|r| {
                    if r.name != up.name {
                        return true;
                    }
                    up.name == zone.origin && r.rtype == RecordType::NS
                });
                if working.len() != before {
                    mutated = true;
                }
            } else {
                // Delete an RRset (never delete apex SOA or apex NS).
                if up.name == zone.origin
                    && (up.rtype == RecordType::SOA || up.rtype == RecordType::NS)
                {
                    continue;
                }
                let before = working.len();
                working.retain(|r| !(r.name == up.name && r.rtype == up.rtype));
                if working.len() != before {
                    mutated = true;
                }
            }
        } else if up.rclass_raw == CLASS_NONE {
            // Delete a specific RR (RFC 2136 §3.4.2.4).
            if up.name == zone.origin && up.rtype == RecordType::SOA {
                continue;
            }
            if up.name == zone.origin && up.rtype == RecordType::NS {
                let ns_count = working
                    .iter()
                    .filter(|r| r.name == zone.origin && r.rtype == RecordType::NS)
                    .count();
                if ns_count <= 1 {
                    continue;
                }
            }
            let Some(ref rdata) = up.rdata else {
                continue;
            };
            let before = working.len();
            working.retain(|r| !(r.name == up.name && r.rtype == up.rtype && r.rdata == *rdata));
            if working.len() != before {
                mutated = true;
            }
        }
    }

    if !mutated {
        return Ok(None);
    }

    // 4. Auto-increment SOA serial if not explicitly updated (RFC 2136 §3.6).
    if !explicit_soa_update {
        new_soa.serial = new_soa.serial.wrapping_add(1);
    }

    // 5. Rebuild the candidate zone and hold it to the loader's rules, so a
    //    stored update can always be loaded again (ARCH-004).
    let mut candidate = Zone::new(zone.origin.clone(), new_soa, new_soa_ttl);
    for rr in working {
        if let Err(err) = candidate.add_record(rr) {
            tracing::warn!(
                zone = %zone.origin,
                error = %err,
                "RFC 2136 UPDATE rejected atomically by zone invariant check"
            );
            return Err(Rcode::Refused);
        }
    }
    if let Err(err) = candidate.validate_for_serving() {
        tracing::warn!(
            zone = %zone.origin,
            error = %err,
            "RFC 2136 UPDATE rejected: the updated zone would not load"
        );
        return Err(Rcode::Refused);
    }
    Ok(Some(candidate))
}

/// An authenticated, authorized RFC 2136 UPDATE for one primary zone of this
/// server, ready to be planned against the zone's stored state.
#[derive(Debug)]
pub struct PreparedUpdate {
    header: Header,
    zone_question: Question,
    prerequisites: Vec<UpdateRr>,
    updates: Vec<UpdateRr>,
    client_ip: IpAddr,
    verified_tsig: Option<VerifiedTsig>,
    /// The OPT of the response, when the request had one.
    opt: Option<EdnsOpt>,
}

impl PreparedUpdate {
    /// The zone the update names (RFC 2136 §2.3 Zone Section).
    pub fn origin(&self) -> &DnsName {
        &self.zone_question.name
    }

    pub fn client_ip(&self) -> IpAddr {
        self.client_ip
    }

    /// Canonical name of the TSIG key that signed the update, if any.
    pub fn tsig_key_name(&self) -> Option<String> {
        self.verified_tsig
            .as_ref()
            .map(|verified| verified.key.canonical_key_id())
    }

    /// The UPDATE response with `rcode`, TSIG-signed when the request was.
    pub fn respond(&self, rcode: Rcode) -> Vec<u8> {
        build_update_response(
            &self.header,
            Some(&self.zone_question),
            rcode,
            self.verified_tsig.as_ref(),
            self.opt.as_ref(),
        )
    }
}

/// The future an [`UpdateStore`] returns: the RCODE of the update.
pub type UpdateFuture<'a> = Pin<Box<dyn Future<Output = Rcode> + Send + 'a>>;

/// Applies a prepared update to stable storage (RFC 2136 §3.5) and makes it
/// visible to queries. NOERROR means the update is stored; any failure to
/// store it is SERVFAIL, and then nothing changed.
pub trait UpdateStore: Send + Sync {
    fn apply<'a>(&'a self, update: &'a PreparedUpdate) -> UpdateFuture<'a>;
}

/// True when `wire` is an RFC 2136 UPDATE request.
pub fn is_update(wire: &[u8]) -> bool {
    Header::decode(wire).is_ok_and(|header| !header.qr && header.opcode == Opcode::Update)
}

/// Answer an RFC 2136 UPDATE received over UDP, TCP or DoT. `None` when
/// `wire` is not an UPDATE or zone transfers and updates are disabled, so
/// the caller handles it as any other message. An update that goes on to the
/// primary of a secondary zone is answered within `forward_budget`.
pub async fn handle_update(
    wire: &[u8],
    client_ip: IpAddr,
    auth: &AuthEngine,
    forward_budget: Duration,
) -> Option<Vec<u8>> {
    let policy = auth.transfer_policy();
    if !policy.is_enabled() || !is_update(wire) {
        return None;
    }
    if let Some(reply) =
        super::update_forward::forward_update(wire, client_ip, auth, forward_budget).await
    {
        return Some(reply);
    }
    let opt = crate::listener::reply_opt(wire, client_ip);
    let (raw_header, unsigned_wire, verified_tsig) =
        match super::transfer::verify_request_tsig(wire, policy, client_ip) {
            Ok(verified) => verified,
            Err(reply) => return Some(reply),
        };
    let opt = match opt {
        Ok(opt) => opt,
        Err(bad) => {
            return Some(super::transfer::bad_edns_reply(
                &raw_header,
                &bad,
                verified_tsig.as_ref(),
            ));
        }
    };
    let prepared = match prepare_update(
        &raw_header,
        &unsigned_wire,
        client_ip,
        auth,
        policy,
        verified_tsig,
        opt,
    ) {
        Ok(prepared) => prepared,
        Err(reply) => return Some(reply),
    };
    let Some(store) = auth.update_store() else {
        tracing::warn!(
            zone = %prepared.origin(),
            %client_ip,
            "Refused RFC 2136 UPDATE: this server has no store for updates"
        );
        return Some(prepared.respond(Rcode::NotImp));
    };
    let rcode = store.apply(&prepared).await;
    Some(prepared.respond(rcode))
}

/// Parse an UPDATE and check that it targets a primary zone of this server
/// and that the client may update it. The reply to send is the error.
fn prepare_update(
    raw_header: &Header,
    unsigned_wire: &[u8],
    client_ip: IpAddr,
    auth: &AuthEngine,
    policy: &TransferPolicy,
    verified_tsig: Option<VerifiedTsig>,
    opt: Option<EdnsOpt>,
) -> Result<PreparedUpdate, Vec<u8>> {
    let parsed = match parse_rfc2136_update(unsigned_wire) {
        Ok(p) => p,
        Err(rcode) => {
            return Err(build_update_response(
                raw_header,
                None,
                rcode,
                verified_tsig.as_ref(),
                opt.as_ref(),
            ));
        }
    };
    let refuse = |rcode: Rcode| {
        build_update_response(
            &parsed.header,
            Some(&parsed.zone),
            rcode,
            verified_tsig.as_ref(),
            opt.as_ref(),
        )
    };

    let Some(zone) = auth
        .catalog()
        .find_zone(&parsed.zone.name)
        .filter(|z| z.origin == parsed.zone.name && z.rclass == parsed.zone.qclass)
    else {
        return Err(refuse(Rcode::NotAuth));
    };

    // RFC 2136 §3.1: never locally mutate a secondary/slave zone via DDNS.
    // An update that may go on to the primary has been forwarded already.
    if auth
        .secondary_zones()
        .iter()
        .any(|s| s.origin == zone.origin)
    {
        tracing::warn!(
            zone = %zone.origin,
            %client_ip,
            "Refused RFC 2136 UPDATE targeting a secondary/slave zone"
        );
        return Err(refuse(Rcode::Refused));
    }

    let rule = policy.rule_for(&zone.origin);
    if !rule.authorizes_update(client_ip, verified_tsig.as_ref().map(|v| &v.key)) {
        tracing::warn!(
            zone = %zone.origin,
            %client_ip,
            "Refused unauthorized RFC 2136 UPDATE request"
        );
        return Err(refuse(Rcode::Refused));
    }

    Ok(PreparedUpdate {
        header: parsed.header,
        zone_question: parsed.zone,
        prerequisites: parsed.prerequisites,
        updates: parsed.updates,
        client_ip,
        verified_tsig,
        opt,
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::auth::catalog::ZoneCatalog;
    use crate::auth::transfer::{TransferPolicy, ZoneTransferRule};
    use crate::protocol::tsig::TsigKeyRing;
    use crate::security::acl::RecursionAcl;
    use std::collections::HashMap;
    use std::sync::Arc;

    /// Applies plans to the in-memory catalog, one update at a time: the
    /// planning rules without PostgreSQL.
    struct MemoryUpdateStore {
        catalog: ZoneCatalog,
        lock: tokio::sync::Mutex<()>,
    }

    impl UpdateStore for MemoryUpdateStore {
        fn apply<'a>(&'a self, update: &'a PreparedUpdate) -> UpdateFuture<'a> {
            Box::pin(async move {
                let _guard = self.lock.lock().await;
                let Some(zone) = self.catalog.find_zone(update.origin()) else {
                    return Rcode::NotAuth;
                };
                match plan_update(&zone, update) {
                    Ok(Some(candidate)) => {
                        self.catalog.insert(candidate);
                        Rcode::NoError
                    }
                    Ok(None) => Rcode::NoError,
                    Err(rcode) => rcode,
                }
            })
        }
    }

    pub(crate) fn with_memory_store(engine: AuthEngine, catalog: &ZoneCatalog) -> AuthEngine {
        engine.with_update_store(Arc::new(MemoryUpdateStore {
            catalog: catalog.clone(),
            lock: tokio::sync::Mutex::new(()),
        }))
    }

    /// An engine over `catalog` that accepts unsigned updates from
    /// 127.0.0.1 and applies them to `catalog`.
    pub(crate) fn engine_accepting_updates_from_loopback(catalog: &ZoneCatalog) -> AuthEngine {
        let policy = Arc::new(TransferPolicy::new(
            true,
            TsigKeyRing::new(),
            ZoneTransferRule {
                allow_transfer: RecursionAcl::from_cidrs(&[]),
                allow_notify: RecursionAcl::from_cidrs(&[]),
                allow_update: RecursionAcl::from_cidrs(&["127.0.0.1/32".into()]),
                also_notify: Vec::new(),
                allowed_tsig_keys: Vec::new(),
                require_tsig: false,
                notify_tsig_key: None,
            },
            HashMap::new(),
        ));
        with_memory_store(
            AuthEngine::new(catalog.clone()).with_transfer_policy(policy),
            catalog,
        )
    }

    /// An unsigned UPDATE for `zone` that adds `owner` A `ipv4` (TTL 300).
    pub(crate) fn add_a_update(id: u16, zone: &str, owner: &str, ipv4: [u8; 4]) -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&id.to_be_bytes());
        // QR=0, OPCODE=5 (UPDATE); ZOCOUNT=1, PRCOUNT=0, UPCOUNT=1, ADCOUNT=0.
        wire.extend_from_slice(&[0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0]);
        DnsName::from_str(zone).unwrap().encode(&mut wire);
        wire.extend_from_slice(&[0, 6, 0, 1]);
        DnsName::from_str(owner).unwrap().encode(&mut wire);
        wire.extend_from_slice(&[0, 1, 0, 1]);
        wire.extend_from_slice(&300u32.to_be_bytes());
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&ipv4);
        wire
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{engine_accepting_updates_from_loopback, with_memory_store};
    use super::*;
    use crate::auth::catalog::ZoneCatalog;
    use crate::auth::transfer::ZoneTransferRule;
    use crate::auth::zone_parser::parse_zone_str;
    use crate::protocol::tsig::{TsigAlgorithm, TsigKey, TsigKeyRing, sign_request};
    use crate::security::acl::RecursionAcl;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    async fn send(wire: &[u8], client_ip: IpAddr, auth: &AuthEngine) -> Rcode {
        let reply = handle_update(wire, client_ip, auth, Duration::from_secs(5))
            .await
            .expect("an UPDATE is handled when transfers are enabled");
        Header::decode(&reply).unwrap().rcode
    }

    /// One raw RR: owner, TYPE, CLASS, TTL, RDATA.
    type RawRr<'a> = (&'a str, u16, u16, u32, &'a [u8]);

    fn encode_raw_update(
        id: u16,
        zone_name: &str,
        prereqs: &[RawRr<'_>],
        updates: &[RawRr<'_>],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        let hdr = Header {
            id,
            qr: false,
            opcode: Opcode::Update,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: prereqs.len() as u16,
            ns_count: updates.len() as u16,
            ar_count: 0,
        };
        hdr.encode(&mut buf);
        let zname = DnsName::from_str(zone_name).unwrap();
        zname.encode(&mut buf);
        buf.extend_from_slice(&u16::from(RecordType::SOA).to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());

        for &(name, rtype, rclass, ttl, rdata) in prereqs.iter().chain(updates.iter()) {
            DnsName::from_str(name).unwrap().encode(&mut buf);
            buf.extend_from_slice(&rtype.to_be_bytes());
            buf.extend_from_slice(&rclass.to_be_bytes());
            buf.extend_from_slice(&ttl.to_be_bytes());
            buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            buf.extend_from_slice(rdata);
        }
        buf
    }

    #[tokio::test]
    async fn rfc2136_update_add_prereq_delete_and_security_break_tests() {
        let origin = DnsName::from_str("ddns.test.").unwrap();
        let zone = parse_zone_str(
            "$ORIGIN ddns.test.\n$TTL 300\n@ IN SOA ns1.ddns.test. hostmaster.ddns.test. 100 3600 600 86400 120\n@ IN NS ns1.ddns.test.\nns1 IN A 192.0.2.1\n",
            &origin,
        )
        .unwrap();

        let key = TsigKey::new(
            DnsName::from_str("ddns-key.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let mut keyring = TsigKeyRing::new();
        keyring.insert(key.clone());

        let policy = Arc::new(TransferPolicy::new(
            true,
            keyring,
            ZoneTransferRule {
                allow_transfer: RecursionAcl::from_cidrs(&[]),
                allow_notify: RecursionAcl::from_cidrs(&[]),
                allow_update: RecursionAcl::from_cidrs(&["127.0.0.1/32".into()]),
                also_notify: Vec::new(),
                allowed_tsig_keys: vec![key.canonical_key_id()],
                require_tsig: true,
                notify_tsig_key: None,
            },
            HashMap::new(),
        ));

        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = with_memory_store(
            AuthEngine::new(catalog.clone()).with_transfer_policy(policy.clone()),
            &catalog,
        );
        let allowed_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let denied_ip = IpAddr::V6(Ipv6Addr::LOCALHOST);

        // 1. Break-test: unsigned UPDATE rejected with REFUSED.
        let unsigned = encode_raw_update(
            1,
            "ddns.test.",
            &[],
            &[("dyn.ddns.test.", 1, 1, 60, &[192, 0, 2, 55])],
        );
        assert_eq!(send(&unsigned, allowed_ip, &auth).await, Rcode::Refused);

        // 2. Break-test: TSIG-signed UPDATE from disallowed IP rejected with REFUSED.
        let mut signed_denied = unsigned.clone();
        sign_request(&mut signed_denied, &key).unwrap();
        assert_eq!(send(&signed_denied, denied_ip, &auth).await, Rcode::Refused);

        // 3. Valid TSIG-signed UPDATE with NXDOMAIN prerequisite adds dyn.ddns.test. A 192.0.2.55 and bumps serial.
        let mut add_req = encode_raw_update(
            2,
            "ddns.test.",
            &[("dyn.ddns.test.", TYPE_ANY, CLASS_NONE, 0, &[])],
            &[("dyn.ddns.test.", 1, 1, 60, &[192, 0, 2, 55])],
        );
        sign_request(&mut add_req, &key).unwrap();
        assert_eq!(send(&add_req, allowed_ip, &auth).await, Rcode::NoError);
        let z = catalog.find_zone(&origin).unwrap();
        assert_eq!(z.soa.serial, 101);
        assert!(
            z.lookup(&DnsName::from_str("dyn.ddns.test.").unwrap(), RecordType::A)
                .is_some()
        );

        // 4. Repeating the same NXDOMAIN prerequisite now fails with YXDOMAIN!
        let mut dup_prereq = encode_raw_update(
            3,
            "ddns.test.",
            &[("dyn.ddns.test.", TYPE_ANY, CLASS_NONE, 0, &[])],
            &[("dyn.ddns.test.", 1, 1, 60, &[192, 0, 2, 56])],
        );
        sign_request(&mut dup_prereq, &key).unwrap();
        assert_eq!(send(&dup_prereq, allowed_ip, &auth).await, Rcode::YxDomain);

        // 5. Out-of-zone owner fails with NOTZONE.
        let mut notzone = encode_raw_update(
            4,
            "ddns.test.",
            &[],
            &[("evil.other.test.", 1, 1, 60, &[192, 0, 2, 99])],
        );
        sign_request(&mut notzone, &key).unwrap();
        assert_eq!(send(&notzone, allowed_ip, &auth).await, Rcode::NotZone);

        // 6. Delete RRset with CLASS=ANY, RDLENGTH=0 removes dyn.ddns.test. and bumps serial to 102.
        let mut del_req = encode_raw_update(
            5,
            "ddns.test.",
            &[("dyn.ddns.test.", 1, CLASS_ANY, 0, &[])],
            &[("dyn.ddns.test.", 1, CLASS_ANY, 0, &[])],
        );
        sign_request(&mut del_req, &key).unwrap();
        assert_eq!(send(&del_req, allowed_ip, &auth).await, Rcode::NoError);
        let z = catalog.find_zone(&origin).unwrap();
        assert_eq!(z.soa.serial, 102);
        assert!(
            z.lookup(&DnsName::from_str("dyn.ddns.test.").unwrap(), RecordType::A)
                .is_none()
        );
    }

    #[tokio::test]
    async fn sec_audit_d1_d2_d3_ddns_rejects_meta_types_secondary_zones_and_serializes_concurrent_updates()
     {
        let origin = DnsName::from_str("ddns-sec.test.").unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(
            crate::auth::zone_parser::parse_zone_str(
                "$ORIGIN ddns-sec.test.\n$TTL 300\n@ IN SOA ns1.ddns-sec.test. admin.ddns-sec.test. 200 3600 600 86400 300\n@ IN NS ns1.ddns-sec.test.\n",
                &origin,
            )
            .unwrap(),
        );
        let key = TsigKey::new(
            DnsName::from_str("ddns.key.").unwrap(),
            TsigAlgorithm::HmacSha256,
            vec![0x5Au8; 32],
        )
        .unwrap();
        let mut keyring = crate::protocol::tsig::TsigKeyRing::new();
        keyring.insert(key.clone());
        let policy = TransferPolicy::new(
            true,
            keyring,
            ZoneTransferRule {
                allow_transfer: RecursionAcl::from_cidrs(&[]),
                allow_notify: RecursionAcl::from_cidrs(&[]),
                allow_update: RecursionAcl::from_cidrs(&["127.0.0.1/32".into()]),
                also_notify: Vec::new(),
                require_tsig: true,
                allowed_tsig_keys: vec![key.canonical_key_id()],
                notify_tsig_key: None,
            },
            std::collections::HashMap::new(),
        );
        let allowed_ip: IpAddr = "127.0.0.1".parse().unwrap();

        // D1: Meta/query RRTYPEs (OPT=41, AXFR=252) MUST return FORMERR.
        let auth = with_memory_store(
            AuthEngine::new(catalog.clone())
                .with_transfer_policy(std::sync::Arc::new(policy.clone())),
            &catalog,
        );
        for meta_type in [41u16, 252u16, 128u16] {
            let mut req = encode_raw_update(
                10,
                "ddns-sec.test.",
                &[],
                &[("bad.ddns-sec.test.", meta_type, 1, 60, &[1, 2, 3, 4])],
            );
            sign_request(&mut req, &key).unwrap();
            assert_eq!(
                send(&req, allowed_ip, &auth).await,
                Rcode::FormErr,
                "meta RRTYPE {meta_type} must be rejected with FORMERR"
            );
        }

        // D2: Secondary/slave zone MUST refuse even TSIG-authenticated DDNS UPDATE.
        let (sec_tx, _sec_rx) = tokio::sync::mpsc::channel(4);
        let secondary_auth = AuthEngine::new(catalog.clone())
            .with_transfer_policy(std::sync::Arc::new(policy.clone()))
            .with_secondary_zones(
                vec![crate::auth::secondary::SecondaryZoneSpec {
                    origin: origin.clone(),
                    primaries: vec!["127.0.0.1:5353".parse().unwrap()],
                    tsig_key: None,
                    allow_update_forwarding: RecursionAcl::from_cidrs(&[]),
                    min_refresh_secs: 60,
                    max_refresh_secs: 3600,
                }],
                sec_tx,
            );
        let mut sec_upd = encode_raw_update(
            11,
            "ddns-sec.test.",
            &[],
            &[("slave.ddns-sec.test.", 1, 1, 60, &[192, 0, 2, 11])],
        );
        sign_request(&mut sec_upd, &key).unwrap();
        assert_eq!(
            send(&sec_upd, allowed_ip, &secondary_auth).await,
            Rcode::Refused
        );

        // D3: Concurrent updates MUST NOT lose any record or serial bump.
        let auth = std::sync::Arc::new(auth);
        let mut tasks = Vec::new();
        for i in 0u8..8 {
            let auth_c = auth.clone();
            let key_c = key.clone();
            tasks.push(tokio::spawn(async move {
                let host = format!("c{i}.ddns-sec.test.");
                let mut req = encode_raw_update(
                    100 + u16::from(i),
                    "ddns-sec.test.",
                    &[],
                    &[(&host, 1, 1, 60, &[192, 0, 2, 100 + i])],
                );
                sign_request(&mut req, &key_c).unwrap();
                assert_eq!(send(&req, allowed_ip, &auth_c).await, Rcode::NoError);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let final_zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(
            final_zone.soa.serial, 208,
            "all 8 concurrent updates must increment serial"
        );
        for i in 0u8..8 {
            let name = DnsName::from_str(&format!("c{i}.ddns-sec.test.")).unwrap();
            assert!(
                final_zone.lookup(&name, RecordType::A).is_some(),
                "concurrent update c{i} was lost!"
            );
        }
    }

    /// ACL-only updates from 127.0.0.1 against `zone_text`, applied in memory.
    fn acl_engine(origin: &DnsName, zone_text: &str) -> (AuthEngine, ZoneCatalog) {
        let catalog = ZoneCatalog::new();
        catalog.insert(parse_zone_str(zone_text, origin).unwrap());
        let engine = engine_accepting_updates_from_loopback(&catalog);
        (engine, catalog)
    }

    fn name_rdata(name: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        DnsName::from_str(name).unwrap().encode(&mut wire);
        wire
    }

    fn rdatas(zone: &Zone, owner: &str, rtype: RecordType) -> Vec<RData> {
        zone_rrset_records(zone, &DnsName::from_str(owner).unwrap(), rtype)
    }

    #[tokio::test]
    async fn rfc2136_wks_replacement_and_repeated_prerequisites() {
        let origin = DnsName::from_str("small.test.").unwrap();
        let (auth, catalog) = acl_engine(
            &origin,
            "$ORIGIN small.test.\n$TTL 300\n@ IN SOA ns1 admin 1 3600 600 86400 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n",
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // §3.4.2.2: address 192.0.2.1 with TCP is replaced, with UDP added.
        let wks = |protocol: u8, ports: u8| [192, 0, 2, 1, protocol, ports];
        let owner = "svc.small.test.";
        for rdata in [wks(6, 1), wks(17, 1), wks(6, 2)] {
            let wire = encode_raw_update(1, "small.test.", &[], &[(owner, 11, 1, 60, &rdata)]);
            assert_eq!(send(&wire, ip, &auth).await, Rcode::NoError);
        }
        let zone = catalog.find_zone(&origin).unwrap();
        let wks_type = RecordType::Unknown(11);
        let stored = rdatas(&zone, owner, wks_type);
        assert_eq!(stored.len(), 2);
        for rdata in [wks(17, 1), wks(6, 2)] {
            assert!(stored.contains(&RData::decode(wks_type, &rdata, 0, 6).unwrap()));
        }

        // §3.2.3: a repeated prerequisite RR is one member of the set.
        let same: RawRr<'_> = ("ns1.small.test.", 1, 1, 0, &[192, 0, 2, 1]);
        let wire = encode_raw_update(2, "small.test.", &[same, same], &[]);
        assert_eq!(send(&wire, ip, &auth).await, Rcode::NoError);
    }

    /// RFC 8078 §4: a delete signal never shares its RRset. An update that
    /// first deletes the RRset replaces it.
    #[tokio::test]
    async fn a_cds_delete_signal_is_not_added_beside_other_cds_records() {
        let origin = DnsName::from_str("rules.test.").unwrap();
        let (auth, catalog) = acl_engine(
            &origin,
            "$ORIGIN rules.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 10 3600 600 86400 120\n\
             @ IN NS ns1\nns1 IN A 192.0.2.1\n@ IN CDS \\# 5 00010f0307\n",
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let delete = cds::CDS_DELETE;
        let add = ("rules.test.", 59, 1, 300, &delete[..]);
        let stored = |catalog: &ZoneCatalog| {
            rdatas(
                &catalog.find_zone(&origin).unwrap(),
                "rules.test.",
                cds::CDS_TYPE,
            )
        };
        let update = encode_raw_update(51, "rules.test.", &[], &[add]);
        assert_eq!(send(&update, ip, &auth).await, Rcode::NoError);
        assert_eq!(stored(&catalog).len(), 1);
        assert!(!cds::is_delete(&stored(&catalog)[0]));

        let clear = ("rules.test.", 59, 255, 0, &[][..]);
        let update = encode_raw_update(52, "rules.test.", &[], &[clear, add]);
        assert_eq!(send(&update, ip, &auth).await, Rcode::NoError);
        assert_eq!(stored(&catalog).len(), 1);
        assert!(cds::is_delete(&stored(&catalog)[0]));
    }

    /// RFC 3597 §6: names in an SVCB record compare with their case, names in
    /// the types older than that RFC without it (RFC 2136 §1.1.2).
    #[tokio::test]
    async fn names_in_rdata_compare_by_the_age_of_their_type() {
        let origin = DnsName::from_str("rules.test.").unwrap();
        let (auth, catalog) = acl_engine(
            &origin,
            "$ORIGIN rules.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 10 3600 600 86400 120\n\
             @ IN NS ns1\nns1 IN A 192.0.2.1\nsvc IN SVCB 1 Host\nkx IN TYPE36 \\# 8 0001 0448 6f73 7400\n",
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let svcb = |name: &str| [vec![0, 1], name_rdata(name)].concat();
        let (lower, mixed) = (svcb("host.rules.test."), svcb("Host.rules.test."));
        let kx = svcb("host.");
        let svcb_type = RecordType::SVCB;

        // The other spelling is another record: deleting it removes nothing.
        let delete = [("svc.rules.test.", 64, 254, 0, &lower[..])];
        let update = encode_raw_update(41, "rules.test.", &[], &delete);
        assert_eq!(send(&update, ip, &auth).await, Rcode::NoError);
        let zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(rdatas(&zone, "svc.rules.test.", svcb_type).len(), 1);

        // Both can exist together, and the KX is found in either spelling.
        let update = encode_raw_update(
            42,
            "rules.test.",
            &[],
            &[
                ("svc.rules.test.", 64, 1, 300, &lower),
                ("kx.rules.test.", 36, 254, 0, &kx),
            ],
        );
        assert_eq!(send(&update, ip, &auth).await, Rcode::NoError);
        let zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(rdatas(&zone, "svc.rules.test.", svcb_type).len(), 2);
        assert!(rdatas(&zone, "kx.rules.test.", RecordType::Unknown(36)).is_empty());

        let delete = [("svc.rules.test.", 64, 254, 0, &mixed[..])];
        let update = encode_raw_update(43, "rules.test.", &[], &delete);
        assert_eq!(send(&update, ip, &auth).await, Rcode::NoError);
        let zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(
            rdatas(&zone, "svc.rules.test.", svcb_type),
            vec![RData::decode(svcb_type, &lower, 0, lower.len()).unwrap()]
        );
    }

    #[tokio::test]
    async fn update_rrs_that_break_cname_or_dname_rules_are_ignored_and_the_rest_applies() {
        let origin = DnsName::from_str("rules.test.").unwrap();
        let (auth, catalog) = acl_engine(
            &origin,
            "$ORIGIN rules.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 10 3600 600 86400 120\n\
             @ IN NS ns1\nns1 IN A 192.0.2.1\nhost IN A 192.0.2.2\nalias IN CNAME host\n\
             dn IN DNAME target.example.\ny.parent IN A 192.0.2.3\ndeleg IN NS ns.elsewhere.example.\n",
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let cname_other = name_rdata("other.rules.test.");
        let dname_new = name_rdata("moved.example.");
        let cname_new = name_rdata("ns1.rules.test.");
        let ns_any = name_rdata("ns.elsewhere.example.");
        let update = encode_raw_update(
            40,
            "rules.test.",
            &[],
            &[
                // RFC 2136 §3.4.2.2: CNAME beside other data, data beside a CNAME.
                ("host.rules.test.", 5, 1, 300, &cname_other),
                ("alias.rules.test.", 1, 1, 300, &[192, 0, 2, 9]),
                ("rules.test.", 5, 1, 300, &cname_other),
                // RFC 6672: below a DNAME, wildcard, non-apex NS.
                ("x.dn.rules.test.", 1, 1, 300, &[192, 0, 2, 10]),
                ("*.wild.rules.test.", 39, 1, 300, &dname_new),
                ("deleg.rules.test.", 39, 1, 300, &dname_new),
                ("dn.rules.test.", 2, 1, 300, &ns_any),
                ("alias.rules.test.", 39, 1, 300, &dname_new),
                // Applied: a new name, and the singleton replacements.
                ("fresh.rules.test.", 1, 1, 300, &[192, 0, 2, 11]),
                ("alias.rules.test.", 5, 1, 300, &cname_new),
                ("dn.rules.test.", 39, 1, 300, &dname_new),
            ],
        );
        assert_eq!(send(&update, ip, &auth).await, Rcode::NoError);
        let zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(
            zone.soa.serial, 11,
            "the applied part advances the serial once"
        );
        assert!(rdatas(&zone, "host.rules.test.", RecordType::CNAME).is_empty());
        assert!(rdatas(&zone, "alias.rules.test.", RecordType::A).is_empty());
        assert!(rdatas(&zone, "rules.test.", RecordType::CNAME).is_empty());
        assert!(rdatas(&zone, "x.dn.rules.test.", RecordType::A).is_empty());
        assert!(rdatas(&zone, "*.wild.rules.test.", RecordType::DNAME).is_empty());
        assert!(rdatas(&zone, "deleg.rules.test.", RecordType::DNAME).is_empty());
        assert!(rdatas(&zone, "dn.rules.test.", RecordType::NS).is_empty());
        assert!(rdatas(&zone, "alias.rules.test.", RecordType::DNAME).is_empty());
        assert_eq!(rdatas(&zone, "fresh.rules.test.", RecordType::A).len(), 1);
        assert_eq!(
            rdatas(&zone, "alias.rules.test.", RecordType::CNAME),
            vec![RData::CNAME(DnsName::from_str("ns1.rules.test.").unwrap())],
            "a CNAME update RR replaces the CNAME"
        );
        assert_eq!(
            rdatas(&zone, "dn.rules.test.", RecordType::DNAME),
            vec![RData::decode(RecordType::DNAME, &dname_new, 0, dname_new.len()).unwrap()],
            "a DNAME update RR replaces the DNAME"
        );
        zone.validate_for_serving()
            .expect("the published zone keeps the loader's rules");
    }

    /// RFC 6672 §5.2: "Adding a DNAME RR to a zone occludes any domain names
    /// that may exist under the added DNAME." RFC 2136 §7.18: they stay in the
    /// zone for transfers and become visible again without the DNAME.
    #[tokio::test]
    async fn rfc6672_a_dname_added_above_names_hides_them_until_it_is_removed() {
        let origin = DnsName::from_str("rules.test.").unwrap();
        let (auth, catalog) = acl_engine(
            &origin,
            "$ORIGIN rules.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 10 3600 600 86400 120\n\
             @ IN NS ns1\nns1 IN A 192.0.2.1\nold IN TXT \"kept\"\nwww.old IN A 192.0.2.3\n\
             a.b.old IN A 192.0.2.4\nsub.old IN NS ns.sub.old\nns.sub.old IN A 192.0.2.5\n\
             _sip._tcp.old IN SRV 1 1 5060 www.old\n",
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dname = name_rdata("new.example.");
        let ask = |qname: &str, qtype| {
            let crate::auth::engine::AuthResult::Answer(message) = auth.query(
                &DnsName::from_str(qname).unwrap(),
                qtype,
                RecordClass::IN,
                false,
            ) else {
                panic!("{qname} is in the zone");
            };
            message
        };
        let send_one = async |id: u16, rr| {
            let update = encode_raw_update(id, "rules.test.", &[], &[rr]);
            assert_eq!(send(&update, ip, &auth).await, Rcode::NoError);
            catalog.find_zone(&origin).unwrap()
        };

        let zone = send_one(50, ("old.rules.test.", 39, 1, 300, &dname[..])).await;
        for (qname, target) in [
            ("www.old.rules.test.", "www.new.example."),
            ("a.b.old.rules.test.", "a.b.new.example."),
            ("x.sub.old.rules.test.", "x.sub.new.example."),
            ("sub.old.rules.test.", "sub.new.example."),
        ] {
            for qtype in [RecordType::A, RecordType::DS, RecordType::NS] {
                let answer = ask(qname, qtype);
                assert!(answer.header.aa, "{qname} {qtype}");
                assert_eq!(answer.answers.len(), 2, "{qname} {qtype}");
                assert_eq!(answer.answers[0].rtype, RecordType::DNAME);
                assert_eq!(
                    answer.answers[1].rdata,
                    RData::CNAME(DnsName::from_str(target).unwrap())
                );
                assert!(answer.authority.is_empty() && answer.additional.is_empty());
            }
        }
        // Data beside the DNAME is not hidden, and transfers carry the rest.
        assert_eq!(ask("old.rules.test.", RecordType::TXT).answers.len(), 1);
        let transferred = zone_non_soa_records_sorted(&zone);
        assert_eq!(transferred.len(), 9);
        assert!(
            transferred
                .iter()
                .any(|record| record.name == DnsName::from_str("www.old.rules.test.").unwrap())
        );

        // Hidden data can be removed, and nothing can be added to it.
        let zone = send_one(51, ("new.old.rules.test.", 1, 1, 300, &[192, 0, 2, 6][..])).await;
        assert!(rdatas(&zone, "new.old.rules.test.", RecordType::A).is_empty());
        let zone = send_one(52, ("a.b.old.rules.test.", 1, 255, 0, &[][..])).await;
        assert!(rdatas(&zone, "a.b.old.rules.test.", RecordType::A).is_empty());

        send_one(53, ("old.rules.test.", 39, 255, 0, &[][..])).await;
        let answer = ask("www.old.rules.test.", RecordType::A);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(
            answer.answers[0].rdata,
            RData::A("192.0.2.3".parse().unwrap())
        );
        let referral = ask("x.sub.old.rules.test.", RecordType::A);
        assert!(!referral.header.aa);
        assert_eq!(referral.additional.len(), 1);
    }

    #[tokio::test]
    async fn a_duplicate_update_rr_replaces_the_ttl_of_its_rrset_and_a_no_op_keeps_the_serial() {
        let origin = DnsName::from_str("ttl.test.").unwrap();
        let (auth, catalog) = acl_engine(
            &origin,
            "$ORIGIN ttl.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 50 3600 600 86400 120\n\
             @ IN NS ns1\nns1 IN A 192.0.2.1\nweb IN A 192.0.2.5\nweb IN A 192.0.2.6\n",
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let same = encode_raw_update(
            50,
            "ttl.test.",
            &[],
            &[("web.ttl.test.", 1, 1, 300, &[192, 0, 2, 5])],
        );
        assert_eq!(send(&same, ip, &auth).await, Rcode::NoError);
        assert_eq!(
            catalog.find_zone(&origin).unwrap().soa.serial,
            50,
            "an update that changes nothing is not a new version"
        );
        let longer = encode_raw_update(
            51,
            "ttl.test.",
            &[],
            &[("web.ttl.test.", 1, 1, 900, &[192, 0, 2, 5])],
        );
        assert_eq!(send(&longer, ip, &auth).await, Rcode::NoError);
        let zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(zone.soa.serial, 51);
        let rrset = zone
            .lookup(&DnsName::from_str("web.ttl.test.").unwrap(), RecordType::A)
            .unwrap();
        assert_eq!(rrset.records.len(), 2);
        assert!(
            rrset.records.iter().all(|record| record.ttl == 900),
            "RFC 2136 §3.4.2.2 replaces the RR; RFC 2181 §5.2 gives the RRset one TTL"
        );
    }

    #[tokio::test]
    async fn an_update_without_a_store_is_not_implemented_and_changes_nothing() {
        let origin = DnsName::from_str("nostore.test.").unwrap();
        let zone_text = "$ORIGIN nostore.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 7 3600 600 86400 120\n\
                         @ IN NS ns1\nns1 IN A 192.0.2.1\n";
        let catalog = ZoneCatalog::new();
        catalog.insert(parse_zone_str(zone_text, &origin).unwrap());
        // The ACL admits the client; only the store is missing.
        let (with_store, _) = acl_engine(&origin, zone_text);
        let auth = AuthEngine::new(catalog.clone())
            .with_transfer_policy(Arc::new(with_store.transfer_policy().clone()));
        let update = encode_raw_update(
            60,
            "nostore.test.",
            &[],
            &[("new.nostore.test.", 1, 1, 300, &[192, 0, 2, 70])],
        );
        assert_eq!(
            send(&update, IpAddr::V4(Ipv4Addr::LOCALHOST), &auth).await,
            Rcode::NotImp
        );
        let zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(zone.soa.serial, 7);
        assert!(rdatas(&zone, "new.nostore.test.", RecordType::A).is_empty());
    }

    #[tokio::test]
    async fn zone_section_prerequisite_failures_and_apex_protection_answer_as_rfc_2136_says() {
        let origin = DnsName::from_str("pre.test.").unwrap();
        let (auth, catalog) = acl_engine(
            &origin,
            "$ORIGIN pre.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 100 3600 600 86400 120\n\
             @ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.5\n",
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let add_x: &[RawRr<'_>] = &[("x.pre.test.", 1, 1, 300, &[192, 0, 2, 77])];

        // §3.1.1: ZTYPE other than SOA is FORMERR, a zone not served here NOTAUTH.
        let mut wrong_ztype = encode_raw_update(70, "pre.test.", &[], add_x);
        let ztype_at = HEADER_SIZE + DnsName::from_str("pre.test.").unwrap().wire_len();
        wrong_ztype[ztype_at..ztype_at + 2].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(send(&wrong_ztype, ip, &auth).await, Rcode::FormErr);
        let other_zone = encode_raw_update(
            71,
            "other.test.",
            &[],
            &[("x.other.test.", 1, 1, 300, &[192, 0, 2, 77])],
        );
        assert_eq!(send(&other_zone, ip, &auth).await, Rcode::NotAuth);

        // §3.2: each failed prerequisite has its RCODE, and nothing is applied.
        let cases: &[(&str, RawRr<'_>, Rcode)] = &[
            (
                "RRset exists",
                ("www.pre.test.", 28, CLASS_ANY, 0, &[]),
                Rcode::NxRrset,
            ),
            (
                "RRset does not exist",
                ("www.pre.test.", 1, CLASS_NONE, 0, &[]),
                Rcode::YxRrset,
            ),
            (
                "name in use",
                ("missing.pre.test.", TYPE_ANY, CLASS_ANY, 0, &[]),
                Rcode::NxDomain,
            ),
            (
                "TTL not zero",
                ("www.pre.test.", 1, CLASS_ANY, 5, &[]),
                Rcode::FormErr,
            ),
            (
                "value-dependent RRset",
                ("www.pre.test.", 1, 1, 0, &[192, 0, 2, 9]),
                Rcode::NxRrset,
            ),
            (
                "outside the zone",
                ("www.other.test.", 1, CLASS_ANY, 0, &[]),
                Rcode::NotZone,
            ),
        ];
        for (index, (what, prerequisite, expected)) in cases.iter().enumerate() {
            let update = encode_raw_update(80 + index as u16, "pre.test.", &[*prerequisite], add_x);
            assert_eq!(send(&update, ip, &auth).await, *expected, "{what}");
        }

        // §3.4.2: an SOA with a serial that is not greater, a delete of the apex
        // SOA or NS RRset, and a delete of the last apex NS are ignored.
        let ns1 = name_rdata("ns1.pre.test.");
        let mut stale_soa = name_rdata("ns1.pre.test.");
        stale_soa.extend_from_slice(&name_rdata("hostmaster.pre.test."));
        for value in [99u32, 3600, 600, 86400, 120] {
            stale_soa.extend_from_slice(&value.to_be_bytes());
        }
        let protected = encode_raw_update(
            90,
            "pre.test.",
            &[],
            &[
                ("pre.test.", 6, 1, 300, &stale_soa),
                ("pre.test.", 6, CLASS_ANY, 0, &[]),
                ("pre.test.", 2, CLASS_ANY, 0, &[]),
                ("pre.test.", 2, CLASS_NONE, 0, &ns1),
            ],
        );
        assert_eq!(send(&protected, ip, &auth).await, Rcode::NoError);
        let zone = catalog.find_zone(&origin).unwrap();
        assert_eq!(zone.soa.serial, 100, "nothing changed, so no new serial");
        assert_eq!(rdatas(&zone, "pre.test.", RecordType::NS).len(), 1);
        assert!(rdatas(&zone, "x.pre.test.", RecordType::A).is_empty());
    }
}
