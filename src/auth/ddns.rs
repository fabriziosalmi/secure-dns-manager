//! RFC 2136 Dynamic Updates in the Domain Name System (DDNS), Wave 6B.
//!
//! Supports authenticated (`RFC 8945 TSIG` + per-zone `allow_update` CIDR ACL)
//! atomic DNS updates over UDP, TCP, and DoT:
//! - Zone Section (`ZOCOUNT = 1`, `ZTYPE = SOA`, `ZCLASS = IN`)
//! - Prerequisite Section (`PRCOUNT`): `YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET`
//! - Update Section (`UPCOUNT`): add RR, delete specific RR, delete RRset, delete
//!   all RRsets at owner (preserving apex `SOA` and apex `NS`), `NOTZONE` check
//! - Atomic rebuild via `Zone::add_record`, automatic SOA serial increment, and
//!   publication via `ZoneCatalog::insert` (triggering online DNSSEC re-sign,
//!   IXFR delta journaling, and outbound RFC 1996 `NOTIFY`).

use super::engine::AuthEngine;
use super::transfer::{TransferPolicy, serial_gt, zone_non_soa_records_sorted};
use super::zone::Zone;
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use crate::protocol::tsig::{TsigResponseSigner, VerifiedTsig};
use crate::protocol::{Opcode, Rcode};
use std::net::IpAddr;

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
struct ParsedUpdate {
    header: Header,
    zone: Question,
    prerequisites: Vec<UpdateRr>,
    updates: Vec<UpdateRr>,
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

fn parse_rfc2136_update(unsigned_wire: &[u8]) -> Result<ParsedUpdate, Rcode> {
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
    for _ in 0..header.ar_count {
        let (_rr, consumed) = decode_update_rr(unsigned_wire, offset)?;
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
    })
}

fn build_update_response(
    req_header: &Header,
    zone: Option<&Question>,
    rcode: Rcode,
    verified_tsig: Option<&VerifiedTsig>,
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
        edns: None,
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
                entry.2.push(rdata.clone());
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

/// Per-zone serializer for RFC 2136 read-modify-write mutations so concurrent
/// UPDATE requests against the same zone never lose updates or collide on SOA
/// serial increments, while updates to independent zones proceed in parallel.
fn zone_write_lock(origin: &DnsName) -> std::sync::Arc<parking_lot::Mutex<()>> {
    use std::collections::HashMap;
    use std::sync::{Arc, OnceLock};
    static LOCKS: OnceLock<parking_lot::Mutex<HashMap<DnsName, Arc<parking_lot::Mutex<()>>>>> =
        OnceLock::new();
    let map = LOCKS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let mut guard = map.lock();
    Arc::clone(
        guard
            .entry(origin.clone())
            .or_insert_with(|| Arc::new(parking_lot::Mutex::new(()))),
    )
}

/// Execute an authenticated RFC 2136 Dynamic DNS Update against `auth`.
pub fn execute_rfc2136_update(
    raw_header: &Header,
    unsigned_wire: &[u8],
    client_ip: IpAddr,
    auth: Option<&AuthEngine>,
    policy: &TransferPolicy,
    verified_tsig: Option<&VerifiedTsig>,
) -> Vec<u8> {
    let parsed = match parse_rfc2136_update(unsigned_wire) {
        Ok(p) => p,
        Err(rcode) => return build_update_response(raw_header, None, rcode, verified_tsig),
    };

    let Some(auth) = auth else {
        return build_update_response(
            &parsed.header,
            Some(&parsed.zone),
            Rcode::NotAuth,
            verified_tsig,
        );
    };

    let zone_lock = zone_write_lock(&parsed.zone.name);
    let _ddns_guard = zone_lock.lock();

    let Some(zone) = auth
        .catalog()
        .find_zone(&parsed.zone.name)
        .filter(|z| z.origin == parsed.zone.name && z.rclass == parsed.zone.qclass)
    else {
        return build_update_response(
            &parsed.header,
            Some(&parsed.zone),
            Rcode::NotAuth,
            verified_tsig,
        );
    };

    // RFC 2136 §3.1: never locally mutate a secondary/slave zone via DDNS.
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
        return build_update_response(
            &parsed.header,
            Some(&parsed.zone),
            Rcode::Refused,
            verified_tsig,
        );
    }

    let rule = policy.rule_for(&zone.origin);
    let verified_key = verified_tsig.map(|v| &v.key);
    if !rule.authorizes_update(client_ip, verified_key) {
        tracing::warn!(
            zone = %zone.origin,
            %client_ip,
            "Refused unauthorized RFC 2136 UPDATE request"
        );
        return build_update_response(
            &parsed.header,
            Some(&parsed.zone),
            Rcode::Refused,
            verified_tsig,
        );
    }

    // 1. Evaluate all prerequisites atomically before any mutation (RFC 2136 §3.2).
    if let Err(rcode) = evaluate_prerequisites(&zone, &parsed.prerequisites) {
        return build_update_response(&parsed.header, Some(&parsed.zone), rcode, verified_tsig);
    }

    // 2. Prescan all update records for zone containment and syntax (RFC 2136 §3.4.1).
    let zclass_raw = u16::from(zone.rclass);
    for up in &parsed.updates {
        if !up.name.is_subdomain_of(&zone.origin) {
            return build_update_response(
                &parsed.header,
                Some(&parsed.zone),
                Rcode::NotZone,
                verified_tsig,
            );
        }
        let rtype_raw = u16::from(up.rtype);
        if up.rclass_raw == zclass_raw {
            // RFC 2136 §3.4.1.2 & RFC 6895: reject ANY, meta/query, and reserved RRTYPEs on add.
            if rtype_raw == TYPE_ANY || !up.rtype.is_zone_data_type() || up.rdlength == 0 {
                return build_update_response(
                    &parsed.header,
                    Some(&parsed.zone),
                    Rcode::FormErr,
                    verified_tsig,
                );
            }
        } else if up.rclass_raw == CLASS_ANY {
            if up.ttl != 0
                || up.rdlength != 0
                || (rtype_raw != TYPE_ANY && !up.rtype.is_zone_data_type())
            {
                return build_update_response(
                    &parsed.header,
                    Some(&parsed.zone),
                    Rcode::FormErr,
                    verified_tsig,
                );
            }
        } else if up.rclass_raw == CLASS_NONE {
            if up.ttl != 0 || rtype_raw == TYPE_ANY || !up.rtype.is_zone_data_type() {
                return build_update_response(
                    &parsed.header,
                    Some(&parsed.zone),
                    Rcode::FormErr,
                    verified_tsig,
                );
            }
        } else {
            return build_update_response(
                &parsed.header,
                Some(&parsed.zone),
                Rcode::FormErr,
                verified_tsig,
            );
        }
    }

    // 3. Apply updates to a working copy of non-SOA records + SOA (RFC 2136 §3.4.2).
    let mut working = zone_non_soa_records_sorted(&zone);
    let mut new_soa = zone.soa.clone();
    let mut new_soa_ttl = zone.soa_ttl;
    let mut explicit_soa_update = false;
    let mut mutated = false;

    for up in &parsed.updates {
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
            let duplicate = working
                .iter()
                .any(|r| r.name == up.name && r.rtype == up.rtype && r.rdata == *rdata);
            if !duplicate {
                // Keep RRset TTL consistent for existing non-RRSIG RRsets (RFC 2181 §5.2).
                for existing in &mut working {
                    if existing.name == up.name
                        && existing.rtype == up.rtype
                        && up.rtype != RecordType::RRSIG
                    {
                        existing.ttl = up.ttl;
                    }
                }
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
        return build_update_response(
            &parsed.header,
            Some(&parsed.zone),
            Rcode::NoError,
            verified_tsig,
        );
    }

    // 4. Auto-increment SOA serial if not explicitly updated (RFC 2136 §3.6).
    if !explicit_soa_update {
        new_soa.serial = new_soa.serial.wrapping_add(1);
    }

    // 5. Rebuild candidate Zone atomically via `Zone::add_record` so every serving
    //    invariant (CNAME exclusivity, DNAME rules, record limits) is enforced.
    let mut candidate = Zone::new(zone.origin.clone(), new_soa, new_soa_ttl);
    for rr in working {
        if let Err(err) = candidate.add_record(rr) {
            tracing::warn!(
                zone = %zone.origin,
                error = %err,
                "RFC 2136 UPDATE rejected atomically by zone invariant check"
            );
            return build_update_response(
                &parsed.header,
                Some(&parsed.zone),
                Rcode::Refused,
                verified_tsig,
            );
        }
    }

    let final_serial = candidate.soa.serial;
    auth.catalog().insert(candidate);
    tracing::info!(
        zone = %zone.origin,
        serial = final_serial,
        %client_ip,
        tsig = verified_key.map(|k| k.canonical_key_id()),
        "Applied authenticated RFC 2136 Dynamic DNS Update"
    );

    build_update_response(
        &parsed.header,
        Some(&parsed.zone),
        Rcode::NoError,
        verified_tsig,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::catalog::ZoneCatalog;
    use crate::auth::transfer::{ZoneTransferRule, handle_udp_transfer_or_notify};
    use crate::auth::zone_parser::parse_zone_str;
    use crate::protocol::tsig::{TsigAlgorithm, TsigKey, TsigKeyRing, sign_request};
    use crate::security::acl::RecursionAcl;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    fn encode_raw_update(
        id: u16,
        zone_name: &str,
        prereqs: &[(&str, u16, u16, u32, &[u8])],
        updates: &[(&str, u16, u16, u32, &[u8])],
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

    #[test]
    fn rfc2136_update_add_prereq_delete_and_security_break_tests() {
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
        let auth = AuthEngine::new(catalog.clone()).with_transfer_policy(policy.clone());
        let allowed_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let denied_ip = IpAddr::V6(Ipv6Addr::LOCALHOST);

        // 1. Break-test: unsigned UPDATE rejected with REFUSED.
        let unsigned = encode_raw_update(
            1,
            "ddns.test.",
            &[],
            &[("dyn.ddns.test.", 1, 1, 60, &[192, 0, 2, 55])],
        );
        let resp =
            handle_udp_transfer_or_notify(&unsigned, allowed_ip, Some(&auth), &policy).unwrap();
        assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::Refused);

        // 2. Break-test: TSIG-signed UPDATE from disallowed IP rejected with REFUSED.
        let mut signed_denied = unsigned.clone();
        sign_request(&mut signed_denied, &key).unwrap();
        let resp =
            handle_udp_transfer_or_notify(&signed_denied, denied_ip, Some(&auth), &policy).unwrap();
        assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::Refused);

        // 3. Valid TSIG-signed UPDATE with NXDOMAIN prerequisite adds dyn.ddns.test. A 192.0.2.55 and bumps serial.
        let mut add_req = encode_raw_update(
            2,
            "ddns.test.",
            &[("dyn.ddns.test.", TYPE_ANY, CLASS_NONE, 0, &[])],
            &[("dyn.ddns.test.", 1, 1, 60, &[192, 0, 2, 55])],
        );
        sign_request(&mut add_req, &key).unwrap();
        let resp =
            handle_udp_transfer_or_notify(&add_req, allowed_ip, Some(&auth), &policy).unwrap();
        assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::NoError);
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
        let resp =
            handle_udp_transfer_or_notify(&dup_prereq, allowed_ip, Some(&auth), &policy).unwrap();
        assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::YxDomain);

        // 5. Out-of-zone owner fails with NOTZONE.
        let mut notzone = encode_raw_update(
            4,
            "ddns.test.",
            &[],
            &[("evil.other.test.", 1, 1, 60, &[192, 0, 2, 99])],
        );
        sign_request(&mut notzone, &key).unwrap();
        let resp =
            handle_udp_transfer_or_notify(&notzone, allowed_ip, Some(&auth), &policy).unwrap();
        assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::NotZone);

        // 6. Delete RRset with CLASS=ANY, RDLENGTH=0 removes dyn.ddns.test. and bumps serial to 102.
        let mut del_req = encode_raw_update(
            5,
            "ddns.test.",
            &[("dyn.ddns.test.", 1, CLASS_ANY, 0, &[])],
            &[("dyn.ddns.test.", 1, CLASS_ANY, 0, &[])],
        );
        sign_request(&mut del_req, &key).unwrap();
        let resp =
            handle_udp_transfer_or_notify(&del_req, allowed_ip, Some(&auth), &policy).unwrap();
        assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::NoError);
        let z = catalog.find_zone(&origin).unwrap();
        assert_eq!(z.soa.serial, 102);
        assert!(
            z.lookup(&DnsName::from_str("dyn.ddns.test.").unwrap(), RecordType::A)
                .is_none()
        );
    }

    #[test]
    fn sec_audit_d1_d2_d3_ddns_rejects_meta_types_secondary_zones_and_serializes_concurrent_updates()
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
        let auth = AuthEngine::new(catalog.clone())
            .with_transfer_policy(std::sync::Arc::new(policy.clone()));
        for meta_type in [41u16, 252u16, 128u16] {
            let mut req = encode_raw_update(
                10,
                "ddns-sec.test.",
                &[],
                &[("bad.ddns-sec.test.", meta_type, 1, 60, &[1, 2, 3, 4])],
            );
            sign_request(&mut req, &key).unwrap();
            let resp =
                handle_udp_transfer_or_notify(&req, allowed_ip, Some(&auth), &policy).unwrap();
            assert_eq!(
                Header::decode(&resp).unwrap().rcode,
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
        let resp =
            handle_udp_transfer_or_notify(&sec_upd, allowed_ip, Some(&secondary_auth), &policy)
                .unwrap();
        assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::Refused);

        // D3: Concurrent updates from multiple threads MUST NOT lose any record or serial bump.
        let auth = std::sync::Arc::new(auth);
        let policy = std::sync::Arc::new(policy);
        let mut threads = Vec::new();
        for i in 0u8..8 {
            let auth_c = auth.clone();
            let policy_c = policy.clone();
            let key_c = key.clone();
            threads.push(std::thread::spawn(move || {
                let host = format!("c{i}.ddns-sec.test.");
                let mut req = encode_raw_update(
                    100 + u16::from(i),
                    "ddns-sec.test.",
                    &[],
                    &[(&host, 1, 1, 60, &[192, 0, 2, 100 + i])],
                );
                sign_request(&mut req, &key_c).unwrap();
                let resp =
                    handle_udp_transfer_or_notify(&req, allowed_ip, Some(&auth_c), &policy_c)
                        .unwrap();
                assert_eq!(Header::decode(&resp).unwrap().rcode, Rcode::NoError);
            }));
        }
        for t in threads {
            t.join().unwrap();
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
}
