//! Semantic checks for authenticated DNSSEC denial records.
//!
//! Cryptographic authentication is deliberately performed by the resolver;
//! this module only answers whether authenticated NSEC records prove the
//! requested negative response. A shape that proves nothing is `Invalid` or
//! `Unsupported`; the resolver treats both as Bogus.

use crate::dnssec::algorithms::RrsigData;
use crate::protocol::{
    name::DnsName,
    rdata::RData,
    record::{RecordType, ResourceRecord},
};
use sha1::{Digest as Sha1Digest, Sha1};

const NSEC3_HASH_SHA1: u8 = 1;
const DNAME_TYPE: u16 = 39;
/// RFC 9824 section 2: in an NSEC bitmap, the owner name does not exist.
const NXNAME_TYPE: u16 = 128;
/// Conservative ceiling from the RFC 5155 1024-bit-key guidance table.
/// RFC 9276 recommends operators continue lowering resolver limits; 150 is
/// retained here for interoperability, while bounding attacker-controlled CPU.
const NSEC3_MAX_ITERATIONS: u16 = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialProof {
    Proven,
    ProvenDsAbsence,
    InsecureDelegation,
    NotDelegation,
    Invalid,
    Unsupported,
    UnsupportedNsec3Iterations,
}

#[derive(Debug)]
struct Nsec {
    owner: DnsName,
    next: DnsName,
    types: Vec<u16>,
}

impl Nsec {
    fn says_nxname(&self) -> bool {
        self.types.contains(&NXNAME_TYPE)
            && self.types.iter().all(|code| {
                [
                    NXNAME_TYPE,
                    u16::from(RecordType::RRSIG),
                    u16::from(RecordType::NSEC),
                ]
                .contains(code)
            })
    }
}

#[derive(Debug)]
struct Nsec3 {
    zone: DnsName,
    owner_hash: Vec<u8>,
    next_hash: Vec<u8>,
    algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: Vec<u8>,
    types: Vec<u16>,
}

/// RFC 4035 §2.3: a parent-side NSEC at a delegation cut carries NS in its
/// type bitmap and omits SOA.
pub fn nsec_is_parent_delegation(record: &ResourceRecord) -> bool {
    record.rtype == RecordType::NSEC
        && parse_nsec(record).is_some_and(|nsec| {
            nsec.types.contains(&u16::from(RecordType::NS))
                && !nsec.types.contains(&u16::from(RecordType::SOA))
        })
}

/// Whether `record` is the NSEC of a compact answer for a name that does not
/// exist (RFC 9824 section 3.1): its bitmap has RRSIG, NSEC and NXNAME only.
pub fn nsec_says_nxname(record: &ResourceRecord, qname: &DnsName) -> bool {
    record.rtype == RecordType::NSEC
        && record.name == *qname
        && parse_nsec(record).is_some_and(|nsec| nsec.says_nxname())
}

/// Dispatch a denial proof to the authenticated denial mechanism in the
/// response. A response mixing NSEC and NSEC3 is inconsistent for one zone.
pub fn prove_denial(
    qname: &DnsName,
    qtype: RecordType,
    nxdomain: bool,
    records: &[ResourceRecord],
) -> DenialProof {
    let has_nsec = records.iter().any(|rr| rr.rtype == RecordType::NSEC);
    let has_nsec3 = records
        .iter()
        .any(|rr| rr.rtype == RecordType::NSEC3 && !nsec3_record_must_be_ignored(rr));
    match (has_nsec, has_nsec3) {
        (true, true) => DenialProof::Invalid,
        (false, true) => prove_nsec3_denial(qname, qtype, nxdomain, records),
        _ => prove_nsec_denial(qname, qtype, nxdomain, records),
    }
}

/// Select the minimal NSEC or NSEC3 RRsets needed for an authoritative
/// negative response. The selected records still require their RRSIGs; this
/// function chooses proof material but does not authenticate it.
pub fn select_denial_proofs(
    qname: &DnsName,
    qtype: RecordType,
    nxdomain: bool,
    records: &[ResourceRecord],
) -> Option<Vec<ResourceRecord>> {
    let has_nsec = records.iter().any(|rr| rr.rtype == RecordType::NSEC);
    let has_nsec3 = records
        .iter()
        .any(|rr| rr.rtype == RecordType::NSEC3 && !nsec3_record_must_be_ignored(rr));
    if has_nsec == has_nsec3 {
        return None;
    }

    let selected_owners = if has_nsec {
        select_nsec_proof_owners(qname, qtype, nxdomain, records)?
    } else {
        select_nsec3_proof_owners(qname, qtype, nxdomain, records)?
    };
    let selected_types = if has_nsec {
        [RecordType::NSEC].as_slice()
    } else {
        [RecordType::NSEC3].as_slice()
    };
    let mut selected = Vec::new();
    for record in records
        .iter()
        .filter(|rr| selected_types.contains(&rr.rtype) && selected_owners.contains(&rr.name))
    {
        if !selected.iter().any(|existing: &ResourceRecord| {
            existing.name == record.name && existing.rtype == record.rtype
        }) {
            selected.push(record.clone());
        }
    }
    (!selected.is_empty()).then_some(selected)
}

/// Whether the zone has an NSEC3 record with the hash of `qname`. Such a
/// record proves that the name exists, so a name that does not exist cannot
/// be denied (RFC 5155 section 7.2.9).
pub fn nsec3_matches(qname: &DnsName, records: &[ResourceRecord]) -> bool {
    parse_nsec3_set(qname, records).is_ok_and(|nsecs| {
        let hash = nsec3_hash(qname, &nsecs[0].salt, nsecs[0].iterations);
        nsecs.iter().any(|nsec| nsec.owner_hash == hash)
    })
}

/// Whether an RRset at `owner`, signed with this RRSIG Labels value, was
/// expanded from a wildcard (RFC 4035 section 5.3.4). The Labels field does
/// not count a leading asterisk (RFC 4034 section 3.1.3), so the wildcard's
/// own RRset, asked for by its name, is not an expansion.
pub fn is_wildcard_expansion(owner: &DnsName, labels: u8) -> bool {
    let owner_labels = owner.labels();
    let asterisk = usize::from(owner_labels.first().is_some_and(|label| label == "*"));
    usize::from(labels) < owner_labels.len() - asterisk
}

/// Select the NSEC or NSEC3 record an authoritative answer synthesized from
/// the wildcard at `closest_encloser` must carry: the one proving that the
/// next closer name, and so any closer match for QNAME, does not exist (RFC
/// 4035 §3.1.3.3, RFC 5155 §7.2.6). `prove_wildcard_expansion` accepts what
/// this returns. An NSEC3 with Opt-Out is still the record to send.
pub fn select_wildcard_answer_proofs(
    qname: &DnsName,
    closest_encloser: &DnsName,
    records: &[ResourceRecord],
) -> Option<Vec<ResourceRecord>> {
    let has_nsec = records.iter().any(|rr| rr.rtype == RecordType::NSEC);
    let has_nsec3 = records
        .iter()
        .any(|rr| rr.rtype == RecordType::NSEC3 && !nsec3_record_must_be_ignored(rr));
    if has_nsec == has_nsec3 {
        return None;
    }
    let next_closer = next_closer_name(qname, closest_encloser)?;
    let selected = if has_nsec {
        records.iter().find(|rr| {
            rr.rtype == RecordType::NSEC
                && parse_nsec(rr).is_some_and(|nsec| nsec_covers(&nsec, &next_closer))
        })?
    } else {
        let nsecs = parse_nsec3_set(qname, records).ok()?;
        let next_hash = nsec3_hash(&next_closer, &nsecs[0].salt, nsecs[0].iterations);
        if nsecs.iter().any(|nsec| nsec.owner_hash == next_hash) {
            return None;
        }
        let covering = nsecs.iter().find(|nsec| nsec3_covers(nsec, &next_hash))?;
        records.iter().find(|rr| {
            rr.rtype == RecordType::NSEC3
                && !nsec3_record_must_be_ignored(rr)
                && parse_nsec3(rr).is_some_and(|parsed| parsed.owner_hash == covering.owner_hash)
        })?
    };
    Some(vec![selected.clone()])
}

fn select_nsec_proof_owners(
    qname: &DnsName,
    qtype: RecordType,
    nxdomain: bool,
    records: &[ResourceRecord],
) -> Option<Vec<DnsName>> {
    let nsecs: Vec<_> = records
        .iter()
        .filter(|rr| rr.rtype == RecordType::NSEC)
        .map(parse_nsec)
        .collect::<Option<_>>()?;
    if nsecs.is_empty() {
        return None;
    }
    let mut owners = Vec::new();
    let mut add = |owner: &DnsName| {
        if !owners.contains(owner) {
            owners.push(owner.clone());
        }
    };

    if !nxdomain {
        if let Some(exact) = nsecs.iter().find(|nsec| nsec.owner == *qname) {
            if exact.types.contains(&u16::from(qtype))
                || exact.types.contains(&u16::from(RecordType::CNAME))
            {
                return None;
            }
            // A parent-side delegation NSEC only proves DS absence. Its
            // bitmap deliberately omits child-side data, so it cannot prove
            // NODATA for any other type at the delegation owner.
            if qtype != RecordType::DS
                && exact.types.contains(&u16::from(RecordType::NS))
                && !exact.types.contains(&u16::from(RecordType::SOA))
            {
                return None;
            }
            add(&exact.owner);
            return Some(owners);
        }
        // An empty non-terminal has no NSEC of its own; the NSEC whose next
        // name is below it proves it exists with no RRsets.
        if let Some(ent) = nsecs
            .iter()
            .find(|nsec| nsec_proves_empty_non_terminal(nsec, qname))
        {
            add(&ent.owner);
            return Some(owners);
        }
        if qtype == RecordType::DS {
            return None;
        }
        let covering = nsecs.iter().find(|nsec| nsec_covers(nsec, qname))?;
        let encloser = nsec_closest_encloser(qname, covering)?;
        let wildcard = wildcard_of(&encloser)?;
        let Some(wildcard_nsec) = nsecs.iter().find(|nsec| nsec.owner == wildcard) else {
            // RFC 4592 section 4.9: a wildcard that is an empty
            // non-terminal synthesizes NODATA; the NSEC whose next name is
            // below it proves that it exists with no RRsets.
            let ent = nsecs
                .iter()
                .find(|nsec| nsec_proves_empty_non_terminal(nsec, &wildcard))?;
            add(&covering.owner);
            add(&ent.owner);
            return Some(owners);
        };
        if wildcard_nsec.types.contains(&u16::from(qtype))
            || wildcard_nsec.types.contains(&u16::from(RecordType::CNAME))
            || (wildcard_nsec.types.contains(&u16::from(RecordType::NS))
                && !wildcard_nsec.types.contains(&u16::from(RecordType::SOA)))
        {
            return None;
        }
        add(&covering.owner);
        add(&wildcard_nsec.owner);
        return Some(owners);
    }

    if nsecs.iter().any(|nsec| nsec.owner == *qname) {
        return None;
    }
    // RFC 4035 section 3.1.3.2: the NSEC that covers QNAME, and the NSEC
    // that covers the wildcard at the closest encloser derived from it.
    let covering = nsecs.iter().find(|nsec| nsec_covers(nsec, qname))?;
    let encloser = nsec_closest_encloser(qname, covering)?;
    let wildcard = wildcard_of(&encloser)?;
    let wildcard_covered = nsecs.iter().find(|nsec| nsec_covers(nsec, &wildcard))?;
    add(&covering.owner);
    add(&wildcard_covered.owner);
    Some(owners)
}

fn select_nsec3_proof_owners(
    qname: &DnsName,
    qtype: RecordType,
    nxdomain: bool,
    records: &[ResourceRecord],
) -> Option<Vec<DnsName>> {
    let nsecs = parse_nsec3_set(qname, records).ok()?;
    let first = nsecs.first()?;
    let mut owners = Vec::new();
    let mut add = |nsec: &Nsec3| {
        if let Some(record) = records.iter().find(|rr| {
            rr.rtype == RecordType::NSEC3
                && parse_nsec3(rr).is_some_and(|parsed| parsed.owner_hash == nsec.owner_hash)
        }) && !owners.contains(&record.name)
        {
            owners.push(record.name.clone());
        }
    };

    if !nxdomain {
        let qhash = nsec3_hash(qname, &first.salt, first.iterations);
        if let Some(exact) = nsecs.iter().find(|nsec| nsec.owner_hash == qhash) {
            if exact.types.contains(&u16::from(qtype))
                || exact.types.contains(&u16::from(RecordType::CNAME))
            {
                return None;
            }
            if qtype != RecordType::DS
                && exact.types.contains(&u16::from(RecordType::NS))
                && !exact.types.contains(&u16::from(RecordType::SOA))
            {
                return None;
            }
            add(exact);
            return Some(owners);
        }
        // A closest encloser proof is the NSEC3 matching the closest
        // encloser and the one covering the next closer name (RFC 5155
        // section 7.2.1); the validator needs both.
        let (encloser, covered) =
            closest_encloser_proof(qname, &nsecs, &first.salt, first.iterations)?;
        let encloser_hash = nsec3_hash(&encloser, &first.salt, first.iterations);
        let closest = nsecs.iter().find(|nsec| nsec.owner_hash == encloser_hash)?;
        if qtype == RecordType::DS {
            // RFC 5155 section 7.2.4: no NSEC3 matches a DS QNAME only
            // below an Opt-Out span.
            if covered.flags & 1 != 0 {
                add(closest);
                add(covered);
                return Some(owners);
            }
            return None;
        }
        // RFC 5155 section 7.2.5 (wildcard NODATA) has no Opt-Out exception
        // either; with Opt-Out the validator reaches an insecure answer.
        let wildcard = DnsName::from_labels(
            &std::iter::once("*".to_string())
                .chain(encloser.labels().iter().cloned())
                .collect::<Vec<_>>(),
        )
        .ok()?;
        let wildcard_hash = nsec3_hash(&wildcard, &first.salt, first.iterations);
        let Some(wildcard_exact) = nsecs.iter().find(|nsec| nsec.owner_hash == wildcard_hash)
        else {
            // An empty non-terminal above nothing but unsigned delegations
            // needs no NSEC3 under Opt-Out, so there is none to send for it
            // (section 7.2.3). The closest provable encloser proof tells the
            // validator that the answer is insecure.
            if covered.flags & 1 != 0 {
                add(closest);
                add(covered);
                return Some(owners);
            }
            return None;
        };
        if wildcard_exact.types.contains(&u16::from(qtype))
            || wildcard_exact.types.contains(&u16::from(RecordType::CNAME))
            || (wildcard_exact.types.contains(&u16::from(RecordType::NS))
                && !wildcard_exact.types.contains(&u16::from(RecordType::SOA)))
        {
            return None;
        }
        add(closest);
        add(covered);
        add(wildcard_exact);
        return Some(owners);
    }

    let qhash = nsec3_hash(qname, &first.salt, first.iterations);
    if nsecs.iter().any(|nsec| nsec.owner_hash == qhash) {
        return None;
    }
    // RFC 5155 section 7.2.2 has no Opt-Out exception: the closest encloser
    // proof and the wildcard cover are sent even when the NSEC3 covering
    // the next closer name has Opt-Out set. A validator then treats the
    // name error as insecure (section 9.2), but it still needs the records.
    let (encloser, next_covered) =
        closest_encloser_proof(qname, &nsecs, &first.salt, first.iterations)?;
    let encloser_hash = nsec3_hash(&encloser, &first.salt, first.iterations);
    let closest = nsecs.iter().find(|nsec| nsec.owner_hash == encloser_hash)?;
    let wildcard = DnsName::from_labels(
        &std::iter::once("*".to_string())
            .chain(encloser.labels().iter().cloned())
            .collect::<Vec<_>>(),
    )
    .ok()?;
    let wildcard_hash = nsec3_hash(&wildcard, &first.salt, first.iterations);
    let wildcard_covered = nsecs
        .iter()
        .find(|nsec| nsec3_covers(nsec, &wildcard_hash))?;
    add(closest);
    add(next_covered);
    add(wildcard_covered);
    Some(owners)
}

/// Evaluate an NSEC denial proof. All passed NSEC records must already have
/// valid signatures from authenticated keys.
pub fn prove_nsec_denial(
    qname: &DnsName,
    qtype: RecordType,
    nxdomain: bool,
    records: &[ResourceRecord],
) -> DenialProof {
    let nsecs: Option<Vec<_>> = records
        .iter()
        .filter(|rr| rr.rtype == RecordType::NSEC)
        .map(parse_nsec)
        .collect();
    let Some(nsecs) = nsecs else {
        return DenialProof::Invalid;
    };
    if nsecs.is_empty() {
        return DenialProof::Unsupported;
    }

    if !nxdomain {
        // NODATA is proven by an exact-owner NSEC whose bitmap contains neither
        // the queried type nor CNAME. An exact owner containing either is a
        // contradictory response, not an incomplete proof.
        return match nsecs.iter().find(|nsec| nsec.owner == *qname) {
            Some(nsec)
                if !nsec.types.contains(&u16::from(qtype))
                    && !nsec.types.contains(&u16::from(RecordType::CNAME)) =>
            {
                let delegation = nsec.types.contains(&u16::from(RecordType::NS))
                    && !nsec.types.contains(&u16::from(RecordType::SOA));
                if qtype == RecordType::DS {
                    if delegation {
                        DenialProof::ProvenDsAbsence
                    } else {
                        DenialProof::NotDelegation
                    }
                } else if delegation {
                    // RFC 6840 section 4.1: the parent-side NSEC at a zone
                    // cut says nothing about the child's data.
                    DenialProof::Invalid
                } else {
                    DenialProof::Proven
                }
            }
            Some(_) => DenialProof::Invalid,
            None if nsecs
                .iter()
                .any(|nsec| nsec_proves_empty_non_terminal(nsec, qname)) =>
            {
                // RFC 4035 section 3.1.3.1 and RFC 4034 section 6.1: an
                // empty non-terminal exists with no RRsets, and it is not a
                // zone cut.
                if qtype == RecordType::DS {
                    DenialProof::NotDelegation
                } else {
                    DenialProof::Proven
                }
            }
            None if qtype != RecordType::DS => prove_nsec_wildcard_nodata(qname, qtype, &nsecs),
            None => DenialProof::Invalid,
        };
    }

    // RFC 4035 sections 3.1.3.2 and 5.4: an NSEC must cover QNAME itself;
    // the closest encloser is derived from that NSEC, and the wildcard at
    // the closest encloser must be covered as well.
    if let Some(nsec) = nsecs.iter().find(|nsec| nsec.owner == *qname) {
        // Except in a compact answer whose sender restored the RCODE
        // (RFC 9824 section 5.1).
        return if nsec.says_nxname() {
            DenialProof::Proven
        } else {
            DenialProof::Invalid
        };
    }
    let Some(covering) = nsecs.iter().find(|nsec| nsec_covers(nsec, qname)) else {
        return DenialProof::Invalid;
    };
    let Some(encloser) = nsec_closest_encloser(qname, covering) else {
        return DenialProof::Invalid;
    };
    if nsecs.iter().any(|nsec| {
        nsec.owner == encloser
            && (nsec.types.contains(&DNAME_TYPE)
                || (nsec.types.contains(&u16::from(RecordType::NS))
                    && !nsec.types.contains(&u16::from(RecordType::SOA))))
    }) {
        return DenialProof::Invalid;
    }
    let (Some(next_closer), Some(wildcard)) =
        (next_closer_name(qname, &encloser), wildcard_of(&encloser))
    else {
        return DenialProof::Invalid;
    };
    let next_denied = nsecs.iter().any(|nsec| nsec_covers(nsec, &next_closer));
    let wildcard_denied = !nsecs.iter().any(|nsec| nsec.owner == wildcard)
        && nsecs.iter().any(|nsec| nsec_covers(nsec, &wildcard));
    if next_denied && wildcard_denied {
        DenialProof::Proven
    } else {
        DenialProof::Invalid
    }
}

/// RFC 4035 section 3.1.3.4: NODATA through a wildcard needs an NSEC that
/// covers QNAME and the NSEC owned by the wildcard at the closest encloser
/// derived from it, whose bitmap lacks QTYPE and CNAME.
fn prove_nsec_wildcard_nodata(qname: &DnsName, qtype: RecordType, nsecs: &[Nsec]) -> DenialProof {
    let Some(covering) = nsecs.iter().find(|nsec| nsec_covers(nsec, qname)) else {
        return DenialProof::Invalid;
    };
    let Some(encloser) = nsec_closest_encloser(qname, covering) else {
        return DenialProof::Invalid;
    };
    let (Some(next_closer), Some(wildcard)) =
        (next_closer_name(qname, &encloser), wildcard_of(&encloser))
    else {
        return DenialProof::Invalid;
    };
    let Some(wildcard_nsec) = nsecs.iter().find(|nsec| nsec.owner == wildcard) else {
        // RFC 4592 section 4.9: a wildcard that exists only as an empty
        // non-terminal synthesizes NODATA for every type.
        let wildcard_is_empty_non_terminal = nsecs
            .iter()
            .any(|nsec| nsec_proves_empty_non_terminal(nsec, &wildcard));
        return if wildcard_is_empty_non_terminal
            && nsecs.iter().any(|nsec| nsec_covers(nsec, &next_closer))
        {
            DenialProof::Proven
        } else {
            DenialProof::Invalid
        };
    };
    if wildcard_nsec.types.contains(&u16::from(qtype))
        || wildcard_nsec.types.contains(&u16::from(RecordType::CNAME))
        || (wildcard_nsec.types.contains(&u16::from(RecordType::NS))
            && !wildcard_nsec.types.contains(&u16::from(RecordType::SOA)))
    {
        return DenialProof::Invalid;
    }
    if nsecs.iter().any(|nsec| nsec_covers(nsec, &next_closer)) {
        DenialProof::Proven
    } else {
        DenialProof::Invalid
    }
}

/// The closest encloser of a QNAME covered by `nsec`: the longest ancestor
/// of QNAME that is also an ancestor of the NSEC owner or next name. Both of
/// those names exist, so all their ancestors exist too.
fn nsec_closest_encloser(qname: &DnsName, nsec: &Nsec) -> Option<DnsName> {
    let shared =
        common_suffix_labels(qname, &nsec.owner).max(common_suffix_labels(qname, &nsec.next));
    if shared >= qname.labels().len() {
        return None;
    }
    let labels = qname.labels();
    DnsName::from_labels(&labels[labels.len() - shared..]).ok()
}

fn common_suffix_labels(a: &DnsName, b: &DnsName) -> usize {
    a.labels()
        .iter()
        .rev()
        .zip(b.labels().iter().rev())
        .take_while(|(left, right)| left == right)
        .count()
}

/// The ancestor of `qname` one label below `encloser`.
fn next_closer_name(qname: &DnsName, encloser: &DnsName) -> Option<DnsName> {
    let labels = qname.labels();
    let keep = encloser.labels().len() + 1;
    if keep > labels.len() {
        return None;
    }
    DnsName::from_labels(&labels[labels.len() - keep..]).ok()
}

fn wildcard_of(encloser: &DnsName) -> Option<DnsName> {
    DnsName::from_labels(
        &std::iter::once("*".to_string())
            .chain(encloser.labels().iter().cloned())
            .collect::<Vec<_>>(),
    )
    .ok()
}

/// Validate the denial proof required when an answer RRset is signed at a
/// wildcard owner and expanded to `qname`. `labels` comes from the verified
/// RRSIG; the RRset signature itself must be authenticated by the caller.
pub fn prove_wildcard_expansion(
    qname: &DnsName,
    signer: &DnsName,
    labels: u8,
    records: &[ResourceRecord],
) -> DenialProof {
    let has_nsec = records.iter().any(|rr| rr.rtype == RecordType::NSEC);
    let has_nsec3 = records
        .iter()
        .any(|rr| rr.rtype == RecordType::NSEC3 && !nsec3_record_must_be_ignored(rr));
    if has_nsec && has_nsec3 {
        return DenialProof::Invalid;
    }
    let signed_labels = usize::from(labels);
    if signed_labels >= qname.labels().len() || signed_labels < signer.labels().len() {
        return DenialProof::Invalid;
    }
    if !is_subdomain_or_equal(qname, signer) {
        return DenialProof::Invalid;
    }
    let next_closer =
        match DnsName::from_labels(&qname.labels()[qname.labels().len() - signed_labels - 1..]) {
            Ok(name) => name,
            Err(_) => return DenialProof::Invalid,
        };

    if has_nsec3 {
        let parsed = match parse_nsec3_set(qname, records) {
            Ok(parsed) => parsed,
            Err(proof) => return proof,
        };
        if parsed[0].zone != *signer {
            return DenialProof::Invalid;
        }
        let next_hash = nsec3_hash(&next_closer, &parsed[0].salt, parsed[0].iterations);
        if parsed.iter().any(|nsec| nsec.owner_hash == next_hash) {
            return DenialProof::Invalid;
        }
        return match parsed.iter().find(|nsec| nsec3_covers(nsec, &next_hash)) {
            Some(nsec) if nsec.flags & 1 != 0 => DenialProof::InsecureDelegation,
            Some(_) => DenialProof::Proven,
            None => DenialProof::Invalid,
        };
    }

    let parsed: Option<Vec<_>> = records
        .iter()
        .filter(|rr| rr.rtype == RecordType::NSEC)
        .map(parse_nsec)
        .collect();
    let Some(nsecs) = parsed else {
        return DenialProof::Invalid;
    };
    if nsecs.is_empty() {
        return DenialProof::Invalid;
    }
    if nsecs
        .iter()
        .any(|nsec| !is_subdomain_or_equal(&nsec.owner, signer))
    {
        return DenialProof::Invalid;
    }
    if nsecs.iter().any(|nsec| nsec.owner == next_closer) {
        return DenialProof::Invalid;
    }
    if nsecs.iter().any(|nsec| nsec_covers(nsec, &next_closer)) {
        DenialProof::Proven
    } else {
        DenialProof::Invalid
    }
}

fn parse_nsec(record: &ResourceRecord) -> Option<Nsec> {
    let RData::Raw { data, .. } = &record.rdata else {
        return None;
    };
    let (next, consumed) = decode_uncompressed_name(data)?;
    let types = decode_bitmap(data.get(consumed..)?, false)?;
    Some(Nsec {
        owner: record.name.clone(),
        next,
        types,
    })
}

fn decode_uncompressed_name(data: &[u8]) -> Option<(DnsName, usize)> {
    DnsName::decode_uncompressed(data, 0).ok()
}

fn decode_bitmap(data: &[u8], allow_empty: bool) -> Option<Vec<u16>> {
    let mut types = Vec::new();
    let mut offset = 0;
    let mut previous = None;
    while offset < data.len() {
        let window = *data.get(offset)?;
        let len = usize::from(*data.get(offset + 1)?);
        offset += 2;
        if len == 0
            || len > 32
            || offset + len > data.len()
            || previous.is_some_and(|p| window <= p)
            || data[offset + len - 1] == 0
        {
            return None;
        }
        for (byte_index, byte) in data[offset..offset + len].iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    types.push(u16::from(window) * 256 + (byte_index * 8 + bit) as u16);
                }
            }
        }
        previous = Some(window);
        offset += len;
    }
    (allow_empty || !types.is_empty()).then_some(types)
}

/// Verify a basic authenticated NSEC3 denial proof. Opt-Out can establish an
/// insecure DS delegation, but never a Secure answer with AD set.
pub fn prove_nsec3_denial(
    qname: &DnsName,
    qtype: RecordType,
    nxdomain: bool,
    records: &[ResourceRecord],
) -> DenialProof {
    let nsecs = match parse_nsec3_set(qname, records) {
        Ok(nsecs) => nsecs,
        Err(proof) => return proof,
    };
    let first = &nsecs[0];

    if !nxdomain {
        let qhash = nsec3_hash(qname, &first.salt, first.iterations);
        if let Some(nsec) = nsecs.iter().find(|nsec| nsec.owner_hash == qhash) {
            if nsec.types.contains(&u16::from(qtype))
                || nsec.types.contains(&u16::from(RecordType::CNAME))
            {
                return DenialProof::Invalid;
            }
            if qtype == RecordType::DS {
                return if nsec.types.contains(&u16::from(RecordType::NS))
                    && !nsec.types.contains(&u16::from(RecordType::SOA))
                {
                    DenialProof::ProvenDsAbsence
                } else {
                    DenialProof::NotDelegation
                };
            }
            return if nsec.types.contains(&u16::from(RecordType::NS))
                && !nsec.types.contains(&u16::from(RecordType::SOA))
            {
                DenialProof::Unsupported
            } else {
                DenialProof::Proven
            };
        }
        if qtype != RecordType::DS {
            let Some((encloser, covered)) =
                closest_encloser_proof(qname, &nsecs, &first.salt, first.iterations)
            else {
                return DenialProof::Unsupported;
            };
            if covered.flags & 1 != 0 {
                // RFC 5155 section 9.2: an Opt-Out span may hide an unsigned
                // delegation, so the answer is insecure, never Secure.
                return DenialProof::InsecureDelegation;
            }
            let wildcard = match DnsName::from_labels(
                &std::iter::once("*".to_string())
                    .chain(encloser.labels().iter().cloned())
                    .collect::<Vec<_>>(),
            ) {
                Ok(name) => name,
                Err(_) => return DenialProof::Invalid,
            };
            let wildcard_hash = nsec3_hash(&wildcard, &first.salt, first.iterations);
            return match nsecs.iter().find(|n| n.owner_hash == wildcard_hash) {
                Some(nsec)
                    if !nsec.types.contains(&u16::from(qtype))
                        && !nsec.types.contains(&u16::from(RecordType::CNAME))
                        && !(nsec.types.contains(&u16::from(RecordType::NS))
                            && !nsec.types.contains(&u16::from(RecordType::SOA))) =>
                {
                    DenialProof::Proven
                }
                Some(nsec)
                    if nsec.types.contains(&u16::from(RecordType::NS))
                        && !nsec.types.contains(&u16::from(RecordType::SOA)) =>
                {
                    DenialProof::Unsupported
                }
                Some(_) => DenialProof::Invalid,
                None => DenialProof::Unsupported,
            };
        }
        return match closest_encloser_proof(qname, &nsecs, &first.salt, first.iterations) {
            Some((_, covered)) if covered.flags & 1 != 0 => DenialProof::InsecureDelegation,
            Some(_) => DenialProof::Invalid,
            None => DenialProof::Unsupported,
        };
    }

    let qhash = nsec3_hash(qname, &first.salt, first.iterations);
    if nsecs.iter().any(|nsec| nsec.owner_hash == qhash) {
        return DenialProof::Invalid;
    }
    let Some((encloser, next_covered)) =
        closest_encloser_proof(qname, &nsecs, &first.salt, first.iterations)
    else {
        return DenialProof::Unsupported;
    };
    if next_covered.flags & 1 != 0 {
        // RFC 5155 section 9.2: Opt-Out does not prove that the covered
        // next-closer name is absent; it may be an unsigned delegation, so
        // the name error is insecure (no AD), never Secure.
        return DenialProof::InsecureDelegation;
    }
    let wildcard = match DnsName::from_labels(
        &std::iter::once("*".to_string())
            .chain(encloser.labels().iter().cloned())
            .collect::<Vec<_>>(),
    ) {
        Ok(name) => name,
        Err(_) => return DenialProof::Invalid,
    };
    let wildcard_hash = nsec3_hash(&wildcard, &first.salt, first.iterations);
    if nsecs.iter().any(|nsec| nsec3_covers(nsec, &wildcard_hash)) {
        DenialProof::Proven
    } else {
        DenialProof::Invalid
    }
}

fn closest_encloser_proof<'a>(
    qname: &DnsName,
    records: &'a [Nsec3],
    salt: &[u8],
    iterations: u16,
) -> Option<(DnsName, &'a Nsec3)> {
    let labels = qname.labels();
    for keep in (0..labels.len()).rev() {
        let encloser = DnsName::from_labels(&labels[labels.len() - keep..]).ok()?;
        let encloser_hash = nsec3_hash(&encloser, salt, iterations);
        let Some(matching) = records.iter().find(|nsec| nsec.owner_hash == encloser_hash) else {
            continue;
        };
        let next_closer = DnsName::from_labels(&labels[labels.len() - keep - 1..]).ok()?;
        let next_hash = nsec3_hash(&next_closer, salt, iterations);
        let covered = records.iter().find(|nsec| nsec3_covers(nsec, &next_hash))?;
        // A matched NSEC3 closest encloser must be an apex or authoritative
        // owner, not a delegation or DNAME that makes descendants out of zone.
        let has_soa = matching.types.contains(&u16::from(RecordType::SOA));
        let has_ns = matching.types.contains(&u16::from(RecordType::NS));
        if matching.types.contains(&DNAME_TYPE) || (has_ns && !has_soa) {
            return None;
        }
        return Some((encloser, covered));
    }
    // The zone apex should be present in every valid NSEC3 chain. If it is
    // absent from the supplied proof, the response is incomplete.
    None
}

fn parse_nsec3(record: &ResourceRecord) -> Option<Nsec3> {
    let RData::Raw { data, .. } = &record.rdata else {
        return None;
    };
    if data.len() < 6 {
        return None;
    }
    let algorithm = data[0];
    let flags = data[1];
    let iterations = u16::from_be_bytes([data[2], data[3]]);
    let salt_len = usize::from(data[4]);
    let hash_len_pos = 5usize.checked_add(salt_len)?;
    let hash_len = usize::from(*data.get(hash_len_pos)?);
    let hash_start = hash_len_pos.checked_add(1)?;
    let bitmap_start = hash_start.checked_add(hash_len)?;
    if data.len() < bitmap_start {
        return None;
    }
    let (next_hash, bitmap) = data[hash_start..].split_at(hash_len);
    if algorithm == NSEC3_HASH_SHA1 && hash_len != 20 {
        return None;
    }
    let types = decode_bitmap(bitmap, true)?;
    let labels = record.name.labels();
    let (hash_label, zone_labels) = labels.split_first()?;
    if algorithm == NSEC3_HASH_SHA1 && hash_label.len() != 32 {
        return None;
    }
    let owner_hash = base32hex_decode(hash_label.as_bytes())?;
    if owner_hash.len() != hash_len {
        return None;
    }
    let zone = DnsName::from_labels(zone_labels).ok()?;
    Some(Nsec3 {
        zone,
        owner_hash,
        next_hash: next_hash.to_vec(),
        algorithm,
        flags,
        iterations,
        salt: data[5..hash_len_pos].to_vec(),
        types,
    })
}

/// RFC 5155 §8.1 and §8.2 require validators to ignore NSEC3 records with an
/// unsupported hash algorithm or reserved flag bits. Keep this check ahead of
/// semantic parsing so ignored records cannot invalidate a usable proof.
pub(crate) fn nsec3_record_must_be_ignored(record: &ResourceRecord) -> bool {
    if record.rtype != RecordType::NSEC3 {
        return false;
    }
    let RData::Raw { data, .. } = &record.rdata else {
        return false;
    };
    data.first()
        .is_some_and(|algorithm| *algorithm != NSEC3_HASH_SHA1)
        || data.get(1).is_some_and(|flags| flags & !1 != 0)
}

fn parse_nsec3_set(qname: &DnsName, records: &[ResourceRecord]) -> Result<Vec<Nsec3>, DenialProof> {
    let mut nsecs = Vec::new();
    for record in records.iter().filter(|rr| rr.rtype == RecordType::NSEC3) {
        if nsec3_record_must_be_ignored(record) {
            continue;
        }
        let Some(parsed) = parse_nsec3(record) else {
            return Err(DenialProof::Invalid);
        };
        nsecs.push(parsed);
    }
    if nsecs.is_empty() {
        return Err(DenialProof::Unsupported);
    }
    let first = &nsecs[0];
    if nsecs.iter().any(|n| {
        n.zone != first.zone
            || n.iterations != first.iterations
            || n.salt != first.salt
            || n.algorithm != first.algorithm
    }) {
        return Err(DenialProof::Invalid);
    }
    if !is_subdomain_or_equal(qname, &first.zone) {
        return Err(DenialProof::Invalid);
    }
    if first.iterations > NSEC3_MAX_ITERATIONS {
        return Err(DenialProof::UnsupportedNsec3Iterations);
    }
    Ok(nsecs)
}

/// Return the authoritative zone suffix encoded by an NSEC3 owner name.
pub fn nsec3_owner_zone(record: &ResourceRecord) -> Option<DnsName> {
    let labels = record.name.labels();
    DnsName::from_labels(labels.get(1..)?).ok()
}

pub(crate) fn nsec3_hash(name: &DnsName, salt: &[u8], iterations: u16) -> Vec<u8> {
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
    digest
}

fn base32hex_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() * 5 / 8);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for byte in input {
        let value = match byte.to_ascii_uppercase() {
            b'0'..=b'9' => byte.to_ascii_uppercase() - b'0',
            b'A'..=b'V' => byte.to_ascii_uppercase() - b'A' + 10,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push(((acc >> bits) & 0xff) as u8);
        }
        acc &= (1u32 << bits) - 1;
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(output)
}

pub(crate) fn base32hex_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut output = String::new();
    let mut acc = 0u32;
    let mut bits = 0u8;
    for byte in input {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    output.to_ascii_lowercase()
}

fn nsec3_covers(nsec: &Nsec3, hash: &[u8]) -> bool {
    if hash == nsec.owner_hash || hash == nsec.next_hash {
        return false;
    }
    match nsec.owner_hash.cmp(&nsec.next_hash) {
        std::cmp::Ordering::Less => {
            nsec.owner_hash.as_slice() < hash && hash < nsec.next_hash.as_slice()
        }
        std::cmp::Ordering::Greater => {
            hash > nsec.owner_hash.as_slice() || hash < nsec.next_hash.as_slice()
        }
        std::cmp::Ordering::Equal => hash != nsec.owner_hash,
    }
}

fn is_subdomain_or_equal(name: &DnsName, zone: &DnsName) -> bool {
    let name_labels = name.labels();
    let zone_labels = zone.labels();
    name_labels.len() >= zone_labels.len()
        && name_labels[name_labels.len() - zone_labels.len()..] == *zone_labels
}

/// Whether an authenticated NSEC proves that `name` does not exist (RFC 4035
/// section 5.4, RFC 4034 section 4.1.1). `name` must sort strictly between
/// the owner and the next name in RFC 4034 section 6.1 canonical order, and:
/// - the next name must not be a descendant of `name`: then `name` is an
///   empty non-terminal, which exists;
/// - `name` must not be below the owner when the owner is a zone cut or a
///   DNAME (RFC 6840 section 4.1): those names are outside the NSEC's zone.
fn nsec_covers(nsec: &Nsec, name: &DnsName) -> bool {
    nsec_interval_contains(nsec, name)
        && !is_subdomain_or_equal(&nsec.next, name)
        && !nsec_owner_excludes(nsec, name)
}

/// Whether an authenticated NSEC proves that `name` is an empty non-terminal:
/// `name` sorts between owner and next, and next is a descendant of `name`.
fn nsec_proves_empty_non_terminal(nsec: &Nsec, name: &DnsName) -> bool {
    nsec_interval_contains(nsec, name)
        && nsec.next != *name
        && is_subdomain_or_equal(&nsec.next, name)
        && !nsec_owner_excludes(nsec, name)
}

fn nsec_owner_excludes(nsec: &Nsec, name: &DnsName) -> bool {
    name != &nsec.owner
        && is_subdomain_or_equal(name, &nsec.owner)
        && (nsec.types.contains(&DNAME_TYPE)
            || (nsec.types.contains(&u16::from(RecordType::NS))
                && !nsec.types.contains(&u16::from(RecordType::SOA))))
}

fn nsec_interval_contains(nsec: &Nsec, name: &DnsName) -> bool {
    if name == &nsec.owner || name == &nsec.next {
        return false;
    }
    match canonical_cmp(&nsec.owner, &nsec.next) {
        std::cmp::Ordering::Less => {
            canonical_cmp(&nsec.owner, name).is_lt() && canonical_cmp(name, &nsec.next).is_lt()
        }
        std::cmp::Ordering::Greater => {
            canonical_cmp(&nsec.owner, name).is_lt() || canonical_cmp(name, &nsec.next).is_lt()
        }
        std::cmp::Ordering::Equal => name != &nsec.owner,
    }
}

/// RFC 4034 canonical DNS name order: compare labels from the root outward.
fn canonical_cmp(a: &DnsName, b: &DnsName) -> std::cmp::Ordering {
    let mut a_labels = a.wire_labels().iter().rev();
    let mut b_labels = b.wire_labels().iter().rev();
    loop {
        match (a_labels.next(), b_labels.next()) {
            (Some(a_label), Some(b_label)) => {
                let order = a_label
                    .iter()
                    .map(u8::to_ascii_lowercase)
                    .cmp(b_label.iter().map(u8::to_ascii_lowercase));
                if order != std::cmp::Ordering::Equal {
                    return order;
                }
            }
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
        }
    }
}

/// NSEC and NSEC3 records and the RRSIGs over them: the denial material a
/// response carries.
pub(crate) fn is_denial_record(record: &ResourceRecord) -> bool {
    match record.rtype {
        RecordType::NSEC | RecordType::NSEC3 => true,
        RecordType::RRSIG => matches!(
            &record.rdata,
            RData::Raw { data, .. } if RrsigData::from_rdata(data).is_some_and(|signature| {
                matches!(
                    RecordType::from(signature.type_covered),
                    RecordType::NSEC | RecordType::NSEC3
                )
            })
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(owner: &str, next: &str, types: &[u16]) -> ResourceRecord {
        let mut data = Vec::new();
        let name = DnsName::from_str(next).unwrap();
        for label in name.labels() {
            data.push(label.len() as u8);
            data.extend_from_slice(label.as_bytes());
        }
        data.push(0);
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
            rclass: crate::protocol::record::RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: 47,
                data,
            },
        }
    }

    #[test]
    fn proves_nodata_from_exact_owner_bitmap() {
        let qname = DnsName::from_str("host.example").unwrap();
        let proof = rr("host.example", "z.example", &[1, 2, 6, 46, 47]);
        assert_eq!(
            prove_nsec_denial(
                &qname,
                RecordType::AAAA,
                false,
                std::slice::from_ref(&proof)
            ),
            DenialProof::Proven
        );
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, false, &[proof]),
            DenialProof::Invalid
        );
    }

    #[test]
    fn nsec_parent_delegation_proves_only_ds_absence() {
        let qname = DnsName::from_str("child.example").unwrap();
        // Parent-side delegation bitmap: NS, RRSIG and NSEC; no child SOA.
        let proof = rr("child.example", "z.example", &[2, 46, 47]);
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::DS, false, std::slice::from_ref(&proof)),
            DenialProof::ProvenDsAbsence
        );
        // RFC 6840 section 4.1: the parent-side NSEC proves nothing about
        // the child's data, so the NODATA claim is rejected (Bogus).
        assert_eq!(
            prove_nsec_denial(
                &qname,
                RecordType::AAAA,
                false,
                std::slice::from_ref(&proof)
            ),
            DenialProof::Invalid
        );
        assert!(select_denial_proofs(&qname, RecordType::AAAA, false, &[proof]).is_none());
    }

    #[test]
    fn nsec_next_name_accepts_arbitrary_dns_label_octets() {
        let qname = DnsName::from_str("host.example").unwrap();
        let proof = ResourceRecord {
            name: qname.clone(),
            rtype: RecordType::NSEC,
            rclass: crate::protocol::record::RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: 47,
                // Next name is a single 0xff label followed by root. The
                // bitmap contains A, RRSIG, and NSEC, but not AAAA or CNAME.
                data: vec![1, 0xff, 0, 0, 6, 0x40, 0, 0, 0, 0, 0x03],
            },
        };

        assert_eq!(
            prove_nsec_denial(&qname, RecordType::AAAA, false, &[proof]),
            DenialProof::Proven
        );
    }

    #[test]
    fn nsec_canonical_order_compares_label_octets_not_escaped_text() {
        let owner = DnsName::from_str(r"\005.example").unwrap();
        let next = DnsName::from_str("z.example").unwrap();
        let covered_name = DnsName::from_str("-.example").unwrap();
        let proof = Nsec {
            owner: owner.clone(),
            next,
            types: Vec::new(),
        };

        assert!(owner.labels()[0].as_bytes() > covered_name.labels()[0].as_bytes());
        assert!(owner.wire_labels()[0] < covered_name.wire_labels()[0]);
        assert!(canonical_cmp(&owner, &covered_name).is_lt());
        assert!(nsec_covers(&proof, &covered_name));
    }

    #[test]
    fn ignores_unsupported_nsec3_when_dispatching_nsec_proofs() {
        let qname = DnsName::from_str("missing.branch.example").unwrap();
        let nsec_proofs = vec![
            rr("example", "a.example", &[2, 6, 46, 47]),
            rr("a.example", "z.branch.example", &[1, 46, 47]),
            rr("z.branch.example", "a.example", &[1, 46, 47]),
        ];
        let mut unsupported_nsec3 = nsec_proofs[0].clone();
        unsupported_nsec3.rtype = RecordType::NSEC3;
        unsupported_nsec3.rdata = RData::Raw {
            type_code: 50,
            data: vec![2, 0],
        };
        let all_records = [nsec_proofs.clone(), vec![unsupported_nsec3]].concat();

        assert_eq!(
            prove_denial(&qname, RecordType::A, true, &all_records),
            DenialProof::Proven
        );
        let selected = select_denial_proofs(&qname, RecordType::A, true, &all_records).unwrap();
        assert!(
            selected
                .iter()
                .all(|record| record.rtype == RecordType::NSEC)
        );
        assert_eq!(
            prove_denial(&qname, RecordType::A, true, &selected),
            DenialProof::Proven
        );
    }

    #[test]
    fn wildcard_expansion_requires_next_closer_denial() {
        let qname = DnsName::from_str("www.branch.example").unwrap();
        let signer = DnsName::from_str("example").unwrap();
        let proof = rr("a.example", "z.example", &[1, 46, 47]);
        assert_eq!(
            prove_wildcard_expansion(&qname, &signer, 1, std::slice::from_ref(&proof)),
            DenialProof::Proven
        );
        let wrong = rr("branch.example", "www.branch.example", &[1, 46, 47]);
        assert_eq!(
            prove_wildcard_expansion(&qname, &signer, 1, &[wrong]),
            DenialProof::Invalid
        );

        let exact_next_closer = rr("branch.example", "z.example", &[1, 46, 47]);
        assert_eq!(
            prove_wildcard_expansion(&qname, &signer, 1, &[proof.clone(), exact_next_closer]),
            DenialProof::Invalid,
            "an exact authenticated next-closer owner contradicts wildcard expansion"
        );
    }

    #[test]
    fn nsec3_wildcard_expansion_rejects_exact_next_closer() {
        let qname = DnsName::from_str("www.branch.example").unwrap();
        let signer = DnsName::from_str("example").unwrap();
        let next_closer = DnsName::from_str("branch.example").unwrap();
        let next_hash = nsec3_hash(&next_closer, &[], 0);
        let proof = [
            nsec3_rr(
                "example",
                &increment_hash(&next_hash, true),
                &increment_hash(&next_hash, false),
                0,
                0,
                &[],
                &[50],
            ),
            nsec3_rr(
                "example",
                &next_hash,
                &increment_hash(&next_hash, false),
                0,
                0,
                &[],
                &[1, 46, 50],
            ),
        ];
        assert_eq!(
            prove_wildcard_expansion(&qname, &signer, 1, &proof),
            DenialProof::Invalid,
            "an exact authenticated next-closer hash contradicts wildcard expansion"
        );
    }

    #[test]
    fn wildcard_nodata_requires_wildcard_bitmap_and_next_closer_denial() {
        let qname = DnsName::from_str("www.branch.example").unwrap();
        let proofs = [
            rr("*.example", "a.example", &[1, 46, 47]),
            rr("a.example", "z.example", &[1, 46, 47]),
        ];
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::AAAA, false, &proofs),
            DenialProof::Proven
        );
        let contradictory = rr("*.example", "a.example", &[1, 28, 46, 47]);
        assert_eq!(
            prove_nsec_denial(
                &qname,
                RecordType::AAAA,
                false,
                &[contradictory, proofs[1].clone()]
            ),
            DenialProof::Invalid
        );

        let delegated_wildcard = rr("*.example", "a.example", &[2, 46, 47]);
        let delegated_proof = [delegated_wildcard, proofs[1].clone()];
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::AAAA, false, &delegated_proof),
            DenialProof::Invalid
        );
        assert!(select_denial_proofs(&qname, RecordType::AAAA, false, &delegated_proof).is_none());
    }

    #[test]
    fn proves_nxdomain_with_closest_encloser_next_closer_and_wildcard() {
        let qname = DnsName::from_str("missing.branch.example").unwrap();
        let proofs = [
            rr("example", "a.example", &[2, 6, 46, 47]),
            rr("a.example", "z.branch.example", &[1, 46, 47]),
            rr("z.branch.example", "a.example", &[1, 46, 47]),
        ];
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, true, &proofs),
            DenialProof::Proven
        );
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, true, &proofs[..1]),
            DenialProof::Invalid
        );
        let selected = select_denial_proofs(&qname, RecordType::A, true, &proofs).unwrap();
        assert!(selected.len() <= 3);
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, true, &selected),
            DenialProof::Proven
        );
    }

    #[test]
    fn nsec_parent_delegation_cannot_prove_child_nxdomain() {
        let qname = DnsName::from_str("host.child.example").unwrap();
        // The parent-side delegation NSEC interval happens to cover both the
        // next-closer name and wildcard; neither is authoritative below cut.
        let proof = rr("child.example", "z.example", &[2, 46, 47]);
        // RFC 6840 section 4.1: an ancestor delegation NSEC must not be used
        // to assume nonexistence below the cut; the proof is rejected.
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, true, std::slice::from_ref(&proof)),
            DenialProof::Invalid
        );
        assert!(select_denial_proofs(&qname, RecordType::A, true, &[proof]).is_none());
    }

    #[test]
    fn nsec_dname_closest_encloser_cannot_prove_nxdomain_below_it() {
        let qname = DnsName::from_str("host.alias.example").unwrap();
        let proof = rr("alias.example", "z.example", &[39, 46, 47]);
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, true, std::slice::from_ref(&proof)),
            DenialProof::Invalid
        );
        assert!(select_denial_proofs(&qname, RecordType::A, true, &[proof]).is_none());
    }

    #[test]
    fn nsec3_parent_delegation_cannot_prove_child_nxdomain() {
        let qname = DnsName::from_str("host.child.example").unwrap();
        let delegation = DnsName::from_str("child.example").unwrap();
        let next_closer = DnsName::from_str("host.child.example").unwrap();
        let delegation_hash = nsec3_hash(&delegation, &[], 0);
        let next_hash = nsec3_hash(&next_closer, &[], 0);
        let proof = [
            nsec3_rr(
                "example",
                &delegation_hash,
                &increment_hash(&delegation_hash, false),
                0,
                0,
                &[],
                &[2, 46, 50],
            ),
            nsec3_rr(
                "example",
                &increment_hash(&next_hash, true),
                &increment_hash(&next_hash, false),
                0,
                0,
                &[],
                &[50],
            ),
        ];
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::A, true, &proof),
            DenialProof::Unsupported
        );
        assert!(select_denial_proofs(&qname, RecordType::A, true, &proof).is_none());
    }

    fn nsec3_rr(
        zone: &str,
        owner_hash: &[u8],
        next_hash: &[u8],
        flags: u8,
        iterations: u16,
        salt: &[u8],
        types: &[u16],
    ) -> ResourceRecord {
        let owner = format!("{}.{}", base32hex_encode(owner_hash), zone);
        let mut data = vec![NSEC3_HASH_SHA1, flags];
        data.extend_from_slice(&iterations.to_be_bytes());
        data.push(salt.len() as u8);
        data.extend_from_slice(salt);
        data.push(next_hash.len() as u8);
        data.extend_from_slice(next_hash);
        let mut bitmap = [0u8; 32];
        let mut max_window = None;
        for typ in types {
            let window = usize::from(*typ / 256);
            let bit = usize::from(*typ % 256);
            bitmap[window * 32 + bit / 8] |= 0x80 >> (bit % 8);
            max_window = Some(max_window.map_or(window, |max: usize| max.max(window)));
        }
        if let Some(max_window) = max_window {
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
        }
        ResourceRecord {
            name: DnsName::from_str(&owner).unwrap(),
            rtype: RecordType::NSEC3,
            rclass: crate::protocol::record::RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC3),
                data,
            },
        }
    }

    #[test]
    fn nsec3_sha1_owner_hash_rejects_extra_zero_base32hex_digit() {
        let hash = [0u8; 20];
        let mut record = nsec3_rr(
            "example",
            &hash,
            &hash,
            0,
            0,
            &[],
            &[RecordType::SOA.into()],
        );
        record.name = DnsName::from_str(&format!("{}0.example", base32hex_encode(&hash))).unwrap();

        assert!(
            parse_nsec3(&record).is_none(),
            "SHA-1 NSEC3 owner hashes must use exactly 32 Base32hex characters"
        );
    }

    fn increment_hash(hash: &[u8], decrement: bool) -> Vec<u8> {
        let mut result = hash.to_vec();
        for byte in result.iter_mut().rev() {
            if decrement {
                if *byte > 0 {
                    *byte -= 1;
                    return result;
                }
                *byte = u8::MAX;
            } else {
                if *byte < u8::MAX {
                    *byte += 1;
                    return result;
                }
                *byte = 0;
            }
        }
        result
    }

    #[test]
    fn matches_rfc5155_sha1_salt_iteration_and_base32hex_vector() {
        let name = DnsName::from_str("example").unwrap();
        let salt = [0xaa, 0xbb, 0xcc, 0xdd];
        let hash = nsec3_hash(&name, &salt, 12);
        assert_eq!(base32hex_encode(&hash), "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
        assert_eq!(
            base32hex_decode(b"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
            Some(hash.clone())
        );
        let next = base32hex_decode(b"2t7b4g4vsa5smi47k61mv5bv1a22bojr").unwrap();
        let proof = nsec3_rr("example", &hash, &next, 0, 12, &salt, &[2, 6, 46, 50, 51]);
        assert_eq!(
            prove_nsec3_denial(&name, RecordType::AAAA, false, &[proof]),
            DenialProof::Proven
        );
    }

    #[test]
    fn nsec3_optout_never_proves_secure_nxdomain_or_sets_ad() {
        let qname = DnsName::from_str("child.example").unwrap();
        let encloser_hash = nsec3_hash(&DnsName::from_str("example").unwrap(), &[], 0);
        let child_hash = nsec3_hash(&qname, &[], 0);
        let encloser = nsec3_rr(
            "example",
            &encloser_hash,
            &increment_hash(&encloser_hash, false),
            0,
            0,
            &[],
            &[2, 6, 46, 50],
        );
        let covering = nsec3_rr(
            "example",
            &increment_hash(&child_hash, true),
            &increment_hash(&child_hash, false),
            1,
            0,
            &[],
            &[50],
        );
        assert_eq!(
            prove_nsec3_denial(
                &qname,
                RecordType::DS,
                false,
                &[encloser.clone(), covering.clone()]
            ),
            DenialProof::InsecureDelegation
        );
        // RFC 5155 section 9.2: the Opt-Out span may hide an unsigned
        // delegation, so the name error is insecure: served without AD.
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::A, true, &[encloser, covering]),
            DenialProof::InsecureDelegation
        );
    }

    #[test]
    fn nsec3_nxdomain_requires_closest_encloser_next_closer_and_wildcard() {
        let qname = DnsName::from_str("missing.example").unwrap();
        let encloser_name = DnsName::from_str("example").unwrap();
        let next_closer_name = qname.clone();
        let wildcard_name = DnsName::from_str("*.example").unwrap();
        let encloser_hash = nsec3_hash(&encloser_name, &[], 0);
        let next_closer_hash = nsec3_hash(&next_closer_name, &[], 0);
        let wildcard_hash = nsec3_hash(&wildcard_name, &[], 0);
        let exact_encloser = nsec3_rr(
            "example",
            &encloser_hash,
            &increment_hash(&encloser_hash, false),
            0,
            0,
            &[],
            &[2, 6, 46, 50],
        );
        let covers_next_closer = nsec3_rr(
            "example",
            &increment_hash(&next_closer_hash, true),
            &increment_hash(&next_closer_hash, false),
            0,
            0,
            &[],
            &[50],
        );
        let covers_wildcard = nsec3_rr(
            "example",
            &increment_hash(&wildcard_hash, true),
            &increment_hash(&wildcard_hash, false),
            0,
            0,
            &[],
            &[50],
        );
        let proof = [exact_encloser, covers_next_closer, covers_wildcard];
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::A, true, &proof),
            DenialProof::Proven
        );
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::A, true, &proof[..2]),
            DenialProof::Invalid
        );
        let selected = select_denial_proofs(&qname, RecordType::A, true, &proof).unwrap();
        assert_eq!(selected.len(), 3);
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::A, true, &selected),
            DenialProof::Proven
        );
    }

    #[test]
    fn nsec3_wildcard_nodata_requires_exact_wildcard_and_non_optout_closest_proof() {
        let qname = DnsName::from_str("www.branch.example").unwrap();
        let encloser = DnsName::from_str("example").unwrap();
        let next_closer = DnsName::from_str("branch.example").unwrap();
        let wildcard = DnsName::from_str("*.example").unwrap();
        let encloser_hash = nsec3_hash(&encloser, &[], 0);
        let next_hash = nsec3_hash(&next_closer, &[], 0);
        let wildcard_hash = nsec3_hash(&wildcard, &[], 0);
        let proof = [
            nsec3_rr(
                "example",
                &encloser_hash,
                &increment_hash(&encloser_hash, false),
                0,
                0,
                &[],
                &[2, 6, 46, 50],
            ),
            nsec3_rr(
                "example",
                &increment_hash(&next_hash, true),
                &increment_hash(&next_hash, false),
                0,
                0,
                &[],
                &[50],
            ),
            nsec3_rr(
                "example",
                &wildcard_hash,
                &increment_hash(&wildcard_hash, false),
                0,
                0,
                &[],
                &[1, 46, 50],
            ),
        ];
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::AAAA, false, &proof),
            DenialProof::Proven
        );
        let mut optout_proof = proof.clone();
        optout_proof[1] = nsec3_rr(
            "example",
            &increment_hash(&next_hash, true),
            &increment_hash(&next_hash, false),
            1,
            0,
            &[],
            &[50],
        );
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::AAAA, false, &optout_proof),
            DenialProof::InsecureDelegation
        );

        let mut delegated_wildcard_proof = proof.clone();
        delegated_wildcard_proof[2] = nsec3_rr(
            "example",
            &wildcard_hash,
            &increment_hash(&wildcard_hash, false),
            0,
            0,
            &[],
            &[2, 46, 50],
        );
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::AAAA, false, &delegated_wildcard_proof),
            DenialProof::Unsupported
        );
        assert!(
            select_denial_proofs(&qname, RecordType::AAAA, false, &delegated_wildcard_proof)
                .is_none()
        );
    }

    #[test]
    fn nsec3_exact_ds_absence_requires_parent_delegation_bitmap() {
        let qname = DnsName::from_str("child.example").unwrap();
        let hash = nsec3_hash(&qname, &[], 0);
        let rr = nsec3_rr("example", &hash, &hash, 0, 0, &[], &[2, 46, 50]);
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::DS, false, &[rr]),
            DenialProof::ProvenDsAbsence
        );
        let non_delegation = nsec3_rr("example", &hash, &hash, 0, 0, &[], &[1, 46, 50]);
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::DS, false, &[non_delegation]),
            DenialProof::NotDelegation
        );
        let empty_bitmap = nsec3_rr("example", &hash, &hash, 0, 0, &[], &[]);
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::AAAA, false, &[empty_bitmap]),
            DenialProof::Proven
        );

        let parent_delegation = nsec3_rr("example", &hash, &hash, 0, 0, &[], &[2, 46, 50]);
        assert_eq!(
            prove_nsec3_denial(
                &qname,
                RecordType::DS,
                false,
                std::slice::from_ref(&parent_delegation)
            ),
            DenialProof::ProvenDsAbsence
        );
        assert_eq!(
            prove_nsec3_denial(
                &qname,
                RecordType::AAAA,
                false,
                std::slice::from_ref(&parent_delegation)
            ),
            DenialProof::Unsupported
        );
        assert!(
            select_denial_proofs(&qname, RecordType::AAAA, false, &[parent_delegation]).is_none()
        );
    }

    #[test]
    fn nsec3_adversarial_parameters_and_wire_lengths_are_classified() {
        let qname = DnsName::from_str("host.example").unwrap();
        let hash = nsec3_hash(&qname, &[], 0);
        let valid = nsec3_rr(
            "example",
            &hash,
            &increment_hash(&hash, false),
            0,
            0,
            &[],
            &[1, 46, 50],
        );
        assert_eq!(
            prove_nsec3_denial(
                &qname,
                RecordType::AAAA,
                false,
                std::slice::from_ref(&valid)
            ),
            DenialProof::Proven
        );

        let mutate = |record: &ResourceRecord, f: &dyn Fn(&mut Vec<u8>)| {
            let mut changed = record.clone();
            let RData::Raw { data, .. } = &mut changed.rdata else {
                unreachable!("NSEC3 test helper emits raw RDATA")
            };
            f(data);
            changed
        };
        let cases = [
            (
                "unsupported hash algorithm",
                mutate(&valid, &|data| data[0] = 2),
                DenialProof::Unsupported,
            ),
            (
                "reserved NSEC3 flags",
                mutate(&valid, &|data| data[1] = 2),
                DenialProof::Unsupported,
            ),
            (
                "iteration limit",
                mutate(&valid, &|data| {
                    data[2..4].copy_from_slice(&151u16.to_be_bytes())
                }),
                DenialProof::UnsupportedNsec3Iterations,
            ),
            (
                "hash length inconsistent with SHA-1",
                mutate(&valid, &|data| data[5] = 19),
                DenialProof::Invalid,
            ),
            (
                "truncated next hash",
                mutate(&valid, &|data| {
                    data.pop();
                }),
                DenialProof::Invalid,
            ),
        ];
        for (label, record, expected) in cases {
            assert_eq!(
                prove_nsec3_denial(&qname, RecordType::AAAA, false, &[record]),
                expected,
                "unexpected classification for {label}"
            );
        }

        let other_parameters = nsec3_rr(
            "example",
            &nsec3_hash(&qname, &[0xAA], 0),
            &increment_hash(&nsec3_hash(&qname, &[0xAA], 0), false),
            0,
            0,
            &[0xAA],
            &[1, 46, 50],
        );
        assert_eq!(
            prove_nsec3_denial(
                &qname,
                RecordType::AAAA,
                false,
                &[valid.clone(), other_parameters]
            ),
            DenialProof::Invalid,
            "proof sets with inconsistent salt parameters must be rejected"
        );

        let nsec = rr("host.example", "z.example", &[1, 46, 47]);
        assert_eq!(
            prove_denial(&qname, RecordType::AAAA, false, &[valid, nsec]),
            DenialProof::Invalid,
            "a denial response must not mix NSEC and NSEC3"
        );
    }

    /// DNSSEC-A-5: an NSEC whose next name is a descendant of a name proves
    /// that the name is an empty non-terminal (it exists), never that it does
    /// not exist (RFC 4035 section 5.4, RFC 4034 section 6.1 order).
    #[test]
    fn nsec_next_name_below_a_name_proves_an_empty_non_terminal_not_a_denial() {
        // Zone: example, a.example, z.branch.example (branch.example is an
        // empty non-terminal). Replayed genuine NSECs must not deny names
        // that exist.
        let apex = rr("example", "a.example", &[2, 6, 46, 47]);
        let before_ent = rr("a.example", "z.branch.example", &[1, 46, 47]);
        let wildcard = rr("*.example", "a.example", &[1, 46, 47]);
        let existing = DnsName::from_str("z.branch.example").unwrap();
        assert_eq!(
            prove_nsec_denial(
                &existing,
                RecordType::A,
                true,
                &[apex.clone(), before_ent.clone()]
            ),
            DenialProof::Invalid,
            "NXDOMAIN for an existing name below an empty non-terminal"
        );
        assert_eq!(
            prove_nsec_denial(
                &existing,
                RecordType::AAAA,
                false,
                &[wildcard.clone(), before_ent.clone()]
            ),
            DenialProof::Invalid,
            "wildcard NODATA for an existing name below an empty non-terminal"
        );
        let ent = DnsName::from_str("branch.example").unwrap();
        assert_eq!(
            prove_nsec_denial(
                &ent,
                RecordType::A,
                true,
                &[apex.clone(), before_ent.clone()]
            ),
            DenialProof::Invalid,
            "an empty non-terminal exists, so NXDOMAIN for it is a forgery"
        );
        assert_eq!(
            prove_nsec_denial(
                &ent,
                RecordType::TXT,
                false,
                std::slice::from_ref(&before_ent)
            ),
            DenialProof::Proven,
            "NODATA at an empty non-terminal is proven by the NSEC that spans it"
        );
        assert_eq!(
            prove_nsec_denial(
                &ent,
                RecordType::DS,
                false,
                std::slice::from_ref(&before_ent)
            ),
            DenialProof::NotDelegation,
            "an empty non-terminal is not a zone cut"
        );
        // A wildcard at the apex cannot be expanded below an existing empty
        // non-terminal: the next-closer name branch.example exists.
        let expanded = DnsName::from_str("www.branch.example").unwrap();
        let signer = DnsName::from_str("example").unwrap();
        assert_eq!(
            prove_wildcard_expansion(&expanded, &signer, 1, std::slice::from_ref(&before_ent)),
            DenialProof::Invalid
        );
        // Control: a name that really does not exist below the empty
        // non-terminal is proven with the wildcard at the real closest
        // encloser, branch.example.
        let missing = DnsName::from_str("m.branch.example").unwrap();
        assert_eq!(
            prove_nsec_denial(
                &missing,
                RecordType::A,
                true,
                std::slice::from_ref(&before_ent)
            ),
            DenialProof::Proven
        );
    }

    /// DNSSEC-A-11: the authoritative NXDOMAIN proof for a name below an
    /// empty non-terminal includes the NSEC that covers QNAME itself (RFC
    /// 4035 section 3.1.3.2), and the selection proves the denial.
    #[test]
    fn nsec_nxdomain_selection_below_an_empty_non_terminal_covers_qname() {
        let zone = [
            rr("example", "a.example", &[2, 6, 46, 47]),
            rr("a.example", "a.branch.example", &[1, 46, 47]),
            rr("a.branch.example", "z.branch.example", &[1, 46, 47]),
            rr("z.branch.example", "example", &[1, 46, 47]),
        ];
        let qname = DnsName::from_str("m.branch.example").unwrap();
        let selected = select_denial_proofs(&qname, RecordType::A, true, &zone).unwrap();
        assert!(
            selected
                .iter()
                .any(|record| record.name == DnsName::from_str("a.branch.example").unwrap()),
            "the NSEC owned by a.branch.example covers QNAME"
        );
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, true, &selected),
            DenialProof::Proven
        );
    }

    /// AUTH-A-5 (issue #34), RFC 5155 section 7.2.2: an NXDOMAIN whose next
    /// closer name falls in an Opt-Out span still carries the NSEC3 matching
    /// the closest encloser, the Opt-Out NSEC3 covering the next closer name
    /// and the NSEC3 covering the wildcard. The validator reads it as insecure.
    #[test]
    fn nsec3_opt_out_nxdomain_selection_carries_the_closest_encloser_proof() {
        let qname = DnsName::from_str("missing.example").unwrap();
        let apex_hash = nsec3_hash(&DnsName::from_str("example").unwrap(), &[], 0);
        let next_hash = nsec3_hash(&qname, &[], 0);
        let wildcard_hash = nsec3_hash(&DnsName::from_str("*.example").unwrap(), &[], 0);
        let chain = [
            nsec3_rr(
                "example",
                &apex_hash,
                &increment_hash(&apex_hash, false),
                0,
                0,
                &[],
                &[2, 6, 46, 50, 51],
            ),
            nsec3_rr(
                "example",
                &increment_hash(&next_hash, true),
                &increment_hash(&next_hash, false),
                1,
                0,
                &[],
                &[],
            ),
            nsec3_rr(
                "example",
                &increment_hash(&wildcard_hash, true),
                &increment_hash(&wildcard_hash, false),
                1,
                0,
                &[],
                &[],
            ),
        ];
        let selected = select_denial_proofs(&qname, RecordType::A, true, &chain)
            .expect("an Opt-Out name error is still sent with its NSEC3 records");
        assert_eq!(selected.len(), 3);
        assert_eq!(
            prove_nsec3_denial(&qname, RecordType::A, true, &selected),
            DenialProof::InsecureDelegation
        );
    }

    /// Issue #35, RFC 4592 section 4.9: a wildcard that is an empty
    /// non-terminal (*.ent.example exists only above sub.*.ent.example)
    /// synthesizes NODATA. The proof is the NSEC covering QNAME, whose
    /// closest encloser is ent.example, and the NSEC whose next name is
    /// below the wildcard. Both the selector and the validator accept it, and
    /// the validator still requires the next closer name to be covered.
    #[test]
    fn nsec_nodata_from_an_empty_non_terminal_wildcard_is_selected_and_proven() {
        let chain = [
            rr("example", "sub.*.ent.example", &[2, 6, 46, 47]),
            rr("sub.*.ent.example", "z.example", &[1, 46, 47]),
            rr("z.example", "example", &[1, 46, 47]),
        ];
        let qname = DnsName::from_str("foo.ent.example").unwrap();
        let selected = select_denial_proofs(&qname, RecordType::A, false, &chain)
            .expect("ENT wildcard NODATA has a proof");
        let mut owners: Vec<_> = selected.iter().map(|rr| rr.name.to_dotted()).collect();
        owners.sort();
        assert_eq!(owners, ["example.", "sub.*.ent.example."]);
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, false, &selected),
            DenialProof::Proven
        );
        // Without the NSEC covering QNAME the wildcard proves nothing.
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, false, &chain[..1]),
            DenialProof::Invalid
        );
    }

    /// RFC 4592 section 4.9 applies only to a wildcard that exists as an
    /// empty non-terminal. Here `ent.example` exists (it has the descendant
    /// `x.ent.example`) but `*.ent.example` does not exist at all: the NSEC
    /// interval merely contains its name. The answer for `foo.ent.example`
    /// is NXDOMAIN, so the same NSECs must not prove a wildcard NODATA.
    #[test]
    fn nsec_interval_around_an_absent_wildcard_does_not_prove_wildcard_nodata() {
        let chain = [
            rr("example", "x.ent.example", &[2, 6, 46, 47]),
            rr("x.ent.example", "z.example", &[1, 46, 47]),
            rr("z.example", "example", &[1, 46, 47]),
        ];
        let qname = DnsName::from_str("foo.ent.example").unwrap();
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, true, &chain),
            DenialProof::Proven,
            "the chain proves the name error"
        );
        assert_eq!(
            prove_nsec_denial(&qname, RecordType::A, false, &chain),
            DenialProof::Invalid,
            "an absent wildcard must not be read as an empty non-terminal"
        );
    }
}
