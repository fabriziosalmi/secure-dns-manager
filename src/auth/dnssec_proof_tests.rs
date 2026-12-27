//! A zone signed here with a real Ed25519 key is served by the engine, and
//! every DO=1 answer is checked with the project's own validator code: each
//! RRset's RRSIG verifies (dnssec::chain), and each denial or wildcard proof
//! is accepted by dnssec::denial. The authoritative server and the validator
//! therefore agree on the proofs the server produces (issues #33, #34, #35,
//! #38).

use super::catalog::ZoneCatalog;
use super::engine::{AuthEngine, AuthResult};
use super::zone::Zone;
use crate::dnssec::algorithms::{Algorithm, DnskeyData, RrsigData};
use crate::dnssec::chain::verify_rrset_with_trusted_keys;
use crate::dnssec::denial::{
    DenialProof, base32hex_encode, nsec3_hash, prove_denial, prove_wildcard_expansion,
};
use crate::dnssec::rrsig::canonical_signed_data;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::{RData, SoaData};
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::{BTreeMap, BTreeSet};

const NOW: u32 = 1_800_000_000;
/// SOA TTL below SOA MINIMUM, and NSEC/NSEC3 stored with the MINIMUM as a
/// pre-RFC 9077 signer writes them: RFC 9077 caps the returned TTL at 300.
const SOA_TTL: u32 = 300;
const SOA_MINIMUM: u32 = 3600;
const RFC9077_TTL: u32 = 300;
const NSEC3PARAM: RecordType = RecordType::Unknown(51);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Denial {
    Nsec,
    Nsec3 { opt_out: bool },
}

const ALL: [Denial; 3] = [
    Denial::Nsec,
    Denial::Nsec3 { opt_out: false },
    Denial::Nsec3 { opt_out: true },
];

fn name(text: &str) -> DnsName {
    DnsName::from_str(text).unwrap()
}

fn raw(rtype: RecordType, data: Vec<u8>) -> RData {
    RData::Raw {
        type_code: u16::from(rtype),
        data,
    }
}

fn record(owner: &DnsName, rtype: RecordType, ttl: u32, rdata: RData) -> ResourceRecord {
    ResourceRecord {
        name: owner.clone(),
        rtype,
        rclass: RecordClass::IN,
        ttl,
        rdata,
    }
}

fn type_bitmap(types: &BTreeSet<u16>) -> Vec<u8> {
    let mut windows: BTreeMap<u8, [u8; 32]> = BTreeMap::new();
    for rtype in types {
        let bit = usize::from(rtype & 0xff);
        windows.entry((rtype >> 8) as u8).or_insert([0; 32])[bit / 8] |= 0x80 >> (bit % 8);
    }
    let mut bitmap = Vec::new();
    for (window, octets) in windows {
        let len = octets
            .iter()
            .rposition(|octet| *octet != 0)
            .map_or(0, |i| i + 1);
        bitmap.extend_from_slice(&[window, len as u8]);
        bitmap.extend_from_slice(&octets[..len]);
    }
    bitmap
}

fn canonical_key(owner: &DnsName) -> Vec<Vec<u8>> {
    owner
        .wire_labels()
        .iter()
        .rev()
        .map(|label| label.to_ascii_lowercase())
        .collect()
}

fn covered_type(record: &ResourceRecord) -> Option<RecordType> {
    match &record.rdata {
        RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
            RrsigData::from_rdata(data).map(|signature| RecordType::from(signature.type_covered))
        }
        _ => None,
    }
}

fn rrsig_labels(record: &ResourceRecord) -> u8 {
    let RData::Raw { data, .. } = &record.rdata else {
        panic!("RRSIG keeps its wire RDATA");
    };
    RrsigData::from_rdata(data).unwrap().labels
}

pub(crate) struct SignedZone {
    pub(crate) engine: AuthEngine,
    pub(crate) origin: DnsName,
    pub(crate) key: DnskeyData,
}

impl SignedZone {
    /// example.com with an apex NS, a two-record A RRset, a wildcard A, a
    /// wildcard CNAME into the zone, an empty non-terminal (leaf), an
    /// empty-non-terminal wildcard (*.ent, above sub.*.ent) and two unsigned
    /// delegations (insecure and only.deep), signed with NSEC or NSEC3 (all
    /// NSEC3 records with Opt-Out, and no NSEC3 for the unsigned delegations
    /// and the empty non-terminal above one of them, when `opt_out`).
    pub(crate) fn new(denial: Denial) -> Self {
        Self::with_salt(denial, &[])
    }

    fn with_salt(denial: Denial, salt: &[u8]) -> Self {
        let origin = name("example.com.");
        let pair = Ed25519KeyPair::from_seed_unchecked(&[0x5a; 32]).unwrap();
        let key = DnskeyData {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        let soa = SoaData {
            mname: name("ns.example.com."),
            rname: name("hostmaster.example.com."),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: SOA_MINIMUM,
        };
        let delegations = [
            name("insecure.example.com."),
            name("only.deep.example.com."),
        ];
        let mut records = vec![
            record(
                &origin,
                RecordType::NS,
                300,
                RData::NS(name("ns.example.com.")),
            ),
            record(
                &origin,
                RecordType::DNSKEY,
                300,
                raw(RecordType::DNSKEY, key.to_rdata()),
            ),
            record(
                &name("ns.example.com."),
                RecordType::A,
                300,
                RData::A([192, 0, 2, 53].into()),
            ),
            record(
                &name("www.example.com."),
                RecordType::A,
                300,
                RData::A([192, 0, 2, 1].into()),
            ),
            record(
                &name("www.example.com."),
                RecordType::A,
                300,
                RData::A([192, 0, 2, 2].into()),
            ),
            record(
                &name("*.wild.example.com."),
                RecordType::A,
                300,
                RData::A([192, 0, 2, 10].into()),
            ),
            record(
                &name("*.alias.example.com."),
                RecordType::CNAME,
                300,
                RData::CNAME(name("www.example.com.")),
            ),
            record(
                &name("branch.leaf.example.com."),
                RecordType::A,
                300,
                RData::A([192, 0, 2, 30].into()),
            ),
            record(
                &name("sub.*.ent.example.com."),
                RecordType::A,
                300,
                RData::A([192, 0, 2, 20].into()),
            ),
        ];
        records.extend(delegations.iter().map(|delegation| {
            record(
                delegation,
                RecordType::NS,
                300,
                RData::NS(name("ns.insecure.example.net.")),
            )
        }));
        if let Denial::Nsec3 { .. } = denial {
            records.push(record(
                &origin,
                NSEC3PARAM,
                0,
                raw(NSEC3PARAM, [&[1, 0, 0, 0, salt.len() as u8], salt].concat()),
            ));
        }

        let mut types: BTreeMap<Vec<Vec<u8>>, (DnsName, BTreeSet<u16>)> = BTreeMap::new();
        for rr in &records {
            types
                .entry(canonical_key(&rr.name))
                .or_insert_with(|| (rr.name.clone(), BTreeSet::new()))
                .1
                .insert(u16::from(rr.rtype));
        }
        let rrsig = u16::from(RecordType::RRSIG);
        let mut denial_records = Vec::new();
        match denial {
            Denial::Nsec => {
                let owners: Vec<_> = types.values().collect();
                for (index, (owner, owner_types)) in owners.iter().enumerate() {
                    let next = &owners[(index + 1) % owners.len()].0;
                    let mut bitmap_types = (*owner_types).clone();
                    bitmap_types.extend([rrsig, u16::from(RecordType::NSEC)]);
                    if *owner == origin {
                        bitmap_types.insert(u16::from(RecordType::SOA));
                    }
                    let mut data = Vec::new();
                    next.encode(&mut data);
                    data.extend(type_bitmap(&bitmap_types));
                    denial_records.push(record(
                        owner,
                        RecordType::NSEC,
                        SOA_MINIMUM,
                        raw(RecordType::NSEC, data),
                    ));
                }
            }
            Denial::Nsec3 { opt_out } => {
                // Every existing name, empty non-terminals included (RFC
                // 5155 §7.1), except an unsigned delegation under Opt-Out.
                let mut names: BTreeMap<Vec<u8>, BTreeSet<u16>> = BTreeMap::new();
                for (owner, owner_types) in types.values() {
                    if opt_out && delegations.contains(owner) {
                        continue;
                    }
                    let labels = owner.labels();
                    for start in 0..=(labels.len() - origin.labels().len()) {
                        let ancestor = DnsName::from_labels(&labels[start..]).unwrap();
                        names.entry(nsec3_hash(&ancestor, salt, 0)).or_default();
                    }
                    let mut bitmap_types = owner_types.clone();
                    if delegations.contains(owner) {
                        bitmap_types = BTreeSet::from([u16::from(RecordType::NS)]);
                    } else {
                        bitmap_types.insert(rrsig);
                    }
                    if *owner == origin {
                        bitmap_types.insert(u16::from(RecordType::SOA));
                    }
                    names.insert(nsec3_hash(owner, salt, 0), bitmap_types);
                }
                let hashes: Vec<_> = names.keys().cloned().collect();
                for (index, (hash, bitmap_types)) in names.iter().enumerate() {
                    let next = &hashes[(index + 1) % hashes.len()];
                    let mut data = vec![1, u8::from(opt_out), 0, 0, salt.len() as u8];
                    data.extend_from_slice(salt);
                    data.push(next.len() as u8);
                    data.extend_from_slice(next);
                    data.extend(type_bitmap(bitmap_types));
                    let owner = name(&format!("{}.example.com.", base32hex_encode(hash)));
                    denial_records.push(record(
                        &owner,
                        RecordType::NSEC3,
                        SOA_MINIMUM,
                        raw(RecordType::NSEC3, data),
                    ));
                }
            }
        }

        // Sign every authoritative RRset, the synthesized SOA and the denial
        // chain; the NS RRset of the delegation is parent-side and unsigned.
        let soa_record = record(&origin, RecordType::SOA, SOA_TTL, RData::SOA(soa.clone()));
        let mut rrsets: BTreeMap<(Vec<Vec<u8>>, u16), Vec<ResourceRecord>> = BTreeMap::new();
        for rr in records
            .iter()
            .chain(&denial_records)
            .chain(std::iter::once(&soa_record))
        {
            if rr.rtype == RecordType::NS && rr.name != origin {
                continue;
            }
            rrsets
                .entry((canonical_key(&rr.name), u16::from(rr.rtype)))
                .or_default()
                .push(rr.clone());
        }
        let mut signatures = Vec::new();
        for rrset in rrsets.values() {
            signatures.push(sign(&origin, rrset, &key, &pair));
        }

        let mut zone = Zone::new(origin.clone(), soa, SOA_TTL);
        for rr in records.into_iter().chain(denial_records).chain(signatures) {
            zone.add_record(rr).unwrap();
        }
        zone.validate_for_serving().unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        Self {
            engine: AuthEngine::new(catalog),
            origin,
            key,
        }
    }

    /// This zone with the denial records of `other` too, and the NSEC3PARAM
    /// of `other` if `announced`.
    fn with_denial_of(self, other: &Self, announced: bool) -> Self {
        let mut zone = (*self.engine.catalog().find_zone(&self.origin).unwrap()).clone();
        let other = other.engine.catalog().find_zone(&self.origin).unwrap();
        let wanted = |rtype: RecordType| {
            matches!(rtype, RecordType::NSEC | RecordType::NSEC3)
                || (announced && rtype == NSEC3PARAM)
        };
        for rr in other.rrsets.values().flat_map(|rrset| &rrset.records) {
            if wanted(covered_type(rr).unwrap_or(rr.rtype)) {
                zone.add_record(rr.clone()).unwrap();
            }
        }
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        Self {
            engine: AuthEngine::new(catalog),
            ..self
        }
    }

    pub(crate) fn query(&self, qname: &str, qtype: RecordType) -> Message {
        let AuthResult::Answer(response) =
            self.engine
                .query(&name(qname), qtype, RecordClass::IN, true)
        else {
            panic!("{qname} {qtype} is in the served zone");
        };
        assert!(response.header.aa, "{qname} {qtype}");
        response
    }

    /// Each RRset in the answer and authority sections carries exactly one
    /// RRSIG, and it verifies with the zone key; the delegation NS RRset of
    /// a referral is the only unsigned RRset.
    fn assert_signed(&self, response: &Message) {
        for section in [&response.answers, &response.authority] {
            let mut rrsets: Vec<(DnsName, RecordType)> = Vec::new();
            for rr in section.iter().filter(|rr| rr.rtype != RecordType::RRSIG) {
                if !rrsets.contains(&(rr.name.clone(), rr.rtype)) {
                    rrsets.push((rr.name.clone(), rr.rtype));
                }
            }
            for (owner, rtype) in rrsets {
                if rtype == RecordType::NS && owner != self.origin {
                    continue;
                }
                let rrset: Vec<_> = section
                    .iter()
                    .filter(|rr| rr.name == owner && rr.rtype == rtype)
                    .cloned()
                    .collect();
                let signatures: Vec<_> = section
                    .iter()
                    .filter(|rr| rr.name == owner && covered_type(rr) == Some(rtype))
                    .cloned()
                    .collect();
                assert_eq!(signatures.len(), 1, "{owner} {rtype}: one RRSIG per RRset");
                verify_rrset_with_trusted_keys(
                    &self.origin,
                    &rrset,
                    &signatures,
                    std::slice::from_ref(&self.key),
                    NOW,
                )
                .unwrap_or_else(|error| panic!("{owner} {rtype} does not verify: {error}"));
            }
        }
    }
}

fn sign(
    signer: &DnsName,
    rrset: &[ResourceRecord],
    key: &DnskeyData,
    pair: &Ed25519KeyPair,
) -> ResourceRecord {
    let owner = &rrset[0].name;
    let wildcard = owner.labels().first().is_some_and(|label| label == "*");
    let mut signer_wire = Vec::new();
    signer.encode(&mut signer_wire);
    let mut signature = RrsigData {
        type_covered: u16::from(rrset[0].rtype),
        algorithm: key.algorithm,
        labels: (owner.labels().len() - usize::from(wildcard)) as u8,
        original_ttl: rrset[0].ttl,
        sig_expiration: NOW + 86_400,
        sig_inception: NOW - 86_400,
        key_tag: key.key_tag(),
        signer_name: signer_wire.clone(),
        signature: Vec::new(),
    };
    let signed = canonical_signed_data(RecordClass::IN, rrset, &signature).unwrap();
    signature.signature = pair.sign(&signed).as_ref().to_vec();
    let mut data = Vec::new();
    data.extend_from_slice(&signature.type_covered.to_be_bytes());
    data.push(u8::from(signature.algorithm));
    data.push(signature.labels);
    data.extend_from_slice(&signature.original_ttl.to_be_bytes());
    data.extend_from_slice(&signature.sig_expiration.to_be_bytes());
    data.extend_from_slice(&signature.sig_inception.to_be_bytes());
    data.extend_from_slice(&signature.key_tag.to_be_bytes());
    data.extend_from_slice(&signer_wire);
    data.extend_from_slice(&signature.signature);
    record(
        owner,
        RecordType::RRSIG,
        rrset[0].ttl,
        raw(RecordType::RRSIG, data),
    )
}

fn denial_owners(records: &[ResourceRecord]) -> Vec<String> {
    records
        .iter()
        .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
        .map(|rr| rr.name.to_dotted())
        .collect()
}

/// With Opt-Out on every NSEC3 record, a proof that a name does not exist is
/// at most insecure (RFC 5155 §9.2): the validator's answer for it.
fn expected(denial: Denial) -> DenialProof {
    match denial {
        Denial::Nsec3 { opt_out: true } => DenialProof::InsecureDelegation,
        _ => DenialProof::Proven,
    }
}

/// Issue #33, RFC 4035 §3.1.3.3 and RFC 5155 §7.2.6: an answer expanded
/// from a wildcard carries the wildcard's RRSIG under QNAME with the labels
/// field of the wildcard owner, and the NSEC or NSEC3 proving that the next
/// closer name does not exist. ANY uses the same expansion.
#[test]
fn rfc4035_wildcard_answer_carries_the_expanded_rrsig_and_the_closer_match_proof() {
    for denial in ALL {
        let zone = SignedZone::new(denial);
        let qname = name("host.wild.example.com.");
        for qtype in [RecordType::A, RecordType::ANY] {
            let response = zone.query("host.wild.example.com.", qtype);
            assert_eq!(response.header.rcode, Rcode::NoError, "{denial:?} {qtype}");
            let signature = response
                .answers
                .iter()
                .find(|rr| covered_type(rr) == Some(RecordType::A))
                .unwrap_or_else(|| panic!("{denial:?} {qtype}: the expanded RRSIG"));
            assert_eq!(signature.name, qname);
            assert_eq!(rrsig_labels(signature), 3, "{denial:?} {qtype}");
            assert_eq!(
                denial_owners(&response.authority).len(),
                1,
                "{denial:?} {qtype}: one closer-match proof {:?}",
                response.authority
            );
            zone.assert_signed(&response);
            assert_eq!(
                prove_wildcard_expansion(&qname, &zone.origin, 3, &response.authority),
                expected(denial),
                "{denial:?} {qtype}"
            );
        }
    }
}

/// Issue #33: a wildcard CNAME is expanded and chased in the zone; the
/// proof for the expanded CNAME stays in the authority section with the
/// apex NS of the final lookup.
#[test]
fn rfc4035_chased_wildcard_cname_keeps_its_closer_match_proof() {
    for denial in ALL {
        let zone = SignedZone::new(denial);
        let qname = name("x.alias.example.com.");
        let response = zone.query("x.alias.example.com.", RecordType::A);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            response
                .answers
                .iter()
                .filter(|rr| rr.rtype != RecordType::RRSIG)
                .map(|rr| (rr.name.to_dotted(), rr.rtype))
                .collect::<Vec<_>>(),
            [
                ("x.alias.example.com.".to_string(), RecordType::CNAME),
                ("www.example.com.".to_string(), RecordType::A),
                ("www.example.com.".to_string(), RecordType::A),
            ],
            "{denial:?}"
        );
        let cname_signature = response
            .answers
            .iter()
            .find(|rr| covered_type(rr) == Some(RecordType::CNAME))
            .expect("expanded CNAME RRSIG");
        assert_eq!(rrsig_labels(cname_signature), 3);
        zone.assert_signed(&response);
        assert_eq!(
            prove_wildcard_expansion(&qname, &zone.origin, 3, &response.authority),
            expected(denial),
            "{denial:?}: {:?}",
            response.authority
        );
    }
}

/// Issue #34, RFC 4035 §3.1.3.1/§3.1.3.2 and RFC 5155 §7.2.2/§7.2.3: NODATA
/// at an empty non-terminal and NXDOMAIN below it and at the apex level are
/// proven, including NXDOMAIN under NSEC3 Opt-Out, which carries the closest
/// encloser proof and the wildcard cover although it can only be insecure.
#[test]
fn rfc4035_rfc5155_negative_answers_at_and_below_empty_non_terminals_are_proven() {
    for denial in ALL {
        let zone = SignedZone::new(denial);
        for (qname, rcode) in [
            ("leaf.example.com.", Rcode::NoError),
            ("x.leaf.example.com.", Rcode::NxDomain),
            ("missing.example.com.", Rcode::NxDomain),
        ] {
            let response = zone.query(qname, RecordType::A);
            assert_eq!(response.header.rcode, rcode, "{denial:?} {qname}");
            assert!(response.answers.is_empty());
            assert!(
                !denial_owners(&response.authority).is_empty(),
                "{denial:?} {qname}: no denial records"
            );
            zone.assert_signed(&response);
            // An existing name (the ENT) has its own NSEC3, so its NODATA is
            // secure even under Opt-Out.
            let want = if rcode == Rcode::NoError && matches!(denial, Denial::Nsec3 { .. }) {
                DenialProof::Proven
            } else {
                expected(denial)
            };
            assert_eq!(
                prove_denial(
                    &name(qname),
                    RecordType::A,
                    rcode == Rcode::NxDomain,
                    &response.authority
                ),
                want,
                "{denial:?} {qname}: {:?}",
                denial_owners(&response.authority)
            );
        }
    }
}

/// Issue #34, RFC 4035 §3.1.3.4 and RFC 5155 §7.2.5: NODATA through a
/// wildcard is proven, under NSEC3 with the closest encloser proof (the NSEC3
/// matching the closest encloser and the one covering the next closer name)
/// and the NSEC3 matching the wildcard.
#[test]
fn rfc5155_wildcard_nodata_carries_the_closest_encloser_proof() {
    for denial in ALL {
        let zone = SignedZone::new(denial);
        let response = zone.query("host.wild.example.com.", RecordType::AAAA);
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.answers.is_empty());
        zone.assert_signed(&response);
        assert_eq!(
            prove_denial(
                &name("host.wild.example.com."),
                RecordType::AAAA,
                false,
                &response.authority
            ),
            expected(denial),
            "{denial:?}: {:?}",
            denial_owners(&response.authority)
        );
    }
}

/// Issue #35, RFC 4592 §4.9: a wildcard that is an empty non-terminal
/// (*.ent exists only above sub.*.ent) synthesizes NODATA, and the DO=1
/// answer proves it: QNAME does not exist and the wildcard exists with no
/// RRsets.
#[test]
fn rfc4592_empty_non_terminal_wildcard_is_proven_nodata() {
    for denial in ALL {
        let zone = SignedZone::new(denial);
        for qtype in [RecordType::A, RecordType::ANY] {
            let response = zone.query("foo.ent.example.com.", qtype);
            assert_eq!(response.header.rcode, Rcode::NoError, "{denial:?} {qtype}");
            assert!(response.answers.is_empty(), "{denial:?} {qtype}");
            zone.assert_signed(&response);
            assert_eq!(
                prove_denial(
                    &name("foo.ent.example.com."),
                    qtype,
                    false,
                    &response.authority
                ),
                expected(denial),
                "{denial:?} {qtype}: {:?}",
                denial_owners(&response.authority)
            );
        }
    }
}

/// Issue #34, RFC 5155 §7.2.4: below an Opt-Out span, DS NODATA and the
/// referral to the unsigned delegation carry the NSEC3 matching the closest
/// provable encloser and the Opt-Out NSEC3 covering the next closer name.
#[test]
fn rfc5155_opt_out_ds_absence_carries_the_closest_provable_encloser() {
    let zone = SignedZone::new(Denial::Nsec3 { opt_out: true });
    let delegation = name("insecure.example.com.");
    let nodata = zone.query("insecure.example.com.", RecordType::DS);
    assert_eq!(nodata.header.rcode, Rcode::NoError);
    zone.assert_signed(&nodata);
    assert_eq!(
        prove_denial(&delegation, RecordType::DS, false, &nodata.authority),
        DenialProof::InsecureDelegation,
        "{:?}",
        denial_owners(&nodata.authority)
    );

    let AuthResult::Answer(referral) = zone.engine.query(
        &name("host.insecure.example.com."),
        RecordType::A,
        RecordClass::IN,
        true,
    ) else {
        panic!("the delegation is in the served zone");
    };
    assert!(!referral.header.aa);
    zone.assert_signed(&referral);
    assert_eq!(
        prove_denial(&delegation, RecordType::DS, false, &referral.authority),
        DenialProof::InsecureDelegation,
        "{:?}",
        denial_owners(&referral.authority)
    );
}

/// Issue #38, RFC 9077 §3: every NSEC and NSEC3 returned, and the RRSIG
/// over it, has the TTL min(SOA TTL, SOA MINIMUM), here 300 although the
/// records are stored with 3600; the signatures still verify, because a
/// validator uses the RRSIG original TTL.
#[test]
fn rfc9077_nsec_and_nsec3_ttls_are_capped_by_the_soa() {
    for denial in ALL {
        let zone = SignedZone::new(denial);
        let mut responses = vec![
            zone.query("missing.example.com.", RecordType::A),
            zone.query("leaf.example.com.", RecordType::A),
            zone.query("www.example.com.", RecordType::TXT),
            zone.query("host.wild.example.com.", RecordType::A),
        ];
        let AuthResult::Answer(referral) = zone.engine.query(
            &name("host.insecure.example.com."),
            RecordType::A,
            RecordClass::IN,
            true,
        ) else {
            panic!("the delegation is in the served zone");
        };
        responses.push(referral);
        for response in &responses {
            let denial_records: Vec<_> = response
                .authority
                .iter()
                .filter(|rr| {
                    matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3)
                        || matches!(covered_type(rr), Some(RecordType::NSEC | RecordType::NSEC3))
                })
                .collect();
            assert!(
                !denial_records.is_empty(),
                "{denial:?} {:?}",
                response.questions
            );
            for rr in denial_records {
                assert_eq!(
                    rr.ttl, RFC9077_TTL,
                    "{denial:?} {:?} {rr:?}",
                    response.questions
                );
            }
            zone.assert_signed(response);
        }
    }
}

/// An RRset of two records is answered with its RRSIG once, not once per
/// record.
#[test]
fn dnssec_answer_carries_one_rrsig_per_rrset() {
    let zone = SignedZone::new(Denial::Nsec);
    let response = zone.query("www.example.com.", RecordType::A);
    assert_eq!(
        response
            .answers
            .iter()
            .map(|rr| rr.rtype)
            .collect::<Vec<_>>(),
        [RecordType::A, RecordType::A, RecordType::RRSIG]
    );
    zone.assert_signed(&response);
}

/// AUTH-002 (RFC 2308 §§3, 5 + RFC 9077): verify every negative-answer shape
/// (NXDOMAIN, NODATA, ENT NODATA, wildcard NODATA, CNAME->NXDOMAIN, CNAME->NODATA)
/// across all SOA TTL / MINIMUM combinations (TTL < MINIMUM, TTL > MINIMUM,
/// MINIMUM == 0, SOA TTL == 0) plus signed NSEC/NSEC3 + RRSIG TTL capping
/// that never raises a shorter stored TTL.
#[test]
fn auth002_rfc2308_negative_soa_ttl_and_rfc9077_denial_ttl_matrix() {
    let origin = name("neg.example.test.");
    for (soa_ttl, soa_min, expected_neg_ttl) in [
        (120u32, 600u32, 120u32),
        (900u32, 180u32, 180u32),
        (300u32, 0u32, 0u32),
        (0u32, 300u32, 0u32),
    ] {
        let zone_text = format!(
            "\
$TTL 300
@ {soa_ttl} IN SOA ns.neg.example.test. hostmaster.neg.example.test. 1 3600 900 604800 {soa_min}
@ 300 IN NS ns.neg.example.test.
ns 300 IN A 192.0.2.1
www 300 IN A 192.0.2.2
leaf.branch 300 IN A 192.0.2.3
*.wild 300 IN A 192.0.2.4
alias-nx 300 IN CNAME missing-target.neg.example.test.
alias-nodata 300 IN CNAME www.neg.example.test.
"
        );
        let zone = crate::auth::zone_parser::parse_zone_str(&zone_text, &origin).unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);

        let cases = [
            ("absent.neg.example.test.", RecordType::A, Rcode::NxDomain),
            ("www.neg.example.test.", RecordType::TXT, Rcode::NoError),
            ("branch.neg.example.test.", RecordType::A, Rcode::NoError),
            (
                "any.wild.neg.example.test.",
                RecordType::TXT,
                Rcode::NoError,
            ),
            ("alias-nx.neg.example.test.", RecordType::A, Rcode::NxDomain),
            (
                "alias-nodata.neg.example.test.",
                RecordType::AAAA,
                Rcode::NoError,
            ),
        ];
        for (qname, qtype, expected_rcode) in cases {
            let AuthResult::Answer(resp) =
                engine.query(&name(qname), qtype, RecordClass::IN, false)
            else {
                panic!("expected authoritative negative answer for {qname}");
            };
            assert!(resp.header.aa, "{qname} must set AA=1");
            assert_eq!(
                resp.header.rcode, expected_rcode,
                "{qname} ({soa_ttl}/{soa_min})"
            );
            let soa = resp
                .authority
                .iter()
                .find(|rr| rr.rtype == RecordType::SOA)
                .expect("RFC 2308 negative response must carry authority SOA");
            assert_eq!(
                soa.ttl, expected_neg_ttl,
                "RFC 2308 §3/§5 negative SOA TTL for {qname} with SOA({soa_ttl},{soa_min})"
            );
        }
    }

    // Signed NSEC / NSEC3 / NSEC3-Opt-Out denial TTLs are capped at min(SOA TTL, SOA MINIMUM)
    // and verified across wire round-trip (RFC 9077).
    for denial in ALL {
        let signed = SignedZone::new(denial);
        for (qname, qtype, expected_rcode) in [
            ("missing.example.com.", RecordType::A, Rcode::NxDomain),
            ("www.example.com.", RecordType::AAAA, Rcode::NoError),
            ("leaf.example.com.", RecordType::A, Rcode::NoError),
            ("x.wild.example.com.", RecordType::TXT, Rcode::NoError),
        ] {
            let resp = signed.query(qname, qtype);
            assert_eq!(resp.header.rcode, expected_rcode);
            let wire = resp.encode();
            let decoded = Message::decode(&wire).expect("negative DNSSEC response decodes");
            let soa = decoded
                .authority
                .iter()
                .find(|rr| rr.rtype == RecordType::SOA)
                .expect("signed negative answer carries SOA");
            assert_eq!(soa.ttl, RFC9077_TTL);
            // RFC 2308 §3: the TTL of its signature is trimmed in line.
            let signature = decoded
                .authority
                .iter()
                .find(|rr| covered_type(rr) == Some(RecordType::SOA))
                .expect("signed negative answer carries the RRSIG of the SOA");
            assert_eq!(signature.ttl, soa.ttl);
            for rr in decoded.authority.iter().filter(|rr| {
                matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3)
                    || matches!(covered_type(rr), Some(RecordType::NSEC | RecordType::NSEC3))
            }) {
                assert!(
                    rr.ttl <= RFC9077_TTL,
                    "RFC 9077 denial/RRSIG TTL {} exceeded cap {RFC9077_TTL}",
                    rr.ttl
                );
            }
            signed.assert_signed(&decoded);
        }
    }
}

/// RFC 5155 §7.2.3: under Opt-Out, an empty non-terminal above nothing but
/// unsigned delegations has no NSEC3 of its own. The closest provable
/// encloser proof is sent, which makes the answer insecure and not bogus.
#[test]
fn rfc5155_opt_out_empty_non_terminal_carries_the_closest_provable_encloser() {
    for denial in ALL {
        let zone = SignedZone::new(denial);
        let response = zone.query("deep.example.com.", RecordType::A);
        assert_eq!(response.header.rcode, Rcode::NoError, "{denial:?}");
        zone.assert_signed(&response);
        assert_eq!(
            prove_denial(
                &name("deep.example.com."),
                RecordType::A,
                false,
                &response.authority
            ),
            expected(denial),
            "{denial:?}: {:?}",
            denial_owners(&response.authority)
        );
    }
}

/// RFC 5155 §7.2.8: the owner of an NSEC3 record does not exist as a name,
/// whatever the QTYPE, and neither does what is below it.
#[test]
fn rfc5155_nsec3_owner_names_do_not_exist() {
    for opt_out in [false, true] {
        let denial = Denial::Nsec3 { opt_out };
        let zone = SignedZone::new(denial);
        let hash = base32hex_encode(&nsec3_hash(&zone.origin, &[], 0));
        for qname in [
            format!("{hash}.example.com."),
            format!("x.{hash}.example.com."),
        ] {
            for rtype in [
                RecordType::A,
                RecordType::NSEC3,
                RecordType::RRSIG,
                RecordType::ANY,
            ] {
                let response = zone.query(&qname, rtype);
                assert_eq!(response.header.rcode, Rcode::NxDomain, "{qname} {rtype}");
                assert!(response.answers.is_empty(), "{qname} {rtype}");
                zone.assert_signed(&response);
                assert_eq!(
                    prove_denial(&name(&qname), rtype, true, &response.authority),
                    expected(denial),
                    "{qname} {rtype}"
                );
            }
        }
    }
}

/// RFC 5155 §7.3, §10.4 and §10.5: a zone that changes its denial records
/// has two chains for a while. NSEC3PARAM says which NSEC3 chain is
/// complete, NSEC is served without it, and one response never mixes them.
#[test]
fn rfc5155_a_zone_with_two_chains_is_served_from_one() {
    let nsec3 = Denial::Nsec3 { opt_out: false };
    let salt: [u8; 8] = ring::rand::generate(&ring::rand::SystemRandom::new())
        .unwrap()
        .expose();
    let cases = [
        (
            "NSEC to NSEC3",
            SignedZone::new(Denial::Nsec).with_denial_of(&SignedZone::new(nsec3), true),
            RecordType::NSEC3,
        ),
        (
            "NSEC3 not complete",
            SignedZone::new(Denial::Nsec).with_denial_of(&SignedZone::new(nsec3), false),
            RecordType::NSEC,
        ),
        (
            "new salt",
            SignedZone::new(nsec3).with_denial_of(&SignedZone::with_salt(nsec3, &salt), true),
            RecordType::NSEC3,
        ),
        (
            "new salt not complete",
            SignedZone::new(nsec3).with_denial_of(&SignedZone::with_salt(nsec3, &salt), false),
            RecordType::NSEC3,
        ),
        (
            "old salt not removed yet",
            SignedZone::with_salt(nsec3, &salt).with_denial_of(&SignedZone::new(nsec3), false),
            RecordType::NSEC3,
        ),
    ];
    for (case, zone, served) in cases {
        for (qname, rtype, nxdomain) in [
            ("gone.example.com.", RecordType::A, true),
            ("www.example.com.", RecordType::TXT, false),
            ("leaf.example.com.", RecordType::A, false),
            ("x.wild.example.com.", RecordType::TXT, false),
        ] {
            let response = zone.query(qname, rtype);
            zone.assert_signed(&response);
            assert!(
                response
                    .authority
                    .iter()
                    .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
                    .all(|rr| rr.rtype == served),
                "{case}: {qname} {rtype}"
            );
            assert_eq!(
                prove_denial(&name(qname), rtype, nxdomain, &response.authority),
                DenialProof::Proven,
                "{case}: {qname} {rtype}: {:?}",
                denial_owners(&response.authority)
            );
        }
        let answer = zone.query("x.wild.example.com.", RecordType::A);
        zone.assert_signed(&answer);
        assert_eq!(denial_owners(&answer.authority).len(), 1, "{case}");
    }
}

/// RFC 5155 §7.2.9: a name that does not exist, but whose hash has an NSEC3
/// record, cannot be denied. Such a record stays behind when a name is
/// removed without its NSEC3.
#[test]
fn rfc5155_name_with_the_hash_of_an_nsec3_record_is_servfail() {
    let mut signed = SignedZone::new(Denial::Nsec3 { opt_out: false });
    let full = signed.engine.catalog().find_zone(&signed.origin).unwrap();
    let mut zone = Zone::new(signed.origin.clone(), full.soa.clone(), full.soa_ttl);
    let removed = name("www.example.com.");
    for rr in full.rrsets.values().flat_map(|rrset| &rrset.records) {
        if rr.name != removed {
            zone.add_record(rr.clone()).unwrap();
        }
    }
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    signed.engine = AuthEngine::new(catalog);
    let AuthResult::Answer(response) = signed.engine.query(
        &name("www.example.com."),
        RecordType::A,
        RecordClass::IN,
        true,
    ) else {
        panic!("the name is in the served zone");
    };
    assert_eq!(response.header.rcode, Rcode::ServFail);
    assert!(!response.header.aa);
    assert!(response.authority.is_empty());
    let other = signed.query("gone.example.com.", RecordType::A);
    assert_eq!(other.header.rcode, Rcode::NxDomain);
}

/// RFC 2181 §10.1: a CNAME cannot be beside an NSEC3 record. A zone that has
/// one cannot be signed, so the write that adds it is refused.
#[test]
fn rfc2181_cname_at_the_owner_of_an_nsec3_record_is_refused() {
    let signed = SignedZone::new(Denial::Nsec3 { opt_out: false });
    let mut zone = (*signed.engine.catalog().find_zone(&signed.origin).unwrap()).clone();
    zone.validate_cname_owners().unwrap();
    let owner = zone
        .rrsets
        .values()
        .find(|rrset| rrset.rtype == RecordType::NSEC3)
        .unwrap()
        .name
        .clone();
    zone.add_record(ResourceRecord {
        name: owner,
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 300,
        rdata: RData::CNAME(name("www.example.com.")),
    })
    .unwrap();
    assert!(matches!(
        zone.validate_cname_owners(),
        Err(crate::auth::zone::ZoneRecordError::CnameAndOtherData)
    ));
}

/// RFC 5155 §7.2.8 is about the records of the zone's chain, one label below
/// the apex. An NSEC3 record stored elsewhere is answered like other data.
#[test]
fn nsec3_record_outside_the_chain_is_served_as_data() {
    let origin = name("example.com.");
    let signed = SignedZone::new(Denial::Nsec3 { opt_out: false });
    let full = signed.engine.catalog().find_zone(&origin).unwrap();
    let mut record = full
        .rrsets
        .values()
        .find(|rrset| rrset.rtype == RecordType::NSEC3)
        .unwrap()
        .records[0]
        .clone();
    let hash = record.name.labels()[0].clone();
    let mut zone = Zone::new(origin, full.soa.clone(), full.soa_ttl);
    let stored = name(&format!("{hash}.nsec3.example.com."));
    record.name = stored.clone();
    zone.add_record(record.clone()).unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    let AuthResult::Answer(response) =
        AuthEngine::new(catalog).query(&stored, RecordType::NSEC3, RecordClass::IN, false)
    else {
        panic!("the name is in the served zone");
    };
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers, vec![record]);
}
