//! RFC 7344 / RFC 8078 rules for the CDS and CDNSKEY records of a zone. The
//! server publishes them as the child; the parent acts on them.

use crate::auth::zone::Zone;
use crate::dnssec::algorithms::{DigestType, DnskeyData, DsData};
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::RecordType;
use sha2::{Digest, Sha256, Sha384};

pub const CDS_TYPE: RecordType = RecordType::Unknown(59);
pub const CDNSKEY_TYPE: RecordType = RecordType::Unknown(60);

/// Wire form of `CDS 0 0 0 0`, the RFC 8078 §4 delete signal.
pub const CDS_DELETE: [u8; 5] = [0, 0, 0, 0, 0];
/// Wire form of `CDNSKEY 0 3 0 0`.
pub const CDNSKEY_DELETE: [u8; 5] = [0, 0, 3, 0, 0];

/// First label of the RFC 9615 signaling names, the only place outside the
/// apex where CDS and CDNSKEY records have a meaning.
const SIGNALING_LABEL: &str = "_dsboot";

/// Whether `rdata` is the RFC 8078 §4 request to remove every DS record.
pub fn is_delete(rdata: &RData) -> bool {
    match rdata {
        RData::Raw {
            type_code: 59,
            data,
        } => *data == CDS_DELETE,
        RData::Raw {
            type_code: 60,
            data,
        } => *data == CDNSKEY_DELETE,
        _ => false,
    }
}

/// RFC 8078 §4: the RRset of a delete signal holds that record and no other.
pub fn mixes_delete<'a>(rrset: impl IntoIterator<Item = &'a RData>) -> bool {
    let (mut records, mut delete) = (0usize, false);
    for rdata in rrset {
        records += 1;
        delete |= is_delete(rdata);
    }
    delete && records > 1
}

/// The first owner whose CDS or CDNSKEY RRset breaks [`mixes_delete`].
pub fn owner_mixing_delete(zone: &Zone) -> Option<&DnsName> {
    zone.rrsets
        .values()
        .filter(|rrset| matches!(rrset.rtype, CDS_TYPE | CDNSKEY_TYPE))
        .find(|rrset| mixes_delete(rrset.records.iter().map(|record| &record.rdata)))
        .map(|rrset| &rrset.name)
}

/// TTL of the delete signal stored at the apex, if the zone asks for its DS
/// records to be removed. One of the two types is enough. Contradictory
/// records do not count: removing DNSSEC must be an unambiguous request.
pub fn delete_request_ttl(zone: &Zone) -> Option<u32> {
    let stored: Vec<_> = [CDS_TYPE, CDNSKEY_TYPE]
        .into_iter()
        .filter_map(|rtype| zone.lookup(&zone.origin, rtype))
        .collect();
    let only_deletes = stored.iter().all(|rrset| {
        rrset.records.len() == 1 && rrset.records.iter().all(|record| is_delete(&record.rdata))
    });
    stored
        .first()
        .filter(|_| only_deletes)
        .map(|rrset| rrset.ttl)
}

/// What a parent would refuse or ignore in the stored CDS and CDNSKEY records
/// of `zone`. `signed_online` tells that the signer publishes its own.
pub fn problems(zone: &Zone, signed_online: bool) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(owner) = owner_mixing_delete(zone) {
        problems.push(format!(
            "the delete signal at {owner} is not the only record of its RRset, so it is not valid (RFC 8078 section 4)"
        ));
    }
    if let Some(rrset) = zone.rrsets.values().find(|rrset| {
        matches!(rrset.rtype, CDS_TYPE | CDNSKEY_TYPE)
            && rrset.name != zone.origin
            && rrset.name.labels().first().map(String::as_str) != Some(SIGNALING_LABEL)
    }) {
        problems.push(format!(
            "CDS and CDNSKEY records at {} are ignored by the parent: they belong at the zone apex (RFC 7344 section 4.1)",
            rrset.name
        ));
    }
    if let Some(rrset) = zone.rrsets.values().find(|rrset| {
        rrset.records.iter().any(|record| {
            let algorithm = match &record.rdata {
                RData::Raw {
                    type_code: 59,
                    data,
                } => data.get(2),
                RData::Raw {
                    type_code: 60,
                    data,
                } => data.get(3),
                _ => None,
            };
            algorithm == Some(&0) && !is_delete(&record.rdata)
        })
    }) {
        problems.push(format!(
            "a CDS or CDNSKEY record at {} has algorithm 0 but is not the exact delete signal (RFC 8078 section 4)",
            rrset.name
        ));
    }
    let cds = zone.lookup(&zone.origin, CDS_TYPE);
    let cdnskey = zone.lookup(&zone.origin, CDNSKEY_TYPE);
    if signed_online {
        if (cds.is_some() || cdnskey.is_some()) && delete_request_ttl(zone).is_none() {
            problems.push(
                "the stored CDS and CDNSKEY records at the apex are not served: the online signer publishes those of its own keys"
                    .to_string(),
            );
        }
    } else if let (Some(cds), Some(cdnskey)) = (cds, cdnskey)
        && !same_content(
            &zone.origin,
            cds.records.iter().map(|record| &record.rdata),
            cdnskey.records.iter().map(|record| &record.rdata),
        )
    {
        problems.push(
            "the CDS and CDNSKEY records at the apex do not match (RFC 7344 section 4)".to_string(),
        );
    }
    problems
}

/// RFC 7344 §4: every CDS is the digest of a CDNSKEY and every CDNSKEY has a
/// CDS, or both ask for deletion.
fn same_content<'a>(
    origin: &DnsName,
    cds: impl Iterator<Item = &'a RData>,
    cdnskey: impl Iterator<Item = &'a RData>,
) -> bool {
    let (cds, cdnskey): (Vec<_>, Vec<_>) = (cds.collect(), cdnskey.collect());
    if cds.iter().chain(&cdnskey).any(|rdata| is_delete(rdata)) {
        return cds.iter().chain(&cdnskey).all(|rdata| is_delete(rdata));
    }
    let digests: Option<Vec<DsData>> = cds
        .iter()
        .map(|rdata| match rdata {
            RData::Raw { data, .. } => DsData::from_rdata(data),
            _ => None,
        })
        .collect();
    let keys: Option<Vec<DnskeyData>> = cdnskey
        .iter()
        .map(|rdata| match rdata {
            RData::Raw { data, .. } => DnskeyData::from_rdata(data),
            _ => None,
        })
        .collect();
    let (Some(digests), Some(keys)) = (digests, keys) else {
        return false;
    };
    let covers = |ds: &DsData, key: &DnskeyData| {
        if ds.key_tag != key.key_tag() || ds.algorithm != key.algorithm {
            return false;
        }
        let mut input = Vec::new();
        origin.encode_canonical(&mut input);
        input.extend_from_slice(&key.to_rdata());
        match ds.digest_type {
            DigestType::Sha256 => ds.digest[..] == Sha256::digest(&input)[..],
            DigestType::Sha384 => ds.digest[..] == Sha384::digest(&input)[..],
            // The key tag and algorithm are all there is to compare.
            DigestType::Sha1 | DigestType::Unknown(_) => true,
        }
    };
    digests
        .iter()
        .all(|ds| keys.iter().any(|key| covers(ds, key)))
        && keys
            .iter()
            .all(|key| digests.iter().any(|ds| covers(ds, key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::zone_parser::parse_zone_str;

    fn zone(records: &str) -> Zone {
        parse_zone_str(
            &format!("$TTL 300\n@ SOA ns1 admin 1 3600 900 604800 300\n@ NS ns1\nns1 A 192.0.2.1\n{records}"),
            &DnsName::from_str("child.test.").unwrap(),
        )
        .unwrap()
    }

    fn matching_pair() -> (String, String) {
        let key = DnskeyData::from_rdata(&[1, 1, 3, 15, 1, 2, 3, 4]).unwrap();
        let mut input = Vec::new();
        DnsName::from_str("child.test.")
            .unwrap()
            .encode_canonical(&mut input);
        input.extend_from_slice(&key.to_rdata());
        let digest: String = Sha256::digest(&input)
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect();
        (
            format!("@ CDS {} 15 2 {digest}\n", key.key_tag()),
            "@ CDNSKEY 257 3 15 AQIDBA==\n".to_string(),
        )
    }

    #[test]
    fn a_delete_request_must_be_unambiguous() {
        let (cds, cdnskey) = matching_pair();
        for (records, requested) in [
            (String::new(), false),
            ("@ CDS 0 0 0 0\n".to_string(), true),
            ("@ CDS 0 0 0 00\n".to_string(), true),
            ("@ CDNSKEY 0 3 0 0\n".to_string(), true),
            ("@ CDS 0 0 0 0\n@ CDNSKEY 0 3 0 AA==\n".to_string(), true),
            (cds.clone(), false),
            (format!("@ CDS 0 0 0 0\n{cds}"), false),
            (format!("@ CDS 0 0 0 0\n{cdnskey}"), false),
            // Another zone's bootstrap name is not this zone's request.
            ("_dsboot.other._signal.ns1 CDS 0 0 0 0\n".to_string(), false),
        ] {
            assert_eq!(
                delete_request_ttl(&zone(&records)).is_some(),
                requested,
                "{records}"
            );
        }
    }

    #[test]
    fn problems_name_what_a_parent_would_not_accept() {
        let (cds, cdnskey) = matching_pair();
        let other_key = "@ CDNSKEY 257 3 15 BQYHCA==\n";
        for (records, online, expected) in [
            (format!("{cds}{cdnskey}"), false, None),
            (cds.clone(), false, None),
            (
                "@ CDS 0 0 0 0\n@ CDNSKEY 0 3 0 0\n".to_string(),
                false,
                None,
            ),
            ("@ CDS 0 0 0 0\n".to_string(), true, None),
            (
                "_dsboot.other._signal.ns1 CDS 0 0 0 0\n".to_string(),
                true,
                None,
            ),
            (format!("{cds}{other_key}"), false, Some("do not match")),
            (
                format!("{cds}{cdnskey}{other_key}"),
                false,
                Some("do not match"),
            ),
            (
                format!("@ CDS 0 0 0 0\n{cdnskey}"),
                false,
                Some("do not match"),
            ),
            (
                format!("@ CDS 0 0 0 0\n{cds}"),
                false,
                Some("not the only record"),
            ),
            (
                "@ CDS \\# 5 0001000000\n".to_string(),
                false,
                Some("not the exact"),
            ),
            (cds.clone(), true, Some("are not served")),
            ("www CDS 0 0 0 0\n".to_string(), true, Some("zone apex")),
        ] {
            let found = problems(&zone(&records), online);
            match expected {
                None => assert!(found.is_empty(), "{records}: {found:?}"),
                Some(text) => assert!(
                    found.iter().any(|problem| problem.contains(text)),
                    "{records}: {found:?}"
                ),
            }
        }
    }
}
