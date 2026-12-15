//! The read-only demo of the management UI (UI-008) answers from a versioned
//! fixture, ui/src/lib/demo-fixture.json, and never from a server. These
//! tests hold that fixture to the rules this API applies on write, so the
//! demo never shows a zone or record the server would refuse, or would store
//! in a different form than the one shown.

use super::super::validation::{validate_serial, validate_soa_timer, validate_soa_ttl};
use super::*;
use crate::auth::database::{parse_rdata_str, parse_rtype};
use crate::protocol::name::DnsName;

const FIXTURE: &str = include_str!("../../../ui/src/lib/demo-fixture.json");
const FIXTURE_SCHEMA: &str = "secure-dns-manager.demo-fixture";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema: String,
    version: u32,
    health: Value,
    capabilities: Value,
    runtime_stats: Value,
    zones: Vec<FixtureZone>,
    records: Vec<FixtureRecord>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureZone {
    id: i64,
    name: String,
    soa_mname: String,
    soa_rname: String,
    soa_serial: i64,
    soa_refresh: i64,
    soa_retry: i64,
    soa_expire: i64,
    soa_minimum: i64,
    soa_ttl: i32,
    active: bool,
    revision: i64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureRecord {
    id: i64,
    zone: String,
    name: String,
    rtype: String,
    rclass: String,
    ttl: i32,
    rdata: String,
    active: bool,
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).expect("the demo fixture is a fixture document")
}

/// What the create-zone handler (zones.rs, create_zone) does to a zone's
/// names and SOA fields, field by field.
fn assert_zone_is_canonical(zone: &FixtureZone) {
    let label = &zone.name;
    assert_eq!(
        canonical_dns_name(&zone.name, true)
            .unwrap_or_else(|error| panic!("{label}: name {error:?}")),
        zone.name,
        "{label}: the zone name is not in the form the API stores"
    );
    for (field, value) in [
        ("soa_mname", &zone.soa_mname),
        ("soa_rname", &zone.soa_rname),
    ] {
        assert_eq!(
            &canonical_dns_name(value, false)
                .unwrap_or_else(|error| panic!("{label}: {field} {error:?}")),
            value,
            "{label}: {field} is not in the form the API stores"
        );
    }
    validate_serial(zone.soa_serial)
        .unwrap_or_else(|error| panic!("{label}: soa_serial {error:?}"));
    for (field, value) in [
        ("soa_refresh", zone.soa_refresh),
        ("soa_retry", zone.soa_retry),
        ("soa_expire", zone.soa_expire),
        ("soa_minimum", zone.soa_minimum),
    ] {
        validate_soa_timer(value).unwrap_or_else(|error| panic!("{label}: {field} {error:?}"));
    }
    validate_soa_ttl(zone.soa_ttl).unwrap_or_else(|error| panic!("{label}: soa_ttl {error:?}"));
    assert!(
        zone.id > 0 && zone.revision > 0,
        "{label}: ids and revisions start at 1"
    );
}

/// What the create-record handler (records.rs, create_record) does to one
/// record, plus the rule that the stored text is already canonical.
fn assert_record_is_canonical(record: &FixtureRecord) {
    let label = format!(
        "record {} ({} {} {})",
        record.id, record.name, record.rtype, record.rdata
    );
    assert!(record.id > 0, "{label}: ids start at 1");
    let accepted = validate_record(
        CreateRecord {
            name: record.name.clone(),
            rtype: record.rtype.clone(),
            rclass: record.rclass.clone(),
            ttl: record.ttl,
            rdata: record.rdata.clone(),
            active: record.active,
        },
        &record.zone,
    )
    .unwrap_or_else(|error| panic!("{label}: the API refuses it: {error:?}"));
    // The API stores what validate_record returns: the fixture must already be that.
    assert_eq!(
        accepted.name, record.name,
        "{label}: owner name is not canonical"
    );
    assert_eq!(
        accepted.rtype, record.rtype,
        "{label}: type is not canonical"
    );
    assert_eq!(
        accepted.rclass, record.rclass,
        "{label}: class is not canonical"
    );
    assert_eq!(accepted.ttl, record.ttl, "{label}: TTL changed");
    assert_eq!(accepted.rdata, record.rdata, "{label}: RDATA changed");
    assert_eq!(accepted.active, record.active, "{label}: state changed");

    let owner = DnsName::from_str(&record.name).expect("validated owner");
    let apex = DnsName::from_str(&record.zone).expect("validated zone");
    assert!(
        owner.labels().ends_with(apex.labels()),
        "{label}: the owner is outside zone {}",
        record.zone
    );

    // One spelling of the RDATA: single spaces, nothing around it, and every
    // domain name in it already in the lower case canonical form (RFC 4034
    // 6.2), so the bytes it encodes to are its canonical bytes.
    assert_eq!(
        record.rdata.trim(),
        record.rdata,
        "{label}: surrounding whitespace"
    );
    assert!(
        !record.rdata.contains("  ") && !record.rdata.contains(['\t', '\n', '\r']),
        "{label}: RDATA is not single-spaced"
    );
    let rtype = parse_rtype(&record.rtype).expect("validated type");
    let parsed = parse_rdata_str(rtype, &record.rdata).expect("validated RDATA");
    let mut wire = Vec::new();
    parsed
        .try_encode(&mut wire)
        .expect("validated RDATA encodes");
    let canonical = canonical_rdata_wire(&record.rtype, &record.rdata).expect("validated RDATA");
    assert_eq!(
        wire, canonical,
        "{label}: RDATA is not in canonical form (a name in it is not lower case)"
    );
}

#[test]
fn demo_fixture_records_are_valid_and_canonical_for_the_api() {
    let fixture = fixture();
    assert_eq!(fixture.schema, FIXTURE_SCHEMA);
    assert_eq!(fixture.version, 1);
    assert!(fixture.health.is_object() && fixture.capabilities.is_object());
    assert!(fixture.runtime_stats.is_object());

    let mut zone_ids = BTreeSet::new();
    let mut zone_names = BTreeSet::new();
    for zone in &fixture.zones {
        assert!(zone_ids.insert(zone.id), "zone id {} is repeated", zone.id);
        assert!(
            zone_names.insert(zone.name.clone()),
            "zone {} is repeated",
            zone.name
        );
        assert_zone_is_canonical(zone);
    }
    let mut record_ids = BTreeSet::new();
    for record in &fixture.records {
        assert!(
            record_ids.insert(record.id),
            "record id {} is repeated",
            record.id
        );
        assert!(
            zone_names.contains(&record.zone),
            "record {} names unknown zone {}",
            record.id,
            record.zone
        );
        assert_record_is_canonical(record);
    }

    // Each zone as a whole, through the same checks the import API applies to
    // a complete zone document: duplicate canonical RDATA, CNAME exclusivity,
    // an active apex NS for an active zone, and SRV targets that resolve.
    for zone in &fixture.zones {
        let records: Vec<ImportRecord> = fixture
            .records
            .iter()
            .filter(|record| record.zone == zone.name)
            .map(|record| ImportRecord {
                name: record.name.clone(),
                rtype: record.rtype.clone(),
                rtype_code: None,
                rclass: record.rclass.clone(),
                ttl: record.ttl,
                rdata: record.rdata.clone(),
                active: record.active,
            })
            .collect();
        let document = ImportDocument {
            format: IMPORT_FORMAT.into(),
            version: 1,
            exported_at: "2026-11-01T00:00:00.000000Z".into(),
            zone: ImportZone {
                name: zone.name.clone(),
                active: zone.active,
                soa: ImportSoa {
                    mname: zone.soa_mname.clone(),
                    rname: zone.soa_rname.clone(),
                    serial: zone.soa_serial,
                    refresh: zone.soa_refresh,
                    retry: zone.soa_retry,
                    expire: zone.soa_expire,
                    minimum: zone.soa_minimum,
                    ttl: zone.soa_ttl,
                },
            },
            records,
        };
        if let Err(error) = prepare_document(document) {
            panic!("{}: the API refuses the zone: {error:?}", zone.name);
        }

        // records.rs, enforce_rrset_ttl: an active RRset has one TTL (RRSIG excepted).
        let mut rrset_ttls: BTreeMap<(&str, &str, &str), i32> = BTreeMap::new();
        for record in fixture
            .records
            .iter()
            .filter(|record| record.zone == zone.name && record.active && record.rtype != "RRSIG")
        {
            let ttl = *rrset_ttls
                .entry((&record.name, &record.rtype, &record.rclass))
                .or_insert(record.ttl);
            assert_eq!(
                ttl, record.ttl,
                "{} {}: an active RRset with two TTLs",
                record.name, record.rtype
            );
        }
    }
}
