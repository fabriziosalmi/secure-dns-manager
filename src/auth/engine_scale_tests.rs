//! Query cost on a large zone (AUTH-A-1). A query must not depend on the
//! size of the zone it is answered from: it takes a reference to the served
//! snapshot and reads it through indexes, never copies or scans it.

use super::catalog::ZoneCatalog;
use super::engine::{AuthEngine, AuthResult};
use super::zone::Zone;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::{RData, SoaData};
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::cmp::Ordering;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// RFC 4034 §6.1 order, written independently of the server's own helper.
fn canonical(a: &DnsName, b: &DnsName) -> Ordering {
    let left: Vec<Vec<u8>> = a
        .wire_labels()
        .iter()
        .rev()
        .map(|label| label.to_ascii_lowercase())
        .collect();
    let right: Vec<Vec<u8>> = b
        .wire_labels()
        .iter()
        .rev()
        .map(|label| label.to_ascii_lowercase())
        .collect();
    left.cmp(&right)
}

fn nsec_rdata(next: &DnsName) -> RData {
    let mut data = Vec::new();
    next.encode(&mut data);
    // Window 0: A (1), NS (2), SOA (6), RRSIG (46), NSEC (47).
    data.extend_from_slice(&[0, 6, 0x62, 0, 0, 0, 0, 0x03]);
    RData::Raw {
        type_code: u16::from(RecordType::NSEC),
        data,
    }
}

/// A zone with `hosts` A owners, a wildcard below an empty non-terminal,
/// and an NSEC chain over every owner: 2 × hosts + 6 records.
pub(super) fn large_zone(hosts: usize) -> Zone {
    let origin = DnsName::from_str("example.com").unwrap();
    let mut zone = Zone::new(
        origin.clone(),
        SoaData {
            mname: DnsName::from_str("ns.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        },
        3600,
    );
    let a = |owner: &DnsName, address: Ipv4Addr| ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 300,
        rdata: RData::A(address),
    };
    zone.add_record(ResourceRecord {
        name: origin.clone(),
        rtype: RecordType::NS,
        rclass: RecordClass::IN,
        ttl: 3600,
        rdata: RData::NS(DnsName::from_str("ns.example.com").unwrap()),
    })
    .unwrap();
    let mut owners = vec![
        origin.clone(),
        DnsName::from_str("ns.example.com").unwrap(),
        DnsName::from_str("*.wild.example.com").unwrap(),
    ];
    zone.add_record(a(&owners[1], Ipv4Addr::new(192, 0, 2, 53)))
        .unwrap();
    zone.add_record(a(&owners[2], Ipv4Addr::new(192, 0, 2, 80)))
        .unwrap();
    for index in 0..hosts {
        let owner = DnsName::from_str(&format!("h{index}.example.com")).unwrap();
        zone.add_record(a(
            &owner,
            Ipv4Addr::new(10, (index >> 16) as u8, (index >> 8) as u8, index as u8),
        ))
        .unwrap();
        owners.push(owner);
    }
    owners.sort_by(canonical);
    for (position, owner) in owners.iter().enumerate() {
        let next = &owners[(position + 1) % owners.len()];
        zone.add_record(ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: nsec_rdata(next),
        })
        .unwrap();
    }
    zone
}

pub(super) struct Probe {
    pub label: &'static str,
    pub name: DnsName,
    pub dnssec_ok: bool,
    pub rcode: Rcode,
}

pub(super) fn probes(hosts: usize) -> Vec<Probe> {
    let middle = hosts / 2;
    vec![
        Probe {
            label: "positive",
            name: DnsName::from_str(&format!("h{middle}.example.com")).unwrap(),
            dnssec_ok: false,
            rcode: Rcode::NoError,
        },
        Probe {
            label: "nxdomain",
            name: DnsName::from_str(&format!("nx{middle}.example.com")).unwrap(),
            dnssec_ok: false,
            rcode: Rcode::NxDomain,
        },
        Probe {
            label: "wildcard",
            name: DnsName::from_str("x.wild.example.com").unwrap(),
            dnssec_ok: false,
            rcode: Rcode::NoError,
        },
        Probe {
            label: "nxdomain-do",
            name: DnsName::from_str(&format!("nx{middle}.example.com")).unwrap(),
            dnssec_ok: true,
            rcode: Rcode::NxDomain,
        },
    ]
}

pub(super) fn run_probe(engine: &AuthEngine, probe: &Probe) {
    let AuthResult::Answer(message) =
        engine.query(&probe.name, RecordType::A, RecordClass::IN, probe.dnssec_ok)
    else {
        panic!("{}: the zone must answer", probe.label);
    };
    assert_eq!(message.header.rcode, probe.rcode, "{}", probe.label);
    if probe.dnssec_ok {
        assert!(
            message
                .authority
                .iter()
                .any(|record| record.rtype == RecordType::NSEC),
            "{}: a DO=1 NXDOMAIN carries its NSEC proof",
            probe.label
        );
    }
}

fn median_latency(engine: &AuthEngine, probe: &Probe, iterations: usize) -> Duration {
    let mut samples: Vec<Duration> = (0..iterations)
        .map(|_| {
            let started = Instant::now();
            run_probe(engine, probe);
            started.elapsed()
        })
        .collect();
    samples.sort_unstable();
    samples[samples.len() / 2]
}

/// Latency report for the AUTH-A-1 measurement. Run it in release:
/// `cargo test --release --lib large_zone_query_latency_report -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release"]
fn large_zone_query_latency_report() {
    for hosts in [1_000usize, 100_000] {
        let zone = large_zone(hosts);
        let records = zone.record_count();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        for probe in probes(hosts) {
            let iterations = if hosts > 10_000 { 41 } else { 401 };
            let median = median_latency(&engine, &probe, iterations);
            println!(
                "LATENCY records={records} kind={} median_us={:.1}",
                probe.label,
                median.as_secs_f64() * 1e6
            );
        }
    }
}

/// AUTH-A-1: no query copies the served zone. Each RRset clone is counted
/// (zone.rs `RRSET_CLONES`); a deep copy of this 10,007-record zone would
/// count 10,000 or more, the shared snapshot counts 0. Covers every path
/// that used to copy or scan: positive, NXDOMAIN, wildcard, DO=1 NXDOMAIN,
/// and a DS query for a child apex, which looks up the parent zone twice.
#[test]
fn a_query_copies_no_rrset_of_the_served_zone() {
    let hosts = 5_000;
    let mut parent = large_zone(hosts);
    assert!(parent.rrsets.len() >= 10_000);
    let child_origin = DnsName::from_str("child.example.com").unwrap();
    parent
        .add_record(ResourceRecord {
            name: child_origin.clone(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::NS(DnsName::from_str("ns.example.net").unwrap()),
        })
        .unwrap();
    let child = Zone::new(
        child_origin.clone(),
        SoaData {
            mname: DnsName::from_str("ns.example.net").unwrap(),
            rname: DnsName::from_str("admin.example.net").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        },
        3600,
    );
    let catalog = ZoneCatalog::new();
    catalog.insert(parent);
    catalog.insert(child);
    let engine = AuthEngine::new(catalog);

    super::zone::RRSET_CLONES.with(|count| count.set(0));
    for probe in probes(hosts) {
        run_probe(&engine, &probe);
    }
    let AuthResult::Answer(ds) = engine.query(&child_origin, RecordType::DS, RecordClass::IN, true)
    else {
        panic!("the parent zone answers DS for its child");
    };
    assert_eq!(ds.header.rcode, Rcode::NoError);
    assert_eq!(
        super::zone::RRSET_CLONES.with(std::cell::Cell::get),
        0,
        "a query must read the shared snapshot, not copy it"
    );
}

/// AUTH-A-1: the catalog hands out the served snapshot itself. Two lookups
/// share one allocation; a reload swaps the pointer and leaves a snapshot
/// already taken unchanged.
#[test]
fn the_catalog_shares_one_immutable_snapshot_per_revision() {
    let catalog = ZoneCatalog::new();
    assert!(catalog.insert_versioned(large_zone(10), 7, 1));
    let www = DnsName::from_str("h1.example.com").unwrap();
    let apex = DnsName::from_str("example.com").unwrap();
    let first = catalog.find_zone(&www).unwrap();
    let second = catalog.find_zone(&apex).unwrap();
    assert!(std::sync::Arc::ptr_eq(&first, &second));
    let held = std::sync::Arc::strong_count(&first);
    let engine = AuthEngine::new(catalog.clone());
    for probe in probes(10) {
        run_probe(&engine, &probe);
    }
    assert_eq!(
        std::sync::Arc::strong_count(&first),
        held,
        "a finished query keeps no reference to the snapshot"
    );

    let mut next = large_zone(10);
    next.soa.serial = 2;
    assert!(catalog.insert_versioned(next, 7, 2));
    let reloaded = catalog.find_zone(&www).unwrap();
    assert!(!std::sync::Arc::ptr_eq(&first, &reloaded));
    assert_eq!(first.source_revision, Some(1));
    assert_eq!(first.soa.serial, 1, "a taken snapshot never changes");
    assert_eq!(reloaded.source_revision, Some(2));
}

/// A zone with an A record at each owner below the apex and a complete NSEC
/// (no salt) or NSEC3 (salt `abcd`, 3 iterations) chain. The NSEC3 chain
/// also covers empty non-terminals, as RFC 5155 §7.1 requires.
fn chain_zone(owners: &[&str], nsec3: bool) -> Zone {
    let origin = DnsName::from_str("example.com").unwrap();
    let mut zone = Zone::new(
        origin.clone(),
        SoaData {
            mname: DnsName::from_str("ns.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        },
        3600,
    );
    zone.add_record(ResourceRecord {
        name: origin.clone(),
        rtype: RecordType::NS,
        rclass: RecordClass::IN,
        ttl: 3600,
        rdata: RData::NS(DnsName::from_str("ns.example.com").unwrap()),
    })
    .unwrap();
    let mut names = vec![origin.clone()];
    for (index, owner) in owners.iter().enumerate() {
        let owner = DnsName::from_str(owner).unwrap();
        let rtype = if owner.labels()[0] == "sub" {
            RecordType::NS
        } else {
            RecordType::A
        };
        zone.add_record(ResourceRecord {
            name: owner.clone(),
            rtype,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: if rtype == RecordType::NS {
                RData::NS(DnsName::from_str("ns.example.net").unwrap())
            } else {
                RData::A(Ipv4Addr::new(192, 0, 2, index as u8))
            },
        })
        .unwrap();
        names.push(owner);
    }
    if !nsec3 {
        names.sort_by(canonical);
        for (position, owner) in names.iter().enumerate() {
            let next = &names[(position + 1) % names.len()];
            zone.add_record(ResourceRecord {
                name: owner.clone(),
                rtype: RecordType::NSEC,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: nsec_rdata(next),
            })
            .unwrap();
        }
        return zone;
    }
    // Every owner and every empty non-terminal above it gets an NSEC3.
    let mut all = std::collections::BTreeSet::new();
    for name in &names {
        let labels = name.labels();
        for start in 0..=(labels.len() - origin.labels().len()) {
            all.insert(DnsName::from_labels(&labels[start..]).unwrap().to_dotted());
        }
    }
    let salt = [0xab, 0xcd];
    let mut hashed: Vec<(Vec<u8>, bool)> = all
        .iter()
        .map(|name| {
            let name = DnsName::from_str(name).unwrap();
            let exists = names.contains(&name);
            (crate::dnssec::denial::nsec3_hash(&name, &salt, 3), exists)
        })
        .collect();
    hashed.sort();
    for (position, (hash, has_data)) in hashed.iter().enumerate() {
        let next = &hashed[(position + 1) % hashed.len()].0;
        let mut data = vec![1, 0, 0, 3, 2, 0xab, 0xcd, 20];
        data.extend_from_slice(next);
        if *has_data {
            data.extend_from_slice(&[0, 6, 0x40, 0, 0, 0, 0, 0x02]);
        }
        let owner = format!(
            "{}.example.com",
            crate::dnssec::denial::base32hex_encode(hash)
        );
        zone.add_record(ResourceRecord {
            name: DnsName::from_str(&owner).unwrap(),
            rtype: RecordType::NSEC3,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC3),
                data,
            },
        })
        .unwrap();
    }
    zone
}

fn sorted_proof(proof: Option<Vec<ResourceRecord>>) -> Option<Vec<(String, Vec<u8>)>> {
    proof.map(|records| {
        let mut keyed: Vec<_> = records
            .into_iter()
            .map(|record| {
                let mut rdata = Vec::new();
                record.rdata.encode(&mut rdata);
                (record.name.to_dotted(), rdata)
            })
            .collect();
        keyed.sort();
        keyed
    })
}

/// AUTH-A-1: a negative answer passes the selector only the records at or
/// before each name a proof can name (QNAME, its ancestors and the
/// wildcards below them), found through the ordered chain index. For every
/// probe the selector picks the same proof from those candidates as from
/// the whole chain, for NSEC and NSEC3, NXDOMAIN and NODATA, A and DS.
#[test]
fn denial_candidates_yield_the_same_proofs_as_the_whole_chain() {
    let owners = [
        "ns.example.com",
        "*.wild.example.com",
        "branch.leaf.example.com",
        "deep.a.b.example.com",
        "sub.example.com",
        "zz.example.com",
        "h0.example.com",
        "h1.example.com",
        "h10.example.com",
        "h2.example.com",
        "m.example.com",
        "x-y.example.com",
    ];
    let probes = [
        "example.com",
        "ns.example.com",
        "leaf.example.com",
        "branch.leaf.example.com",
        "x.leaf.example.com",
        "a.b.c.leaf.example.com",
        "x.wild.example.com",
        "wild.example.com",
        "*.example.com",
        "nx.example.com",
        "aaa.example.com",
        "zzzz.example.com",
        "h15.example.com",
        "deep.h1.example.com",
        "b.example.com",
        "q.a.b.example.com",
        "sub.example.com",
        "x.sub.example.com",
    ];
    for nsec3 in [false, true] {
        let zone = chain_zone(&owners, nsec3);
        let whole: Vec<ResourceRecord> = zone
            .rrsets
            .values()
            .filter(|rrset| matches!(rrset.rtype, RecordType::NSEC | RecordType::NSEC3))
            .flat_map(|rrset| rrset.records.iter().cloned())
            .collect();
        let mut proven = 0;
        let mut compared = 0;
        for probe in probes {
            let qname = DnsName::from_str(probe).unwrap();
            let candidates = zone.denial_candidates(&qname);
            assert!(
                candidates.len() <= 2 * (qname.labels().len() + 1),
                "{probe}: {} candidates",
                candidates.len()
            );
            for qtype in [RecordType::A, RecordType::DS] {
                for nxdomain in [true, false] {
                    let expected = sorted_proof(crate::dnssec::denial::select_denial_proofs(
                        &qname, qtype, nxdomain, &whole,
                    ));
                    let actual = sorted_proof(crate::dnssec::denial::select_denial_proofs(
                        &qname,
                        qtype,
                        nxdomain,
                        &candidates,
                    ));
                    assert_eq!(
                        actual, expected,
                        "nsec3={nsec3} {probe} {qtype} nxdomain={nxdomain}"
                    );
                    compared += 1;
                    proven += usize::from(expected.is_some());
                }
            }
        }
        assert_eq!(compared, probes.len() * 4);
        // Not vacuous: most probes have a proof under one of the four shapes.
        assert!(proven >= probes.len(), "nsec3={nsec3}: {proven} proofs");
    }
}

/// AUTH-A-1 timed bound on a 200,006-record zone (debug build).
/// Prediction, written before the first run: 400 queries (100 of each kind,
/// DO=1 NXDOMAIN with its NSEC proof included) take under 0.2 s after the
/// fix. Before it, one query took about 0.25 s in a release build, so 400
/// queries in a debug build take minutes. The bound is 4 s: wide enough for
/// a loaded machine, still two orders below the copying engine.
#[test]
fn a_200k_record_zone_answers_queries_in_bounded_time() {
    let hosts = 100_000;
    let zone = large_zone(hosts);
    assert_eq!(zone.record_count(), 200_006);
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    let engine = AuthEngine::new(catalog);
    let probes = probes(hosts);
    let started = Instant::now();
    for _ in 0..100 {
        for probe in &probes {
            run_probe(&engine, probe);
        }
    }
    let elapsed = started.elapsed();
    println!(
        "TIMED records=200006 queries=400 elapsed_ms={}",
        elapsed.as_millis()
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "400 queries on a 200k-record zone took {elapsed:?}"
    );

    // Cost must not grow with the zone. Prediction, written before the
    // first run: the fastest of 50 runs of each kind on the 200,006-record
    // zone is under 3x the same on a 2,006-record zone. A scan over the zone
    // (as in the copying engine, or a per-query walk of every RRset) is
    // ~100x. The fastest run keeps the comparison steady on a loaded
    // machine; the bound is 10x.
    let small = {
        let catalog = ZoneCatalog::new();
        catalog.insert(large_zone(1_000));
        AuthEngine::new(catalog)
    };
    let fastest = |engine: &AuthEngine, probe: &Probe| {
        (0..50)
            .map(|_| {
                let started = Instant::now();
                run_probe(engine, probe);
                started.elapsed()
            })
            .min()
            .unwrap()
    };
    for (large_probe, small_probe) in probes.iter().zip(super::engine_scale_tests::probes(1_000)) {
        let large_time = fastest(&engine, large_probe);
        let small_time = fastest(&small, &small_probe);
        let ratio = large_time.as_secs_f64() / small_time.as_secs_f64();
        println!(
            "RATIO kind={} large_us={:.1} small_us={:.1} ratio={ratio:.2}",
            large_probe.label,
            large_time.as_secs_f64() * 1e6,
            small_time.as_secs_f64() * 1e6
        );
        assert!(
            ratio < 10.0,
            "{}: the 200k-record zone costs {ratio:.1}x the 2k-record zone",
            large_probe.label
        );
    }
}
