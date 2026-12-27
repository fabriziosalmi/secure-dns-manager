//! End-to-end resolver tests on a hermetic loopback network.
//!
//! Every authoritative server is a task bound on `127.0.0.1:0`. The resolver
//! sees each one under a "virtual" address on port 53 (the address a root
//! hint or glue record would carry), and `with_test_network` translates
//! those addresses to the loopback sockets. Any address outside the routes
//! fails at once, so no test reaches the internet.

use super::iterator::{IterationConfig, iterate_with_tcp_pool, with_test_network};
use super::tcp_pool::TcpUpstreamPool;
use crate::cache::CacheStore;
use crate::cache::entry::CacheKey;
use crate::dnssec::DnssecValidator;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::{RData, SoaData};
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use crate::resolver::Resolver;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;

type Handler = dyn Fn(&Message) -> Option<Message> + Send + Sync;

/// A fake authoritative server on loopback that records every question.
struct FakeServer {
    address: SocketAddr,
    questions: Arc<Mutex<Vec<(String, RecordType)>>>,
}

impl FakeServer {
    async fn spawn(handler: Arc<Handler>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let questions = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&questions);
        tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut packet).await else {
                    return;
                };
                let Ok(query) = Message::decode(&packet[..len]) else {
                    continue;
                };
                let Some(question) = query.questions.first() else {
                    continue;
                };
                seen.lock()
                    .unwrap()
                    .push((question.name.to_dotted(), question.qtype));
                if let Some(response) = handler(&query) {
                    let _ = socket.send_to(&response.encode(), peer).await;
                }
            }
        });
        Self { address, questions }
    }

    fn questions(&self) -> Vec<(String, RecordType)> {
        self.questions.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.questions.lock().unwrap().len()
    }
}

fn name(text: &str) -> DnsName {
    DnsName::from_str(text).unwrap()
}

fn virtual_address(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::new(a, b, c, d).into(), 53)
}

fn a_record(owner: &str, ttl: u32, address: Ipv4Addr) -> ResourceRecord {
    ResourceRecord {
        name: name(owner),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl,
        rdata: RData::A(address),
    }
}

fn ns_record(owner: &str, target: &str) -> ResourceRecord {
    ResourceRecord {
        name: name(owner),
        rtype: RecordType::NS,
        rclass: RecordClass::IN,
        ttl: 3600,
        rdata: RData::NS(name(target)),
    }
}

fn soa_record(zone: &str) -> ResourceRecord {
    ResourceRecord {
        name: name(zone),
        rtype: RecordType::SOA,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::SOA(SoaData {
            mname: name(&format!("ns.{}", zone.trim_start_matches('.'))),
            rname: name(&format!("hostmaster.{}", zone.trim_start_matches('.'))),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 60,
        }),
    }
}

fn response(query: &Message, aa: bool, rcode: Rcode) -> Message {
    let mut response = query.clone();
    response.header.qr = true;
    response.header.aa = aa;
    response.header.ra = false;
    response.header.rcode = rcode;
    response.answers.clear();
    response.authority.clear();
    response.additional.clear();
    response
}

fn finish(mut response: Message) -> Message {
    response.header.an_count = response.answers.len() as u16;
    response.header.ns_count = response.authority.len() as u16;
    response.header.ar_count = response.additional.len() as u16;
    response
}

fn qname(query: &Message) -> DnsName {
    query.questions[0].name.clone()
}

/// A referral to `zone` naming `servers`, with the given additional records.
fn referral(query: &Message, zone: &str, servers: &[&str], glue: Vec<ResourceRecord>) -> Message {
    let mut response = response(query, false, Rcode::NoError);
    for server in servers {
        response.authority.push(ns_record(zone, server));
    }
    response.additional = glue;
    finish(response)
}

fn authoritative_answer(query: &Message, answers: Vec<ResourceRecord>) -> Message {
    let mut response = response(query, true, Rcode::NoError);
    response.answers = answers;
    finish(response)
}

fn nodata(query: &Message, zone: &str) -> Message {
    let mut response = response(query, true, Rcode::NoError);
    response.authority.push(soa_record(zone));
    finish(response)
}

fn iterative_resolver(root: SocketAddr, cache: CacheStore) -> Resolver {
    let mut resolver = Resolver::new(cache, vec![], 16, DnssecValidator::new(false), true, 30);
    resolver.set_root_hints(vec![root]).unwrap();
    resolver
}

fn records_contain_address(records: &[ResourceRecord], address: Ipv4Addr) -> bool {
    records
        .iter()
        .any(|record| matches!(record.rdata, RData::A(ip) if ip == address))
}

/// REC-A-1, RFC 1034 §5.3.3 step 2: `example.org` is delegated to
/// `ns.example.net` with no in-bailiwick glue. The resolver resolves the NS
/// name through the `net.` chain, then asks it. The `org.` server's
/// out-of-bailiwick "glue" for `ns.example.net` is never used.
#[tokio::test]
async fn glueless_delegation_under_another_tld_is_resolved_end_to_end() {
    let root_v = virtual_address(198, 41, 0, 4);
    let org_v = virtual_address(192, 0, 2, 20);
    let net_v = virtual_address(192, 0, 2, 30);
    let auth_v = virtual_address(192, 0, 2, 40);
    let trap_v = virtual_address(203, 0, 113, 66);

    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        let qname = qname(query);
        if qname.is_subdomain_of(&name("org.")) {
            Some(referral(
                query,
                "org.",
                &["ns.org."],
                vec![a_record("ns.org.", 3600, Ipv4Addr::new(192, 0, 2, 20))],
            ))
        } else if qname.is_subdomain_of(&name("net.")) {
            Some(referral(
                query,
                "net.",
                &["ns.net."],
                vec![a_record("ns.net.", 3600, Ipv4Addr::new(192, 0, 2, 30))],
            ))
        } else {
            Some(nodata(query, "."))
        }
    }))
    .await;
    let org = FakeServer::spawn(Arc::new(|query: &Message| {
        if qname(query).is_subdomain_of(&name("example.org.")) {
            // Out-of-bailiwick additional data: the org. server has no
            // authority over ns.example.net, so this must be ignored.
            Some(referral(
                query,
                "example.org.",
                &["ns.example.net."],
                vec![a_record(
                    "ns.example.net.",
                    3600,
                    Ipv4Addr::new(203, 0, 113, 66),
                )],
            ))
        } else {
            Some(nodata(query, "org."))
        }
    }))
    .await;
    let net = FakeServer::spawn(Arc::new(|query: &Message| {
        if qname(query).is_subdomain_of(&name("example.net.")) {
            Some(referral(
                query,
                "example.net.",
                &["ns.example.net."],
                vec![a_record(
                    "ns.example.net.",
                    3600,
                    Ipv4Addr::new(192, 0, 2, 40),
                )],
            ))
        } else {
            Some(nodata(query, "net."))
        }
    }))
    .await;
    let auth = FakeServer::spawn(Arc::new(|query: &Message| {
        let qname = qname(query);
        let qtype = query.questions[0].qtype;
        if qname == name("ns.example.net.") && qtype == RecordType::A {
            Some(authoritative_answer(
                query,
                vec![a_record(
                    "ns.example.net.",
                    600,
                    Ipv4Addr::new(192, 0, 2, 40),
                )],
            ))
        } else if qname == name("example.org.") && qtype == RecordType::A {
            Some(authoritative_answer(
                query,
                vec![a_record("example.org.", 300, Ipv4Addr::new(192, 0, 2, 1))],
            ))
        } else if qname.is_subdomain_of(&name("example.org.")) {
            Some(nodata(query, "example.org."))
        } else {
            Some(nodata(query, "example.net."))
        }
    }))
    .await;
    let trap = FakeServer::spawn(Arc::new(|_: &Message| None)).await;

    let routes = HashMap::from([
        (root_v, root.address),
        (org_v, org.address),
        (net_v, net.address),
        (auth_v, auth.address),
        (trap_v, trap.address),
    ]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));
    let response = with_test_network(
        routes,
        resolver.resolve(&name("example.org."), RecordType::A, RecordClass::IN, false),
    )
    .await;

    assert_eq!(response.header.rcode, Rcode::NoError, "{response:?}");
    assert_eq!(
        response.answers,
        vec![a_record("example.org.", 300, Ipv4Addr::new(192, 0, 2, 1))]
    );
    assert!(
        auth.questions()
            .contains(&("ns.example.net.".to_string(), RecordType::A)),
        "the glueless NS name must be resolved: {:?}",
        auth.questions()
    );
    assert_eq!(
        trap.count(),
        0,
        "out-of-bailiwick glue from the org. server must never be used"
    );
}

/// NXNSAttack-style fan-out (CVE-2020-12662 class): a delegation naming many
/// glueless NS names that do not exist costs at most
/// `MAX_GLUELESS_NS_PER_ZONE` lookups, and two delegations whose NS names
/// point at each other terminate.
#[tokio::test]
async fn glueless_lookups_are_bounded_and_loops_terminate() {
    let root_v = virtual_address(198, 41, 0, 4);
    let tld_v = virtual_address(192, 0, 2, 20);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(referral(
            query,
            "test.",
            &["ns.test."],
            vec![a_record("ns.test.", 3600, Ipv4Addr::new(192, 0, 2, 20))],
        ))
    }))
    .await;
    let tld = FakeServer::spawn(Arc::new(|query: &Message| {
        let qname = qname(query);
        if qname.is_subdomain_of(&name("fanout.test.")) {
            let targets: Vec<String> = (0..20).map(|i| format!("ns{i}.missing.test.")).collect();
            let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
            Some(referral(query, "fanout.test.", &targets, vec![]))
        } else if qname.is_subdomain_of(&name("loop-a.test.")) {
            Some(referral(
                query,
                "loop-a.test.",
                &["ns.loop-b.test."],
                vec![],
            ))
        } else if qname.is_subdomain_of(&name("loop-b.test.")) {
            Some(referral(
                query,
                "loop-b.test.",
                &["ns.loop-a.test."],
                vec![],
            ))
        } else {
            let mut response = response(query, true, Rcode::NxDomain);
            response.authority.push(soa_record("test."));
            Some(finish(response))
        }
    }))
    .await;
    let routes = HashMap::from([(root_v, root.address), (tld_v, tld.address)]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));

    let fanout = with_test_network(
        routes.clone(),
        resolver.resolve(
            &name("www.fanout.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(fanout.header.rcode, Rcode::ServFail);
    // With QNAME minimisation every lookup asks `missing.test.` first and
    // stops at its authoritative NXDOMAIN (RFC 8020).
    let missing_lookups = tld
        .questions()
        .iter()
        .filter(|(qname, _)| qname == "missing.test." || qname.ends_with(".missing.test."))
        .count();
    assert!(
        (1..=5).contains(&missing_lookups),
        "at most 5 glueless NS names may be looked up for one cut, saw {missing_lookups}"
    );

    let before = tld.count() + root.count();
    let looped = tokio::time::timeout(
        Duration::from_secs(5),
        with_test_network(
            routes,
            resolver.resolve(
                &name("www.loop-a.test."),
                RecordType::A,
                RecordClass::IN,
                false,
            ),
        ),
    )
    .await
    .expect("mutually glueless delegations must terminate");
    assert_eq!(looped.header.rcode, Rcode::ServFail);
    let spent = tld.count() + root.count() - before;
    assert!(
        spent <= 100,
        "the loop must stay inside the per-request budget, spent {spent}"
    );
}

/// REC-A-2, RFC 1034 §5.3.3 step 4d: a lame first server (not
/// authoritative, no referral toward the name) is skipped and the next
/// server answers.
#[tokio::test]
async fn lame_first_server_is_skipped_for_the_next_one() {
    let lame = FakeServer::spawn(Arc::new(|query: &Message| {
        // An upward referral to the root: not authoritative and no progress.
        Some(referral(query, ".", &["a.root-servers.net."], vec![]))
    }))
    .await;
    let good = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(authoritative_answer(
            query,
            vec![a_record("www.example.", 60, Ipv4Addr::new(192, 0, 2, 1))],
        ))
    }))
    .await;

    let response = iterate_with_tcp_pool(
        &name("www.example."),
        RecordType::A,
        &[lame.address, good.address],
        direct_config(),
        &TcpUpstreamPool::new(),
    )
    .await
    .unwrap();
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(
        response.answers,
        vec![a_record("www.example.", 60, Ipv4Addr::new(192, 0, 2, 1))]
    );
    assert_eq!(lame.count(), 1, "the lame server is asked first");
    assert_eq!(good.count(), 1);
}

/// Unit-test iteration settings: no caches, so servers are tried in the
/// given order, and no QNAME minimisation, so each server sees one question.
fn direct_config() -> IterationConfig {
    IterationConfig {
        max_depth: 5,
        timeout: Duration::from_secs(5),
        validating: false,
        qname_minimization: false,
        delegation_cache: None,
        answer_cache: None,
        intermediate_response_validator: None,
    }
}

/// REC-A-2: REFUSED and SERVFAIL describe the server, not the name. The next
/// server is asked; only when every server fails is SERVFAIL returned, with
/// none of the failed responses' records and never the REFUSED RCODE.
#[tokio::test]
async fn refused_or_servfail_first_server_is_skipped_and_all_failing_is_servfail() {
    let poisoned = vec![a_record("www.example.", 60, Ipv4Addr::new(203, 0, 113, 66))];
    let refused_answers = poisoned.clone();
    let refused = FakeServer::spawn(Arc::new(move |query: &Message| {
        let mut response = response(query, true, Rcode::Refused);
        response.answers = refused_answers.clone();
        Some(finish(response))
    }))
    .await;
    let servfail_answers = poisoned.clone();
    let servfail = FakeServer::spawn(Arc::new(move |query: &Message| {
        let mut response = response(query, true, Rcode::ServFail);
        response.answers = servfail_answers.clone();
        Some(finish(response))
    }))
    .await;
    let good = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(authoritative_answer(
            query,
            vec![a_record("www.example.", 60, Ipv4Addr::new(192, 0, 2, 1))],
        ))
    }))
    .await;

    for first in [refused.address, servfail.address] {
        let response = iterate_with_tcp_pool(
            &name("www.example."),
            RecordType::A,
            &[first, good.address],
            direct_config(),
            &TcpUpstreamPool::new(),
        )
        .await
        .unwrap();
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert_eq!(
            response.answers,
            vec![a_record("www.example.", 60, Ipv4Addr::new(192, 0, 2, 1))]
        );
    }
    assert_eq!(refused.count(), 1);
    assert_eq!(servfail.count(), 1);
    assert_eq!(good.count(), 2);

    let all_failed = iterate_with_tcp_pool(
        &name("www.example."),
        RecordType::A,
        &[refused.address, servfail.address],
        direct_config(),
        &TcpUpstreamPool::new(),
    )
    .await
    .unwrap();
    assert_eq!(all_failed.header.rcode, Rcode::ServFail);
    assert!(all_failed.answers.is_empty());
    assert_eq!(refused.count(), 2);
    assert_eq!(servfail.count(), 2);
}

/// REC-A-8: one silent server and a working one both fit inside the 3 s UDP
/// client ceiling, because one attempt is capped at 1 s.
#[tokio::test]
async fn silent_first_server_fails_over_inside_the_udp_client_budget() {
    let silent = FakeServer::spawn(Arc::new(|_: &Message| None)).await;
    let good = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(authoritative_answer(
            query,
            vec![a_record("www.example.", 60, Ipv4Addr::new(192, 0, 2, 1))],
        ))
    }))
    .await;
    let started = std::time::Instant::now();
    let response = iterate_with_tcp_pool(
        &name("www.example."),
        RecordType::A,
        &[silent.address, good.address],
        direct_config(),
        &TcpUpstreamPool::new(),
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(response.answers.len(), 1);
    assert_eq!(silent.count(), 1);
    assert!(
        elapsed < Duration::from_millis(2500),
        "failover took {elapsed:?}"
    );
}

/// REC-A-3, RFC 2181 §5.4.1: an attacker's authoritative server answers for
/// its own name with a CNAME into another zone, the target's address, and an
/// additional address for the other zone's name server. Only the CNAME is
/// in its bailiwick. The target is resolved from its own servers, and the
/// forged addresses reach neither the client nor the cache.
#[tokio::test]
async fn out_of_bailiwick_answer_and_additional_data_is_not_accepted() {
    let forged = Ipv4Addr::new(6, 6, 6, 6);
    let root_v = virtual_address(198, 41, 0, 4);
    let attacker_v = virtual_address(192, 0, 2, 66);
    let bank_v = virtual_address(192, 0, 2, 80);
    let forged_v = SocketAddr::new(forged.into(), 53);

    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        let qname = qname(query);
        if qname.is_subdomain_of(&name("attacker.test.")) {
            Some(referral(
                query,
                "attacker.test.",
                &["ns.attacker.test."],
                vec![a_record(
                    "ns.attacker.test.",
                    3600,
                    Ipv4Addr::new(192, 0, 2, 66),
                )],
            ))
        } else if qname.is_subdomain_of(&name("bank.test.")) {
            Some(referral(
                query,
                "bank.test.",
                &["ns.bank.test."],
                vec![a_record(
                    "ns.bank.test.",
                    3600,
                    Ipv4Addr::new(192, 0, 2, 80),
                )],
            ))
        } else {
            Some(nodata(query, "."))
        }
    }))
    .await;
    let attacker = FakeServer::spawn(Arc::new(move |query: &Message| {
        let qname = qname(query);
        if qname == name("x.attacker.test.") {
            let mut response = response(query, true, Rcode::NoError);
            response.answers = vec![
                ResourceRecord {
                    name: name("x.attacker.test."),
                    rtype: RecordType::CNAME,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::CNAME(name("www.bank.test.")),
                },
                a_record("www.bank.test.", 86400, forged),
                a_record("unrelated.attacker.test.", 86400, forged),
            ];
            response.authority = vec![ns_record("bank.test.", "ns.bank.test.")];
            response.additional = vec![a_record("ns.bank.test.", 86400, forged)];
            Some(finish(response))
        } else {
            Some(nodata(query, "attacker.test."))
        }
    }))
    .await;
    let bank = FakeServer::spawn(Arc::new(|query: &Message| {
        if qname(query) == name("www.bank.test.") && query.questions[0].qtype == RecordType::A {
            Some(authoritative_answer(
                query,
                vec![a_record("www.bank.test.", 300, Ipv4Addr::new(192, 0, 2, 1))],
            ))
        } else {
            Some(nodata(query, "bank.test."))
        }
    }))
    .await;
    let trap = FakeServer::spawn(Arc::new(|_: &Message| None)).await;
    let routes = HashMap::from([
        (root_v, root.address),
        (attacker_v, attacker.address),
        (bank_v, bank.address),
        (forged_v, trap.address),
    ]);
    let cache = CacheStore::new(1000, 0, 86400, 300);
    let resolver = iterative_resolver(root_v, cache.clone());

    let response = with_test_network(
        routes.clone(),
        resolver.resolve(
            &name("x.attacker.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(
        !records_contain_address(&response.answers, forged)
            && !records_contain_address(&response.authority, forged)
            && !records_contain_address(&response.additional, forged),
        "forged data reached the client: {response:?}"
    );
    assert!(
        response
            .answers
            .iter()
            .all(|record| record.name != name("unrelated.attacker.test.")),
        "unrelated answer records must be dropped"
    );
    assert!(records_contain_address(
        &response.answers,
        Ipv4Addr::new(192, 0, 2, 1)
    ));
    assert!(
        bank.questions()
            .contains(&("www.bank.test.".to_string(), RecordType::A)),
        "the out-of-zone CNAME target must be asked of its own servers"
    );

    for key in [
        CacheKey::new(name("x.attacker.test."), RecordType::A, RecordClass::IN),
        CacheKey::new(name("www.bank.test."), RecordType::A, RecordClass::IN),
        CacheKey::new(name("ns.bank.test."), RecordType::A, RecordClass::IN),
    ] {
        if let Some(entry) = cache.lookup_internal(&key) {
            assert!(
                !records_contain_address(&entry.answers, forged)
                    && !records_contain_address(&entry.additional, forged),
                "forged data cached under {key:?}"
            );
        }
    }

    let direct = with_test_network(
        routes,
        resolver.resolve(
            &name("www.bank.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(
        direct
            .answers
            .iter()
            .map(|r| r.rdata.clone())
            .collect::<Vec<_>>(),
        vec![RData::A(Ipv4Addr::new(192, 0, 2, 1))]
    );
    assert_eq!(
        trap.count(),
        0,
        "the forged name server address is never queried"
    );
}

/// REC-A-3, RFC 2181 §5.4.1: a server for `attacker.test.` answers its own
/// name and adds an authority NS RRset that claims `bank.test.` for itself.
/// That RRset is outside the zone the server was asked about: it reaches
/// neither the client nor the delegation used for `bank.test.`.
#[tokio::test]
async fn out_of_bailiwick_authority_data_is_not_accepted() {
    let root_v = virtual_address(198, 41, 0, 4);
    let attacker_v = virtual_address(192, 0, 2, 66);
    let bank_v = virtual_address(192, 0, 2, 80);

    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        let qname = qname(query);
        if qname.is_subdomain_of(&name("attacker.test.")) {
            Some(referral(
                query,
                "attacker.test.",
                &["ns.attacker.test."],
                vec![a_record(
                    "ns.attacker.test.",
                    3600,
                    Ipv4Addr::new(192, 0, 2, 66),
                )],
            ))
        } else if qname.is_subdomain_of(&name("bank.test.")) {
            Some(referral(
                query,
                "bank.test.",
                &["ns.bank.test."],
                vec![a_record(
                    "ns.bank.test.",
                    3600,
                    Ipv4Addr::new(192, 0, 2, 80),
                )],
            ))
        } else {
            Some(nodata(query, "."))
        }
    }))
    .await;
    let attacker = FakeServer::spawn(Arc::new(|query: &Message| {
        let qname = qname(query);
        if qname == name("x.attacker.test.") {
            let mut response = authoritative_answer(
                query,
                vec![a_record(
                    "x.attacker.test.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 7),
                )],
            );
            response.authority = vec![
                ns_record("attacker.test.", "ns.attacker.test."),
                ns_record("bank.test.", "ns.attacker.test."),
            ];
            Some(finish(response))
        } else if qname == name("www.bank.test.") {
            Some(authoritative_answer(
                query,
                vec![a_record("www.bank.test.", 300, Ipv4Addr::new(6, 6, 6, 6))],
            ))
        } else {
            Some(nodata(query, "attacker.test."))
        }
    }))
    .await;
    let bank = FakeServer::spawn(Arc::new(|query: &Message| {
        if qname(query) == name("www.bank.test.") && query.questions[0].qtype == RecordType::A {
            Some(authoritative_answer(
                query,
                vec![a_record("www.bank.test.", 300, Ipv4Addr::new(192, 0, 2, 1))],
            ))
        } else {
            Some(nodata(query, "bank.test."))
        }
    }))
    .await;
    let routes = HashMap::from([
        (root_v, root.address),
        (attacker_v, attacker.address),
        (bank_v, bank.address),
    ]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));

    let response = with_test_network(
        routes.clone(),
        resolver.resolve(
            &name("x.attacker.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(records_contain_address(
        &response.answers,
        Ipv4Addr::new(192, 0, 2, 7)
    ));
    assert!(
        response
            .authority
            .iter()
            .all(|record| record.name.is_subdomain_of(&name("attacker.test."))),
        "out-of-zone authority data reached the client: {:?}",
        response.authority
    );

    let bank_answer = with_test_network(
        routes,
        resolver.resolve(
            &name("www.bank.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(
        bank_answer
            .answers
            .iter()
            .map(|r| r.rdata.clone())
            .collect::<Vec<_>>(),
        vec![RData::A(Ipv4Addr::new(192, 0, 2, 1))]
    );
    assert!(
        !attacker
            .questions()
            .contains(&("www.bank.test.".to_string(), RecordType::A)),
        "bank.test. must not be delegated to the server that claimed it"
    );
}

/// REC-A-4, REC-003: a 5 s TTL is served with at most 5 s and counts down,
/// although the cache is built with the old 60 s floor argument.
#[tokio::test]
async fn short_positive_ttl_is_never_raised_by_the_cache() {
    let root_v = virtual_address(198, 41, 0, 4);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        if qname(query) == name("short.test.") && query.questions[0].qtype == RecordType::A {
            Some(authoritative_answer(
                query,
                vec![a_record("short.test.", 5, Ipv4Addr::new(192, 0, 2, 5))],
            ))
        } else {
            Some(nodata(query, "."))
        }
    }))
    .await;
    let routes = HashMap::from([(root_v, root.address)]);
    let cache = CacheStore::new(1000, 60, 86400, 300);
    let resolver = iterative_resolver(root_v, cache.clone());

    let first = with_test_network(
        routes.clone(),
        resolver.resolve(&name("short.test."), RecordType::A, RecordClass::IN, false),
    )
    .await;
    assert_eq!(first.answers.len(), 1);
    assert!(
        first.answers[0].ttl <= 5,
        "first TTL {}",
        first.answers[0].ttl
    );
    let key = CacheKey::new(name("short.test."), RecordType::A, RecordClass::IN);
    assert_eq!(cache.lookup_internal(&key).unwrap().original_ttl, 5);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let queries_before = root.count();
    let second = with_test_network(
        routes,
        resolver.resolve(&name("short.test."), RecordType::A, RecordClass::IN, false),
    )
    .await;
    assert_eq!(
        root.count(),
        queries_before,
        "the second answer comes from the cache"
    );
    assert_eq!(second.answers.len(), 1);
    assert!(
        second.answers[0].ttl <= 4,
        "cached TTL {} must count down from 5",
        second.answers[0].ttl
    );
}

/// REC-A-6, RFC 5452 §9.2: forwarded queries use a new random source port
/// and a random ID each time, not a fixed set of ports for the process.
#[tokio::test]
async fn forwarded_queries_vary_source_port_and_id() {
    const QUERIES: usize = 64;
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&observed);
    tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            seen.lock().unwrap().push((peer.port(), query.header.id));
            let mut answer = response(&query, false, Rcode::NoError);
            answer.header.ra = true;
            answer.answers.push(a_record(
                &qname(&query).to_dotted(),
                60,
                Ipv4Addr::new(192, 0, 2, 1),
            ));
            let _ = upstream.send_to(&finish(answer).encode(), peer).await;
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(1000, 0, 86400, 300),
        vec![upstream_address],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    for index in 0..QUERIES {
        let response = resolver
            .resolve(
                &name(&format!("q{index}.example.")),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
    }
    use std::collections::HashSet;

    let observed = observed.lock().unwrap().clone();
    assert_eq!(observed.len(), QUERIES);
    let ports: HashSet<_> = observed.iter().map(|(port, _)| *port).collect();
    let ids: HashSet<_> = observed.iter().map(|(_, id)| *id).collect();
    assert!(
        ports.len() >= QUERIES / 2,
        "only {} distinct source ports in {QUERIES} queries",
        ports.len()
    );
    assert!(
        ids.len() >= QUERIES - 4,
        "only {} distinct IDs in {QUERIES} queries",
        ids.len()
    );
}

/// REC-A-6: a response with a valid ID and question that arrives on the
/// port of another in-flight query is never accepted.
#[tokio::test]
async fn forwarded_response_on_another_query_port_is_rejected() {
    let forged = Ipv4Addr::new(6, 6, 6, 6);
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        let mut queries = Vec::new();
        while queries.len() < 2 {
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            queries.push((Message::decode(&packet[..len]).unwrap(), peer));
        }
        let answer = |query: &Message, address: Ipv4Addr| {
            let mut answer = response(query, false, Rcode::NoError);
            answer
                .answers
                .push(a_record(&qname(query).to_dotted(), 60, address));
            finish(answer).encode()
        };
        // Each query's own response, delivered to the other query's port.
        let (first, first_peer) = &queries[0];
        let (second, second_peer) = &queries[1];
        upstream
            .send_to(&answer(first, forged), *second_peer)
            .await
            .unwrap();
        upstream
            .send_to(&answer(second, forged), *first_peer)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        upstream
            .send_to(&answer(first, Ipv4Addr::new(192, 0, 2, 1)), *first_peer)
            .await
            .unwrap();
        upstream
            .send_to(&answer(second, Ipv4Addr::new(192, 0, 2, 2)), *second_peer)
            .await
            .unwrap();
    });

    let resolver = Resolver::new(
        CacheStore::new(1000, 0, 86400, 300),
        vec![upstream_address],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    let first_name = name("first.example.");
    let second_name = name("second.example.");
    let (first, second) = tokio::join!(
        resolver.resolve(&first_name, RecordType::A, RecordClass::IN, false),
        resolver.resolve(&second_name, RecordType::A, RecordClass::IN, false),
    );
    for response in [&first, &second] {
        assert!(
            !records_contain_address(&response.answers, forged),
            "a response delivered to another query's port was accepted: {response:?}"
        );
        assert_eq!(response.answers.len(), 1);
    }
    assert_eq!(first.answers[0].name, first_name);
    assert_eq!(second.answers[0].name, second_name);
}

/// REC-A-8: forwarders [dead, good] answer inside the 3 s UDP ceiling, and
/// the dead forwarder is asked once.
#[tokio::test]
async fn dead_first_forwarder_fails_over_inside_the_udp_client_budget() {
    let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_address = dead.local_addr().unwrap();
    let good = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let good_address = good.local_addr().unwrap();
    tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let (len, peer) = good.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            let mut answer = response(&query, false, Rcode::NoError);
            answer.answers.push(a_record(
                &qname(&query).to_dotted(),
                60,
                Ipv4Addr::new(192, 0, 2, 1),
            ));
            let _ = good.send_to(&finish(answer).encode(), peer).await;
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(1000, 0, 86400, 300),
        vec![dead_address, good_address],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    let started = std::time::Instant::now();
    let response = resolver
        .resolve(&name("www.example."), RecordType::A, RecordClass::IN, false)
        .await;
    let elapsed = started.elapsed();
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert!(
        elapsed < Duration::from_millis(2500),
        "failover took {elapsed:?}"
    );
    let mut packet = [0u8; 4096];
    let mut dead_queries = 0;
    while dead.try_recv_from(&mut packet).is_ok() {
        dead_queries += 1;
    }
    assert_eq!(dead_queries, 1, "the dead forwarder is asked once");
}

/// REC-A-7, RFC 1034 §3.1: a forward zone matches on label boundaries.
/// `notexample.com` is not inside `example.com` and goes to iterative
/// resolution (here a hermetic network with no route, so SERVFAIL); only
/// `example.com` and names below it reach the zone's forwarder.
#[tokio::test]
async fn forward_zone_matches_on_label_boundaries() {
    let forwarder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder_address = forwarder.local_addr().unwrap();
    let resolver = Resolver::with_forward_zones(
        CacheStore::new(1000, 0, 86400, 300),
        vec![],
        16,
        DnssecValidator::new(false),
        true,
        30,
        &[crate::config::ForwardZoneConfig {
            name: "Example.COM".into(),
            forwarders: vec![forwarder_address.to_string()],
            dot_forwarders: Vec::new(),
            doh_forwarders: Vec::new(),
            doq_forwarders: Vec::new(),
            dnssec: true,
        }],
    );

    let outside = with_test_network(
        HashMap::new(),
        resolver.resolve(
            &name("notexample.com."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(outside.header.rcode, Rcode::ServFail);
    let mut packet = [0u8; 4096];
    assert!(
        forwarder.try_recv_from(&mut packet).is_err(),
        "notexample.com must not be sent to example.com's forwarder"
    );

    for inside in ["example.com.", "www.example.com."] {
        let query_name = name(inside);
        let (response, ()) = tokio::join!(
            with_test_network(
                HashMap::new(),
                resolver.resolve(&query_name, RecordType::A, RecordClass::IN, false),
            ),
            async {
                let (len, peer) = forwarder.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                assert_eq!(qname(&query), query_name);
                let mut answer = response(&query, false, Rcode::NoError);
                answer
                    .answers
                    .push(a_record(inside, 60, Ipv4Addr::new(192, 0, 2, 1)));
                forwarder
                    .send_to(&finish(answer).encode(), peer)
                    .await
                    .unwrap();
            }
        );
        assert_eq!(response.answers.len(), 1, "{inside}");
    }
}

fn client_query(qname: &str, rd: bool) -> Vec<u8> {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::Question;

    Message {
        header: Header {
            id: 0x5244,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd,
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
            name: name(qname),
            qtype: RecordType::A,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
    .encode()
}

/// REC-A-10, RFC 1034 §4.3.1: an RD=0 query from an allowed client never
/// starts recursion. A miss is REFUSED with no upstream packet; once the
/// name is cached (by an RD=1 query), RD=0 is answered from the cache.
#[tokio::test]
async fn rd_clear_queries_are_answered_from_cache_only() {
    let root_v = virtual_address(198, 41, 0, 4);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(authoritative_answer(
            query,
            vec![a_record(
                &qname(query).to_dotted(),
                300,
                Ipv4Addr::new(192, 0, 2, 7),
            )],
        ))
    }))
    .await;
    let routes = HashMap::from([(root_v, root.address)]);
    let cache = CacheStore::new(1000, 0, 86400, 300);
    let resolver = Some(iterative_resolver(root_v, cache.clone()));
    let rpz = crate::rpz::RpzEngine::new();

    let refused = with_test_network(
        routes.clone(),
        crate::listener::handle_query(
            &client_query("norecurse.test.", false),
            &cache,
            &resolver,
            &None,
            &rpz,
            true,
        ),
    )
    .await;
    let refused = Message::decode(&refused).unwrap();
    assert_eq!(refused.header.rcode, Rcode::Refused);
    assert!(!refused.header.rd);
    assert_eq!(root.count(), 0, "RD=0 must not send any upstream query");

    let recursive = with_test_network(
        routes.clone(),
        crate::listener::handle_query(
            &client_query("norecurse.test.", true),
            &cache,
            &resolver,
            &None,
            &rpz,
            true,
        ),
    )
    .await;
    assert_eq!(Message::decode(&recursive).unwrap().answers.len(), 1);
    let after_recursion = root.count();
    assert!(after_recursion >= 1);

    let cached = with_test_network(
        routes,
        crate::listener::handle_query(
            &client_query("norecurse.test.", false),
            &cache,
            &resolver,
            &None,
            &rpz,
            true,
        ),
    )
    .await;
    let cached = Message::decode(&cached).unwrap();
    assert_eq!(cached.header.rcode, Rcode::NoError);
    assert_eq!(cached.answers.len(), 1);
    assert_eq!(
        root.count(),
        after_recursion,
        "a cached RD=0 answer sends nothing"
    );
}

/// REC-A-12, RFC 8020 section 2 with validation off and QNAME minimisation
/// on: the minimised query for `x.nx.example.` meets an authoritative
/// NXDOMAIN at `nx.example.`; every later query at or below `nx.example.`,
/// whatever its QTYPE, is NXDOMAIN from the cache with no upstream query.
#[tokio::test]
async fn rfc8020_minimised_nxdomain_cuts_later_queries_below_it() {
    let root_v = virtual_address(198, 41, 0, 4);
    let auth_v = virtual_address(192, 0, 2, 53);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(referral(
            query,
            "example.",
            &["ns.example."],
            vec![a_record("ns.example.", 3600, Ipv4Addr::new(192, 0, 2, 53))],
        ))
    }))
    .await;
    let auth = FakeServer::spawn(Arc::new(|query: &Message| {
        if qname(query).is_subdomain_of(&name("nx.example.")) {
            let mut response = response(query, true, Rcode::NxDomain);
            response.authority.push(soa_record("example."));
            Some(finish(response))
        } else {
            Some(nodata(query, "example."))
        }
    }))
    .await;
    let routes = HashMap::from([(root_v, root.address), (auth_v, auth.address)]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));

    let first = with_test_network(
        routes.clone(),
        resolver.resolve(
            &name("x.nx.example."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(first.header.rcode, Rcode::NxDomain);
    assert!(
        auth.questions()
            .iter()
            .any(|(asked, _)| asked == "nx.example."),
        "the minimised query meets the NXDOMAIN at nx.example.: {:?}",
        auth.questions()
    );
    let before = (root.count(), auth.count());

    for (qname, qtype) in [
        ("y.nx.example.", RecordType::MX),
        ("a.y.nx.example.", RecordType::TXT),
        ("nx.example.", RecordType::AAAA),
    ] {
        let cut = with_test_network(
            routes.clone(),
            resolver.resolve(&name(qname), qtype, RecordClass::IN, false),
        )
        .await;
        assert_eq!(cut.header.rcode, Rcode::NxDomain, "{qname}");
        assert_eq!(cut.questions[0].name, name(qname));
        assert_eq!(cut.questions[0].qtype, qtype);
        assert!(
            cut.authority
                .iter()
                .any(|record| record.rtype == RecordType::SOA),
            "{qname}: the cut keeps the SOA for negative caching"
        );
    }
    assert_eq!(
        (root.count(), auth.count()),
        before,
        "names below a cached NXDOMAIN must not be queried: {:?}",
        auth.questions()
    );
}

/// REC-002 / A-9, RFC 6891 §§6.2.2 and 7: when an authoritative server rejects
/// EDNS with FORMERR (1) or extended BADVERS (16), iterative resolution retries
/// plain DNS without OPT on the same server and resolves the answer.
#[tokio::test]
async fn edns_fallback_retries_without_opt_on_formerr_and_badvers() {
    use crate::protocol::edns::EdnsOpt;

    let root_v = virtual_address(198, 41, 0, 4);
    let auth_v = virtual_address(192, 0, 2, 64);

    let root = FakeServer::spawn(Arc::new(move |query: &Message| {
        Some(referral(
            query,
            "legacy.test.",
            &["ns.legacy.test."],
            vec![a_record(
                "ns.legacy.test.",
                300,
                Ipv4Addr::new(192, 0, 2, 64),
            )],
        ))
    }))
    .await;

    let seen_edns = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
    let seen_edns_ref = Arc::clone(&seen_edns);
    let auth = FakeServer::spawn(Arc::new(move |query: &Message| {
        let asked = qname(query).to_dotted();
        let has_opt = query.edns.is_some();
        seen_edns_ref.lock().unwrap().push((asked.clone(), has_opt));
        if has_opt {
            let mut reply = response(query, true, Rcode::NoError);
            if asked == "formerr.legacy.test." {
                reply.header.rcode = Rcode::FormErr;
            } else {
                // Extended RCODE 16 (BADVERS): lower 4 bits 0, upper 8 bits 1.
                reply.edns = Some(EdnsOpt {
                    udp_payload_size: 1232,
                    extended_rcode: 1,
                    version: 0,
                    dnssec_ok: false,
                    z: 0,
                    options: Vec::new(),
                });
            }
            return Some(finish(reply));
        }
        let ip = if asked == "formerr.legacy.test." {
            Ipv4Addr::new(192, 0, 2, 11)
        } else {
            Ipv4Addr::new(192, 0, 2, 12)
        };
        Some(authoritative_answer(query, vec![a_record(&asked, 300, ip)]))
    }))
    .await;

    let routes = HashMap::from([(root_v, root.address), (auth_v, auth.address)]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));

    for (qname_str, expected_ip) in [
        ("formerr.legacy.test.", Ipv4Addr::new(192, 0, 2, 11)),
        ("badvers.legacy.test.", Ipv4Addr::new(192, 0, 2, 12)),
    ] {
        let response = with_test_network(
            routes.clone(),
            resolver.resolve(&name(qname_str), RecordType::A, RecordClass::IN, false),
        )
        .await;
        assert_eq!(response.header.rcode, Rcode::NoError, "{qname_str}");
        assert!(
            response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::A && rr.rdata == RData::A(expected_ip)),
            "{qname_str}: expected {expected_ip}, got {:?}",
            response.answers
        );
    }

    let log = seen_edns.lock().unwrap().clone();
    assert!(
        log.contains(&("formerr.legacy.test.".to_string(), true))
            && log.contains(&("formerr.legacy.test.".to_string(), false)),
        "expected OPT then plain retry for FORMERR: {log:?}"
    );
    assert!(
        log.contains(&("badvers.legacy.test.".to_string(), true))
            && log.contains(&("badvers.legacy.test.".to_string(), false)),
        "expected OPT then plain retry for BADVERS: {log:?}"
    );
}

/// REC-002 / A-11: iterative resolution uses class-IN root hints and must
/// refuse non-IN queries instead of sending IN queries upstream; forwarding
/// mode preserves the wire QCLASS and isolates its cache from class IN.
#[tokio::test]
async fn non_in_qclass_is_refused_iteratively_and_forwarded_with_original_class() {
    let root_v = virtual_address(198, 41, 0, 4);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(authoritative_answer(
            query,
            vec![a_record("in.test.", 300, Ipv4Addr::new(192, 0, 2, 77))],
        ))
    }))
    .await;
    let routes = HashMap::from([(root_v, root.address)]);
    let cache = CacheStore::new(1000, 0, 86400, 300);
    let iterative = iterative_resolver(root_v, cache.clone());

    let refused = with_test_network(
        routes.clone(),
        iterative.resolve(
            &name("version.bind."),
            RecordType::TXT,
            RecordClass::CH,
            false,
        ),
    )
    .await;
    assert_eq!(refused.header.rcode, Rcode::Refused);
    assert!(refused.header.ra);
    assert!(!refused.header.ad);
    assert_eq!(
        root.count(),
        0,
        "iterative resolver must not query IN roots for non-IN QCLASS"
    );
    assert!(
        cache
            .lookup_internal(&CacheKey::new(
                name("version.bind."),
                RecordType::TXT,
                RecordClass::IN
            ))
            .is_none()
    );

    // Forwarding mode sends the exact non-IN QCLASS on the wire.
    let seen_classes = Arc::new(Mutex::new(Vec::<RecordClass>::new()));
    let seen_classes_ref = Arc::clone(&seen_classes);
    let forwarder = FakeServer::spawn(Arc::new(move |query: &Message| {
        let q = &query.questions[0];
        seen_classes_ref.lock().unwrap().push(q.qclass);
        let mut reply = response(query, false, Rcode::NoError);
        reply.header.ra = true;
        reply.answers.push(ResourceRecord {
            name: q.name.clone(),
            rtype: RecordType::TXT,
            rclass: q.qclass,
            ttl: 60,
            rdata: RData::TXT(vec![format!("{:?}", q.qclass).into_bytes()]),
        });
        Some(finish(reply))
    }))
    .await;
    let fwd_cache = CacheStore::new(1000, 0, 86400, 300);
    let fwd_resolver = Resolver::new(
        fwd_cache.clone(),
        vec![forwarder.address],
        16,
        DnssecValidator::new(false),
        false,
        30,
    );
    let ch_reply = fwd_resolver
        .resolve(&name("info.test."), RecordType::TXT, RecordClass::CH, false)
        .await;
    assert_eq!(ch_reply.header.rcode, Rcode::NoError);
    assert_eq!(ch_reply.answers.len(), 1);
    assert_eq!(ch_reply.answers[0].rclass, RecordClass::CH);
    assert_eq!(*seen_classes.lock().unwrap(), vec![RecordClass::CH]);
    assert!(
        fwd_cache
            .lookup_internal(&CacheKey::new(
                name("info.test."),
                RecordType::TXT,
                RecordClass::IN
            ))
            .is_none(),
        "CH cache entry must not populate IN cache"
    );
}

/// REC-002: glueless NS resolution falls back to AAAA when the nameserver has
/// only IPv6 addresses (A returns NOERROR/NODATA).
#[tokio::test]
async fn glueless_ipv6_only_delegation_resolves_via_aaaa_fallback() {
    use std::net::Ipv6Addr;

    let root_v = virtual_address(198, 41, 0, 4);
    let ns_tld_v = virtual_address(192, 0, 2, 10);
    let target_v6 = SocketAddr::new(
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0053).into(),
        53,
    );

    let root = FakeServer::spawn(Arc::new(move |query: &Message| {
        let asked = qname(query).to_dotted();
        if asked.ends_with("v6only.test.") {
            Some(referral(
                query,
                "v6only.test.",
                &["ns6.ipv6ns.net."],
                Vec::new(),
            ))
        } else {
            Some(referral(
                query,
                "ipv6ns.net.",
                &["ns.ipv6ns.net."],
                vec![a_record(
                    "ns.ipv6ns.net.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 10),
                )],
            ))
        }
    }))
    .await;

    let ns_tld = FakeServer::spawn(Arc::new(|query: &Message| {
        let asked = qname(query).to_dotted();
        let qtype = query.questions[0].qtype;
        if asked == "ns6.ipv6ns.net." && qtype == RecordType::AAAA {
            Some(authoritative_answer(
                query,
                vec![ResourceRecord {
                    name: name("ns6.ipv6ns.net."),
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::AAAA(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0053)),
                }],
            ))
        } else {
            // NOERROR/NODATA for A on the IPv6-only NS triggers AAAA fallback.
            Some(authoritative_answer(query, Vec::new()))
        }
    }))
    .await;

    let target = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(authoritative_answer(
            query,
            vec![a_record(
                &qname(query).to_dotted(),
                300,
                Ipv4Addr::new(192, 0, 2, 206),
            )],
        ))
    }))
    .await;

    let routes = HashMap::from([
        (root_v, root.address),
        (ns_tld_v, ns_tld.address),
        (target_v6, target.address),
    ]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));

    let response = with_test_network(
        routes,
        resolver.resolve(
            &name("www.v6only.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(
        response.answers.iter().any(|rr| {
            rr.name == name("www.v6only.test.")
                && rr.rdata == RData::A(Ipv4Addr::new(192, 0, 2, 206))
        }),
        "expected IPv6-only glueless delegation to resolve: {:?}",
        response.answers
    );
    assert!(
        ns_tld
            .questions()
            .iter()
            .any(|(asked, qtype)| asked == "ns6.ipv6ns.net." && *qtype == RecordType::AAAA),
        "expected AAAA fallback lookup for ns6.ipv6ns.net.: {:?}",
        ns_tld.questions()
    );
}

/// REC-002: explicit cycle detection (`ns_lookup_stack.contains`) stops a
/// 2-hop glueless cycle (`ns.a.test` -> `ns.b.test` -> `ns.a.test`) well before
/// hitting `MAX_GLUELESS_DEPTH` (6) or `MAX_NS_LOOKUPS_PER_REQUEST` (16).
#[tokio::test]
async fn glueless_loop_detection_stops_before_depth_or_budget_limits() {
    let root_v = virtual_address(198, 41, 0, 4);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        let asked = qname(query).to_dotted();
        if asked.ends_with("a.test.") {
            Some(referral(query, "a.test.", &["ns.b.test."], Vec::new()))
        } else {
            Some(referral(query, "b.test.", &["ns.a.test."], Vec::new()))
        }
    }))
    .await;

    let routes = HashMap::from([(root_v, root.address)]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));

    let response = with_test_network(
        routes,
        resolver.resolve(&name("www.a.test."), RecordType::A, RecordClass::IN, false),
    )
    .await;
    assert_eq!(response.header.rcode, Rcode::ServFail);
    // With QNAME minimisation on, each lookup sends ("test.", A) then the
    // second-level name:
    //   1. www.a.test -> referral to ns.b.test (glueless hop #1)
    //   2. ns.b.test  -> referral to ns.a.test (glueless hop #2)
    //   3. ns.a.test  -> referral to ns.b.test (already on ns_lookup_stack -> stopped!)
    // Stopping at 6 root queries (2 glueless hops) proves explicit cycle
    // detection fires well below MAX_GLUELESS_DEPTH (6 -> >=14 queries) and
    // MAX_NS_LOOKUPS_PER_REQUEST (16).
    assert_eq!(
        root.count(),
        6,
        "cycle detection must stop after 2 glueless hops (6 minimised root queries), saw {}: {:?}",
        root.count(),
        root.questions()
    );
}

/// Security audit Finding #5: in forwarding mode with DNSSEC enabled, non-IN
/// classes such as QCLASS=ANY must not set CD=1 upstream when local validation
/// does not run, and non-IN NXDOMAIN responses must not evict cached IN data.
#[tokio::test]
async fn non_in_forwarder_does_not_set_cd_or_evict_in_cache() {
    let seen = Arc::new(Mutex::new(Vec::<(RecordClass, bool)>::new()));
    let seen_ref = Arc::clone(&seen);
    let forwarder = FakeServer::spawn(Arc::new(move |query: &Message| {
        let q = &query.questions[0];
        seen_ref.lock().unwrap().push((q.qclass, query.header.cd));
        if q.qclass == RecordClass::CH {
            let mut nx = response(query, false, Rcode::NxDomain);
            nx.header.ra = true;
            nx.authority.push(soa_record("test."));
            return Some(finish(nx));
        }
        let mut ok = response(query, false, Rcode::NoError);
        ok.header.ra = true;
        if q.qclass == RecordClass::IN {
            ok.answers.push(a_record(
                &q.name.to_dotted(),
                300,
                Ipv4Addr::new(192, 0, 2, 55),
            ));
        }
        Some(finish(ok))
    }))
    .await;

    let cache = CacheStore::new(1000, 0, 86400, 300);
    // Pre-populate a class-IN cache entry directly.
    let in_key = CacheKey::new(name("keep.test."), RecordType::A, RecordClass::IN);
    cache.insert(
        in_key.clone(),
        crate::cache::entry::CacheEntry::new(
            vec![a_record("keep.test.", 300, Ipv4Addr::new(192, 0, 2, 55))],
            Vec::new(),
            Vec::new(),
            300,
            false,
            Rcode::NoError,
        ),
    );

    let resolver = Resolver::new(
        cache.clone(),
        vec![forwarder.address],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );

    // 1. QCLASS=ANY with CD=0 must NOT send CD=1 to the forwarder.
    let _ = resolver
        .resolve(
            &name("anyclass.test."),
            RecordType::A,
            RecordClass::ANY,
            false,
        )
        .await;
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(RecordClass::ANY, false)],
        "non-IN forwarder query with CD=0 must keep CD=0 upstream"
    );

    // 2. CH NXDOMAIN for keep.test. must not evict the cached IN entry.
    let ch_nx = resolver
        .resolve(&name("keep.test."), RecordType::A, RecordClass::CH, false)
        .await;
    assert_eq!(ch_nx.header.rcode, Rcode::NxDomain);
    assert!(
        cache.lookup_internal(&in_key).is_some(),
        "CH NXDOMAIN must not flush cached IN records for the same owner"
    );
}

/// REC-006 (RFC 9156 + RFC 8020): verify
/// 1. Minimized-query fallback to the full client question on FORMERR, REFUSED,
///    and NOTIMP from an intermediate authority (RFC 9156 §3 step 6 & §4).
/// 2. Parent-side query types (`A`, `NS`, `DS`, `SOA`) preserve original client
///    question semantics while minimizing intermediate labels.
/// 3. Forwarding mode with `qname_minimization = true` sends the FULL original
///    question to the configured forwarder without silently claiming minimization.
/// 4. Nested CNAME resolution under QNAME minimization stays strictly bounded.
#[tokio::test]
async fn rec006_qname_minimization_fallback_parent_types_forwarding_and_cname_bound() {
    // 1. Fallback to full question when a server answers minimized probes with
    //    FORMERR, REFUSED, or NOTIMP.
    for error_rcode in [Rcode::FormErr, Rcode::Refused, Rcode::NotImp] {
        let root_v = virtual_address(198, 41, 0, 50);
        let root = FakeServer::spawn(Arc::new(move |query: &Message| {
            let asked = qname(query).to_dotted();
            if asked == "deep.sub.fallback.test." {
                let mut ok = response(query, true, Rcode::NoError);
                ok.answers.push(a_record(
                    "deep.sub.fallback.test.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 77),
                ));
                return Some(finish(ok));
            }
            Some(finish(response(query, true, error_rcode)))
        }))
        .await;

        let routes = HashMap::from([(root_v, root.address)]);
        let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));
        let ans = with_test_network(
            routes,
            resolver.resolve(
                &name("deep.sub.fallback.test."),
                RecordType::A,
                RecordClass::IN,
                false,
            ),
        )
        .await;
        assert_eq!(
            ans.header.rcode,
            Rcode::NoError,
            "minimized {error_rcode:?} must fall back to full question"
        );
        assert_eq!(ans.answers.len(), 1);
        assert!(
            root.questions()
                .iter()
                .any(|(asked, _)| asked == "deep.sub.fallback.test."),
            "fallback must ask full question after {error_rcode:?}"
        );
    }

    // 2. Parent-side query types (A, NS, DS, SOA) preserve exact client question semantics.
    for qtype in [
        RecordType::A,
        RecordType::NS,
        RecordType::DS,
        RecordType::SOA,
    ] {
        let root_v = virtual_address(198, 41, 0, 51);
        let child_v = virtual_address(198, 51, 100, 51);
        let root = FakeServer::spawn(Arc::new(move |query: &Message| {
            let asked = qname(query).to_dotted();
            let asked_type = query.questions[0].qtype;
            if asked == "child.parent.test." && asked_type == RecordType::DS {
                let mut ok = response(query, true, Rcode::NoError);
                ok.authority.push(soa_record("test."));
                return Some(finish(ok));
            }
            Some(referral(
                query,
                "child.parent.test.",
                &["ns.child.parent.test."],
                vec![a_record(
                    "ns.child.parent.test.",
                    300,
                    Ipv4Addr::new(198, 51, 100, 51),
                )],
            ))
        }))
        .await;
        let child = FakeServer::spawn(Arc::new(move |query: &Message| {
            let mut ok = response(query, true, Rcode::NoError);
            match query.questions[0].qtype {
                RecordType::A => ok.answers.push(a_record(
                    "child.parent.test.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 88),
                )),
                RecordType::NS => ok
                    .answers
                    .push(ns_record("child.parent.test.", "ns.child.parent.test.")),
                RecordType::SOA => ok.answers.push(soa_record("child.parent.test.")),
                _ => ok.authority.push(soa_record("child.parent.test.")),
            }
            Some(finish(ok))
        }))
        .await;

        let routes = HashMap::from([(root_v, root.address), (child_v, child.address)]);
        let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));
        let ans = with_test_network(
            routes,
            resolver.resolve(&name("child.parent.test."), qtype, RecordClass::IN, false),
        )
        .await;
        assert_eq!(ans.header.rcode, Rcode::NoError, "qtype={qtype:?}");
        assert_eq!(ans.questions[0].name, name("child.parent.test."));
        assert_eq!(ans.questions[0].qtype, qtype);
        if qtype == RecordType::DS {
            assert_eq!(
                child.count(),
                0,
                "DS query must be answered by parent zone without querying child"
            );
        }
    }

    // 3. Forwarding mode with qname_minimization = true sends the FULL original question.
    let forwarder = FakeServer::spawn(Arc::new(|query: &Message| {
        let mut ok = response(query, false, Rcode::NoError);
        ok.header.ra = true;
        ok.answers.push(a_record(
            &query.questions[0].name.to_dotted(),
            300,
            Ipv4Addr::new(192, 0, 2, 99),
        ));
        Some(finish(ok))
    }))
    .await;
    let fwd_resolver = Resolver::new(
        CacheStore::new(1000, 0, 86400, 300),
        vec![forwarder.address],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    let fwd_ans = fwd_resolver
        .resolve(
            &name("a.b.c.forwarded.test."),
            RecordType::TXT,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(fwd_ans.header.rcode, Rcode::NoError);
    assert_eq!(
        forwarder.questions(),
        vec![("a.b.c.forwarded.test.".to_string(), RecordType::TXT)],
        "forwarding mode must send the full original client question without claiming minimization"
    );

    // 4. Nested CNAME chain under QNAME minimization stays bounded (stops at CNAME limit).
    let loop_root_v = virtual_address(198, 41, 0, 52);
    let loop_root = FakeServer::spawn(Arc::new(|query: &Message| {
        let asked = qname(query).to_dotted();
        if asked.starts_with("hop") && asked.ends_with(".chain.test.") {
            let n: u32 = asked
                .trim_start_matches("hop")
                .split('.')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let mut ok = response(query, true, Rcode::NoError);
            ok.answers.push(ResourceRecord {
                name: query.questions[0].name.clone(),
                rtype: RecordType::CNAME,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::CNAME(name(&format!("hop{}.chain.test.", n + 1))),
            });
            return Some(finish(ok));
        }
        let mut nodata = response(query, true, Rcode::NoError);
        nodata.authority.push(soa_record("test."));
        Some(finish(nodata))
    }))
    .await;
    let loop_routes = HashMap::from([(loop_root_v, loop_root.address)]);
    let loop_resolver = iterative_resolver(loop_root_v, CacheStore::new(1000, 0, 86400, 300));
    let loop_ans = with_test_network(
        loop_routes,
        loop_resolver.resolve(
            &name("hop0.chain.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        ),
    )
    .await;
    assert!(
        loop_ans.header.rcode == Rcode::ServFail || loop_ans.answers.len() <= 16,
        "CNAME chain under QNAME minimization must stop at the bounded hop limit, got rcode={:?} answers={}",
        loop_ans.header.rcode,
        loop_ans.answers.len()
    );
    assert!(
        loop_root.count() <= 100,
        "nested CNAME work under minimization must stay within the 100-query bound, saw {}",
        loop_root.count()
    );
}

#[tokio::test]
async fn wave9a_encrypted_forward_zones_route_per_domain_over_dot_doh_doq_and_fail_closed() {
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::config::{
        DohForwarderConfig, DoqForwarderConfig, DotForwarderConfig, ForwardZoneConfig,
    };
    use crate::listener::doh::{
        DEFAULT_DOH_PATH, bind as bind_doh, serve_listener as serve_doh_listener,
    };
    use crate::listener::doq::{
        DEFAULT_DOQ_IDLE_TIMEOUT_SECS, DEFAULT_DOQ_MAX_CONCURRENT_STREAMS, ReloadableDoqConfig,
        bind as bind_doq, serve_listener as serve_doq_listener,
    };
    use crate::listener::tls::{
        ReloadableTlsAcceptor, bind as bind_dot, serve_listener as serve_dot_listener,
    };
    use crate::listener::{PerSourceStreamLimiter, StreamContext};
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use crate::telemetry::MetricsRegistry;
    use std::net::SocketAddrV4;
    use std::process::Command;
    use tokio::sync::{Semaphore, watch};

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("rdns-wave9a-test-{hex}"));
    std::fs::create_dir_all(&dir).unwrap();

    let run_openssl = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(out.status.success(), "openssl failed: {:?}", out.status);
    };
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_cert = dir.join("srv.crt");
    let ext = dir.join("srv.ext");
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=wave9a test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
    ]);
    run_openssl(&[
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=fw.wave9a.test",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
    ]);
    std::fs::write(
        &ext,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:fw.wave9a.test\n",
    )
    .unwrap();
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        ext.to_str().unwrap(),
        "-out",
        srv_cert.to_str().unwrap(),
    ]);

    let make_ctx = |origin: &str, ip: &str| {
        let catalog = ZoneCatalog::new();
        let zone_text = format!(
            "$ORIGIN {origin}\n@ 3600 IN SOA ns1.{origin} admin.{origin} 1 3600 900 604800 300\n@ 3600 IN NS ns1.{origin}\napp 300 IN A {ip}\n"
        );
        catalog
            .insert(crate::auth::zone_parser::parse_zone_str(&zone_text, &name(origin)).unwrap());
        StreamContext {
            cache: CacheStore::new(100, 60, 3600, 300),
            resolver: None,
            auth: Some(AuthEngine::new(catalog)),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(1000),
            acl: RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
            connection_budget: Arc::new(Semaphore::new(64)),
            per_source_budget: PerSourceStreamLimiter::new(64),
            telemetry: Arc::new(MetricsRegistry::new()),
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // DoT upstream for corp-dot.test. -> 198.51.100.11
    let dot_listener = bind_dot(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
    let dot_addr = dot_listener.local_addr().unwrap();
    let dot_acceptor =
        ReloadableTlsAcceptor::from_files(srv_cert.clone(), srv_key.clone()).unwrap();
    let dot_task = tokio::spawn(serve_dot_listener(
        dot_listener,
        dot_acceptor,
        make_ctx("corp-dot.test.", "198.51.100.11"),
        shutdown_rx.clone(),
    ));

    // DoH upstream for corp-doh.test. -> 198.51.100.12
    let doh_listener = bind_doh(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
    let doh_addr = doh_listener.local_addr().unwrap();
    let doh_acceptor = ReloadableTlsAcceptor::from_files_with_alpn(
        srv_cert.clone(),
        srv_key.clone(),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .unwrap();
    let doh_task = tokio::spawn(serve_doh_listener(
        doh_listener,
        doh_acceptor,
        DEFAULT_DOH_PATH.to_string(),
        make_ctx("corp-doh.test.", "198.51.100.12"),
        shutdown_rx.clone(),
    ));

    // DoQ upstream for corp-doq.test. -> 198.51.100.13
    let doq_sock = bind_doq(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
    let doq_addr = doq_sock.local_addr().unwrap();
    let doq_cfg = ReloadableDoqConfig::from_files(
        srv_cert.clone(),
        srv_key.clone(),
        DEFAULT_DOQ_MAX_CONCURRENT_STREAMS,
        Duration::from_secs(DEFAULT_DOQ_IDLE_TIMEOUT_SECS),
    )
    .unwrap();
    let doq_task = tokio::spawn(serve_doq_listener(
        doq_sock,
        doq_cfg,
        make_ctx("corp-doq.test.", "198.51.100.13"),
        shutdown_rx.clone(),
    ));

    let resolver = Resolver::try_with_forward_zones(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(false),
        false,
        30,
        &[
            ForwardZoneConfig {
                name: "corp-dot.test".into(),
                forwarders: vec![],
                dot_forwarders: vec![DotForwarderConfig {
                    address: dot_addr.to_string(),
                    server_name: "fw.wave9a.test".into(),
                    ca_file: Some(ca_cert.clone()),
                }],
                doh_forwarders: vec![],
                doq_forwarders: vec![],
                dnssec: true,
            },
            ForwardZoneConfig {
                name: "corp-doh.test".into(),
                forwarders: vec![],
                dot_forwarders: vec![],
                doh_forwarders: vec![DohForwarderConfig {
                    address: doh_addr.to_string(),
                    server_name: "fw.wave9a.test".into(),
                    path: DEFAULT_DOH_PATH.to_string(),
                    ca_file: Some(ca_cert.clone()),
                }],
                doq_forwarders: vec![],
                dnssec: true,
            },
            ForwardZoneConfig {
                name: "corp-doq.test".into(),
                forwarders: vec![],
                dot_forwarders: vec![],
                doh_forwarders: vec![],
                doq_forwarders: vec![DoqForwarderConfig {
                    address: doq_addr.to_string(),
                    server_name: "fw.wave9a.test".into(),
                    ca_file: Some(ca_cert.clone()),
                }],
                dnssec: true,
            },
            // Break-test: wrong SNI on DoT forward zone must fail closed (SERVFAIL).
            ForwardZoneConfig {
                name: "bad-sni.test".into(),
                forwarders: vec![],
                dot_forwarders: vec![DotForwarderConfig {
                    address: dot_addr.to_string(),
                    server_name: "wrong.wave9a.test".into(),
                    ca_file: Some(ca_cert.clone()),
                }],
                doh_forwarders: vec![],
                doq_forwarders: vec![],
                dnssec: true,
            },
        ],
    )
    .expect("try_with_forward_zones must succeed");

    for (qname, expected_ip) in [
        ("app.corp-dot.test.", Ipv4Addr::new(198, 51, 100, 11)),
        ("app.corp-doh.test.", Ipv4Addr::new(198, 51, 100, 12)),
        ("app.corp-doq.test.", Ipv4Addr::new(198, 51, 100, 13)),
    ] {
        let resp = resolver
            .resolve(&name(qname), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(resp.header.rcode, Rcode::NoError, "failed for {qname}");
        assert_eq!(resp.answers.len(), 1, "expected 1 answer for {qname}");
        assert_eq!(resp.answers[0].rdata, RData::A(expected_ip));
    }

    let bad = resolver
        .resolve(
            &name("app.bad-sni.test."),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(
        bad.header.rcode,
        Rcode::ServFail,
        "wrong SNI in encrypted forward zone must fail closed with SERVFAIL"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), dot_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), doh_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), doq_task).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// RFC 8767 §5: a zone moved since its delegation was cached. When none of the
/// cached servers helps, the parent is asked again, once; servers that failed
/// are not asked twice.
#[tokio::test]
async fn a_failed_cached_delegation_is_refreshed_from_the_parent_once() {
    use std::sync::atomic::{AtomicU8, Ordering};
    const OLD: u8 = 11;
    const NEW: u8 = 12;
    let root_v = virtual_address(192, 0, 2, 1);
    let old_v = virtual_address(192, 0, 2, OLD);
    let new_v = virtual_address(192, 0, 2, NEW);
    let current = Arc::new(AtomicU8::new(OLD));
    let parent = Arc::clone(&current);
    let root = FakeServer::spawn(Arc::new(move |query: &Message| {
        let server = Ipv4Addr::new(192, 0, 2, parent.load(Ordering::SeqCst));
        let glue = vec![a_record("ns.example.", 3600, server)];
        Some(referral(query, "example.", &["ns.example."], glue))
    }))
    .await;
    let mode = Arc::new(AtomicU8::new(0));
    let old_mode = Arc::clone(&mode);
    let answer = |query: &Message| {
        let owner = qname(query).to_dotted();
        authoritative_answer(
            query,
            vec![a_record(&owner, 60, Ipv4Addr::new(192, 0, 2, 99))],
        )
    };
    let old = FakeServer::spawn(Arc::new(move |query: &Message| {
        match old_mode.load(Ordering::SeqCst) {
            0 => Some(answer(query)),
            1 => None,
            _ => Some(response(query, false, Rcode::Refused)),
        }
    }))
    .await;
    let new = FakeServer::spawn(Arc::new(move |query: &Message| Some(answer(query)))).await;
    let routes = HashMap::from([
        (root_v, root.address),
        (old_v, old.address),
        (new_v, new.address),
    ]);
    with_test_network(routes, async {
        for (failure, moved) in [(1, true), (2, true), (1, false), (2, false)] {
            current.store(OLD, Ordering::SeqCst);
            mode.store(0, Ordering::SeqCst);
            let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));
            let ask = |owner: &'static str| {
                let resolver = resolver.clone();
                async move {
                    let owner = name(owner);
                    resolver
                        .resolve(&owner, RecordType::A, RecordClass::IN, false)
                        .await
                        .header
                        .rcode
                }
            };
            assert_eq!(ask("a.example.").await, Rcode::NoError);

            mode.store(failure, Ordering::SeqCst);
            if moved {
                current.store(NEW, Ordering::SeqCst);
            }
            let before = (root.count(), old.count());
            let expected = if moved {
                Rcode::NoError
            } else {
                Rcode::ServFail
            };
            assert_eq!(ask("b.example.").await, expected, "{failure} {moved}");
            assert_eq!(root.count() - before.0, 1, "{failure} {moved}");
            assert!(old.count() - before.1 <= 2, "{failure} {moved}");
        }
    })
    .await;
}

/// RFC 9156 section 2 and table 2: a parent zone learns neither the client's
/// QTYPE nor more labels than it needs. Answers to minimised questions save
/// later ones.
#[tokio::test]
async fn rfc9156_parent_zones_do_not_see_the_client_qtype() {
    let root_v = virtual_address(198, 41, 0, 4);
    let com_v = virtual_address(192, 0, 2, 53);
    let example_v = virtual_address(192, 0, 2, 54);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(referral(
            query,
            "com.",
            &["ns.com."],
            vec![a_record("ns.com.", 3600, Ipv4Addr::new(192, 0, 2, 53))],
        ))
    }))
    .await;
    let com = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(referral(
            query,
            "example.com.",
            &["ns.example.com."],
            vec![a_record(
                "ns.example.com.",
                3600,
                Ipv4Addr::new(192, 0, 2, 54),
            )],
        ))
    }))
    .await;
    let example = FakeServer::spawn(Arc::new(|query: &Message| {
        let asked = qname(query);
        if asked == name("www.example.com.") && query.questions[0].qtype == RecordType::A {
            let mut ok = response(query, true, Rcode::NoError);
            ok.answers.push(a_record(
                "www.example.com.",
                300,
                Ipv4Addr::new(192, 0, 2, 80),
            ));
            return Some(finish(ok));
        }
        Some(nodata(query, "example.com."))
    }))
    .await;
    let routes = HashMap::from([
        (root_v, root.address),
        (com_v, com.address),
        (example_v, example.address),
    ]);
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));
    let expect = |asked: &[(&str, RecordType)]| -> Vec<(String, RecordType)> {
        asked
            .iter()
            .map(|(name, qtype)| (name.to_string(), *qtype))
            .collect()
    };
    let mut seen = 0;
    for (client, qtype, asked) in [
        (
            "example.com.",
            RecordType::MX,
            expect(&[("example.com.", RecordType::MX)]),
        ),
        (
            "www.example.com.",
            RecordType::AAAA,
            expect(&[
                ("www.example.com.", RecordType::A),
                ("www.example.com.", RecordType::AAAA),
            ]),
        ),
        // The address is cached now.
        ("www.example.com.", RecordType::A, vec![]),
        (
            "www.example.com.",
            RecordType::TXT,
            expect(&[("www.example.com.", RecordType::TXT)]),
        ),
        (
            "_dmarc.example.com.",
            RecordType::TXT,
            expect(&[("_dmarc.example.com.", RecordType::TXT)]),
        ),
        (
            "a.empty.example.com.",
            RecordType::A,
            expect(&[
                ("empty.example.com.", RecordType::A),
                ("a.empty.example.com.", RecordType::A),
            ]),
        ),
        // NODATA for empty.example.com A showed that no zone starts there.
        (
            "_b.empty.example.com.",
            RecordType::TXT,
            expect(&[("_b.empty.example.com.", RecordType::TXT)]),
        ),
    ] {
        let answer = with_test_network(
            routes.clone(),
            resolver.resolve(&name(client), qtype, RecordClass::IN, false),
        )
        .await;
        assert_eq!(answer.header.rcode, Rcode::NoError, "{client} {qtype:?}");
        assert_eq!(answer.questions[0].qtype, qtype);
        assert_eq!(example.questions()[seen..], asked, "{client} {qtype:?}");
        seen = example.count();
    }
    assert_eq!(root.questions(), expect(&[("com.", RecordType::A)]));
    assert_eq!(com.questions(), expect(&[("example.com.", RecordType::A)]));
}

/// Minimised questions within one zone do not use up `max_recursion_depth`:
/// a PTR name for an IPv6 address has 34 labels.
#[tokio::test]
async fn rfc9156_long_names_resolve_with_a_low_recursion_depth() {
    let root_v = virtual_address(198, 41, 0, 4);
    let arpa_v = virtual_address(192, 0, 2, 53);
    let root = FakeServer::spawn(Arc::new(|query: &Message| {
        Some(referral(
            query,
            "ip6.arpa.",
            &["ns.ip6.arpa."],
            vec![a_record("ns.ip6.arpa.", 3600, Ipv4Addr::new(192, 0, 2, 53))],
        ))
    }))
    .await;
    let arpa =
        FakeServer::spawn(Arc::new(|query: &Message| Some(nodata(query, "ip6.arpa.")))).await;
    let mut resolver = Resolver::new(
        CacheStore::new(1000, 0, 86400, 300),
        vec![],
        3,
        DnssecValidator::new(false),
        true,
        30,
    );
    resolver.set_root_hints(vec![root_v]).unwrap();
    let ptr = name(&format!("{}ip6.arpa.", "1.".repeat(32)));
    let answer = with_test_network(
        HashMap::from([(root_v, root.address), (arpa_v, arpa.address)]),
        resolver.resolve(&ptr, RecordType::PTR, RecordClass::IN, false),
    )
    .await;
    assert_eq!(answer.header.rcode, Rcode::NoError);
    // Ten minimised questions at most (section 2.3), then the client's own.
    assert_eq!(arpa.count(), 11, "{:?}", arpa.questions());
    assert_eq!(arpa.questions()[10], (ptr.to_dotted(), RecordType::PTR));
}

/// RFC 6672 over iteration, without DNSSEC: the resolver makes the CNAME that
/// the authoritative server leaves out (§3.4), and takes YXDOMAIN as an answer
/// only with a DNAME that makes the name too long (§2.2).
#[tokio::test]
async fn rfc6672_dname_answers_of_authoritative_servers_are_completed() {
    let long = format!("{}.{}.{}", "t".repeat(63), "u".repeat(63), "v".repeat(63));
    let too_long = format!("{}.long.example.", "h".repeat(63));
    let root_v = virtual_address(198, 41, 0, 4);
    let root = FakeServer::spawn(Arc::new(move |query: &Message| {
        let dname = |owner: &str, target: &str| {
            let mut data = Vec::new();
            name(target).encode(&mut data);
            ResourceRecord {
                name: name(owner),
                rtype: RecordType::DNAME,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::Raw {
                    type_code: 39,
                    data,
                },
            }
        };
        let below = |owner: &str| {
            let qname = qname(query);
            qname != name(owner) && qname.is_subdomain_of(&name(owner))
        };
        let error = |records: Vec<ResourceRecord>| {
            let mut reply = response(query, true, Rcode::YxDomain);
            reply.answers = records;
            Some(finish(reply))
        };
        if below("old.example.") {
            Some(authoritative_answer(
                query,
                vec![dname("old.example.", "new.example.")],
            ))
        } else if below("long.example.") {
            error(vec![dname("long.example.", &long)])
        } else if below("wrong.example.") {
            error(vec![dname("wrong.example.", "new.example.")])
        } else if below("broken.example.") {
            error(vec![])
        } else if qname(query) == name("www.new.example.")
            && query.questions[0].qtype == RecordType::A
        {
            Some(authoritative_answer(
                query,
                vec![a_record(
                    "www.new.example.",
                    300,
                    Ipv4Addr::new(192, 0, 2, 1),
                )],
            ))
        } else {
            Some(nodata(query, "."))
        }
    }))
    .await;
    let resolver = iterative_resolver(root_v, CacheStore::new(1000, 0, 86400, 300));
    let routes = HashMap::from([(root_v, root.address)]);
    for (qname, rcode, types) in [
        (
            "www.old.example.",
            Rcode::NoError,
            vec![RecordType::DNAME, RecordType::CNAME, RecordType::A],
        ),
        (&too_long, Rcode::YxDomain, vec![RecordType::DNAME]),
        ("www.wrong.example.", Rcode::ServFail, vec![]),
        ("www.broken.example.", Rcode::ServFail, vec![]),
    ] {
        let asked = name(qname);
        let query = resolver.resolve(&asked, RecordType::A, RecordClass::IN, false);
        let response = with_test_network(routes.clone(), query).await;
        assert_eq!(response.header.rcode, rcode, "{qname}");
        let answered: Vec<_> = response.answers.iter().map(|record| record.rtype).collect();
        assert_eq!(answered, types, "{qname}");
    }
}
