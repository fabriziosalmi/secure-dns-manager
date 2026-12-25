//! Tests T1 to T7 for Step 1:
//! - TC only when required data is cut (RFC 2181 §9, WIRE-A-7)
//! - Minimal positive responses (AUTH-A-9)
//! - RRset granularity (RFC 2181 §5)
//! - Referral in-domain vs sibling glue (RFC 9471 §3.1, §3.2)

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use super::*;
use crate::auth::engine::AuthResult;
use crate::auth::zone_parser::parse_zone_str;
use crate::auth::{AuthEngine, ZoneCatalog};
use crate::cache::CacheStore;
use crate::listener::StreamContext;
use crate::listener::udp::UdpListenerContext;
use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::Header;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use crate::rpz::RpzEngine;
use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};

/// T1 (WIRE-A-7). A unit test on the truncation path: 1 MX answer plus 40 in-zone
/// A additional RRsets, more than 512 octets, no OPT.
/// Expected: TC=0, ANCOUNT=1, ARCOUNT > 0 (equal to whole A RRsets that fit).
#[test]
fn t1_wire_a_7_optional_additional_records_truncated_without_tc() {
    let qname = DnsName::from_str("mail.example.com.").unwrap();
    let mut message = Message {
        header: Header {
            id: 0x1111,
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
            ar_count: 40,
        },
        questions: vec![Question {
            name: qname.clone(),
            qtype: RecordType::MX,
            qclass: RecordClass::IN,
        }],
        answers: vec![ResourceRecord {
            name: qname.clone(),
            rtype: RecordType::MX,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::MX {
                preference: 10,
                exchange: DnsName::from_str("mx01.example.com.").unwrap(),
            },
        }],
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    };

    for i in 1..=40 {
        let host = DnsName::from_str(&format!("mx{i:02}.example.com.")).unwrap();
        message.additional.push(ResourceRecord {
            name: host,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, i as u8)),
        });
    }

    let mut wire = message.encode();
    assert!(wire.len() > 512, "original wire must exceed 512 octets");

    truncate_udp_response(&mut wire, 512, None);

    assert!(
        wire.len() <= 512,
        "truncated wire must fit within 512 octets"
    );
    let decoded = Message::decode(&wire).expect("truncated message must be valid DNS");
    assert!(
        !decoded.header.tc,
        "TC bit must remain 0 when only optional additional data is cut"
    );
    assert_eq!(decoded.header.an_count, 1, "answer count must be 1");
    assert_eq!(decoded.answers.len(), 1, "answer record must be preserved");
    assert!(
        decoded.header.ar_count > 0,
        "at least one additional record must fit"
    );
    assert_eq!(decoded.header.ar_count as usize, decoded.additional.len());
    assert!(
        decoded.additional.len() < 40,
        "some additional records were dropped"
    );
}

/// T2 (AUTH-A-9). A zone with 13 apex NS named `nsNN.long-nameserver-label.example.com.`
/// and `txt.example.com. TXT` of 400 octets. Query without EDNS (512-octet limit) through
/// authoritative engine and listener UDP encoding.
/// Expected: TC=0, complete TXT answer, and no apex NS in authority.
#[test]
fn t2_auth_a_9_minimal_positive_answer_drops_apex_ns_without_tc() {
    let origin = DnsName::from_str("example.com.").unwrap();
    let mut zone_text = String::from(
        "$TTL 300\n@ IN SOA ns01.long-nameserver-label.example.com. hostmaster.example.com. 1 3600 900 604800 300\n",
    );
    for i in 1..=13 {
        zone_text.push_str(&format!(
            "@ IN NS ns{i:02}.long-nameserver-label.example.com.\n"
        ));
    }
    let txt1 = "x".repeat(200);
    let txt2 = "y".repeat(200);
    zone_text.push_str(&format!("txt IN TXT ( \"{txt1}\" \"{txt2}\" )\n"));

    let zone = parse_zone_str(&zone_text, &origin).unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    let auth = AuthEngine::new(catalog);

    let qname = DnsName::from_str("txt.example.com.").unwrap();
    let auth_res = auth.query(&qname, RecordType::TXT, RecordClass::IN, false);
    let AuthResult::Answer(msg) = auth_res else {
        panic!("expected authoritative answer");
    };
    assert!(
        msg.authority.is_empty(),
        "positive answer must carry no apex NS in authority"
    );

    let mut wire = msg.encode();
    truncate_udp_response(&mut wire, 512, None);

    assert!(wire.len() <= 512);
    let decoded = Message::decode(&wire).expect("valid DNS wire");
    assert!(
        !decoded.header.tc,
        "minimal positive answer must fit without TC"
    );
    assert_eq!(
        decoded.answers.len(),
        1,
        "complete TXT answer must be present"
    );
    assert_eq!(
        decoded.authority.len(),
        0,
        "positive answer must carry no apex NS in authority"
    );
}

/// T3. A positive answer whose answer RRset does not fit in 512 octets:
/// TC=1, and no partial RRset in any section.
#[test]
fn t3_positive_answer_not_fitting_sets_tc_and_preserves_rrsets() {
    let qname = DnsName::from_str("large.example.com.").unwrap();
    let message = Message {
        header: Header {
            id: 0x3333,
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
            an_count: 2,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![Question {
            name: qname.clone(),
            qtype: RecordType::TXT,
            qclass: RecordClass::IN,
        }],
        answers: vec![
            ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::TXT(vec![vec![b'a'; 250]]),
            },
            ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::TXT(vec![vec![b'b'; 250]]),
            },
        ],
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    };

    let mut wire = message.encode();
    assert!(wire.len() > 512);

    truncate_udp_response(&mut wire, 512, None);

    assert!(wire.len() <= 512);
    let decoded = Message::decode(&wire).expect("valid DNS wire");
    assert!(
        decoded.header.tc,
        "answer RRset exceeding budget must set TC"
    );
    assert_eq!(
        decoded.answers.len(),
        0,
        "whole answer RRset must be dropped, never partial"
    );
    assert_eq!(decoded.header.an_count, 0);
}

/// T4. DO=1 with a 1232 limit: the answer RRset fits but its RRSIG does not.
/// Expected: TC=1. When DO=0, dropping RRSIG leaves TC=0.
#[test]
fn t4_dnssec_answer_rrsig_exceeding_budget_sets_tc() {
    let qname = DnsName::from_str("signed.example.com.").unwrap();
    let server_opt_do = EdnsOpt {
        udp_payload_size: 1232,
        dnssec_ok: true,
        ..EdnsOpt::default()
    };
    let server_opt_no_do = EdnsOpt {
        udp_payload_size: 1232,
        dnssec_ok: false,
        ..EdnsOpt::default()
    };

    let mut rrsig_bytes = vec![0u8; 260];
    rrsig_bytes[0..2].copy_from_slice(&16u16.to_be_bytes()); // TXT

    let build_msg = |opt: EdnsOpt| Message {
        header: Header {
            id: 0x4444,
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
            an_count: 2,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![Question {
            name: qname.clone(),
            qtype: RecordType::TXT,
            qclass: RecordClass::IN,
        }],
        answers: vec![
            ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::TXT(vec![
                    vec![b'x'; 255],
                    vec![b'y'; 255],
                    vec![b'z'; 255],
                    vec![b'w'; 255],
                ]),
            },
            ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::RRSIG,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::RRSIG),
                    data: rrsig_bytes.clone(),
                },
            },
        ],
        authority: Vec::new(),
        additional: Vec::new(),
        edns: Some(opt),
    };

    // 1. Without DO: RRSIG is optional, dropping it leaves TC=0
    let mut wire_no_do = build_msg(server_opt_no_do.clone()).encode();
    truncate_udp_response(&mut wire_no_do, 1232, Some(&server_opt_no_do));
    let decoded_no_do = Message::decode(&wire_no_do).expect("valid DNS wire");
    assert!(
        !decoded_no_do.header.tc,
        "DO=0 answer dropping RRSIG must have TC=0"
    );

    // 2. With DO=1: RRSIG covering answer is required, cutting it sets TC=1
    let mut wire_do = build_msg(server_opt_do.clone()).encode();
    assert!(
        wire_do.len() > 1232,
        "original wire {len} must exceed 1232",
        len = wire_do.len()
    );
    truncate_udp_response(&mut wire_do, 1232, Some(&server_opt_do));
    let decoded_do = Message::decode(&wire_do).expect("valid DNS wire");
    assert!(
        decoded_do.header.tc,
        "DO=1 answer whose RRSIG does not fit must set TC=1"
    );
    assert_eq!(
        decoded_do.answers.len(),
        1,
        "answer RRset itself fits and is kept"
    );
    assert_eq!(decoded_do.answers[0].rtype, RecordType::TXT);
    assert_eq!(
        decoded_do.authority.len(),
        0,
        "positive answer carries no apex NS in authority"
    );
}

/// T5. DO=1 NXDOMAIN whose NSEC proof does not fit: TC=1.
/// The SOA must not be sent without its proof unless TC=1.
#[test]
fn t5_dnssec_negative_nsec_proof_exceeding_budget_sets_tc() {
    let qname = DnsName::from_str("nx.example.com.").unwrap();
    let origin = DnsName::from_str("example.com.").unwrap();
    let server_opt = EdnsOpt {
        udp_payload_size: 512,
        dnssec_ok: true,
        ..EdnsOpt::default()
    };

    let mut rrsig_soa = vec![0u8; 180];
    rrsig_soa[0..2].copy_from_slice(&u16::from(RecordType::SOA).to_be_bytes());
    let mut rrsig_nsec = vec![0u8; 180];
    rrsig_nsec[0..2].copy_from_slice(&u16::from(RecordType::NSEC).to_be_bytes());

    let message = Message {
        header: Header {
            id: 0x5555,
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
            ns_count: 4,
            ar_count: 0,
        },
        questions: vec![Question {
            name: qname.clone(),
            qtype: RecordType::A,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: vec![
            ResourceRecord {
                name: origin.clone(),
                rtype: RecordType::SOA,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::SOA(crate::protocol::rdata::SoaData {
                    mname: DnsName::from_str("ns1.example.com.").unwrap(),
                    rname: DnsName::from_str("hostmaster.example.com.").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                }),
            },
            ResourceRecord {
                name: origin.clone(),
                rtype: RecordType::RRSIG,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::RRSIG),
                    data: rrsig_soa,
                },
            },
            ResourceRecord {
                name: origin.clone(),
                rtype: RecordType::NSEC,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::NSEC),
                    data: vec![0u8; 120],
                },
            },
            ResourceRecord {
                name: origin.clone(),
                rtype: RecordType::RRSIG,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::RRSIG),
                    data: rrsig_nsec,
                },
            },
        ],
        additional: Vec::new(),
        edns: Some(server_opt.clone()),
    };

    let mut wire = message.encode();
    assert!(wire.len() > 512);

    truncate_udp_response(&mut wire, 512, Some(&server_opt));

    assert!(wire.len() <= 512);
    let decoded = Message::decode(&wire).expect("valid DNS wire");
    assert!(
        decoded.header.tc,
        "omitted NSEC proof in DO=1 negative answer must set TC=1"
    );
    assert!(
        decoded.authority.len() < 4,
        "records that did not fit were cut"
    );
}

/// T6. A referral with in-domain glue that does not fit: TC=1.
/// Dropping optional sibling glue leaves TC=0.
#[test]
fn t6_referral_with_in_domain_glue_exceeding_budget_sets_tc() {
    let child = DnsName::from_str("sub.example.com.").unwrap();
    let ns1 = DnsName::from_str("ns1.sub.example.com.").unwrap();
    let ns2 = DnsName::from_str("ns2.sub.example.com.").unwrap();
    let sibling_ns = DnsName::from_str("ns.sibling.example.com.").unwrap();

    let mut message = Message {
        header: Header {
            id: 0x6666,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 2,
            ar_count: 17,
        },
        questions: vec![Question {
            name: DnsName::from_str("www.sub.example.com.").unwrap(),
            qtype: RecordType::A,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: vec![
            ResourceRecord {
                name: child.clone(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::NS(ns1.clone()),
            },
            ResourceRecord {
                name: child.clone(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::NS(ns2.clone()),
            },
        ],
        additional: vec![
            ResourceRecord {
                name: ns1.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            },
            ResourceRecord {
                name: ns2.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 2)),
            },
        ],
        edns: None,
    };

    for i in 1..=15 {
        message.additional.push(ResourceRecord {
            name: sibling_ns.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(198, 51, 100, i as u8)),
        });
    }

    let full_wire = message.encode();
    let in_domain_only_len = {
        let mut m = message.clone();
        m.additional.truncate(2);
        m.encode().len()
    };

    let mut wire_sibling_drop = full_wire.clone();
    truncate_udp_response(&mut wire_sibling_drop, in_domain_only_len + 5, None);
    let dec1 = Message::decode(&wire_sibling_drop).expect("valid DNS");
    assert!(
        !dec1.header.tc,
        "dropping sibling glue must NOT set TC (RFC 9471 §3.2 choice)"
    );
    assert_eq!(dec1.authority.len(), 2, "delegation NS kept");

    let mut wire_glue_cut = full_wire;
    truncate_udp_response(&mut wire_glue_cut, in_domain_only_len - 10, None);
    let dec2 = Message::decode(&wire_glue_cut).expect("valid DNS");
    assert!(
        dec2.header.tc,
        "cutting required in-domain glue MUST set TC=1"
    );
    assert_eq!(dec2.authority.len(), 2, "delegation NS kept");
}

/// RFC 9471 §3 at every message size: without TC=1 a referral has all its
/// in-domain glue, sibling glue goes first, and some glue is left.
#[test]
fn referral_glue_rules_hold_at_every_size() {
    let zone = |text: &str| {
        let origin = DnsName::from_str("example.com.").unwrap();
        let text = format!(
            "$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 60\n@ NS ns\nns A 192.0.2.1\n{text}"
        );
        let catalog = ZoneCatalog::new();
        catalog.insert(crate::auth::zone_parser::parse_zone_str(&text, &origin).unwrap());
        AuthEngine::new(catalog)
    };
    let mut mixed = String::new();
    let mut siblings_only = String::new();
    for n in 1..=4 {
        // The sibling comes first in the zone file.
        mixed += &format!(
            "sub NS ns{n}.sibling\nns{n}.sibling A 198.51.100.{n}\nns{n}.sibling AAAA 2001:db8:1::{n}\n\
             sub NS ns{n}.sub\nns{n}.sub A 192.0.2.{n}\nns{n}.sub AAAA 2001:db8::{n}\n"
        );
        siblings_only += &format!("sub NS ns{n}.sibling\nns{n}.sibling A 198.51.100.{n}\n");
    }
    let opt = EdnsOpt::default();
    for (text, in_domain_total, sibling_total) in [(mixed, 8, 8), (siblings_only, 0, 4)] {
        let AuthResult::Answer(referral) = zone(&text).query(
            &DnsName::from_str("www.sub.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        ) else {
            panic!("a zone cut gives a referral");
        };
        let full = referral.encode();
        let child = DnsName::from_str("sub.example.com.").unwrap();
        let (mut whole, mut without_tc, mut with_tc) = (0, 0, 0);
        for (size, opt) in
            (60..=full.len() + 12).flat_map(|size| [(size, None), (size, Some(&opt))])
        {
            let mut wire = full.clone();
            if let Some(opt) = opt {
                append_opt_and_bump_ar(&mut wire, opt);
            }
            truncate_udp_response(&mut wire, size, opt);
            assert!(wire.len() <= size, "{} octets for {size}", wire.len());
            let sent = Message::decode(&wire).unwrap();
            let (in_domain, sibling): (Vec<_>, Vec<_>) = sent
                .additional
                .iter()
                .partition(|record| record.name.is_subdomain_of(&child));
            if sent.header.tc {
                with_tc += 1;
                assert!(sibling.is_empty(), "sibling glue goes first at {size}");
                continue;
            }
            assert_eq!(sent.authority.len(), referral.authority.len(), "{size}");
            assert_eq!(in_domain.len(), in_domain_total, "{size}");
            assert!(!sent.additional.is_empty(), "no glue and no TC at {size}");
            if sibling.len() == sibling_total {
                whole += 1;
            } else {
                without_tc += 1;
            }
        }
        assert!(whole > 0 && without_tc > 0 && with_tc > 0);
    }
}

/// T7. An end-to-end UDP listener test (real socket on 127.0.0.1:0) for the T1 or T2 shape:
/// TC=0 and the full answer. Then the same query over TCP returns the same answer section.
#[tokio::test]
async fn t7_udp_listener_minimal_response_matches_tcp() {
    let origin = DnsName::from_str("example.com.").unwrap();
    let mut zone_text = String::from(
        "$TTL 300\n@ IN SOA ns01.long-nameserver-label.example.com. hostmaster.example.com. 1 3600 900 604800 300\n",
    );
    for i in 1..=13 {
        zone_text.push_str(&format!(
            "@ IN NS ns{i:02}.long-nameserver-label.example.com.\n"
        ));
    }
    let txt1 = "x".repeat(200);
    let txt2 = "y".repeat(180);
    zone_text.push_str(&format!("txt IN TXT ( \"{txt1}\" \"{txt2}\" )\n"));

    let zone = parse_zone_str(&zone_text, &origin).unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    let auth = AuthEngine::new(catalog);
    let cache = CacheStore::new(16, 60, 3600, 300);

    let (udp_sockets, tcp_listener) = loop {
        let udp_sockets =
            crate::listener::udp::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        if let Ok(tcp_listener) = crate::listener::tcp::bind(udp_sockets.local_addr().unwrap()) {
            break (udp_sockets, tcp_listener);
        }
    };
    let listener_addr = udp_sockets.local_addr().unwrap();
    let (_udp_tx, udp_rx) = watch::channel(false);
    let _udp_server = tokio::spawn(crate::listener::udp::serve_sockets(
        udp_sockets,
        UdpListenerContext {
            cache: cache.clone(),
            resolver: None,
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            rrl: crate::security::rrl::ResponseRateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        },
        udp_rx,
    ));
    let (_tcp_tx, tcp_rx) = watch::channel(false);
    let _tcp_server = tokio::spawn(crate::listener::tcp::serve_listener(
        tcp_listener,
        StreamContext {
            cache,
            resolver: None,
            auth: Some(auth),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        },
        tcp_rx,
    ));

    let query = Message {
        header: Header {
            id: 0x7777,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: false,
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
            name: DnsName::from_str("txt.example.com.").unwrap(),
            qtype: RecordType::TXT,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    };
    let query_wire = query.encode();

    // 1. Send UDP query
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_udp
        .send_to(&query_wire, listener_addr)
        .await
        .unwrap();
    let mut udp_buf = vec![0u8; 1500];
    let (n, _) = client_udp.recv_from(&mut udp_buf).await.unwrap();
    let udp_response = Message::decode(&udp_buf[..n]).unwrap();

    assert!(!udp_response.header.tc, "UDP response must have TC=0");
    assert_eq!(udp_response.answers.len(), 1, "UDP answer present");
    assert_eq!(
        udp_response.authority.len(),
        0,
        "UDP authority has no apex NS"
    );

    // 2. Send TCP query
    let mut client_tcp = TcpStream::connect(listener_addr).await.unwrap();
    let tcp_frame = [
        &u16::try_from(query_wire.len()).unwrap().to_be_bytes()[..],
        &query_wire[..],
    ]
    .concat();
    client_tcp.write_all(&tcp_frame).await.unwrap();
    let mut len_buf = [0u8; 2];
    client_tcp.read_exact(&mut len_buf).await.unwrap();
    let tcp_len = u16::from_be_bytes(len_buf) as usize;
    let mut tcp_resp_buf = vec![0u8; tcp_len];
    client_tcp.read_exact(&mut tcp_resp_buf).await.unwrap();
    let tcp_response = Message::decode(&tcp_resp_buf).unwrap();

    assert_eq!(
        udp_response.answers, tcp_response.answers,
        "UDP and TCP answers must match exactly"
    );
}

fn p_n(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

fn p_rr(name: &str, rtype: RecordType, rdata: RData) -> ResourceRecord {
    ResourceRecord {
        name: p_n(name),
        rtype,
        rclass: RecordClass::IN,
        ttl: 300,
        rdata,
    }
}

fn p_raw(code: u16, len: usize) -> RData {
    RData::Raw {
        type_code: code,
        data: vec![7u8; len],
    }
}

fn p_txt(len: usize) -> RData {
    let mut d = vec![(len - 1) as u8];
    d.resize(len, b'x');
    RData::Raw {
        type_code: 16,
        data: d,
    }
}

fn p_msg(qname: &str, qtype: RecordType, rcode: Rcode) -> Message {
    Message {
        header: Header {
            id: 1,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: false,
            ra: false,
            ad: false,
            cd: false,
            rcode,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![Question {
            name: p_n(qname),
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: None,
    }
}

fn p_soa(zone: &str) -> ResourceRecord {
    p_rr(
        zone,
        RecordType::SOA,
        RData::SOA(crate::protocol::rdata::SoaData {
            mname: p_n("ns.example.com."),
            rname: p_n("h.example.com."),
            serial: 1,
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 1,
        }),
    )
}

/// F2 / Probe P1: CNAME to NXDOMAIN keeps its proof or sets TC.
#[test]
fn p1_cname_to_nxdomain_keeps_its_proof_or_sets_tc() {
    let mut m = p_msg("alias.example.com.", RecordType::A, Rcode::NxDomain);
    m.answers.push(p_rr(
        "alias.example.com.",
        RecordType::CNAME,
        RData::CNAME(p_n("gone.example.com.")),
    ));
    m.authority.push(p_soa("example.com."));
    m.authority
        .push(p_rr("example.com.", RecordType::NSEC, p_raw(47, 300)));
    m.authority
        .push(p_rr("f.example.com.", RecordType::NSEC, p_raw(47, 300)));
    let mut wire = m.encode();
    assert!(wire.len() > 512);
    truncate_udp_response(&mut wire, 512, None);
    let out = Message::decode(&wire).unwrap();
    let has_soa = out.authority.iter().any(|r| r.rtype == RecordType::SOA);
    let nsec = out
        .authority
        .iter()
        .filter(|r| r.rtype == RecordType::NSEC)
        .count();
    assert!(
        out.header.tc || (has_soa && nsec == 2),
        "CNAME->NXDOMAIN lost required negative data without TC: tc={} soa={has_soa} nsec={nsec}",
        out.header.tc
    );
}

/// F2: CNAME to NODATA variant with DO=1 keeps proof or sets TC.
#[test]
fn cname_to_nodata_do1_keeps_proof_or_sets_tc() {
    let opt = EdnsOpt {
        dnssec_ok: true,
        ..EdnsOpt::default()
    };
    let mut m = p_msg("alias.example.com.", RecordType::AAAA, Rcode::NoError);
    m.edns = Some(opt.clone());
    m.answers.push(p_rr(
        "alias.example.com.",
        RecordType::CNAME,
        RData::CNAME(p_n("target.example.com.")),
    ));
    m.answers.push(p_rr(
        "alias.example.com.",
        RecordType::RRSIG,
        p_raw(46, 120),
    ));
    m.authority.push(p_soa("example.com."));
    m.authority
        .push(p_rr("example.com.", RecordType::RRSIG, p_raw(46, 120)));
    m.authority.push(p_rr(
        "target.example.com.",
        RecordType::NSEC,
        p_raw(47, 300),
    ));
    m.authority.push(p_rr(
        "target.example.com.",
        RecordType::RRSIG,
        p_raw(46, 120),
    ));
    let mut wire = m.encode();
    assert!(wire.len() > 512);
    truncate_udp_response(&mut wire, 512, Some(&opt));
    let out = Message::decode(&wire).unwrap();
    let has_soa = out.authority.iter().any(|r| r.rtype == RecordType::SOA);
    let has_nsec = out.authority.iter().any(|r| r.rtype == RecordType::NSEC);
    assert!(
        out.header.tc || (has_soa && has_nsec),
        "CNAME->NODATA DO=1 lost required negative proofs without TC: tc={} soa={has_soa} nsec={has_nsec}",
        out.header.tc
    );
}

/// F2 / F10 / M6: CNAME to NODATA with DO=0 proves F2 alone without DO=1 rules.
#[test]
fn cname_to_nodata_do0_keeps_proof_or_sets_tc() {
    let mut m = p_msg("alias.example.com.", RecordType::AAAA, Rcode::NoError);
    m.answers.push(p_rr(
        "alias.example.com.",
        RecordType::CNAME,
        RData::CNAME(p_n("target.example.com.")),
    ));
    m.authority.push(p_soa("example.com."));
    m.additional
        .push(p_rr("extra.example.com.", RecordType::TXT, p_txt(120)));
    let wire_full = m.encode();
    let limit = 80;
    let mut wire = wire_full.clone();
    assert!(wire.len() > limit);
    truncate_udp_response(&mut wire, limit, None);
    let out = Message::decode(&wire).expect("truncated response must decode");
    let has_soa = out.authority.iter().any(|r| r.rtype == RecordType::SOA);
    assert!(
        out.header.tc || has_soa,
        "CNAME->NODATA DO=0 lost required SOA without TC: tc={} soa={has_soa}",
        out.header.tc
    );
}

/// F3 / Probe P2: DO=1 wildcard answer keeps its closer match proof or sets TC.
#[test]
fn p2_do1_wildcard_answer_keeps_its_closer_match_proof_or_sets_tc() {
    let mut m = p_msg("x.w.example.com.", RecordType::A, Rcode::NoError);
    m.answers.push(p_rr(
        "x.w.example.com.",
        RecordType::A,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    ));
    m.answers
        .push(p_rr("x.w.example.com.", RecordType::RRSIG, p_raw(46, 120)));
    m.authority
        .push(p_rr("w.example.com.", RecordType::NSEC, p_raw(47, 1150)));
    m.authority
        .push(p_rr("w.example.com.", RecordType::RRSIG, p_raw(46, 40)));
    let opt = EdnsOpt {
        dnssec_ok: true,
        ..EdnsOpt::default()
    };
    m.edns = Some(opt.clone());
    let mut wire = m.encode();
    assert!(wire.len() > 1232, "{}", wire.len());
    truncate_udp_response(&mut wire, 1232, Some(&opt));
    let out = Message::decode(&wire).unwrap();
    let nsec = out.authority.iter().any(|r| r.rtype == RecordType::NSEC);
    assert!(
        out.header.tc || nsec,
        "DO=1 wildcard answer lost its NSEC proof without TC: tc={}",
        out.header.tc
    );
}

/// F3: End-to-end wildcard query through AuthEngine with closer match proof.
#[test]
fn wildcard_positive_answer_end_to_end_keeps_closer_match_proof_or_sets_tc() {
    use crate::auth::dnssec_proof_tests::{Denial, SignedZone};

    let zone = SignedZone::new(Denial::Nsec);
    let msg = zone.query("foo.wild.example.com.", RecordType::A);
    assert_eq!(msg.header.rcode, Rcode::NoError);
    assert!(!msg.answers.is_empty());
    assert!(
        msg.authority.iter().any(|r| r.rtype == RecordType::NSEC),
        "engine positive wildcard answer must carry NSEC proof in authority"
    );

    let opt = EdnsOpt {
        dnssec_ok: true,
        ..EdnsOpt::default()
    };
    let mut wire = msg.encode();
    assert!(
        wire.len() > 250,
        "wire length {} must exceed limit 250",
        wire.len()
    );
    truncate_udp_response(&mut wire, 250, Some(&opt));
    let decoded = Message::decode(&wire).expect("truncated response must decode");
    let has_nsec = decoded
        .authority
        .iter()
        .any(|r| r.rtype == RecordType::NSEC);
    let has_rrsig = decoded
        .authority
        .iter()
        .any(|r| r.rtype == RecordType::RRSIG);
    assert!(
        decoded.header.tc || (has_nsec && has_rrsig),
        "signed wildcard answer where NSEC closer match proof does not fit must set TC=1; got tc={} nsec={} rrsig={}",
        decoded.header.tc,
        has_nsec,
        has_rrsig
    );
}

/// F9 / M8: When a dropped optional RRset held the compression target of a kept
/// required record, re-encoding expands the kept record beyond the original estimate.
/// The refinement loop detects the expansion and drops trailing data to fit the limit,
/// preserving earlier kept records instead of losing them to fallback clear.
#[test]
fn refinement_loop_handles_compression_expansion() {
    let mut m = p_msg("q.example.com.", RecordType::A, Rcode::NoError);
    m.header.aa = false; // referral

    // Authority: delegation NS
    m.authority.push(p_rr(
        "example.com.",
        RecordType::NS,
        RData::NS(p_n("ns1.ext.net.")),
    ));

    // Additional 0: optional TXT establishing compression target
    let target = "long-target-expansion-label-abcdef-123456789.example.com.";
    m.additional.push(p_rr(target, RecordType::TXT, p_txt(10)));

    // Additional 1: required in-domain glue 1
    m.additional.push(p_rr(
        &format!("a.{target}"),
        RecordType::A,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    ));

    // Additional 2: required in-domain glue 2
    m.additional.push(p_rr(
        &format!("b.{target}"),
        RecordType::A,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2)),
    ));

    let wire_full = m.encode();

    let limit = 125;
    let mut wire = wire_full.clone();
    truncate_udp_response(&mut wire, limit, None);
    assert!(
        wire.len() <= limit,
        "truncated wire {} must fit limit {}",
        wire.len(),
        limit
    );
    let out = Message::decode(&wire).expect("truncated wire must decode");
    assert_eq!(
        out.authority.len(),
        1,
        "authority NS must be preserved by refinement loop"
    );
    assert_eq!(
        out.additional.len(),
        1,
        "first in-domain glue must be preserved by refinement loop"
    );
    assert!(
        out.header.tc,
        "cutting required glue during refinement must set TC=1"
    );
}
#[test]
fn f4_header_question_opt_exceeding_limit_sends_minimal_tc_without_cutting_bytes() {
    let mut m = p_msg(
        "long-query-name-that-is-quite-large.subdomain.example.com.",
        RecordType::A,
        Rcode::NoError,
    );
    m.answers.push(p_rr(
        "long-query-name-that-is-quite-large.subdomain.example.com.",
        RecordType::A,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    ));
    let opt = EdnsOpt {
        dnssec_ok: true,
        ..EdnsOpt::default()
    };
    m.edns = Some(opt.clone());
    let mut wire = m.encode();
    // 20 octets is smaller than Header (12) + Question (~60) + OPT (11)
    truncate_udp_response(&mut wire, 20, Some(&opt));
    let decoded =
        Message::decode(&wire).expect("minimal response must decode cleanly without corrupt bytes");
    assert!(decoded.header.tc, "TC must be set");
    assert_eq!(decoded.header.qd_count, 1, "Question kept");
    assert_eq!(decoded.header.an_count, 0);
    assert_eq!(decoded.header.ns_count, 0);
    assert_eq!(decoded.header.ar_count, 0);
    assert!(decoded.edns.is_none(), "OPT dropped when budget exceeded");
}

/// F5: Undecodable wire response keeps the largest whole-RR prefix that fits and sets TC=1.
#[test]
fn f5_undecodable_wire_response_keeps_largest_rr_prefix_and_sets_tc() {
    let mut m = p_msg("example.com.", RecordType::A, Rcode::NoError);
    m.answers.push(p_rr(
        "h1.example.com.",
        RecordType::A,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    ));
    m.answers.push(p_rr(
        "h2.example.com.",
        RecordType::A,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2)),
    ));
    m.answers.push(ResourceRecord {
        name: p_n("bad.example.com."),
        rtype: RecordType::SOA,
        rclass: RecordClass::IN,
        ttl: 300,
        rdata: RData::Raw {
            type_code: 6,
            data: vec![0x00, 0x00],
        },
    });
    let mut wire = m.encode();
    assert!(
        Message::decode(&wire).is_err(),
        "Message::decode must reject malformed SOA RDATA"
    );

    // Truncate to 65 octets (fits question + 1 answer A, but not both A records)
    truncate_udp_response(&mut wire, 65, None);

    assert_eq!(wire[2] & 0x02, 0x02, "TC bit must be set");
    let an_count = u16::from_be_bytes([wire[6], wire[7]]);
    assert_eq!(
        an_count, 1,
        "Largest whole-RR prefix that fits must be kept"
    );
    assert_eq!(u16::from_be_bytes([wire[8], wire[9]]), 0, "NS count zeroed");
    assert_eq!(
        u16::from_be_bytes([wire[10], wire[11]]),
        0,
        "AR count zeroed"
    );
}

/// F1: Truncation cost and deterministic encode count on probe P3 shapes.
#[test]
fn p3_truncation_cost_and_encode_count() {
    use super::TRUNCATE_ENCODE_COUNTER;
    use std::time::Instant;

    let mut m = p_msg("big.example.com.", RecordType::ANY, Rcode::NoError);
    m.answers.push(p_rr(
        "big.example.com.",
        RecordType::A,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    ));
    for i in 0..1500 {
        m.additional.push(p_rr(
            &format!("h{i}.example.com."),
            RecordType::TXT,
            p_txt(60),
        ));
    }
    let wire = m.encode();

    // Benchmark decode and encode baseline on the same build
    let t_dec = Instant::now();
    let _ = Message::decode(&wire).unwrap();
    let d_dec = t_dec.elapsed();

    let t_enc = Instant::now();
    let _ = m.encode();
    let d_enc = t_enc.elapsed();

    // 1. Truncate to 512
    TRUNCATE_ENCODE_COUNTER.with(|c| c.set(0));
    let mut w512 = wire.clone();
    let t0 = Instant::now();
    truncate_udp_response(&mut w512, 512, None);
    let d512 = t0.elapsed();
    let count512 = TRUNCATE_ENCODE_COUNTER.with(|c| c.get());
    assert!(
        count512 <= 3,
        "P3 (512 limit) must use <= 3 encodes, used {count512}"
    );
    assert!(w512.len() <= 512);
    assert!(
        d512 <= 3 * (d_dec + d_enc),
        "P3 truncation ({:.2}ms) must cost <= 3x (decode+encode = {:.2}ms)",
        d512.as_secs_f64() * 1e3,
        (d_dec + d_enc).as_secs_f64() * 1e3
    );

    // 2. Truncate to 65535
    TRUNCATE_ENCODE_COUNTER.with(|c| c.set(0));
    let mut w65 = wire.clone();
    let t1 = Instant::now();
    truncate_udp_response(&mut w65, 65535, None);
    let d65 = t1.elapsed();
    let count65 = TRUNCATE_ENCODE_COUNTER.with(|c| c.get());
    assert!(
        count65 <= 3,
        "P3 (65535 limit) must use <= 3 encodes, used {count65}"
    );
    assert!(w65.len() <= 65535);

    // 3. Stream response: 1500 answers to 65535
    let mut big = p_msg("big.example.com.", RecordType::ANY, Rcode::NoError);
    for i in 0..1500 {
        big.answers.push(p_rr(
            &format!("a{i}.example.com."),
            RecordType::TXT,
            p_txt(70),
        ));
    }
    let wire_big = big.encode();
    TRUNCATE_ENCODE_COUNTER.with(|c| c.set(0));
    let mut w_stream = wire_big.clone();
    let t2 = Instant::now();
    truncate_udp_response(&mut w_stream, 65535, None);
    let d_stream = t2.elapsed();
    let count_stream = TRUNCATE_ENCODE_COUNTER.with(|c| c.get());
    assert!(
        count_stream <= 3,
        "P3 (stream 65535) must use <= 3 encodes, used {count_stream}"
    );
    assert!(w_stream.len() <= 65535);

    eprintln!(
        "MEASUREMENT: P3-512={:.2}ms (encodes={count512}) P3-65535={:.2}ms (encodes={count65}) P3-stream={:.2}ms (encodes={count_stream})",
        d512.as_secs_f64() * 1e3,
        d65.as_secs_f64() * 1e3,
        d_stream.as_secs_f64() * 1e3,
    );
}
