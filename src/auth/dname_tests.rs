//! RFC 6672 DNAME on the authoritative path (AUTH-A-2). Each answer section
//! is compared byte for byte, record by record in uncompressed wire form,
//! against bytes written out here independently of the server's encoder.

use super::catalog::ZoneCatalog;
use super::engine::{AuthEngine, AuthResult};
use super::zone_parser::parse_zone_str;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::RecordType;
use crate::protocol::record::{RecordClass, ResourceRecord};

const LABEL_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LABEL_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LABEL_C: &str = "ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn zone_text() -> String {
    format!(
        "$TTL 300
@ SOA ns.example.com. admin.example.com. 1 3600 900 604800 300
@ NS ns.example.com.
ns A 192.0.2.53
d 600 DNAME target.example.net.
d 600 RRSIG DNAME 15 3 600 20280201000000 20280101000000 12345 example.com. AQID
i 600 DNAME inzone.example.com.
www.inzone A 192.0.2.80
alias.inzone CNAME www.inzone.example.com.
l1 DNAME l2.example.com.
l2 DNAME l1.example.com.
long DNAME {LABEL_A}.{LABEL_B}.{LABEL_C}.net.
"
    )
}

fn engine() -> AuthEngine {
    let origin = DnsName::from_str("example.com").unwrap();
    let zone = parse_zone_str(&zone_text(), &origin).unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    AuthEngine::new(catalog)
}

fn ask(qname: &str, qtype: RecordType, dnssec_ok: bool) -> Message {
    let AuthResult::Answer(message) = engine().query(
        &DnsName::from_str(qname).unwrap(),
        qtype,
        RecordClass::IN,
        dnssec_ok,
    ) else {
        panic!("{qname} is in the zone");
    };
    message
}

/// The answer section as the server encodes it, one uncompressed RR each.
fn answer_wire(message: &Message) -> Vec<Vec<u8>> {
    message
        .answers
        .iter()
        .map(|record: &ResourceRecord| {
            let mut wire = Vec::new();
            record.name.encode(&mut wire);
            wire.extend_from_slice(&u16::from(record.rtype).to_be_bytes());
            wire.extend_from_slice(&u16::from(record.rclass).to_be_bytes());
            wire.extend_from_slice(&record.ttl.to_be_bytes());
            let mut rdata = Vec::new();
            record.rdata.encode(&mut rdata);
            wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            wire.extend_from_slice(&rdata);
            wire
        })
        .collect()
}

/// RFC 1035 §3.1 name, written by hand.
fn name(dotted: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in dotted.trim_end_matches('.').split('.') {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// One IN-class RR in uncompressed wire form.
fn rr(owner: &str, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut wire = name(owner);
    wire.extend_from_slice(&rtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1]);
    wire.extend_from_slice(&ttl.to_be_bytes());
    wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    wire.extend_from_slice(rdata);
    wire
}

const DNAME: u16 = 39;
const CNAME: u16 = 5;
const A: u16 = 1;
const RRSIG: u16 = 46;

fn assert_authoritative(message: &Message, rcode: Rcode) {
    assert!(message.header.aa, "AA must be set");
    assert_eq!(message.header.rcode, rcode);
}

/// RFC 6672 §3.2 step C with an in-zone target: DNAME, the CNAME
/// synthesized with the DNAME TTL (§3.1), then the A at the substituted
/// name.
#[test]
fn rfc6672_name_below_a_dname_gets_the_dname_a_synthesized_cname_and_the_target() {
    let message = ask("www.i.example.com", RecordType::A, false);
    assert_authoritative(&message, Rcode::NoError);
    assert_eq!(
        answer_wire(&message),
        vec![
            rr("i.example.com", DNAME, 600, &name("inzone.example.com")),
            rr(
                "www.i.example.com",
                CNAME,
                600,
                &name("www.inzone.example.com")
            ),
            rr("www.inzone.example.com", A, 300, &[192, 0, 2, 80]),
        ]
    );
}

/// The restart after a DNAME continues through an in-zone CNAME, like the
/// RFC 1034 chain.
#[test]
fn rfc6672_dname_then_in_zone_cname_is_chased_to_the_final_rrset() {
    let message = ask("alias.i.example.com", RecordType::A, false);
    assert_authoritative(&message, Rcode::NoError);
    assert_eq!(
        answer_wire(&message),
        vec![
            rr("i.example.com", DNAME, 600, &name("inzone.example.com")),
            rr(
                "alias.i.example.com",
                CNAME,
                600,
                &name("alias.inzone.example.com")
            ),
            rr(
                "alias.inzone.example.com",
                CNAME,
                300,
                &name("www.inzone.example.com")
            ),
            rr("www.inzone.example.com", A, 300, &[192, 0, 2, 80]),
        ]
    );
}

/// A target outside the zone ends the answer with the synthesized CNAME:
/// the resolver follows it.
#[test]
fn rfc6672_out_of_zone_target_returns_the_dname_and_cname_only() {
    let message = ask("x.d.example.com", RecordType::A, false);
    assert_authoritative(&message, Rcode::NoError);
    assert_eq!(
        answer_wire(&message),
        vec![
            rr("d.example.com", DNAME, 600, &name("target.example.net")),
            rr("x.d.example.com", CNAME, 600, &name("x.target.example.net")),
        ]
    );
}

/// RFC 6672 §2.2: a substitution longer than 255 octets is YXDOMAIN, with
/// the DNAME in the answer and no CNAME.
#[test]
fn rfc6672_substitution_overflow_is_yxdomain_with_the_dname() {
    let qname = format!("{LABEL_A}.{LABEL_B}.long.example.com");
    let message = ask(&qname, RecordType::A, false);
    assert_authoritative(&message, Rcode::YxDomain);
    assert_eq!(
        answer_wire(&message),
        vec![rr(
            "long.example.com",
            DNAME,
            300,
            &name(&format!("{LABEL_A}.{LABEL_B}.{LABEL_C}.net"))
        )]
    );
}

/// The DNAME owner itself is not redirected (§2.3): QTYPE DNAME there is
/// an ordinary answer. Below the owner, QTYPE DNAME is substituted too.
#[test]
fn rfc6672_dname_query_at_the_owner_and_below_it() {
    let at_owner = ask("d.example.com", RecordType::DNAME, false);
    assert_authoritative(&at_owner, Rcode::NoError);
    assert_eq!(
        answer_wire(&at_owner),
        vec![rr("d.example.com", DNAME, 600, &name("target.example.net"))]
    );
    let below = ask("x.d.example.com", RecordType::DNAME, false);
    assert_authoritative(&below, Rcode::NoError);
    assert_eq!(
        answer_wire(&below),
        vec![
            rr("d.example.com", DNAME, 600, &name("target.example.net")),
            rr("x.d.example.com", CNAME, 600, &name("x.target.example.net")),
        ]
    );
}

/// RFC 6672 §3.2 step C restarts after the substitution whatever the QTYPE
/// ("Go back to step 1"). For QTYPE CNAME the restart finds the stored
/// CNAME at the substituted name and stops there: a stored CNAME is not
/// followed for QTYPE CNAME (RFC 1034 §4.3.2 step 3a).
#[test]
fn rfc6672_qtype_cname_below_a_dname_restarts_at_the_substituted_name() {
    let message = ask("alias.i.example.com", RecordType::CNAME, false);
    assert_authoritative(&message, Rcode::NoError);
    assert_eq!(
        answer_wire(&message),
        vec![
            rr("i.example.com", DNAME, 600, &name("inzone.example.com")),
            rr(
                "alias.i.example.com",
                CNAME,
                600,
                &name("alias.inzone.example.com")
            ),
            rr(
                "alias.inzone.example.com",
                CNAME,
                300,
                &name("www.inzone.example.com")
            ),
        ]
    );
}

/// RFC 6672 §3.1 and §5.3.1: with DO=1 the DNAME carries its stored RRSIG
/// and the synthesized CNAME is unsigned.
#[test]
fn rfc6672_dnssec_ok_adds_the_dname_signature_and_leaves_the_cname_unsigned() {
    let message = ask("x.d.example.com", RecordType::A, true);
    assert_authoritative(&message, Rcode::NoError);
    let mut signature = Vec::new();
    signature.extend_from_slice(&DNAME.to_be_bytes());
    signature.extend_from_slice(&[15, 3]);
    signature.extend_from_slice(&600u32.to_be_bytes());
    signature.extend_from_slice(&1_832_976_000u32.to_be_bytes()); // 2028-02-01
    signature.extend_from_slice(&1_830_297_600u32.to_be_bytes()); // 2028-01-01
    signature.extend_from_slice(&12345u16.to_be_bytes());
    signature.extend_from_slice(&name("example.com"));
    signature.extend_from_slice(&[1, 2, 3]);
    assert_eq!(
        answer_wire(&message),
        vec![
            rr("d.example.com", DNAME, 600, &name("target.example.net")),
            rr("x.d.example.com", CNAME, 600, &name("x.target.example.net")),
            rr("d.example.com", RRSIG, 600, &signature),
        ]
    );
}

/// Two DNAMEs pointing at each other: the visited-name bound of the chase
/// ends the answer after one turn instead of looping.
#[test]
fn rfc6672_dname_loop_ends_with_the_chain_collected_so_far() {
    let message = ask("x.l1.example.com", RecordType::A, false);
    assert_authoritative(&message, Rcode::NoError);
    assert_eq!(
        answer_wire(&message),
        vec![
            rr("l1.example.com", DNAME, 300, &name("l2.example.com")),
            rr("x.l1.example.com", CNAME, 300, &name("x.l2.example.com")),
            rr("l2.example.com", DNAME, 300, &name("l1.example.com")),
            rr("x.l2.example.com", CNAME, 300, &name("x.l1.example.com")),
        ]
    );
}

/// RFC 6672 §2.4 at zone-file load: data below a DNAME owner, a CNAME
/// beside a DNAME and a second DNAME at one owner are refused. Data at the
/// owner itself and an NSEC3 chain below an apex DNAME are accepted.
#[test]
fn rfc6672_zone_file_load_refuses_data_below_a_dname_owner() {
    let origin = DnsName::from_str("example.com").unwrap();
    let head = "$TTL 300\n@ SOA ns.example.com. admin.example.com. 1 3600 900 604800 300\n@ NS ns.example.com.\nns A 192.0.2.53\n";
    for (body, expected) in [
        (
            "d DNAME t.example.net.\nx.d A 192.0.2.1\n",
            "records cannot exist below a DNAME owner",
        ),
        (
            "d DNAME t.example.net.\ndeep.x.d TXT \"x\"\n",
            "records cannot exist below a DNAME owner",
        ),
        (
            "d DNAME t.example.net.\nd CNAME t.example.net.\n",
            "a CNAME cannot share its owner with a DNAME",
        ),
        (
            "d DNAME t.example.net.\nd DNAME u.example.net.\n",
            "an owner can hold only one DNAME record",
        ),
        (
            "sub NS ns1.sub.example.net.\nsub DNAME t.example.net.\n",
            "a DNAME cannot coexist with a non-apex NS record (RFC 6672 section 2.3)",
        ),
        (
            "*.wild DNAME t.example.net.\n",
            "a wildcard owner cannot hold a DNAME record (RFC 6672 section 3.3)",
        ),
    ] {
        let error = parse_zone_str(&format!("{head}{body}"), &origin)
            .expect_err(body)
            .to_string();
        assert!(error.contains(expected), "{body}: {error}");
    }
    let accepted = parse_zone_str(
        &format!("{head}d DNAME t.example.net.\nd TXT \"owner data is allowed\"\n"),
        &origin,
    );
    assert!(accepted.is_ok(), "{accepted:?}");

    let apex = "$TTL 300\n@ SOA ns.example.net. admin.example.net. 1 3600 900 604800 300\n@ NS ns.example.net.\n@ DNAME example.net.\n";
    let nsec3_owner = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom";
    let chain = format!(
        "{apex}{nsec3_owner} NSEC3 1 0 0 - {nsec3_owner} NS SOA\n{nsec3_owner} RRSIG NSEC3 15 3 300 20280201000000 20280101000000 12345 example.com. AQID\n"
    );
    let loaded = parse_zone_str(&chain, &origin);
    assert!(loaded.is_ok(), "{loaded:?}");
    let below_apex = parse_zone_str(&format!("{apex}www A 192.0.2.1\n"), &origin);
    assert!(below_apex.is_err());
}

/// A zone as a dynamic update leaves it: `text`, then a DNAME at `owner`.
fn zone_with_late_dname(text: &str, owner: &str) -> super::zone::Zone {
    let origin = DnsName::from_str("example.com").unwrap();
    let mut zone = parse_zone_str(
        &format!(
            "$TTL 300\n@ SOA ns.example.net. admin.example.com. 1 3600 900 604800 300\n@ NS ns.example.net.\n{text}"
        ),
        &origin,
    )
    .unwrap();
    let mut target = Vec::new();
    DnsName::from_str("new.example.net")
        .unwrap()
        .encode(&mut target);
    zone.add_record(ResourceRecord {
        name: DnsName::from_str(owner).unwrap(),
        rtype: RecordType::DNAME,
        rclass: RecordClass::IN,
        ttl: 300,
        rdata: crate::protocol::rdata::RData::Raw {
            type_code: DNAME,
            data: target,
        },
    })
    .unwrap();
    zone
}

/// RFC 6672 §2.4 and §5.2: data below a DNAME is in no response, not even as
/// the address of an MX or name server, and its DS and NS records give no
/// parent side for a child zone.
#[test]
fn rfc6672_data_below_a_dname_is_in_no_section_of_a_response() {
    let zone = zone_with_late_dname(
        "@ MX 10 mail.old\n@ MX 20 mail\nmail A 192.0.2.1\nmail.old A 192.0.2.2\n\
         sub NS ns.old\nsub NS ns.sub\nns.old A 192.0.2.3\nns.sub A 192.0.2.4\n\
         child.old NS ns.example.net.\nchild.old DS 1 15 2 \
         0000000000000000000000000000000000000000000000000000000000000000\n",
        "old.example.com",
    );
    zone.validate_for_serving().unwrap();
    assert!(zone.validate_nothing_below_dname().is_err());
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    let engine = AuthEngine::new(catalog);
    let ask = |qname: &str, qtype| {
        let AuthResult::Answer(message) = engine.query(
            &DnsName::from_str(qname).unwrap(),
            qtype,
            RecordClass::IN,
            false,
        ) else {
            panic!("{qname} is in the zone");
        };
        message
    };
    let owners = |message: &Message| -> Vec<String> {
        let section = message.additional.iter();
        section.map(|record| record.name.to_dotted()).collect()
    };
    let mx = ask("example.com", RecordType::MX);
    assert_eq!(mx.answers.len(), 2);
    assert_eq!(owners(&mx), ["mail.example.com."]);
    let referral = ask("x.sub.example.com", RecordType::A);
    assert_eq!(referral.authority.len(), 2);
    assert_eq!(owners(&referral), ["ns.sub.example.com."]);
    let ds = ask("child.old.example.com", RecordType::DS);
    assert_eq!(ds.answers[0].rtype, RecordType::DNAME);
    assert_eq!(ds.answers[1].rtype, RecordType::CNAME);
}

/// RFC 6672 §5.1: an SRV target is not below a DNAME. An SRV record that is
/// itself below one is never served, so its target does not matter.
#[test]
fn rfc6672_srv_records_are_checked_only_where_they_are_visible() {
    let hidden = zone_with_late_dname(
        "_sip._tcp.old SRV 1 1 5060 www.old\nwww.old A 192.0.2.1\n",
        "old.example.com",
    );
    assert!(hidden.validate_for_serving().is_ok());
    let visible = zone_with_late_dname(
        "_sip._tcp SRV 1 1 5060 www.old\nwww.old A 192.0.2.1\n",
        "old.example.com",
    );
    assert_eq!(
        visible.validate_for_serving().unwrap_err().to_string(),
        "SRV target is an alias"
    );
}

/// RFC 9460 §4.1 with RFC 6672 §5.2: a target below a DNAME brings the DNAME
/// and what it leads to, never the hidden records of the name itself.
#[test]
fn rfc9460_targets_below_a_dname_bring_no_hidden_records() {
    let zone = zone_with_late_dname(
        "svc HTTPS 1 www.old\nalias HTTPS 0 svc.old\nwww.old A 192.0.2.1\nsvc.old HTTPS 1 www.old\n",
        "old.example.com",
    );
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    let engine = AuthEngine::new(catalog);
    for name in ["svc.example.com", "alias.example.com"] {
        let name = DnsName::from_str(name).unwrap();
        let AuthResult::Answer(response) =
            engine.query(&name, RecordType::HTTPS, RecordClass::IN, false)
        else {
            panic!("expected an authoritative answer");
        };
        assert_eq!(response.answers.len(), 1);
        let types: Vec<_> = response.additional.iter().map(|rr| rr.rtype).collect();
        assert_eq!(types, [RecordType::DNAME, RecordType::CNAME], "{name}");
    }
}
