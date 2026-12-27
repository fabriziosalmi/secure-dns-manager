use super::*;

fn name(text: &str) -> DnsName {
    DnsName::from_str(text).unwrap()
}

fn record(owner: &str, rtype: RecordType, ttl: u32, rdata: RData) -> ResourceRecord {
    ResourceRecord {
        name: name(owner),
        rtype,
        rclass: RecordClass::IN,
        ttl,
        rdata,
    }
}

fn dname(owner: &str, target: &str, ttl: u32) -> ResourceRecord {
    let mut data = Vec::new();
    name(target).encode(&mut data);
    let rdata = RData::Raw {
        type_code: 39,
        data,
    };
    record(owner, RecordType::DNAME, ttl, rdata)
}

fn cname(owner: &str, target: &str, ttl: u32) -> ResourceRecord {
    record(owner, RecordType::CNAME, ttl, RData::CNAME(name(target)))
}

fn a(owner: &str) -> ResourceRecord {
    let address = "192.0.2.1".parse().unwrap();
    record(owner, RecordType::A, 60, RData::A(address))
}

fn completed(answers: Vec<ResourceRecord>, qname: &str) -> Message {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    let mut response = Message {
        header: Header {
            id: 0,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: false,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: answers.len() as u16,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![],
        answers,
        authority: vec![],
        additional: vec![],
        edns: None,
    };
    complete_dname_answer(&mut response, &name(qname));
    assert_eq!(
        usize::from(response.header.an_count),
        response.answers.len()
    );
    response
}

#[test]
fn rfc6672_chain_of_dnames_gets_every_cname_before_the_data() {
    let answers = vec![
        dname("one.test", "two.test", 50),
        dname("two.test", "three.test", 40),
        a("www.three.test"),
    ];
    assert_eq!(
        completed(answers, "www.one.test").answers,
        vec![
            dname("one.test", "two.test", 50),
            cname("www.one.test", "www.two.test", 50),
            dname("two.test", "three.test", 40),
            cname("www.two.test", "www.three.test", 40),
            a("www.three.test"),
        ]
    );
}

#[test]
fn rfc6672_only_the_synthesized_cname_takes_the_ttl_of_the_dname() {
    let answers = vec![
        cname("start.test", "www.one.test", 0),
        dname("one.test", "two.test", 50),
        cname("www.one.test", "www.two.test", 0),
    ];
    let response = completed(answers, "start.test");
    let ttls: Vec<_> = response.answers.iter().map(|record| record.ttl).collect();
    assert_eq!(ttls, [0, 50, 50]);
    // A target that the DNAME does not give is left to the validator.
    let forged = vec![
        dname("one.test", "two.test", 50),
        cname("www.one.test", "www.evil.test", 0),
    ];
    assert_eq!(completed(forged.clone(), "www.one.test").answers, forged);
}

#[test]
fn rfc6672_dname_is_not_applied_where_it_does_not_redirect() {
    for (answers, qname) in [
        // At the owner itself (§2.3), beside it, and beside data of the name.
        (vec![dname("one.test", "two.test", 50)], "one.test"),
        (vec![dname("one.test", "two.test", 50)], "www.other.test"),
        (
            vec![dname("one.test", "two.test", 50), a("www.one.test")],
            "www.one.test",
        ),
    ] {
        let response = completed(answers.clone(), qname);
        assert_eq!(response.answers, answers, "{qname}");
        assert_eq!(response.header.rcode, Rcode::NoError);
    }
}

#[test]
fn rfc6672_loops_end_and_overflow_is_yxdomain() {
    let looping = vec![
        dname("one.test", "two.test", 50),
        dname("two.test", "one.test", 50),
    ];
    assert_eq!(completed(looping, "www.one.test").answers.len(), 4);
    // Each turn makes the name longer.
    let growing = completed(vec![dname("one.test", "x.one.test", 50)], "www.one.test");
    assert!(growing.answers.len() <= MAX_ALIASES + 1);

    let long = format!("{}.{}.{}", "t".repeat(63), "u".repeat(63), "v".repeat(63));
    let qname = format!("{}.one.test", "h".repeat(63));
    let answers = vec![
        cname("start.test", &qname, 60),
        dname("one.test", &long, 50),
    ];
    assert!(dname_overflows(&answers, &name("start.test")));
    assert!(!dname_overflows(&answers, &name("h.one.test")));
    let response = completed(answers.clone(), "start.test");
    assert_eq!(response.header.rcode, Rcode::YxDomain);
    assert_eq!(response.answers, answers);
}
