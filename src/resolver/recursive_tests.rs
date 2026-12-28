use super::*;
use crate::resolver::dns64::Dns64Range;

#[test]
fn query_timeout_override_applies_before_resolver_is_shared() {
    let mut resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 3600),
        Vec::new(),
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    assert_eq!(resolver.inner.query_timeout, Duration::from_secs(5));
    resolver.set_query_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(resolver.inner.query_timeout, Duration::from_secs(30));

    let _shared = resolver.clone();
    assert!(resolver.set_query_timeout(Duration::from_secs(10)).is_err());
}

/// The chain primitives return the algorithm errors only for
/// authenticated DS or DNSKEY data, so they mean a provably insecure
/// zone (RFC 4035 section 5.2, RFC 6840 section 5.2, RFC 9905). Every
/// other chain failure is Bogus: nothing maps to Indeterminate.
#[test]
fn rfc9905_deprecated_signing_algorithms_map_to_insecure_status() {
    for insecure in [
        ChainValidationError::InsecureSigningAlgorithm,
        ChainValidationError::UnsupportedAlgorithm,
        ChainValidationError::UnsupportedDigest,
        ChainValidationError::InsecureDelegation,
    ] {
        assert_eq!(
            validation_status_for_chain_error(&insecure),
            ValidationStatus::Insecure,
            "{insecure:?}"
        );
    }
    for bogus in [
        ChainValidationError::NotDelegation,
        ChainValidationError::UnsupportedDenialProof,
        ChainValidationError::TrustAnchorState,
        ChainValidationError::MissingRrset,
        ChainValidationError::SignatureInvalid,
    ] {
        assert_eq!(
            validation_status_for_chain_error(&bogus),
            ValidationStatus::Bogus,
            "{bogus:?}"
        );
    }
    assert_eq!(
        validation_status_for_chain_error(&ChainValidationError::ValidationLimitExceeded),
        ValidationStatus::ValidationLimitExceeded
    );
}

/// RFC 4035 sections 4.3 and 5.5: after validation a CD=0 client may only
/// receive Secure or provably Insecure data (and the RFC 9276 NSEC3
/// iteration case, which is authenticated and served as insecure).
#[test]
fn only_secure_or_proven_insecure_states_are_served_after_validation() {
    for (status, servable) in [
        (ValidationStatus::Secure, true),
        (ValidationStatus::Insecure, true),
        (ValidationStatus::UnsupportedNsec3Iterations, true),
        (ValidationStatus::Indeterminate, false),
        (ValidationStatus::Bogus, false),
        (ValidationStatus::ValidationLimitExceeded, false),
    ] {
        assert_eq!(
            status.is_servable_after_validation(),
            servable,
            "{status:?}"
        );
    }
    assert_eq!(
        ValidationStatus::Insecure.worst(ValidationStatus::Bogus),
        ValidationStatus::Bogus
    );
    assert_eq!(
        ValidationStatus::Secure.worst(ValidationStatus::Insecure),
        ValidationStatus::Insecure
    );
}

#[tokio::test]
async fn resolver_advertises_recursion_when_forwarder_response_has_ra_clear() {
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
        let mut response = Message::decode(&packet[..len]).unwrap();
        response.header.qr = true;
        response.header.ra = false;
        upstream.send_to(&response.encode(), peer).await.unwrap();
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 3600),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve(
            &DnsName::from_str("delegated.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;

    assert!(
        response.header.ra,
        "RA reports this resolver's capability, not the upstream bit"
    );
    server.await.unwrap();
}

#[test]
fn rfc4035_no_do_strips_authentication_but_keeps_explicit_dnssec_qtype() {
    let name = DnsName::from_str("example.com.").unwrap();
    let mut response = Message::decode(&[0; 12]).unwrap();
    response.header.id = 0x1234;
    response.answers = vec![
        ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.1".parse().unwrap()),
        },
        ResourceRecord {
            name: name.clone(),
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: vec![0; 18],
            },
        },
    ];
    response.authority.push(ResourceRecord {
        name: name.clone(),
        rtype: RecordType::NSEC,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data: vec![0],
        },
    });
    // RFC 3225 §3: ANY asks for the signature, not for the denial proof.
    let mut any = response.clone();
    strip_authenticating_dnssec_rrs(&mut any, RecordType::ANY);
    assert_eq!((any.answers.len(), any.authority.len()), (2, 0));

    strip_authenticating_dnssec_rrs(&mut response, RecordType::A);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.authority.len(), 0);
    assert_eq!(response.header.an_count, 1);
    assert_eq!(response.header.ns_count, 0);

    let mut explicit_rrsig = Message::decode(&[0; 12]).unwrap();
    explicit_rrsig.header.id = 0x1235;
    explicit_rrsig.answers.push(ResourceRecord {
        name,
        rtype: RecordType::RRSIG,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data: vec![0; 18],
        },
    });
    strip_authenticating_dnssec_rrs(&mut explicit_rrsig, RecordType::RRSIG);
    assert_eq!(explicit_rrsig.answers.len(), 1);
    assert_eq!(explicit_rrsig.header.an_count, 1);
}

#[tokio::test]
async fn dnssec_chain_material_uses_configured_forwarder_with_do_and_cd() {
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut packet))
                .await
                .expect("DNSSEC material query reaches configured forwarder")
                .unwrap();
        let query = Message::decode(&packet[..len]).unwrap();
        assert!(query.header.cd, "forwarder query asks for unchecked data");
        assert!(query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok));
        assert_eq!(query.questions[0].name, DnsName::root());
        assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
        let mut response = query;
        response.header.qr = true;
        response.header.ra = true;
        upstream.send_to(&response.encode(), peer).await.unwrap();
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 3600),
        vec![upstream_addr],
        5,
        DnssecValidator::new(true),
        false,
        30,
    );
    let response = resolver
        .fetch_dnssec_material(&DnsName::root(), RecordType::DNSKEY)
        .await
        .unwrap();
    assert!(response.header.qr);
    server.await.unwrap();
}

/// How a fake forwarder degrades the DNSSEC data of a signed hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForwarderDnssecShape {
    /// Every RRSIG is returned: the chain validates.
    Signed,
    /// Every RRSIG is removed, as a DNSSEC-oblivious forwarder does
    /// (measured: Docker's embedded DNS under OrbStack).
    StripsSignatures,
    /// DNSKEY and DS queries are answered REFUSED.
    RefusesChainQueries,
    /// Only the parent's RRSIG over the child DS RRset is removed.
    StripsDsSignature,
    /// The chain is served intact, but the address query is answered
    /// SERVFAIL with AA, RA and AD set, as the measured intercepting path
    /// answers it.
    ServfailWithAd,
}

/// Resolve www.example. A through a fake forwarder serving a signed
/// root -> example. hierarchy in the given shape. A fresh resolver is used
/// for each query so the CD answer cannot come from the validated cache.
async fn resolve_through_forwarder_shape(
    shape: ForwarderDnssecShape,
    checking_disabled: bool,
) -> Message {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::Question;
    use std::collections::HashMap;
    use tokio::net::UdpSocket;

    let now = unix_time().unwrap();
    let root = DnsName::root();
    let example = DnsName::from_str("example").unwrap();
    let www = DnsName::from_str("www.example").unwrap();
    let (root_key, root_pair) = test_dnskey_pair(91, 257);
    let (example_key, example_pair) = test_dnskey_pair(92, 257);

    let mut fixtures: HashMap<(DnsName, RecordType), Vec<ResourceRecord>> = HashMap::new();
    let root_keys = vec![test_dnskey_record(&root, &root_key)];
    let mut root_answer = root_keys.clone();
    root_answer.push(test_sign_rrset(
        &root_keys, &root, &root_key, &root_pair, now,
    ));
    fixtures.insert((root.clone(), RecordType::DNSKEY), root_answer);
    let example_ds = vec![test_ds_record(&example, &example_key)];
    let mut ds_answer = example_ds.clone();
    if shape != ForwarderDnssecShape::StripsDsSignature {
        ds_answer.push(test_sign_rrset(
            &example_ds,
            &root,
            &root_key,
            &root_pair,
            now,
        ));
    }
    fixtures.insert((example.clone(), RecordType::DS), ds_answer);
    let example_keys = vec![test_dnskey_record(&example, &example_key)];
    let mut example_key_answer = example_keys.clone();
    example_key_answer.push(test_sign_rrset(
        &example_keys,
        &example,
        &example_key,
        &example_pair,
        now,
    ));
    fixtures.insert((example.clone(), RecordType::DNSKEY), example_key_answer);
    let address = vec![ResourceRecord {
        name: www.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A("192.0.2.80".parse().unwrap()),
    }];
    let mut address_answer = address.clone();
    address_answer.push(test_sign_rrset(
        &address,
        &example,
        &example_key,
        &example_pair,
        now,
    ));
    fixtures.insert((www.clone(), RecordType::A), address_answer);

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = udp.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            let question = query.questions.first().unwrap().clone();
            let refused = shape == ForwarderDnssecShape::RefusesChainQueries
                && matches!(question.qtype, RecordType::DNSKEY | RecordType::DS);
            let servfail_with_ad =
                shape == ForwarderDnssecShape::ServfailWithAd && question.qtype == RecordType::A;
            let mut answers = if refused || servfail_with_ad {
                Vec::new()
            } else {
                fixtures
                    .get(&(question.name.clone(), question.qtype))
                    .cloned()
                    .unwrap_or_default()
            };
            if shape == ForwarderDnssecShape::StripsSignatures {
                answers.retain(|record| record.rtype != RecordType::RRSIG);
            }
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: servfail_with_ad,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: servfail_with_ad,
                    cd: query.header.cd,
                    rcode: if refused {
                        Rcode::Refused
                    } else if servfail_with_ad {
                        Rcode::ServFail
                    } else {
                        Rcode::NoError
                    },
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: question.name,
                    qtype: question.qtype,
                    qclass: question.qclass,
                }],
                answers,
                authority: vec![],
                additional: vec![],
                // A stripping forwarder does not echo DO either.
                edns: None,
            };
            udp.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let mut resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![server],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.trust_anchors = vec![test_root_anchor(&root_key)];
    let response = resolver
        .resolve(&www, RecordType::A, RecordClass::IN, checking_disabled)
        .await;
    upstream.abort();
    response
}

#[tokio::test]
async fn validating_forwarder_mode_authenticates_a_fully_signed_chain() {
    let response = resolve_through_forwarder_shape(ForwarderDnssecShape::Signed, false).await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(response.header.ad, "the fixture chain must validate");
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::A)
    );
}

/// RFC 4035 section 5: below a configured trust anchor, DNSSEC data the
/// path does not deliver makes the answer Bogus, and section 5.5 requires
/// SERVFAIL for a recursive query. Serving it without AD would let a
/// stripping or refusing path bypass validation. CD still answers.
async fn assert_forwarder_shape_fails_closed(shape: ForwarderDnssecShape) {
    let response = resolve_through_forwarder_shape(shape, false).await;
    assert_eq!(
        response.header.rcode,
        Rcode::ServFail,
        "{shape:?}: an answer that cannot be validated must not be served"
    );
    assert!(!response.header.ad, "{shape:?}");
    assert!(response.answers.is_empty(), "{shape:?}");

    // CD asks the resolver not to validate (RFC 4035 section 3.2.2), so
    // the same path still answers.
    let unchecked = resolve_through_forwarder_shape(shape, true).await;
    assert_eq!(unchecked.header.rcode, Rcode::NoError, "{shape:?} with CD");
    assert!(!unchecked.header.ad, "{shape:?} with CD");
    assert!(
        unchecked
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::A),
        "{shape:?} with CD"
    );
}

#[tokio::test]
async fn validating_resolver_fails_closed_when_forwarder_strips_signatures() {
    assert_forwarder_shape_fails_closed(ForwarderDnssecShape::StripsSignatures).await;
}

#[tokio::test]
async fn validating_resolver_fails_closed_when_forwarder_refuses_chain_queries() {
    assert_forwarder_shape_fails_closed(ForwarderDnssecShape::RefusesChainQueries).await;
}

#[tokio::test]
async fn validating_resolver_fails_closed_when_ds_signature_is_missing() {
    assert_forwarder_shape_fails_closed(ForwarderDnssecShape::StripsDsSignature).await;
}

/// RFC 4035 section 3.2.3: AD may be set only when every answer and
/// authority RRset was validated as Secure. A relayed upstream SERVFAIL
/// was validated as nothing, so its AD bit must not reach the client,
/// with or without CD; the same harness still sets AD on a Secure answer.
#[tokio::test]
async fn rfc4035_relayed_upstream_servfail_with_ad_reaches_the_client_with_ad_clear() {
    for checking_disabled in [false, true] {
        let relayed = resolve_through_forwarder_shape(
            ForwarderDnssecShape::ServfailWithAd,
            checking_disabled,
        )
        .await;
        assert_eq!(
            relayed.header.rcode,
            Rcode::ServFail,
            "cd={checking_disabled}"
        );
        assert!(
            !relayed.header.ad,
            "cd={checking_disabled}: an unvalidated SERVFAIL must not carry AD"
        );
        assert!(!relayed.header.aa, "cd={checking_disabled}");
        assert!(relayed.answers.is_empty(), "cd={checking_disabled}");
    }

    let secure = resolve_through_forwarder_shape(ForwarderDnssecShape::Signed, false).await;
    assert_eq!(secure.header.rcode, Rcode::NoError);
    assert!(secure.header.ad, "a validated Secure answer keeps AD");
}

/// The measured case: in iterative mode a network interceptor answered
/// the root queries with SERVFAIL and AA, RA and AD set, and the client
/// saw SERVFAIL with AD. The iterator returns that response as final, so
/// the resolver relays it; AD must be clear whether or not it validates.
#[tokio::test]
async fn rfc4035_iterative_servfail_with_ad_from_an_intercepting_root_is_relayed_without_ad() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use tokio::net::UdpSocket;

    for validate in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let root = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let seen = queries.clone();
        let interceptor = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: query.header.rd,
                        ra: true,
                        ad: true,
                        cd: query.header.cd,
                        rcode: Rcode::ServFail,
                        qd_count: query.questions.len() as u16,
                        an_count: 0,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: query.questions,
                    answers: vec![],
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let mut resolver = Resolver::new(
            CacheStore::new(32, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(validate),
            true,
            30,
        );
        Arc::get_mut(&mut resolver.inner).unwrap().root_hints = vec![root];
        let response = resolver
            .resolve(
                &DnsName::from_str("www.example.com.").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        interceptor.abort();

        assert!(
            queries.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "validate={validate}: the query must reach the fake root"
        );
        assert_eq!(
            response.header.rcode,
            Rcode::ServFail,
            "validate={validate}"
        );
        assert!(
            !response.header.ad,
            "validate={validate}: the relayed SERVFAIL must not carry AD"
        );
        assert!(!response.header.aa, "validate={validate}");
    }
}

#[tokio::test]
async fn rfc2308_negative_cache_uses_name_scope_and_bounded_soa_ttl() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SoaData;
    use crate::protocol::record::Question;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_queries = Arc::new(AtomicUsize::new(0));
    let server_queries = upstream_queries.clone();
    let upstream_server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        if let Ok(Ok((len, peer))) =
            tokio::time::timeout(Duration::from_millis(300), upstream.recv_from(&mut packet)).await
        {
            let mut response = Message::decode(&packet[..len]).unwrap();
            response.header.qr = true;
            response.header.ra = true;
            response.header.rcode = Rcode::ServFail;
            response.header.an_count = 0;
            response.header.ns_count = 0;
            response.answers.clear();
            response.authority.clear();
            upstream.send_to(&response.encode(), peer).await.unwrap();
            server_queries.fetch_add(1, Ordering::SeqCst);
        }
        server_queries.load(Ordering::SeqCst)
    });

    let cache = CacheStore::new(16, 60, 3600, 3600);
    let resolver = Resolver::new(
        cache.clone(),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let make_response = |name: &DnsName, rcode: Rcode, soa: Option<(u32, u32)>| {
        let authority = soa
            .map(|(soa_ttl, minimum)| {
                vec![ResourceRecord {
                    name: name.clone(),
                    rtype: RecordType::SOA,
                    rclass: RecordClass::IN,
                    ttl: soa_ttl,
                    rdata: RData::SOA(SoaData {
                        mname: DnsName::from_str("ns.example.test").unwrap(),
                        rname: DnsName::from_str("hostmaster.example.test").unwrap(),
                        serial: 1,
                        refresh: 3600,
                        retry: 900,
                        expire: 604800,
                        minimum,
                    }),
                }]
            })
            .unwrap_or_default();
        Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode,
                qd_count: 1,
                an_count: 0,
                ns_count: authority.len() as u16,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![],
            authority,
            additional: vec![],
            edns: None,
        }
    };
    let cache_negative = |name: &str, rcode: Rcode, soa: Option<(u32, u32)>| {
        let name = DnsName::from_str(name).unwrap();
        let key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
        resolver.cache_response(
            &key,
            &make_response(&name, rcode, soa),
            ValidationStatus::Insecure,
            false,
        );
        (name, key)
    };

    let absent_name = DnsName::from_str("absent.example.test").unwrap();
    let prior_aaaa = CacheKey::new(absent_name.clone(), RecordType::AAAA, RecordClass::IN);
    cache.insert(
        prior_aaaa.clone(),
        CacheEntry::new(
            vec![ResourceRecord {
                name: absent_name.clone(),
                rtype: RecordType::AAAA,
                rclass: RecordClass::IN,
                ttl: 600,
                rdata: RData::AAAA("2001:db8::1".parse().unwrap()),
            }],
            vec![],
            vec![],
            600,
            false,
            Rcode::NoError,
        ),
    );
    cache_negative("absent.example.test", Rcode::NxDomain, Some((900, 300)));
    assert!(cache.lookup_internal(&prior_aaaa).is_none());
    let name_error_key = CacheKey::nxdomain(absent_name.clone(), RecordClass::IN);
    assert_eq!(
        cache.lookup_internal(&name_error_key).unwrap().original_ttl,
        300,
        "negative TTL must be bounded by SOA.MINIMUM"
    );
    let other_type = resolver
        .resolve(&absent_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(other_type.header.rcode, Rcode::NxDomain);
    assert_eq!(other_type.questions[0].qtype, RecordType::AAAA);

    let nodata_name = DnsName::from_str("nodata.example.test").unwrap();
    cache_negative("nodata.example.test", Rcode::NxDomain, Some((900, 300)));
    let (_, short_soa_ttl) =
        cache_negative("nodata.example.test", Rcode::NoError, Some((100, 300)));
    assert!(
        cache
            .lookup_internal(&CacheKey::nxdomain(nodata_name.clone(), RecordClass::IN))
            .is_none()
    );
    assert_eq!(
        cache.lookup_internal(&short_soa_ttl).unwrap().original_ttl,
        100,
        "negative TTL must also be bounded by the SOA RR TTL"
    );
    let other_type_nodata = resolver
        .resolve(&nodata_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(other_type_nodata.header.rcode, Rcode::ServFail);

    let (_, no_soa) = cache_negative("no-soa.example.test", Rcode::NxDomain, None);
    assert!(cache.lookup_internal(&no_soa).is_none());

    let (_, zero_ttl) = cache_negative("zero-ttl.example.test", Rcode::NxDomain, Some((0, 300)));
    assert!(cache.lookup_internal(&zero_ttl).is_none());
    assert_eq!(cache.stats().entries, 2);
    assert_eq!(
        upstream_server.await.unwrap(),
        1,
        "NXDOMAIN is reusable across QTYPEs, while NODATA triggers its own lookup"
    );
}

#[tokio::test]
async fn rfc2308_negative_cache_ages_authority_soa_ttl_on_cache_hit() {
    use crate::protocol::rdata::SoaData;

    // Prediction: an NXDOMAIN cached for 300 seconds and queried again
    // after 123 seconds is returned with the same Authority SOA and a TTL
    // no greater than 177 seconds. A client must not restart the negative
    // caching lifetime when it receives a cached answer.
    let qname = DnsName::from_str("missing.example.test").unwrap();
    let zone = DnsName::from_str("example.test").unwrap();
    let cache = CacheStore::new(16, 60, 3600, 3600);
    let key = CacheKey::nxdomain(qname.clone(), RecordClass::IN);
    let soa = ResourceRecord {
        name: zone.clone(),
        rtype: RecordType::SOA,
        rclass: RecordClass::IN,
        ttl: 3600,
        rdata: RData::SOA(SoaData {
            mname: DnsName::from_str("ns.example.test").unwrap(),
            rname: DnsName::from_str("hostmaster.example.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        }),
    };
    let mut entry = CacheEntry::new(
        vec![],
        vec![soa.clone()],
        vec![],
        300,
        true,
        Rcode::NxDomain,
    );
    entry.inserted_at = Instant::now() - Duration::from_secs(123);
    cache.insert_preserving_ttl(key, entry);

    let resolver = Resolver::new(
        cache.clone(),
        vec![],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve(&qname, RecordType::A, RecordClass::IN, false)
        .await;

    assert_eq!(response.header.rcode, Rcode::NxDomain);
    assert_eq!(response.questions.len(), 1);
    assert_eq!(response.questions[0].name, qname);
    assert_eq!(response.authority.len(), 1);
    assert_eq!(response.authority[0].name, zone);
    assert_eq!(response.authority[0].rtype, RecordType::SOA);
    assert_eq!(response.authority[0].rdata, soa.rdata);
    assert!(
        (176..=177).contains(&response.authority[0].ttl),
        "cached negative SOA TTL must age from 300 seconds; got {}",
        response.authority[0].ttl
    );
}

#[tokio::test]
#[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
async fn rfc2308_bind_authority_interop_preserves_nxdomain_and_nodata_scope() {
    let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
        .expect("set by the pinned BIND RFC 2308 harness")
        .parse()
        .expect("BIND authority address is a SocketAddr");
    let cache = CacheStore::new(64, 1, 3600, 300);
    let resolver = Resolver::new(
        cache.clone(),
        vec![address],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let absent = DnsName::from_str("missing-negative-cache.test").unwrap();
    let nxdomain = resolver
        .resolve(&absent, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(nxdomain.header.rcode, Rcode::NxDomain);
    assert!(
        nxdomain
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    let nxdomain_other_qtype = resolver
        .resolve(&absent, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(nxdomain_other_qtype.header.rcode, Rcode::NxDomain);
    assert_eq!(nxdomain_other_qtype.questions[0].qtype, RecordType::AAAA);
    assert!(
        cache
            .lookup_internal(&CacheKey::nxdomain(absent, RecordClass::IN))
            .is_some()
    );

    let existing = DnsName::from_str("owner-with-a.test").unwrap();
    let nodata_aaaa = resolver
        .resolve(&existing, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(nodata_aaaa.header.rcode, Rcode::NoError);
    assert!(nodata_aaaa.answers.is_empty());
    assert!(
        nodata_aaaa
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    let nodata_txt = resolver
        .resolve(&existing, RecordType::TXT, RecordClass::IN, false)
        .await;
    assert_eq!(nodata_txt.header.rcode, Rcode::NoError);
    assert!(nodata_txt.answers.is_empty());
    assert!(
        nodata_txt
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    assert!(
        cache
            .lookup_internal(&CacheKey::new(
                existing.clone(),
                RecordType::AAAA,
                RecordClass::IN
            ))
            .is_some()
    );
    assert!(
        cache
            .lookup_internal(&CacheKey::new(existing, RecordType::TXT, RecordClass::IN))
            .is_some()
    );
}

#[tokio::test]
#[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
async fn rfc2308_unbound_cname_negative_interop_preserves_terminal_cache_scope() {
    let address: SocketAddr = std::env::var("RDNS_RFC2308_UNBOUND_RECURSOR")
        .expect("set by the pinned Unbound/BIND RFC 2308 harness")
        .parse()
        .expect("Unbound address is a SocketAddr");
    let cache = CacheStore::new(64, 1, 3600, 300);
    let resolver = Resolver::new(
        cache.clone(),
        vec![address],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );

    let nx_alias = DnsName::from_str("alias-nxdomain.test").unwrap();
    let nx_target = DnsName::from_str("missing-cname-target.test").unwrap();
    let nx_response = resolver
        .resolve(&nx_alias, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(nx_response.header.rcode, Rcode::NxDomain);
    assert!(
        nx_response
            .answers
            .iter()
            .any(|rr| { rr.name == nx_alias && rr.rtype == RecordType::CNAME })
    );
    assert!(
        nx_response
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    let alias_key = CacheKey::new(nx_alias.clone(), RecordType::A, RecordClass::IN);
    let alias_entry = cache.lookup_internal(&alias_key).unwrap();
    assert_eq!(alias_entry.negative_rcode, Rcode::NxDomain);
    assert!(
        cache
            .lookup_internal(&CacheKey::nxdomain(nx_target.clone(), RecordClass::IN))
            .is_some()
    );
    assert!(
        cache
            .lookup_internal(&CacheKey::nxdomain(nx_alias.clone(), RecordClass::IN))
            .is_none()
    );
    let nx_other_type = resolver
        .resolve(&nx_target, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(nx_other_type.header.rcode, Rcode::NxDomain);

    let nodata_alias = DnsName::from_str("alias-nodata.test").unwrap();
    let nodata_target = DnsName::from_str("owner-with-a.test").unwrap();
    let nodata_response = resolver
        .resolve(&nodata_alias, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(nodata_response.header.rcode, Rcode::NoError);
    assert!(
        nodata_response
            .answers
            .iter()
            .any(|rr| { rr.name == nodata_alias && rr.rtype == RecordType::CNAME })
    );
    assert!(
        nodata_response
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    let target_aaaa = CacheKey::new(nodata_target.clone(), RecordType::AAAA, RecordClass::IN);
    assert!(cache.lookup_internal(&target_aaaa).is_some());
    assert!(
        cache
            .lookup_internal(&CacheKey::new(
                nodata_target.clone(),
                RecordType::TXT,
                RecordClass::IN
            ))
            .is_none()
    );
    let nodata_other_type = resolver
        .resolve(&nodata_target, RecordType::TXT, RecordClass::IN, false)
        .await;
    assert_eq!(nodata_other_type.header.rcode, Rcode::NoError);
    assert!(nodata_other_type.answers.is_empty());
    assert!(
        cache
            .lookup_internal(&CacheKey::new(
                nodata_target,
                RecordType::TXT,
                RecordClass::IN
            ))
            .is_some()
    );
}

#[tokio::test]
#[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
async fn rfc8767_bind_refused_answer_serves_stale() {
    use std::net::Ipv4Addr;

    let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
        .expect("set by the pinned BIND authority harness")
        .parse()
        .expect("BIND authority address is a SocketAddr");
    let cache = CacheStore::new(16, 1, 3600, 300);
    cache.set_stale_window(60);
    let name = DnsName::from_str("refused.other").unwrap();
    let stale_record = ResourceRecord {
        name: name.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 222)),
    };
    let mut stale_entry = CacheEntry::new(
        vec![stale_record],
        vec![],
        vec![],
        60,
        false,
        Rcode::NoError,
    );
    stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
    cache.insert(
        CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
        stale_entry,
    );
    let resolver = Resolver::new(
        cache,
        vec![address],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );

    let response = resolver
        .resolve(&name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].ttl, 30);
    assert_eq!(
        response.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 222))
    );
}

#[tokio::test]
#[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
async fn rfc8767_bind_nxdomain_replaces_prior_stale_answer() {
    use std::net::Ipv4Addr;

    let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
        .expect("set by the pinned BIND authority harness")
        .parse()
        .expect("BIND authority address is a SocketAddr");
    let cache = CacheStore::new(16, 1, 3600, 300);
    cache.set_stale_window(60);
    let name = DnsName::from_str("missing-negative-cache.test").unwrap();
    let stale_record = ResourceRecord {
        name: name.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 221)),
    };
    let mut stale_entry = CacheEntry::new(
        vec![stale_record],
        vec![],
        vec![],
        60,
        false,
        Rcode::NoError,
    );
    stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
    let stale_key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
    cache.insert(stale_key.clone(), stale_entry);
    let resolver = Resolver::new(
        cache.clone(),
        vec![address],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );

    let response = resolver
        .resolve(&name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(response.header.rcode, Rcode::NxDomain);
    assert!(response.answers.is_empty());
    assert!(
        response
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    assert!(cache.lookup_stale(&stale_key).is_none());
    assert!(
        cache
            .lookup_internal(&CacheKey::nxdomain(name.clone(), RecordClass::IN))
            .is_some()
    );
    let other_qtype = resolver
        .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(other_qtype.header.rcode, Rcode::NxDomain);
    assert_eq!(other_qtype.questions[0].qtype, RecordType::AAAA);
}

#[tokio::test]
#[ignore = "run with tests/conformance/rfc2308-bind-interop.sh"]
async fn rfc8767_bind_nodata_replaces_prior_stale_answer() {
    let address: SocketAddr = std::env::var("RDNS_RFC2308_BIND_AUTHORITY")
        .expect("set by the pinned BIND authority harness")
        .parse()
        .expect("BIND authority address is a SocketAddr");
    let cache = CacheStore::new(16, 1, 3600, 300);
    cache.set_stale_window(60);
    let name = DnsName::from_str("owner-with-a.test").unwrap();
    let stale_record = ResourceRecord {
        name: name.clone(),
        rtype: RecordType::AAAA,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::AAAA("2001:db8::221".parse().unwrap()),
    };
    let mut stale_entry = CacheEntry::new(
        vec![stale_record],
        vec![],
        vec![],
        60,
        false,
        Rcode::NoError,
    );
    stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
    let stale_key = CacheKey::new(name.clone(), RecordType::AAAA, RecordClass::IN);
    cache.insert(stale_key.clone(), stale_entry);
    let resolver = Resolver::new(
        cache.clone(),
        vec![address],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );

    let nodata = resolver
        .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(nodata.header.rcode, Rcode::NoError);
    assert!(nodata.answers.is_empty());
    assert!(
        nodata
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    assert!(cache.lookup_stale(&stale_key).is_none());
    assert!(cache.lookup_internal(&stale_key).is_some());

    let other_qtype = resolver
        .resolve(&name, RecordType::TXT, RecordClass::IN, false)
        .await;
    assert_eq!(other_qtype.header.rcode, Rcode::NoError);
    assert!(other_qtype.answers.is_empty());
    assert_eq!(other_qtype.questions[0].qtype, RecordType::TXT);
    assert!(
        cache
            .lookup_internal(&CacheKey::new(name, RecordType::TXT, RecordClass::IN))
            .is_some()
    );
}

#[tokio::test]
async fn rfc2308_cname_terminal_negatives_are_cached_under_the_final_qname() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SoaData;
    use crate::protocol::record::Question;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_queries = Arc::new(AtomicUsize::new(0));
    let server_queries = upstream_queries.clone();
    let upstream_server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        if let Ok(Ok((len, peer))) =
            tokio::time::timeout(Duration::from_millis(300), upstream.recv_from(&mut packet)).await
        {
            let mut response = Message::decode(&packet[..len]).unwrap();
            response.header.qr = true;
            response.header.ra = true;
            response.header.rcode = Rcode::ServFail;
            response.header.an_count = 0;
            response.header.ns_count = 0;
            response.answers.clear();
            response.authority.clear();
            upstream.send_to(&response.encode(), peer).await.unwrap();
            server_queries.fetch_add(1, Ordering::SeqCst);
        }
        server_queries.load(Ordering::SeqCst)
    });

    let cache = CacheStore::new(64, 1, 3600, 3600);
    let resolver = Resolver::new(
        cache.clone(),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let make_cname_negative =
        |alias: &DnsName, target: &DnsName, qtype: RecordType, rcode: Rcode| {
            let soa_owner = DnsName::from_str("test").unwrap();
            Message {
                header: Header {
                    id: 1,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: true,
                    ra: true,
                    ad: false,
                    cd: false,
                    rcode,
                    qd_count: 1,
                    an_count: 1,
                    ns_count: 1,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: alias.clone(),
                    qtype,
                    qclass: RecordClass::IN,
                }],
                answers: vec![ResourceRecord {
                    name: alias.clone(),
                    rtype: RecordType::CNAME,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::CNAME(target.clone()),
                }],
                authority: vec![ResourceRecord {
                    name: soa_owner,
                    rtype: RecordType::SOA,
                    rclass: RecordClass::IN,
                    ttl: 900,
                    rdata: RData::SOA(SoaData {
                        mname: DnsName::from_str("ns.test").unwrap(),
                        rname: DnsName::from_str("hostmaster.test").unwrap(),
                        serial: 1,
                        refresh: 3600,
                        retry: 900,
                        expire: 604800,
                        minimum: 300,
                    }),
                }],
                additional: vec![],
                edns: None,
            }
        };

    let alias_nxdomain = DnsName::from_str("alias.example.test").unwrap();
    let target_nxdomain = DnsName::from_str("missing.other.test").unwrap();
    let alias_nxdomain_key = CacheKey::new(alias_nxdomain.clone(), RecordType::A, RecordClass::IN);
    resolver.cache_response(
        &alias_nxdomain_key,
        &make_cname_negative(
            &alias_nxdomain,
            &target_nxdomain,
            RecordType::A,
            Rcode::NxDomain,
        ),
        ValidationStatus::Insecure,
        false,
    );
    let alias_entry = cache.lookup_internal(&alias_nxdomain_key).unwrap();
    assert_eq!(alias_entry.negative_rcode, Rcode::NxDomain);
    assert_eq!(alias_entry.answers.len(), 1);
    assert_eq!(
        alias_entry.authority[0].name,
        DnsName::from_str("test").unwrap()
    );
    assert!(
        cache
            .lookup_internal(&CacheKey::nxdomain(alias_nxdomain.clone(), RecordClass::IN,))
            .is_none()
    );
    let target_nxdomain_key = CacheKey::nxdomain(target_nxdomain.clone(), RecordClass::IN);
    let target_nxdomain_entry = cache.lookup_internal(&target_nxdomain_key).unwrap();
    assert!(target_nxdomain_entry.answers.is_empty());
    assert_eq!(target_nxdomain_entry.original_ttl, 300);
    let alias_nxdomain_response = resolver
        .resolve(&alias_nxdomain, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(alias_nxdomain_response.header.rcode, Rcode::NxDomain);
    assert_eq!(alias_nxdomain_response.answers.len(), 1);
    assert_eq!(alias_nxdomain_response.answers[0].rtype, RecordType::CNAME);
    assert_eq!(alias_nxdomain_response.authority.len(), 1);
    let target_nxdomain_response = resolver
        .resolve(&target_nxdomain, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(target_nxdomain_response.header.rcode, Rcode::NxDomain);

    let alias_nodata = DnsName::from_str("v4-only.example.test").unwrap();
    let target_nodata = DnsName::from_str("v4-only.other.test").unwrap();
    let alias_nodata_key = CacheKey::new(alias_nodata.clone(), RecordType::AAAA, RecordClass::IN);
    resolver.cache_response(
        &alias_nodata_key,
        &make_cname_negative(
            &alias_nodata,
            &target_nodata,
            RecordType::AAAA,
            Rcode::NoError,
        ),
        ValidationStatus::Insecure,
        false,
    );
    let alias_nodata_entry = cache.lookup_internal(&alias_nodata_key).unwrap();
    assert!(alias_nodata_entry.negative);
    assert_eq!(alias_nodata_entry.negative_rcode, Rcode::NoError);
    let target_nodata_key = CacheKey::new(target_nodata.clone(), RecordType::AAAA, RecordClass::IN);
    let target_nodata_entry = cache.lookup_internal(&target_nodata_key).unwrap();
    assert!(target_nodata_entry.negative);
    assert_eq!(target_nodata_entry.negative_rcode, Rcode::NoError);
    assert_eq!(target_nodata_entry.original_ttl, 300);
    assert!(
        cache
            .lookup_internal(&CacheKey::nxdomain(target_nodata.clone(), RecordClass::IN,))
            .is_none()
    );
    let alias_nodata_response = resolver
        .resolve(&alias_nodata, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(alias_nodata_response.header.rcode, Rcode::NoError);
    assert_eq!(alias_nodata_response.answers.len(), 1);
    assert_eq!(alias_nodata_response.answers[0].rtype, RecordType::CNAME);
    assert_eq!(alias_nodata_response.authority.len(), 1);
    let target_nodata_response = resolver
        .resolve(&target_nodata, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(target_nodata_response.header.rcode, Rcode::NoError);
    assert!(target_nodata_response.answers.is_empty());
    assert_eq!(upstream_server.await.unwrap(), 0);
}

#[tokio::test]
async fn rfc8767_serves_stale_only_after_upstream_failure_and_clamps_ttl() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use std::net::Ipv4Addr;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    const STALE_WINDOW: u32 = 60;
    const STALE_TTL: u32 = 30;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_requests = Arc::new(AtomicUsize::new(0));
    let server_requests = upstream_requests.clone();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for _ in 0..2 {
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            server_requests.fetch_add(1, Ordering::SeqCst);
            let mut response = Message::decode(&packet[..len]).unwrap();
            response.header = Header {
                id: response.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: response.header.rd,
                ra: true,
                ad: false,
                cd: response.header.cd,
                rcode: Rcode::ServFail,
                qd_count: response.questions.len() as u16,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            };
            response.answers.clear();
            response.authority.clear();
            response.additional.clear();
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let cache = CacheStore::new(16, 1, 3600, 300);
    cache.set_stale_window(STALE_WINDOW);
    let name = DnsName::from_str("stale.example").unwrap();
    let beyond_name = DnsName::from_str("expired.example").unwrap();
    let make_entry = |owner: &DnsName, age_secs: u64| {
        let answer = ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 87)),
        };
        let mut entry = CacheEntry::new(vec![answer], vec![], vec![], 60, false, Rcode::NoError);
        entry.inserted_at = std::time::Instant::now() - Duration::from_secs(age_secs);
        entry
    };
    cache.insert(
        CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
        make_entry(&name, 61),
    );
    cache.insert(
        CacheKey::new(beyond_name.clone(), RecordType::A, RecordClass::IN),
        make_entry(&beyond_name, 121),
    );
    let stale_entry = cache
        .lookup_stale(&CacheKey::new(name.clone(), RecordType::A, RecordClass::IN))
        .unwrap();
    let resolver = Resolver::new(
        cache.clone(),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        STALE_TTL,
    );

    let stale = resolver
        .resolve(&name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(stale.header.rcode, Rcode::NoError);
    assert_eq!(stale.answers.len(), 1);
    assert_eq!(stale.answers[0].ttl, STALE_TTL);
    assert!(!stale.header.ad);
    assert_eq!(upstream_requests.load(Ordering::SeqCst), 1);
    let repeated_stale = resolver
        .resolve(&name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(repeated_stale.header.rcode, Rcode::NoError);
    assert_eq!(repeated_stale.answers[0].ttl, STALE_TTL);
    assert_eq!(
        upstream_requests.load(Ordering::SeqCst),
        1,
        "failed stale refresh is not retried inside the 30-second recheck window"
    );
    let zero_ttl_resolver = Resolver::new(cache, vec![], 5, DnssecValidator::new(false), false, 0);
    let clamped =
        zero_ttl_resolver.build_stale_response(&name, RecordType::A, RecordClass::IN, &stale_entry);
    assert_eq!(clamped.answers[0].ttl, 1);

    let expired = resolver
        .resolve(&beyond_name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(expired.header.rcode, Rcode::ServFail);
    assert!(expired.answers.is_empty());
    let repeated_error = resolver
        .resolve(&beyond_name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(repeated_error.header.rcode, Rcode::ServFail);
    assert!(repeated_error.answers.is_empty());
    assert_eq!(
        upstream_requests.load(Ordering::SeqCst),
        2,
        "RFC 2308 §7 failure cache suppresses immediate SERVFAIL retries"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn rfc8767_classic_and_extended_errors_preserve_and_serve_stale_answers() {
    use crate::protocol::edns::EdnsOpt;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    let mut failed_rcodes = (1..=15)
        .filter(|rcode| *rcode != u8::from(Rcode::NxDomain))
        .map(|rcode| (Rcode::from(rcode), 0))
        .collect::<Vec<_>>();
    failed_rcodes.push((Rcode::NoError, 1)); // BADVERS (extended RCODE 16).
    failed_rcodes.push((Rcode::Unknown(7), 1)); // BADCOOKIE (extended RCODE 23).
    let names = (1..=failed_rcodes.len())
        .map(|index| DnsName::from_str(&format!("rcode-{index}.example")).unwrap())
        .collect::<Vec<_>>();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server_names = names.clone();
    let server_rcodes = failed_rcodes.clone();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        // FORMERR, NOTIMP and BADVERS bring the same question without EDNS.
        let questions = server_names.iter().zip(server_rcodes).flat_map(|question| {
            let value = u16::from(question.1.1) << 4 | u16::from(u8::from(question.1.0));
            std::iter::repeat_n(question, if matches!(value, 1 | 4 | 16) { 2 } else { 1 })
        });
        for (name, (rcode, extended_rcode)) in questions {
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            assert_eq!(query.questions[0].name, *name);
            let mut response = query.clone();
            response.header = Header {
                id: query.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: query.header.rd,
                ra: true,
                ad: false,
                cd: query.header.cd,
                rcode,
                qd_count: query.questions.len() as u16,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            };
            response.answers.clear();
            response.authority.clear();
            response.additional.clear();
            if extended_rcode != 0 {
                response.edns = Some(EdnsOpt {
                    extended_rcode,
                    ..EdnsOpt::default()
                });
            }
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let cache = CacheStore::new(32, 1, 3600, 300);
    cache.set_stale_window(60);
    let expected_addresses = (1..=names.len())
        .map(|index| Ipv4Addr::new(192, 0, 2, index as u8))
        .collect::<Vec<_>>();
    for (name, address) in names.iter().zip(&expected_addresses) {
        let record = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(*address),
        };
        let mut entry = CacheEntry::new(vec![record], vec![], vec![], 60, false, Rcode::NoError);
        entry.inserted_at = Instant::now() - Duration::from_secs(61);
        cache.insert(
            CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
            entry,
        );
    }
    let resolver = Resolver::new(
        cache.clone(),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );

    for ((name, address), (rcode, extended_rcode)) in
        names.iter().zip(&expected_addresses).zip(&failed_rcodes)
    {
        let response = resolver
            .resolve(name, RecordType::A, RecordClass::IN, false)
            .await;
        let rcode_value = u16::from(*extended_rcode) << 4 | u16::from(u8::from(*rcode));
        assert_eq!(
            response.header.rcode,
            Rcode::NoError,
            "upstream RCODE {rcode_value} should fall back to a usable stale answer"
        );
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 30);
        assert_eq!(response.answers[0].rdata, RData::A(*address));
        assert!(
            cache
                .lookup_stale(&CacheKey::new(name.clone(), RecordType::A, RecordClass::IN))
                .is_some(),
            "upstream RCODE {rcode_value} must not evict prior cache state"
        );
    }
    server.await.unwrap();
}

#[tokio::test]
async fn rfc9460_service_mode_adds_target_address_rrsets_to_additional() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SvcbData;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_queries = Arc::new(AtomicUsize::new(0));
    let server_queries = upstream_queries.clone();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for _ in 0..3 {
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();
            let mut answers = match question.qtype {
                RecordType::HTTPS => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::HTTPS,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::HTTPS(SvcbData {
                        priority: 1,
                        target: DnsName::from_str("edge.example.test").unwrap(),
                        params: vec![],
                    }),
                }],
                RecordType::A => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A("192.0.2.44".parse().unwrap()),
                }],
                RecordType::AAAA => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::AAAA("2001:db8::44".parse().unwrap()),
                }],
                other => panic!("unexpected upstream query type {other:?}"),
            };
            if matches!(question.qtype, RecordType::A | RecordType::AAAA) {
                let mut signature = vec![0; 19];
                signature[..2].copy_from_slice(&u16::from(question.qtype).to_be_bytes());
                answers.push(ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::RRSIG,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::RRSIG),
                        data: signature,
                    },
                });
            }
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
            server_queries.fetch_add(1, Ordering::SeqCst);
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve(
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::HTTPS,
            RecordClass::IN,
            false,
        )
        .await;

    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.additional.len(), 2);
    assert!(response.additional.iter().any(|rr| {
        rr.name == DnsName::from_str("edge.example.test").unwrap()
            && rr.rtype == RecordType::A
            && rr.rdata == RData::A("192.0.2.44".parse().unwrap())
    }));
    assert!(response.additional.iter().any(|rr| {
        rr.name == DnsName::from_str("edge.example.test").unwrap()
            && rr.rtype == RecordType::AAAA
            && rr.rdata == RData::AAAA("2001:db8::44".parse().unwrap())
    }));
    assert_eq!(response.header.ar_count, 2);
    assert!(
        response
            .additional
            .iter()
            .all(|rr| rr.rtype != RecordType::RRSIG)
    );
    assert_eq!(upstream_queries.load(Ordering::SeqCst), 3);
    server.await.unwrap();
}

#[tokio::test]
async fn rfc9460_do_query_keeps_dnssec_signatures_for_additional_rrsets() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SvcbData;
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for _ in 0..3 {
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            assert!(query.edns.as_ref().is_some_and(|opt| opt.dnssec_ok));
            let question = query.questions[0].clone();
            let mut answers = match question.qtype {
                RecordType::HTTPS => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::HTTPS,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::HTTPS(SvcbData {
                        priority: 1,
                        target: DnsName::from_str("edge-do.example.test").unwrap(),
                        params: vec![],
                    }),
                }],
                RecordType::A => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A("192.0.2.46".parse().unwrap()),
                }],
                RecordType::AAAA => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::AAAA("2001:db8::46".parse().unwrap()),
                }],
                other => panic!("unexpected upstream query type {other:?}"),
            };
            if matches!(question.qtype, RecordType::A | RecordType::AAAA) {
                let mut signature = vec![0; 19];
                signature[..2].copy_from_slice(&u16::from(question.qtype).to_be_bytes());
                answers.push(ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::RRSIG,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::RRSIG),
                        data: signature,
                    },
                });
            }
            // The address comes from a wildcard: this proves that it may.
            let authority: Vec<ResourceRecord> = (question.qtype == RecordType::A)
                .then(|| ResourceRecord {
                    name: DnsName::from_str("a.example.test").unwrap(),
                    rtype: RecordType::NSEC,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::NSEC),
                        data: vec![0, 0, 1, 0x40],
                    },
                })
                .into_iter()
                .collect();
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: authority.len() as u16,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority,
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve_with_dnssec_ok(
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::HTTPS,
            RecordClass::IN,
            false,
            true,
        )
        .await;

    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.additional.len(), 5, "{:#?}", response.additional);
    assert_eq!(
        response
            .additional
            .iter()
            .filter(|record| record.rtype == RecordType::RRSIG)
            .count(),
        2
    );
    assert_eq!(
        response
            .additional
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC)
            .count(),
        1
    );
    assert_eq!(response.header.ar_count, 5);
    server.await.unwrap();
}

#[tokio::test]
async fn rfc9460_alias_mode_follows_target_and_resolves_dot_service_target() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SvcbData;
    use tokio::net::UdpSocket;

    let origin = DnsName::from_str("www.example.test").unwrap();
    let alias_target = DnsName::from_str("svc.example.test").unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server_origin = origin.clone();
    let server_alias_target = alias_target.clone();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for _ in 0..4 {
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();
            let answers = match question.qtype {
                RecordType::HTTPS if question.name == server_origin => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::HTTPS,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::HTTPS(SvcbData {
                        priority: 0,
                        target: server_alias_target.clone(),
                        params: vec![],
                    }),
                }],
                RecordType::HTTPS => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::HTTPS,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::HTTPS(SvcbData {
                        priority: 1,
                        target: DnsName::root(),
                        params: vec![],
                    }),
                }],
                RecordType::A => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A("192.0.2.45".parse().unwrap()),
                }],
                RecordType::AAAA => vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::AAAA("2001:db8::45".parse().unwrap()),
                }],
                other => panic!("unexpected upstream query type {other:?}"),
            };
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve(&origin, RecordType::HTTPS, RecordClass::IN, false)
        .await;

    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(
        response.answers.len(),
        1,
        "keep the original AliasMode answer"
    );
    assert_eq!(response.additional.len(), 3);
    assert!(response.additional.iter().any(|rr| {
        rr.rtype == RecordType::HTTPS
            && rr.name == alias_target
            && matches!(&rr.rdata, RData::HTTPS(data) if data.priority == 1 && data.target == DnsName::root())
    }));
    assert!(response.additional.iter().any(|rr| {
        rr.name == alias_target
            && rr.rtype == RecordType::A
            && rr.rdata == RData::A("192.0.2.45".parse().unwrap())
    }));
    assert!(response.additional.iter().any(|rr| {
        rr.name == alias_target
            && rr.rtype == RecordType::AAAA
            && rr.rdata == RData::AAAA("2001:db8::45".parse().unwrap())
    }));
    assert_eq!(response.header.ar_count, 3);
    server.await.unwrap();
}

#[tokio::test]
async fn rfc9460_alias_without_svcb_returns_target_address_rrsets() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SvcbData;
    use tokio::net::UdpSocket;

    let origin = DnsName::from_str("origin.example.test").unwrap();
    let target = DnsName::from_str("address-only.example.test").unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server_origin = origin.clone();
    let server_target = target.clone();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for _ in 0..4 {
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();
            let (answers, rcode) = match question.qtype {
                RecordType::HTTPS if question.name == server_origin => (
                    vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::HTTPS,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::HTTPS(SvcbData {
                            priority: 0,
                            target: server_target.clone(),
                            params: vec![],
                        }),
                    }],
                    Rcode::NoError,
                ),
                RecordType::HTTPS => (vec![], Rcode::NoError),
                RecordType::A => (
                    vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::A("192.0.2.47".parse().unwrap()),
                    }],
                    Rcode::NoError,
                ),
                RecordType::AAAA => (
                    vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::AAAA("2001:db8::47".parse().unwrap()),
                    }],
                    Rcode::NoError,
                ),
                other => panic!("unexpected upstream query type {other:?}"),
            };
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve(&origin, RecordType::HTTPS, RecordClass::IN, false)
        .await;

    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.additional.len(), 2);
    assert!(response.additional.iter().any(|rr| {
        rr.name == target
            && rr.rtype == RecordType::A
            && rr.rdata == RData::A("192.0.2.47".parse().unwrap())
    }));
    assert!(response.additional.iter().any(|rr| {
        rr.name == target
            && rr.rtype == RecordType::AAAA
            && rr.rdata == RData::AAAA("2001:db8::47".parse().unwrap())
    }));
    server.await.unwrap();
}

#[tokio::test]
#[ignore = "requires the pinned local BIND SVCB authority harness"]
async fn rfc9460_bind_authority_interop_follows_aliases_and_adds_targets() {
    let server = std::env::var("RDNS_SVCB_BIND_AUTHORITY")
        .expect("set RDNS_SVCB_BIND_AUTHORITY to host:port");
    let server: SocketAddr = server.parse().expect("valid authority socket address");
    let resolver = Resolver::new(
        CacheStore::new(32, 60, 3600, 300),
        vec![server],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );

    let response = resolver
        .resolve(
            &DnsName::from_str("origin.test").unwrap(),
            RecordType::HTTPS,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(response.answers.iter().any(|record| {
        matches!(&record.rdata, RData::HTTPS(data) if data.priority == 0 && data.target == DnsName::from_str("service.test").unwrap())
    }));
    assert!(response.additional.iter().any(|record| {
        matches!(&record.rdata, RData::HTTPS(data) if data.priority == 1 && data.target == DnsName::root())
    }));
    assert!(response.additional.iter().any(|record| {
        record.name == DnsName::from_str("service.test").unwrap()
            && record.rtype == RecordType::A
            && record.rdata == RData::A("192.0.2.80".parse().unwrap())
    }));
    assert!(response.additional.iter().any(|record| {
        record.name == DnsName::from_str("service.test").unwrap()
            && record.rtype == RecordType::AAAA
            && record.rdata == RData::AAAA("2001:db8::80".parse().unwrap())
    }));

    let fallback = resolver
        .resolve(
            &DnsName::from_str("alias-only.test").unwrap(),
            RecordType::HTTPS,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(fallback.header.rcode, Rcode::NoError);
    assert!(fallback.additional.iter().any(|record| {
        record.name == DnsName::from_str("address-only.test").unwrap()
            && record.rtype == RecordType::A
    }));
    assert!(fallback.additional.iter().any(|record| {
        record.name == DnsName::from_str("address-only.test").unwrap()
            && record.rtype == RecordType::AAAA
    }));
}

#[tokio::test]
async fn rfc9460_alias_loop_keeps_original_answer_and_stops_followup_queries() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SvcbData;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    let name = DnsName::from_str("loop.example.test").unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server_name = name.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = requests.clone();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
        let query = Message::decode(&packet[..length]).unwrap();
        let response = Message {
            header: Header {
                id: query.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: query.header.rd,
                ra: true,
                ad: false,
                cd: query.header.cd,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            },
            questions: query.questions,
            answers: vec![ResourceRecord {
                name: server_name.clone(),
                rtype: RecordType::HTTPS,
                rclass: RecordClass::IN,
                ttl: 120,
                rdata: RData::HTTPS(SvcbData {
                    priority: 0,
                    target: server_name,
                    params: vec![],
                }),
            }],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        upstream.send_to(&response.encode(), peer).await.unwrap();
        server_requests.fetch_add(1, Ordering::SeqCst);
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve(&name, RecordType::HTTPS, RecordClass::IN, false)
        .await;

    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert!(response.additional.is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn rfc9460_alias_followup_servfail_does_not_fail_original_response() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SvcbData;
    use tokio::net::UdpSocket;

    let origin = DnsName::from_str("origin.example.test").unwrap();
    let target = DnsName::from_str("unavailable.example.test").unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server_origin = origin.clone();
    let server_target = target.clone();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for _ in 0..2 {
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();
            let is_alias = question.name == server_origin;
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: if is_alias {
                        Rcode::NoError
                    } else {
                        Rcode::ServFail
                    },
                    qd_count: 1,
                    an_count: if is_alias { 1 } else { 0 },
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: if is_alias {
                    vec![ResourceRecord {
                        name: server_origin.clone(),
                        rtype: RecordType::HTTPS,
                        rclass: RecordClass::IN,
                        ttl: 120,
                        rdata: RData::HTTPS(SvcbData {
                            priority: 0,
                            target: server_target.clone(),
                            params: vec![],
                        }),
                    }]
                } else {
                    vec![]
                },
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 60, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let response = resolver
        .resolve(&origin, RecordType::HTTPS, RecordClass::IN, false)
        .await;

    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert!(response.additional.is_empty());
    server.await.unwrap();
}

#[tokio::test]
async fn rfc8767_uncacheable_fresh_negative_evicts_prior_stale_answer() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    let name = DnsName::from_str("fresh-negative.example").unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
        let query = Message::decode(&packet[..len]).unwrap();
        let response = Message {
            header: Header {
                id: query.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: query.header.rd,
                ra: true,
                ad: false,
                cd: query.header.cd,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: query.questions,
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        upstream.send_to(&response.encode(), peer).await.unwrap();
    });

    let cache = CacheStore::new(16, 1, 3600, 300);
    cache.set_stale_window(300);
    let stale_answer = ResourceRecord {
        name: name.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 99)),
    };
    let mut stale_entry = CacheEntry::new(
        vec![stale_answer],
        vec![],
        vec![],
        60,
        false,
        Rcode::NoError,
    );
    stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
    let key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
    cache.insert(key.clone(), stale_entry);
    let resolver = Resolver::new(
        cache.clone(),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );

    let response = resolver
        .resolve(&name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(response.answers.is_empty());
    assert!(cache.lookup_stale(&key).is_none());
    upstream_server.await.unwrap();
}

#[tokio::test]
async fn rfc8767_uses_stale_after_upstream_silence_and_timeout() {
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;

    let name = DnsName::from_str("silent-upstream.example").unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let (query_seen_tx, query_seen_rx) = oneshot::channel();
    let upstream_server = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (len, _) = upstream.recv_from(&mut packet).await.unwrap();
        let query = Message::decode(&packet[..len]).unwrap();
        query_seen_tx.send(query.header.id).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    let cache = CacheStore::new(16, 1, 3600, 300);
    cache.set_stale_window(60);
    let stale_record = ResourceRecord {
        name: name.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 123)),
    };
    let mut stale_entry = CacheEntry::new(
        vec![stale_record],
        vec![],
        vec![],
        60,
        false,
        Rcode::NoError,
    );
    stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
    cache.insert(
        CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
        stale_entry,
    );
    let mut resolver = Resolver::new(
        cache,
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    Arc::get_mut(&mut resolver.inner).unwrap().query_timeout = Duration::from_millis(40);

    let started = Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        resolver.resolve(&name, RecordType::A, RecordClass::IN, false),
    )
    .await
    .expect("silence is bounded by upstream timeout and stale fallback");
    let _query_id = query_seen_rx.await.expect("refresh query reaches upstream");
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].ttl, 30);
    assert!(started.elapsed() < Duration::from_secs(1));
    upstream_server.await.unwrap();
}

#[tokio::test]
async fn rfc8767_returns_stale_after_response_budget_and_keeps_refresh_running() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;

    const STALE_TTL: u32 = 30;
    let name = DnsName::from_str("refresh.example").unwrap();
    let upstream_name = name.clone();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = socket.local_addr().unwrap();
    let (query_seen_tx, query_seen_rx) = oneshot::channel();
    let (release_reply_tx, release_reply_rx) = oneshot::channel();
    let upstream = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
        let query = Message::decode(&packet[..len]).unwrap();
        query_seen_tx.send(()).unwrap();
        release_reply_rx.await.unwrap();
        let response = Message {
            header: Header {
                id: query.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: query.header.rd,
                ra: true,
                ad: false,
                cd: query.header.cd,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            },
            questions: query.questions,
            answers: vec![ResourceRecord {
                name: upstream_name,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 120,
                rdata: RData::A(Ipv4Addr::new(203, 0, 113, 42)),
            }],
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        socket.send_to(&response.encode(), peer).await.unwrap();
    });

    let cache = CacheStore::new(16, 1, 3600, 300);
    cache.set_stale_window(60);
    let stale_record = ResourceRecord {
        name: name.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 42)),
    };
    let mut stale_entry = CacheEntry::new(
        vec![stale_record],
        vec![],
        vec![],
        60,
        false,
        Rcode::NoError,
    );
    stale_entry.inserted_at = Instant::now() - Duration::from_secs(61);
    cache.insert(
        CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
        stale_entry,
    );
    let resolver = Resolver::new(
        cache.clone(),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        STALE_TTL,
    );

    let request_resolver = resolver.clone();
    let request_name = name.clone();
    let request = tokio::spawn(async move {
        request_resolver
            .resolve(&request_name, RecordType::A, RecordClass::IN, false)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), query_seen_rx)
        .await
        .expect("refresh query reaches upstream")
        .unwrap();
    let stale_response = tokio::time::timeout(
        DEFAULT_STALE_RESPONSE_TIMEOUT + Duration::from_secs(1),
        request,
    )
    .await
    .expect("client response must not wait for the upstream timeout")
    .unwrap();
    assert_eq!(stale_response.header.rcode, Rcode::NoError);
    assert_eq!(stale_response.answers.len(), 1);
    assert_eq!(stale_response.answers[0].ttl, STALE_TTL);
    assert_eq!(
        stale_response.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 42))
    );

    let coalesced_stale = tokio::time::timeout(
        Duration::from_millis(250),
        resolver.resolve(&name, RecordType::A, RecordClass::IN, false),
    )
    .await
    .expect("an in-flight refresh suppresses duplicate upstream work");
    assert_eq!(coalesced_stale.header.rcode, Rcode::NoError);
    assert_eq!(coalesced_stale.answers[0].ttl, STALE_TTL);

    release_reply_tx.send(()).unwrap();
    upstream.await.unwrap();
    let fresh_key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if cache.lookup_internal(&fresh_key).is_some_and(|entry| {
                entry
                    .answers
                    .iter()
                    .any(|answer| answer.rdata == RData::A(Ipv4Addr::new(203, 0, 113, 42)))
            }) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("background refresh updates the cache after stale response");
    let fresh_response = resolver
        .resolve(&name, RecordType::A, RecordClass::IN, false)
        .await;
    assert_eq!(fresh_response.answers.len(), 1);
    assert_eq!(
        fresh_response.answers[0].rdata,
        RData::A(Ipv4Addr::new(203, 0, 113, 42))
    );
}

#[test]
fn rfc8767_refresh_recheck_state_expires_and_stays_bounded() {
    let resolver = Resolver::new(
        CacheStore::new(16, 1, 3600, 300),
        vec![],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let key_at = |index: usize| {
        CacheKey::new(
            DnsName::from_str(&format!("r{index}.example")).unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
    };
    let first_key = key_at(0);
    let start = |key: &CacheKey| matches!(resolver.begin_stale_refresh(key), StaleRefresh::Start);
    let serve = |key: &CacheKey| matches!(resolver.begin_stale_refresh(key), StaleRefresh::Serve);
    assert!(start(&first_key));
    assert!(matches!(
        resolver.begin_stale_refresh(&first_key),
        StaleRefresh::Join(..)
    ));

    for index in 1..=STALE_REFRESH_RECHECK_CAPACITY {
        let key = key_at(index);
        assert!(start(&key));
        resolver.finish_stale_refresh(&key, false);
        assert!(serve(&key));
    }
    assert_eq!(
        resolver.inner.stale_refresh_rechecks.lock().unwrap().len(),
        STALE_REFRESH_RECHECK_CAPACITY
    );

    let key = key_at(STALE_REFRESH_RECHECK_CAPACITY);
    resolver
        .inner
        .stale_refresh_rechecks
        .lock()
        .unwrap()
        .insert(
            key.clone(),
            StaleRefreshRecheck {
                attempted_at: Instant::now()
                    - STALE_REFRESH_RECHECK_INTERVAL
                    - Duration::from_secs(1),
                in_flight: None,
            },
        );
    assert!(start(&key));

    {
        let mut rechecks = resolver.inner.stale_refresh_rechecks.lock().unwrap();
        for state in rechecks.values_mut() {
            state.attempted_at = Instant::now();
            state.in_flight = Some(tokio::sync::watch::Sender::new(()));
        }
    }
    assert!(serve(&key_at(STALE_REFRESH_RECHECK_CAPACITY + 1)));
    assert_eq!(
        resolver.inner.stale_refresh_rechecks.lock().unwrap().len(),
        STALE_REFRESH_RECHECK_CAPACITY,
        "in-flight refresh entries cannot be evicted to exceed the state cap"
    );
}

#[test]
fn rfc5011_refresh_and_retry_intervals_follow_ttl_signature_bounds() {
    let (query, retry) = rfc5011_refresh_intervals(172_800, 1_209_600);
    assert_eq!(query, Duration::from_secs(86_400));
    assert_eq!(retry, Duration::from_secs(17_280));

    let (query, retry) = rfc5011_refresh_intervals(86_400, 5 * 86_400);
    assert_eq!(query, Duration::from_secs(43_200));
    assert_eq!(retry, Duration::from_secs(8_640));

    let (query, retry) = rfc5011_refresh_intervals(30, 120);
    assert_eq!(query, Duration::from_secs(3600));
    assert_eq!(retry, Duration::from_secs(3600));

    let (query, retry) = rfc5011_refresh_intervals(u32::MAX, u32::MAX);
    assert_eq!(query, Duration::from_secs(15 * 24 * 3600));
    assert_eq!(retry, Duration::from_secs(24 * 3600));
}

#[test]
fn rfc5011_refresh_interval_handles_rrsig_expiration_across_u32_wrap() {
    let root = DnsName::root();
    let now = u32::MAX - 3600;
    let expiration = now.wrapping_add(4 * 3600);
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&u16::from(RecordType::DNSKEY).to_be_bytes());
    rdata.extend_from_slice(&[15, 0]);
    rdata.extend_from_slice(&(30 * 24 * 3600u32).to_be_bytes());
    rdata.extend_from_slice(&expiration.to_be_bytes());
    rdata.extend_from_slice(&now.wrapping_sub(3600).to_be_bytes());
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.push(0); // Root signer name.
    rdata.push(0); // Nonempty signature payload for the RRSIG wire parser.
    let signature = ResourceRecord {
        name: root.clone(),
        rtype: RecordType::RRSIG,
        rclass: RecordClass::IN,
        ttl: 30 * 24 * 3600,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data: rdata,
        },
    };

    let (query, retry) = trust_point_refresh_intervals(&root, &[signature], now, 30 * 24 * 3600)
        .expect("the wrapped signature expiration is still in the future");

    assert_eq!(query, Duration::from_secs(2 * 3600));
    assert_eq!(retry, Duration::from_secs(3600));
}

#[tokio::test(start_paused = true)]
async fn refresh_scheduler_retries_failures_on_the_last_authenticated_retry_interval() {
    use std::sync::atomic::Ordering;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let task_calls = calls.clone();
    let task = tokio::spawn(run_rfc5011_refresh_schedule(shutdown_rx, move || {
        let call = task_calls.fetch_add(1, Ordering::SeqCst);
        async move {
            match call {
                0 => Ok((Duration::from_secs(10), Duration::from_secs(3))),
                1 => Err(ChainValidationError::MissingRrset),
                _ => Ok((Duration::from_secs(10), Duration::from_secs(3))),
            }
        }
    }));

    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(9)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    shutdown_tx.send(true).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn active_dns_refresh_runs_on_schedule_retries_failure_and_recovers() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    let root = DnsName::root();
    let (key, pair) = test_dnskey_pair(116, 257);
    let mut key_record = test_dnskey_record(&root, &key);
    key_record.ttl = 86_400;
    let rrset = vec![key_record];
    let now = unix_time().unwrap();
    let mut signature = test_sign_rrset(&rrset, &root, &key, &pair, now);
    signature.ttl = 86_400;
    if let RData::Raw { data, .. } = &mut signature.rdata {
        data[8..12].copy_from_slice(&(now + 7 * 86_400).to_be_bytes());
        let parsed = RrsigData::from_rdata(data).unwrap();
        let canonical =
            crate::dnssec::rrsig::canonical_signed_data(RecordClass::IN, &rrset, &parsed).unwrap();
        let signed = pair.sign(&canonical);
        let start = data.len() - signed.as_ref().len();
        data[start..].copy_from_slice(signed.as_ref());
    }
    let mut answer_set = rrset;
    answer_set.push(signature);

    let mut revoked_key = key.clone();
    revoked_key.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
    let mut revoked_record = test_dnskey_record(&root, &revoked_key);
    revoked_record.ttl = 86_400;
    let revoked_rrset = vec![revoked_record];
    let mut revoked_signature = test_sign_rrset(&revoked_rrset, &root, &revoked_key, &pair, now);
    revoked_signature.ttl = 86_400;
    let revoked_answer_set = vec![revoked_rrset[0].clone(), revoked_signature];

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = requests.clone();
    let (request_observed_tx, mut request_observed_rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        for index in 0..3 {
            let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            let request_count = server_requests.fetch_add(1, Ordering::SeqCst) + 1;
            let failure = index == 1;
            let answers = if failure {
                // A valid self-signed REVOKE RRset inside SERVFAIL must
                // not mutate trust-anchor state.
                revoked_answer_set.clone()
            } else {
                answer_set.clone()
            };
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: false,
                    ad: false,
                    cd: query.header.cd,
                    rcode: if failure {
                        Rcode::ServFail
                    } else {
                        Rcode::NoError
                    },
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
            request_observed_tx.send(request_count).unwrap();
        }
    });

    let directory = std::env::temp_dir().join(format!(
        "rdns-rfc5011-schedule-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let store = Arc::new(PersistentTrustAnchorStore::open(directory.join("anchors.json")).unwrap());
    let mut resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.root_hints = vec![addr];
    inner.trust_anchors = vec![test_root_anchor(&key)];
    // DNS exchanges with the mock authority run in real time. Tokio time
    // is paused only to move the refresh schedule forward: while paused,
    // an idle runtime jumps straight to the next timer, which would expire
    // a query whose real loopback reply has not arrived yet.
    inner.query_timeout = Duration::from_secs(30);
    resolver = resolver.with_trust_anchor_store(store.clone());

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (scheduled_tx, mut scheduled_rx) = tokio::sync::mpsc::unbounded_channel();
    let (refresh_result_tx, mut refresh_result_rx) = tokio::sync::mpsc::unbounded_channel();
    let schedule_resolver = resolver.clone();
    let schedule = tokio::spawn(async move {
        let mut shutdown_rx = shutdown_rx;
        run_rfc5011_refresh_schedule_observed(
            &mut shutdown_rx,
            move || {
                let resolver = schedule_resolver.clone();
                let refresh_result_tx = refresh_result_tx.clone();
                async move {
                    let result = resolver.refresh_root_trust_anchors().await;
                    let _ = refresh_result_tx.send(format!("{result:?}"));
                    result
                }
            },
            move |interval| {
                let _ = scheduled_tx.send(interval);
                std::future::ready(())
            },
        )
        .await;
    });

    assert_eq!(
        refresh_result_rx.recv().await.as_deref(),
        Some("Ok((43200s, 8640s))")
    );
    assert_eq!(scheduled_rx.recv().await, Some(Duration::from_secs(43_200)));
    assert_eq!(request_observed_rx.recv().await, Some(1));
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(43_199)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    assert_eq!(
        request_observed_rx.recv().await,
        Some(2),
        "the SERVFAIL retry query must reach the mock authority before asserting its result"
    );
    assert_eq!(
        refresh_result_rx.recv().await.as_deref(),
        Some("Err(UpstreamRcode(2))")
    );
    assert_eq!(
        store.key_status(&key).await,
        Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid),
        "SERVFAIL data must not revoke a trust anchor"
    );
    assert!(
        !store.trust_point_deleted(&[test_root_anchor(&key)]).await,
        "SERVFAIL must not delete the trust point"
    );
    assert_eq!(scheduled_rx.recv().await, Some(Duration::from_secs(8_640)));
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(8_639)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    assert_eq!(
        request_observed_rx.recv().await,
        Some(3),
        "the recovered refresh query must reach the mock authority before asserting its result"
    );
    let third_refresh_result = refresh_result_rx.recv().await.unwrap();
    assert_eq!(
        third_refresh_result, "Ok((43200s, 8640s))",
        "third authenticated refresh should recover the regular interval"
    );
    assert_eq!(scheduled_rx.recv().await, Some(Duration::from_secs(43_200)));
    assert_eq!(requests.load(Ordering::SeqCst), 3);

    shutdown_tx.send(true).unwrap();
    schedule.await.unwrap();
    server.await.unwrap();
    drop(resolver);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn on_demand_dnssec_fetch_rejects_revocation_data_in_error_response() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use tokio::net::UdpSocket;

    let root = DnsName::root();
    let (key, pair) = test_dnskey_pair(117, 257);
    let anchors = [test_root_anchor(&key)];
    let mut revoked_key = key.clone();
    revoked_key.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
    let revoked_rrset = vec![test_dnskey_record(&root, &revoked_key)];
    let revoked_signature = test_sign_rrset(
        &revoked_rrset,
        &root,
        &revoked_key,
        &pair,
        unix_time().unwrap(),
    );
    let revoked_records = vec![revoked_rrset[0].clone(), revoked_signature];

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
        let query = Message::decode(&packet[..len]).unwrap();
        assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
        let response = Message {
            header: Header {
                id: query.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: query.header.rd,
                ra: false,
                ad: false,
                cd: query.header.cd,
                rcode: Rcode::ServFail,
                qd_count: 1,
                an_count: revoked_records.len() as u16,
                ns_count: 0,
                ar_count: 0,
            },
            questions: query.questions,
            answers: revoked_records,
            authority: vec![],
            additional: vec![],
            edns: None,
        };
        socket.send_to(&response.encode(), peer).await.unwrap();
    });

    let directory = std::env::temp_dir().join(format!(
        "rdns-rfc5011-on-demand-error-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = Arc::new(PersistentTrustAnchorStore::open(directory.join("anchors.json")).unwrap());
    store
        .observe_validated_root_rrset(
            100,
            3600,
            std::slice::from_ref(&key),
            std::slice::from_ref(&key),
            &[],
            &anchors,
        )
        .await
        .unwrap();

    let mut resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.root_hints = vec![addr];
    inner.trust_anchors = anchors.to_vec();
    resolver = resolver.with_trust_anchor_store(store.clone());

    assert!(matches!(
        resolver
            .authenticated_zone_keys(&root, unix_time().unwrap())
            .await,
        Err(ChainValidationError::UpstreamRcode(2))
    ));
    assert_eq!(
        store.key_status(&key).await,
        Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
    );
    assert!(!store.trust_point_deleted(&anchors).await);

    server.await.unwrap();
    drop(resolver);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn root_refresh_does_not_cache_a_verified_revoked_key_for_validation() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use tokio::net::UdpSocket;

    let root = DnsName::root();
    let (original, original_pair) = test_dnskey_pair(118, 257);
    let (spare, spare_pair) = test_dnskey_pair(119, 257);
    let anchors = [test_root_anchor(&original), test_root_anchor(&spare)];
    let mut revoked = original.clone();
    revoked.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
    let rrset = vec![
        test_dnskey_record(&root, &revoked),
        test_dnskey_record(&root, &spare),
    ];
    let now = unix_time().unwrap();
    let revoked_signature = test_sign_rrset(&rrset, &root, &revoked, &original_pair, now);
    let spare_signature = test_sign_rrset(&rrset, &root, &spare, &spare_pair, now);
    let mut records = rrset;
    records.extend([revoked_signature, spare_signature]);

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        for _ in 0..2 {
            let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: false,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: records.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: records.clone(),
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let directory = std::env::temp_dir().join(format!(
        "rdns-rfc5011-filter-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = Arc::new(PersistentTrustAnchorStore::open(directory.join("anchors.json")).unwrap());
    store
        .observe_validated_root_rrset(
            100,
            120,
            &[original.clone(), spare.clone()],
            &[original.clone(), spare.clone()],
            &[],
            &anchors,
        )
        .await
        .unwrap();
    let mut resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.root_hints = vec![addr];
    inner.trust_anchors = anchors.to_vec();
    resolver = resolver.with_trust_anchor_store(store.clone());

    resolver.refresh_root_trust_anchors().await.unwrap();
    assert_eq!(
        store.key_status(&original).await,
        Some(crate::dnssec::anchor_update::AnchorKeyStatus::Revoked)
    );
    assert_eq!(
        store.key_status(&spare).await,
        Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
    );
    let cached = resolver.cached_zone_keys(&root).await.unwrap();
    assert!(
        cached
            .keys
            .iter()
            .all(|key| key.to_rdata() != revoked.to_rdata()),
        "a self-revoked DNSKEY must not validate any RRset after its revocation"
    );

    resolver.inner.dnssec_keys.write().await.remove(&root);
    let on_demand_keys = resolver
        .authenticated_zone_keys(&root, unix_time().unwrap())
        .await
        .unwrap();
    assert!(
        on_demand_keys
            .iter()
            .all(|key| key.to_rdata() != revoked.to_rdata()),
        "on-demand root key fetches must also exclude authenticated revocations"
    );

    server.await.unwrap();
    drop(resolver);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn authenticated_root_refresh_rollover_survives_restart_and_revokes_old_anchor() {
    use crate::dnssec::anchor_update::AnchorKeyStatus;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use tokio::net::UdpSocket;

    const ADD_HOLD_DOWN_SECS: u64 = 30 * 24 * 60 * 60;
    let root = DnsName::root();
    let (old_key, old_pair) = test_dnskey_pair(201, 257);
    let (new_key, new_pair) = test_dnskey_pair(202, 257);
    let (rogue_key, rogue_pair) = test_dnskey_pair(203, 257);
    let now = unix_time().unwrap();
    let expiry = now + 90 * 86_400;
    let old_only = test_signed_root_dnskey_set(
        &[old_key.clone(), new_key.clone()],
        &[(&old_key, &old_pair)],
        now,
        expiry,
    );
    let new_only = test_signed_root_dnskey_set(
        &[old_key.clone(), new_key.clone()],
        &[(&new_key, &new_pair)],
        now,
        expiry,
    );
    let mut revoked_old = old_key.clone();
    revoked_old.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
    let revoked_old_set = test_signed_root_dnskey_set(
        &[revoked_old.clone(), new_key.clone()],
        &[(&new_key, &new_pair), (&revoked_old, &old_pair)],
        now,
        expiry,
    );
    let rogue_set = test_signed_root_dnskey_set(
        std::slice::from_ref(&rogue_key),
        &[(&rogue_key, &rogue_pair)],
        now,
        expiry,
    );
    let response_sets = [
        old_only.clone(),
        old_only.clone(),
        old_only,
        new_only,
        revoked_old_set,
        rogue_set,
    ];

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        for answers in response_sets {
            let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: false,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let directory = std::env::temp_dir().join(format!(
        "rdns-rfc5011-wire-rollover-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state_path = directory.join("anchors.json");
    let packaged_anchors = [test_root_anchor(&old_key)];
    let make_resolver = |store: Arc<PersistentTrustAnchorStore>| {
        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            vec![],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![addr];
        inner.trust_anchors = packaged_anchors.to_vec();
        resolver.with_trust_anchor_store(store)
    };

    let first_store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    let first_resolver = make_resolver(first_store.clone());
    first_resolver
        .refresh_root_trust_anchors_at(now)
        .await
        .unwrap();
    assert_eq!(
        first_store.key_status(&new_key).await,
        Some(AnchorKeyStatus::AddPending),
        "a DNSKEY learned from a cryptographically authenticated wire RRset must remain pending"
    );
    drop(first_resolver);
    drop(first_store);

    let restored_store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    assert_eq!(
        restored_store.key_status(&new_key).await,
        Some(AnchorKeyStatus::AddPending),
        "the pending candidate and its hold-down must survive a store reopen"
    );
    let resolver = make_resolver(restored_store.clone());
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 - 1)
        .await
        .unwrap();
    assert_eq!(
        restored_store.key_status(&new_key).await,
        Some(AnchorKeyStatus::AddPending),
        "the candidate must not become trusted before the exact hold-down boundary"
    );

    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32)
        .await
        .unwrap();
    assert_eq!(
        restored_store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    let active = resolver.current_trust_anchors().await;
    assert!(active.iter().any(|anchor| anchor.matches_key(&old_key)));
    assert!(active.iter().any(|anchor| anchor.matches_key(&new_key)));

    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 + 1)
        .await
        .expect("a DNSKEY RRset signed only by the newly trusted key must authenticate");
    assert_eq!(
        restored_store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );

    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 + 2)
        .await
        .expect("the surviving new anchor must authenticate a self-revocation of the old key");
    assert_eq!(
        restored_store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Revoked)
    );
    assert_eq!(
        restored_store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    let cached = resolver.cached_zone_keys(&root).await.unwrap();
    assert!(
        cached
            .keys
            .iter()
            .any(|key| key.to_rdata() == new_key.to_rdata())
    );
    assert!(
        cached
            .keys
            .iter()
            .all(|key| key.to_rdata() != old_key.to_rdata())
    );
    assert!(!restored_store.trust_point_deleted(&packaged_anchors).await);

    assert!(
        resolver
            .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS as u32 + 3)
            .await
            .is_err(),
        "a self-signed DNSKEY from an untrusted key must not authenticate its own root RRset"
    );
    assert_eq!(restored_store.key_status(&rogue_key).await, None);

    drop(resolver);
    drop(restored_store);
    server.await.unwrap();
    let reopened = PersistentTrustAnchorStore::open(&state_path).unwrap();
    assert_eq!(
        reopened.key_status(&old_key).await,
        Some(AnchorKeyStatus::Revoked)
    );
    assert_eq!(
        reopened.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    drop(reopened);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
#[ignore = "requires the pinned BIND RFC 5011 interoperability harness"]
async fn bind_signed_root_dnskey_rrset_tracks_mixed_algorithm_candidates() {
    let bind_addr: std::net::SocketAddr = std::env::var("RDNS_RFC5011_BIND_ADDR")
        .expect("RFC 5011 harness must provide RDNS_RFC5011_BIND_ADDR")
        .parse()
        .expect("RFC 5011 bind address must be a socket address");
    let decode_key = |variable: &str| {
        let hex = std::env::var(variable)
            .unwrap_or_else(|_| panic!("RFC 5011 harness must provide {variable}"));
        assert_eq!(hex.len() % 2, 0, "DNSKEY RDATA hex must have even length");
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(
            remainder.is_empty(),
            "DNSKEY RDATA hex must have even length"
        );
        let bytes = pairs
            .iter()
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    b'A'..=b'F' => byte - b'A' + 10,
                    _ => panic!("DNSKEY RDATA must be hexadecimal"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect::<Vec<_>>();
        DnskeyData::from_rdata(&bytes).expect("harness DNSKEY RDATA must decode")
    };
    let old_key = decode_key("RDNS_RFC5011_OLD_KEY_RDATA");
    let new_key = decode_key("RDNS_RFC5011_NEW_KEY_RDATA");
    let old_algorithm: u8 = std::env::var("RDNS_RFC5011_OLD_ALGORITHM")
        .expect("RFC 5011 harness must provide RDNS_RFC5011_OLD_ALGORITHM")
        .parse()
        .expect("old algorithm must be a DNSSEC algorithm number");
    let new_algorithm: u8 = std::env::var("RDNS_RFC5011_NEW_ALGORITHM")
        .expect("RFC 5011 harness must provide RDNS_RFC5011_NEW_ALGORITHM")
        .parse()
        .expect("new algorithm must be a DNSSEC algorithm number");
    assert_eq!(
        u8::from(old_key.algorithm),
        old_algorithm,
        "old anchor must match the harness algorithm"
    );
    assert_eq!(
        u8::from(new_key.algorithm),
        new_algorithm,
        "new candidate must match the harness algorithm"
    );
    assert_eq!(old_key.flags, 257, "old anchor must be a SEP DNSKEY");
    assert_eq!(new_key.flags, 257, "new candidate must be a SEP DNSKEY");

    let directory = std::env::temp_dir().join(format!(
        "rdns-rfc5011-bind-interop-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state_path = directory.join("anchors.json");
    let packaged_anchors = [test_root_anchor(&old_key)];
    let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    let cache = CacheStore::new(100, 60, 3600, 300);
    let mut resolver = Resolver::new(cache, vec![], 16, DnssecValidator::new(true), false, 30);
    {
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![bind_addr];
        inner.trust_anchors = packaged_anchors.to_vec();
    }
    let resolver = resolver.with_trust_anchor_store(store.clone());

    resolver.refresh_root_trust_anchors().await.unwrap();
    assert_eq!(
        store.key_status(&old_key).await,
        Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&new_key).await,
        Some(crate::dnssec::anchor_update::AnchorKeyStatus::AddPending),
        "BIND's DNSKEY signature made by the existing anchor must authenticate the new key without activating it"
    );
    let active = resolver.current_trust_anchors().await;
    assert!(active.iter().any(|anchor| anchor.matches_key(&old_key)));
    assert!(
        active.iter().all(|anchor| !anchor.matches_key(&new_key)),
        "the independently signed rollover candidate must remain untrusted during hold-down"
    );
    let cached = resolver.cached_zone_keys(&DnsName::root()).await.unwrap();
    assert!(
        cached
            .keys
            .iter()
            .any(|key| key.to_rdata() == old_key.to_rdata())
    );
    assert!(
        cached
            .keys
            .iter()
            .any(|key| key.to_rdata() == new_key.to_rdata())
    );

    drop(resolver);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
#[ignore = "requires the pinned BIND staged RFC 5011 lifecycle harness"]
async fn bind_staged_root_rollover_promotes_and_revokes_persistently() {
    use crate::dnssec::anchor_update::AnchorKeyStatus;

    let addr = |variable: &str| {
        std::env::var(variable)
            .unwrap_or_else(|_| panic!("RFC 5011 harness must provide {variable}"))
            .parse::<std::net::SocketAddr>()
            .unwrap_or_else(|_| panic!("{variable} must be a socket address"))
    };
    let initial_addr = addr("RDNS_RFC5011_INITIAL_ADDR");
    let promoted_addr = addr("RDNS_RFC5011_PROMOTED_ADDR");
    let revoked_addr = addr("RDNS_RFC5011_REVOKED_ADDR");
    let unauth_revoke_addr = addr("RDNS_RFC5011_UNAUTH_REVOKE_ADDR");
    let invalid_revoke_addr = addr("RDNS_RFC5011_INVALID_REVOKE_ADDR");
    let removed_addr = addr("RDNS_RFC5011_REMOVED_ADDR");
    let decode_key = |variable: &str| {
        let hex = std::env::var(variable)
            .unwrap_or_else(|_| panic!("RFC 5011 harness must provide {variable}"));
        assert_eq!(hex.len() % 2, 0, "DNSKEY RDATA hex must have even length");
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(
            remainder.is_empty(),
            "DNSKEY RDATA hex must have even length"
        );
        let bytes = pairs
            .iter()
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    b'A'..=b'F' => byte - b'A' + 10,
                    _ => panic!("DNSKEY RDATA must be hexadecimal"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect::<Vec<_>>();
        DnskeyData::from_rdata(&bytes).expect("harness DNSKEY RDATA must decode")
    };
    let old_key = decode_key("RDNS_RFC5011_OLD_KEY_RDATA");
    let new_key = decode_key("RDNS_RFC5011_NEW_KEY_RDATA");
    let standby_key = decode_key("RDNS_RFC5011_STANDBY_KEY_RDATA");
    let revoked_old_key = decode_key("RDNS_RFC5011_REVOKED_OLD_KEY_RDATA");
    assert_eq!(old_key.flags, 257);
    assert_eq!(new_key.flags, 257);
    assert_eq!(standby_key.flags, 257);
    assert_eq!(revoked_old_key.flags, 385);
    assert_eq!(old_key.algorithm, revoked_old_key.algorithm);
    assert_eq!(old_key.algorithm, standby_key.algorithm);
    assert_ne!(old_key.public_key, standby_key.public_key);
    assert_eq!(old_key.public_key, revoked_old_key.public_key);

    let directory = std::env::temp_dir().join(format!(
        "rdns-rfc5011-bind-staged-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state_path = directory.join("anchors.json");
    let packaged_anchors = [test_root_anchor(&old_key)];
    let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    let make_resolver = |root_addr,
                         store: Arc<PersistentTrustAnchorStore>,
                         anchors: &[TrustAnchor]| {
        let cache = CacheStore::new(64, 60, 3600, 300);
        let mut resolver = Resolver::new(cache, vec![], 16, DnssecValidator::new(true), false, 30);
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec![root_addr];
        inner.trust_anchors = anchors.to_vec();
        resolver.with_trust_anchor_store(store)
    };

    const ADD_HOLD_DOWN_SECS: u32 = 30 * 24 * 60 * 60;
    const REMOVE_HOLD_DOWN_SECS: u32 = 30 * 24 * 60 * 60;
    let now = unix_time().expect("system clock must be valid");
    let resolver = make_resolver(initial_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(now)
        .await
        .expect("initial BIND RRset must authenticate under the configured old anchor");
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::AddPending)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::AddPending)
    );
    drop(resolver);
    drop(store);

    let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::AddPending),
        "candidate state must survive a process/store reopen"
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::AddPending)
    );
    let resolver = make_resolver(initial_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS - 1)
        .await
        .expect("the old signer must continue to authenticate before hold-down expires");
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::AddPending)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::AddPending)
    );
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS)
        .await
        .expect("candidate must promote at the exact hold-down boundary");
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    drop(resolver);

    let resolver = make_resolver(promoted_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 1)
        .await
        .expect("the post-promotion BIND RRset must validate with the new active signer");
    let active = resolver.current_trust_anchors().await;
    assert!(active.iter().any(|anchor| anchor.matches_key(&new_key)));
    drop(resolver);

    let new_only_path = directory.join("new-anchor-only.json");
    let new_only_store = Arc::new(PersistentTrustAnchorStore::open(&new_only_path).unwrap());
    let new_only_anchor = [test_root_anchor(&new_key)];
    let resolver = make_resolver(promoted_addr, new_only_store.clone(), &new_only_anchor);
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 1)
        .await
        .expect("BIND's cross-algorithm DNSKEY signature must validate with only the new anchor");
    assert_eq!(
        new_only_store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    drop(resolver);
    drop(new_only_store);

    let resolver = make_resolver(unauth_revoke_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 2)
        .await
        .expect("the RRset signed by active keys must authenticate without the old self-signature");
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Valid),
        "a REVOKE bit without the revoked key's valid self-signature must not revoke the key"
    );
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    drop(resolver);

    let resolver = make_resolver(invalid_revoke_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 3)
        .await
        .expect(
            "an invalid revoked-key self-signature must not invalidate other active signatures",
        );
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Valid),
        "a malformed self-signature cannot authenticate a REVOKE transition"
    );
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    drop(resolver);

    let resolver = make_resolver(revoked_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(now + ADD_HOLD_DOWN_SECS + 4)
        .await
        .expect("BIND's independently signed REVOKE RRset must be accepted");
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Revoked)
    );
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    let cached = resolver
        .cached_zone_keys(&DnsName::root())
        .await
        .expect("revocation refresh must leave a root DNSKEY cache entry");
    assert!(
        cached
            .keys
            .iter()
            .any(|key| key.to_rdata() == new_key.to_rdata())
    );
    assert!(
        cached
            .keys
            .iter()
            .all(|key| key.to_rdata() != old_key.to_rdata())
    );
    drop(resolver);
    drop(store);

    let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Revoked)
    );
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    let first_absent_at = now + ADD_HOLD_DOWN_SECS + 5;
    let resolver = make_resolver(removed_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(first_absent_at)
        .await
        .expect("the post-revocation BIND RRset must validate after the old key is removed");
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Revoked),
        "a revoked key remains tracked when first absent from the RRset"
    );
    drop(resolver);
    drop(store);

    let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    let resolver = make_resolver(removed_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(first_absent_at + REMOVE_HOLD_DOWN_SECS - 1)
        .await
        .expect("removal hold-down must remain pending one second before its boundary");
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Revoked)
    );
    resolver
        .refresh_root_trust_anchors_at(first_absent_at + REMOVE_HOLD_DOWN_SECS)
        .await
        .expect("revoked key may leave tracking after the exact remove hold-down");
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Removed)
    );
    drop(resolver);

    let resolver = make_resolver(promoted_addr, store.clone(), &packaged_anchors);
    resolver
        .refresh_root_trust_anchors_at(first_absent_at + REMOVE_HOLD_DOWN_SECS + 1)
        .await
        .expect("a previously removed key reappearing must not invalidate the active new key");
    assert_eq!(
        store.key_status(&old_key).await,
        Some(AnchorKeyStatus::Removed),
        "a removed key must not be resurrected when an old DNSKEY returns"
    );
    assert!(
        resolver
            .current_trust_anchors()
            .await
            .iter()
            .all(|anchor| !anchor.matches_key(&old_key))
    );
    assert_eq!(
        store.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        store.key_status(&standby_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    drop(resolver);
    drop(store);

    let reopened = PersistentTrustAnchorStore::open(&state_path).unwrap();
    assert_eq!(
        reopened.key_status(&old_key).await,
        Some(AnchorKeyStatus::Removed)
    );
    assert_eq!(
        reopened.key_status(&new_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    assert_eq!(
        reopened.key_status(&standby_key).await,
        Some(AnchorKeyStatus::Valid)
    );
    drop(reopened);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn active_root_refresh_bypasses_cache_authenticates_and_persists_fixture() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use tokio::net::UdpSocket;

    let root = DnsName::root();
    let (key, pair) = test_dnskey_pair(77, 257);
    let mut key_record = test_dnskey_record(&root, &key);
    key_record.ttl = 86_400;
    let mut rrset = vec![key_record];
    let now = unix_time().unwrap();
    let mut signature = test_sign_rrset(&rrset, &root, &key, &pair, now);
    signature.ttl = 86_400;
    if let RData::Raw { data, .. } = &mut signature.rdata {
        // Extend the signature validity so the DNSKEY TTL controls scheduling.
        data[8..12].copy_from_slice(&(now + 7 * 86_400).to_be_bytes());
        let mut sig = RrsigData::from_rdata(data).unwrap();
        sig.signature.clear();
        let canonical =
            crate::dnssec::rrsig::canonical_signed_data(RecordClass::IN, &rrset, &sig).unwrap();
        let signature_bytes = pair.sign(&canonical);
        let signature_start = data.len() - signature_bytes.as_ref().len();
        data[signature_start..].copy_from_slice(signature_bytes.as_ref());
    }
    rrset.push(signature);
    let mut revoked_key = key.clone();
    revoked_key.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
    let revoked_rrset = vec![test_dnskey_record(&root, &revoked_key)];
    let revoked_signature = test_sign_rrset(&revoked_rrset, &root, &revoked_key, &pair, now);
    let mut revoked_records = revoked_rrset;
    revoked_records.push(revoked_signature);
    let response_sets = [rrset, revoked_records];
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        for answers in response_sets {
            let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            assert_eq!(query.questions[0].qtype, RecordType::DNSKEY);
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: false,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let directory = std::env::temp_dir().join(format!(
        "rdns-rfc5011-refresh-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state_path = directory.join("anchors.json");
    let store = Arc::new(PersistentTrustAnchorStore::open(&state_path).unwrap());
    let cache = CacheStore::new(100, 60, 3600, 300);
    let (stale_key, stale_pair) = test_dnskey_pair(78, 257);
    let stale_set = vec![test_dnskey_record(&root, &stale_key)];
    let stale_sig = test_sign_rrset(&stale_set, &root, &stale_key, &stale_pair, now);
    let mut stale_answers = stale_set;
    stale_answers.push(stale_sig);
    cache.insert(
        CacheKey::new(root.clone(), RecordType::DNSKEY, RecordClass::IN),
        CacheEntry::new(stale_answers, vec![], vec![], 86_400, false, Rcode::NoError),
    );
    let mut resolver = Resolver::new(cache, vec![], 16, DnssecValidator::new(true), false, 30);
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.root_hints = vec![addr];
    inner.trust_anchors = vec![test_root_anchor(&key)];
    resolver = resolver.with_trust_anchor_store(store.clone());

    let (next, retry) = resolver.refresh_root_trust_anchors().await.unwrap();
    assert_eq!(next, Duration::from_secs(43_200));
    assert_eq!(retry, Duration::from_secs(8_640));
    assert_eq!(
        store.key_status(&key).await,
        Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
    );
    let (delete_refresh, delete_retry) = resolver.refresh_root_trust_anchors().await.unwrap();
    assert_eq!(delete_refresh, Duration::from_secs(3600));
    assert_eq!(delete_retry, Duration::from_secs(3600));
    assert!(
        store
            .trust_point_deleted(&resolver.inner.trust_anchors)
            .await
    );
    assert!(matches!(
        resolver
            .authenticated_zone_keys(&root, unix_time().unwrap())
            .await,
        Err(ChainValidationError::InsecureDelegation)
    ));
    let (mut answer, name, _) = signed_test_answer();
    let status = resolver
        .validate_response(&name, RecordType::A, &answer)
        .await;
    assert_eq!(status, ValidationStatus::Insecure);
    DnssecValidator::set_ad_bit(&mut answer, status);
    assert!(
        !answer.header.ad,
        "deleted root trust point must not set AD"
    );
    assert!(state_path.exists());
    task.await.unwrap();
    drop(resolver);
    drop(store);
    let reopened = PersistentTrustAnchorStore::open(&state_path).unwrap();
    assert!(
        reopened
            .trust_point_deleted(&[test_root_anchor(&key)])
            .await
    );
    drop(reopened);
    std::fs::remove_dir_all(directory).unwrap();
}

/// A local upstream that answers every query NOERROR with no records and
/// no denial proof, as a path that withholds DNSSEC data does.
async fn spawn_empty_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use tokio::net::UdpSocket;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: query.questions.len() as u16,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: vec![],
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        }
    });
    (address, task)
}

fn signed_test_answer() -> (Message, DnsName, DnskeyData) {
    use crate::dnssec::algorithms::{Algorithm, RrsigData};
    use crate::dnssec::rrsig::canonical_signed_data;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::RecordClass;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::Ipv4Addr;

    let signer = DnsName::from_str("example.test").unwrap();
    let owner = DnsName::from_str("www.example.test").unwrap();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
    let key = DnskeyData {
        flags: 257,
        protocol: 3,
        algorithm: Algorithm::Ed25519,
        public_key: pair.public_key().as_ref().to_vec(),
    };
    let answer = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 41)),
    };
    let now = unix_time().unwrap();
    let mut signer_wire = Vec::new();
    signer.encode(&mut signer_wire);
    let mut sig = RrsigData {
        type_covered: u16::from(RecordType::A),
        algorithm: key.algorithm,
        labels: owner.labels().len() as u8,
        original_ttl: 60,
        sig_expiration: now + 600,
        sig_inception: now - 600,
        key_tag: key.key_tag(),
        signer_name: signer_wire.clone(),
        signature: Vec::new(),
    };
    let signed =
        canonical_signed_data(RecordClass::IN, std::slice::from_ref(&answer), &sig).unwrap();
    sig.signature = pair.sign(&signed).as_ref().to_vec();
    let mut sig_rdata = Vec::new();
    sig_rdata.extend_from_slice(&sig.type_covered.to_be_bytes());
    sig_rdata.push(u8::from(sig.algorithm));
    sig_rdata.push(sig.labels);
    sig_rdata.extend_from_slice(&sig.original_ttl.to_be_bytes());
    sig_rdata.extend_from_slice(&sig.sig_expiration.to_be_bytes());
    sig_rdata.extend_from_slice(&sig.sig_inception.to_be_bytes());
    sig_rdata.extend_from_slice(&sig.key_tag.to_be_bytes());
    sig_rdata.extend_from_slice(&signer_wire);
    sig_rdata.extend_from_slice(&sig.signature);
    let signature = ResourceRecord {
        name: owner,
        rtype: RecordType::RRSIG,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data: sig_rdata,
        },
    };
    let response = Message {
        header: Header {
            id: 1,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 2,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![answer, signature],
        authority: vec![],
        additional: vec![],
        edns: None,
    };
    (response, signer, key)
}

fn test_dnskey_pair(seed: u8, flags: u16) -> (DnskeyData, ring::signature::Ed25519KeyPair) {
    use crate::dnssec::algorithms::Algorithm;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let key = DnskeyData {
        flags,
        protocol: 3,
        algorithm: Algorithm::Ed25519,
        public_key: pair.public_key().as_ref().to_vec(),
    };
    (key, pair)
}

fn test_dnskey_record(owner: &DnsName, key: &DnskeyData) -> ResourceRecord {
    ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::DNSKEY,
        rclass: RecordClass::IN,
        ttl: 120,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::DNSKEY),
            data: key.to_rdata(),
        },
    }
}

fn test_signed_root_dnskey_set(
    keys: &[DnskeyData],
    signers: &[(&DnskeyData, &ring::signature::Ed25519KeyPair)],
    now: u32,
    expiration: u32,
) -> Vec<ResourceRecord> {
    let root = DnsName::root();
    let mut rrset = keys
        .iter()
        .map(|key| {
            let mut record = test_dnskey_record(&root, key);
            record.ttl = 86_400;
            record
        })
        .collect::<Vec<_>>();

    let mut signatures = signers
        .iter()
        .map(|(key, pair)| {
            let mut signature =
                test_sign_rrset_with_validity(&rrset, &root, key, pair, 0, now - 600, expiration);
            signature.ttl = 86_400;
            signature
        })
        .collect::<Vec<_>>();
    rrset.append(&mut signatures);
    rrset
}

fn test_ds_record(owner: &DnsName, key: &DnskeyData) -> ResourceRecord {
    use sha2::Digest;

    let mut input = Vec::new();
    owner.encode(&mut input);
    input.extend_from_slice(&key.to_rdata());
    let digest = sha2::Sha256::digest(input);
    let mut data = Vec::new();
    data.extend_from_slice(&key.key_tag().to_be_bytes());
    data.push(u8::from(key.algorithm));
    data.push(2);
    data.extend_from_slice(&digest);
    ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::DS,
        rclass: RecordClass::IN,
        ttl: 120,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::DS),
            data,
        },
    }
}

fn test_sign_rrset(
    rrset: &[ResourceRecord],
    signer: &DnsName,
    key: &DnskeyData,
    pair: &ring::signature::Ed25519KeyPair,
    now: u32,
) -> ResourceRecord {
    test_sign_rrset_with_labels(
        rrset,
        signer,
        key,
        pair,
        now,
        rrset[0].name.labels().len() as u8,
    )
}

fn test_sign_rrset_with_labels(
    rrset: &[ResourceRecord],
    signer: &DnsName,
    key: &DnskeyData,
    pair: &ring::signature::Ed25519KeyPair,
    now: u32,
    labels: u8,
) -> ResourceRecord {
    test_sign_rrset_with_validity(rrset, signer, key, pair, labels, now - 600, now + 600)
}

fn test_sign_rrset_with_validity(
    rrset: &[ResourceRecord],
    signer: &DnsName,
    key: &DnskeyData,
    pair: &ring::signature::Ed25519KeyPair,
    labels: u8,
    sig_inception: u32,
    sig_expiration: u32,
) -> ResourceRecord {
    use crate::dnssec::algorithms::RrsigData;
    use crate::dnssec::rrsig::canonical_signed_data;

    let owner = &rrset[0].name;
    let mut signer_wire = Vec::new();
    signer.encode(&mut signer_wire);
    let mut sig = RrsigData {
        type_covered: u16::from(rrset[0].rtype),
        algorithm: key.algorithm,
        labels,
        original_ttl: rrset[0].ttl,
        sig_expiration,
        sig_inception,
        key_tag: key.key_tag(),
        signer_name: signer_wire.clone(),
        signature: Vec::new(),
    };
    let signed = canonical_signed_data(RecordClass::IN, rrset, &sig).unwrap();
    sig.signature = pair.sign(&signed).as_ref().to_vec();
    let mut data = Vec::new();
    data.extend_from_slice(&sig.type_covered.to_be_bytes());
    data.push(u8::from(sig.algorithm));
    data.push(sig.labels);
    data.extend_from_slice(&sig.original_ttl.to_be_bytes());
    data.extend_from_slice(&sig.sig_expiration.to_be_bytes());
    data.extend_from_slice(&sig.sig_inception.to_be_bytes());
    data.extend_from_slice(&sig.key_tag.to_be_bytes());
    data.extend_from_slice(&signer_wire);
    data.extend_from_slice(&sig.signature);
    ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::RRSIG,
        rclass: RecordClass::IN,
        ttl: rrset[0].ttl,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data,
        },
    }
}

fn test_nsec_record(owner: &str, next: &str, types: &[u16]) -> ResourceRecord {
    let mut data = Vec::new();
    DnsName::from_str(next).unwrap().encode(&mut data);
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
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data,
        },
    }
}

fn test_root_anchor(key: &DnskeyData) -> TrustAnchor {
    use sha2::Digest;

    let mut input = Vec::new();
    DnsName::root().encode(&mut input);
    input.extend_from_slice(&key.to_rdata());
    let digest = sha2::Sha256::digest(input);
    TrustAnchor {
        key_tag: key.key_tag(),
        algorithm: key.algorithm,
        digest_hex: digest.iter().map(|byte| format!("{byte:02X}")).collect(),
    }
}

#[tokio::test]
async fn validating_resolver_sets_ad_only_after_positive_rrset_verification() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use tokio::net::UdpSocket;

    // A local upstream keeps the test hermetic: it records every question
    // and answers NOERROR with no records and no denial proof, which is
    // what an upstream path that withholds DNSSEC data returns.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = socket.local_addr().unwrap();
    let questions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = questions.clone();
    let upstream = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();
            seen.lock()
                .unwrap()
                .push((question.name.clone(), question.qtype));
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![question],
                answers: vec![],
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![upstream_addr],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let (response, signer, key) = signed_test_answer();
    let expires_at = Instant::now() + Duration::from_secs(60);
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        resolver
            .cache_zone_keys(zone, vec![key.clone()], expires_at)
            .await;
    }

    let status = resolver
        .validate_response(
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::A,
            &response,
        )
        .await;
    assert_eq!(status, ValidationStatus::Secure);
    let mut verified = response.clone();
    DnssecValidator::set_ad_bit(&mut verified, status);
    assert!(verified.header.ad);

    let mut forged = response.clone();
    if let RData::Raw { data, .. } = &mut forged.answers[1].rdata {
        *data.last_mut().unwrap() ^= 1;
    }
    let status = resolver
        .validate_response(
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::A,
            &forged,
        )
        .await;
    assert_eq!(status, ValidationStatus::Bogus);
    DnssecValidator::set_ad_bit(&mut forged, status);
    assert!(!forged.header.ad);

    let mut denial = response.clone();
    denial.authority.push(ResourceRecord {
        name: signer,
        rtype: RecordType::NSEC,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data: vec![0],
        },
    });
    // DNSSEC-A-2: an NSEC in the authority section no longer stops
    // validation early; every RRset is classified, and this unsigned,
    // malformed NSEC inside the signed zone makes the response Bogus.
    assert_eq!(
        resolver
            .validate_response(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::A,
                &denial,
            )
            .await,
        ValidationStatus::Bogus
    );

    // Every key above came from the zone key cache.
    assert!(
        questions.lock().unwrap().is_empty(),
        "signed, forged and denial cases must not query upstream"
    );

    // The zone is known to be signed and no authenticated DS denial makes
    // www.example.test an insecure delegation, so an answer stripped of
    // its RRSIG is Bogus (RFC 4035 section 5), never served without AD.
    let mut unsigned = response;
    unsigned.answers.pop();
    assert_eq!(
        resolver
            .validate_response(
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::A,
                &unsigned,
            )
            .await,
        ValidationStatus::Bogus
    );
    // The only upstream question is the DS lookup that looks for that
    // denial, and the upstream returned none.
    assert_eq!(
        *questions.lock().unwrap(),
        vec![(
            DnsName::from_str("www.example.test").unwrap(),
            RecordType::DS
        )]
    );
    upstream.abort();
}

#[tokio::test]
async fn qname_minimization_validates_and_reuses_signed_intermediate_answers() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::RecordClass;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    let (root_key, root_pair) = test_dnskey_pair(93, 257);
    let resolver = Resolver::new(
        CacheStore::new(32, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        true,
        30,
    );
    resolver
        .cache_zone_keys(
            DnsName::root(),
            vec![root_key.clone()],
            Instant::now() + Duration::from_secs(300),
        )
        .await;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = socket.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let mut observed = Vec::new();
        for index in 0..4 {
            let mut packet = [0u8; 4096];
            let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();
            observed.push((question.name.to_dotted(), question.qtype));

            // The first run receives signed data for com. and
            // example.com.; the second run must reuse both validated
            // intermediate cache entries and ask upstream only for the
            // original full QNAME.
            let answer = ResourceRecord {
                name: question.name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 30,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, index + 1)),
            };
            let now = unix_time().unwrap();
            let signature = test_sign_rrset(
                std::slice::from_ref(&answer),
                &DnsName::root(),
                &root_key,
                &root_pair,
                now,
            );
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: false,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 2,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers: vec![answer, signature],
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            socket.send_to(&response.encode(), peer).await.unwrap();
        }
        observed
    });

    let name = DnsName::from_str("www.example.com.").unwrap();
    let first = crate::resolver::iterator::iterate_with_tcp_pool(
        &name,
        RecordType::A,
        &[server],
        resolver.iteration_config(true, true),
        &TcpUpstreamPool::new(),
    )
    .await
    .unwrap();
    assert!(first.header.aa);

    for intermediate in ["com.", "example.com."] {
        let key = CacheKey::new(
            DnsName::from_str(intermediate).unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        let entry = resolver.inner.cache.lookup_internal(&key).unwrap();
        assert_eq!(entry.validation_status, Some(ValidationStatus::Secure));
    }

    let second = crate::resolver::iterator::iterate_with_tcp_pool(
        &name,
        RecordType::A,
        &[server],
        resolver.iteration_config(true, true),
        &TcpUpstreamPool::new(),
    )
    .await
    .unwrap();
    assert!(second.header.aa);
    assert_eq!(
        upstream.await.unwrap(),
        vec![
            ("com.".into(), RecordType::A),
            ("example.com.".into(), RecordType::A),
            ("www.example.com.".into(), RecordType::A),
            ("www.example.com.".into(), RecordType::A),
        ]
    );
}

#[tokio::test]
#[ignore = "run with the signed BIND DNSSEC QNAME-minimization harness"]
async fn qname_minimization_validates_and_reuses_bind_signed_intermediates() {
    use crate::dnssec::algorithms::Algorithm;
    use base64::Engine as _;
    use std::net::SocketAddr;

    let server: SocketAddr = std::env::var("RDNS_QNAME_DNSSEC_SERVER")
        .expect("harness must provide RDNS_QNAME_DNSSEC_SERVER")
        .parse()
        .expect("harness server must be a socket address");
    let key_file = std::env::var("RDNS_QNAME_DNSSEC_KEYS_FILE")
        .expect("harness must provide RDNS_QNAME_DNSSEC_KEYS_FILE");
    let denial_type = match std::env::var("RDNS_QNAME_DNSSEC_DENIAL")
        .as_deref()
        .unwrap_or("NSEC")
    {
        "NSEC" => RecordType::NSEC,
        "NSEC3" => RecordType::NSEC3,
        other => panic!("unsupported harness denial type {other}"),
    };
    let has_signed_delegation = std::env::var_os("RDNS_QNAME_DNSSEC_DELEGATION").is_some();
    let key_text = std::fs::read_to_string(key_file).expect("read BIND DNSKEY fixture");
    let mut keys = Vec::new();
    for line in key_text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(index) = fields.iter().position(|field| *field == "DNSKEY") else {
            continue;
        };
        if fields.len() < index + 5 {
            continue;
        }
        let public_key = fields[index + 4..].join("");
        keys.push(DnskeyData {
            flags: fields[index + 1].parse().expect("DNSKEY flags"),
            protocol: fields[index + 2].parse().expect("DNSKEY protocol"),
            algorithm: Algorithm::from(fields[index + 3].parse::<u8>().expect("DNSKEY algorithm")),
            public_key: base64::engine::general_purpose::STANDARD
                .decode(public_key)
                .expect("DNSKEY public key is base64"),
        });
    }
    assert!(
        keys.iter().any(DnskeyData::is_ksk),
        "fixture must include its KSK"
    );
    assert!(
        keys.iter().any(|key| key.is_zone_key() && !key.is_ksk()),
        "fixture must include its ZSK"
    );
    let anchor_algorithm = std::env::var("RDNS_QNAME_DNSSEC_ANCHOR_ALGORITHM")
        .ok()
        .map(|value| {
            value
                .parse::<u8>()
                .expect("anchor algorithm must be numeric")
        });
    let ksk = keys
        .iter()
        .find(|key| {
            key.is_ksk()
                && anchor_algorithm.is_none_or(|algorithm| u8::from(key.algorithm) == algorithm)
        })
        .expect("fixture must include a KSK for the selected trust-anchor algorithm");

    let mut resolver = Resolver::new(
        CacheStore::new(32, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        true,
        30,
    );
    Arc::get_mut(&mut resolver.inner)
        .expect("resolver is uniquely owned before test setup")
        .trust_anchors = vec![test_root_anchor(ksk)];
    Arc::get_mut(&mut resolver.inner)
        .expect("resolver is uniquely owned before test setup")
        .root_hints = vec![server];

    let direct_anchor_probe = std::env::var_os("RDNS_QNAME_DNSSEC_DIRECT_ANCHOR").is_some();
    let query_name = DnsName::from_str(
        &std::env::var("RDNS_QNAME_DNSSEC_NAME").unwrap_or_else(|_| "www.example.com.".to_string()),
    )
    .expect("harness query name must be valid");
    let observed_validation = Arc::new(std::sync::Mutex::new(Vec::new()));
    let validator = resolver.clone();
    let observed = observed_validation.clone();
    let mut first_config = resolver.iteration_config(true, true);
    first_config.intermediate_response_validator = Some(Arc::new(move |name, qtype, response| {
        let validator = validator.clone();
        let observed = observed.clone();
        Box::pin(async move {
            let status = validator.validate_response(&name, qtype, &response).await;
            observed.lock().unwrap().push((name.to_dotted(), status));
            status
        }) as std::pin::Pin<Box<dyn std::future::Future<Output = ValidationStatus> + Send>>
    }));
    let first = crate::resolver::iterator::iterate_with_tcp_pool(
        &query_name,
        RecordType::A,
        &[server],
        first_config,
        &TcpUpstreamPool::new(),
    )
    .await
    .expect("first minimized walk through BIND");
    assert!(first.header.aa);
    let first_status = resolver
        .validate_response(&query_name, RecordType::A, &first)
        .await;
    if first_status != ValidationStatus::Secure {
        let cached_root_key_count = resolver
            .cached_zone_keys(&DnsName::root())
            .await
            .map_or(0, |keys| keys.keys.len());
        let root_dnskey_diagnostic = match resolver
            .fetch_dnssec_material(&DnsName::root(), RecordType::DNSKEY)
            .await
        {
            Ok(response) => {
                let records = message_records(&response);
                chain::authenticate_root_dnskey_rrset_with_validators(
                    &records,
                    &resolver.inner.trust_anchors,
                    unix_time().expect("test clock must be valid"),
                )
                .map(|keys| format!("authenticated {} DNSKEYs", keys.keys.len()))
                .unwrap_or_else(|error| format!("authentication error: {error}"))
            }
            Err(error) => format!("fetch error: {error}"),
        };
        eprintln!(
            "DNSSEC diagnostic: status={first_status:?}, answers={:?}, authority={:?}, cached_root_keys={cached_root_key_count}, root_dnskey={root_dnskey_diagnostic}, intermediate_statuses={:?}",
            first
                .answers
                .iter()
                .map(|rr| (rr.name.to_dotted(), rr.rtype))
                .collect::<Vec<_>>(),
            first
                .authority
                .iter()
                .map(|rr| (rr.name.to_dotted(), rr.rtype))
                .collect::<Vec<_>>(),
            observed_validation.lock().unwrap().as_slice(),
        );
    }
    assert_eq!(
        first_status,
        ValidationStatus::Secure,
        "independent BIND signature must validate through the production validator"
    );
    if direct_anchor_probe {
        assert_eq!(
            *observed_validation.lock().unwrap(),
            vec![
                ("com.".to_string(), ValidationStatus::Secure),
                ("example.com.".to_string(), ValidationStatus::Secure),
            ],
            "each minimized intermediate answer must validate Secure"
        );
        let authenticated_zone_keys = resolver
            .cached_zone_keys(&DnsName::root())
            .await
            .expect("root DNSKEY RRset must authenticate from the Ed448 DS anchor");
        assert!(authenticated_zone_keys.keys.iter().any(DnskeyData::is_ksk));
        assert!(
            authenticated_zone_keys.keys.iter().any(|key| {
                key.algorithm == crate::dnssec::algorithms::Algorithm::Ed448
                    && key.is_zone_key()
                    && !key.is_ksk()
            }),
            "authenticated DNSKEY RRset must contain the Ed448 ZSK"
        );
        let second = crate::resolver::iterator::iterate_with_tcp_pool(
            &query_name,
            RecordType::A,
            &[server],
            resolver.iteration_config(true, true),
            &TcpUpstreamPool::new(),
        )
        .await
        .expect("second signed lookup with the validated Ed448 key cache");
        assert!(second.header.aa);
        assert_eq!(
            resolver
                .validate_response(&query_name, RecordType::A, &second)
                .await,
            ValidationStatus::Secure,
            "second Ed448-signed answer must remain Secure"
        );
        return;
    }
    let expected_intermediate_validations = if has_signed_delegation {
        vec![("example.com.".to_string(), ValidationStatus::Secure)]
    } else {
        vec![
            ("com.".to_string(), ValidationStatus::Secure),
            ("example.com.".to_string(), ValidationStatus::Secure),
        ]
    };
    assert_eq!(
        *observed_validation.lock().unwrap(),
        expected_intermediate_validations,
        "the production validator must authenticate each minimized BIND answer"
    );
    let authenticated_root_keys = resolver
        .cached_zone_keys(&DnsName::root())
        .await
        .expect("root DNSKEY RRset must be fetched and authenticated from BIND");
    assert!(authenticated_root_keys.keys.iter().any(DnskeyData::is_ksk));
    assert!(
        authenticated_root_keys
            .keys
            .iter()
            .any(|key| key.is_zone_key() && !key.is_ksk()),
        "authenticated root DNSKEY RRset must contain the signing ZSK"
    );
    if has_signed_delegation {
        let authenticated_child_keys = resolver
            .cached_zone_keys(&DnsName::from_str("com.").unwrap())
            .await
            .expect("the signed com delegation DNSKEY RRset must be authenticated");
        assert!(authenticated_child_keys.keys.iter().any(DnskeyData::is_ksk));
        assert!(
            authenticated_child_keys
                .keys
                .iter()
                .any(|key| key.is_zone_key() && !key.is_ksk()),
            "authenticated child DNSKEY RRset must contain its signing ZSK"
        );
    }

    let cached_intermediates: &[&str] = if has_signed_delegation {
        assert!(
            resolver
                .inner
                .cache
                .lookup_internal(&CacheKey::new(
                    DnsName::from_str("com.").unwrap(),
                    RecordType::A,
                    RecordClass::IN,
                ))
                .is_none(),
            "the com referral must update the delegation cache, not the answer cache"
        );
        &["example.com."]
    } else {
        &["com.", "example.com."]
    };
    for intermediate in cached_intermediates {
        let key = CacheKey::new(
            DnsName::from_str(intermediate).unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        assert_eq!(
            resolver
                .inner
                .cache
                .lookup_internal(&key)
                .unwrap()
                .validation_status,
            Some(ValidationStatus::Secure),
            "only cryptographically validated BIND intermediates may be reused"
        );
        let entry = resolver.inner.cache.lookup_internal(&key).unwrap();
        let is_negative_intermediate = (*intermediate == "com." && !has_signed_delegation)
            || (*intermediate == "example.com." && has_signed_delegation);
        if is_negative_intermediate {
            assert!(
                entry.negative,
                "the selected intermediate must be cached as authenticated NODATA"
            );
            assert!(
                entry
                    .authority
                    .iter()
                    .any(|record| record.rtype == denial_type),
                "the cached NODATA response must retain its signed denial proof"
            );
            assert!(
                entry.authority.iter().any(|record| {
                    record.rtype == RecordType::RRSIG
                        && matches!(&record.rdata, RData::Raw { data, .. }
                            if RrsigData::from_rdata(data)
                                .is_some_and(|signature| signature.type_covered == u16::from(denial_type)))
                }),
                "the cached NODATA response must retain the denial signature"
            );
            let cached_response = resolver.build_cached_response(
                &DnsName::from_str(intermediate).unwrap(),
                RecordType::A,
                RecordClass::IN,
                &entry,
            );
            assert_eq!(
                resolver
                    .validate_response(
                        &DnsName::from_str(intermediate).unwrap(),
                        RecordType::A,
                        &cached_response,
                    )
                    .await,
                ValidationStatus::Secure,
                "the cached NODATA response must remain independently revalidatable"
            );
        } else {
            assert!(
                !entry.negative,
                "the intermediate A response must be positive"
            );
        }
    }

    let second = crate::resolver::iterator::iterate_with_tcp_pool(
        &query_name,
        RecordType::A,
        &[server],
        resolver.iteration_config(true, true),
        &TcpUpstreamPool::new(),
    )
    .await
    .expect("second minimized walk using the validated intermediate cache");
    assert!(second.header.aa);
    assert_eq!(
        resolver
            .validate_response(&query_name, RecordType::A, &second)
            .await,
        ValidationStatus::Secure
    );
}

#[tokio::test]
#[ignore = "run with the signed BIND NSEC3 Opt-Out delegation harness"]
async fn qname_minimization_authenticates_nsec3_optout_delegation_as_insecure() {
    use crate::dnssec::algorithms::Algorithm;
    use base64::Engine as _;
    use std::net::SocketAddr;

    let server: SocketAddr = std::env::var("RDNS_QNAME_OPTOUT_SERVER")
        .expect("harness must provide RDNS_QNAME_OPTOUT_SERVER")
        .parse()
        .expect("harness server must be a socket address");
    let key_file = std::env::var("RDNS_QNAME_OPTOUT_KEYS_FILE")
        .expect("harness must provide RDNS_QNAME_OPTOUT_KEYS_FILE");
    let key_text = std::fs::read_to_string(key_file).expect("read BIND root DNSKEY fixture");
    let mut keys = Vec::new();
    for line in key_text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(index) = fields.iter().position(|field| *field == "DNSKEY") else {
            continue;
        };
        if fields.len() < index + 5 {
            continue;
        }
        keys.push(DnskeyData {
            flags: fields[index + 1].parse().expect("DNSKEY flags"),
            protocol: fields[index + 2].parse().expect("DNSKEY protocol"),
            algorithm: Algorithm::from(fields[index + 3].parse::<u8>().expect("DNSKEY algorithm")),
            public_key: base64::engine::general_purpose::STANDARD
                .decode(fields[index + 4..].join(""))
                .expect("DNSKEY public key is base64"),
        });
    }
    let ksk = keys
        .iter()
        .find(|key| key.is_ksk())
        .expect("fixture must include a root KSK");

    let mut resolver = Resolver::new(
        CacheStore::new(32, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        true,
        30,
    );
    let inner =
        Arc::get_mut(&mut resolver.inner).expect("resolver is uniquely owned before test setup");
    inner.trust_anchors = vec![test_root_anchor(ksk)];
    inner.root_hints = vec![server];

    let query_name = DnsName::from_str("www.example.com.").unwrap();
    let response = crate::resolver::iterator::iterate_with_tcp_pool(
        &query_name,
        RecordType::A,
        &[server],
        resolver.iteration_config(true, true),
        &TcpUpstreamPool::new(),
    )
    .await
    .expect("resolve through the signed parent and unsigned Opt-Out child");

    assert_eq!(
        response.header.rcode,
        crate::protocol::rcode::Rcode::NoError
    );
    assert!(
        response.header.aa,
        "the unsigned child must answer authoritatively"
    );
    assert!(
        response.answers.iter().any(|record| {
            record.name == query_name
                && record.rtype == RecordType::A
                && record.rclass == RecordClass::IN
        }),
        "the unsigned child A answer must be returned"
    );
    assert!(
        !response.header.ad,
        "an NSEC3 Opt-Out proof cannot authenticate the unsigned delegation"
    );
    assert_eq!(
        resolver
            .validate_response(&query_name, RecordType::A, &response)
            .await,
        ValidationStatus::Insecure,
        "only the parent's authenticated Opt-Out DS-absence proof can classify the child Insecure"
    );
    assert!(
        resolver
            .cached_zone_keys(&DnsName::from_str("com.").unwrap())
            .await
            .is_some(),
        "the signed parent DNSKEY chain must be authenticated"
    );
    assert!(
        resolver
            .cached_zone_keys(&DnsName::from_str("example.com.").unwrap())
            .await
            .is_none(),
        "an Opt-Out insecure child must not be treated as a signed DNSKEY zone"
    );
}

#[tokio::test]
#[ignore = "run with the live production-anchor QNAME-minimization harness"]
async fn qname_minimization_validates_live_com_denial_with_packaged_root_anchor() {
    use std::net::SocketAddr;

    let server: SocketAddr = std::env::var("RDNS_PRODUCTION_ANCHOR_SERVER")
        .expect("harness must provide RDNS_PRODUCTION_ANCHOR_SERVER")
        .parse()
        .expect("harness server must be a socket address");
    let query_name = DnsName::from_str(
        &std::env::var("RDNS_PRODUCTION_ANCHOR_QNAME")
            .expect("harness must provide RDNS_PRODUCTION_ANCHOR_QNAME"),
    )
    .expect("harness QNAME must be valid");

    let mut resolver = Resolver::new(
        CacheStore::new(32, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        true,
        30,
    );
    Arc::get_mut(&mut resolver.inner)
        .expect("resolver is uniquely owned before test setup")
        .root_hints = vec![server];

    let mut response = resolver
        .resolve_recursive(&query_name, RecordType::A, true, true)
        .await
        .expect("iterative query must complete before DNSSEC assertions");
    let now = unix_time().expect("test clock must be after the Unix epoch");
    let root_keys = resolver
        .authenticated_zone_keys(&DnsName::root(), now)
        .await
        .expect("packaged production root anchor must authenticate root DNSKEYs");
    assert!(
        root_keys
            .iter()
            .any(|key| key.is_ksk() && key.key_tag() == 38696)
    );
    let com_keys = resolver
        .authenticated_zone_keys(&DnsName::from_str("com.").unwrap(), now)
        .await
        .expect("the root-signed .com DS must authenticate .com DNSKEYs");
    assert!(!com_keys.is_empty());
    let validation = resolver
        .validate_response(&query_name, RecordType::A, &response)
        .await;
    assert_eq!(
        validation,
        ValidationStatus::Insecure,
        "the .com NSEC3 Opt-Out denial is insecure (RFC 5155 section 9.2), never secure NXDOMAIN"
    );
    DnssecValidator::set_ad_bit(&mut response, validation);
    assert_eq!(
        response.header.rcode,
        crate::protocol::rcode::Rcode::NxDomain
    );
    assert!(
        response.header.aa,
        "the .com authority must answer the query"
    );
    assert!(!response.header.ad, "an Opt-Out denial must not set AD");
    assert!(response.answers.is_empty());
    assert!(
        response
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    assert!(
        response
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::NSEC3)
    );
    assert!(
        response.authority.iter().any(|rr| {
            rr.rtype == RecordType::RRSIG
                && matches!(&rr.rdata, RData::Raw { data, .. }
                    if RrsigData::from_rdata(data)
                        .is_some_and(|signature| signature.type_covered == u16::from(RecordType::NSEC3)))
        }),
        "the authenticated NSEC3 denial signature must be present"
    );

    let root_keys = resolver
        .cached_zone_keys(&DnsName::root())
        .await
        .expect("root DNSKEY RRset must be authenticated against packaged anchors");
    assert!(
        root_keys
            .keys
            .iter()
            .any(|key| key.is_ksk() && key.key_tag() == 38696),
        "the root DNSKEY cache must contain the packaged KSK-2024 anchor"
    );
    assert!(
        resolver
            .cached_zone_keys(&DnsName::from_str("com.").unwrap())
            .await
            .is_some(),
        "the parent-signed .com DS must authenticate the .com DNSKEY RRset"
    );
}

#[tokio::test]
#[ignore = "requires the isolated production-anchor signed-zone interop harness"]
async fn qname_minimization_validates_secure_nsec3_negative_with_packaged_root_anchor() {
    use std::net::SocketAddr;

    let root_server: SocketAddr = std::env::var("RDNS_PRODUCTION_ANCHOR_SERVER")
        .expect("harness must provide RDNS_PRODUCTION_ANCHOR_SERVER")
        .parse()
        .expect("root server must be a socket address");
    let tld_name = DnsName::from_str(
        &std::env::var("RDNS_PRODUCTION_ANCHOR_TLD")
            .expect("harness must provide RDNS_PRODUCTION_ANCHOR_TLD"),
    )
    .expect("TLD name must be valid");
    let child_name = DnsName::from_str(
        &std::env::var("RDNS_PRODUCTION_ANCHOR_CHILD")
            .expect("harness must provide RDNS_PRODUCTION_ANCHOR_CHILD"),
    )
    .expect("child zone name must be valid");
    let query_name = DnsName::from_str(
        &std::env::var("RDNS_PRODUCTION_ANCHOR_QNAME")
            .expect("harness must provide RDNS_PRODUCTION_ANCHOR_QNAME"),
    )
    .expect("QNAME must be valid");
    let expect_nxdomain =
        std::env::var("RDNS_PRODUCTION_ANCHOR_EXPECT_NXDOMAIN").is_ok_and(|value| value == "1");

    let mut resolver = Resolver::new(
        CacheStore::new(32, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        true,
        30,
    );
    Arc::get_mut(&mut resolver.inner)
        .expect("resolver is uniquely owned before test setup")
        .root_hints = vec![root_server];

    let mut response = resolver
        .resolve_recursive(&query_name, RecordType::MX, true, true)
        .await
        .expect("iterative Secure NODATA query must complete");
    let now = unix_time().expect("test clock must be after the Unix epoch");
    let root_keys = resolver
        .authenticated_zone_keys(&DnsName::root(), now)
        .await
        .expect("packaged production root anchor must authenticate root DNSKEYs");
    assert!(
        root_keys
            .iter()
            .any(|key| key.is_ksk() && key.key_tag() == 38696)
    );
    let tld_keys = resolver
        .authenticated_zone_keys(&tld_name, now)
        .await
        .expect("root-signed TLD DS must authenticate TLD DNSKEYs");
    assert!(!tld_keys.is_empty());
    let child_keys = resolver
        .authenticated_zone_keys(&child_name, now)
        .await
        .expect("TLD-signed child DS must authenticate child DNSKEYs");
    assert!(!child_keys.is_empty());

    let denial_records = response
        .authority
        .iter()
        .filter(|rr| matches!(rr.rtype, RecordType::NSEC | RecordType::NSEC3))
        .cloned()
        .collect::<Vec<_>>();
    let nsec3_owners = denial_records
        .iter()
        .filter(|rr| rr.rtype == RecordType::NSEC3)
        .map(|rr| rr.name.clone())
        .collect::<HashSet<_>>();
    let minimum_nsec3_owners = if expect_nxdomain { 3 } else { 1 };
    assert!(
        nsec3_owners.len() >= minimum_nsec3_owners,
        "expected at least {minimum_nsec3_owners} distinct NSEC3 proof owners, got {}",
        nsec3_owners.len()
    );
    println!("negative_proof_nsec3_owner_count={}", nsec3_owners.len());
    assert_eq!(
        crate::dnssec::denial::prove_denial(
            &query_name,
            RecordType::MX,
            expect_nxdomain,
            &denial_records,
        ),
        crate::dnssec::denial::DenialProof::Proven,
        "the captured exact NSEC3 proof must prove the expected negative answer"
    );
    let validation = resolver
        .validate_response(&query_name, RecordType::MX, &response)
        .await;
    assert_eq!(validation, ValidationStatus::Secure);
    DnssecValidator::set_ad_bit(&mut response, validation);
    assert_eq!(
        response.header.rcode,
        if expect_nxdomain {
            crate::protocol::rcode::Rcode::NxDomain
        } else {
            crate::protocol::rcode::Rcode::NoError
        }
    );
    assert!(
        response.header.aa,
        "child authority must answer the final query"
    );
    assert!(response.header.ad, "authenticated denial must set AD");
    assert!(
        response.answers.is_empty(),
        "negative fixture must have an empty answer section"
    );
    assert!(
        response
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA)
    );
    assert!(
        response
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::NSEC3)
    );
    for covered in [RecordType::SOA, RecordType::NSEC3] {
        assert!(
            response.authority.iter().any(|rr| {
                rr.rtype == RecordType::RRSIG
                    && matches!(&rr.rdata, RData::Raw { data, .. }
                        if RrsigData::from_rdata(data)
                            .is_some_and(|signature| signature.type_covered == u16::from(covered)))
            }),
            "authenticated denial must retain the RRSIG covering {covered}"
        );
    }
    for owner in &nsec3_owners {
        assert!(
            response.authority.iter().any(|rr| {
                rr.rtype == RecordType::RRSIG
                    && rr.name == *owner
                    && matches!(&rr.rdata, RData::Raw { data, .. }
                        if RrsigData::from_rdata(data)
                            .is_some_and(|signature| signature.type_covered == u16::from(RecordType::NSEC3)))
            }),
            "every NSEC3 proof RRset must retain a covering signature: {owner}"
        );
    }
    assert!(
        response.authority.iter().any(|rr| {
            rr.rtype == RecordType::NSEC3
                && matches!(&rr.rdata, RData::Raw { data, .. } if data.get(1) == Some(&0))
        }),
        "fixture must use an NSEC3 proof with Opt-Out clear"
    );
    for zone in [&tld_name, &child_name] {
        assert!(
            resolver.cached_zone_keys(zone).await.is_some(),
            "authenticated key cache must retain {zone}"
        );
    }
}

#[tokio::test]
async fn validating_resolver_authenticates_nsec_nodata_before_setting_ad() {
    use crate::dnssec::algorithms::Algorithm;
    use crate::dnssec::denial::DenialProof;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let signer = DnsName::from_str("example.test").unwrap();
    let qname = DnsName::from_str("host.example.test").unwrap();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[83; 32]).unwrap();
    let key = DnskeyData {
        flags: 257,
        protocol: 3,
        algorithm: Algorithm::Ed25519,
        public_key: pair.public_key().as_ref().to_vec(),
    };
    let mut nsec_data = Vec::new();
    for label in DnsName::from_str("z.example.test").unwrap().labels() {
        nsec_data.push(label.len() as u8);
        nsec_data.extend_from_slice(label.as_bytes());
    }
    nsec_data.push(0);
    // A, RRSIG, NSEC. The queried AAAA and CNAME types are absent.
    nsec_data.extend_from_slice(&[0, 6, 0x40, 0, 0, 0, 0, 0x03]);
    let nsec = ResourceRecord {
        name: qname.clone(),
        rtype: RecordType::NSEC,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data: nsec_data,
        },
    };
    let signature = test_sign_rrset(
        std::slice::from_ref(&nsec),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let mut response = Message {
        header: Header {
            id: 7,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: None,
    };
    response.authority = vec![nsec, signature];
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        resolver
            .cache_zone_keys(
                zone,
                vec![key.clone()],
                Instant::now() + Duration::from_secs(60),
            )
            .await;
    }

    let status = resolver
        .validate_response(&qname, RecordType::AAAA, &response)
        .await;
    assert_eq!(status, ValidationStatus::Secure);

    let delegation_name = DnsName::from_str("child.example.test").unwrap();
    let parent_delegation_nsec =
        test_nsec_record("child.example.test", "z.example.test", &[2, 46, 47]);
    let parent_delegation_signature = test_sign_rrset(
        std::slice::from_ref(&parent_delegation_nsec),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let mut parent_delegation_response = response.clone();
    parent_delegation_response.header.rcode = Rcode::NoError;
    parent_delegation_response.authority =
        vec![parent_delegation_nsec, parent_delegation_signature];
    assert_eq!(
        resolver
            .validate_negative_response(
                &delegation_name,
                RecordType::AAAA,
                &parent_delegation_response,
            )
            .await,
        ValidationStatus::Bogus,
        "an authenticated parent-side delegation NSEC cannot prove child-side AAAA NODATA"
    );
    assert_eq!(
        resolver
            .validate_negative_response(
                &delegation_name,
                RecordType::DS,
                &parent_delegation_response,
            )
            .await,
        ValidationStatus::Secure,
        "the same authenticated parent-side NSEC still proves DS absence"
    );

    let mut forged = response.clone();
    if let RData::Raw { data, .. } = &mut forged.authority[1].rdata {
        *data.last_mut().unwrap() ^= 1;
    }
    assert_eq!(
        resolver
            .validate_response(&qname, RecordType::AAAA, &forged)
            .await,
        ValidationStatus::Bogus
    );

    assert_eq!(
        crate::dnssec::denial::prove_nsec_denial(
            &qname,
            RecordType::A,
            false,
            &[forged.authority[0].clone()],
        ),
        DenialProof::Invalid
    );

    let nxdomain_name = DnsName::from_str("missing.branch.example.test").unwrap();
    let make_nsec = |owner: &str, next: &str| {
        let mut data = Vec::new();
        for label in DnsName::from_str(next).unwrap().labels() {
            data.push(label.len() as u8);
            data.extend_from_slice(label.as_bytes());
        }
        data.push(0);
        // The closest-encloser apex has SOA; the non-apex proof owner
        // carries only the RRSIG and NSEC records used by this fixture.
        let first_window = if owner == "example.test" { 0x02 } else { 0x00 };
        data.extend_from_slice(&[0, 6, first_window, 0, 0, 0, 0, 0x03]);
        ResourceRecord {
            name: DnsName::from_str(owner).unwrap(),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC),
                data,
            },
        }
    };
    let nsec_closest = make_nsec("example.test", "a.example.test");
    let nsec_next_closer = make_nsec("a.example.test", "z.branch.example.test");
    let sig_closest = test_sign_rrset(
        std::slice::from_ref(&nsec_closest),
        &DnsName::from_str("example.test").unwrap(),
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let sig_next_closer = test_sign_rrset(
        std::slice::from_ref(&nsec_next_closer),
        &DnsName::from_str("example.test").unwrap(),
        &key,
        &pair,
        unix_time().unwrap(),
    );
    response.header.rcode = Rcode::NxDomain;
    response.authority = vec![nsec_closest, sig_closest, nsec_next_closer, sig_next_closer];
    assert_eq!(
        resolver
            .validate_response(&nxdomain_name, RecordType::A, &response)
            .await,
        ValidationStatus::Secure
    );
}

#[tokio::test]
async fn validating_resolver_authenticates_dname_and_checks_synthesized_cname() {
    use crate::dnssec::algorithms::Algorithm;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let signer = DnsName::from_str("example.test").unwrap();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[91; 32]).unwrap();
    let key = DnskeyData {
        flags: 257,
        protocol: 3,
        algorithm: Algorithm::Ed25519,
        public_key: pair.public_key().as_ref().to_vec(),
    };
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        resolver
            .cache_zone_keys(
                zone,
                vec![key.clone()],
                Instant::now() + Duration::from_secs(60),
            )
            .await;
    }

    let qname = DnsName::from_str("host.alias.example.test").unwrap();
    let dname_owner = DnsName::from_str("alias.example.test").unwrap();
    let mapped_target = DnsName::from_str("host.mapped.example.test").unwrap();
    let mut dname_rdata = Vec::new();
    DnsName::from_str("mapped.example.test")
        .unwrap()
        .encode(&mut dname_rdata);
    let dname = ResourceRecord {
        name: dname_owner,
        rtype: RecordType::DNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: 39,
            data: dname_rdata,
        },
    };
    let dname_signature = test_sign_rrset(
        std::slice::from_ref(&dname),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let cname = ResourceRecord {
        name: qname.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::CNAME(mapped_target.clone()),
    };
    let address = ResourceRecord {
        name: mapped_target.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A("192.0.2.91".parse().unwrap()),
    };
    let address_signature = test_sign_rrset(
        std::slice::from_ref(&address),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let response = Message {
        header: Header {
            id: 91,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 5,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![dname, dname_signature, cname, address, address_signature],
        authority: vec![],
        additional: vec![],
        edns: None,
    };

    let mut dname_only = response.clone();
    dname_only.answers.truncate(2);
    assert_eq!(
        resolver
            .validate_response(&qname, RecordType::A, &dname_only)
            .await,
        ValidationStatus::Secure,
        "the DNAME RRset signature validates independently"
    );
    let mut address_only = response.clone();
    address_only.answers = response.answers[3..].to_vec();
    assert_eq!(
        resolver
            .validate_response(&mapped_target, RecordType::A, &address_only)
            .await,
        ValidationStatus::Secure,
        "the terminal target RRset signature validates independently"
    );
    assert_eq!(
        resolver
            .validate_response(&qname, RecordType::A, &response)
            .await,
        ValidationStatus::Secure,
        "the DNAME signature authenticates its unsigned synthesized CNAME"
    );

    let mut mismatched_synthesis = response.clone();
    mismatched_synthesis.answers[2].rdata =
        RData::CNAME(DnsName::from_str("forged.mapped.example.test").unwrap());
    assert_eq!(
        resolver
            .validate_response(&qname, RecordType::A, &mismatched_synthesis)
            .await,
        ValidationStatus::Bogus,
        "an unsigned CNAME that does not match DNAME substitution cannot be Secure"
    );

    let mut unsigned_dname = response.clone();
    unsigned_dname.answers.remove(1);
    assert_ne!(
        resolver
            .validate_response(&qname, RecordType::A, &unsigned_dname)
            .await,
        ValidationStatus::Secure,
        "synthesized CNAME must not bypass authentication of its DNAME"
    );
}

#[tokio::test]
#[ignore = "run with the pinned BIND signed-DNAME interoperability harness"]
async fn validating_bind_signed_dname_answer_authenticates_synthesized_cname() {
    use crate::protocol::edns::EdnsOpt;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::Question;
    use base64::Engine as _;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;

    let server: SocketAddr = std::env::var("RDNS_DNAME_DNSSEC_SERVER")
        .expect("harness must provide RDNS_DNAME_DNSSEC_SERVER")
        .parse()
        .expect("harness server must be a socket address");
    let key_file = std::env::var("RDNS_DNAME_DNSSEC_KEYS_FILE")
        .expect("harness must provide RDNS_DNAME_DNSSEC_KEYS_FILE");
    let key_text = std::fs::read_to_string(key_file).expect("read BIND DNSKEY fixture");
    let mut keys = Vec::new();
    for line in key_text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(index) = fields.iter().position(|field| *field == "DNSKEY") else {
            continue;
        };
        if fields.len() < index + 5 {
            continue;
        }
        keys.push(DnskeyData {
            flags: fields[index + 1].parse().expect("DNSKEY flags"),
            protocol: fields[index + 2].parse().expect("DNSKEY protocol"),
            algorithm: crate::dnssec::algorithms::Algorithm::from(
                fields[index + 3].parse::<u8>().expect("DNSKEY algorithm"),
            ),
            public_key: base64::engine::general_purpose::STANDARD
                .decode(fields[index + 4..].join(""))
                .expect("DNSKEY public key is base64"),
        });
    }
    let ksk = keys
        .iter()
        .find(|key| key.is_ksk())
        .expect("BIND fixture must include a KSK");
    let mut resolver = Resolver::new(
        CacheStore::new(32, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        5,
    )
    .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
    let inner = Arc::get_mut(&mut resolver.inner).expect("resolver is uniquely owned");
    inner.trust_anchors = vec![test_root_anchor(ksk)];
    inner.root_hints = vec![server];

    let qname = DnsName::from_str("host.alias.test.").unwrap();
    let query = Message {
        header: Header {
            id: 0xD4A1,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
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
            name: qname.clone(),
            qtype: RecordType::A,
            qclass: RecordClass::IN,
        }],
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: Some(EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        }),
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    socket.send(&query.encode()).await.unwrap();
    let mut packet = [0u8; 4096];
    let len = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut packet))
        .await
        .expect("BIND DNAME response timed out")
        .expect("receive BIND DNAME response");
    let response = Message::decode(&packet[..len]).expect("decode BIND DNAME response");
    assert_eq!(response.questions[0].name, qname);
    assert!(
        response
            .answers
            .iter()
            .any(|rr| rr.rtype == RecordType::DNAME)
    );
    assert!(
        response
            .answers
            .iter()
            .any(|rr| rr.rtype == RecordType::CNAME)
    );
    assert!(response.answers.iter().any(|rr| {
        rr.name == DnsName::from_str("host.mapped.test.").unwrap() && rr.rtype == RecordType::A
    }));
    assert!(!response.answers.iter().any(|rr| {
        rr.name == qname
            && rr.rtype == RecordType::RRSIG
            && matches!(&rr.rdata, RData::Raw { data, .. }
                if RrsigData::from_rdata(data)
                    .is_some_and(|signature| signature.type_covered == u16::from(RecordType::CNAME)))
    }));
    assert_eq!(
        resolver
            .validate_response(&qname, RecordType::A, &response)
            .await,
        ValidationStatus::Secure,
        "the independent BIND DNAME signature authenticates its synthesized CNAME"
    );

    let mut forged = response.clone();
    let synthesized = forged
        .answers
        .iter_mut()
        .find(|rr| rr.rtype == RecordType::CNAME && rr.name == qname)
        .expect("BIND response contains synthesized CNAME");
    synthesized.rdata = RData::CNAME(DnsName::from_str("forged.mapped.test.").unwrap());
    assert_eq!(
        resolver
            .validate_response(&qname, RecordType::A, &forged)
            .await,
        ValidationStatus::Bogus,
        "a forged CNAME target cannot inherit the valid BIND DNAME signature"
    );

    let synthesized = resolver
        .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, true)
        .await;
    assert_eq!(synthesized.header.rcode, Rcode::NoError, "{synthesized:?}");
    assert!(
        synthesized.header.ad,
        "validated DNS64 answer should set AD"
    );
    assert!(
        synthesized.answers.iter().any(|rr| {
            rr.name == DnsName::from_str("host.mapped.test.").unwrap()
                && rr.rtype == RecordType::AAAA
                && rr.rdata == RData::AAAA("2001:db8:64::c000:25b".parse().unwrap())
        }),
        "expected DNS64 AAAA synthesized from the signed DNAME target A: {synthesized:?}"
    );
    assert!(
        synthesized.answers.iter().any(|rr| {
            rr.rtype == RecordType::DNAME && rr.name == DnsName::from_str("alias.test.").unwrap()
        }),
        "signed DNAME must remain in the synthesized answer: {synthesized:?}"
    );

    let cached_without_do = resolver
        .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, false)
        .await;
    assert_eq!(
        cached_without_do.header.rcode,
        Rcode::NoError,
        "{cached_without_do:?}"
    );
    assert!(
        !cached_without_do.header.ad,
        "RFC 6147 §5.5 requires AD clear for DO=0"
    );
    assert!(
        cached_without_do.answers.iter().any(|rr| {
            rr.name == DnsName::from_str("host.mapped.test.").unwrap()
                && rr.rtype == RecordType::AAAA
        }),
        "cached DNS64 answer lost its synthesized AAAA: {cached_without_do:?}"
    );
    assert!(
        cached_without_do.answers.iter().any(|rr| {
            rr.rtype == RecordType::DNAME && rr.name == DnsName::from_str("alias.test.").unwrap()
        }),
        "cached DNS64 answer lost its DNAME chain: {cached_without_do:?}"
    );
    assert!(
        !cached_without_do
            .answers
            .iter()
            .any(|rr| rr.rtype == RecordType::RRSIG)
    );
}

#[tokio::test]
async fn signed_nsec_and_nsec3_denials_reject_adversarial_proofs() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use std::time::Duration;

    let now = unix_time().unwrap();
    let root = DnsName::root();
    let test = DnsName::from_str("test").unwrap();
    let signer = DnsName::from_str("example.test").unwrap();
    let attacker = DnsName::from_str("attacker.test").unwrap();
    let nxdomain_name = DnsName::from_str("missing.example.test").unwrap();
    let nodata_name = DnsName::from_str("host.example.test").unwrap();
    let (key, pair) = test_dnskey_pair(87, 256);
    let (attacker_key, attacker_pair) = test_dnskey_pair(88, 256);
    let resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    for zone in [root, test, signer.clone(), attacker.clone()] {
        let zone_key = if zone == attacker {
            attacker_key.clone()
        } else {
            key.clone()
        };
        resolver
            .cache_zone_keys(
                zone,
                vec![zone_key],
                Instant::now() + Duration::from_secs(300),
            )
            .await;
    }
    let make_response = |rcode: Rcode, authority: Vec<ResourceRecord>| Message {
        header: Header {
            id: 1,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode,
            qd_count: 0,
            an_count: 0,
            ns_count: authority.len() as u16,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![],
        authority,
        additional: vec![],
        edns: None,
    };
    let sign =
        |rr: &ResourceRecord| test_sign_rrset(std::slice::from_ref(rr), &signer, &key, &pair, now);
    let sign_nsec_set = |records: &[ResourceRecord], expired_index: Option<usize>| {
        let mut signed = Vec::new();
        for (index, record) in records.iter().enumerate() {
            signed.push(record.clone());
            let signature = if expired_index == Some(index) {
                test_sign_rrset_with_validity(
                    std::slice::from_ref(record),
                    &signer,
                    &key,
                    &pair,
                    record.name.labels().len() as u8,
                    now.saturating_sub(600),
                    now.saturating_sub(1),
                )
            } else {
                sign(record)
            };
            signed.push(signature);
        }
        signed
    };
    let valid_nsec = [
        test_nsec_record("example.test", "a.example.test", &[2, 6, 46, 47, 48]),
        test_nsec_record("a.example.test", "0.example.test", &[1, 46, 47]),
    ];
    assert_eq!(
        resolver
            .validate_negative_response(
                &nxdomain_name,
                RecordType::A,
                &make_response(Rcode::NxDomain, sign_nsec_set(&valid_nsec, None)),
            )
            .await,
        ValidationStatus::Secure,
        "the signed NSEC control fixture must validate before break cases"
    );

    let wildcard_qname = DnsName::from_str("www.branch.example.test").unwrap();
    let wildcard_answer = ResourceRecord {
        name: wildcard_qname.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A("192.0.2.55".parse().unwrap()),
    };
    let wildcard_signature = test_sign_rrset_with_labels(
        std::slice::from_ref(&wildcard_answer),
        &signer,
        &key,
        &pair,
        now,
        2,
    );
    let wildcard_conflicting_nsec = [
        test_nsec_record("a.example.test", "z.example.test", &[1, 46, 47]),
        test_nsec_record("branch.example.test", "z.example.test", &[1, 46, 47]),
    ];
    let mut wildcard_conflicting_response = make_response(
        Rcode::NoError,
        sign_nsec_set(&wildcard_conflicting_nsec, None),
    );
    wildcard_conflicting_response.answers = vec![wildcard_answer, wildcard_signature];
    assert_eq!(
        resolver
            .validate_response(
                &wildcard_qname,
                RecordType::A,
                &wildcard_conflicting_response,
            )
            .await,
        ValidationStatus::Bogus,
        "an authenticated exact next-closer name contradicts wildcard synthesis"
    );

    let below_delegation = DnsName::from_str("host.child.example.test").unwrap();
    let parent_delegation_nsec =
        test_nsec_record("child.example.test", "z.example.test", &[2, 46, 47]);
    assert_eq!(
        resolver
            .validate_negative_response(
                &below_delegation,
                RecordType::A,
                &make_response(
                    Rcode::NxDomain,
                    sign_nsec_set(std::slice::from_ref(&parent_delegation_nsec), None),
                ),
            )
            .await,
        ValidationStatus::Bogus,
        "an authenticated parent-side delegation interval cannot prove anything below the cut"
    );

    let binary_label_name = DnsName::from_str("-.example.test").unwrap();
    let binary_label_nsec = [
        test_nsec_record("example.test", r"\005.example.test", &[2, 6, 46, 47]),
        test_nsec_record(r"\005.example.test", "z.example.test", &[1, 46, 47]),
    ];
    assert_eq!(
        resolver
            .validate_negative_response(
                &binary_label_name,
                RecordType::A,
                &make_response(Rcode::NxDomain, sign_nsec_set(&binary_label_nsec, None)),
            )
            .await,
        ValidationStatus::Secure,
        "signed NSEC intervals must use raw DNS label octets for canonical ordering"
    );

    let mut malformed_nsec = valid_nsec.clone();
    if let RData::Raw { data, .. } = &mut malformed_nsec[0].rdata {
        *data = vec![0];
    }
    assert_eq!(
        crate::dnssec::denial::prove_nsec_denial(
            &nxdomain_name,
            RecordType::A,
            true,
            &malformed_nsec,
        ),
        crate::dnssec::denial::DenialProof::Invalid
    );
    let nsec_breaks = [
        (
            "malformed signed NSEC RDATA",
            sign_nsec_set(&malformed_nsec, None),
        ),
        ("out-of-zone signed NSEC owner", {
            let mut records = valid_nsec.clone();
            records[0].name = DnsName::from_str("example.attacker.test").unwrap();
            sign_nsec_set(&records, None)
        }),
        (
            "expired signed NSEC proof",
            sign_nsec_set(&valid_nsec, Some(1)),
        ),
        ("forged signed NSEC proof", {
            let mut records = sign_nsec_set(&valid_nsec, None);
            if let RData::Raw { data, .. } = &mut records[3].rdata {
                *data.last_mut().unwrap() ^= 1;
            }
            records
        }),
    ];
    for (label, records) in nsec_breaks {
        assert_eq!(
            resolver
                .validate_negative_response(
                    &nxdomain_name,
                    RecordType::A,
                    &make_response(Rcode::NxDomain, records),
                )
                .await,
            ValidationStatus::Bogus,
            "{label} must be Bogus and must never earn AD"
        );
    }
    let contradictory_nsec =
        test_nsec_record("host.example.test", "z.example.test", &[1, 28, 46, 47]);
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(
                    Rcode::NoError,
                    vec![contradictory_nsec.clone(), sign(&contradictory_nsec),]
                ),
            )
            .await,
        ValidationStatus::Bogus,
        "an exact NSEC bitmap containing the queried type contradicts NODATA"
    );

    let make_nsec3 = |zone: &DnsName, owner_hash: &[u8], next_hash: &[u8], types: &[u16]| {
        let owner = DnsName::from_str(&format!(
            "{}.{}",
            crate::dnssec::denial::base32hex_encode(owner_hash),
            zone
        ))
        .unwrap();
        let mut data = vec![1, 0, 0, 0, 0, next_hash.len() as u8];
        data.extend_from_slice(next_hash);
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
            let length = bytes
                .iter()
                .rposition(|byte| *byte != 0)
                .map_or(0, |i| i + 1);
            if length > 0 {
                data.extend_from_slice(&[window as u8, length as u8]);
                data.extend_from_slice(&bytes[..length]);
            }
        }
        ResourceRecord {
            name: owner,
            rtype: RecordType::NSEC3,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::NSEC3),
                data,
            },
        }
    };
    let nsec3_hash = crate::dnssec::denial::nsec3_hash(&nodata_name, &[], 0);
    let mut next_hash = nsec3_hash.clone();
    let last_hash_byte = next_hash.len() - 1;
    next_hash[last_hash_byte] = next_hash[last_hash_byte].wrapping_add(1);
    let valid_nsec3 = make_nsec3(&signer, &nsec3_hash, &next_hash, &[1, 46, 50]);
    let sign_nsec3 =
        |rr: &ResourceRecord| test_sign_rrset(std::slice::from_ref(rr), &signer, &key, &pair, now);
    let valid_nsec3_response = vec![valid_nsec3.clone(), sign_nsec3(&valid_nsec3)];
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(Rcode::NoError, valid_nsec3_response.clone()),
            )
            .await,
        ValidationStatus::Secure,
        "the signed NSEC3 control fixture must validate before break cases"
    );

    let mut unknown_hash_nsec3 = valid_nsec3.clone();
    let mut reserved_flags_nsec3 = valid_nsec3.clone();
    if let RData::Raw { data, .. } = &mut unknown_hash_nsec3.rdata {
        data[0] = 2;
    }
    if let RData::Raw { data, .. } = &mut reserved_flags_nsec3.rdata {
        data[1] = 2;
    }
    let mixed_nsec3_rrset = vec![
        valid_nsec3.clone(),
        unknown_hash_nsec3,
        reserved_flags_nsec3,
    ];
    let mixed_nsec3_signature = test_sign_rrset(&mixed_nsec3_rrset, &signer, &key, &pair, now);
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(
                    Rcode::NoError,
                    [mixed_nsec3_rrset, vec![mixed_nsec3_signature]].concat(),
                ),
            )
            .await,
        ValidationStatus::Secure,
        "RFC 5155 requires ignoring unknown-hash and reserved-flag NSEC3 RRs while validating a supported proof"
    );
    let mut unrelated_unsupported_nsec3 = valid_nsec3.clone();
    unrelated_unsupported_nsec3.name = DnsName::from_str("notbase32.attacker.test").unwrap();
    if let RData::Raw { data, .. } = &mut unrelated_unsupported_nsec3.rdata {
        data[0] = 2;
    }
    let mut unrelated_reserved_flags_nsec3 = unrelated_unsupported_nsec3.clone();
    unrelated_reserved_flags_nsec3.name =
        DnsName::from_str("also-notbase32.attacker.test").unwrap();
    if let RData::Raw { data, .. } = &mut unrelated_reserved_flags_nsec3.rdata {
        data[0] = 1;
        data[1] = 2;
    }
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(
                    Rcode::NoError,
                    [
                        valid_nsec3_response.clone(),
                        vec![unrelated_unsupported_nsec3, unrelated_reserved_flags_nsec3,],
                    ]
                    .concat(),
                ),
            )
            .await,
        ValidationStatus::Secure,
        "unsupported NSEC3 RRsets outside the signer zone must be ignored when independent supported proofs validate"
    );

    let mut over_limit_nsec3 = valid_nsec3.clone();
    if let RData::Raw { data, .. } = &mut over_limit_nsec3.rdata {
        data[2..4].copy_from_slice(&151u16.to_be_bytes());
    }
    let over_limit_response = make_response(
        Rcode::NoError,
        vec![over_limit_nsec3.clone(), sign_nsec3(&over_limit_nsec3)],
    );
    let status = resolver
        .validate_negative_response(&nodata_name, RecordType::AAAA, &over_limit_response)
        .await;
    assert_eq!(
        status,
        ValidationStatus::UnsupportedNsec3Iterations,
        "the EDE path requires a cryptographically authenticated over-limit NSEC3 RRset"
    );
    let mut ede_response = over_limit_response;
    add_validation_ede(&mut ede_response, status);
    let decoded_ede = Message::decode(&ede_response.encode()).unwrap();
    assert_eq!(
        decoded_ede
            .edns
            .as_ref()
            .unwrap()
            .options
            .iter()
            .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
            .unwrap()
            .data,
        [0, 27],
        "EDE info-code 27 must survive DNS wire encoding"
    );
    let ede = ede_response
        .edns
        .as_ref()
        .unwrap()
        .options
        .iter()
        .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
        .unwrap();
    assert_eq!(ede.data, [0, 27]);

    let mut bogus_without_ede = make_response(Rcode::NoError, vec![]);
    add_validation_ede(&mut bogus_without_ede, ValidationStatus::Bogus);
    assert!(bogus_without_ede.edns.is_none());
    // DNSSEC-A-1: an unsigned NSEC3 in a signed zone is Bogus, not a
    // proof that may be served without AD. The fake upstream answers the
    // DS lookup for the NSEC3 owner with no records, which proves no
    // insecure delegation.
    let (empty_upstream, empty_upstream_task) = spawn_empty_upstream().await;
    let forwarding = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![empty_upstream],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        forwarding
            .cache_zone_keys(
                zone,
                vec![key.clone()],
                Instant::now() + Duration::from_secs(300),
            )
            .await;
    }
    let unsigned_status = forwarding
        .validate_negative_response(
            &nodata_name,
            RecordType::AAAA,
            &make_response(Rcode::NoError, vec![over_limit_nsec3]),
        )
        .await;
    empty_upstream_task.abort();
    assert_eq!(unsigned_status, ValidationStatus::Bogus);
    let mut unsigned_without_ede = make_response(Rcode::NoError, vec![]);
    add_validation_ede(&mut unsigned_without_ede, unsigned_status);
    assert!(unsigned_without_ede.edns.is_none());

    let mut malformed_nsec3 = valid_nsec3.clone();
    if let RData::Raw { data, .. } = &mut malformed_nsec3.rdata {
        *data = vec![1];
    }
    let malformed_nsec3_signature = test_sign_rrset(
        std::slice::from_ref(&malformed_nsec3),
        &signer,
        &key,
        &pair,
        now,
    );
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(
                    Rcode::NoError,
                    vec![malformed_nsec3, malformed_nsec3_signature]
                ),
            )
            .await,
        ValidationStatus::Bogus,
        "malformed signed NSEC3 RDATA must be Bogus"
    );

    let wrong_zone_nsec3 = make_nsec3(&attacker, &nsec3_hash, &next_hash, &[1, 46, 50]);
    let wrong_zone_signature = test_sign_rrset(
        std::slice::from_ref(&wrong_zone_nsec3),
        &attacker,
        &attacker_key,
        &attacker_pair,
        now,
    );
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(Rcode::NoError, vec![wrong_zone_nsec3, wrong_zone_signature]),
            )
            .await,
        ValidationStatus::Bogus,
        "an NSEC3 proof from an unrelated zone must be Bogus"
    );

    let expired_nsec3_signature = test_sign_rrset_with_validity(
        std::slice::from_ref(&valid_nsec3),
        &signer,
        &key,
        &pair,
        valid_nsec3.name.labels().len() as u8,
        now.saturating_sub(600),
        now.saturating_sub(1),
    );
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(
                    Rcode::NoError,
                    vec![valid_nsec3.clone(), expired_nsec3_signature]
                ),
            )
            .await,
        ValidationStatus::Bogus,
        "an expired but correctly signed NSEC3 proof must be Bogus"
    );

    let contradictory_nsec3 = make_nsec3(&signer, &nsec3_hash, &next_hash, &[1, 28, 46, 50]);
    let contradictory_nsec3_signature = sign_nsec3(&contradictory_nsec3);
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(
                    Rcode::NoError,
                    vec![contradictory_nsec3, contradictory_nsec3_signature]
                ),
            )
            .await,
        ValidationStatus::Bogus,
        "an exact NSEC3 bitmap containing the queried type contradicts NODATA"
    );

    let mut forged_nsec3_signature = sign_nsec3(&valid_nsec3);
    if let RData::Raw { data, .. } = &mut forged_nsec3_signature.rdata {
        *data.last_mut().unwrap() ^= 1;
    }
    assert_eq!(
        resolver
            .validate_negative_response(
                &nodata_name,
                RecordType::AAAA,
                &make_response(Rcode::NoError, vec![valid_nsec3, forged_nsec3_signature]),
            )
            .await,
        ValidationStatus::Bogus,
        "a forged NSEC3 signature must be Bogus"
    );
}

#[test]
fn authenticated_ds_absence_requires_parent_signed_delegation_proof() {
    use crate::dnssec::algorithms::Algorithm;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let parent = DnsName::from_str("example.test").unwrap();
    let child = DnsName::from_str("child.example.test").unwrap();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[91; 32]).unwrap();
    let key = DnskeyData {
        flags: 257,
        protocol: 3,
        algorithm: Algorithm::Ed25519,
        public_key: pair.public_key().as_ref().to_vec(),
    };
    let mut nsec_data = Vec::new();
    for label in DnsName::from_str("z.example.test").unwrap().labels() {
        nsec_data.push(label.len() as u8);
        nsec_data.extend_from_slice(label.as_bytes());
    }
    nsec_data.push(0);
    // The parent-side delegation has NS, RRSIG, NSEC and no SOA or DS.
    nsec_data.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x03]);
    let nsec = ResourceRecord {
        name: child.clone(),
        rtype: RecordType::NSEC,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data: nsec_data,
        },
    };
    let signature = test_sign_rrset(
        std::slice::from_ref(&nsec),
        &parent,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let response = Message {
        header: Header {
            id: 3,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 0,
            ns_count: 2,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![],
        authority: vec![nsec, signature],
        additional: vec![],
        edns: None,
    };
    assert_eq!(
        Resolver::authenticate_ds_absence(
            &parent,
            std::slice::from_ref(&key),
            &child,
            &response,
            unix_time().unwrap(),
        ),
        Err(ChainValidationError::InsecureDelegation)
    );

    let mut nsec3_data = vec![1, 0];
    nsec3_data.extend_from_slice(&151u16.to_be_bytes());
    nsec3_data.extend_from_slice(&[0, 20]);
    nsec3_data.extend_from_slice(&[0x5a; 20]);
    // Bitmap contains NS, RRSIG, and NSEC3 but omits DS.
    nsec3_data.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x03]);
    let nsec3 = ResourceRecord {
        name: DnsName::from_str(&format!(
            "{}.{}",
            crate::dnssec::denial::base32hex_encode(&[0x5a; 20]),
            parent
        ))
        .unwrap(),
        rtype: RecordType::NSEC3,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC3),
            data: nsec3_data,
        },
    };
    let nsec3_signature = test_sign_rrset(
        std::slice::from_ref(&nsec3),
        &parent,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let high_iteration_response = Message {
        header: Header {
            id: 4,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 0,
            ns_count: 2,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![],
        authority: vec![nsec3.clone(), nsec3_signature],
        additional: vec![],
        edns: None,
    };
    assert_eq!(
        Resolver::authenticate_ds_absence(
            &parent,
            std::slice::from_ref(&key),
            &child,
            &high_iteration_response,
            unix_time().unwrap(),
        ),
        Err(ChainValidationError::UnsupportedNsec3Iterations)
    );

    let mut unknown_hash_nsec3 = nsec3.clone();
    if let RData::Raw { data, .. } = &mut unknown_hash_nsec3.rdata {
        data[0] = 2;
    }
    let mixed_nsec3_rrset = vec![nsec3.clone(), unknown_hash_nsec3];
    let mixed_nsec3_signature = test_sign_rrset(
        &mixed_nsec3_rrset,
        &parent,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let mixed_nsec3_response = Message {
        header: Header {
            id: 5,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 0,
            ns_count: 3,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![],
        authority: [mixed_nsec3_rrset, vec![mixed_nsec3_signature]].concat(),
        additional: vec![],
        edns: None,
    };
    assert_eq!(
        Resolver::authenticate_ds_absence(
            &parent,
            std::slice::from_ref(&key),
            &child,
            &mixed_nsec3_response,
            unix_time().unwrap(),
        ),
        Err(ChainValidationError::UnsupportedNsec3Iterations),
        "the DS-absence path must authenticate the full mixed NSEC3 RRset before ignoring unknown algorithms"
    );

    let mut forged = response;
    if let RData::Raw { data, .. } = &mut forged.authority[1].rdata {
        *data.last_mut().unwrap() ^= 1;
    }
    assert_eq!(
        Resolver::authenticate_ds_absence(&parent, &[key], &child, &forged, unix_time().unwrap(),),
        Err(ChainValidationError::SignatureInvalid)
    );
}

#[tokio::test]
async fn recursive_dnssec_chain_uses_do_caches_keys_and_honors_cd() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::rdata::SoaData;
    use crate::protocol::record::Question;
    use std::collections::HashMap;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    let now = unix_time().unwrap();
    let root = DnsName::root();
    let test = DnsName::from_str("test").unwrap();
    let example = DnsName::from_str("example.test").unwrap();
    let www = DnsName::from_str("www.example.test").unwrap();
    let wildcard_qname = DnsName::from_str("www.branch.example.test").unwrap();
    let bad = DnsName::from_str("bad.example.test").unwrap();
    let insecure_www = DnsName::from_str("www.child.example.test").unwrap();
    let optout_www = DnsName::from_str("www.optout.example.test").unwrap();
    let child = DnsName::from_str("child.example.test").unwrap();
    let optout_child = DnsName::from_str("optout.example.test").unwrap();
    let high_iteration_name = DnsName::from_str("unsupported-iterations.example.test").unwrap();
    let (root_ksk, root_ksk_pair) = test_dnskey_pair(51, 257);
    let (root_zsk, root_zsk_pair) = test_dnskey_pair(52, 256);
    let (test_ksk, test_ksk_pair) = test_dnskey_pair(53, 257);
    let (test_zsk, test_zsk_pair) = test_dnskey_pair(54, 256);
    let (example_ksk, example_ksk_pair) = test_dnskey_pair(55, 257);
    let (example_zsk, example_zsk_pair) = test_dnskey_pair(56, 256);

    let mut fixtures = HashMap::new();
    let mut authority_fixtures = HashMap::new();
    let mut nxdomain_fixtures = HashSet::new();
    let root_keys = vec![
        test_dnskey_record(&root, &root_ksk),
        test_dnskey_record(&root, &root_zsk),
    ];
    let mut root_answer = root_keys.clone();
    root_answer.push(test_sign_rrset(
        &root_keys,
        &root,
        &root_ksk,
        &root_ksk_pair,
        now,
    ));
    fixtures.insert((root.clone(), RecordType::DNSKEY), root_answer);

    let test_ds = test_ds_record(&test, &test_ksk);
    fixtures.insert(
        (test.clone(), RecordType::DS),
        vec![
            test_ds.clone(),
            test_sign_rrset(
                std::slice::from_ref(&test_ds),
                &root,
                &root_zsk,
                &root_zsk_pair,
                now,
            ),
        ],
    );
    let test_keys = vec![
        test_dnskey_record(&test, &test_ksk),
        test_dnskey_record(&test, &test_zsk),
    ];
    let mut test_key_answer = test_keys.clone();
    test_key_answer.push(test_sign_rrset(
        &test_keys,
        &test,
        &test_ksk,
        &test_ksk_pair,
        now,
    ));
    fixtures.insert((test.clone(), RecordType::DNSKEY), test_key_answer);

    let example_ds = test_ds_record(&example, &example_ksk);
    fixtures.insert(
        (example.clone(), RecordType::DS),
        vec![
            example_ds.clone(),
            test_sign_rrset(
                std::slice::from_ref(&example_ds),
                &test,
                &test_zsk,
                &test_zsk_pair,
                now,
            ),
        ],
    );
    let example_keys = vec![
        test_dnskey_record(&example, &example_ksk),
        test_dnskey_record(&example, &example_zsk),
    ];
    let mut example_key_answer = example_keys.clone();
    example_key_answer.push(test_sign_rrset(
        &example_keys,
        &example,
        &example_ksk,
        &example_ksk_pair,
        now,
    ));
    fixtures.insert((example.clone(), RecordType::DNSKEY), example_key_answer);

    let answer = ResourceRecord {
        name: www.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A("192.0.2.99".parse().unwrap()),
    };
    let mut answer_set = vec![answer.clone()];
    answer_set.push(test_sign_rrset(
        &answer_set,
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    ));
    fixtures.insert((www, RecordType::A), answer_set);

    // The answer owner is expanded, but its authenticated RRSIG labels
    // identify *.example.test as the original wildcard owner.
    let wildcard_answer = ResourceRecord {
        name: wildcard_qname.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A("192.0.2.110".parse().unwrap()),
    };
    let wildcard_set = vec![wildcard_answer];
    let wildcard_sig = test_sign_rrset_with_labels(
        &wildcard_set,
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
        2,
    );
    let mut wildcard_response = wildcard_set;
    wildcard_response.push(wildcard_sig);
    fixtures.insert((wildcard_qname.clone(), RecordType::A), wildcard_response);
    let mut next_closer_nsec_data = Vec::new();
    for label in DnsName::from_str("z.example.test").unwrap().labels() {
        next_closer_nsec_data.push(label.len() as u8);
        next_closer_nsec_data.extend_from_slice(label.as_bytes());
    }
    next_closer_nsec_data.push(0);
    next_closer_nsec_data.extend_from_slice(&[0, 1, 0x40]);
    let next_closer_nsec = ResourceRecord {
        name: DnsName::from_str("a.example.test").unwrap(),
        rtype: RecordType::NSEC,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data: next_closer_nsec_data,
        },
    };
    let next_closer_nsec_sig = test_sign_rrset(
        std::slice::from_ref(&next_closer_nsec),
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    );
    authority_fixtures.insert(
        (wildcard_qname.clone(), RecordType::A),
        vec![next_closer_nsec.clone(), next_closer_nsec_sig.clone()],
    );
    let mut wildcard_nsec_data = Vec::new();
    for label in DnsName::from_str("a.example.test").unwrap().labels() {
        wildcard_nsec_data.push(label.len() as u8);
        wildcard_nsec_data.extend_from_slice(label.as_bytes());
    }
    wildcard_nsec_data.push(0);
    wildcard_nsec_data.extend_from_slice(&[0, 1, 0x40]);
    let wildcard_nsec = ResourceRecord {
        name: DnsName::from_str("*.example.test").unwrap(),
        rtype: RecordType::NSEC,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data: wildcard_nsec_data,
        },
    };
    let wildcard_nsec_sig = test_sign_rrset(
        std::slice::from_ref(&wildcard_nsec),
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    );
    authority_fixtures.insert(
        (
            DnsName::from_str("www.branch.example.test").unwrap(),
            RecordType::AAAA,
        ),
        vec![
            wildcard_nsec.clone(),
            wildcard_nsec_sig,
            next_closer_nsec.clone(),
            next_closer_nsec_sig,
        ],
    );
    let alias_name = DnsName::from_str("alias.example.test").unwrap();
    let missing_target = DnsName::from_str("missing.example.test").unwrap();
    let cname = ResourceRecord {
        name: alias_name.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::CNAME(missing_target.clone()),
    };
    fixtures.insert(
        (alias_name.clone(), RecordType::A),
        vec![
            cname.clone(),
            test_sign_rrset(
                std::slice::from_ref(&cname),
                &example,
                &example_zsk,
                &example_zsk_pair,
                now,
            ),
        ],
    );
    let cname_denial = vec![
        test_nsec_record("example.test", "a.example.test", &[2, 6, 46, 47, 48]),
        test_nsec_record("a.example.test", "0.example.test", &[1, 46, 47]),
    ];
    let mut cname_denial_records = Vec::new();
    for record in cname_denial {
        cname_denial_records.push(record.clone());
        cname_denial_records.push(test_sign_rrset(
            std::slice::from_ref(&record),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        ));
    }
    authority_fixtures.insert(
        (missing_target, RecordType::A),
        cname_denial_records.clone(),
    );
    nxdomain_fixtures.insert(DnsName::from_str("missing.example.test").unwrap());
    let broken_alias = DnsName::from_str("broken-alias.example.test").unwrap();
    let broken_target = DnsName::from_str("broken.example.test").unwrap();
    let broken_cname = ResourceRecord {
        name: broken_alias.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::CNAME(broken_target.clone()),
    };
    fixtures.insert(
        (broken_alias.clone(), RecordType::A),
        vec![
            broken_cname.clone(),
            test_sign_rrset(
                std::slice::from_ref(&broken_cname),
                &example,
                &example_zsk,
                &example_zsk_pair,
                now,
            ),
        ],
    );
    let mut broken_denial = cname_denial_records.clone();
    if let Some(ResourceRecord {
        rdata: RData::Raw { data, .. },
        ..
    }) = broken_denial
        .iter_mut()
        .find(|rr| rr.rtype == RecordType::RRSIG)
    {
        *data.last_mut().unwrap() ^= 1;
    }
    authority_fixtures.insert((broken_target.clone(), RecordType::A), broken_denial);
    nxdomain_fixtures.insert(broken_target);
    let cross_zone_alias = DnsName::from_str("cross-alias.example.test").unwrap();
    let second_alias = DnsName::from_str("second-alias.test").unwrap();
    let absent_target = DnsName::from_str("absent.test").unwrap();
    let first_cname = ResourceRecord {
        name: cross_zone_alias.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::CNAME(second_alias.clone()),
    };
    fixtures.insert(
        (cross_zone_alias.clone(), RecordType::A),
        vec![
            first_cname.clone(),
            test_sign_rrset(
                std::slice::from_ref(&first_cname),
                &example,
                &example_zsk,
                &example_zsk_pair,
                now,
            ),
        ],
    );
    let second_cname = ResourceRecord {
        name: second_alias.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::CNAME(absent_target.clone()),
    };
    fixtures.insert(
        (second_alias, RecordType::A),
        vec![
            second_cname.clone(),
            test_sign_rrset(
                std::slice::from_ref(&second_cname),
                &test,
                &test_zsk,
                &test_zsk_pair,
                now,
            ),
        ],
    );
    let test_denial = vec![
        test_nsec_record("test", "a.test", &[2, 6, 46, 47, 48]),
        test_nsec_record("a.test", "0.test", &[1, 46, 47]),
    ];
    let mut test_denial_records = Vec::new();
    for record in test_denial {
        test_denial_records.push(record.clone());
        test_denial_records.push(test_sign_rrset(
            std::slice::from_ref(&record),
            &test,
            &test_zsk,
            &test_zsk_pair,
            now,
        ));
    }
    authority_fixtures.insert((absent_target.clone(), RecordType::A), test_denial_records);
    nxdomain_fixtures.insert(absent_target);
    let nodata_alias = DnsName::from_str("nodata-alias.example.test").unwrap();
    let ipv4_only = DnsName::from_str("ipv4-only.test").unwrap();
    let nodata_cname = ResourceRecord {
        name: nodata_alias.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::CNAME(ipv4_only.clone()),
    };
    fixtures.insert(
        (nodata_alias.clone(), RecordType::AAAA),
        vec![
            nodata_cname.clone(),
            test_sign_rrset(
                std::slice::from_ref(&nodata_cname),
                &example,
                &example_zsk,
                &example_zsk_pair,
                now,
            ),
        ],
    );
    let nodata_nsec = test_nsec_record("ipv4-only.test", "z.test", &[1, 46, 47]);
    authority_fixtures.insert(
        (ipv4_only, RecordType::AAAA),
        vec![
            nodata_nsec.clone(),
            test_sign_rrset(
                std::slice::from_ref(&nodata_nsec),
                &test,
                &test_zsk,
                &test_zsk_pair,
                now,
            ),
        ],
    );
    authority_fixtures.insert(
        (DnsName::from_str("ipv4-only.test").unwrap(), RecordType::DS),
        vec![
            nodata_nsec.clone(),
            test_sign_rrset(
                std::slice::from_ref(&nodata_nsec),
                &test,
                &test_zsk,
                &test_zsk_pair,
                now,
            ),
        ],
    );

    let make_unsigned_answer = |owner: DnsName, address: [u8; 4]| {
        vec![ResourceRecord {
            name: owner,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(address.into()),
        }]
    };
    fixtures.insert(
        (insecure_www.clone(), RecordType::A),
        make_unsigned_answer(insecure_www, [192, 0, 2, 101]),
    );
    fixtures.insert(
        (optout_www.clone(), RecordType::A),
        make_unsigned_answer(optout_www, [192, 0, 2, 102]),
    );

    // A parent-signed NSEC proves the first unsigned delegation has no DS.
    let mut child_nsec_data = Vec::new();
    for label in DnsName::from_str("z.example.test").unwrap().labels() {
        child_nsec_data.push(label.len() as u8);
        child_nsec_data.extend_from_slice(label.as_bytes());
    }
    child_nsec_data.push(0);
    child_nsec_data.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x03]);
    let child_nsec = ResourceRecord {
        name: child.clone(),
        rtype: RecordType::NSEC,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::NSEC),
            data: child_nsec_data,
        },
    };
    let child_nsec_sig = test_sign_rrset(
        std::slice::from_ref(&child_nsec),
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    );
    authority_fixtures.insert(
        (child.clone(), RecordType::DS),
        vec![child_nsec, child_nsec_sig],
    );

    // A parent-signed NSEC3 Opt-Out interval covers the second delegation.
    // The closest encloser is present exactly; the next-closer hash is
    // bracketed by an Opt-Out NSEC3 interval.
    let apex_hash = crate::dnssec::denial::nsec3_hash(&example, &[], 0);
    let optout_hash = crate::dnssec::denial::nsec3_hash(&optout_child, &[], 0);
    let adjust_hash = |hash: &[u8], decrement: bool| {
        let mut adjusted = hash.to_vec();
        for byte in adjusted.iter_mut().rev() {
            if decrement {
                if *byte > 0 {
                    *byte -= 1;
                    break;
                }
                *byte = u8::MAX;
            } else {
                if *byte < u8::MAX {
                    *byte += 1;
                    break;
                }
                *byte = 0;
            }
        }
        adjusted
    };
    let bitmap = |types: &[u16]| {
        let mut bitmap = [0u8; 32];
        let mut max_window = 0usize;
        for typ in types {
            let window = usize::from(*typ / 256);
            let bit = usize::from(*typ % 256);
            bitmap[window * 32 + bit / 8] |= 0x80 >> (bit % 8);
            max_window = max_window.max(window);
        }
        let mut encoded = Vec::new();
        for window in 0..=max_window {
            let bytes = &bitmap[window * 32..(window + 1) * 32];
            let len = bytes
                .iter()
                .rposition(|byte| *byte != 0)
                .map_or(0, |i| i + 1);
            if len > 0 {
                encoded.extend_from_slice(&[window as u8, len as u8]);
                encoded.extend_from_slice(&bytes[..len]);
            }
        }
        encoded
    };
    let make_nsec3 =
        |owner_hash: &[u8], next_hash: &[u8], flags: u8, types: &[u16], iterations: u16| {
            let owner = DnsName::from_str(&format!(
                "{}.{}",
                crate::dnssec::denial::base32hex_encode(owner_hash),
                example
            ))
            .unwrap();
            let mut data = vec![1, flags];
            data.extend_from_slice(&iterations.to_be_bytes());
            data.extend_from_slice(&[0, 20]);
            data.extend_from_slice(next_hash);
            data.extend_from_slice(&bitmap(types));
            ResourceRecord {
                name: owner,
                rtype: RecordType::NSEC3,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::Raw {
                    type_code: u16::from(RecordType::NSEC3),
                    data,
                },
            }
        };
    let apex_nsec3 = make_nsec3(
        &apex_hash,
        &adjust_hash(&apex_hash, false),
        0,
        &[2, 6, 46, 50],
        0,
    );
    let optout_nsec3 = make_nsec3(
        &adjust_hash(&optout_hash, true),
        &adjust_hash(&optout_hash, false),
        1,
        &[50],
        0,
    );
    let apex_nsec3_sig = test_sign_rrset(
        std::slice::from_ref(&apex_nsec3),
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    );
    let high_iterations = 151;
    let high_apex_hash = crate::dnssec::denial::nsec3_hash(&example, &[], high_iterations);
    let high_qname_hash =
        crate::dnssec::denial::nsec3_hash(&high_iteration_name, &[], high_iterations);
    let high_wildcard_name = DnsName::from_str("*.example.test").unwrap();
    let high_wildcard_hash =
        crate::dnssec::denial::nsec3_hash(&high_wildcard_name, &[], high_iterations);
    let high_iteration_nsec3 = vec![
        make_nsec3(
            &high_apex_hash,
            &adjust_hash(&high_apex_hash, false),
            0,
            &[2, 6, 46, 50],
            high_iterations,
        ),
        make_nsec3(
            &adjust_hash(&high_qname_hash, true),
            &adjust_hash(&high_qname_hash, false),
            0,
            &[50],
            high_iterations,
        ),
        make_nsec3(
            &adjust_hash(&high_wildcard_hash, true),
            &adjust_hash(&high_wildcard_hash, false),
            0,
            &[50],
            high_iterations,
        ),
    ];
    let mut high_iteration_authority = Vec::new();
    for proof in &high_iteration_nsec3 {
        high_iteration_authority.push(proof.clone());
        high_iteration_authority.push(test_sign_rrset(
            std::slice::from_ref(proof),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        ));
    }
    let negative_soa = ResourceRecord {
        name: example.clone(),
        rtype: RecordType::SOA,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::SOA(SoaData {
            mname: DnsName::from_str("ns.example.test").unwrap(),
            rname: DnsName::from_str("hostmaster.example.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 60,
        }),
    };
    high_iteration_authority.push(negative_soa.clone());
    high_iteration_authority.push(test_sign_rrset(
        std::slice::from_ref(&negative_soa),
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    ));
    authority_fixtures.insert(
        (high_iteration_name.clone(), RecordType::A),
        high_iteration_authority,
    );
    nxdomain_fixtures.insert(high_iteration_name.clone());
    // A Secure NSEC3 NXDOMAIN (no extra iterations): the apex NSEC3
    // matches the closest encloser, two more cover the next closer name
    // and the wildcard.
    let nsec3_nx_name = DnsName::from_str("nsec3-nx.example.test").unwrap();
    let nx_qname_hash = crate::dnssec::denial::nsec3_hash(&nsec3_nx_name, &[], 0);
    let nx_wildcard_hash = crate::dnssec::denial::nsec3_hash(&high_wildcard_name, &[], 0);
    let mut nsec3_nx_authority = Vec::new();
    for proof in [
        make_nsec3(
            &apex_hash,
            &adjust_hash(&apex_hash, false),
            0,
            &[2, 6, 46, 50],
            0,
        ),
        make_nsec3(
            &adjust_hash(&nx_qname_hash, true),
            &adjust_hash(&nx_qname_hash, false),
            0,
            &[50],
            0,
        ),
        make_nsec3(
            &adjust_hash(&nx_wildcard_hash, true),
            &adjust_hash(&nx_wildcard_hash, false),
            0,
            &[50],
            0,
        ),
    ] {
        nsec3_nx_authority.push(proof.clone());
        nsec3_nx_authority.push(test_sign_rrset(
            std::slice::from_ref(&proof),
            &example,
            &example_zsk,
            &example_zsk_pair,
            now,
        ));
    }
    nsec3_nx_authority.push(negative_soa.clone());
    nsec3_nx_authority.push(test_sign_rrset(
        std::slice::from_ref(&negative_soa),
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    ));
    authority_fixtures.insert((nsec3_nx_name.clone(), RecordType::A), nsec3_nx_authority);
    nxdomain_fixtures.insert(nsec3_nx_name.clone());
    let optout_nsec3_sig = test_sign_rrset(
        std::slice::from_ref(&optout_nsec3),
        &example,
        &example_zsk,
        &example_zsk_pair,
        now,
    );
    authority_fixtures.insert(
        (optout_child, RecordType::DS),
        vec![apex_nsec3, apex_nsec3_sig, optout_nsec3, optout_nsec3_sig],
    );

    let bad_answer = ResourceRecord {
        name: bad.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A("192.0.2.100".parse().unwrap()),
    };
    let mut bad_set = vec![bad_answer];
    let mut bad_signature =
        test_sign_rrset(&bad_set, &example, &example_zsk, &example_zsk_pair, now);
    if let RData::Raw { data, .. } = &mut bad_signature.rdata {
        *data.last_mut().unwrap() ^= 1;
    }
    bad_set.push(bad_signature);
    fixtures.insert((bad, RecordType::A), bad_set);

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = udp.local_addr().unwrap();
    let query_count = Arc::new(AtomicUsize::new(0));
    let query_count_task = query_count.clone();
    let upstream = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            query_count_task.fetch_add(1, Ordering::Relaxed);
            let query = Message::decode(&packet[..len]).unwrap();
            assert!(query.edns.as_ref().unwrap().dnssec_ok);
            let question = query.questions.first().unwrap();
            let mut response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: if nxdomain_fixtures.contains(&question.name) {
                        Rcode::NxDomain
                    } else {
                        Rcode::NoError
                    },
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: question.name.clone(),
                    qtype: question.qtype,
                    qclass: question.qclass,
                }],
                answers: fixtures
                    .get(&(question.name.clone(), question.qtype))
                    .cloned()
                    .unwrap_or_default(),
                authority: authority_fixtures
                    .get(&(question.name.clone(), question.qtype))
                    .cloned()
                    .unwrap_or_default(),
                additional: vec![],
                edns: None,
            };
            response.header.an_count = response.answers.len() as u16;
            response.header.ns_count = response.authority.len() as u16;
            udp.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let mut resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let inner = Arc::get_mut(&mut resolver.inner).unwrap();
    inner.root_hints = vec![server];
    inner.trust_anchors = vec![test_root_anchor(&root_ksk)];

    let response = resolver
        .resolve(
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(response.header.ad);
    assert_eq!(query_count.load(Ordering::Relaxed), 6);

    let wildcard = resolver
        .resolve(
            &DnsName::from_str("www.branch.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(wildcard.header.rcode, Rcode::NoError);
    assert!(wildcard.header.ad);
    assert_eq!(wildcard.answers.len(), 1);
    assert_eq!(wildcard.answers[0].rtype, RecordType::A);
    assert_eq!(query_count.load(Ordering::Relaxed), 7);

    let wildcard_nodata = resolver
        .resolve(
            &DnsName::from_str("www.branch.example.test").unwrap(),
            RecordType::AAAA,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(wildcard_nodata.header.rcode, Rcode::NoError);
    assert!(wildcard_nodata.header.ad);
    assert!(wildcard_nodata.answers.is_empty());
    assert_eq!(query_count.load(Ordering::Relaxed), 8);

    let cname_nxdomain = resolver
        .resolve(
            &DnsName::from_str("alias.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(cname_nxdomain.header.rcode, Rcode::NxDomain);
    assert!(cname_nxdomain.header.ad);
    assert_eq!(cname_nxdomain.answers.len(), 1);
    assert_eq!(cname_nxdomain.answers[0].rtype, RecordType::CNAME);
    assert!(cname_nxdomain.authority.is_empty());
    assert_eq!(query_count.load(Ordering::Relaxed), 10);

    let broken_cname_proof = resolver
        .resolve(
            &DnsName::from_str("broken-alias.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(broken_cname_proof.header.rcode, Rcode::ServFail);
    assert!(!broken_cname_proof.header.ad);
    assert!(broken_cname_proof.answers.is_empty());
    // The proof is asked for again, once (RFC 4035 §5.4).
    assert_eq!(query_count.load(Ordering::Relaxed), 14);

    let cross_zone_nxdomain = resolver
        .resolve(
            &DnsName::from_str("cross-alias.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(cross_zone_nxdomain.header.rcode, Rcode::NxDomain);
    assert!(cross_zone_nxdomain.header.ad);
    assert_eq!(cross_zone_nxdomain.answers.len(), 2);
    assert!(
        cross_zone_nxdomain
            .answers
            .iter()
            .all(|record| record.rtype == RecordType::CNAME)
    );
    assert!(cross_zone_nxdomain.authority.is_empty());
    assert_eq!(query_count.load(Ordering::Relaxed), 17);

    let cname_nodata = resolver
        .resolve(
            &DnsName::from_str("nodata-alias.example.test").unwrap(),
            RecordType::AAAA,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(cname_nodata.header.rcode, Rcode::NoError);
    assert!(cname_nodata.header.ad);
    assert_eq!(cname_nodata.answers.len(), 1);
    assert_eq!(cname_nodata.answers[0].rtype, RecordType::CNAME);
    assert!(cname_nodata.authority.is_empty());
    assert_eq!(query_count.load(Ordering::Relaxed), 19);

    let insecure = resolver
        .resolve(
            &DnsName::from_str("www.child.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(insecure.header.rcode, Rcode::NoError);
    assert!(!insecure.header.ad);
    assert_eq!(insecure.answers.len(), 1);
    assert_eq!(query_count.load(Ordering::Relaxed), 21);

    let optout = resolver
        .resolve(
            &DnsName::from_str("www.optout.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(optout.header.rcode, Rcode::NoError);
    assert!(!optout.header.ad);
    assert_eq!(optout.answers.len(), 1);
    assert_eq!(query_count.load(Ordering::Relaxed), 23);

    let cached = resolver
        .resolve(
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert!(cached.header.ad);
    assert_eq!(query_count.load(Ordering::Relaxed), 23);

    let bogus = resolver
        .resolve(
            &DnsName::from_str("bad.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(bogus.header.rcode, Rcode::ServFail);
    assert!(bogus.answers.is_empty());
    assert!(!bogus.header.ad);

    let checking_disabled = resolver
        .resolve(
            &DnsName::from_str("bad.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            true,
        )
        .await;
    assert_eq!(checking_disabled.header.rcode, Rcode::NoError);
    assert!(!checking_disabled.header.ad);
    assert_eq!(checking_disabled.answers.len(), 1);
    assert_eq!(checking_disabled.answers[0].rtype, RecordType::A);

    let high_iteration = resolver
        .resolve_with_dnssec_ok(
            &high_iteration_name,
            RecordType::A,
            RecordClass::IN,
            false,
            true,
        )
        .await;
    assert_eq!(high_iteration.header.rcode, Rcode::NxDomain);
    assert!(
        !high_iteration.header.ad,
        "unsupported NSEC3 iterations must not authenticate NXDOMAIN"
    );
    let decoded = Message::decode(&high_iteration.encode())
        .expect("RFC 9276 EDE response must survive DNS wire encoding");
    assert!(
        decoded
            .authority
            .iter()
            .any(|record| record.rtype == RecordType::NSEC3)
    );
    assert!(
        decoded
            .authority
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG)
    );
    let ede = decoded
        .edns
        .as_ref()
        .expect("DO client must receive an OPT response")
        .options
        .iter()
        .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
        .expect("authenticated high-iteration denial must carry EDE");
    assert_eq!(ede.data.get(..2), Some(&[0, 27][..]));

    // DNSSEC-A-9: a cache hit on a Secure wildcard answer, a Secure
    // NSEC3 NXDOMAIN and an over-iterated NSEC3 NXDOMAIN keeps the
    // validation state and the proof, and is not fetched again.
    let secure_nsec3 = resolver
        .resolve_with_dnssec_ok(&nsec3_nx_name, RecordType::A, RecordClass::IN, false, true)
        .await;
    assert_eq!(secure_nsec3.header.rcode, Rcode::NxDomain);
    assert!(secure_nsec3.header.ad, "a complete NSEC3 proof is Secure");
    let before_hits = query_count.load(Ordering::Relaxed);
    for round in 0..2 {
        let wildcard_hit = resolver
            .resolve_with_dnssec_ok(&wildcard_qname, RecordType::A, RecordClass::IN, false, true)
            .await;
        assert_eq!(wildcard_hit.header.rcode, Rcode::NoError, "round {round}");
        assert!(
            wildcard_hit.header.ad,
            "round {round}: wildcard hit keeps AD"
        );
        assert!(
            wildcard_hit
                .answers
                .iter()
                .any(|record| record.rtype == RecordType::A)
        );
        assert!(
            wildcard_hit
                .authority
                .iter()
                .any(|record| record.rtype == RecordType::NSEC
                    && record.name == DnsName::from_str("a.example.test").unwrap()),
            "round {round}: the next closer NSEC travels with the wildcard answer"
        );

        let nsec3_hit = resolver
            .resolve_with_dnssec_ok(&nsec3_nx_name, RecordType::A, RecordClass::IN, false, true)
            .await;
        assert_eq!(nsec3_hit.header.rcode, Rcode::NxDomain, "round {round}");
        assert!(
            nsec3_hit.header.ad,
            "round {round}: NSEC3 NXDOMAIN hit keeps AD"
        );
        assert_eq!(
            nsec3_hit
                .authority
                .iter()
                .filter(|record| record.rtype == RecordType::NSEC3)
                .count(),
            3,
            "round {round}: the NSEC3 proof travels with the NXDOMAIN"
        );

        let high_hit = resolver
            .resolve_with_dnssec_ok(
                &high_iteration_name,
                RecordType::A,
                RecordClass::IN,
                false,
                true,
            )
            .await;
        assert_eq!(high_hit.header.rcode, Rcode::NxDomain, "round {round}");
        assert!(!high_hit.header.ad, "round {round}");
        let decoded = Message::decode(&high_hit.encode()).unwrap();
        assert!(
            decoded
                .authority
                .iter()
                .any(|record| record.rtype == RecordType::NSEC3)
        );
        let ede = decoded
            .edns
            .as_ref()
            .expect("DO client must receive an OPT response")
            .options
            .iter()
            .find(|option| option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR)
            .expect("a cached over-iterated denial still carries EDE 27");
        assert_eq!(ede.data.get(..2), Some(&[0, 27][..]));
    }
    assert_eq!(
        query_count.load(Ordering::Relaxed),
        before_hits,
        "cache hits on validated answers are not fetched again"
    );
    upstream.abort();
}

#[test]
fn test_dns64_embed_well_known_prefix() {
    let prefix = Dns64Prefix::parse("64:ff9b::/96").unwrap();
    assert_eq!(
        prefix.embed("192.0.2.33".parse().unwrap()),
        "64:ff9b::c000:221".parse::<std::net::Ipv6Addr>().unwrap()
    );
    assert_eq!(
        prefix.embed("10.99.2.2".parse().unwrap()),
        "64:ff9b::a63:202".parse::<std::net::Ipv6Addr>().unwrap()
    );
    // Network-specific /96 uses the same low-32-bit layout.
    let nsp = Dns64Prefix::parse("2001:db8:2::/96").unwrap();
    assert_eq!(
        nsp.embed("10.99.1.1".parse().unwrap()),
        "2001:db8:2::a63:101".parse::<std::net::Ipv6Addr>().unwrap()
    );
}

#[test]
fn rfc6052_embed_ipv4_for_every_allowed_prefix_length() {
    let cases = [
        ("2001:db8::/32", "2001:db8:c000:221::"),
        ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
        ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
        ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
        ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"),
        ("64:ff9b::/96", "64:ff9b::c000:221"),
    ];
    for (prefix, expected) in cases {
        let prefix = Dns64Prefix::parse(prefix).unwrap();
        let actual = prefix.embed("192.0.2.33".parse().unwrap());
        assert_eq!(actual, expected.parse::<std::net::Ipv6Addr>().unwrap());
        if prefix.length < 96 {
            assert_eq!(actual.octets()[8], 0, "RFC 6052 u octet must be zero");
        }
    }
}

#[test]
fn rfc6147_ptr_reverse_maps_rfc6052_prefixes_to_ipv4_reverse_names() {
    let ipv4: std::net::Ipv4Addr = "192.0.2.33".parse().unwrap();
    let expected = DnsName::from_str("33.2.0.192.in-addr.arpa").unwrap();
    let cases = [
        "2001:db8::/32",
        "2001:db8:100::/40",
        "2001:db8:122::/48",
        "2001:db8:122:300::/56",
        "2001:db8:122:344::/64",
        "2001:db8:2::/96",
    ];
    for value in cases {
        let prefix = Dns64Prefix::parse(value).unwrap();
        let synthesized = prefix.embed(ipv4);
        assert_eq!(prefix.extract(synthesized), Some(ipv4));
        let reverse_name = ipv6_reverse_name(synthesized);
        assert_eq!(ptr_target(&reverse_name, prefix), Some(expected.clone()));
    }

    let configured = Dns64Prefix::parse("2001:db8:122:344::/64").unwrap();
    let well_known_address = Dns64Prefix::parse("64:ff9b::/96").unwrap().embed(ipv4);
    assert_eq!(
        ptr_target(&ipv6_reverse_name(well_known_address), configured),
        Some(expected)
    );
    let upper_case = "A.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.B.9.F.F.4.6.0.0.IP6.ARPA";
    assert_eq!(
        ptr_target(&DnsName::from_str(upper_case).unwrap(), configured),
        Some(DnsName::from_str("10.0.0.0.in-addr.arpa").unwrap())
    );
    assert_eq!(
        ptr_target(
            &ipv6_reverse_name("2001:db8::1".parse().unwrap()),
            configured
        ),
        None,
        "unrelated IPv6 addresses must not be rewritten"
    );
}

fn ptr_target(name: &DnsName, prefix: Dns64Prefix) -> Option<DnsName> {
    dns64_ptr_target(name, |address| {
        Dns64Mapping::default().extract(prefix, address)
    })
}

fn ipv6_reverse_name(address: std::net::Ipv6Addr) -> DnsName {
    let hexadecimal = format!("{:032x}", u128::from_be_bytes(address.octets()));
    let mut labels = hexadecimal
        .chars()
        .rev()
        .map(|nibble| nibble.to_string())
        .collect::<Vec<_>>();
    labels.extend(["ip6".to_string(), "arpa".to_string()]);
    DnsName::from_labels(&labels).unwrap()
}

#[tokio::test]
async fn rfc6147_ptr_query_synthesizes_cname_and_resolves_ipv4_reverse_target() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::ResourceRecord;
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
        let mut response = Message::decode(&packet[..length]).unwrap();
        let question = response.questions[0].clone();
        assert_eq!(
            question.name,
            DnsName::from_str("33.2.0.192.in-addr.arpa").unwrap()
        );
        assert_eq!(question.qtype, RecordType::PTR);
        response.header = Header {
            id: response.header.id,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: response.header.rd,
            ra: true,
            ad: false,
            cd: response.header.cd,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 1,
            ns_count: 0,
            ar_count: 0,
        };
        response.answers = vec![ResourceRecord {
            name: question.name,
            rtype: RecordType::PTR,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::PTR(DnsName::from_str("host.example.test").unwrap()),
        }];
        response.authority.clear();
        response.additional.clear();
        upstream.send_to(&response.encode(), peer).await.unwrap();
    });

    let prefix = Dns64Prefix::parse("2001:db8:122:344::/64").unwrap();
    let synthesized_address = prefix.embed("192.0.2.33".parse().unwrap());
    let query_name = ipv6_reverse_name(synthesized_address);
    let resolver = Resolver::new(
        CacheStore::new(8, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    )
    .with_dns64(prefix);

    let response = resolver
        .resolve(&query_name, RecordType::PTR, RecordClass::IN, false)
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(!response.header.aa);
    assert!(!response.header.ad);
    assert_eq!(response.questions[0].name, query_name);
    assert_eq!(response.answers.len(), 2);
    assert_eq!(response.answers[0].rtype, RecordType::CNAME);
    assert_eq!(
        response.answers[0].rdata,
        RData::CNAME(DnsName::from_str("33.2.0.192.in-addr.arpa").unwrap())
    );
    assert_eq!(response.answers[1].rtype, RecordType::PTR);
    assert_eq!(
        response.answers[1].rdata,
        RData::PTR(DnsName::from_str("host.example.test").unwrap())
    );
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn rfc6147_ptr_does_not_synthesize_empty_or_existing_reverse_aliases() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::ResourceRecord;
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let prefix = Dns64Prefix::parse("64:ff9b::/96").unwrap();
    let cases = ["192.0.2.33", "192.0.2.34", "192.0.2.35"].map(|address| {
        let ipv4 = address.parse::<std::net::Ipv4Addr>().unwrap();
        let target = DnsName::from_str(&format!(
            "{}.{}.{}.{}.in-addr.arpa",
            ipv4.octets()[3],
            ipv4.octets()[2],
            ipv4.octets()[1],
            ipv4.octets()[0]
        ))
        .unwrap();
        let query_name = ipv6_reverse_name(prefix.embed(ipv4));
        (target, query_name)
    });
    let server_cases = cases.clone();
    let upstream_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for (index, (target, original_name)) in server_cases.iter().enumerate() {
            let (length, peer) =
                tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut packet))
                    .await
                    .expect("DNS64 PTR target query timed out")
                    .unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            assert_eq!(query.questions[0].name, *target);
            assert_eq!(query.questions[0].qtype, RecordType::PTR);
            let mut target_response = query.clone();
            target_response.header.qr = true;
            target_response.header.aa = true;
            target_response.header.ra = true;
            target_response.header.an_count = 0;

            match index {
                0 => {
                    // NODATA: do not invent a reverse alias without PTR data.
                }
                1 => {
                    target_response.answers.push(ResourceRecord {
                        name: target.clone(),
                        rtype: RecordType::CNAME,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::CNAME(DnsName::from_str("host.ptr.example.test").unwrap()),
                    });
                }
                2 => {
                    let dname_owner = DnsName::from_str("2.0.192.in-addr.arpa").unwrap();
                    let dname_target = DnsName::from_str("mapped.example.test").unwrap();
                    let mut dname_rdata = Vec::new();
                    dname_target.encode(&mut dname_rdata);
                    target_response.answers.extend([
                        ResourceRecord {
                            name: dname_owner,
                            rtype: RecordType::DNAME,
                            rclass: RecordClass::IN,
                            ttl: 60,
                            rdata: RData::Raw {
                                type_code: 39,
                                data: dname_rdata,
                            },
                        },
                        ResourceRecord {
                            name: target.clone(),
                            rtype: RecordType::CNAME,
                            rclass: RecordClass::IN,
                            ttl: 60,
                            rdata: RData::CNAME(
                                DnsName::from_str("35.mapped.example.test").unwrap(),
                            ),
                        },
                    ]);
                }
                _ => unreachable!(),
            }
            // The aliases lead to a PTR record, and are still not extended.
            if let Some(RData::CNAME(alias_target)) =
                target_response.answers.last().map(|rr| rr.rdata.clone())
            {
                target_response.answers.push(ResourceRecord {
                    name: alias_target,
                    rtype: RecordType::PTR,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::PTR(DnsName::from_str("host.example.test").unwrap()),
                });
            }
            target_response.header.an_count = target_response.answers.len() as u16;
            upstream
                .send_to(&target_response.encode(), peer)
                .await
                .unwrap();

            let (length, peer) =
                tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut packet))
                    .await
                    .expect("normal IP6.ARPA fallback query timed out")
                    .unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            assert_eq!(query.questions[0].name, *original_name);
            assert_eq!(query.questions[0].qtype, RecordType::PTR);
            let mut fallback = query;
            fallback.header = Header {
                id: fallback.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: fallback.header.rd,
                ra: true,
                ad: false,
                cd: fallback.header.cd,
                rcode: Rcode::NxDomain,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            };
            fallback.answers.clear();
            fallback.authority.clear();
            fallback.additional.clear();
            upstream.send_to(&fallback.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(16, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    )
    .with_dns64(prefix);

    for (target, query_name) in cases {
        let response = resolver
            .resolve(&query_name, RecordType::PTR, RecordClass::IN, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert_eq!(response.questions[0].name, query_name);
        assert!(
            !response
                .answers
                .iter()
                .any(|record| { record.name == query_name && record.rtype == RecordType::CNAME }),
            "do not synthesize an IP6.ARPA CNAME without a usable target PTR; target={target}, response={response:?}"
        );
    }

    upstream_task.await.unwrap();
}

#[tokio::test]
async fn rfc6147_dns64_preserves_dname_chain_when_synthesizing_terminal_a() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::{Question, ResourceRecord};
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let original_name = DnsName::from_str("www.alias.example.test").unwrap();
    let pre_dname_name = DnsName::from_str("www.pre.example.test").unwrap();
    let dname_owner = DnsName::from_str("pre.example.test").unwrap();
    let mapped_target = DnsName::from_str("www.ipv4.example.test").unwrap();
    let second_dname_owner = DnsName::from_str("ipv4.example.test").unwrap();
    let second_mapped_target = DnsName::from_str("www.v4.example.test").unwrap();
    let mut dname_signature_rdata = vec![0, 39, 15, 3];
    dname_signature_rdata.extend_from_slice(&180u32.to_be_bytes());
    dname_signature_rdata.extend_from_slice(&[0; 8]);
    dname_signature_rdata.extend_from_slice(&1u16.to_be_bytes());
    dname_signature_rdata.push(0); // root signer name
    dname_signature_rdata.push(0xaa); // signature octet
    let mut a_signature_rdata = dname_signature_rdata.clone();
    a_signature_rdata[1] = 1; // signatures for replaced A data must not cover synthetic AAAA
    assert_eq!(
        RrsigData::from_rdata(&dname_signature_rdata)
            .unwrap()
            .type_covered,
        39
    );
    let upstream_dname_signature_rdata = dname_signature_rdata.clone();
    let upstream_original_name = original_name.clone();
    let upstream_pre_dname_name = pre_dname_name.clone();
    let upstream_dname_owner = dname_owner.clone();
    let upstream_mapped_target = mapped_target.clone();
    let upstream_second_dname_owner = second_dname_owner.clone();
    let upstream_second_mapped_target = second_mapped_target.clone();
    let upstream_task = tokio::spawn(async move {
        for _ in 0..5 {
            let mut packet = [0u8; 2048];
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();

            let answers =
                if question.name == upstream_original_name && question.qtype == RecordType::AAAA {
                    vec![]
                } else if question.name == upstream_original_name {
                    assert_eq!(question.qtype, RecordType::A);
                    vec![ResourceRecord {
                        name: upstream_original_name.clone(),
                        rtype: RecordType::CNAME,
                        rclass: RecordClass::IN,
                        ttl: 180,
                        rdata: RData::CNAME(upstream_pre_dname_name.clone()),
                    }]
                } else if question.name == upstream_pre_dname_name {
                    assert_eq!(question.qtype, RecordType::A);
                    let mut dname_rdata = Vec::new();
                    DnsName::from_str("ipv4.example.test")
                        .unwrap()
                        .encode(&mut dname_rdata);
                    vec![
                        ResourceRecord {
                            name: upstream_dname_owner.clone(),
                            rtype: RecordType::DNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: 39,
                                data: dname_rdata,
                            },
                        },
                        ResourceRecord {
                            name: upstream_dname_owner.clone(),
                            rtype: RecordType::RRSIG,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: u16::from(RecordType::RRSIG),
                                data: upstream_dname_signature_rdata.clone(),
                            },
                        },
                        ResourceRecord {
                            name: upstream_pre_dname_name.clone(),
                            rtype: RecordType::CNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::CNAME(upstream_mapped_target.clone()),
                        },
                    ]
                } else if question.name == upstream_mapped_target {
                    assert_eq!(question.qtype, RecordType::A);
                    let mut dname_rdata = Vec::new();
                    DnsName::from_str("v4.example.test")
                        .unwrap()
                        .encode(&mut dname_rdata);
                    vec![
                        ResourceRecord {
                            name: upstream_second_dname_owner.clone(),
                            rtype: RecordType::DNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: 39,
                                data: dname_rdata,
                            },
                        },
                        ResourceRecord {
                            name: upstream_second_dname_owner.clone(),
                            rtype: RecordType::RRSIG,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::Raw {
                                type_code: u16::from(RecordType::RRSIG),
                                data: upstream_dname_signature_rdata.clone(),
                            },
                        },
                        ResourceRecord {
                            name: upstream_mapped_target.clone(),
                            rtype: RecordType::CNAME,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::CNAME(upstream_second_mapped_target.clone()),
                        },
                    ]
                } else {
                    assert_eq!(question.qtype, RecordType::A);
                    assert_eq!(question.name, upstream_second_mapped_target);
                    vec![
                        ResourceRecord {
                            name: upstream_second_mapped_target.clone(),
                            rtype: RecordType::A,
                            rclass: RecordClass::IN,
                            ttl: 120,
                            rdata: RData::A("192.0.2.44".parse().unwrap()),
                        },
                        ResourceRecord {
                            name: upstream_second_mapped_target.clone(),
                            rtype: RecordType::RRSIG,
                            rclass: RecordClass::IN,
                            ttl: 120,
                            rdata: RData::Raw {
                                type_code: u16::from(RecordType::RRSIG),
                                data: a_signature_rdata.clone(),
                            },
                        },
                    ]
                };
            let mut response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: question.name,
                    qtype: question.qtype,
                    qclass: question.qclass,
                }],
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            response.header.qd_count = response.questions.len() as u16;
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let prefix = Dns64Prefix::parse("2001:db8:64::/96").unwrap();
    let resolver = Resolver::new(
        CacheStore::new(8, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let resolver = resolver.with_dns64(prefix);
    let response = resolver
        .resolve_with_dnssec_ok(
            &original_name,
            RecordType::AAAA,
            RecordClass::IN,
            false,
            true,
        )
        .await;

    assert_eq!(
        response
            .answers
            .iter()
            .map(|record| record.rtype)
            .collect::<Vec<_>>(),
        vec![
            RecordType::CNAME,
            RecordType::DNAME,
            RecordType::RRSIG,
            RecordType::CNAME,
            RecordType::DNAME,
            RecordType::RRSIG,
            RecordType::CNAME,
            RecordType::AAAA,
        ],
        "RFC 6147 §5.1.5 requires the complete multi-DNAME alias chain through the terminal A and synthetic AAAA"
    );
    assert_eq!(response.answers[0].name, original_name);
    assert_eq!(
        response.answers[0].rdata,
        RData::CNAME(pre_dname_name.clone())
    );
    assert_eq!(response.answers[1].name, dname_owner);
    assert_eq!(response.answers[2].name, dname_owner);
    assert_eq!(
        response.answers[2].rdata,
        RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data: dname_signature_rdata,
        }
    );
    assert_eq!(response.answers[3].name, pre_dname_name);
    assert_eq!(
        response.answers[3].rdata,
        RData::CNAME(mapped_target.clone())
    );
    assert_eq!(response.answers[4].name, second_dname_owner);
    assert_eq!(response.answers[5].name, second_dname_owner);
    assert_eq!(response.answers[6].name, mapped_target);
    assert_eq!(
        response.answers[6].rdata,
        RData::CNAME(second_mapped_target.clone())
    );
    assert_eq!(response.answers[7].name, second_mapped_target);
    assert_eq!(
        response.answers[7].rdata,
        RData::AAAA(prefix.embed("192.0.2.44".parse().unwrap()))
    );
    assert!(!response.answers.iter().any(|record| {
        record.rtype == RecordType::RRSIG
            && matches!(&record.rdata, RData::Raw { data, .. }
            if RrsigData::from_rdata(data).is_some_and(|signature| {
                signature.type_covered == u16::from(RecordType::A)
            }))
    }));
    let no_do_response = resolver
        .resolve(&original_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert!(
        no_do_response
            .answers
            .iter()
            .any(|record| { record.rtype == RecordType::DNAME && record.name == dname_owner }),
        "no-DO cached response lost DNAME chain: {:?}",
        no_do_response
            .answers
            .iter()
            .map(|record| (record.name.to_string(), record.rtype))
            .collect::<Vec<_>>()
    );
    assert!(
        no_do_response.answers.iter().any(|record| {
            record.rtype == RecordType::DNAME && record.name == second_dname_owner
        })
    );
    assert!(
        no_do_response
            .answers
            .iter()
            .any(|record| { record.rtype == RecordType::CNAME && record.name == original_name })
    );
    assert!(
        no_do_response
            .answers
            .iter()
            .any(|record| { record.rtype == RecordType::CNAME && record.name == pre_dname_name })
    );
    assert!(
        no_do_response
            .answers
            .iter()
            .any(|record| { record.rtype == RecordType::CNAME && record.name == mapped_target })
    );
    assert!(
        no_do_response.answers.iter().any(|record| {
            record.rtype == RecordType::AAAA && record.name == second_mapped_target
        })
    );
    assert!(
        no_do_response
            .answers
            .iter()
            .all(|record| record.rtype != RecordType::RRSIG)
    );
    upstream_task.await.unwrap();
}

#[test]
fn test_dns64_synthesize_records() {
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;

    let prefix = Dns64Prefix::parse("2001:db8:64::/96").unwrap();
    let name = DnsName::from_str("v4only.example.com").unwrap();
    let cname_target = DnsName::from_str("origin.example.com").unwrap();
    let answers = vec![
        ResourceRecord {
            name: name.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 120,
            rdata: RData::CNAME(cname_target.clone()),
        },
        ResourceRecord {
            name: cname_target.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.7".parse().unwrap()),
        },
        // Non-address record in the answer set must be dropped, not
        // passed through into a AAAA answer.
        ResourceRecord {
            name: cname_target.clone(),
            rtype: RecordType::TXT,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::TXT(vec![b"x".to_vec()]),
        },
    ];

    let out = synthesize_aaaa_records(&answers, 600, |v4| Some(prefix.embed(v4)));
    assert_eq!(out.len(), 2, "CNAME passthrough + one synthesized AAAA");
    assert_eq!(out[0].rtype, RecordType::CNAME);
    assert_eq!(out[1].rtype, RecordType::AAAA);
    assert_eq!(out[1].ttl, 60, "AAAA keeps the A record's TTL");
    match &out[1].rdata {
        RData::AAAA(v6) => assert_eq!(
            *v6,
            "2001:db8:64::c000:207"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
        ),
        other => panic!("expected AAAA rdata, got {other:?}"),
    }

    // A CNAME-only answer set synthesizes nothing usable.
    let cname_only = vec![answers[0].clone()];
    let out = synthesize_aaaa_records(&cname_only, 600, |v4| Some(prefix.embed(v4)));
    assert!(out.iter().all(|r| r.rtype != RecordType::AAAA));
}

#[test]
fn dns64_cache_lifetime_is_bounded_by_source_signature_expiration() {
    let owner = DnsName::from_str("v4.example.test").unwrap();
    let record = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 3_600,
        rdata: RData::A("192.0.2.10".parse().unwrap()),
    };
    let now = unix_time().unwrap();
    let (key, pair) = test_dnskey_pair(47, 257);
    let signature = test_sign_rrset_with_validity(
        std::slice::from_ref(&record),
        &DnsName::from_str("example.test").unwrap(),
        &key,
        &pair,
        owner.labels().len() as u8,
        now.saturating_sub(1),
        now.saturating_add(15),
    );
    let response = Message {
        header: crate::protocol::header::Header {
            id: 1,
            qr: true,
            opcode: crate::protocol::opcode::Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 2,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![record, signature],
        authority: vec![],
        additional: vec![],
        edns: None,
    };

    let ceiling = dnssec_signature_ttl_ceiling(&response).unwrap();
    assert!((1..=15).contains(&ceiling));
}

#[test]
fn dnssec_signature_ttl_ceiling_handles_expiration_across_u32_wrap() {
    let root = DnsName::root();
    let now = u32::MAX - 3600;
    let expiration = now.wrapping_add(4 * 3600);
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
    rdata.extend_from_slice(&[15, 0]);
    rdata.extend_from_slice(&(8 * 3600u32).to_be_bytes());
    rdata.extend_from_slice(&expiration.to_be_bytes());
    rdata.extend_from_slice(&now.wrapping_sub(3600).to_be_bytes());
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.push(0); // Root signer name.
    rdata.push(0); // Nonempty signature payload for the RRSIG wire parser.
    let signature = ResourceRecord {
        name: root,
        rtype: RecordType::RRSIG,
        rclass: RecordClass::IN,
        ttl: 8 * 3600,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data: rdata,
        },
    };
    let response = Message {
        header: crate::protocol::header::Header {
            id: 1,
            qr: true,
            opcode: crate::protocol::opcode::Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 0,
            an_count: 1,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![signature],
        authority: vec![],
        additional: vec![],
        edns: None,
    };

    assert_eq!(
        dnssec_signature_ttl_ceiling_at(&response, now),
        Some(4 * 3600)
    );
    assert_eq!(
        dnssec_signature_ttl_ceiling_at(&response, expiration.wrapping_add(1)),
        None,
        "an expiration just behind now must not be treated as future after wrap"
    );
}

#[test]
fn cached_dnssec_material_lifetime_handles_rrsig_expiration_across_u32_wrap() {
    let root = DnsName::root();
    let now = u32::MAX - 3600;
    let expiration = now.wrapping_add(4 * 3600);
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&u16::from(RecordType::DNSKEY).to_be_bytes());
    rdata.extend_from_slice(&[15, 0]);
    rdata.extend_from_slice(&(8 * 3600u32).to_be_bytes());
    rdata.extend_from_slice(&expiration.to_be_bytes());
    rdata.extend_from_slice(&now.wrapping_sub(3600).to_be_bytes());
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.push(0); // Root signer name.
    rdata.push(0); // Nonempty signature payload for the RRSIG wire parser.
    let signature = ResourceRecord {
        name: root,
        rtype: RecordType::RRSIG,
        rclass: RecordClass::IN,
        ttl: 8 * 3600,
        rdata: RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data: rdata,
        },
    };

    assert_eq!(
        material_expiry_lifetime(std::slice::from_ref(&signature), now),
        Some(4 * 3600)
    );
    assert_eq!(
        material_expiry_lifetime(std::slice::from_ref(&signature), expiration.wrapping_add(1)),
        None,
        "expired DNSSEC material must not be retained as valid after timestamp wrap"
    );
}

#[tokio::test]
async fn rfc6147_dns64_resolver_uses_non_96_prefix_and_caches_synthesis() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SoaData;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = requests.clone();
    let dnssec_query_flags = Arc::new(AtomicUsize::new(0));
    let server_dnssec_query_flags = dnssec_query_flags.clone();
    let upstream_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        // 21 queries: the AAAA query for timeout.example.test reaches the
        // single forwarder once. It used to be sent twice (pooled, then
        // single-shot), which made this count 22.
        for _ in 0..21 {
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            server_requests.fetch_add(1, Ordering::SeqCst);
            let mut response = Message::decode(&packet[..len]).unwrap();
            let question = response.questions[0].clone();
            if question.name == DnsName::from_str("v4-only.example.test").unwrap()
                && question.qtype == RecordType::AAAA
            {
                let do_bit = response.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                server_dnssec_query_flags.store(
                    usize::from(do_bit) | (usize::from(response.header.cd) << 1),
                    Ordering::SeqCst,
                );
            }
            response.header = Header {
                id: response.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: response.header.rd,
                ra: true,
                ad: false,
                cd: response.header.cd,
                rcode: if question.qtype == RecordType::AAAA
                    && question.name == DnsName::from_str("servfail.example.test").unwrap()
                {
                    Rcode::ServFail
                } else if question.qtype == RecordType::A
                    && question.name == DnsName::from_str("a-nxdomain.example.test").unwrap()
                {
                    Rcode::NxDomain
                } else if question.qtype == RecordType::A
                    && question.name == DnsName::from_str("a-servfail.example.test").unwrap()
                {
                    Rcode::ServFail
                } else {
                    Rcode::NoError
                },
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            };
            response.answers.clear();
            response.authority.clear();
            response.additional.clear();
            if question.qtype == RecordType::A {
                if question.name != DnsName::from_str("a-nodata.example.test").unwrap()
                    && question.name != DnsName::from_str("a-nxdomain.example.test").unwrap()
                    && question.name != DnsName::from_str("a-servfail.example.test").unwrap()
                {
                    response.answers.push(ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::A,
                        rclass: question.qclass,
                        ttl: 900,
                        rdata: RData::A("192.0.2.33".parse().unwrap()),
                    });
                    response.header.an_count = 1;
                }
                if question.name == DnsName::from_str("a-nodata.example.test").unwrap()
                    || question.name == DnsName::from_str("a-nxdomain.example.test").unwrap()
                {
                    response.authority.push(ResourceRecord {
                        name: DnsName::from_str("test").unwrap(),
                        rtype: RecordType::SOA,
                        rclass: RecordClass::IN,
                        ttl: 45,
                        rdata: RData::SOA(SoaData {
                            mname: DnsName::from_str("ns.test").unwrap(),
                            rname: DnsName::from_str("hostmaster.test").unwrap(),
                            serial: 1,
                            refresh: 3600,
                            retry: 900,
                            expire: 604800,
                            minimum: 45,
                        }),
                    });
                    response.header.ns_count = 1;
                }
                if question.name == DnsName::from_str("additional.example.test").unwrap() {
                    response.additional.extend([
                        ResourceRecord {
                            name: DnsName::from_str("glue.example.test").unwrap(),
                            rtype: RecordType::A,
                            rclass: RecordClass::IN,
                            ttl: 180,
                            rdata: RData::A("192.0.2.53".parse().unwrap()),
                        },
                        ResourceRecord {
                            name: DnsName::from_str("glue.example.test").unwrap(),
                            rtype: RecordType::AAAA,
                            rclass: RecordClass::IN,
                            ttl: 240,
                            rdata: RData::AAAA("2001:db8::53".parse().unwrap()),
                        },
                        ResourceRecord {
                            name: DnsName::from_str("aux.example.test").unwrap(),
                            rtype: RecordType::A,
                            rclass: RecordClass::IN,
                            ttl: 90,
                            rdata: RData::A("192.0.2.54".parse().unwrap()),
                        },
                    ]);
                    response.header.ar_count = response.additional.len() as u16;
                }
            } else if question.name == DnsName::from_str("mapped-only.example.test").unwrap()
                && question.qtype == RecordType::AAAA
            {
                response.answers.push(ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::AAAA,
                    rclass: question.qclass,
                    ttl: 60,
                    rdata: RData::AAAA("::ffff:192.0.2.99".parse().unwrap()),
                });
                response.header.an_count = 1;
            } else if question.name == DnsName::from_str("mixed.example.test").unwrap()
                && question.qtype == RecordType::AAAA
            {
                response.answers.extend([
                    ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: question.qclass,
                        ttl: 60,
                        rdata: RData::AAAA("::ffff:192.0.2.99".parse().unwrap()),
                    },
                    ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::AAAA,
                        rclass: question.qclass,
                        ttl: 60,
                        rdata: RData::AAAA("2001:db8::99".parse().unwrap()),
                    },
                ]);
                response.header.an_count = 2;
            } else if question.name == DnsName::from_str("custom-excluded.example.test").unwrap()
                && question.qtype == RecordType::AAAA
            {
                response.answers.push(ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::AAAA,
                    rclass: question.qclass,
                    ttl: 60,
                    rdata: RData::AAAA("2001:db8:dead::1234".parse().unwrap()),
                });
                response.header.an_count = 1;
            } else if question.qtype == RecordType::AAAA && question.qclass == RecordClass::IN {
                response.authority.push(ResourceRecord {
                    name: DnsName::from_str("test").unwrap(),
                    rtype: RecordType::SOA,
                    rclass: RecordClass::IN,
                    ttl: 30,
                    rdata: RData::SOA(SoaData {
                        mname: DnsName::from_str("ns.test").unwrap(),
                        rname: DnsName::from_str("hostmaster.test").unwrap(),
                        serial: 1,
                        refresh: 3600,
                        retry: 900,
                        expire: 604800,
                        minimum: 30,
                    }),
                });
                response.header.ns_count = 1;
            }
            if question.name == DnsName::from_str("timeout.example.test").unwrap()
                && question.qtype == RecordType::AAAA
            {
                continue;
            }
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let prefix = Dns64Prefix::parse("2001:db8:122:344::/64").unwrap();
    let cache = CacheStore::new(16, 1, 3600, 300);
    let mut resolver = Resolver::new(
        cache,
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    )
    .with_dns64(prefix)
    .with_dns64_exclusions(vec![
        Dns64ExclusionPrefix::parse("2001:db8:dead::/48").unwrap(),
    ]);
    Arc::get_mut(&mut resolver.inner).unwrap().query_timeout = Duration::from_millis(50);
    let name = DnsName::from_str("v4-only.example.test").unwrap();

    let synthesized = resolver
        .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(synthesized.header.rcode, Rcode::NoError);
    assert_eq!(synthesized.answers.len(), 1);
    assert_eq!(synthesized.answers[0].rtype, RecordType::AAAA);
    assert_eq!(synthesized.answers[0].ttl, 30);
    assert_eq!(
        synthesized.answers[0].rdata,
        RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
    );
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    let cached = resolver
        .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(cached.answers, synthesized.answers);
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    let cd_do = resolver
        .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, true, true)
        .await;
    assert_eq!(cd_do.header.rcode, Rcode::NoError);
    assert!(
        cd_do.answers.is_empty(),
        "CD+DO must not receive DNS64 synthesis"
    );
    assert_eq!(cd_do.authority.len(), 1);
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    assert_eq!(
        dnssec_query_flags.load(Ordering::SeqCst),
        3,
        "CD+DO must be preserved on the upstream query"
    );
    let cached_after_cd_do = resolver
        .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(cached_after_cd_do.answers, synthesized.answers);
    assert_eq!(
        requests.load(Ordering::SeqCst),
        3,
        "CD+DO response must not overwrite the cached DNS64 answer"
    );

    let non_in = resolver
        .resolve(&name, RecordType::AAAA, RecordClass::CH, false)
        .await;
    assert!(non_in.answers.is_empty(), "DNS64 is undefined outside IN");
    assert_eq!(requests.load(Ordering::SeqCst), 4);

    let mapped_name = DnsName::from_str("mapped-only.example.test").unwrap();
    let mapped = resolver
        .resolve(&mapped_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(mapped.answers.len(), 1);
    assert_eq!(mapped.answers[0].rtype, RecordType::AAAA);
    assert_eq!(
        mapped.answers[0].ttl, 600,
        "RFC 6147 fallback TTL is capped at 600 without an SOA"
    );
    assert_eq!(
        mapped.answers[0].rdata,
        RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
    );

    let mixed_name = DnsName::from_str("mixed.example.test").unwrap();
    let mixed = resolver
        .resolve(&mixed_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(mixed.answers.len(), 1);
    assert_eq!(
        mixed.answers[0].rdata,
        RData::AAAA("2001:db8::99".parse().unwrap())
    );
    let servfail_name = DnsName::from_str("servfail.example.test").unwrap();
    let recovered = resolver
        .resolve(&servfail_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(recovered.header.rcode, Rcode::NoError);
    assert_eq!(recovered.answers.len(), 1);
    assert_eq!(recovered.answers[0].rtype, RecordType::AAAA);
    assert_eq!(
        recovered.answers[0].ttl, 30,
        "an SOA in the AAAA error response still bounds synthetic TTL"
    );
    assert_eq!(
        recovered.answers[0].rdata,
        RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
    );
    let nxdomain_name = DnsName::from_str("a-nxdomain.example.test").unwrap();
    let nxdomain = resolver
        .resolve(&nxdomain_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(nxdomain.header.rcode, Rcode::NxDomain);
    assert_eq!(nxdomain.authority.len(), 1);
    assert_eq!(nxdomain.authority[0].rtype, RecordType::SOA);

    let nodata_name = DnsName::from_str("a-nodata.example.test").unwrap();
    let nodata = resolver
        .resolve(&nodata_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(nodata.header.rcode, Rcode::NoError);
    assert!(nodata.answers.is_empty());
    assert_eq!(nodata.authority.len(), 1);
    assert_eq!(nodata.authority[0].rtype, RecordType::SOA);
    let servfail_name = DnsName::from_str("a-servfail.example.test").unwrap();
    let a_servfail = resolver
        .resolve(&servfail_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(a_servfail.header.rcode, Rcode::ServFail);
    assert!(a_servfail.answers.is_empty());

    let timeout_name = DnsName::from_str("timeout.example.test").unwrap();
    let timeout_recovered = resolver
        .resolve(&timeout_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(
        timeout_recovered.header.rcode,
        Rcode::NoError,
        "timeout fallback request count: {}",
        requests.load(Ordering::SeqCst)
    );
    assert_eq!(timeout_recovered.answers.len(), 1);
    assert_eq!(timeout_recovered.answers[0].rtype, RecordType::AAAA);

    let custom_excluded_name = DnsName::from_str("custom-excluded.example.test").unwrap();
    let custom_excluded = resolver
        .resolve(
            &custom_excluded_name,
            RecordType::AAAA,
            RecordClass::IN,
            false,
        )
        .await;
    assert_eq!(custom_excluded.header.rcode, Rcode::NoError);
    assert_eq!(custom_excluded.answers.len(), 1);
    assert_eq!(
        custom_excluded.answers[0].rdata,
        RData::AAAA("2001:db8:122:344:c0:2:2100:0".parse().unwrap())
    );

    let additional_name = DnsName::from_str("additional.example.test").unwrap();
    let additional = resolver
        .resolve(&additional_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(additional.answers.len(), 1);
    assert_eq!(additional.answers[0].rtype, RecordType::AAAA);
    assert_eq!(
        additional.additional,
        vec![
            ResourceRecord {
                name: DnsName::from_str("glue.example.test").unwrap(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 180,
                rdata: RData::A("192.0.2.53".parse().unwrap()),
            },
            ResourceRecord {
                name: DnsName::from_str("glue.example.test").unwrap(),
                rtype: RecordType::AAAA,
                rclass: RecordClass::IN,
                ttl: 240,
                rdata: RData::AAAA("2001:db8::53".parse().unwrap()),
            },
            ResourceRecord {
                name: DnsName::from_str("aux.example.test").unwrap(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 90,
                rdata: RData::A("192.0.2.54".parse().unwrap()),
            },
        ],
        "RFC 6147 §5.3.2 requires copying every additional RR unchanged and in order"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 21);
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn rfc6147_validating_dns64_authenticates_aaaa_denial_and_a_data() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use ring::signature::Ed25519KeyPair;
    use tokio::net::UdpSocket;

    let (a_response, signer, key) = signed_test_answer();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
    let name = DnsName::from_str("www.example.test").unwrap();
    let nsec = test_nsec_record(
        "www.example.test",
        "z.example.test",
        &[u16::from(RecordType::A), 46, 47],
    );
    let nsec_signature = test_sign_rrset(
        std::slice::from_ref(&nsec),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let mut aaaa_queries = 0;
        for _ in 0..10 {
            let Ok(Ok((len, peer))) =
                tokio::time::timeout(Duration::from_millis(150), upstream.recv_from(&mut packet))
                    .await
            else {
                break;
            };
            let query = Message::decode(&packet[..len]).unwrap();
            if query.questions[0].qtype == RecordType::AAAA {
                aaaa_queries += 1;
            }
            if aaaa_queries >= 3 {
                assert_eq!(
                    query.questions[0].qtype,
                    RecordType::AAAA,
                    "a Bogus AAAA denial must stop DNS64 before the A fallback"
                );
            }
            let mut response = if query.questions[0].qtype == RecordType::AAAA {
                let mut authority = vec![nsec.clone(), nsec_signature.clone()];
                if aaaa_queries >= 3
                    && let RData::Raw { data, .. } = &mut authority[1].rdata
                {
                    *data.last_mut().unwrap() ^= 1;
                }
                Message {
                    header: Header {
                        id: query.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: true,
                        ra: true,
                        ad: false,
                        cd: query.header.cd,
                        rcode: Rcode::NoError,
                        qd_count: 1,
                        an_count: 0,
                        ns_count: 2,
                        ar_count: 0,
                    },
                    questions: query.questions.clone(),
                    answers: vec![],
                    authority,
                    additional: vec![],
                    edns: None,
                }
            } else {
                let mut response = a_response.clone();
                response.header.id = query.header.id;
                response.header.cd = query.header.cd;
                response.questions = query.questions.clone();
                response
            };
            response.header.qd_count = response.questions.len() as u16;
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(32, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(true),
        false,
        30,
    )
    .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
    let expires_at = Instant::now() + Duration::from_secs(120);
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        resolver
            .cache_zone_keys(zone, vec![key.clone()], expires_at)
            .await;
    }

    let response = resolver
        .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, true)
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(
        response.header.ad,
        "AD requires validated AAAA denial and A data"
    );
    assert!(
        response
            .answers
            .iter()
            .any(|rr| rr.rtype == RecordType::AAAA)
    );

    // RFC 6147 §5.5 case 1: a validating DNS64 resolver MUST NOT set AD
    // when the client did not request DNSSEC records (DO=0, CD=0), even
    // when the cached synthetic answer was built from validated data.
    let no_do_response = resolver
        .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, false)
        .await;
    assert_eq!(
        no_do_response.header.rcode,
        Rcode::NoError,
        "no-DO response: {no_do_response:?}"
    );
    assert!(
        no_do_response
            .answers
            .iter()
            .any(|rr| rr.rtype == RecordType::AAAA)
    );
    assert!(
        !no_do_response.header.ad,
        "RFC 6147 vDNS64 must clear AD for DO=0, including cached synthesis"
    );

    let no_do_resolver = Resolver::new(
        CacheStore::new(32, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(true),
        false,
        30,
    )
    .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
    let expires_at = Instant::now() + Duration::from_secs(120);
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        no_do_resolver
            .cache_zone_keys(zone, vec![key.clone()], expires_at)
            .await;
    }
    let no_do_uncached = no_do_resolver
        .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, false)
        .await;
    assert_eq!(no_do_uncached.header.rcode, Rcode::NoError);
    assert!(
        no_do_uncached
            .answers
            .iter()
            .any(|rr| rr.rtype == RecordType::AAAA)
    );
    assert!(
        !no_do_uncached.header.ad,
        "RFC 6147 vDNS64 must clear AD for an uncached DO=0 synthesized answer"
    );

    let forged_resolver = Resolver::new(
        CacheStore::new(32, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(true),
        false,
        30,
    )
    .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
    let expires_at = Instant::now() + Duration::from_secs(120);
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        DnsName::from_str("example.test").unwrap(),
    ] {
        forged_resolver
            .cache_zone_keys(zone, vec![key.clone()], expires_at)
            .await;
    }
    let forged = forged_resolver
        .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, true)
        .await;
    assert_eq!(forged.header.rcode, Rcode::ServFail);
    assert!(forged.answers.is_empty());

    // RFC 6147 §5.5 case 5: a validating DNS64 resolver still validates
    // source data for a client that did not request DNSSEC records. A
    // forged AAAA denial must fail before the resolver asks for A.
    let forged_without_do = forged_resolver
        .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, false)
        .await;
    assert_eq!(forged_without_do.header.rcode, Rcode::ServFail);
    assert!(forged_without_do.answers.is_empty());
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn rfc6147_validating_dns64_preserves_signed_dname_and_rejects_forgery() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::Question;
    use tokio::net::UdpSocket;

    let signer = DnsName::from_str("example.test").unwrap();
    let (key, pair) = test_dnskey_pair(41, 257);
    let qname = DnsName::from_str("www.alias.example.test").unwrap();
    let dname_owner = DnsName::from_str("alias.example.test").unwrap();
    let mapped_target = DnsName::from_str("www.ipv4.example.test").unwrap();
    let mut dname_rdata = Vec::new();
    DnsName::from_str("ipv4.example.test")
        .unwrap()
        .encode(&mut dname_rdata);
    let dname = ResourceRecord {
        name: dname_owner,
        rtype: RecordType::DNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: 39,
            data: dname_rdata,
        },
    };
    let dname_signature = test_sign_rrset(
        std::slice::from_ref(&dname),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let cname = ResourceRecord {
        name: qname.clone(),
        rtype: RecordType::CNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::CNAME(mapped_target.clone()),
    };
    let address = ResourceRecord {
        name: mapped_target.clone(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::A("192.0.2.91".parse().unwrap()),
    };
    let address_signature = test_sign_rrset(
        std::slice::from_ref(&address),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );
    let nsec = test_nsec_record(
        "www.ipv4.example.test",
        "z.example.test",
        &[u16::from(RecordType::A), 46, 47],
    );
    let nsec_signature = test_sign_rrset(
        std::slice::from_ref(&nsec),
        &signer,
        &key,
        &pair,
        unix_time().unwrap(),
    );

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server_qname = qname.clone();
    let server_mapped_target = mapped_target.clone();
    let server_dname = dname.clone();
    let server_dname_signature = dname_signature.clone();
    let server_cname = cname.clone();
    let server_address = address.clone();
    let server_address_signature = address_signature.clone();
    let server_nsec = nsec.clone();
    let server_nsec_signature = nsec_signature.clone();
    let server_task = tokio::spawn(async move {
        let mut original_aaaa_queries = 0;
        let mut received = 0;
        let mut packet = [0u8; 4096];
        while received < 10 {
            let Ok(Ok((length, peer))) =
                tokio::time::timeout(Duration::from_millis(200), upstream.recv_from(&mut packet))
                    .await
            else {
                break;
            };
            received += 1;
            let query = Message::decode(&packet[..length]).unwrap();
            let question = query.questions[0].clone();
            let (answers, authority) = if question.name == server_qname {
                if question.qtype == RecordType::AAAA {
                    original_aaaa_queries += 1;
                } else if original_aaaa_queries >= 2 {
                    panic!("a forged DNAME signature must stop before the A fallback");
                }
                assert!(matches!(question.qtype, RecordType::AAAA | RecordType::A));
                let mut signature = server_dname_signature.clone();
                if original_aaaa_queries >= 2
                    && let RData::Raw { data, .. } = &mut signature.rdata
                {
                    *data.last_mut().unwrap() ^= 1;
                }
                let answers = vec![server_dname.clone(), signature, server_cname.clone()];
                let authority = if question.qtype == RecordType::AAAA {
                    vec![server_nsec.clone(), server_nsec_signature.clone()]
                } else {
                    vec![]
                };
                (answers, authority)
            } else {
                assert_eq!(question.name, server_mapped_target);
                assert_eq!(question.qtype, RecordType::A);
                (
                    vec![server_address.clone(), server_address_signature.clone()],
                    vec![],
                )
            };
            let mut response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: authority.len() as u16,
                    ar_count: 0,
                },
                questions: vec![Question {
                    name: question.name,
                    qtype: question.qtype,
                    qclass: question.qclass,
                }],
                answers,
                authority,
                additional: vec![],
                edns: None,
            };
            response.header.qd_count = response.questions.len() as u16;
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
        received
    });

    let resolver = Resolver::new(
        CacheStore::new(32, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(true),
        false,
        30,
    )
    .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        resolver
            .cache_zone_keys(
                zone,
                vec![key.clone()],
                Instant::now() + Duration::from_secs(120),
            )
            .await;
    }

    let dname_aaaa_answer = Message {
        header: Header {
            id: 1,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 3,
            ns_count: 2,
            ar_count: 0,
        },
        questions: vec![Question {
            name: qname.clone(),
            qtype: RecordType::AAAA,
            qclass: RecordClass::IN,
        }],
        answers: vec![dname.clone(), dname_signature.clone(), cname.clone()],
        authority: vec![nsec.clone(), nsec_signature.clone()],
        additional: vec![],
        edns: None,
    };
    assert_eq!(
        resolver
            .validate_response(&qname, RecordType::AAAA, &dname_aaaa_answer)
            .await,
        ValidationStatus::Secure,
        "the DNAME RRset should authenticate an AAAA alias response"
    );

    let response = resolver
        .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, true)
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(
        response.header.ad,
        "validated DNS64 source data should set AD for DO=1"
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| { record.name == dname.name && record.rtype == RecordType::DNAME })
    );
    assert!(response.answers.iter().any(|record| {
        record.name == dname.name
            && record.rtype == RecordType::RRSIG
            && matches!(&record.rdata, RData::Raw { data, .. }
                if RrsigData::from_rdata(data)
                    .is_some_and(|signature| signature.type_covered == 39))
    }));
    assert!(
        response
            .answers
            .iter()
            .any(|record| { record.name == qname && record.rtype == RecordType::CNAME })
    );
    assert!(response.answers.iter().any(|record| {
        record.name == mapped_target
            && record.rtype == RecordType::AAAA
            && record.rdata == RData::AAAA("2001:db8:64::c000:25b".parse().unwrap())
    }));
    assert!(!response.answers.iter().any(|record| {
        record.rtype == RecordType::RRSIG
            && matches!(&record.rdata, RData::Raw { data, .. }
                if RrsigData::from_rdata(data)
                    .is_some_and(|signature| signature.type_covered == u16::from(RecordType::A)))
    }));

    let no_do_response = resolver
        .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, false)
        .await;
    assert_eq!(no_do_response.header.rcode, Rcode::NoError);
    assert!(!no_do_response.header.ad);
    assert!(
        no_do_response
            .answers
            .iter()
            .any(|record| { record.name == dname.name && record.rtype == RecordType::DNAME })
    );
    assert!(
        no_do_response
            .answers
            .iter()
            .all(|record| record.rtype != RecordType::RRSIG)
    );

    let forged_resolver = Resolver::new(
        CacheStore::new(32, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(true),
        false,
        30,
    )
    .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
    for zone in [
        DnsName::root(),
        DnsName::from_str("test").unwrap(),
        signer.clone(),
    ] {
        forged_resolver
            .cache_zone_keys(
                zone,
                vec![key.clone()],
                Instant::now() + Duration::from_secs(120),
            )
            .await;
    }
    let forged = forged_resolver
        .resolve_with_dnssec_ok(&qname, RecordType::AAAA, RecordClass::IN, false, true)
        .await;
    assert_eq!(forged.header.rcode, Rcode::ServFail);
    assert!(forged.answers.is_empty());
    assert_eq!(
        server_task.await.unwrap(),
        5,
        "a Bogus DNAME is asked for again once and must not trigger the A fallback"
    );
}

/// A forwarder on loopback that gives `answer` its queries.
async fn dns64_test_upstream(
    answer: impl Fn(&Message) -> (Rcode, Vec<ResourceRecord>, Vec<ResourceRecord>) + Send + 'static,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            let (rcode, answers, authority) = answer(&query);
            let mut response = query;
            response.header.qr = true;
            response.header.ra = true;
            response.header.rcode = rcode;
            response.header.an_count = answers.len() as u16;
            response.header.ns_count = authority.len() as u16;
            response.header.ar_count = 0;
            response.answers = answers;
            response.authority = authority;
            response.additional.clear();
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });
    (address, task)
}

#[tokio::test]
async fn rfc6147_validating_dns64_serves_reduced_and_empty_signed_answers() {
    use ring::signature::Ed25519KeyPair;

    let (_, signer, key) = signed_test_answer();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
    let now = unix_time().unwrap();
    let mixed = DnsName::from_str("www.example.test").unwrap();
    let empty = DnsName::from_str("empty.example.test").unwrap();
    let addresses = ["::ffff:198.41.0.4", "2001:db8::1"].map(|address| ResourceRecord {
        name: mixed.clone(),
        rtype: RecordType::AAAA,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::AAAA(address.parse().unwrap()),
    });
    let mut mixed_answer = addresses.to_vec();
    mixed_answer.push(test_sign_rrset(&addresses, &signer, &key, &pair, now));
    let nsec = test_nsec_record("empty.example.test", "z.example.test", &[16, 46, 47]);
    let denial = vec![
        nsec.clone(),
        test_sign_rrset(std::slice::from_ref(&nsec), &signer, &key, &pair, now),
    ];
    let mixed_name = mixed.clone();
    let (upstream, task) = dns64_test_upstream(move |query| {
        if query.questions[0].name == mixed_name {
            assert_eq!(query.questions[0].qtype, RecordType::AAAA);
            (Rcode::NoError, mixed_answer.clone(), Vec::new())
        } else {
            (Rcode::NoError, Vec::new(), denial.clone())
        }
    })
    .await;
    let resolver = Resolver::new(
        CacheStore::new(32, 1, 3600, 300),
        vec![upstream],
        5,
        DnssecValidator::new(true),
        false,
        30,
    )
    .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
    for zone in [DnsName::root(), DnsName::from_str("test").unwrap(), signer] {
        resolver
            .cache_zone_keys(
                zone,
                vec![key.clone()],
                Instant::now() + Duration::from_secs(120),
            )
            .await;
    }
    for attempt in ["uncached", "cached"] {
        let response = resolver
            .resolve_with_dnssec_ok(&mixed, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError, "{attempt}");
        assert!(
            response.header.ad,
            "{attempt}: the whole RRset was validated"
        );
        assert_eq!(
            response.answers,
            [addresses[1].clone()],
            "{attempt}: neither the excluded address nor a signature that no longer fits"
        );
        // Without an A record the client gets the validated denial itself.
        let response = resolver
            .resolve_with_dnssec_ok(&empty, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError, "{attempt}");
        assert!(response.header.ad, "{attempt}");
        assert!(response.answers.is_empty(), "{attempt}");
        assert_eq!(response.authority.len(), 2, "{attempt}");
    }
    task.abort();
}

#[tokio::test]
async fn rfc6147_validating_dns64_recovers_from_aaaa_errors_in_unsigned_zones() {
    let (upstream, task) = dns64_test_upstream(|query| match query.questions[0].qtype {
        RecordType::A => (
            Rcode::NoError,
            vec![ResourceRecord {
                name: query.questions[0].name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A("198.41.0.4".parse().unwrap()),
            }],
            Vec::new(),
        ),
        _ => (Rcode::ServFail, Vec::new(), Vec::new()),
    })
    .await;
    let resolver = Resolver::try_with_forward_zones(
        CacheStore::new(32, 1, 3600, 300),
        Vec::new(),
        5,
        DnssecValidator::new(true),
        false,
        30,
        &[crate::config::ForwardZoneConfig {
            name: "corp.test".into(),
            forwarders: vec![upstream.to_string()],
            dot_forwarders: vec![],
            doh_forwarders: vec![],
            doq_forwarders: vec![],
            dnssec: false,
        }],
    )
    .unwrap()
    .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap());
    let name = DnsName::from_str("www.corp.test").unwrap();
    for attempt in ["uncached", "cached"] {
        let response = resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError, "{attempt}");
        assert!(!response.header.ad, "{attempt}");
        assert_eq!(response.answers.len(), 1, "{attempt}");
        assert_eq!(
            response.answers[0].rdata,
            RData::AAAA("64:ff9b::c629:4".parse().unwrap()),
            "{attempt}"
        );
    }
    task.abort();
}

#[tokio::test]
async fn rfc6052_private_addresses_get_aaaa_records_only_with_their_own_prefix() {
    let (upstream, task) = dns64_test_upstream(|query| {
        let name = query.questions[0].name.clone();
        let answers = match query.questions[0].qtype {
            RecordType::A => ["10.0.0.1", "198.41.0.4"]
                .iter()
                .take(if name.labels()[0] == "both" { 2 } else { 1 })
                .map(|address| ResourceRecord {
                    name: name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A(address.parse().unwrap()),
                })
                .collect(),
            _ => Vec::new(),
        };
        (Rcode::NoError, answers, Vec::new())
    })
    .await;
    let own_prefix = Dns64Range::parse("10.0.0.0/8", "2001:db8:64::/96").unwrap();
    for (mapping, private, both) in [
        (Dns64Mapping::default(), vec![], vec!["64:ff9b::c629:4"]),
        (
            Dns64Mapping::new(vec![own_prefix], false),
            vec!["2001:db8:64::a00:1"],
            vec!["2001:db8:64::a00:1", "64:ff9b::c629:4"],
        ),
    ] {
        let resolver = Resolver::new(
            CacheStore::new(32, 1, 3600, 300),
            vec![upstream],
            5,
            DnssecValidator::new(false),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("64:ff9b::/96").unwrap())
        .with_dns64_mapping(mapping);
        for (name, expected) in [("private.test", private), ("both.test", both)] {
            let response = resolver
                .resolve(
                    &DnsName::from_str(name).unwrap(),
                    RecordType::AAAA,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_eq!(response.header.rcode, Rcode::NoError, "{name}");
            let mut addresses = response
                .answers
                .iter()
                .map(|record| match &record.rdata {
                    RData::AAAA(address) => address.to_string(),
                    other => panic!("{name}: {other:?}"),
                })
                .collect::<Vec<_>>();
            addresses.sort();
            assert_eq!(addresses, expected, "{name}");
        }
    }
    task.abort();
}

#[tokio::test]
async fn validating_dns64_does_not_synthesize_after_aaaa_error_or_timeout() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    for upstream_rcode in [
        Some(Rcode::FormErr),
        Some(Rcode::ServFail),
        Some(Rcode::NotImp),
        Some(Rcode::Refused),
        Some(Rcode::YxDomain),
        Some(Rcode::YxRrset),
        Some(Rcode::NxRrset),
        Some(Rcode::NotAuth),
        Some(Rcode::NotZone),
        // 11 is an unknown value in the 4-bit header RCODE space. Values
        // above 15 require composition with EDNS extended_rcode instead.
        Some(Rcode::Unknown(11)),
        None,
    ] {
        let simulate_timeout = upstream_rcode.is_none();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = requests.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            for _ in 0..4 {
                let Ok(Ok((len, peer))) = tokio::time::timeout(
                    Duration::from_millis(150),
                    upstream.recv_from(&mut packet),
                )
                .await
                else {
                    break;
                };
                let query = Message::decode(&packet[..len]).unwrap();
                server_requests.fetch_add(1, Ordering::SeqCst);
                // The resolver looks for a proof that the zone is unsigned. It
                // must not ask for A without one.
                assert!(matches!(
                    query.questions[0].qtype,
                    RecordType::AAAA | RecordType::DNSKEY | RecordType::DS
                ));
                if simulate_timeout {
                    continue;
                }
                let mut response = query.clone();
                response.header = Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: true,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: upstream_rcode.unwrap_or(Rcode::ServFail),
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 0,
                };
                response.answers.clear();
                response.authority.clear();
                response.additional.clear();
                upstream.send_to(&response.encode(), peer).await.unwrap();
            }
        });

        let mut resolver = Resolver::new(
            CacheStore::new(16, 1, 3600, 300),
            vec![upstream_addr],
            5,
            DnssecValidator::new(true),
            false,
            30,
        )
        .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
        Arc::get_mut(&mut resolver.inner).unwrap().query_timeout = Duration::from_millis(30);
        let name = DnsName::from_str("must-not-synthesize.example.test").unwrap();
        let response = resolver
            .resolve_with_dnssec_ok(&name, RecordType::AAAA, RecordClass::IN, false, true)
            .await;
        assert_eq!(response.header.rcode, Rcode::ServFail);
        assert!(response.answers.is_empty());
        server.await.unwrap();
        assert!(requests.load(Ordering::SeqCst) >= 1);
    }
}

#[tokio::test]
async fn rfc6147_dns64_follows_dname_to_terminal_a_record() {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::ResourceRecord;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    let name = DnsName::from_str("host.alias.example.test").unwrap();
    let dname_owner = DnsName::from_str("alias.example.test").unwrap();
    let dname_target = DnsName::from_str("mapped.example.test").unwrap();
    let mut dname_rdata = Vec::new();
    dname_target.encode(&mut dname_rdata);
    let dname = ResourceRecord {
        name: dname_owner.clone(),
        rtype: RecordType::DNAME,
        rclass: RecordClass::IN,
        ttl: 180,
        rdata: RData::Raw {
            type_code: 39,
            data: dname_rdata,
        },
    };
    let overflow_owner = DnsName::from_str("alias-overflow.example.test").unwrap();
    let mut overflow_name_labels = vec!["a".repeat(63), "b".repeat(63)];
    overflow_name_labels.extend(overflow_owner.labels().iter().cloned());
    let overflow_name = DnsName::from_labels(&overflow_name_labels).unwrap();
    let overflow_target = DnsName::from_labels(&[
        "c".repeat(63),
        "d".repeat(63),
        "target".to_owned(),
        "test".to_owned(),
    ])
    .unwrap();
    let mut overflow_rdata = Vec::new();
    overflow_target.encode(&mut overflow_rdata);
    let overflow_dname = ResourceRecord {
        name: overflow_owner,
        rtype: RecordType::DNAME,
        rclass: RecordClass::IN,
        ttl: 180,
        rdata: RData::Raw {
            type_code: 39,
            data: overflow_rdata,
        },
    };
    let malformed_owner = DnsName::from_str("alias-malformed.example.test").unwrap();
    let malformed_name = DnsName::from_str("host.alias-malformed.example.test").unwrap();
    let malformed_dname = ResourceRecord {
        name: malformed_owner,
        rtype: RecordType::DNAME,
        rclass: RecordClass::IN,
        ttl: 180,
        rdata: RData::Raw {
            type_code: 39,
            data: vec![0xc0, 0x00],
        },
    };

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = requests.clone();
    let server_name = name.clone();
    let server_dname = dname.clone();
    let server_dname_target = DnsName::from_str("host.mapped.example.test").unwrap();
    let server_overflow_name = overflow_name.clone();
    let server_overflow_dname = overflow_dname.clone();
    let server_malformed_name = malformed_name.clone();
    let server_malformed_dname = malformed_dname.clone();
    let upstream_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        for _ in 0..7 {
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            server_requests.fetch_add(1, Ordering::SeqCst);
            let question = query.questions[0].clone();
            let answers = if question.name == server_name {
                vec![server_dname.clone()]
            } else if question.name == server_overflow_name {
                vec![server_overflow_dname.clone()]
            } else if question.name == server_malformed_name {
                vec![server_malformed_dname.clone()]
            } else if question.name == server_dname_target && question.qtype != RecordType::A {
                vec![]
            } else if question.name == server_dname_target {
                vec![ResourceRecord {
                    name: question.name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 120,
                    rdata: RData::A("192.0.2.77".parse().unwrap()),
                }]
            } else {
                panic!("unexpected DNS64 upstream query: {}", question.name);
            };
            let response = Message {
                header: Header {
                    id: query.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: query.header.rd,
                    ra: true,
                    ad: false,
                    cd: query.header.cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: answers.len() as u16,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: query.questions,
                answers,
                authority: vec![],
                additional: vec![],
                edns: None,
            };
            upstream.send_to(&response.encode(), peer).await.unwrap();
        }
    });

    let resolver = Resolver::new(
        CacheStore::new(32, 1, 3600, 300),
        vec![upstream_addr],
        5,
        DnssecValidator::new(false),
        false,
        30,
    )
    .with_dns64(Dns64Prefix::parse("2001:db8:64::/96").unwrap());
    let response = resolver
        .resolve(&name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(response.header.rcode, Rcode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| { record.rtype == RecordType::DNAME && record.name == dname_owner })
    );
    assert!(response.answers.iter().any(|record| {
        record.rtype == RecordType::CNAME
            && record.name == name
            && record.rdata == RData::CNAME(DnsName::from_str("host.mapped.example.test").unwrap())
    }));
    assert!(response.answers.iter().any(|record| {
        record.rtype == RecordType::AAAA
            && record.name == DnsName::from_str("host.mapped.example.test").unwrap()
            && record.rdata == RData::AAAA("2001:db8:64::c000:24d".parse().unwrap())
    }));
    // AAAA and A, each at the name and at the target of the DNAME.
    assert_eq!(requests.load(Ordering::SeqCst), 4);
    let overflow_response = resolver
        .resolve(&overflow_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(overflow_response.header.rcode, Rcode::YxDomain);
    let malformed_response = resolver
        .resolve(&malformed_name, RecordType::AAAA, RecordClass::IN, false)
        .await;
    assert_eq!(malformed_response.header.rcode, Rcode::ServFail);
    assert!(malformed_response.answers.is_empty());
    upstream_task.await.unwrap();
}

#[test]
fn dns64_dname_substitution_rejects_overflow_and_malformed_rdata() {
    let owner = DnsName::from_str("alias.test").unwrap();
    let mut qname_labels = vec!["a".repeat(63), "b".repeat(63)];
    qname_labels.extend(owner.labels().iter().cloned());
    let qname = DnsName::from_labels(&qname_labels).unwrap();
    let target = DnsName::from_labels(&[
        "c".repeat(63),
        "d".repeat(63),
        "target".to_owned(),
        "test".to_owned(),
    ])
    .unwrap();
    let mut target_wire = Vec::new();
    target.encode(&mut target_wire);
    let oversized = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::DNAME,
        rclass: RecordClass::IN,
        ttl: 60,
        rdata: RData::Raw {
            type_code: 39,
            data: target_wire,
        },
    };
    assert!(matches!(
        dname_target(&qname, &oversized),
        Err(DnameTargetError::NameTooLong)
    ));

    let malformed = ResourceRecord {
        rdata: RData::Raw {
            type_code: 39,
            data: vec![0xc0, 0x00],
        },
        ..oversized
    };
    assert!(matches!(
        dname_target(&qname, &malformed),
        Err(DnameTargetError::Malformed)
    ));
}

#[test]
fn test_resolver_creation() {
    let cache = CacheStore::new(1000, 60, 86400, 300);
    let validator = DnssecValidator::new(true);
    let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);
    assert!(resolver.inner.forwarders.is_empty());
    assert_eq!(resolver.inner.root_hints.len(), 13);
}

#[tokio::test]
async fn dnssec_key_cache_has_a_fixed_capacity() {
    let resolver = Resolver::new(
        CacheStore::new(100, 60, 3600, 300),
        vec![],
        16,
        DnssecValidator::new(true),
        false,
        30,
    );
    let expires_at = Instant::now() + Duration::from_secs(60);
    for index in 0..=DNSSEC_KEY_CACHE_CAPACITY {
        let zone = DnsName::from_str(&format!("z{index}.test")).unwrap();
        resolver.cache_zone_keys(zone, Vec::new(), expires_at).await;
    }
    assert_eq!(
        resolver.inner.dnssec_keys.read().await.len(),
        DNSSEC_KEY_CACHE_CAPACITY
    );
}

/// Regression: cache_response was filtering out CNAME-target records via
/// the bailiwick check, leaving only the CNAME in cache. Subsequent
/// lookups returned CNAME-only and clients (pkg(8) / libfetch) treated
/// the host as having no address.
#[test]
fn test_cache_response_keeps_cname_chain() {
    use crate::cache::entry::CacheKey;
    use crate::protocol::header::Header;
    use crate::protocol::message::Message;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
    use std::net::Ipv4Addr;

    let cache = CacheStore::new(1000, 60, 86400, 300);
    let validator = DnssecValidator::new(false);
    let resolver = Resolver::new(cache.clone(), vec![], 30, validator, true, 30);

    let qname = DnsName::from_str("pkg.freebsd.org").unwrap();
    let target = DnsName::from_str("pkgmir.geo.freebsd.org").unwrap();
    let response = Message {
        header: Header {
            id: 1,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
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
            qtype: RecordType::A,
            qclass: RecordClass::IN,
        }],
        answers: vec![
            ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::CNAME,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::CNAME(target.clone()),
            },
            ResourceRecord {
                name: target.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(163, 237, 194, 42)),
            },
        ],
        authority: vec![],
        additional: vec![],
        edns: None,
    };

    let key = CacheKey::new(qname.clone(), RecordType::A, RecordClass::IN);
    resolver.cache_response(&key, &response, ValidationStatus::Insecure, false);

    let entry = cache.lookup(&key).expect("entry should be cached");
    assert_eq!(
        entry.answers.len(),
        2,
        "both CNAME and chained A must be cached"
    );
    assert!(
        entry
            .answers
            .iter()
            .any(|rr| matches!(rr.rdata, RData::A(_))),
        "chained A record must survive bailiwick filtering"
    );
}

#[test]
fn cache_response_skips_admission_work_when_byte_budget_is_zero() {
    use crate::cache::entry::CacheKey;
    use crate::protocol::header::Header;
    use crate::protocol::message::Message;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
    use std::net::Ipv4Addr;

    let cache = CacheStore::with_memory_limit(100, 0, 86400, 300);
    let resolver = Resolver::new(
        cache.clone(),
        vec![],
        30,
        DnssecValidator::new(false),
        true,
        30,
    );
    let name = DnsName::from_str("zero-cache.example.").unwrap();
    let response = Message {
        header: Header {
            id: 1,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 1,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![],
        answers: vec![ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        }],
        authority: vec![],
        additional: vec![],
        edns: None,
    };
    let key = CacheKey::new(name, RecordType::A, RecordClass::IN);

    resolver.cache_response(&key, &response, ValidationStatus::Insecure, false);

    let stats = cache.stats();
    assert_eq!(stats.entries, 0);
    assert_eq!(stats.estimated_bytes, 0);
    assert_eq!(stats.rejected_admissions, 0);
}

/// Cached positive answers should ship without authority/additional —
/// stubs never use them and carrying NS / glue fills UDP budget for
/// nothing.
#[test]
fn build_cached_response_drops_authority_and_additional_on_positive() {
    use crate::cache::entry::CacheEntry;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
    use std::net::Ipv4Addr;

    let cache = CacheStore::new(1000, 60, 86400, 300);
    let validator = DnssecValidator::new(false);
    let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);

    let qname = DnsName::from_str("www.example.com").unwrap();
    let entry = CacheEntry {
        answers: vec![ResourceRecord {
            name: qname.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        }],
        authority: vec![ResourceRecord {
            name: DnsName::from_str("example.com").unwrap(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(DnsName::from_str("ns.example.com").unwrap()),
        }],
        additional: vec![ResourceRecord {
            name: DnsName::from_str("ns.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
        }],
        negative: false,
        negative_rcode: Rcode::NoError,
        validation_status: None,
        dns64_synthesized: false,
        signatures_expire_at: None,
        trust_anchor_fingerprint: 0,
        ecs_scope: None,
        original_ttl: 300,
        inserted_at: std::time::Instant::now(),
        wire: std::sync::OnceLock::new(),
        wire_without_dnssec: std::sync::OnceLock::new(),
        accounted_bytes: 0,
    };

    let msg = resolver.build_cached_response(&qname, RecordType::A, RecordClass::IN, &entry);
    assert_eq!(msg.answers.len(), 1);
    assert!(
        msg.authority.is_empty(),
        "positive response must drop authority"
    );
    assert!(
        msg.additional.is_empty(),
        "positive response must drop additional"
    );
}

/// Negative cached responses need the SOA in authority so downstream
/// stubs can do negative caching per RFC 2308. Additional still gets
/// dropped.
#[test]
fn build_cached_response_keeps_authority_on_negative() {
    use crate::cache::entry::CacheEntry;
    use crate::protocol::rdata::{RData, SoaData};
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};

    let cache = CacheStore::new(1000, 60, 86400, 300);
    let validator = DnssecValidator::new(false);
    let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);

    let qname = DnsName::from_str("nope.example.com").unwrap();
    let entry = CacheEntry {
        answers: vec![],
        authority: vec![ResourceRecord {
            name: DnsName::from_str("example.com").unwrap(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::SOA(SoaData {
                mname: DnsName::from_str("ns.example.com").unwrap(),
                rname: DnsName::from_str("admin.example.com").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            }),
        }],
        additional: vec![],
        negative: true,
        negative_rcode: Rcode::NxDomain,
        validation_status: None,
        dns64_synthesized: false,
        signatures_expire_at: None,
        trust_anchor_fingerprint: 0,
        ecs_scope: None,
        original_ttl: 300,
        inserted_at: std::time::Instant::now(),
        wire: std::sync::OnceLock::new(),
        wire_without_dnssec: std::sync::OnceLock::new(),
        accounted_bytes: 0,
    };

    let msg = resolver.build_cached_response(&qname, RecordType::A, RecordClass::IN, &entry);
    assert!(msg.answers.is_empty());
    assert_eq!(
        msg.authority.len(),
        1,
        "negative response must keep SOA for RFC 2308"
    );
    assert!(matches!(msg.authority[0].rdata, RData::SOA(_)));
    assert!(msg.additional.is_empty());
}

/// A resolver without validation, an SOA record and a fake RRSIG record.
fn unvalidated_cache_fixture() -> (
    Resolver,
    impl Fn(&str, u32) -> ResourceRecord,
    impl Fn(&ResourceRecord, &str) -> ResourceRecord,
) {
    let resolver = Resolver::new(
        CacheStore::new(1000, 0, 86400, 3600),
        vec![],
        5,
        DnssecValidator::new(false),
        false,
        30,
    );
    let soa = |zone: &str, minimum: u32| ResourceRecord {
        name: DnsName::from_str(zone).unwrap(),
        rtype: RecordType::SOA,
        rclass: RecordClass::IN,
        ttl: 900,
        rdata: RData::SOA(crate::protocol::rdata::SoaData {
            mname: DnsName::from_str("ns.example.test").unwrap(),
            rname: DnsName::from_str("hostmaster.example.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum,
        }),
    };
    let sign = |covered: &ResourceRecord, zone: &str| {
        let mut data = u16::from(covered.rtype).to_be_bytes().to_vec();
        data.extend_from_slice(&[15, covered.name.labels().len() as u8]);
        data.extend_from_slice(&[0; 14]);
        DnsName::from_str(zone).unwrap().encode(&mut data);
        data.extend_from_slice(&[1, 2, 3, 4]);
        ResourceRecord {
            rtype: RecordType::RRSIG,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data,
            },
            ..covered.clone()
        }
    };
    (resolver, soa, sign)
}

/// A response to `name` as the cache receives it.
fn response_to_cache(
    name: &str,
    rcode: Rcode,
    answers: Vec<ResourceRecord>,
    authority: Vec<ResourceRecord>,
) -> (CacheKey, Message) {
    let name = DnsName::from_str(name).unwrap();
    let mut response = super::super::iterator::build_query(1, &name, RecordType::A, true);
    response.header.qr = true;
    response.header.rcode = rcode;
    response.header.an_count = answers.len() as u16;
    response.header.ns_count = authority.len() as u16;
    response.answers = answers;
    response.authority = authority;
    (
        CacheKey::new(name, RecordType::A, RecordClass::IN),
        response,
    )
}

/// RFC 2308 §§5, 6: an answer from the cache always has the SOA, so a
/// negative answer whose only SOA is of another zone is not cached.
#[tokio::test]
async fn rfc2308_soa_of_another_zone_does_not_make_a_negative_answer_cacheable() {
    let (resolver, soa, _) = unvalidated_cache_fixture();
    for (index, rcode) in [Rcode::NxDomain, Rcode::NoError].into_iter().enumerate() {
        for (zone, cached) in [
            ("other.test", false),
            ("below.absent.example.test", false),
            ("example.test", true),
        ] {
            let name = format!("absent{index}.example.test").replace("absent0", "absent");
            let zone = zone.replace("absent", name.split('.').next().unwrap());
            let (key, response) = response_to_cache(&name, rcode, vec![], vec![soa(&zone, 300)]);
            resolver.cache_upstream_response(&key, &response, ValidationStatus::Insecure, false, 0);
            assert_eq!(
                resolver.inner.cache.stats().entries,
                index + usize::from(cached),
                "{rcode:?} with the SOA of {zone}"
            );
        }
        let name = DnsName::from_str(if index == 0 {
            "absent.example.test"
        } else {
            "absent1.example.test"
        });
        let answer = resolver
            .resolve(&name.unwrap(), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(answer.header.rcode, rcode);
        assert_eq!(answer.authority[0].rtype, RecordType::SOA);
    }
}

/// RFC 2308 §§5, 6 and RFC 4035 §3.1.3: without validation the denial proof
/// is cached too, because a DO=1 client may validate it.
#[tokio::test]
async fn unvalidated_answers_keep_their_denial_proof_in_the_cache() {
    let (resolver, soa, sign) = unvalidated_cache_fixture();
    let zone = "example.test";
    let nsec = test_nsec_record("a.example.test", "z.example.test", &[1, 46, 47]);
    // Not signed, and signed by a zone that has nothing to do with the name.
    let unsigned = test_nsec_record("b.example.test", "c.example.test", &[1]);
    let foreign = test_nsec_record("a.other.test", "z.other.test", &[1, 46, 47]);
    let soa = soa(zone, 300);
    let proof = vec![
        soa.clone(),
        sign(&soa, zone),
        nsec.clone(),
        sign(&nsec, zone),
        unsigned,
        foreign.clone(),
        sign(&foreign, "other.test"),
    ];
    let address = ResourceRecord {
        name: DnsName::from_str("wildcard.example.test").unwrap(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl: 300,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    let cases = [
        ("absent.example.test", Rcode::NxDomain, vec![], 4),
        ("nodata.example.test", Rcode::NoError, vec![], 4),
        (
            "wildcard.example.test",
            Rcode::NoError,
            vec![address.clone(), sign(&address, zone)],
            2,
        ),
    ];
    for (name, rcode, answers, kept) in cases {
        let (key, response) = response_to_cache(name, rcode, answers, proof.clone());
        resolver.cache_upstream_response(&key, &response, ValidationStatus::Insecure, false, 0);
        let hit = resolver
            .resolve_with_dnssec_ok(&key.name, RecordType::A, RecordClass::IN, false, true)
            .await;
        assert_eq!(hit.header.rcode, rcode, "{name}");
        assert!(!hit.header.ad);
        assert_eq!(hit.authority.len(), kept, "{name}: {:?}", hit.authority);
        assert!(hit.authority.iter().any(|rr| rr.rdata == nsec.rdata));
        // The NSEC is the shortest-lived record of a negative answer.
        assert!(
            hit.authority
                .iter()
                .all(|rr| rr.name.is_subdomain_of(&soa.name))
        );
        if kept == 4 {
            assert!(hit.authority.iter().all(|rr| rr.ttl <= nsec.ttl), "{name}");
        }
    }
}

/// RFC 2181 §§5, 5.2: an RRset that arrives with different TTLs and repeated
/// records leaves with one TTL, the lowest, and each record once, on the first
/// answer and from the cache.
#[tokio::test]
async fn rfc2181_received_rrsets_are_sent_with_one_ttl_and_no_repeated_record() {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = upstream.local_addr().unwrap();
    let record = |ttl: u32, last: u8| ResourceRecord {
        name: DnsName::from_str("mixed.test").unwrap(),
        rtype: RecordType::A,
        rclass: RecordClass::IN,
        ttl,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, last)),
    };
    let answers = vec![
        record(900, 1),
        record(120, 2),
        record(600, 1),
        record(3600, 3),
    ];
    let responder = tokio::spawn(async move {
        let mut buffer = [0; 1500];
        let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
        let mut response = Message::decode(&buffer[..length]).unwrap();
        response.header.qr = true;
        response.header.ra = true;
        response.answers = answers;
        response.header.an_count = 4;
        upstream
            .send_to(&response.try_encode().unwrap(), peer)
            .await
            .unwrap();
    });
    let resolver = Resolver::new(
        CacheStore::new(100, 0, 3600, 300),
        vec![server],
        8,
        DnssecValidator::new(false),
        false,
        30,
    );
    // The upstream answers once: the second answer is from the cache.
    for _ in 0..2 {
        let answer = resolver
            .resolve(
                &DnsName::from_str("mixed.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        let mut data: Vec<_> = answer.answers.iter().map(|rr| rr.rdata.clone()).collect();
        data.sort_by_key(|rdata| format!("{rdata:?}"));
        assert_eq!(data, [1, 2, 3].map(|last| record(0, last).rdata));
        let ttl = answer.answers[0].ttl;
        assert!((118..=120).contains(&ttl), "{ttl}");
        assert!(answer.answers.iter().all(|rr| rr.ttl == ttl));
        assert_eq!(answer.header.an_count, 3);
    }
    responder.await.unwrap();
}

/// Forged-response fixtures for the DNSSEC fail-open findings
/// DNSSEC-A-1 to A-8 and A-10. Each forged shape is answered by a fake
/// forwarder under a signed root -> example. hierarchy: a client without
/// CD must get SERVFAIL, and a client with CD must still get the data
/// (RFC 4035 sections 3.2.2 and 5.5).
mod fail_closed {
    use super::*;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SoaData;
    use crate::protocol::record::Question;
    use ring::signature::Ed25519KeyPair;
    use tokio::net::UdpSocket;

    #[derive(Clone, Default)]
    struct Fixture {
        rcode: Option<Rcode>,
        answers: Vec<ResourceRecord>,
        authority: Vec<ResourceRecord>,
    }

    type Fixtures = Arc<std::sync::Mutex<HashMap<(DnsName, RecordType), Fixture>>>;

    struct Zone {
        name: DnsName,
        key: DnskeyData,
        pair: Ed25519KeyPair,
    }

    fn name(text: &str) -> DnsName {
        DnsName::from_str(text).unwrap()
    }

    fn a(owner: &str, address: &str, ttl: u32) -> ResourceRecord {
        ResourceRecord {
            name: name(owner),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::A(address.parse().unwrap()),
        }
    }

    fn cname(owner: &str, target: &str) -> ResourceRecord {
        ResourceRecord {
            name: name(owner),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(name(target)),
        }
    }

    fn soa(zone: &str) -> ResourceRecord {
        ResourceRecord {
            name: name(zone),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::SOA(SoaData {
                mname: name(format!("ns.{zone}").trim_end_matches('.')),
                rname: name(format!("hostmaster.{zone}").trim_end_matches('.')),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 60,
            }),
        }
    }

    fn zone(text: &str, seed: u8) -> Zone {
        let (key, pair) = test_dnskey_pair(seed, 257);
        Zone {
            name: name(text),
            key,
            pair,
        }
    }

    fn with_algorithm(signature: &ResourceRecord, algorithm: u8) -> ResourceRecord {
        let mut changed = signature.clone();
        let RData::Raw { data, .. } = &mut changed.rdata else {
            unreachable!("test signatures are raw RDATA");
        };
        data[2] = algorithm;
        changed
    }

    fn fixture_reply(fixtures: &Fixtures, query: &Message) -> Message {
        let question = query.questions.first().unwrap().clone();
        let fixture = fixtures
            .lock()
            .unwrap()
            .get(&(question.name.clone(), question.qtype))
            .cloned()
            .unwrap_or_default();
        Message {
            header: Header {
                id: query.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: query.header.rd,
                ra: true,
                ad: false,
                cd: query.header.cd,
                rcode: fixture.rcode.unwrap_or(Rcode::NoError),
                qd_count: 1,
                an_count: fixture.answers.len() as u16,
                ns_count: fixture.authority.len() as u16,
                ar_count: 0,
            },
            questions: vec![Question {
                name: question.name,
                qtype: question.qtype,
                qclass: question.qclass,
            }],
            answers: fixture.answers,
            authority: fixture.authority,
            additional: vec![],
            edns: None,
        }
    }

    /// Root (Ed25519 anchor) signs `example.` (secure) and proves
    /// `unsigned.` is an insecure delegation.
    struct Hierarchy {
        now: u32,
        root: Zone,
        example: Zone,
        fixtures: Fixtures,
    }

    impl Hierarchy {
        fn new() -> Self {
            let now = unix_time().unwrap();
            let root = zone(".", 101);
            let example = zone("example", 102);
            let hierarchy = Self {
                now,
                root,
                example,
                fixtures: Arc::new(std::sync::Mutex::new(HashMap::new())),
            };
            let root_keys = vec![test_dnskey_record(
                &hierarchy.root.name,
                &hierarchy.root.key,
            )];
            hierarchy.answer(
                ".",
                RecordType::DNSKEY,
                hierarchy.signed(&root_keys, &hierarchy.root),
            );
            let ds = vec![test_ds_record(
                &hierarchy.example.name,
                &hierarchy.example.key,
            )];
            hierarchy.answer(
                "example",
                RecordType::DS,
                hierarchy.signed(&ds, &hierarchy.root),
            );
            let example_keys = vec![test_dnskey_record(
                &hierarchy.example.name,
                &hierarchy.example.key,
            )];
            hierarchy.answer(
                "example",
                RecordType::DNSKEY,
                hierarchy.signed(&example_keys, &hierarchy.example),
            );
            // RFC 4035 section 5.2: the root's signed NSEC proves that
            // unsigned. is a delegation without DS.
            let unsigned_nsec = vec![test_nsec_record("unsigned", ".", &[2, 46, 47])];
            hierarchy.nodata(
                "unsigned",
                RecordType::DS,
                hierarchy.signed(&unsigned_nsec, &hierarchy.root),
            );
            // www.example exists and is not a delegation.
            let www_nsec = vec![test_nsec_record("www.example", "example", &[1, 46, 47])];
            hierarchy.nodata(
                "www.example",
                RecordType::DS,
                hierarchy.signed(&www_nsec, &hierarchy.example),
            );
            let www = vec![a("www.example", "192.0.2.80", 60)];
            hierarchy.answer(
                "www.example",
                RecordType::A,
                hierarchy.signed(&www, &hierarchy.example),
            );
            hierarchy.answer(
                "x.unsigned",
                RecordType::A,
                vec![a("x.unsigned", "192.0.2.99", 60)],
            );
            hierarchy
        }

        fn signed(&self, rrset: &[ResourceRecord], zone: &Zone) -> Vec<ResourceRecord> {
            let mut records = rrset.to_vec();
            records.push(test_sign_rrset(
                rrset, &zone.name, &zone.key, &zone.pair, self.now,
            ));
            records
        }

        fn set(&self, owner: &str, qtype: RecordType, fixture: Fixture) {
            self.fixtures
                .lock()
                .unwrap()
                .insert((name(owner), qtype), fixture);
        }

        fn answer(&self, owner: &str, qtype: RecordType, answers: Vec<ResourceRecord>) {
            self.set(
                owner,
                qtype,
                Fixture {
                    answers,
                    ..Fixture::default()
                },
            );
        }

        fn nodata(&self, owner: &str, qtype: RecordType, authority: Vec<ResourceRecord>) {
            self.set(
                owner,
                qtype,
                Fixture {
                    authority,
                    ..Fixture::default()
                },
            );
        }

        fn nxdomain(&self, owner: &str, qtype: RecordType, authority: Vec<ResourceRecord>) {
            self.set(
                owner,
                qtype,
                Fixture {
                    rcode: Some(Rcode::NxDomain),
                    authority,
                    ..Fixture::default()
                },
            );
        }

        /// Replace the RRSIG served with an RRset by a copy that claims
        /// another algorithm (an on-path forgery: the RRSIG is unsigned).
        fn forge_signature_algorithm(&self, owner: &str, qtype: RecordType, algorithm: u8) {
            let mut fixtures = self.fixtures.lock().unwrap();
            let fixture = fixtures.get_mut(&(name(owner), qtype)).unwrap();
            for record in fixture.answers.iter_mut() {
                if record.rtype == RecordType::RRSIG {
                    *record = with_algorithm(record, algorithm);
                }
            }
        }

        async fn serve(&self) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap();
            let fixtures = self.fixtures.clone();
            let task = tokio::spawn(async move {
                let mut packet = [0u8; 4096];
                loop {
                    let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                    let query = Message::decode(&packet[..length]).unwrap();
                    let response = fixture_reply(&fixtures, &query);
                    udp.send_to(&response.encode(), peer).await.unwrap();
                }
            });
            (address, task)
        }

        fn resolver(&self, forwarder: SocketAddr, cache: CacheStore) -> Resolver {
            let mut resolver = Resolver::new(
                cache,
                vec![forwarder],
                16,
                DnssecValidator::new(true),
                false,
                30,
            );
            Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
                vec![test_root_anchor(&self.root.key)];
            resolver
        }

        /// Resolve with a fresh resolver, so a CD answer never comes
        /// from a cache filled by a validated query.
        async fn resolve(&self, qname: &str, qtype: RecordType, cd: bool) -> Message {
            let (forwarder, task) = self.serve().await;
            let resolver = self.resolver(forwarder, CacheStore::new(100, 0, 3600, 300));
            let response = resolver
                .resolve(&name(qname), qtype, RecordClass::IN, cd)
                .await;
            task.abort();
            response
        }

        /// RFC 4035 section 5.5: SERVFAIL without CD; the data with CD.
        async fn assert_fails_closed(&self, qname: &str, qtype: RecordType, label: &str) {
            let validated = self.resolve(qname, qtype, false).await;
            assert_eq!(validated.header.rcode, Rcode::ServFail, "{label}: CD=0");
            assert!(!validated.header.ad, "{label}: CD=0");
            assert!(validated.answers.is_empty(), "{label}: CD=0");
            let unchecked = self.resolve(qname, qtype, true).await;
            assert_ne!(unchecked.header.rcode, Rcode::ServFail, "{label}: CD=1");
            assert!(!unchecked.header.ad, "{label}: CD=1");
        }
    }

    type QuestionLog = Arc<std::sync::Mutex<Vec<(DnsName, RecordType, &'static str)>>>;

    fn dname(owner: &str, target: &str, ttl: u32) -> ResourceRecord {
        let mut data = Vec::new();
        name(target).encode(&mut data);
        ResourceRecord {
            name: name(owner),
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::Raw {
                type_code: 39,
                data,
            },
        }
    }

    /// `old.example. DNAME new.example.` and addresses at its targets; the
    /// server sends no CNAME, or one with `cname_ttl`.
    fn dname_hierarchy(cname_ttl: Option<u32>) -> Hierarchy {
        let hierarchy = Hierarchy::new();
        let sign = |rrset: &[ResourceRecord]| hierarchy.signed(rrset, &hierarchy.example);
        for host in ["a", "b", "c"] {
            let mut answers = sign(&[dname("old.example", "new.example", 60)]);
            if let Some(ttl) = cname_ttl {
                answers.push(ResourceRecord {
                    ttl,
                    ..cname(
                        &format!("{host}.old.example"),
                        &format!("{host}.new.example"),
                    )
                });
            }
            hierarchy.answer(&format!("{host}.old.example"), RecordType::A, answers);
            let target = format!("{host}.new.example");
            hierarchy.answer(&target, RecordType::A, sign(&[a(&target, "192.0.2.7", 60)]));
        }
        hierarchy
    }

    fn questions_for(log: &QuestionLog, qname: &str) -> usize {
        let log = log.lock().unwrap();
        log.iter()
            .filter(|(asked, ..)| *asked == name(qname))
            .count()
    }

    fn assert_redirected(response: &Message, host: &str) {
        assert_eq!(response.header.rcode, Rcode::NoError, "{host}");
        let alias = name(&format!("{host}.old.example"));
        let target = name(&format!("{host}.new.example"));
        let ttl_of = |owner: &DnsName, rtype| {
            let mut records = response.answers.iter();
            records
                .find(|record| record.name == *owner && record.rtype == rtype)
                .unwrap_or_else(|| panic!("{owner} {rtype}: {response:?}"))
                .ttl
        };
        let synthesized = response
            .answers
            .iter()
            .find(|record| record.name == alias)
            .unwrap();
        assert_eq!(synthesized.rdata, RData::CNAME(target.clone()));
        assert_eq!(
            synthesized.ttl,
            ttl_of(&name("old.example"), RecordType::DNAME),
            "RFC 6672 section 3.1"
        );
        ttl_of(&target, RecordType::A);
    }

    /// RFC 6672 §3.4: the resolver makes the CNAME that a server leaves out,
    /// and §3.1: a CNAME with TTL 0 gets the TTL of the DNAME, so the answer
    /// is cached.
    #[tokio::test]
    async fn rfc6672_missing_or_zero_ttl_cname_is_synthesized_and_cached() {
        for (cname_ttl, validate) in [
            (None, true),
            (Some(0), true),
            (None, false),
            (Some(0), false),
        ] {
            let hierarchy = dname_hierarchy(cname_ttl);
            let (server, log) = serve_transports(&hierarchy.fixtures, None, false).await;
            let resolver = if validate {
                hierarchy.resolver(server, CacheStore::new(100, 0, 3600, 300))
            } else {
                Resolver::new(
                    CacheStore::new(100, 0, 3600, 300),
                    vec![server],
                    16,
                    DnssecValidator::new(false),
                    false,
                    30,
                )
            };
            for _ in 0..2 {
                let response = resolver
                    .resolve(
                        &name("a.old.example"),
                        RecordType::A,
                        RecordClass::IN,
                        false,
                    )
                    .await;
                assert_redirected(&response, "a");
                assert_eq!(response.header.ad, validate, "{cname_ttl:?}");
            }
            assert_eq!(questions_for(&log, "a.old.example"), 1);
            assert_eq!(questions_for(&log, "a.new.example"), 1);

            // Only a validated DNAME redirects the other names below it.
            let response = resolver
                .resolve(
                    &name("b.old.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_redirected(&response, "b");
            assert_eq!(response.header.ad, validate);
            assert_eq!(questions_for(&log, "b.old.example"), usize::from(!validate));
        }
    }

    /// RFC 6672 §3.4.1 step 1, for the queries that a cached DNAME must not
    /// answer: with CD, and after a change of the zone that makes the redirect
    /// fail. §3.4: "drop the longer domain name" is not done, so older data
    /// below the DNAME lives until its TTL ends.
    #[tokio::test]
    async fn rfc6672_cached_dname_is_not_the_last_word() {
        let hierarchy = dname_hierarchy(Some(60));
        let sign = |rrset: &[ResourceRecord]| hierarchy.signed(rrset, &hierarchy.example);
        hierarchy.answer(
            "older.old.example",
            RecordType::A,
            sign(&[a("older.old.example", "192.0.2.8", 60)]),
        );
        let (server, log) = serve_transports(&hierarchy.fixtures, None, false).await;
        let resolver = hierarchy.resolver(server, CacheStore::new(100, 0, 3600, 300));
        let resolve = async |qname: &str, cd| {
            resolver
                .resolve(&name(qname), RecordType::A, RecordClass::IN, cd)
                .await
        };
        assert!(resolve("older.old.example", false).await.header.ad);
        assert_redirected(&resolve("a.old.example", false).await, "a");
        let older = resolve("older.old.example", false).await;
        assert_eq!(older.answers[0].name, name("older.old.example"));

        assert_redirected(&resolve("b.old.example", true).await, "b");
        assert_eq!(
            questions_for(&log, "b.old.example"),
            1,
            "CD asks the server"
        );

        // The DNAME went away: its target has no usable answer, the name has.
        hierarchy.answer(
            "c.old.example",
            RecordType::A,
            sign(&[a("c.old.example", "192.0.2.9", 60)]),
        );
        hierarchy.fixtures.lock().unwrap().insert(
            (name("c.new.example"), RecordType::A),
            Fixture {
                rcode: Some(Rcode::Refused),
                ..Fixture::default()
            },
        );
        let changed = resolve("c.old.example", false).await;
        assert_eq!(changed.header.rcode, Rcode::NoError);
        assert!(changed.header.ad);
        assert_eq!(
            changed.answers[0].rdata,
            RData::A("192.0.2.9".parse().unwrap())
        );
    }

    /// RFC 6672 §3.4: a DNAME that is not Secure is not used for other names,
    /// and one that is Secure is, also if its target is in an unsigned zone.
    #[tokio::test]
    async fn rfc6672_only_a_secure_dname_is_reused() {
        let hierarchy = Hierarchy::new();
        let secure = hierarchy.signed(&[dname("out.example", "unsigned", 60)], &hierarchy.example);
        let insecure = vec![dname("alias.unsigned", "unsigned", 60)];
        for (records, owner) in [(secure, "out.example"), (insecure, "alias.unsigned")] {
            for host in ["x", "y"] {
                let answers = records.clone();
                hierarchy.answer(&format!("{host}.{owner}"), RecordType::A, answers);
            }
        }
        let y = vec![a("y.unsigned", "192.0.2.98", 60)];
        hierarchy.answer("y.unsigned", RecordType::A, y);
        let (server, log) = serve_transports(&hierarchy.fixtures, None, false).await;
        let resolver = hierarchy.resolver(server, CacheStore::new(100, 0, 3600, 300));
        for (owner, asked_again) in [("out.example", 0), ("alias.unsigned", 1)] {
            for host in ["x", "y"] {
                let qname = name(&format!("{host}.{owner}"));
                let response = resolver
                    .resolve(&qname, RecordType::A, RecordClass::IN, false)
                    .await;
                assert_eq!(response.header.rcode, Rcode::NoError, "{qname}");
                assert!(!response.header.ad, "RFC 6672 section 5.3.3: {qname}");
                assert!(
                    response
                        .answers
                        .iter()
                        .any(|record| record.rtype == RecordType::A)
                );
            }
            assert_eq!(questions_for(&log, &format!("y.{owner}")), asked_again);
        }
    }

    /// RFC 6672 §2.2: a name that is too long after the substitution is
    /// YXDOMAIN, from the server or made here, and only with a DNAME that
    /// validates.
    #[tokio::test]
    async fn rfc6672_overflow_is_yxdomain_only_with_a_valid_dname() {
        let long = format!("{}.{}.{}", "t".repeat(63), "u".repeat(63), "v".repeat(63));
        let host = format!("{}.old.example", "h".repeat(63));
        let other = format!("{}.old.example", "i".repeat(63));
        let record = dname("old.example", &long, 60);
        let rcodes = [None, Some(Rcode::YxDomain)];
        for (rcode, signed) in rcodes.into_iter().flat_map(|r| [(r, true), (r, false)]) {
            let hierarchy = Hierarchy::new();
            let answers = if signed {
                hierarchy.signed(std::slice::from_ref(&record), &hierarchy.example)
            } else {
                vec![record.clone()]
            };
            hierarchy.set(
                &host,
                RecordType::A,
                Fixture {
                    rcode,
                    answers,
                    ..Fixture::default()
                },
            );
            let (server, log) = serve_transports(&hierarchy.fixtures, None, false).await;
            let resolver = hierarchy.resolver(server, CacheStore::new(100, 0, 3600, 300));
            let resolve = async |qname: &str| {
                resolver
                    .resolve(&name(qname), RecordType::A, RecordClass::IN, false)
                    .await
            };
            let response = resolve(&host).await;
            assert!(!response.header.ad);
            if !signed {
                assert_eq!(response.header.rcode, Rcode::ServFail, "{rcode:?}");
                assert!(response.answers.is_empty());
                continue;
            }
            assert_eq!(response.header.rcode, Rcode::YxDomain, "{rcode:?}");
            assert_eq!(response.answers[0], record);
            assert_eq!(resolve(&other).await.header.rcode, Rcode::YxDomain);
            assert_eq!(questions_for(&log, &other), 0, "from the cached DNAME");
        }
        // A signed DNAME that does not overflow does not excuse YXDOMAIN.
        let hierarchy = Hierarchy::new();
        let fits = [dname("old.example", "new.example", 60)];
        hierarchy.set(
            "a.old.example",
            RecordType::A,
            Fixture {
                rcode: Some(Rcode::YxDomain),
                answers: hierarchy.signed(&fits, &hierarchy.example),
                ..Fixture::default()
            },
        );
        hierarchy
            .assert_fails_closed("a.old.example", RecordType::A, "false overflow")
            .await;
    }

    /// Serve one set of fixtures over UDP and another over TCP.
    async fn serve_transports(
        udp_fixtures: &Fixtures,
        tcp_fixtures: Option<&Fixtures>,
        authoritative: bool,
    ) -> (SocketAddr, QuestionLog) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (tcp, udp) = loop {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                break (tcp, udp);
            }
        };
        let address = udp.local_addr().unwrap();
        let log: QuestionLog = Arc::default();
        let reply = |fixtures: Fixtures, transport: &'static str| {
            let log = log.clone();
            move |packet: &[u8]| {
                let query = Message::decode(packet).unwrap();
                let question = &query.questions[0];
                log.lock()
                    .unwrap()
                    .push((question.name.clone(), question.qtype, transport));
                let mut response = fixture_reply(&fixtures, &query);
                // A referral has NS records and is not authoritative.
                response.header.aa = authoritative
                    && !response
                        .authority
                        .iter()
                        .any(|record| record.rtype == RecordType::NS);
                if !response.header.aa && authoritative {
                    response.additional = vec![
                        a("ns1.example", "192.0.2.1", 60),
                        a("ns2.example", "192.0.2.2", 60),
                    ];
                    response.header.ar_count = 2;
                }
                response.encode()
            }
        };
        let udp_reply = reply(udp_fixtures.clone(), "udp");
        tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                udp.send_to(&udp_reply(&packet[..length]), peer)
                    .await
                    .unwrap();
            }
        });
        if let Some(fixtures) = tcp_fixtures {
            let tcp_reply = reply(fixtures.clone(), "tcp");
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = tcp.accept().await.unwrap();
                    let tcp_reply = tcp_reply.clone();
                    tokio::spawn(async move {
                        while let Ok(length) = stream.read_u16().await {
                            let mut packet = vec![0u8; usize::from(length)];
                            stream.read_exact(&mut packet).await.unwrap();
                            let response = tcp_reply(&packet);
                            stream.write_u16(response.len() as u16).await.unwrap();
                            stream.write_all(&response).await.unwrap();
                        }
                    });
                }
            });
        }
        (address, log)
    }

    impl Hierarchy {
        /// The same fixtures, without some authority or RRSIG records of one
        /// answer.
        fn without(
            &self,
            owner: &str,
            qtype: RecordType,
            drop: impl Fn(&ResourceRecord) -> bool,
        ) -> Fixtures {
            let mut fixtures = self.fixtures.lock().unwrap().clone();
            let fixture = fixtures.get_mut(&(name(owner), qtype)).unwrap();
            let before = fixture.authority.len() + fixture.answers.len();
            fixture.authority.retain(|record| !drop(record));
            fixture.answers.retain(|record| !drop(record));
            assert_ne!(before, fixture.authority.len() + fixture.answers.len());
            Arc::new(std::sync::Mutex::new(fixtures))
        }

        /// Add denials and a wildcard answer that need NSEC records.
        fn with_denials(self) -> Self {
            let sign = |rrset: &[ResourceRecord]| self.signed(rrset, &self.example);
            // example. -> www.example. covers gone.example and *.example.
            let mut denial = sign(&[soa("example")]);
            denial.extend(sign(&[test_nsec_record(
                "example",
                "www.example",
                &[2, 6, 46, 47, 48],
            )]));
            self.nxdomain("gone.example", RecordType::A, denial);
            let mut nodata = sign(&[soa("example")]);
            nodata.extend(sign(&[test_nsec_record(
                "www.example",
                "example",
                &[1, 46, 47],
            )]));
            self.nodata("www.example", RecordType::MX, nodata.clone());
            // zz.example is an expansion of *.example of another zone view:
            // www.example. -> example. covers the name.
            let mut expanded = vec![a("zz.example", "192.0.2.70", 60)];
            let wildcard = vec![a("*.example", "192.0.2.70", 60)];
            expanded.push({
                let mut signature = test_sign_rrset_with_labels(
                    &wildcard,
                    &self.example.name,
                    &self.example.key,
                    &self.example.pair,
                    self.now,
                    1,
                );
                signature.name = name("zz.example");
                signature
            });
            self.set(
                "zz.example",
                RecordType::A,
                Fixture {
                    answers: expanded,
                    authority: nodata[2..].to_vec(),
                    ..Fixture::default()
                },
            );
            self
        }
    }

    fn is_nsec(record: &ResourceRecord) -> bool {
        record.rtype == RecordType::NSEC
    }

    /// RFC 4035 §5.4: a response without the complete denial proof is asked
    /// for again: over TCP, and from another server where there is one.
    #[tokio::test]
    async fn rfc4035_incomplete_denial_proof_is_asked_for_again() {
        let hierarchy = Hierarchy::new().with_denials();
        for (qname, qtype, broken_owner, broken_type, rcode, ad) in [
            // NXDOMAIN, NODATA and a wildcard answer.
            (
                "gone.example",
                RecordType::A,
                "gone.example",
                RecordType::A,
                Rcode::NxDomain,
                true,
            ),
            (
                "www.example",
                RecordType::MX,
                "www.example",
                RecordType::MX,
                Rcode::NoError,
                true,
            ),
            (
                "zz.example",
                RecordType::A,
                "zz.example",
                RecordType::A,
                Rcode::NoError,
                true,
            ),
            // The proof that a delegation has no DS, in the chain of trust.
            (
                "x.unsigned",
                RecordType::A,
                "unsigned",
                RecordType::DS,
                Rcode::NoError,
                false,
            ),
        ] {
            let broken = hierarchy.without(broken_owner, broken_type, is_nsec);
            let question = (name(broken_owner), broken_type);
            let asked = |log: &QuestionLog| -> Vec<&'static str> {
                log.lock()
                    .unwrap()
                    .iter()
                    .filter(|(owner, rtype, _)| (owner, *rtype) == (&question.0, question.1))
                    .map(|(_, _, transport)| *transport)
                    .collect()
            };
            let ask = async |forwarders: Vec<SocketAddr>| {
                let mut resolver =
                    hierarchy.resolver(forwarders[0], CacheStore::new(100, 0, 3600, 300));
                Arc::get_mut(&mut resolver.inner).unwrap().forwarders = forwarders;
                resolver
                    .resolve(&name(qname), qtype, RecordClass::IN, false)
                    .await
            };

            // One server that loses records over UDP only.
            let (server, log) = serve_transports(&broken, Some(&hierarchy.fixtures), false).await;
            let response = ask(vec![server]).await;
            assert_eq!(response.header.rcode, rcode, "{qname} over TCP");
            assert_eq!(response.header.ad, ad, "{qname} over TCP");
            assert_eq!(asked(&log), ["udp", "tcp"], "{qname}");

            // One server that always loses them, and one that does not.
            let (bad, bad_log) = serve_transports(&broken, Some(&broken), false).await;
            let (good, good_log) = serve_transports(&hierarchy.fixtures, None, false).await;
            let response = ask(vec![bad, good]).await;
            assert_eq!(response.header.rcode, rcode, "{qname} from a second server");
            assert_eq!(response.header.ad, ad, "{qname} from a second server");
            assert_eq!(asked(&bad_log), ["udp"], "{qname}");
            assert_eq!(asked(&good_log), ["udp"], "{qname}: no TCP, so UDP");

            // The work is bounded: the question is sent twice at most.
            let (server, log) = serve_transports(&broken, Some(&broken), false).await;
            let response = ask(vec![server]).await;
            assert_eq!(response.header.rcode, Rcode::ServFail, "{qname}");
            assert!(response.answers.is_empty(), "{qname}");
            assert_eq!(asked(&log), ["udp", "tcp"], "{qname}");
        }
    }

    /// An answer that validates, and one for a client that set CD, are asked
    /// for once.
    #[tokio::test]
    async fn rfc4035_only_a_response_that_does_not_validate_is_asked_for_again() {
        let hierarchy = Hierarchy::new().with_denials();
        let broken = hierarchy.without("gone.example", RecordType::A, is_nsec);
        for (fixtures, checking_disabled) in [(&hierarchy.fixtures, false), (&broken, true)] {
            let (server, log) = serve_transports(fixtures, Some(fixtures), false).await;
            let response = hierarchy
                .resolver(server, CacheStore::new(100, 0, 3600, 300))
                .resolve(
                    &name("gone.example"),
                    RecordType::A,
                    RecordClass::IN,
                    checking_disabled,
                )
                .await;
            assert_eq!(response.header.rcode, Rcode::NxDomain);
            let asked = log.lock().unwrap().clone();
            let count = asked
                .iter()
                .filter(|(owner, _, _)| *owner == name("gone.example"))
                .count();
            assert_eq!(count, 1, "{asked:?}");
            assert!(asked.iter().all(|(_, _, transport)| *transport == "udp"));
        }
    }

    /// The same rule when the resolver asks the authoritative servers itself.
    #[tokio::test]
    async fn rfc4035_iterative_resolver_asks_another_server_of_the_zone() {
        let hierarchy = Hierarchy::new().with_denials();
        let broken = hierarchy.without("gone.example", RecordType::A, is_nsec);
        let ns = |target: &str| ResourceRecord {
            name: name("example"),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::NS(name(target)),
        };
        let root_fixtures = hierarchy.fixtures.lock().unwrap().clone();
        let root_fixtures: Fixtures = Arc::new(std::sync::Mutex::new(
            root_fixtures
                .into_iter()
                .map(|((owner, qtype), mut fixture)| {
                    let at_root =
                        owner.is_root() || (owner == name("example") && qtype == RecordType::DS);
                    if !at_root {
                        fixture = Fixture {
                            authority: vec![ns("ns1.example"), ns("ns2.example")],
                            ..Fixture::default()
                        };
                    }
                    ((owner, qtype), fixture)
                })
                .collect(),
        ));
        let (root, _) = serve_transports(&root_fixtures, None, true).await;
        let (bad, _) = serve_transports(&broken, Some(&broken), true).await;
        let (good, _) = serve_transports(&hierarchy.fixtures, None, true).await;
        let address = |text: &str| -> SocketAddr { text.parse().unwrap() };
        let root_hint = address("198.41.0.4:53");
        for (second, rcode) in [(good, Rcode::NxDomain), (bad, Rcode::ServFail)] {
            let routes = HashMap::from([
                (root_hint, root),
                (address("192.0.2.1:53"), bad),
                (address("192.0.2.2:53"), second),
            ]);
            // The first server is chosen at random.
            for _ in 0..8 {
                let mut resolver =
                    hierarchy.resolver(root_hint, CacheStore::new(100, 0, 3600, 300));
                let inner = Arc::get_mut(&mut resolver.inner).unwrap();
                inner.forwarders.clear();
                inner.root_hints = vec![root_hint];
                let response = super::super::super::iterator::with_test_network(
                    routes.clone(),
                    resolver.resolve(&name("gone.example"), RecordType::A, RecordClass::IN, false),
                )
                .await;
                assert_eq!(response.header.rcode, rcode);
                assert_eq!(response.header.ad, rcode == Rcode::NxDomain);
            }
        }
    }

    fn ds_text(zone: &Zone, digest_type: u8) -> String {
        let mut input = Vec::new();
        zone.name.encode_canonical(&mut input);
        input.extend_from_slice(&zone.key.to_rdata());
        let algorithm = if digest_type == 4 {
            &ring::digest::SHA384
        } else {
            &ring::digest::SHA256
        };
        let digest: String = ring::digest::digest(algorithm, &input)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!(
            "{} IN DS {} {} {digest_type} {digest}",
            zone.name.to_dotted(),
            zone.key.key_tag(),
            u8::from(zone.key.algorithm)
        )
    }

    fn dnskey_text(zone: &Zone) -> String {
        use base64::Engine;
        format!(
            "{} DNSKEY {} 3 {} {}",
            zone.name.to_dotted(),
            zone.key.flags,
            u8::from(zone.key.algorithm),
            base64::engine::general_purpose::STANDARD.encode(&zone.key.public_key)
        )
    }

    impl Hierarchy {
        /// A resolver that has these entries in its configuration, and the
        /// packaged root anchors.
        fn configured(&self, forwarder: SocketAddr, entries: &[String]) -> Resolver {
            Resolver::new(
                CacheStore::new(100, 0, 3600, 300),
                vec![forwarder],
                16,
                DnssecValidator::new(true),
                false,
                30,
            )
            .with_trust_anchors(ConfiguredTrustAnchors::parse(entries).unwrap())
        }

        /// Add corp., a signed private zone that the root denies.
        fn with_private_zone(self) -> (Self, Zone) {
            let corp = zone("corp", 103);
            self.answer(
                "corp",
                RecordType::DNSKEY,
                self.signed(&[test_dnskey_record(&corp.name, &corp.key)], &corp),
            );
            let www = [a("www.corp", "192.0.2.10", 60)];
            self.answer("www.corp", RecordType::A, self.signed(&www, &corp));
            self.answer(
                "unsigned.corp",
                RecordType::A,
                vec![a("unsigned.corp", "192.0.2.11", 60)],
            );
            let mut absent = self.signed(&[soa("corp")], &corp);
            absent.extend(self.signed(
                &[test_nsec_record("corp", "www.corp", &[2, 6, 46, 47, 48])],
                &corp,
            ));
            self.nxdomain("gone.corp", RecordType::A, absent);
            // What the root says: . -> example. covers corp. and all below.
            let mut denied = self.signed(&[soa(".")], &self.root);
            denied.extend(self.signed(
                &[test_nsec_record(".", "example", &[2, 6, 46, 47, 48])],
                &self.root,
            ));
            self.nxdomain("corp", RecordType::DS, denied.clone());
            self.nxdomain("denied.corp", RecordType::A, denied);
            // A record below corp. with a genuine signature of the root.
            let parent = [a("parent.corp", "192.0.2.12", 60)];
            self.answer(
                "parent.corp",
                RecordType::A,
                self.signed(&parent, &self.root),
            );
            (self, corp)
        }
    }

    async fn outcome(resolver: &Resolver, qname: &str, qtype: RecordType) -> (Rcode, bool) {
        let response = resolver
            .resolve(&name(qname), qtype, RecordClass::IN, false)
            .await;
        (response.header.rcode, response.header.ad)
    }

    /// RFC 4035 §4.4: one or more keys or DS records can be configured. For
    /// the root they replace the packaged ones.
    #[tokio::test]
    async fn rfc4035_configured_root_trust_anchors_replace_the_packaged_ones() {
        let hierarchy = Hierarchy::new();
        let (forwarder, task) = hierarchy.serve().await;
        let other = ds_text(&zone(".", 120), 2);
        let root = &hierarchy.root;
        for (entries, expected) in [
            (vec![ds_text(root, 2)], (Rcode::NoError, true)),
            (vec![ds_text(root, 4)], (Rcode::NoError, true)),
            (vec![dnskey_text(root)], (Rcode::NoError, true)),
            (
                vec![other.clone(), ds_text(root, 2)],
                (Rcode::NoError, true),
            ),
            (vec![other], (Rcode::ServFail, false)),
            (vec![], (Rcode::ServFail, false)),
            // An anchor of a zone alone leaves the packaged root anchors.
            (vec![ds_text(&hierarchy.example, 2)], (Rcode::NoError, true)),
        ] {
            let resolver = hierarchy.configured(forwarder, &entries);
            assert_eq!(
                outcome(&resolver, "www.example", RecordType::A).await,
                expected,
                "{entries:?}"
            );
        }
        task.abort();
    }

    /// A zone with its own trust anchor is trusted without the root, and
    /// nothing above it can vouch for its names or deny them.
    #[tokio::test]
    async fn rfc4035_private_zone_with_a_trust_anchor_validates_on_its_own() {
        let (hierarchy, corp) = Hierarchy::new().with_private_zone();
        let (forwarder, task) = hierarchy.serve().await;
        let root = ds_text(&hierarchy.root, 2);
        let resolver = hierarchy.configured(forwarder, &[root.clone(), ds_text(&corp, 2)]);
        for (qname, qtype, expected) in [
            ("www.corp", RecordType::A, (Rcode::NoError, true)),
            ("gone.corp", RecordType::A, (Rcode::NxDomain, true)),
            ("unsigned.corp", RecordType::A, (Rcode::ServFail, false)),
            ("denied.corp", RecordType::A, (Rcode::ServFail, false)),
            ("parent.corp", RecordType::A, (Rcode::ServFail, false)),
            // The parent side of the cut stays with the parent.
            ("corp", RecordType::DS, (Rcode::NxDomain, true)),
            // Other names still validate from the root.
            ("www.example", RecordType::A, (Rcode::NoError, true)),
            ("x.unsigned", RecordType::A, (Rcode::NoError, false)),
        ] {
            assert_eq!(outcome(&resolver, qname, qtype).await, expected, "{qname}");
        }
        // Without the anchor the root decides.
        let resolver = hierarchy.configured(forwarder, std::slice::from_ref(&root));
        for (qname, expected) in [
            ("www.corp", (Rcode::ServFail, false)),
            ("denied.corp", (Rcode::NxDomain, true)),
        ] {
            assert_eq!(
                outcome(&resolver, qname, RecordType::A).await,
                expected,
                "{qname}"
            );
        }
        // The closest anchor decides, also when the chain from the root is good.
        let resolver = hierarchy.configured(forwarder, &[root, ds_text(&zone("example", 121), 2)]);
        assert_eq!(
            outcome(&resolver, "www.example", RecordType::A).await,
            (Rcode::ServFail, false)
        );
        task.abort();
    }

    /// A new directory for trust-anchor state, removed at the end of a test.
    struct StateDirectory(std::path::PathBuf);

    impl StateDirectory {
        fn new(label: &str) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let path = std::env::temp_dir().join(format!(
                "rdns-rfc5011-{label}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }

        async fn maintain(&self, resolver: Resolver) -> Resolver {
            let path = self.0.join("anchors.json");
            resolver
                .with_trust_anchor_store(Arc::new(PersistentTrustAnchorStore::open(&path).unwrap()))
                .with_zone_trust_anchor_stores(|zone| {
                    PersistentTrustAnchorStore::open_zone(&path, zone)
                })
                .await
                .unwrap()
        }
    }

    impl Drop for StateDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Hierarchy {
        /// Publish the DNSKEY RRset of a zone, signed at `now` by `signers`.
        /// `ttl` is the TTL of the records, which no signature covers.
        fn publish_keys(&self, keys: &[&Zone], signers: &[&Zone], now: u32, ttl: u32) {
            let origin = &keys[0].name;
            let rrset: Vec<_> = keys
                .iter()
                .map(|zone| test_dnskey_record(origin, &zone.key))
                .collect();
            let mut records = rrset.clone();
            for record in &mut records {
                record.ttl = ttl;
            }
            for signer in signers {
                records.push(test_sign_rrset(
                    &rrset,
                    origin,
                    &signer.key,
                    &signer.pair,
                    now,
                ));
            }
            self.answer(&origin.to_dotted(), RecordType::DNSKEY, records);
        }

        fn sign_www(&self, owner: &str, signer: &Zone) {
            let www = [a(owner, "192.0.2.10", 60)];
            self.answer(owner, RecordType::A, self.signed(&www, signer));
        }
    }

    fn revoked(zone: &Zone, seed: u8) -> Zone {
        let (mut key, pair) = test_dnskey_pair(seed, 257);
        key.flags |= crate::dnssec::algorithms::DNSKEY_FLAG_REVOKE;
        Zone {
            name: zone.name.clone(),
            key,
            pair,
        }
    }

    const HOLD_DOWN: u32 = 30 * 24 * 3600;

    /// RFC 5011 §2: the trust anchor of a zone below the root follows the
    /// key changes of the zone, over the forwarders of the resolver.
    #[tokio::test]
    async fn rfc5011_trust_point_below_the_root_follows_its_zone() {
        let (hierarchy, old) = Hierarchy::new().with_private_zone();
        let new = zone("corp", 110);
        let now = hierarchy.now;
        let directory = StateDirectory::new("zone");
        let (forwarder, task) = hierarchy.serve().await;
        let resolver = directory
            .maintain(
                hierarchy.configured(forwarder, &[ds_text(&hierarchy.root, 2), ds_text(&old, 2)]),
            )
            .await;
        let corp = name("corp");
        let www = async || outcome(&resolver, "www.corp", RecordType::A).await;
        assert_eq!(www().await, (Rcode::NoError, true));

        // The new key waits for 30 days. The hold-down does not follow the
        // TTL of the records: a server on the path could make it endless.
        hierarchy.publish_keys(&[&old, &new], &[&old], now, i32::MAX as u32);
        resolver.refresh_trust_point_at(&corp, now).await.unwrap();
        let later = now + HOLD_DOWN - 1;
        hierarchy.publish_keys(&[&old, &new], &[&old], later, 120);
        resolver.refresh_trust_point_at(&corp, later).await.unwrap();
        hierarchy.publish_keys(&[&new], &[&new], now, 120);
        hierarchy.sign_www("www.corp", &new);
        resolver.inner.cache.flush();
        assert_eq!(www().await, (Rcode::ServFail, false), "still pending");

        let later = now + HOLD_DOWN;
        hierarchy.publish_keys(&[&old, &new], &[&old], later, 120);
        resolver.refresh_trust_point_at(&corp, later).await.unwrap();
        hierarchy.publish_keys(&[&new], &[&new], now, 120);
        resolver.inner.cache.flush();
        assert_eq!(www().await, (Rcode::NoError, true), "the new key alone");

        // The old key is trusted until it is revoked, and never after.
        hierarchy.publish_keys(&[&old], &[&old], now, 120);
        hierarchy.sign_www("www.corp", &old);
        resolver.inner.cache.flush();
        assert_eq!(www().await, (Rcode::NoError, true), "missing, not revoked");
        let old_revoked = revoked(&old, 103);
        hierarchy.publish_keys(&[&old_revoked, &new], &[&old_revoked, &new], now, 120);
        resolver.refresh_trust_point_at(&corp, now).await.unwrap();
        hierarchy.publish_keys(&[&old], &[&old], now, 120);
        resolver.inner.cache.flush();
        assert_eq!(www().await, (Rcode::ServFail, false), "replayed old key");
        // The other trust points are not touched.
        assert_eq!(
            outcome(&resolver, "www.example", RecordType::A).await,
            (Rcode::NoError, true)
        );
        task.abort();
    }

    /// RFC 5011 §5: a trust point without valid anchors is as if it had never
    /// been configured, and the trust point above it decides.
    #[tokio::test]
    async fn rfc5011_deleted_trust_point_is_judged_from_the_one_above() {
        for (apex, www, by_refresh, expected) in [
            // The root has a DS record for it, proves it unsigned, denies it.
            ("example", "www.example", true, (Rcode::NoError, true)),
            ("example", "www.example", false, (Rcode::NoError, true)),
            ("unsigned", "www.unsigned", true, (Rcode::NoError, false)),
            ("unsigned", "www.unsigned", false, (Rcode::NoError, false)),
            ("corp", "www.corp", true, (Rcode::ServFail, false)),
        ] {
            let (hierarchy, _) = Hierarchy::new().with_private_zone();
            let anchor = zone(apex, 111);
            let zone_key = if apex == "example" {
                zone(apex, 102)
            } else {
                zone(apex, 112)
            };
            let now = hierarchy.now;
            hierarchy.publish_keys(&[&anchor, &zone_key], &[&anchor, &zone_key], now, 120);
            hierarchy.sign_www(www, &zone_key);
            let directory = StateDirectory::new("deleted");
            let (forwarder, task) = hierarchy.serve().await;
            let resolver = directory
                .maintain(hierarchy.configured(
                    forwarder,
                    &[ds_text(&hierarchy.root, 2), ds_text(&anchor, 2)],
                ))
                .await;
            assert_eq!(
                outcome(&resolver, www, RecordType::A).await,
                (Rcode::NoError, true),
                "{apex}"
            );
            let gone = revoked(&anchor, 111);
            hierarchy.publish_keys(&[&gone, &zone_key], &[&gone, &zone_key], now, 120);
            if by_refresh {
                resolver.refresh_trust_point(&name(apex)).await.unwrap();
            } else {
                resolver.inner.cache.flush();
            }
            assert_eq!(
                outcome(&resolver, www, RecordType::A).await,
                expected,
                "{apex}, by refresh: {by_refresh}"
            );
            task.abort();
        }
    }

    /// The refresh of the root goes to the forwarders, where there are any.
    #[tokio::test]
    async fn rfc5011_root_refresh_uses_the_configured_forwarders() {
        let hierarchy = Hierarchy::new();
        let (forwarder, task) = hierarchy.serve().await;
        let directory = StateDirectory::new("forwarder");
        let mut resolver = hierarchy.configured(forwarder, &[ds_text(&hierarchy.root, 2)]);
        let inner = Arc::get_mut(&mut resolver.inner).unwrap();
        inner.root_hints = vec!["127.0.0.1:9".parse().unwrap()];
        inner.query_timeout = Duration::from_millis(500);
        let resolver = directory.maintain(resolver).await;
        resolver.refresh_root_trust_anchors().await.unwrap();
        let store = resolver.inner.trust_anchor_store.as_ref().unwrap();
        assert_eq!(
            store.key_status(&hierarchy.root.key).await,
            Some(crate::dnssec::anchor_update::AnchorKeyStatus::Valid)
        );
        task.abort();
    }

    /// RFC 4034 §2.1.1: a DNSKEY record without the Zone Key flag is not
    /// used, and the other keys of the zone are.
    #[tokio::test]
    async fn rfc4034_key_without_the_zone_flag_does_not_break_the_zone() {
        let hierarchy = Hierarchy::new();
        let mut other = zone("example", 113);
        other.key.flags = 0;
        let own = zone("example", 102);
        hierarchy.publish_keys(&[&own, &other], &[&own], hierarchy.now, 120);
        assert!(
            hierarchy
                .resolve("www.example", RecordType::A, false)
                .await
                .header
                .ad
        );
    }

    /// RFC 8020: the NXDOMAIN of a name above a trust anchor does not cut the
    /// zone of the anchor.
    #[tokio::test]
    async fn rfc4035_cached_denial_above_a_trust_anchor_does_not_cut_its_zone() {
        let hierarchy = Hierarchy::new();
        let inner = zone("corp.internal", 104);
        hierarchy.answer(
            "corp.internal",
            RecordType::DNSKEY,
            hierarchy.signed(&[test_dnskey_record(&inner.name, &inner.key)], &inner),
        );
        let www = [a("www.corp.internal", "192.0.2.13", 60)];
        hierarchy.answer(
            "www.corp.internal",
            RecordType::A,
            hierarchy.signed(&www, &inner),
        );
        // . has *. and internal. covered: example. -> unsigned. and . -> example.
        let mut denied = hierarchy.signed(&[soa(".")], &hierarchy.root);
        for (owner, next, types) in [
            (".", "example", &[2u16, 6, 46, 47, 48][..]),
            ("example", "unsigned", &[2, 43, 46, 47][..]),
        ] {
            denied
                .extend(hierarchy.signed(&[test_nsec_record(owner, next, types)], &hierarchy.root));
        }
        hierarchy.nxdomain("internal", RecordType::A, denied);
        let (forwarder, task) = hierarchy.serve().await;
        let resolver = hierarchy.configured(
            forwarder,
            &[ds_text(&hierarchy.root, 2), ds_text(&inner, 2)],
        );
        for (qname, expected) in [
            ("internal", (Rcode::NxDomain, true)),
            ("www.corp.internal", (Rcode::NoError, true)),
        ] {
            assert_eq!(
                outcome(&resolver, qname, RecordType::A).await,
                expected,
                "{qname}"
            );
        }
        task.abort();
    }

    /// RFC 6840 §5.8: AD is for a client that set DO or AD in its query.
    #[tokio::test]
    async fn rfc6840_ad_is_set_only_for_a_client_that_asks_for_it() {
        let hierarchy = Hierarchy::new();
        let (forwarder, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        let resolver = Some(hierarchy.resolver(forwarder, cache.clone()));
        let rpz = crate::rpz::RpzEngine::new();
        // The second round is answered from the cache.
        for round in 0..2 {
            for (owner, secure) in [("www.example", true), ("x.unsigned", false)] {
                for (ad, dnssec_ok, asked) in [
                    (false, None, false),
                    (false, Some(false), false),
                    (true, None, true),
                    (true, Some(false), true),
                    (false, Some(true), true),
                    (true, Some(true), true),
                ] {
                    let mut query = Message::formerr(7);
                    query.header.qr = false;
                    query.header.rcode = Rcode::NoError;
                    query.header.rd = true;
                    query.header.ad = ad;
                    query.questions = vec![Question {
                        name: name(owner),
                        qtype: RecordType::A,
                        qclass: RecordClass::IN,
                    }];
                    query.edns = dnssec_ok.map(|dnssec_ok| crate::protocol::edns::EdnsOpt {
                        dnssec_ok,
                        ..Default::default()
                    });
                    let wire = crate::listener::handle_query(
                        &query.encode(),
                        &cache,
                        &resolver,
                        &None,
                        &rpz,
                        true,
                    )
                    .await;
                    let response = Message::decode(&wire).unwrap();
                    let label = format!("{round} {owner} AD {ad} DO {dnssec_ok:?}");
                    assert_eq!(response.header.rcode, Rcode::NoError, "{label}");
                    assert!(!response.answers.is_empty(), "{label}");
                    assert_eq!(response.header.ad, secure && asked, "{label}");
                }
            }
        }
        task.abort();
    }

    /// RFC 9824: a name that does not exist gets NODATA with NXNAME in the
    /// NSEC. The RCODE a client sees depends on its DO and CO flags.
    #[tokio::test]
    async fn rfc9824_compact_denial_restores_nxdomain() {
        use crate::protocol::edns::{COMPACT_ANSWERS_OK, EdnsOpt};
        use crate::protocol::record::Question;
        let hierarchy = Hierarchy::new();
        let compact = |owner: &str, types: &[u16]| {
            let next = format!("\\000.{owner}");
            let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
            authority.extend(
                hierarchy.signed(&[test_nsec_record(owner, &next, types)], &hierarchy.example),
            );
            authority
        };
        let nxname = compact("gone.example", &[46, 47, 128]);
        hierarchy.nodata("gone.example", RecordType::A, nxname.clone());
        // A server that restored the RCODE without being asked.
        hierarchy.nxdomain(
            "early.example",
            RecordType::A,
            compact("early.example", &[46, 47, 128]),
        );
        // An empty non-terminal, and a bitmap that contradicts itself.
        hierarchy.nodata(
            "empty.example",
            RecordType::A,
            compact("empty.example", &[46, 47]),
        );
        hierarchy.nodata(
            "mixed.example",
            RecordType::A,
            compact("mixed.example", &[16, 46, 47, 128]),
        );
        let alias = ResourceRecord {
            name: name("alias.example"),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::CNAME(name("gone.example")),
        };
        hierarchy.set(
            "alias.example",
            RecordType::A,
            Fixture {
                answers: hierarchy.signed(&[alias], &hierarchy.example),
                authority: nxname.clone(),
                ..Fixture::default()
            },
        );
        // Not signed by the zone: the client must not get NXDOMAIN from it.
        hierarchy.nodata(
            "forged.example",
            RecordType::A,
            vec![
                soa("example"),
                test_nsec_record("forged.example", "\\000.forged.example", &[46, 47, 128]),
            ],
        );

        let (forwarder, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        let resolver = Some(hierarchy.resolver(forwarder, cache.clone()));
        let rpz = crate::rpz::RpzEngine::new();
        let ask = async |owner: &str, dnssec_ok: bool, z: u16, cd: bool| {
            let mut query = Message::servfail(&Message::formerr(7));
            query.header.qr = false;
            query.header.rcode = Rcode::NoError;
            query.header.rd = true;
            query.header.cd = cd;
            query.questions = vec![Question {
                name: name(owner),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }];
            query.edns = Some(EdnsOpt {
                dnssec_ok,
                z,
                ..EdnsOpt::default()
            });
            let wire = crate::listener::handle_query(
                &query.encode(),
                &cache,
                &resolver,
                &None,
                &rpz,
                true,
            )
            .await;
            let response = Message::decode(&wire).unwrap();
            let z = response.edns.as_ref().unwrap().z;
            (response.header.rcode, response.header.ad, z, response)
        };
        let co = COMPACT_ANSWERS_OK;
        // The second round is answered from the cache.
        for round in 0..2 {
            for (owner, plain, signalled) in [
                ("gone.example", Rcode::NxDomain, Rcode::NxDomain),
                ("early.example", Rcode::NxDomain, Rcode::NxDomain),
                ("alias.example", Rcode::NxDomain, Rcode::NxDomain),
                ("empty.example", Rcode::NoError, Rcode::NoError),
                ("mixed.example", Rcode::NoError, Rcode::NoError),
            ] {
                let label = format!("{owner}, round {round}");
                let (rcode, _, z, response) = ask(owner, false, 0, false).await;
                assert_eq!((rcode, z), (plain, 0), "{label}: no DO");
                assert!(
                    response
                        .authority
                        .iter()
                        .all(|rr| rr.rtype == RecordType::SOA),
                    "{label}: no DNSSEC records without DO"
                );
                let (rcode, ad, z, response) = ask(owner, true, 0, false).await;
                assert_eq!((rcode, ad, z), (Rcode::NoError, true, 0), "{label}: DO");
                assert!(
                    response
                        .authority
                        .iter()
                        .any(|rr| rr.rtype == RecordType::NSEC)
                );
                let (rcode, ad, z, _) = ask(owner, true, co, false).await;
                assert_eq!((rcode, ad, z), (signalled, true, co), "{label}: DO and CO");
                // CO means nothing without DO.
                assert_eq!(ask(owner, false, co, false).await.2, 0, "{label}: CO alone");
            }
            let (rcode, ..) = ask("forged.example", false, 0, false).await;
            assert_eq!(rcode, Rcode::ServFail);
        }
        // CD without DO: nothing was validated, nothing is restored.
        let (rcode, ad, ..) = ask("forged.example", false, 0, true).await;
        assert_eq!((rcode, ad), (Rcode::NoError, false));
        task.abort();
    }

    fn forged_www(hierarchy: &Hierarchy, extra_answers: Vec<ResourceRecord>) {
        let mut answers = vec![a("www.example", "192.0.2.66", 60)];
        answers.extend(extra_answers);
        hierarchy.answer("www.example", RecordType::A, answers);
    }

    fn has_address(response: &Message, address: &str) -> bool {
        response
            .answers
            .iter()
            .any(|record| matches!(&record.rdata, RData::A(found) if found.to_string() == address))
    }

    /// Controls: a genuine Secure answer, a genuine answer below an
    /// authenticated insecure delegation, and genuine signed negative
    /// answers still validate after the fail-closed changes.
    #[tokio::test]
    async fn genuine_secure_insecure_and_negative_answers_still_validate() {
        let hierarchy = Hierarchy::new();
        let secure = hierarchy.resolve("www.example", RecordType::A, false).await;
        assert_eq!(secure.header.rcode, Rcode::NoError);
        assert!(secure.header.ad, "the signed answer is Secure");
        assert!(has_address(&secure, "192.0.2.80"));

        let insecure = hierarchy.resolve("x.unsigned", RecordType::A, false).await;
        assert_eq!(insecure.header.rcode, Rcode::NoError);
        assert!(
            !insecure.header.ad,
            "an authenticated insecure delegation has no AD"
        );
        assert!(has_address(&insecure, "192.0.2.99"));

        // Genuine NXDOMAIN: example. -> www.example. covers nx.example and
        // the wildcard *.example.
        let apex_nsec = vec![test_nsec_record(
            "example",
            "www.example",
            &[2, 6, 46, 47, 48],
        )];
        let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
        authority.extend(hierarchy.signed(&apex_nsec, &hierarchy.example));
        hierarchy.nxdomain("nx.example", RecordType::A, authority);
        let nxdomain = hierarchy.resolve("nx.example", RecordType::A, false).await;
        assert_eq!(nxdomain.header.rcode, Rcode::NxDomain);
        assert!(nxdomain.header.ad, "a complete signed NSEC proof is Secure");

        // Genuine NODATA at an empty non-terminal: a.example. ->
        // z.branch.example. spans branch.example.
        let ent_nsec = vec![test_nsec_record(
            "a.example",
            "z.branch.example",
            &[1, 46, 47],
        )];
        let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
        authority.extend(hierarchy.signed(&ent_nsec, &hierarchy.example));
        hierarchy.nodata("branch.example", RecordType::TXT, authority);
        let nodata = hierarchy
            .resolve("branch.example", RecordType::TXT, false)
            .await;
        assert_eq!(nodata.header.rcode, Rcode::NoError);
        assert!(
            nodata.header.ad,
            "NODATA at an empty non-terminal is Secure"
        );
    }

    /// A resolver whose global path is `hierarchy` and whose forward zone
    /// `apex` goes to `private`, a server that signs nothing (such as an
    /// Active Directory domain controller).
    fn forwarding_resolver(
        hierarchy: &Hierarchy,
        global: SocketAddr,
        zones: &[(&str, SocketAddr, bool)],
    ) -> Resolver {
        let zones: Vec<_> = zones
            .iter()
            .map(|(apex, server, dnssec)| crate::config::ForwardZoneConfig {
                name: (*apex).into(),
                forwarders: vec![server.to_string()],
                dot_forwarders: Vec::new(),
                doh_forwarders: Vec::new(),
                doq_forwarders: Vec::new(),
                dnssec: *dnssec,
            })
            .collect();
        let mut resolver = Resolver::try_with_forward_zones(
            CacheStore::new(100, 0, 3600, 300),
            vec![global],
            16,
            DnssecValidator::new(true),
            false,
            30,
            &zones,
        )
        .unwrap();
        Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
            vec![test_root_anchor(&hierarchy.root.key)];
        resolver
    }

    /// The root proves that `local.` does not exist.
    fn deny_local(hierarchy: &Hierarchy) {
        let nsec = vec![test_nsec_record("example", "unsigned", &[2, 43, 46, 47])];
        let apex = vec![test_nsec_record(".", "example", &[2, 6, 46, 47, 48])];
        let mut authority = hierarchy.signed(&[soa(".")], &hierarchy.root);
        authority.extend(hierarchy.signed(&nsec, &hierarchy.root));
        authority.extend(hierarchy.signed(&apex, &hierarchy.root));
        for qtype in [RecordType::A, RecordType::DS] {
            hierarchy.nxdomain("local", qtype, authority.clone());
        }
    }

    /// An unsigned server for `apex`: one host, one alias and denials that
    /// carry only an SOA.
    fn private_zone(apex: &str) -> Hierarchy {
        let private = Hierarchy::new();
        private.fixtures.lock().unwrap().clear();
        let host = format!("dc1.{apex}");
        private.answer(&host, RecordType::A, vec![a(&host, "192.0.2.10", 60)]);
        private.nodata(&host, RecordType::AAAA, vec![soa(apex)]);
        private.nodata(apex, RecordType::DS, vec![soa(apex)]);
        private.nxdomain(&format!("nx.{apex}"), RecordType::A, vec![soa(apex)]);
        private
    }

    async fn ask(resolver: &Resolver, qname: &str, qtype: RecordType) -> Message {
        resolver
            .resolve(&name(qname), qtype, RecordClass::IN, false)
            .await
    }

    /// RFC 7646: `dnssec = false` on a forward zone serves its unsigned
    /// positive and negative answers without AD. The same zone with
    /// validation on is the break-test: it must stay SERVFAIL, both under a
    /// name the root denies and at a cut whose signed parent is public.
    #[tokio::test]
    async fn unsigned_forward_zone_is_served_only_with_validation_off() {
        for apex in ["corp.local", "corp.example"] {
            let hierarchy = Hierarchy::new();
            deny_local(&hierarchy);
            let (global, global_task) = hierarchy.serve().await;
            let (server, private_task) = private_zone(apex).serve().await;
            let host = format!("dc1.{apex}");
            let missing = format!("nx.{apex}");

            let strict = forwarding_resolver(&hierarchy, global, &[(apex, server, true)]);
            for (qname, qtype) in [
                (&host, RecordType::A),
                (&host, RecordType::AAAA),
                (&missing, RecordType::A),
            ] {
                let response = ask(&strict, qname, qtype).await;
                assert_eq!(response.header.rcode, Rcode::ServFail, "{qname} {qtype}");
            }

            let exempt = forwarding_resolver(&hierarchy, global, &[(apex, server, false)]);
            // The second round is answered from the cache.
            for round in 0..2 {
                let positive = ask(&exempt, &host, RecordType::A).await;
                assert_eq!(positive.header.rcode, Rcode::NoError, "{apex} {round}");
                assert!(!positive.header.ad);
                assert!(has_address(&positive, "192.0.2.10"));
                let nodata = ask(&exempt, &host, RecordType::AAAA).await;
                assert_eq!(nodata.header.rcode, Rcode::NoError, "{apex} {round}");
                assert!(!nodata.header.ad && nodata.answers.is_empty());
                let nxdomain = ask(&exempt, &missing, RecordType::A).await;
                assert_eq!(nxdomain.header.rcode, Rcode::NxDomain, "{apex} {round}");
                assert!(!nxdomain.header.ad);
            }
            // Names outside the zone are still validated.
            let public = ask(&exempt, "www.example", RecordType::A).await;
            assert!(public.header.ad, "www.example stays Secure");
            global_task.abort();
            private_task.abort();
        }
    }

    /// The exemption covers only owners inside the zone, and only in answers
    /// that its own forwarders gave.
    #[tokio::test]
    async fn forward_zone_exemption_does_not_leak_to_other_names() {
        let hierarchy = Hierarchy::new();
        deny_local(&hierarchy);
        let private = private_zone("corp.local");
        // The private server tries to supply data for a signed public name.
        private.answer(
            "alias.corp.local",
            RecordType::A,
            vec![
                cname("alias.corp.local", "www.example"),
                a("www.example", "192.0.2.66", 60),
            ],
        );
        // The public path tries to supply data for the private zone.
        let mut answers = hierarchy.signed(
            &[cname("www.example", "dc1.corp.local")],
            &hierarchy.example,
        );
        answers.push(a("dc1.corp.local", "192.0.2.66", 60));
        hierarchy.answer("www.example", RecordType::A, answers);
        let (global, global_task) = hierarchy.serve().await;
        let (server, private_task) = private.serve().await;
        let resolver = forwarding_resolver(&hierarchy, global, &[("corp.local", server, false)]);
        for qname in ["alias.corp.local", "www.example"] {
            let response = ask(&resolver, qname, RecordType::A).await;
            assert_eq!(response.header.rcode, Rcode::ServFail, "{qname}");
            assert!(response.answers.is_empty(), "{qname}");
        }
        global_task.abort();
        private_task.abort();
    }

    /// The most specific forward zone decides, as it does for routing.
    #[tokio::test]
    async fn nested_forward_zone_keeps_its_own_validation_setting() {
        let hierarchy = Hierarchy::new();
        deny_local(&hierarchy);
        let (global, global_task) = hierarchy.serve().await;
        let (outer, outer_task) = private_zone("corp.local").serve().await;
        let (inner, inner_task) = private_zone("strict.corp.local").serve().await;
        let resolver = forwarding_resolver(
            &hierarchy,
            global,
            &[
                ("corp.local", outer, false),
                ("strict.corp.local", inner, true),
            ],
        );
        let exempt = ask(&resolver, "dc1.corp.local", RecordType::A).await;
        assert_eq!(exempt.header.rcode, Rcode::NoError);
        let strict = ask(&resolver, "dc1.strict.corp.local", RecordType::A).await;
        assert_eq!(strict.header.rcode, Rcode::ServFail);
        for task in [global_task, outer_task, inner_task] {
            task.abort();
        }
    }

    /// A private zone below a public unsigned delegation needs no exemption:
    /// the public DNS proves it unsigned.
    #[tokio::test]
    async fn forward_zone_below_an_insecure_delegation_validates_as_insecure() {
        let hierarchy = Hierarchy::new();
        let (global, global_task) = hierarchy.serve().await;
        let (server, private_task) = private_zone("ad.unsigned").serve().await;
        let resolver = forwarding_resolver(&hierarchy, global, &[("ad.unsigned", server, true)]);
        let response = ask(&resolver, "dc1.ad.unsigned", RecordType::A).await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(!response.header.ad);
        global_task.abort();
        private_task.abort();
    }

    /// RFC 8020 applies within one namespace: a public NXDOMAIN for `local.`
    /// says nothing about a forward zone below it, which other servers hold.
    #[tokio::test]
    async fn public_nxdomain_does_not_hide_a_forward_zone() {
        let hierarchy = Hierarchy::new();
        deny_local(&hierarchy);
        let (global, global_task) = hierarchy.serve().await;
        let (server, private_task) = private_zone("corp.local").serve().await;
        let resolver = forwarding_resolver(&hierarchy, global, &[("corp.local", server, false)]);
        let denied = ask(&resolver, "local", RecordType::A).await;
        assert_eq!(denied.header.rcode, Rcode::NxDomain);
        let sibling = ask(&resolver, "printer.local", RecordType::A).await;
        assert_eq!(
            sibling.header.rcode,
            Rcode::NxDomain,
            "the cut still applies"
        );
        let response = ask(&resolver, "dc1.corp.local", RecordType::A).await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(has_address(&response, "192.0.2.10"));
        global_task.abort();
        private_task.abort();
    }

    /// A public alias whose target the public path denies must not store
    /// that denial under a name the forward zone answers.
    #[tokio::test]
    async fn public_alias_denial_is_not_cached_for_a_forward_zone_name() {
        let hierarchy = Hierarchy::new();
        deny_local(&hierarchy);
        let denial = hierarchy.fixtures.lock().unwrap()[&(name("local"), RecordType::A)]
            .authority
            .clone();
        hierarchy.set(
            "x.unsigned",
            RecordType::A,
            Fixture {
                rcode: Some(Rcode::NxDomain),
                answers: vec![cname("x.unsigned", "dc1.corp.local")],
                authority: denial,
            },
        );
        let (global, global_task) = hierarchy.serve().await;
        let (server, private_task) = private_zone("corp.local").serve().await;
        let resolver = forwarding_resolver(&hierarchy, global, &[("corp.local", server, false)]);
        let alias = ask(&resolver, "x.unsigned", RecordType::A).await;
        assert_eq!(alias.header.rcode, Rcode::NxDomain);
        let response = ask(&resolver, "dc1.corp.local", RecordType::A).await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(has_address(&response, "192.0.2.10"));
        global_task.abort();
        private_task.abort();
    }

    /// DNSSEC-A-2: one NSEC in the authority section used to stop
    /// validation before any signature was checked.
    #[tokio::test]
    async fn nsec_in_authority_cannot_carry_a_forged_answer() {
        let hierarchy = Hierarchy::new();
        hierarchy.set(
            "www.example",
            RecordType::A,
            Fixture {
                answers: vec![a("www.example", "192.0.2.66", 60)],
                authority: vec![test_nsec_record("www.example", "example", &[1, 46, 47])],
                ..Fixture::default()
            },
        );
        hierarchy
            .assert_fails_closed("www.example", RecordType::A, "NSEC-in-authority decoy")
            .await;
        let unchecked = hierarchy.resolve("www.example", RecordType::A, true).await;
        assert!(has_address(&unchecked, "192.0.2.66"));
    }

    /// DNSSEC-A-1: an RRSIG with an algorithm the resolver does not
    /// implement used to make the answer Indeterminate, which was served.
    #[tokio::test]
    async fn unknown_algorithm_rrsig_cannot_carry_a_forged_answer() {
        let hierarchy = Hierarchy::new();
        let genuine = hierarchy.signed(&[a("www.example", "192.0.2.80", 60)], &hierarchy.example);
        forged_www(&hierarchy, vec![with_algorithm(&genuine[1], 253)]);
        hierarchy
            .assert_fails_closed("www.example", RecordType::A, "unknown-algorithm RRSIG")
            .await;
    }

    /// DNSSEC-A-1: an RRSIG whose signer is the owner name (not a zone
    /// apex) used to end in NotDelegation, mapped to Indeterminate.
    #[tokio::test]
    async fn rrsig_whose_signer_is_its_owner_cannot_carry_a_forged_answer() {
        let hierarchy = Hierarchy::new();
        let attacker = zone("www.example", 103);
        let forged = vec![a("www.example", "192.0.2.66", 60)];
        hierarchy.answer(
            "www.example",
            RecordType::A,
            hierarchy.signed(&forged, &attacker),
        );
        hierarchy
            .assert_fails_closed("www.example", RecordType::A, "signer equal to owner")
            .await;
    }

    /// DNSSEC-A-1: an unsigned NSEC in a negative answer used to be
    /// Indeterminate, so NXDOMAIN could be forged for any signed name.
    #[tokio::test]
    async fn unsigned_nsec_cannot_forge_nxdomain_in_a_signed_zone() {
        let hierarchy = Hierarchy::new();
        hierarchy.nxdomain(
            "www.example",
            RecordType::A,
            vec![
                soa("example"),
                test_nsec_record("example", "zzz.example", &[2, 6, 46, 47, 48]),
            ],
        );
        hierarchy
            .assert_fails_closed("www.example", RecordType::A, "unsigned NSEC NXDOMAIN")
            .await;
    }

    /// DNSSEC-A-1 (RFC 6840 section 4.1): a genuine parent-side
    /// delegation NSEC cannot prove a name error below the cut; it used
    /// to be Unsupported, hence Indeterminate and served.
    #[tokio::test]
    async fn ancestor_delegation_nsec_cannot_forge_nxdomain_below_the_cut() {
        let hierarchy = Hierarchy::new();
        let delegation_nsec = vec![test_nsec_record(
            "child.example",
            "www.example",
            &[2, 46, 47],
        )];
        let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
        authority.extend(hierarchy.signed(&delegation_nsec, &hierarchy.example));
        hierarchy.nxdomain("host.child.example", RecordType::A, authority);
        hierarchy
            .assert_fails_closed(
                "host.child.example",
                RecordType::A,
                "ancestor delegation NSEC",
            )
            .await;
    }

    /// DNSSEC-A-3: the first unsigned RRset that was provably insecure
    /// used to return Insecure for the whole response.
    #[tokio::test]
    async fn insecure_decoy_rrset_does_not_vouch_for_a_forged_answer() {
        let hierarchy = Hierarchy::new();
        hierarchy.answer(
            "www.example",
            RecordType::A,
            vec![
                a("x.unsigned", "192.0.2.99", 60),
                a("www.example", "192.0.2.66", 60),
            ],
        );
        hierarchy
            .assert_fails_closed("www.example", RecordType::A, "insecure decoy RRset first")
            .await;
        let unchecked = hierarchy.resolve("www.example", RecordType::A, true).await;
        assert!(has_address(&unchecked, "192.0.2.66"));
    }

    /// DNSSEC-A-4: an RRSIG copied with algorithm 5 or 7 on the root
    /// DNSKEY, the DS or the child DNSKEY RRset used to downgrade the
    /// zone to Insecure, after which an unsigned forged answer was
    /// served. The algorithm field of an RRSIG is not authenticated.
    #[tokio::test]
    async fn forged_legacy_algorithm_rrsig_on_chain_material_cannot_downgrade_the_zone() {
        for (owner, qtype) in [
            (".", RecordType::DNSKEY),
            ("example", RecordType::DS),
            ("example", RecordType::DNSKEY),
        ] {
            for algorithm in [5, 7] {
                let hierarchy = Hierarchy::new();
                hierarchy.forge_signature_algorithm(owner, qtype, algorithm);
                forged_www(&hierarchy, vec![]);
                hierarchy
                    .assert_fails_closed(
                        "www.example",
                        RecordType::A,
                        &format!("algorithm {algorithm} RRSIG over {owner} {qtype}"),
                    )
                    .await;
            }
        }
    }

    /// DNSSEC-A-5: replayed genuine NSECs whose next name is below
    /// branch.example used to prove NXDOMAIN, with AD, for
    /// z.branch.example, a name that exists.
    #[tokio::test]
    async fn replayed_empty_non_terminal_nsec_cannot_deny_an_existing_name() {
        let hierarchy = Hierarchy::new();
        let apex_nsec = vec![test_nsec_record(
            "example",
            "a.example",
            &[2, 6, 46, 47, 48],
        )];
        let ent_nsec = vec![test_nsec_record(
            "a.example",
            "z.branch.example",
            &[1, 46, 47],
        )];
        let mut replayed = hierarchy.signed(&[soa("example")], &hierarchy.example);
        replayed.extend(hierarchy.signed(&apex_nsec, &hierarchy.example));
        replayed.extend(hierarchy.signed(&ent_nsec, &hierarchy.example));
        hierarchy.nxdomain("z.branch.example", RecordType::A, replayed);
        hierarchy
            .assert_fails_closed("z.branch.example", RecordType::A, "replayed ENT NSEC")
            .await;

        // Control: the same signed NSEC proves a name that really does
        // not exist below the empty non-terminal.
        let mut genuine = hierarchy.signed(&[soa("example")], &hierarchy.example);
        genuine.extend(hierarchy.signed(&ent_nsec, &hierarchy.example));
        hierarchy.nxdomain("m.branch.example", RecordType::A, genuine);
        let control = hierarchy
            .resolve("m.branch.example", RecordType::A, false)
            .await;
        assert_eq!(control.header.rcode, Rcode::NxDomain);
        assert!(control.header.ad);
    }

    /// `rrset` with the signature that the wildcard above it has.
    fn expanded(hierarchy: &Hierarchy, rrset: &[ResourceRecord]) -> Vec<ResourceRecord> {
        let labels = rrset[0].name.labels().len() - 1;
        let mut records = rrset.to_vec();
        records.push(test_sign_rrset_with_labels(
            rrset,
            &hierarchy.example.name,
            &hierarchy.example.key,
            &hierarchy.example.pair,
            hierarchy.now,
            labels as u8,
        ));
        records
    }

    /// RFC 4035 §5.3.4: an alias expanded from *.near.example needs the proof
    /// that no closer name exists, also in front of a denial. Without it the
    /// alias can be replayed at a name that has other data.
    #[tokio::test]
    async fn rfc4035_wildcard_alias_before_a_denial_needs_its_own_proof() {
        let hierarchy = Hierarchy::new();
        let signed_nsec = |owner: &str, next: &str, types: &[u16]| {
            hierarchy.signed(&[test_nsec_record(owner, next, types)], &hierarchy.example)
        };
        let soa = hierarchy.signed(&[soa("example")], &hierarchy.example);
        let no_txt = signed_nsec("www.example", "example", &[1, 46, 47]);
        let no_name = signed_nsec("*.near.example", "www.example", &[5, 46, 47]);
        let no_wildcard = signed_nsec("example", "*.near.example", &[2, 6, 46, 47, 48]);
        let existing = signed_nsec("x.near.example", "y.near.example", &[16, 46, 47]);
        for (label, target, rcode, denial) in [
            ("NODATA", "www.example", Rcode::NoError, vec![no_txt]),
            (
                "NXDOMAIN",
                "gone.example",
                Rcode::NxDomain,
                vec![no_wildcard],
            ),
        ] {
            let answers = expanded(&hierarchy, &[cname("x.near.example", target)]);
            let without: Vec<_> = [vec![soa.clone()], denial].concat().concat();
            for (proof, secure) in [
                (vec![], false),
                (existing.clone(), false),
                (no_name.clone(), true),
            ] {
                hierarchy.set(
                    "x.near.example",
                    RecordType::TXT,
                    Fixture {
                        rcode: Some(rcode),
                        answers: answers.clone(),
                        authority: [without.clone(), proof].concat(),
                    },
                );
                if secure {
                    let response = hierarchy
                        .resolve("x.near.example", RecordType::TXT, false)
                        .await;
                    assert_eq!(response.header.rcode, rcode, "{label}");
                    assert!(response.header.ad, "{label}");
                } else {
                    hierarchy
                        .assert_fails_closed("x.near.example", RecordType::TXT, label)
                        .await;
                }
            }
        }
    }

    /// An alias with an SOA record and no data is NODATA for its target, and
    /// a signed zone has to prove that. www.example has an A record here. In
    /// an unsigned zone there is nothing to prove, and no AD.
    #[tokio::test]
    async fn rfc4035_nodata_after_an_alias_needs_a_proof() {
        for with_soa in [true, false] {
            let hierarchy = Hierarchy::new();
            let authority = if with_soa {
                hierarchy.signed(&[soa("example")], &hierarchy.example)
            } else {
                vec![]
            };
            hierarchy.set(
                "alias.example",
                RecordType::A,
                Fixture {
                    answers: hierarchy
                        .signed(&[cname("alias.example", "www.example")], &hierarchy.example),
                    authority,
                    ..Fixture::default()
                },
            );
            let response = hierarchy
                .resolve("alias.example", RecordType::A, false)
                .await;
            if with_soa {
                assert_eq!(response.header.rcode, Rcode::ServFail);
            } else {
                // Without an SOA record the chain is not complete.
                assert!(has_address(&response, "192.0.2.80"), "{response:?}");
                assert!(response.header.ad);
            }

            hierarchy.answer(
                "alias.example",
                RecordType::TXT,
                hierarchy.signed(&[cname("alias.example", "x.unsigned")], &hierarchy.example),
            );
            let unsigned = hierarchy
                .resolve("alias.example", RecordType::TXT, false)
                .await;
            assert_eq!(unsigned.header.rcode, Rcode::NoError);
            assert!(!unsigned.header.ad);
        }
    }

    /// The server of a forward zone leaves an alias to a public name open.
    /// The target is asked on the public path and is validated; the answer
    /// has no AD, because the alias comes from a zone without validation.
    #[tokio::test]
    async fn alias_that_a_forward_zone_leaves_open_is_followed_on_its_own_path() {
        let hierarchy = Hierarchy::new();
        deny_local(&hierarchy);
        let private = private_zone("corp.local");
        private.answer(
            "app.corp.local",
            RecordType::A,
            vec![cname("app.corp.local", "www.example")],
        );
        private.answer(
            "app.corp.local",
            RecordType::CNAME,
            vec![cname("app.corp.local", "www.example")],
        );
        let (global, global_task) = hierarchy.serve().await;
        let (server, private_task) = private.serve().await;
        let resolver = forwarding_resolver(&hierarchy, global, &[("corp.local", server, false)]);
        let response = ask(&resolver, "app.corp.local", RecordType::A).await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(has_address(&response, "192.0.2.80"), "{response:?}");
        assert!(!response.header.ad);
        // A query for the alias itself is not followed, so the denial of its
        // target does not get into the answer.
        hierarchy.nxdomain("www.example", RecordType::CNAME, vec![soa("example")]);
        let alias = ask(&resolver, "app.corp.local", RecordType::CNAME).await;
        assert_eq!(alias.header.rcode, Rcode::NoError);
        assert_eq!(alias.answers, vec![cname("app.corp.local", "www.example")]);

        // The public path cannot forge the target.
        hierarchy.answer(
            "www.example",
            RecordType::A,
            vec![a("www.example", "203.0.113.66", 60)],
        );
        let strict = forwarding_resolver(&hierarchy, global, &[("corp.local", server, false)]);
        let forged = ask(&strict, "app.corp.local", RecordType::A).await;
        assert_eq!(forged.header.rcode, Rcode::ServFail);
        global_task.abort();
        private_task.abort();
    }

    /// An alias expanded from a wildcard can lead to a name in another zone.
    /// The response then has proofs of both zones, and an unsigned target
    /// makes the answer insecure instead of bogus.
    #[tokio::test]
    async fn rfc4035_wildcard_alias_to_another_zone_uses_the_proofs_of_both() {
        let hierarchy = Hierarchy::new();
        let no_name = hierarchy.signed(
            &[test_nsec_record(
                "*.near.example",
                "www.example",
                &[5, 46, 47],
            )],
            &hierarchy.example,
        );
        let root_denial = hierarchy.signed(
            &[test_nsec_record("example", "unsigned", &[2, 43, 46, 47])],
            &hierarchy.root,
        );
        let root_apex = hierarchy.signed(
            &[test_nsec_record(".", "example", &[2, 6, 46, 47, 48])],
            &hierarchy.root,
        );
        for (target, authority, ad) in [
            (
                "other",
                [
                    hierarchy.signed(&[soa(".")], &hierarchy.root),
                    root_denial,
                    root_apex,
                    no_name.clone(),
                ]
                .concat(),
                true,
            ),
            (
                "gone.unsigned",
                [vec![soa("unsigned")], no_name].concat(),
                false,
            ),
        ] {
            hierarchy.set(
                "x.near.example",
                RecordType::TXT,
                Fixture {
                    rcode: Some(Rcode::NxDomain),
                    answers: expanded(&hierarchy, &[cname("x.near.example", target)]),
                    authority,
                },
            );
            let response = hierarchy
                .resolve("x.near.example", RecordType::TXT, false)
                .await;
            assert_eq!(response.header.rcode, Rcode::NxDomain, "{target}");
            assert_eq!(response.header.ad, ad, "{target}");
        }
    }

    /// RFC 4034 §3.1.3: the Labels field does not count the asterisk, so the
    /// RRset of a wildcard, asked for by its own name, needs no proof.
    #[tokio::test]
    async fn rfc4034_wildcard_asked_by_its_own_name_is_not_an_expansion() {
        let hierarchy = Hierarchy::new();
        hierarchy.answer(
            "*.near.example",
            RecordType::A,
            expanded(&hierarchy, &[a("*.near.example", "192.0.2.10", 60)]),
        );
        let response = hierarchy
            .resolve("*.near.example", RecordType::A, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.header.ad);
    }

    /// The NSEC record of *.near.example has a signature that verifies at
    /// each name that the wildcard matches. Replayed at x.near.example, which
    /// has an MX record, it must not prove that there is none.
    #[tokio::test]
    async fn expanded_wildcard_nsec_cannot_deny_the_data_of_a_name() {
        let hierarchy = Hierarchy::new();
        let mut authority = hierarchy.signed(&[soa("example")], &hierarchy.example);
        authority.extend(expanded(
            &hierarchy,
            &[test_nsec_record(
                "x.near.example",
                "y.near.example",
                &[1, 46, 47],
            )],
        ));
        hierarchy.nodata("x.near.example", RecordType::MX, authority);
        hierarchy
            .assert_fails_closed("x.near.example", RecordType::MX, "expanded NSEC")
            .await;
    }

    /// A DNSKEY with an arbitrary Ed25519 public key whose key tag is
    /// `tag` (the last two public-key octets are solved for it).
    fn colliding_key(seed: u16, tag: u16) -> DnskeyData {
        let mut key = DnskeyData {
            flags: 256,
            protocol: 3,
            algorithm: crate::dnssec::algorithms::Algorithm::Ed25519,
            public_key: (0..32)
                .map(|index| (seed as usize * 31 + index * 7) as u8)
                .collect(),
        };
        for value in 0..=u16::MAX {
            key.public_key[30] = (value >> 8) as u8;
            key.public_key[31] = value as u8;
            if key.key_tag() == tag {
                return key;
            }
        }
        unreachable!("every key tag is reachable by the last two octets")
    }

    /// DNSSEC-A-6 (KeyTrap class, CVE-2023-50387): a signed zone that
    /// publishes many DNSKEYs sharing one key tag, and an answer with
    /// many RRSIGs claiming that tag, used to cost RRSIGs x keys
    /// signature verifications. Validation now stops at the per-response
    /// failure limit, answers SERVFAIL with EDE 6, and does it quickly.
    #[tokio::test]
    async fn keytrap_colliding_key_tags_fail_closed_within_the_work_limit() {
        const COLLIDING_KEYS: u16 = 24;
        const FORGED_RRSIGS: u8 = 24;
        let hierarchy = Hierarchy::new();
        let trap = zone("trap", 104);
        let tag = trap.key.key_tag();
        let ds = vec![test_ds_record(&trap.name, &trap.key)];
        hierarchy.answer(
            "trap",
            RecordType::DS,
            hierarchy.signed(&ds, &hierarchy.root),
        );
        let mut keys = vec![test_dnskey_record(&trap.name, &trap.key)];
        keys.extend(
            (0..COLLIDING_KEYS)
                .map(|seed| test_dnskey_record(&trap.name, &colliding_key(seed, tag))),
        );
        hierarchy.answer("trap", RecordType::DNSKEY, hierarchy.signed(&keys, &trap));
        let address = vec![a("www.trap", "192.0.2.104", 60)];
        let genuine = test_sign_rrset(&address, &trap.name, &trap.key, &trap.pair, hierarchy.now);
        let mut answer = address.clone();
        answer.extend((0..FORGED_RRSIGS).map(|index| {
            let mut forged = genuine.clone();
            let RData::Raw { data, .. } = &mut forged.rdata else {
                unreachable!();
            };
            *data.last_mut().unwrap() ^= index | 1;
            forged
        }));
        hierarchy.answer("www.trap", RecordType::A, answer);

        let (forwarder, task) = hierarchy.serve().await;
        let resolver = hierarchy.resolver(forwarder, CacheStore::new(100, 0, 3600, 300));
        let budget = Arc::new(chain::ValidationBudget::default());
        let started = Instant::now();
        let response = chain::with_observed_validation_budget(
            budget.clone(),
            resolver.resolve(&name("www.trap"), RecordType::A, RecordClass::IN, false),
        )
        .await;
        let elapsed = started.elapsed();
        task.abort();

        assert_eq!(response.header.rcode, Rcode::ServFail);
        assert!(response.answers.is_empty());
        let ede = response
            .edns
            .as_ref()
            .and_then(|edns| {
                edns.options.iter().find(|option| {
                    option.code == crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR
                })
            })
            .expect("the work-limit SERVFAIL carries an Extended DNS Error");
        assert_eq!(&ede.data[..2], &6u16.to_be_bytes());
        assert_eq!(&ede.data[2..], VALIDATION_LIMIT_EDE_TEXT.as_bytes());
        // Root DNSKEY, trap DS and trap DNSKEY verify once each; the
        // answer then stops at the failure limit of 16. The bound is a
        // literal so that raising any limit fails this test.
        let bound = 3 + 16 + 1;
        assert!(
            budget.verifications() <= bound,
            "{} verifications for {} RRSIGs x {} colliding keys (bound {bound})",
            budget.verifications(),
            FORGED_RRSIGS,
            COLLIDING_KEYS + 1
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "validation took {elapsed:?}"
        );

        let unchecked = hierarchy.resolve("www.trap", RecordType::A, true).await;
        assert_eq!(unchecked.header.rcode, Rcode::NoError);
    }

    /// REC-005: adversarial Bogus and Indeterminate DNSSEC matrix verifying
    /// fail-closed rejection (SERVFAIL, AD=0) and CD=1 bypass discipline
    /// across tampered RDATA, expired RRSIG, future-inception RRSIG,
    /// stripped signatures, broken DS->DNSKEY digest, revoked KSK, and
    /// provably insecure delegation (AD=0, NOERROR).
    #[tokio::test]
    async fn rec005_adversarial_bogus_and_indeterminate_validation_matrix() {
        // 1. Tampered A RDATA after signing -> Bogus (SERVFAIL, AD=0); CD=1 returns answer with AD=0.
        {
            let hierarchy = Hierarchy::new();
            let mut signed =
                hierarchy.signed(&[a("www.example", "192.0.2.80", 60)], &hierarchy.example);
            signed[0] = a("www.example", "192.0.2.66", 60);
            hierarchy.answer("www.example", RecordType::A, signed);
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "tampered A RDATA")
                .await;
            let cd_resp = hierarchy.resolve("www.example", RecordType::A, true).await;
            assert_eq!(cd_resp.header.rcode, Rcode::NoError);
            assert!(!cd_resp.header.ad, "CD=1 bypass must never set AD=1");
            assert!(has_address(&cd_resp, "192.0.2.66"));
        }

        // 2. Expired RRSIG (expiration in the past) -> Bogus (SERVFAIL, AD=0).
        {
            let hierarchy = Hierarchy::new();
            let rrset = vec![a("www.example", "192.0.2.80", 60)];
            let expired_sig = test_sign_rrset_with_validity(
                &rrset,
                &hierarchy.example.name,
                &hierarchy.example.key,
                &hierarchy.example.pair,
                2,
                hierarchy.now - 7200,
                hierarchy.now - 3600,
            );
            let mut answer = rrset;
            answer.push(expired_sig);
            hierarchy.answer("www.example", RecordType::A, answer);
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "expired RRSIG")
                .await;
        }

        // 3. Future-inception RRSIG (not yet valid) -> Bogus (SERVFAIL, AD=0).
        {
            let hierarchy = Hierarchy::new();
            let rrset = vec![a("www.example", "192.0.2.80", 60)];
            let future_sig = test_sign_rrset_with_validity(
                &rrset,
                &hierarchy.example.name,
                &hierarchy.example.key,
                &hierarchy.example.pair,
                2,
                hierarchy.now + 3600,
                hierarchy.now + 7200,
            );
            let mut answer = rrset;
            answer.push(future_sig);
            hierarchy.answer("www.example", RecordType::A, answer);
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "future-inception RRSIG")
                .await;
        }

        // 4. Stripped RRSIG in a signed zone -> Bogus (SERVFAIL, AD=0).
        {
            let hierarchy = Hierarchy::new();
            hierarchy.answer(
                "www.example",
                RecordType::A,
                vec![a("www.example", "192.0.2.80", 60)],
            );
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "stripped RRSIG")
                .await;
        }

        // 5. Broken DS->DNSKEY chain (corrupted DS digest) -> Bogus (SERVFAIL, AD=0).
        {
            let hierarchy = Hierarchy::new();
            let mut bad_ds = test_ds_record(&hierarchy.example.name, &hierarchy.example.key);
            if let RData::Raw { data, .. } = &mut bad_ds.rdata {
                *data.last_mut().unwrap() ^= 0xff;
            }
            hierarchy.answer(
                "example",
                RecordType::DS,
                hierarchy.signed(&[bad_ds], &hierarchy.root),
            );
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "broken DS digest")
                .await;
        }

        // 6. Revoked child KSK (REVOKE flag 0x0080 set) cannot authenticate zone -> Bogus.
        {
            let hierarchy = Hierarchy::new();
            let mut revoked_key = hierarchy.example.key.clone();
            revoked_key.flags |= 0x0080;
            let revoked_dnskey = test_dnskey_record(&hierarchy.example.name, &revoked_key);
            hierarchy.answer(
                "example",
                RecordType::DNSKEY,
                hierarchy.signed(&[revoked_dnskey], &hierarchy.example),
            );
            hierarchy
                .assert_fails_closed("www.example", RecordType::A, "revoked child KSK")
                .await;
        }

        // 7. Authenticated unsigned delegation remains Insecure (NOERROR, AD=0).
        {
            let hierarchy = Hierarchy::new();
            let insecure = hierarchy.resolve("x.unsigned", RecordType::A, false).await;
            assert_eq!(insecure.header.rcode, Rcode::NoError);
            assert!(!insecure.header.ad);
            assert!(has_address(&insecure, "192.0.2.99"));
        }
    }

    /// RFC 4035 section 5: the chain follows DS RRsets at zone cuts. A
    /// signed zone delegated across an empty non-terminal (a.b.example
    /// from example, with b.example an ENT) used to stop at the ENT and
    /// stay Indeterminate; now it validates with AD.
    #[tokio::test]
    async fn signed_zone_delegated_across_an_empty_non_terminal_is_secure() {
        let hierarchy = Hierarchy::new();
        let child = zone("a.b.example", 105);
        let ent_nsec = vec![test_nsec_record(
            "example",
            "a.b.example",
            &[2, 6, 46, 47, 48],
        )];
        hierarchy.nodata(
            "b.example",
            RecordType::DS,
            hierarchy.signed(&ent_nsec, &hierarchy.example),
        );
        let ds = vec![test_ds_record(&child.name, &child.key)];
        hierarchy.answer(
            "a.b.example",
            RecordType::DS,
            hierarchy.signed(&ds, &hierarchy.example),
        );
        let keys = vec![test_dnskey_record(&child.name, &child.key)];
        hierarchy.answer(
            "a.b.example",
            RecordType::DNSKEY,
            hierarchy.signed(&keys, &child),
        );
        let address = vec![a("www.a.b.example", "192.0.2.105", 60)];
        hierarchy.answer(
            "www.a.b.example",
            RecordType::A,
            hierarchy.signed(&address, &child),
        );

        let response = hierarchy
            .resolve("www.a.b.example", RecordType::A, false)
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(
            response.header.ad,
            "the chain crosses the ENT to the child DS"
        );
        assert!(has_address(&response, "192.0.2.105"));
    }

    /// DNSSEC-A-8, RFC 4035 section 5.3.3: the TTL of validated data is
    /// at most the RRSIG Original TTL and the time left before the
    /// signature expires, on the first answer and on a cache hit.
    #[tokio::test]
    async fn rfc4035_validated_ttl_is_capped_by_original_ttl_and_signature_expiration() {
        let hierarchy = Hierarchy::new();
        // Original TTL 300, served with TTL 86400.
        let signed = vec![a("www.example", "192.0.2.80", 300)];
        let mut answer = hierarchy.signed(&signed, &hierarchy.example);
        for record in &mut answer {
            record.ttl = 86_400;
        }
        hierarchy.answer("www.example", RecordType::A, answer);
        // Original TTL 3600, signature expiring in 120 seconds.
        let expiring = vec![a("short.example", "192.0.2.81", 3600)];
        let mut answer = expiring.clone();
        answer.push(test_sign_rrset_with_validity(
            &expiring,
            &hierarchy.example.name,
            &hierarchy.example.key,
            &hierarchy.example.pair,
            2,
            hierarchy.now - 600,
            hierarchy.now + 120,
        ));
        hierarchy.answer("short.example", RecordType::A, answer);

        let (forwarder, task) = hierarchy.serve().await;
        let resolver = hierarchy.resolver(forwarder, CacheStore::new(100, 0, 86_400, 300));
        for (qname, ceiling) in [("www.example", 300), ("short.example", 120)] {
            for pass in ["miss", "hit"] {
                let response = resolver
                    .resolve(&name(qname), RecordType::A, RecordClass::IN, false)
                    .await;
                assert_eq!(response.header.rcode, Rcode::NoError, "{qname} {pass}");
                assert!(response.header.ad, "{qname} {pass}");
                for record in &response.answers {
                    assert!(
                        record.ttl <= ceiling,
                        "{qname} {pass}: TTL {} above {ceiling}",
                        record.ttl
                    );
                }
            }
        }
        task.abort();
    }

    /// DNSSEC-A-8: a cached answer whose RRSIG has expired is fetched and
    /// validated again instead of answering SERVFAIL until its TTL ends.
    #[tokio::test]
    async fn cached_answer_with_an_expired_signature_is_refetched() {
        let hierarchy = Hierarchy::new();
        let (forwarder, task) = hierarchy.serve().await;
        let resolver = hierarchy.resolver(forwarder, CacheStore::new(100, 0, 86_400, 300));
        let stale_rrset = vec![a("www.example", "192.0.2.80", 3600)];
        let mut cached = Message::decode(&[0; 12]).unwrap();
        cached.header.qr = true;
        cached.answers = stale_rrset.clone();
        cached.answers.push(test_sign_rrset_with_validity(
            &stale_rrset,
            &hierarchy.example.name,
            &hierarchy.example.key,
            &hierarchy.example.pair,
            2,
            hierarchy.now - 1200,
            hierarchy.now - 600,
        ));
        cached.header.an_count = cached.answers.len() as u16;
        let key = CacheKey::new(name("www.example"), RecordType::A, RecordClass::IN);
        resolver.cache_response(&key, &cached, ValidationStatus::Secure, false);
        assert!(resolver.inner.cache.lookup(&key).is_some());

        let response = resolver
            .resolve_with_dnssec_ok(
                &name("www.example"),
                RecordType::A,
                RecordClass::IN,
                false,
                true,
            )
            .await;
        task.abort();
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.header.ad, "the refetched answer validates");
        // The served RRSIG is the fresh one, not the expired cached copy.
        let expirations: Vec<u32> = response
            .answers
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
                    RrsigData::from_rdata(data).map(|sig| sig.sig_expiration)
                }
                _ => None,
            })
            .collect();
        assert!(
            !expirations.is_empty()
                && expirations
                    .iter()
                    .all(|expiration| *expiration > hierarchy.now),
            "an expired cached signature is never served: {expirations:?}"
        );
    }

    /// DNSSEC-A-10, RFC 4035 section 4.7: serve-stale must not return
    /// data that was never validated (cached for a CD=1 client) to a
    /// client that did not set CD. A validated entry is still served.
    #[tokio::test]
    async fn serve_stale_never_returns_unvalidated_data_to_a_validating_client() {
        let hierarchy = Hierarchy::new();
        hierarchy.set(
            "forged.example",
            RecordType::A,
            Fixture {
                answers: vec![a("forged.example", "192.0.2.66", 60)],
                authority: vec![test_nsec_record(
                    "forged.example",
                    "www.example",
                    &[1, 46, 47],
                )],
                ..Fixture::default()
            },
        );
        let (forwarder, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        cache.set_stale_window(3600);
        let resolver = hierarchy.resolver(forwarder, cache.clone());

        // A CD=1 client caches the forged, unvalidated answer; a CD=0
        // client caches the genuine, validated one.
        let unchecked = resolver
            .resolve(
                &name("forged.example"),
                RecordType::A,
                RecordClass::IN,
                true,
            )
            .await;
        assert!(has_address(&unchecked, "192.0.2.66"));
        let validated = resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert!(validated.header.ad);

        // Both entries expire, and the upstream starts failing.
        for owner in ["forged.example", "www.example"] {
            let key = CacheKey::new(name(owner), RecordType::A, RecordClass::IN);
            let mut entry = (*cache.lookup_internal(&key).unwrap()).clone();
            entry.inserted_at = std::time::Instant::now() - Duration::from_secs(120);
            entry.wire = Default::default();
            cache.insert_preserving_ttl(key, entry);
            hierarchy.set(
                owner,
                RecordType::A,
                Fixture {
                    rcode: Some(Rcode::ServFail),
                    ..Fixture::default()
                },
            );
        }

        let forged = resolver
            .resolve(
                &name("forged.example"),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(forged.header.rcode, Rcode::ServFail);
        assert!(
            forged.answers.is_empty(),
            "unvalidated stale data must not be served"
        );

        let stale = resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        task.abort();
        assert_eq!(stale.header.rcode, Rcode::NoError);
        assert!(
            has_address(&stale, "192.0.2.80"),
            "validated stale data is served"
        );
    }

    /// REC-A-5, RFC 4035 section 4.7, the other serve-stale paths: the
    /// upstream stops answering (transport failure, not an RCODE), and a
    /// second query arrives inside the RFC 8767 recheck interval, where
    /// stale data is served without a refresh. A CD=0 client never gets
    /// the entry stored for a CD=1 client on either query; the validated
    /// entry is served stale, without AD.
    #[tokio::test]
    async fn serve_stale_with_a_dead_upstream_never_returns_unvalidated_data() {
        let hierarchy = Hierarchy::new();
        hierarchy.answer(
            "forged.example",
            RecordType::A,
            vec![a("forged.example", "192.0.2.66", 60)],
        );
        let (forwarder, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        cache.set_stale_window(3600);
        let mut resolver = hierarchy.resolver(forwarder, cache.clone());
        resolver
            .set_query_timeout(Duration::from_millis(300))
            .unwrap();

        let unchecked = resolver
            .resolve(
                &name("forged.example"),
                RecordType::A,
                RecordClass::IN,
                true,
            )
            .await;
        assert!(has_address(&unchecked, "192.0.2.66"));
        let validated = resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert!(validated.header.ad);

        for owner in ["forged.example", "www.example"] {
            let key = CacheKey::new(name(owner), RecordType::A, RecordClass::IN);
            let mut entry = (*cache.lookup_internal(&key).unwrap()).clone();
            entry.inserted_at = std::time::Instant::now() - Duration::from_secs(120);
            entry.wire = Default::default();
            entry.wire_without_dnssec = Default::default();
            cache.insert_preserving_ttl(key, entry);
        }
        // The upstream goes away: queries fail at the transport.
        task.abort();
        let _ = task.await;

        for attempt in ["first", "recheck interval"] {
            let forged = resolver
                .resolve(
                    &name("forged.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_eq!(forged.header.rcode, Rcode::ServFail, "{attempt}");
            assert!(
                !has_address(&forged, "192.0.2.66"),
                "{attempt}: unvalidated stale data must not be served"
            );

            let stale = resolver
                .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
                .await;
            assert_eq!(stale.header.rcode, Rcode::NoError, "{attempt}");
            assert!(has_address(&stale, "192.0.2.80"), "{attempt}");
            assert!(!stale.header.ad, "{attempt}: stale data carries no AD");
        }
    }

    /// REC-004 / A-12, RFC 4035 §5.3.1: an RRSIG signed by an ancestor zone
    /// must not validate RRsets across a known delegated zone cut, a child
    /// zone must not self-sign its own DS, and an ancestor must not sign a
    /// delegated child's SOA.
    #[tokio::test]
    async fn ancestor_signer_cannot_forge_rrset_across_delegated_zone_cut() {
        let hierarchy = Hierarchy::new();
        let child_zone = zone("child.example", 201);
        // Delegate child.example under example (signed DS + DNSKEY).
        let child_ds = vec![test_ds_record(&child_zone.name, &child_zone.key)];
        hierarchy.answer(
            "child.example",
            RecordType::DS,
            hierarchy.signed(&child_ds, &hierarchy.example),
        );
        hierarchy.answer(
            "child.example",
            RecordType::DNSKEY,
            hierarchy.signed(
                &[test_dnskey_record(&child_zone.name, &child_zone.key)],
                &child_zone,
            ),
        );
        // Forged A for www.child.example signed with example.'s key instead
        // of child.example.'s key.
        let forged_a = vec![a("www.child.example", "192.0.2.250", 60)];
        hierarchy.answer(
            "www.child.example",
            RecordType::A,
            hierarchy.signed(&forged_a, &hierarchy.example),
        );
        // Forged SOA for child.example signed with example.'s key.
        let forged_soa = vec![soa("child.example")];
        hierarchy.answer(
            "child.example",
            RecordType::SOA,
            hierarchy.signed(&forged_soa, &hierarchy.example),
        );

        let (server, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        let resolver = hierarchy.resolver(server, cache);

        // Populate child.example's authenticated zone keys so the cut is known.
        let child_keys = resolver
            .authenticated_zone_keys(&name("child.example"), hierarchy.now)
            .await
            .expect("child.example DS/DNSKEY chain authenticates");
        assert!(!child_keys.is_empty());

        // 1. Ancestor-signed A across the child.example zone cut is Bogus.
        let forged = resolver
            .resolve(
                &name("www.child.example"),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(
            forged.header.rcode,
            Rcode::ServFail,
            "ancestor signature across delegated zone cut must fail closed"
        );
        assert!(!forged.header.ad);
        let cd = resolver
            .resolve(
                &name("www.child.example"),
                RecordType::A,
                RecordClass::IN,
                true,
            )
            .await;
        assert_eq!(cd.header.rcode, Rcode::NoError);
        assert!(has_address(&cd, "192.0.2.250"));

        // 2. Ancestor-signed SOA for child.example is Bogus (owner != signer).
        let soa = resolver
            .resolve(
                &name("child.example"),
                RecordType::SOA,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(
            soa.header.rcode,
            Rcode::ServFail,
            "SOA signed by parent zone must be rejected"
        );

        // 3. Direct self-signed DS (owner == signer) is Bogus.
        let self_signed_ds_rrset = vec![test_ds_record(&child_zone.name, &child_zone.key)];
        let self_signed_ds_msg = Message {
            header: Header {
                id: 7,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 2,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name("child.example"),
                qtype: RecordType::DS,
                qclass: RecordClass::IN,
            }],
            answers: hierarchy.signed(&self_signed_ds_rrset, &child_zone),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        assert_eq!(
            resolver
                .validate_response(&name("child.example"), RecordType::DS, &self_signed_ds_msg)
                .await,
            ValidationStatus::Bogus,
            "child zone must not validate its own DS RRset"
        );

        task.abort();
    }

    /// REC-004: removing or changing the active trust anchors immediately
    /// invalidates cached Secure state without waiting for TTL expiry.
    #[tokio::test]
    async fn cached_secure_entry_loses_ad_when_trust_anchor_changes_or_is_removed() {
        let hierarchy = Hierarchy::new();
        let (server, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        let mut resolver = Resolver::new(
            cache.clone(),
            vec![server],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
            vec![test_root_anchor(&hierarchy.root.key)];

        let secure = resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(secure.header.rcode, Rcode::NoError);
        assert!(secure.header.ad, "initial lookup validates as Secure");

        // Case 1: trust anchor removed (empty trust anchors) on the same cache.
        let mut removed_anchor_resolver = Resolver::new(
            cache.clone(),
            vec![server],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        Arc::get_mut(&mut removed_anchor_resolver.inner)
            .unwrap()
            .trust_anchors = Vec::new();
        let after_removal = removed_anchor_resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(after_removal.header.rcode, Rcode::NoError);
        assert!(
            !after_removal.header.ad,
            "removing the trust anchor must clear AD on cached Secure entries immediately"
        );

        // Case 2: trust anchor rotated to a different key invalidates the
        // cached validation state, forcing revalidation (which fails with
        // the mismatched anchor).
        let (other_key, _) = test_dnskey_pair(209, 257);
        let mut rotated_resolver = Resolver::new(
            cache,
            vec![server],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        Arc::get_mut(&mut rotated_resolver.inner)
            .unwrap()
            .trust_anchors = vec![test_root_anchor(&other_key)];
        let after_rotation = rotated_resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(
            after_rotation.header.rcode,
            Rcode::ServFail,
            "rotating to a non-matching trust anchor must not reuse old Secure cache state"
        );
        assert!(!after_rotation.header.ad);

        task.abort();
    }

    /// REC-004, RFC 4035 §2.2/§5.5: an explicit QTYPE=RRSIG response carries
    /// no covered RRset to authenticate and must never set AD=1.
    #[tokio::test]
    async fn explicit_rrsig_query_never_sets_ad_bit() {
        let hierarchy = Hierarchy::new();
        let www = vec![a("www.example", "192.0.2.80", 60)];
        let sig = test_sign_rrset(
            &www,
            &hierarchy.example.name,
            &hierarchy.example.key,
            &hierarchy.example.pair,
            hierarchy.now,
        );
        hierarchy.answer("www.example", RecordType::RRSIG, vec![sig]);
        let (server, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        let resolver = hierarchy.resolver(server, cache);

        let response = resolver
            .resolve_with_dnssec_ok(
                &name("www.example"),
                RecordType::RRSIG,
                RecordClass::IN,
                false,
                true,
            )
            .await;
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(
            !response.header.ad,
            "RRSIG-only response to explicit RRSIG query must never set AD"
        );
        assert!(
            response
                .answers
                .iter()
                .any(|rr| rr.rtype == RecordType::RRSIG)
        );
        task.abort();
    }

    /// REC-003 / A-21, RFC 2308 §7: repeated queries after SERVFAIL are
    /// answered from the bounded failure cache without hammering upstream,
    /// and recover once the failure TTL expires or the cache is flushed.
    #[tokio::test]
    async fn rfc2308_failure_cache_suppresses_repeated_servfail_and_recovers_after_ttl() {
        use std::sync::atomic::Ordering;
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let server_calls = Arc::clone(&calls);
        let server_fail = Arc::clone(&fail_mode);
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            loop {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                server_calls.fetch_add(1, Ordering::SeqCst);
                let req = Message::decode(&packet[..len]).unwrap();
                let q = req.questions[0].clone();
                let failing = server_fail.load(Ordering::SeqCst);
                let answers = if failing {
                    Vec::new()
                } else {
                    vec![a(&q.name.to_dotted(), "192.0.2.210", 60)]
                };
                let reply = Message {
                    header: Header {
                        id: req.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: req.header.rd,
                        ra: true,
                        ad: false,
                        cd: req.header.cd,
                        rcode: if failing {
                            Rcode::ServFail
                        } else {
                            Rcode::NoError
                        },
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: vec![q],
                    answers,
                    authority: Vec::new(),
                    additional: Vec::new(),
                    edns: None,
                };
                upstream.send_to(&reply.encode(), peer).await.unwrap();
            }
        });

        let cache = CacheStore::new(64, 0, 3600, 300);
        let mut resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        Arc::get_mut(&mut resolver.inner).unwrap().failure_cache_ttl = Duration::from_millis(80);
        let target = name("flaky.example");

        let first = resolver
            .resolve(&target, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(first.header.rcode, Rcode::ServFail);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let cached_fail = resolver
            .resolve(&target, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(cached_fail.header.rcode, Rcode::ServFail);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "failure cache must suppress immediate upstream retry"
        );

        // Cache flush clears the failure cache immediately.
        fail_mode.store(false, Ordering::SeqCst);
        cache.flush();
        let recovered_via_flush = resolver
            .resolve(&target, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(recovered_via_flush.header.rcode, Rcode::NoError);
        assert!(has_address(&recovered_via_flush, "192.0.2.210"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Now verify TTL-based expiry recovery on a second name.
        let target2 = name("flaky2.example");
        fail_mode.store(true, Ordering::SeqCst);
        let fail2 = resolver
            .resolve(&target2, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(fail2.header.rcode, Rcode::ServFail);
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        fail_mode.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let recovered_via_ttl = resolver
            .resolve(&target2, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(recovered_via_ttl.header.rcode, Rcode::NoError);
        assert!(has_address(&recovered_via_ttl, "192.0.2.210"));
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        task.abort();
    }

    /// REC-007, RFC 8767 §§4-6: after serving stale during an upstream
    /// outage, recovery refreshes the cache with fresh data and TTL.
    #[tokio::test]
    async fn rfc8767_stale_recovers_when_upstream_returns_fresh_data() {
        use std::sync::atomic::Ordering;
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_healthy = Arc::clone(&healthy);
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            loop {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let req = Message::decode(&packet[..len]).unwrap();
                let q = req.questions[0].clone();
                let is_healthy = server_healthy.load(Ordering::SeqCst);
                let answers = if is_healthy {
                    vec![a(&q.name.to_dotted(), "192.0.2.222", 120)]
                } else {
                    Vec::new()
                };
                let reply = Message {
                    header: Header {
                        id: req.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: req.header.rd,
                        ra: true,
                        ad: false,
                        cd: req.header.cd,
                        rcode: if is_healthy {
                            Rcode::NoError
                        } else {
                            Rcode::ServFail
                        },
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: vec![q],
                    answers,
                    authority: Vec::new(),
                    additional: Vec::new(),
                    edns: None,
                };
                upstream.send_to(&reply.encode(), peer).await.unwrap();
            }
        });

        let cache = CacheStore::new(64, 0, 3600, 300);
        cache.set_stale_window(300);
        let target = name("recover.example");
        let mut expired_entry = CacheEntry::new(
            vec![a("recover.example", "192.0.2.111", 60)],
            Vec::new(),
            Vec::new(),
            60,
            false,
            Rcode::NoError,
        );
        expired_entry.inserted_at = std::time::Instant::now() - Duration::from_secs(75);
        cache.insert_preserving_ttl(
            CacheKey::new(target.clone(), RecordType::A, RecordClass::IN),
            expired_entry,
        );

        let resolver = Resolver::new(
            cache,
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        // Outage: serves stale IP 192.0.2.111 with clamped TTL 30.
        let during_outage = resolver
            .resolve(&target, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(during_outage.header.rcode, Rcode::NoError);
        assert!(has_address(&during_outage, "192.0.2.111"));
        assert_eq!(during_outage.answers[0].ttl, 30);

        // Upstream recovers and the recheck window passes: fresh data replaces stale.
        healthy.store(true, Ordering::SeqCst);
        resolver
            .inner
            .stale_refresh_rechecks
            .lock()
            .unwrap()
            .clear();
        let recovered = resolver
            .resolve(&target, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(recovered.header.rcode, Rcode::NoError);
        assert!(has_address(&recovered, "192.0.2.222"));
        assert!(recovered.answers[0].ttl > 30);

        task.abort();
    }

    /// Make a cached entry expire `secs` seconds ago.
    fn expire(cache: &CacheStore, owner: &str, rtype: RecordType, secs: u64) {
        let key = CacheKey::new(name(owner), rtype, RecordClass::IN);
        let mut entry = (*cache.lookup_internal(&key).unwrap()).clone();
        let age = Duration::from_secs(u64::from(entry.original_ttl) + secs);
        entry.inserted_at = std::time::Instant::now() - age;
        entry.wire = Default::default();
        entry.wire_without_dnssec = Default::default();
        cache.insert_preserving_ttl(key, entry);
    }

    fn cache_answer(cache: &CacheStore, owner: &str, rtype: RecordType, answer: ResourceRecord) {
        cache.insert_preserving_ttl(
            CacheKey::new(name(owner), rtype, RecordClass::IN),
            CacheEntry::new(vec![answer], vec![], vec![], 60, false, Rcode::NoError),
        );
    }

    /// RFC 8767 §7: expired data is for failed refreshes. Clients that arrive
    /// while another one's refresh runs wait for it too, and share its query.
    #[tokio::test]
    async fn rfc8767_clients_wait_for_a_running_refresh() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            loop {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut reply = Message::decode(&packet[..len]).unwrap();
                reply.header.qr = true;
                reply.answers = vec![a("busy.example", "192.0.2.2", 60)];
                reply.header.an_count = 1;
                tokio::time::sleep(Duration::from_millis(200)).await;
                upstream.send_to(&reply.encode(), peer).await.unwrap();
            }
        });
        let cache = CacheStore::new(64, 0, 3600, 300);
        cache.set_stale_window(300);
        cache_answer(
            &cache,
            "busy.example",
            RecordType::A,
            a("busy.example", "192.0.2.1", 60),
        );
        expire(&cache, "busy.example", RecordType::A, 5);
        let mut resolver = Resolver::new(
            cache.clone(),
            vec![address],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let busy = name("busy.example");
        let ask = |resolver: &Resolver| {
            let (resolver, busy) = (resolver.clone(), busy.clone());
            async move {
                resolver
                    .resolve(&busy, RecordType::A, RecordClass::IN, false)
                    .await
            }
        };
        let answers = tokio::join!(ask(&resolver), ask(&resolver), ask(&resolver));
        for answer in [answers.0, answers.1, answers.2] {
            assert!(has_address(&answer, "192.0.2.2"), "{answer:?}");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A shorter client response timer gives the expired data sooner.
        resolver = Resolver::new(
            cache.clone(),
            vec![address],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        resolver
            .set_stale_response_timeout(Duration::from_millis(50))
            .unwrap();
        expire(&cache, "busy.example", RecordType::A, 5);
        let answers = tokio::join!(ask(&resolver), ask(&resolver));
        assert_eq!(
            (answers.0.answers[0].ttl, answers.1.answers[0].ttl),
            (30, 30)
        );
        task.abort();
    }

    /// RFC 8767 §7: after a name became an alias, its older address is not
    /// served for a type that was not asked since.
    #[tokio::test]
    async fn rfc8767_newer_alias_replaces_older_stale_data() {
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        for alias_is_newer in [true, false] {
            let cache = CacheStore::new(64, 0, 3600, 300);
            cache.set_stale_window(3600);
            cache_answer(
                &cache,
                "moved.example",
                RecordType::A,
                a("moved.example", "192.0.2.1", 60),
            );
            let mut alias = a("moved.example", "192.0.2.1", 60);
            alias.rtype = RecordType::CNAME;
            alias.rdata = RData::CNAME(name("new.example"));
            cache_answer(&cache, "moved.example", RecordType::AAAA, alias);
            let (address_age, alias_age) = if alias_is_newer { (90, 5) } else { (5, 90) };
            expire(&cache, "moved.example", RecordType::A, address_age);
            expire(&cache, "moved.example", RecordType::AAAA, alias_age);
            let mut resolver = Resolver::new(
                cache,
                vec![address],
                5,
                DnssecValidator::new(false),
                false,
                30,
            );
            resolver
                .set_query_timeout(Duration::from_millis(200))
                .unwrap();
            let answer = resolver
                .resolve(
                    &name("moved.example"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                )
                .await;
            assert_eq!(has_address(&answer, "192.0.2.1"), !alias_is_newer);
        }
    }

    /// New data that fails validation is a failed refresh: the first client
    /// gets the expired data that was valid, like the next ones.
    #[tokio::test]
    async fn rfc8767_bogus_refresh_serves_the_validated_stale_answer() {
        let hierarchy = Hierarchy::new();
        let (forwarder, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        cache.set_stale_window(3600);
        let resolver = hierarchy.resolver(forwarder, cache.clone());
        let www = name("www.example");
        let ask = || resolver.resolve(&www, RecordType::A, RecordClass::IN, false);
        assert!(ask().await.header.ad);
        expire(&cache, "www.example", RecordType::A, 5);
        hierarchy.answer(
            "www.example",
            RecordType::A,
            vec![a("www.example", "192.0.2.66", 60)],
        );
        for attempt in ["first", "recheck interval"] {
            let answer = ask().await;
            assert_eq!(answer.header.rcode, Rcode::NoError, "{attempt}");
            assert!(has_address(&answer, "192.0.2.80"), "{attempt}");
            assert!(!has_address(&answer, "192.0.2.66"), "{attempt}");
            assert!(!answer.header.ad, "{attempt}");
        }
        task.abort();
    }

    /// Security audit Finding #2: best-effort SVCB additional lookups or
    /// local shared outbound-budget exhaustion must never poison the
    /// global RFC 2308 §7 failure cache for victim domains.
    #[tokio::test]
    async fn svcb_budget_exhaustion_cannot_poison_failure_cache_for_victim_domains() {
        use std::sync::atomic::Ordering;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let victim_hits = Arc::new(AtomicUsize::new(0));
        let server_victim_hits = Arc::clone(&victim_hits);
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            loop {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                let req = Message::decode(&packet[..len]).unwrap();
                let q = req.questions[0].clone();
                let asked = q.name.to_dotted();
                let (rcode, answers) = if asked == "victim.example." {
                    server_victim_hits.fetch_add(1, Ordering::SeqCst);
                    (Rcode::NoError, vec![a("victim.example", "192.0.2.199", 60)])
                } else {
                    (Rcode::ServFail, Vec::new())
                };
                let reply = Message {
                    header: Header {
                        id: req.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: false,
                        tc: false,
                        rd: req.header.rd,
                        ra: true,
                        ad: false,
                        cd: req.header.cd,
                        rcode,
                        qd_count: 1,
                        an_count: answers.len() as u16,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    questions: vec![q],
                    answers,
                    authority: Vec::new(),
                    additional: Vec::new(),
                    edns: None,
                };
                upstream.send_to(&reply.encode(), peer).await.unwrap();
            }
        });

        let cache = CacheStore::new(64, 0, 3600, 300);
        let resolver = Resolver::new(
            cache,
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );

        // Simulate an HTTPS additional lookup failing under SUPPRESS_FAILURE_CACHE.
        let mut svcb_response = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name("evil.example"),
                qtype: RecordType::HTTPS,
                qclass: RecordClass::IN,
            }],
            answers: vec![ResourceRecord {
                name: name("evil.example"),
                rtype: RecordType::HTTPS,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::HTTPS(crate::protocol::rdata::SvcbData {
                    priority: 1,
                    target: name("fail-target.example"),
                    params: Vec::new(),
                }),
            }],
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        resolver
            .add_svcb_service_addresses(&mut svcb_response, RecordType::HTTPS, false, false)
            .await;
        assert!(
            !resolver.lookup_failure_cache(&CacheKey::new(
                name("fail-target.example"),
                RecordType::A,
                RecordClass::IN
            )),
            "best-effort SVCB target lookup must not populate failure_cache"
        );

        // Simulate exhausted shared outbound budget on iterative resolver:
        // victim.example fails locally with budget error and must NOT be
        // written to failure_cache.
        let iter_resolver = Resolver::new(
            CacheStore::new(64, 0, 3600, 300),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let exhausted_budget = Arc::new(AtomicUsize::new(100));
        let _ = crate::resolver::iterator::with_shared_outbound_query_budget(
            exhausted_budget,
            iter_resolver.resolve_with_shared_budget(
                &name("victim.example"),
                RecordType::A,
                RecordClass::IN,
                false,
                false,
            ),
        )
        .await;
        assert!(
            !iter_resolver.lookup_failure_cache(&CacheKey::new(
                name("victim.example"),
                RecordType::A,
                RecordClass::IN
            )),
            "local outbound budget exhaustion must not poison failure_cache"
        );

        // Normal client query for victim.example succeeds.
        let ok = resolver
            .resolve(
                &name("victim.example"),
                RecordType::A,
                RecordClass::IN,
                false,
            )
            .await;
        assert_eq!(ok.header.rcode, Rcode::NoError);
        assert!(has_address(&ok, "192.0.2.199"));
        assert_eq!(victim_hits.load(Ordering::SeqCst), 1);

        task.abort();
    }

    /// Security audit Finding #3 & #9: rotating trust anchors invalidates
    /// `dnssec_keys`, cached Secure entries, and serve-stale eligibility
    /// on the same Resolver instance without requiring a manual flush.
    #[tokio::test]
    async fn dnssec_keys_and_stale_entries_invalidate_on_trust_anchor_rotation() {
        let hierarchy = Hierarchy::new();
        let (server, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        cache.set_stale_window(300);
        let mut resolver = Resolver::new(
            cache.clone(),
            vec![server],
            16,
            DnssecValidator::new(true),
            false,
            30,
        );
        Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
            vec![test_root_anchor(&hierarchy.root.key)];

        // Populate both answer cache and dnssec_keys under the initial anchor.
        let initial = resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(initial.header.rcode, Rcode::NoError);
        assert!(initial.header.ad);
        assert!(resolver.cached_zone_keys(&DnsName::root()).await.is_some());
        assert!(resolver.cached_zone_keys(&name("example")).await.is_some());

        // Rotate trust_anchors in place on the SAME Resolver instance (so
        // dnssec_keys still holds the old root & example entries).
        let (other_key, _) = test_dnskey_pair(211, 257);
        Arc::get_mut(&mut resolver.inner).unwrap().trust_anchors =
            vec![test_root_anchor(&other_key)];

        assert!(
            resolver.cached_zone_keys(&DnsName::root()).await.is_none(),
            "rotating trust anchors must invalidate cached root dnssec_keys"
        );
        assert!(
            resolver.cached_zone_keys(&name("example")).await.is_none(),
            "rotating trust anchors must invalidate cached child dnssec_keys"
        );

        // Re-resolving must fail closed (SERVFAIL) rather than reusing old
        // dnssec_keys or old Secure cache state.
        let after_rotation = resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(after_rotation.header.rcode, Rcode::ServFail);
        assert!(!after_rotation.header.ad);

        // Even if the entry expires into serve-stale and upstream dies,
        // stale data validated under the old anchor must not be served.
        let key = CacheKey::new(name("www.example"), RecordType::A, RecordClass::IN);
        let mut entry = (*cache.lookup_internal(&key).unwrap()).clone();
        entry.inserted_at = std::time::Instant::now() - Duration::from_secs(120);
        entry.wire = Default::default();
        entry.wire_without_dnssec = Default::default();
        cache.insert_preserving_ttl(key, entry);
        task.abort();
        let _ = task.await;

        let stale_after_rotation = resolver
            .resolve(&name("www.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(
            stale_after_rotation.header.rcode,
            Rcode::ServFail,
            "serve-stale must not serve data validated only under a rotated trust anchor"
        );
    }

    /// Security audit Finding #4: RFC 4035 §2.3 parent-signed delegation
    /// NSEC (`NS` present, `SOA` absent) must remain Secure even after the
    /// delegated child zone cut is cached in `dnssec_keys` / `delegation_cache`.
    #[tokio::test]
    async fn parent_signed_delegation_nsec_remains_secure_after_child_cut_is_cached() {
        let hierarchy = Hierarchy::new();
        let child_zone = zone("child.example", 212);
        let child_ds = vec![test_ds_record(&child_zone.name, &child_zone.key)];
        hierarchy.answer(
            "child.example",
            RecordType::DS,
            hierarchy.signed(&child_ds, &hierarchy.example),
        );
        hierarchy.answer(
            "child.example",
            RecordType::DNSKEY,
            hierarchy.signed(
                &[test_dnskey_record(&child_zone.name, &child_zone.key)],
                &child_zone,
            ),
        );
        // Valid NXDOMAIN in example. for d.example. whose covering NSEC is
        // the parent-signed delegation NSEC at child.example. (NS DS RRSIG NSEC).
        let delegation_nsec = vec![test_nsec_record(
            "child.example",
            "www.example",
            &[2, 43, 46, 47],
        )];
        let apex_nsec = vec![test_nsec_record(
            "example",
            "child.example",
            &[2, 6, 46, 47, 48],
        )];
        let mut auth = hierarchy.signed(&[soa("example")], &hierarchy.example);
        auth.extend(hierarchy.signed(&delegation_nsec, &hierarchy.example));
        auth.extend(hierarchy.signed(&apex_nsec, &hierarchy.example));
        hierarchy.nxdomain("d.example", RecordType::A, auth);

        let (server, task) = hierarchy.serve().await;
        let cache = CacheStore::new(100, 0, 3600, 300);
        let resolver = hierarchy.resolver(server, cache);

        // Cache child.example in dnssec_keys first.
        let keys = resolver
            .authenticated_zone_keys(&name("child.example"), hierarchy.now)
            .await
            .expect("child.example authenticates");
        assert!(!keys.is_empty());

        let nx = resolver
            .resolve(&name("d.example"), RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(
            nx.header.rcode,
            Rcode::NxDomain,
            "parent-signed delegation NSEC must validate as Secure after child cut is cached"
        );
        assert!(nx.header.ad);

        task.abort();
    }

    /// Security audit Finding #8: zero-capacity cache disables failure
    /// caching, and per-name `flush_name` clears failure cache entries.
    #[tokio::test]
    async fn zero_capacity_cache_disables_failure_cache_and_name_flush_clears_it() {
        let zero_cache = CacheStore::new(0, 0, 3600, 300);
        let zero_resolver = Resolver::new(
            zero_cache,
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let key = CacheKey::new(name("nocache.example"), RecordType::A, RecordClass::IN);
        zero_resolver.record_failure_cache(&key);
        assert!(
            !zero_resolver.lookup_failure_cache(&key),
            "zero-capacity cache must disable failure_cache admission"
        );

        let cache = CacheStore::new(64, 0, 3600, 300);
        let resolver = Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        resolver.record_failure_cache(&key);
        assert!(resolver.lookup_failure_cache(&key));
        cache.flush_name(&name("nocache.example"));
        resolver.sync_cache_flush_epoch().await;
        assert!(
            !resolver.lookup_failure_cache(&key),
            "per-name flush_name must synchronize and clear failure_cache"
        );
    }
}

/// Cache hits on validated data (issues #47, #66, #70): a hit uses the
/// validation state established on the miss, keeps the NSEC proof, and
/// sends nothing upstream; a cached NXDOMAIN cuts its subtree (RFC 8020).
///
/// One hermetic authoritative server on loopback answers for every zone
/// (AA set), so the same fixture serves as forwarder or as the only root
/// hint:
///   .              signed, trust anchor
///   test.          signed, DS at the root; NSEC chain
///                  test -> unsigned.test -> *.wild.test -> www.test -> test
///   unsigned.test. insecure delegation (test.-signed NSEC, no DS bit)
///   www.test. A    signed
///   *.wild.test. A signed wildcard, expanded for any name below wild.test
///   nx.test.       NXDOMAIN for itself and every descendant
mod validated_cache {
    use super::*;
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rdata::SoaData;
    use std::sync::atomic::Ordering;
    use tokio::net::UdpSocket;

    #[derive(Clone, Default)]
    struct Reply {
        rcode: Option<Rcode>,
        answers: Vec<ResourceRecord>,
        authority: Vec<ResourceRecord>,
    }

    fn name(text: &str) -> DnsName {
        DnsName::from_str(text).unwrap()
    }

    fn a(owner: &str, address: &str) -> ResourceRecord {
        ResourceRecord {
            name: name(owner),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(address.parse().unwrap()),
        }
    }

    fn soa(zone: &str) -> ResourceRecord {
        ResourceRecord {
            name: name(zone),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::SOA(SoaData {
                mname: name(&format!("ns.{zone}")),
                rname: name(&format!("hostmaster.{zone}")),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 60,
            }),
        }
    }

    struct Fixture {
        replies: HashMap<(DnsName, RecordType), Reply>,
        nxdomain: Reply,
        wildcard: Reply,
        root_key: DnskeyData,
        log: Arc<std::sync::Mutex<Vec<(String, RecordType)>>>,
        count: Arc<AtomicUsize>,
    }

    impl Fixture {
        fn new() -> Self {
            let now = unix_time().unwrap();
            let root = DnsName::root();
            let test = name("test");
            let (root_key, root_pair) = test_dnskey_pair(211, 257);
            let (test_key, test_pair) = test_dnskey_pair(212, 257);
            let root_signed = |rrset: Vec<ResourceRecord>| {
                let mut records = rrset.clone();
                records.push(test_sign_rrset(&rrset, &root, &root_key, &root_pair, now));
                records
            };
            let test_signed = |rrset: Vec<ResourceRecord>| {
                let mut records = rrset.clone();
                records.push(test_sign_rrset(&rrset, &test, &test_key, &test_pair, now));
                records
            };
            let mut replies = HashMap::new();
            let mut answer = |owner: &str, qtype, answers| {
                replies.insert(
                    (name(owner), qtype),
                    Reply {
                        answers,
                        ..Reply::default()
                    },
                );
            };
            answer(
                ".",
                RecordType::DNSKEY,
                root_signed(vec![test_dnskey_record(&root, &root_key)]),
            );
            answer(
                "test",
                RecordType::DS,
                root_signed(vec![test_ds_record(&test, &test_key)]),
            );
            answer(
                "test",
                RecordType::DNSKEY,
                test_signed(vec![test_dnskey_record(&test, &test_key)]),
            );
            answer(
                "www.test",
                RecordType::A,
                test_signed(vec![a("www.test", "192.0.2.80")]),
            );
            answer(
                "cd.test",
                RecordType::A,
                test_signed(vec![a("cd.test", "192.0.2.81")]),
            );
            for owner in ["unsigned.test", "a.b.unsigned.test"] {
                answer(owner, RecordType::A, vec![a(owner, "192.0.2.90")]);
            }
            let apex_nsec = test_signed(vec![test_nsec_record(
                "test",
                "unsigned.test",
                &[2, 6, 46, 47, 48],
            )]);
            let delegation_nsec = test_signed(vec![test_nsec_record(
                "unsigned.test",
                "*.wild.test",
                &[2, 46, 47],
            )]);
            let wildcard_nsec = test_signed(vec![test_nsec_record(
                "*.wild.test",
                "www.test",
                &[1, 46, 47],
            )]);
            // RFC 4035 section 5.2: unsigned.test. is a delegation (NS)
            // without DS.
            let mut ds_denial = test_signed(vec![soa("test")]);
            ds_denial.extend(delegation_nsec);
            replies.insert(
                (name("unsigned.test"), RecordType::DS),
                Reply {
                    authority: ds_denial,
                    ..Reply::default()
                },
            );
            // test. has no A RRset (NODATA, for minimised queries).
            let mut apex_nodata = test_signed(vec![soa("test")]);
            apex_nodata.extend(apex_nsec.clone());
            replies.insert(
                (test.clone(), RecordType::A),
                Reply {
                    authority: apex_nodata,
                    ..Reply::default()
                },
            );
            // NXDOMAIN at and below nx.test.: test. -> unsigned.test.
            // covers nx.test. (and every descendant) and *.test.
            let mut nxdomain_authority = test_signed(vec![soa("test")]);
            nxdomain_authority.extend(apex_nsec);
            let nxdomain = Reply {
                rcode: Some(Rcode::NxDomain),
                authority: nxdomain_authority,
                ..Reply::default()
            };
            // *.wild.test. -> www.test. covers the next closer name of
            // any expansion below wild.test.
            let wildcard_rrset = vec![a("*.wild.test", "192.0.2.70")];
            let wildcard_signature =
                test_sign_rrset_with_labels(&wildcard_rrset, &test, &test_key, &test_pair, now, 2);
            let wildcard = Reply {
                answers: vec![wildcard_rrset[0].clone(), wildcard_signature],
                authority: wildcard_nsec,
                ..Reply::default()
            };
            Self {
                replies,
                nxdomain,
                wildcard,
                root_key,
                log: Arc::new(std::sync::Mutex::new(Vec::new())),
                count: Arc::new(AtomicUsize::new(0)),
            }
        }

        /// Serve the zones. With `honor_do`, a query without DO gets no
        /// RRSIG or NSEC records, as from a real authoritative server.
        async fn serve(&self, honor_do: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap();
            let replies = self.replies.clone();
            let nxdomain = self.nxdomain.clone();
            let wildcard = self.wildcard.clone();
            let log = self.log.clone();
            let count = self.count.clone();
            let task = tokio::spawn(async move {
                let mut packet = [0u8; 4096];
                loop {
                    let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                    let query = Message::decode(&packet[..length]).unwrap();
                    let question = query.questions.first().unwrap().clone();
                    count.fetch_add(1, Ordering::Relaxed);
                    log.lock()
                        .unwrap()
                        .push((question.name.to_dotted(), question.qtype));
                    let mut reply = if let Some(reply) =
                        replies.get(&(question.name.clone(), question.qtype))
                    {
                        reply.clone()
                    } else if question.name.is_subdomain_of(&name("nx.test")) {
                        nxdomain.clone()
                    } else if question.name.is_subdomain_of(&name("wild.test"))
                        && question.name != name("wild.test")
                        && question.qtype == RecordType::A
                    {
                        let mut reply = wildcard.clone();
                        for record in &mut reply.answers {
                            record.name = question.name.clone();
                        }
                        reply
                    } else {
                        Reply::default()
                    };
                    if honor_do && !query.edns.as_ref().is_some_and(|opt| opt.dnssec_ok) {
                        for section in [&mut reply.answers, &mut reply.authority] {
                            section.retain(|record| {
                                !matches!(record.rtype, RecordType::RRSIG | RecordType::NSEC)
                            });
                        }
                    }
                    let response = Message {
                        header: Header {
                            id: query.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: true,
                            tc: false,
                            rd: query.header.rd,
                            ra: true,
                            ad: false,
                            cd: query.header.cd,
                            rcode: reply.rcode.unwrap_or(Rcode::NoError),
                            qd_count: 1,
                            an_count: reply.answers.len() as u16,
                            ns_count: reply.authority.len() as u16,
                            ar_count: 0,
                        },
                        questions: vec![question],
                        answers: reply.answers,
                        authority: reply.authority,
                        additional: vec![],
                        edns: None,
                    };
                    udp.send_to(&response.encode(), peer).await.unwrap();
                }
            });
            (address, task)
        }

        fn resolver(
            &self,
            server: SocketAddr,
            iterative: bool,
            qname_minimization: bool,
            validating: bool,
        ) -> Resolver {
            let forwarders = if iterative { vec![] } else { vec![server] };
            let mut resolver = Resolver::new(
                CacheStore::new(1000, 0, 3600, 300),
                forwarders,
                16,
                DnssecValidator::new(validating),
                qname_minimization,
                30,
            );
            let inner = Arc::get_mut(&mut resolver.inner).unwrap();
            inner.trust_anchors = vec![test_root_anchor(&self.root_key)];
            if iterative {
                inner.root_hints = vec![server];
            }
            resolver
        }

        fn upstream_queries(&self) -> usize {
            self.count.load(Ordering::Relaxed)
        }

        fn take_log(&self) -> Vec<(String, RecordType)> {
            std::mem::take(&mut *self.log.lock().unwrap())
        }
    }

    async fn resolve_do(resolver: &Resolver, qname: &str, qtype: RecordType) -> Message {
        resolver
            .resolve_with_dnssec_ok(&name(qname), qtype, RecordClass::IN, false, true)
            .await
    }

    fn has_type(records: &[ResourceRecord], rtype: RecordType) -> bool {
        records.iter().any(|record| record.rtype == rtype)
    }

    /// The names of the scenario, the answer each must get, and whether
    /// a DO=1 answer carries an NSEC proof in the authority section.
    const NAMES: [(&str, Rcode, bool, bool); 5] = [
        // (qname, rcode, AD, NSEC proof)
        ("unsigned.test", Rcode::NoError, false, false),
        ("a.b.unsigned.test", Rcode::NoError, false, false),
        ("www.test", Rcode::NoError, true, false),
        ("host.wild.test", Rcode::NoError, true, true),
        ("nx.test", Rcode::NxDomain, true, true),
    ];

    fn assert_answer(response: &Message, expected: (&str, Rcode, bool, bool), label: &str) {
        let (qname, rcode, ad, proof) = expected;
        assert_eq!(
            response.header.rcode, rcode,
            "{label} {qname}: {response:?}"
        );
        assert_eq!(response.header.ad, ad, "{label} {qname}: AD");
        if proof {
            assert!(
                has_type(&response.authority, RecordType::NSEC)
                    && has_type(&response.authority, RecordType::RRSIG),
                "{label} {qname}: a DO=1 answer carries its signed NSEC proof: {:?}",
                response.authority
            );
        }
    }

    /// DNSSEC-A-9 and the cost measured in issue #47: with DO=1 and
    /// CD=0, a cache hit on a validated answer (Secure, wildcard,
    /// NXDOMAIN, or below an insecure delegation proven by a signed NSEC
    /// DS denial) sends no upstream query and keeps its AD state and its
    /// proof. Forwarding and iterative modes.
    #[tokio::test]
    async fn warm_cache_hits_on_validated_answers_send_no_upstream_query() {
        let fixture = Fixture::new();
        let (server, task) = fixture.serve(false).await;
        for iterative in [false, true] {
            let mode = if iterative { "iterative" } else { "forwarding" };
            let resolver = fixture.resolver(server, iterative, false, true);
            for expected in NAMES {
                let primed = resolve_do(&resolver, expected.0, RecordType::A).await;
                assert_answer(&primed, expected, &format!("{mode} miss"));
            }
            fixture.take_log();
            let before = fixture.upstream_queries();
            for round in 0..5 {
                for expected in NAMES {
                    let hit = resolve_do(&resolver, expected.0, RecordType::A).await;
                    assert_answer(&hit, expected, &format!("{mode} hit {round}"));
                }
            }
            assert_eq!(
                fixture.upstream_queries() - before,
                0,
                "{mode}: warm hits sent upstream queries: {:?}",
                fixture.take_log()
            );
        }
        task.abort();
    }

    /// REC-002 gap: an RD=0 query answered from a validated cache entry
    /// sends nothing upstream, even when the DNSSEC keys that validated
    /// it are no longer in the key cache. An entry stored for a CD=1
    /// client has no validation state, so a validating RD=0 client gets
    /// REFUSED (as for a miss), also without an upstream query.
    #[tokio::test]
    async fn rd_clear_hits_on_validated_answers_send_no_upstream_query() {
        let fixture = Fixture::new();
        let (server, task) = fixture.serve(false).await;
        for iterative in [false, true] {
            let mode = if iterative { "iterative" } else { "forwarding" };
            let resolver = fixture.resolver(server, iterative, false, true);
            for expected in NAMES {
                resolve_do(&resolver, expected.0, RecordType::A).await;
            }
            // Stored for a CD=1, DO=0 client (CD=1 with DO=1 bypasses
            // the cache): never validated.
            let unchecked = resolver
                .resolve_with_dnssec_ok(
                    &name("cd.test"),
                    RecordType::A,
                    RecordClass::IN,
                    true,
                    false,
                )
                .await;
            assert_eq!(unchecked.header.rcode, Rcode::NoError, "{mode}");
            assert!(!unchecked.header.ad, "{mode}");
            resolver.inner.dnssec_keys.write().await.clear();
            fixture.take_log();
            let before = fixture.upstream_queries();
            for expected in NAMES {
                let hit = resolver
                    .resolve_without_recursion(
                        &name(expected.0),
                        RecordType::A,
                        RecordClass::IN,
                        false,
                        true,
                    )
                    .await;
                assert_answer(&hit, expected, &format!("{mode} RD=0"));
            }
            let unvalidated = resolver
                .resolve_without_recursion(
                    &name("cd.test"),
                    RecordType::A,
                    RecordClass::IN,
                    false,
                    true,
                )
                .await;
            assert_eq!(unvalidated.header.rcode, Rcode::Refused, "{mode}");
            assert!(unvalidated.answers.is_empty(), "{mode}");
            assert_eq!(
                fixture.upstream_queries() - before,
                0,
                "{mode}: RD=0 hits sent upstream queries: {:?}",
                fixture.take_log()
            );
        }
        task.abort();
    }

    /// REC-A-12, RFC 8020 section 2: a cached, validated NXDOMAIN makes
    /// every name below it NXDOMAIN without an upstream query, whatever
    /// the QTYPE, with the AD state and proof of the cached denial.
    /// Forwarding (the client asked the cut name itself) and iterative
    /// with QNAME minimisation (the minimised query found the cut).
    #[tokio::test]
    async fn rfc8020_validated_nxdomain_cuts_its_subtree() {
        let fixture = Fixture::new();
        let (server, task) = fixture.serve(false).await;
        for (iterative, first) in [(false, "nx.test"), (true, "x.nx.test")] {
            let mode = if iterative { "iterative" } else { "forwarding" };
            let resolver = fixture.resolver(server, iterative, iterative, true);
            let denied = resolve_do(&resolver, first, RecordType::A).await;
            assert_eq!(denied.header.rcode, Rcode::NxDomain, "{mode}");
            assert!(denied.header.ad, "{mode}");
            fixture.take_log();
            let before = fixture.upstream_queries();
            for (qname, qtype) in [
                ("y.nx.test", RecordType::MX),
                ("a.y.nx.test", RecordType::TXT),
                ("x.nx.test", RecordType::AAAA),
            ] {
                let cut = resolve_do(&resolver, qname, qtype).await;
                assert_answer(&cut, (qname, Rcode::NxDomain, true, true), mode);
                assert_eq!(cut.questions[0].name, name(qname), "{mode}");
                assert_eq!(cut.questions[0].qtype, qtype, "{mode}");
            }
            assert_eq!(
                fixture.upstream_queries() - before,
                0,
                "{mode}: names below a cached NXDOMAIN were queried: {:?}",
                fixture.take_log()
            );
            // A name beside the cut is still resolved.
            let beside = resolve_do(&resolver, "www.test", RecordType::A).await;
            assert_eq!(beside.header.rcode, Rcode::NoError, "{mode}");
        }
        task.abort();
    }

    /// REC-A-12, RFC 8020 with RFC 4035 section 4.7: only a cached
    /// NXDOMAIN with a usable validation state cuts its subtree for a
    /// validating client. An NXDOMAIN cached without one (stored for a
    /// CD=1 client, or Bogus) must not answer names below it: they are
    /// fetched and validated, so an unvalidated denial cannot hide a
    /// whole subtree.
    #[tokio::test]
    async fn rfc8020_cut_never_uses_an_nxdomain_without_a_usable_validation_state() {
        let fixture = Fixture::new();
        let (server, task) = fixture.serve(false).await;
        for status in [ValidationStatus::Indeterminate, ValidationStatus::Bogus] {
            for iterative in [false, true] {
                let mode = format!(
                    "{} with a cached {status:?} NXDOMAIN",
                    if iterative { "iterative" } else { "forwarding" }
                );
                let resolver = fixture.resolver(server, iterative, iterative, true);
                let key = CacheKey::nxdomain(name("nx.test"), RecordClass::IN);
                let mut denial = Message::decode(&[0; 12]).unwrap();
                denial.header.qr = true;
                denial.header.rcode = Rcode::NxDomain;
                denial.authority = vec![soa("test")];
                denial.header.ns_count = 1;
                resolver.cache_response(&key, &denial, status, false);
                let planted = resolver.inner.cache.lookup_internal(&key);
                assert!(
                    planted.as_ref().is_some_and(
                        |entry| entry.negative && entry.negative_rcode == Rcode::NxDomain
                    ),
                    "{mode}: the unvalidated denial is in the cache"
                );
                fixture.take_log();
                let before = fixture.upstream_queries();
                let below = resolve_do(&resolver, "y.nx.test", RecordType::MX).await;
                assert!(
                    fixture.upstream_queries() > before,
                    "{mode}: a name below an unvalidated NXDOMAIN was answered from the cut"
                );
                assert_eq!(below.header.rcode, Rcode::NxDomain, "{mode}");
                assert!(below.header.ad, "{mode}: the fetched denial is validated");
            }
        }
        task.abort();
    }

    /// DNSSEC-A-8 in both modes: a cached Secure entry whose RRSIG has
    /// expired is fetched again and validated, not served. In iterative
    /// mode the iterator reads the same cache; it must not hand the
    /// expired entry back as the "fetched" answer.
    #[tokio::test]
    async fn cached_entry_with_an_expired_signature_is_fetched_again_in_both_modes() {
        let fixture = Fixture::new();
        let (server, task) = fixture.serve(false).await;
        let now = unix_time().unwrap();
        let test = name("test");
        let (test_key, test_pair) = test_dnskey_pair(212, 257);
        let rrset = vec![a("www.test", "192.0.2.80")];
        let mut cached = Message::decode(&[0; 12]).unwrap();
        cached.header.qr = true;
        cached.answers = rrset.clone();
        cached.answers.push(test_sign_rrset_with_validity(
            &rrset,
            &test,
            &test_key,
            &test_pair,
            2,
            now - 1200,
            now - 600,
        ));
        cached.header.an_count = cached.answers.len() as u16;
        for iterative in [false, true] {
            let mode = if iterative { "iterative" } else { "forwarding" };
            let resolver = fixture.resolver(server, iterative, false, true);
            let key = CacheKey::new(name("www.test"), RecordType::A, RecordClass::IN);
            resolver.cache_response(&key, &cached, ValidationStatus::Secure, false);
            assert!(
                resolver.inner.cache.lookup_internal(&key).is_some(),
                "{mode}"
            );

            let response = resolve_do(&resolver, "www.test", RecordType::A).await;
            assert_eq!(
                response.header.rcode,
                Rcode::NoError,
                "{mode}: {response:?}"
            );
            assert!(response.header.ad, "{mode}");
            let expirations: Vec<u32> = response
                .answers
                .iter()
                .filter_map(|record| match &record.rdata {
                    RData::Raw { data, .. } if record.rtype == RecordType::RRSIG => {
                        RrsigData::from_rdata(data).map(|sig| sig.sig_expiration)
                    }
                    _ => None,
                })
                .collect();
            assert!(
                !expirations.is_empty() && expirations.iter().all(|expiration| *expiration > now),
                "{mode}: an expired cached signature is never served: {expirations:?}"
            );
        }
        task.abort();
    }

    /// RFC 3225 §3: a resolver sets DO on its queries whether or not the
    /// client did, also when it does not validate. One cache entry then
    /// serves both kinds of client, without RRSIGs for DO=0.
    #[tokio::test]
    async fn rfc3225_non_validating_resolver_always_asks_with_do() {
        for iterative in [false, true] {
            let fixture = Fixture::new();
            let (server, task) = fixture.serve(true).await;
            let resolver = fixture.resolver(server, iterative, false, false);
            let resolve = |dnssec_ok: bool| {
                let resolver = resolver.clone();
                async move {
                    resolver
                        .resolve_with_dnssec_ok(
                            &name("www.test"),
                            RecordType::A,
                            RecordClass::IN,
                            false,
                            dnssec_ok,
                        )
                        .await
                }
            };
            let plain = resolve(false).await;
            assert!(has_type(&plain.answers, RecordType::A));
            assert!(!has_type(&plain.answers, RecordType::RRSIG));
            let sent = fixture.upstream_queries();

            let signed = resolve(true).await;
            assert!(
                has_type(&signed.answers, RecordType::RRSIG),
                "a DO=1 client gets the RRSIG: {:?}",
                signed.answers
            );
            let plain = resolve(false).await;
            assert!(!has_type(&plain.answers, RecordType::RRSIG));
            assert_eq!(fixture.upstream_queries(), sent, "served from the cache");
            task.abort();
        }
    }
}

#[tokio::test]
async fn root_priming_updates_effective_root_hints_and_retains_fallback_on_failure() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::UdpSocket;

    // 1. Valid RFC 8109 priming response with root NS + A/AAAA glue.
    let mock_root = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_root.local_addr().unwrap();
    let responder = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (len, from) = mock_root.recv_from(&mut buf).await.unwrap();
        let req = Message::decode(&buf[..len]).unwrap();
        assert_eq!(req.questions.len(), 1);
        assert!(req.questions[0].name.is_root());
        assert_eq!(req.questions[0].qtype, RecordType::NS);
        assert!(!req.header.rd, "RFC 8109 priming query sends RD=0");

        let mut resp = Message::servfail(&req);
        resp.header.rcode = Rcode::NoError;
        resp.header.aa = true;
        let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
        let ns_b = DnsName::from_str("b.root-servers.net.").unwrap();
        resp.answers.push(ResourceRecord {
            name: DnsName::root(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 518400,
            rdata: RData::NS(ns_a.clone()),
        });
        resp.answers.push(ResourceRecord {
            name: DnsName::root(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 518400,
            rdata: RData::NS(ns_b.clone()),
        });
        resp.additional.push(ResourceRecord {
            name: ns_a,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 518400,
            rdata: RData::A(Ipv4Addr::new(198, 41, 0, 4)),
        });
        resp.additional.push(ResourceRecord {
            name: ns_b,
            rtype: RecordType::AAAA,
            rclass: RecordClass::IN,
            ttl: 518400,
            rdata: RData::AAAA(Ipv6Addr::new(0x2001, 0x503, 0xba3e, 0, 0, 0, 2, 0x30)),
        });
        // Unrelated glue must be ignored.
        resp.additional.push(ResourceRecord {
            name: DnsName::from_str("evil.example.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(203, 0, 113, 99)),
        });
        let wire = resp.encode();
        mock_root.send_to(&wire, from).await.unwrap();
    });

    let mut resolver = Resolver::new(
        CacheStore::new(64, 60, 86400, 60),
        vec![],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    resolver.set_root_hints(vec![mock_addr]).unwrap();

    let count = resolver
        .prime_root_servers()
        .await
        .expect("priming should succeed against valid mock root");
    assert_eq!(count, 2);
    let primed = resolver.effective_root_hints();
    assert_eq!(
        primed,
        vec![
            "198.41.0.4:53".parse::<SocketAddr>().unwrap(),
            "[2001:503:ba3e::2:30]:53".parse::<SocketAddr>().unwrap(),
        ]
    );
    responder.await.unwrap();

    // 2. Failing root responder (SERVFAIL) must retain existing compiled root hints.
    let failing_root = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let failing_addr = failing_root.local_addr().unwrap();
    let fail_responder = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (len, from) = failing_root.recv_from(&mut buf).await.unwrap();
        let req = Message::decode(&buf[..len]).unwrap();
        let resp = Message::servfail(&req);
        let wire = resp.encode();
        failing_root.send_to(&wire, from).await.unwrap();
    });

    let mut fallback_resolver = Resolver::new(
        CacheStore::new(64, 60, 86400, 60),
        vec![],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    fallback_resolver
        .set_root_hints(vec![failing_addr])
        .unwrap();
    assert!(fallback_resolver.prime_root_servers().await.is_err());
    assert_eq!(fallback_resolver.effective_root_hints(), vec![failing_addr]);
    fail_responder.await.unwrap();
}

#[tokio::test]
async fn root_priming_rejects_unauthenticated_non_aa_bogon_glue_and_expires_to_fallback() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tokio::net::UdpSocket;

    // 1. Glue IP filter must reject loopback, unspecified, private, link-local, multicast, doc, mapped.
    assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
        10, 0, 0, 1
    ))));
    assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
        169, 254, 1, 1
    ))));
    assert!(!is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
        192, 0, 2, 1
    ))));
    assert!(!is_usable_root_glue_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_usable_root_glue_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(!is_usable_root_glue_ip(
        "::ffff:198.41.0.4".parse().unwrap()
    ));
    assert!(is_usable_root_glue_ip(IpAddr::V4(Ipv4Addr::new(
        198, 41, 0, 4
    ))));
    assert!(is_usable_root_glue_ip(
        "2001:503:ba3e::2:30".parse().unwrap()
    ));

    // 2. AA=0 response must be rejected even with valid public glue.
    let non_aa_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let non_aa_addr = non_aa_sock.local_addr().unwrap();
    let non_aa_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (len, from) = non_aa_sock.recv_from(&mut buf).await.unwrap();
        let req = Message::decode(&buf[..len]).unwrap();
        let mut resp = Message::servfail(&req);
        resp.header.rcode = Rcode::NoError;
        resp.header.aa = false;
        let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
        resp.answers.push(ResourceRecord {
            name: DnsName::root(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::NS(ns_a.clone()),
        });
        resp.additional.push(ResourceRecord {
            name: ns_a,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::A(Ipv4Addr::new(198, 41, 0, 4)),
        });
        non_aa_sock.send_to(&resp.encode(), from).await.unwrap();
    });
    let mut r1 = Resolver::new(
        CacheStore::new(64, 60, 86400, 60),
        vec![],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    r1.set_root_hints(vec![non_aa_addr]).unwrap();
    assert!(r1.prime_root_servers().await.is_err());
    assert_eq!(r1.effective_root_hints(), vec![non_aa_addr]);
    non_aa_task.await.unwrap();

    // 3. AA=1 with only loopback glue must be rejected.
    let bogon_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bogon_addr = bogon_sock.local_addr().unwrap();
    let bogon_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (len, from) = bogon_sock.recv_from(&mut buf).await.unwrap();
        let req = Message::decode(&buf[..len]).unwrap();
        let mut resp = Message::servfail(&req);
        resp.header.rcode = Rcode::NoError;
        resp.header.aa = true;
        let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
        resp.answers.push(ResourceRecord {
            name: DnsName::root(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::NS(ns_a.clone()),
        });
        resp.additional.push(ResourceRecord {
            name: ns_a,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::A(Ipv4Addr::LOCALHOST),
        });
        bogon_sock.send_to(&resp.encode(), from).await.unwrap();
    });
    let mut r2 = Resolver::new(
        CacheStore::new(64, 60, 86400, 60),
        vec![],
        16,
        DnssecValidator::new(false),
        true,
        30,
    );
    r2.set_root_hints(vec![bogon_addr]).unwrap();
    assert!(r2.prime_root_servers().await.is_err());
    assert_eq!(r2.effective_root_hints(), vec![bogon_addr]);
    bogon_task.await.unwrap();

    // 4. Unsigned priming response must be rejected when dnssec=true.
    let unsigned_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unsigned_addr = unsigned_sock.local_addr().unwrap();
    let unsigned_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        // Answer both NS and any DNSKEY query with unsigned/empty data so validation fails closed.
        for _ in 0..2 {
            let Ok(Ok((len, from))) =
                tokio::time::timeout(Duration::from_secs(2), unsigned_sock.recv_from(&mut buf))
                    .await
            else {
                break;
            };
            let req = Message::decode(&buf[..len]).unwrap();
            let mut resp = Message::servfail(&req);
            resp.header.rcode = Rcode::NoError;
            resp.header.aa = true;
            if req.questions[0].qtype == RecordType::NS {
                let ns_a = DnsName::from_str("a.root-servers.net.").unwrap();
                resp.answers.push(ResourceRecord {
                    name: DnsName::root(),
                    rtype: RecordType::NS,
                    rclass: RecordClass::IN,
                    ttl: 3600,
                    rdata: RData::NS(ns_a.clone()),
                });
                resp.additional.push(ResourceRecord {
                    name: ns_a,
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 3600,
                    rdata: RData::A(Ipv4Addr::new(198, 41, 0, 4)),
                });
            }
            unsigned_sock.send_to(&resp.encode(), from).await.unwrap();
        }
    });
    let mut r3 = Resolver::new(
        CacheStore::new(64, 60, 86400, 60),
        vec![],
        16,
        DnssecValidator::new(true),
        true,
        30,
    );
    r3.set_root_hints(vec![unsigned_addr]).unwrap();
    assert!(
        r3.prime_root_servers().await.is_err(),
        "unsigned root priming must fail closed when dnssec=true"
    );
    assert_eq!(r3.effective_root_hints(), vec![unsigned_addr]);
    unsigned_task.abort();

    // 5. Expired primed hints must automatically fall back to compiled-in root_hints.
    r1.inner
        .primed_root_hints
        .store(Some(Arc::new(PrimedRootHints {
            servers: vec!["198.41.0.4:53".parse().unwrap()],
            expires_at: Instant::now() - Duration::from_secs(1),
        })));
    assert_eq!(r1.effective_root_hints(), vec![non_aa_addr]);
}

mod forward_zone_updates {
    use super::*;
    use crate::config::ForwardZoneConfig;
    use tokio::net::UdpSocket;

    fn forward(apex: &str, server: &UdpSocket) -> ForwardZoneConfig {
        ForwardZoneConfig {
            name: apex.into(),
            forwarders: vec![server.local_addr().unwrap().to_string()],
            dot_forwarders: Vec::new(),
            doh_forwarders: Vec::new(),
            doq_forwarders: Vec::new(),
            dnssec: false,
        }
    }

    async fn socket() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    /// Answer one query with the A record 192.0.2.`last`.
    async fn answer(server: &UdpSocket, query: &[u8], client: SocketAddr, last: u8) {
        let request = Message::decode(query).unwrap();
        let question = &request.questions[0];
        let mut end = 12;
        while query[end] != 0 {
            end += 1 + usize::from(query[end]);
        }
        let mut reply = query[..end + 5].to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80;
        let answers = u8::from(question.qtype == RecordType::A);
        reply[6..12].copy_from_slice(&[0, answers, 0, 0, 0, 0]);
        if answers == 1 {
            reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, last]);
        }
        server.send_to(&reply, client).await.unwrap();
    }

    async fn serve(server: Arc<UdpSocket>, last: u8) {
        let mut query = [0u8; 1500];
        loop {
            let (length, client) = server.recv_from(&mut query).await.unwrap();
            answer(&server, &query[..length], client, last).await;
        }
    }

    fn resolver(zones: &[ForwardZoneConfig]) -> Resolver {
        Resolver::try_with_forward_zones(
            CacheStore::new(100, 0, 3600, 300),
            Vec::new(),
            16,
            DnssecValidator::new(false),
            false,
            30,
            zones,
        )
        .unwrap()
    }

    async fn ask(resolver: &Resolver) -> String {
        let host = DnsName::from_str("dc1.corp.local").unwrap();
        let response = resolver
            .resolve(&host, RecordType::A, RecordClass::IN, false)
            .await;
        format!("{:?}", response.answers[0].rdata)
    }

    #[tokio::test]
    async fn an_update_replaces_the_upstream_and_the_answers_it_gave() {
        let (old, new) = (Arc::new(socket().await), Arc::new(socket().await));
        let tasks = [
            tokio::spawn(serve(old.clone(), 1)),
            tokio::spawn(serve(new.clone(), 2)),
        ];
        let resolver = resolver(&[forward("corp.local", &old)]);
        assert!(ask(&resolver).await.contains("192.0.2.1"));

        assert!(
            resolver
                .set_forward_zones(&[forward("corp.local", &new)])
                .unwrap()
        );
        assert!(ask(&resolver).await.contains("192.0.2.2"));

        let flushes = resolver.inner.cache.flush_epoch();
        assert!(
            !resolver
                .set_forward_zones(&[forward("corp.local", &new)])
                .unwrap()
        );
        assert_eq!(
            resolver.inner.cache.flush_epoch(),
            flushes,
            "an unchanged configuration keeps the cache"
        );

        let mut broken = forward("corp.local", &old);
        broken.forwarders = vec!["not an address".into()];
        assert!(resolver.set_forward_zones(&[broken]).is_err());
        assert!(
            ask(&resolver).await.contains("192.0.2.2"),
            "a refused update changes nothing"
        );
        for task in tasks {
            task.abort();
        }
    }

    /// A query that started before the update stores the old upstream's
    /// answer after the first flush. That answer must not stay in the cache.
    #[tokio::test]
    async fn an_answer_from_the_old_upstream_does_not_outlive_the_query_that_fetched_it() {
        let (old, new) = (socket().await, Arc::new(socket().await));
        let task = tokio::spawn(serve(new.clone(), 2));
        let resolver = resolver(&[forward("corp.local", &old)]);
        let started = {
            let resolver = resolver.clone();
            tokio::spawn(async move { ask(&resolver).await })
        };
        let mut query = [0u8; 1500];
        let (length, client) = old.recv_from(&mut query).await.unwrap();

        resolver
            .set_forward_zones(&[forward("corp.local", &new)])
            .unwrap();
        answer(&old, &query[..length], client, 1).await;
        assert!(started.await.unwrap().contains("192.0.2.1"));

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(ask(&resolver).await.contains("192.0.2.2"));
        task.abort();
    }

    #[tokio::test]
    async fn rfc8914_granular_dnssec_ede_codes() {
        use crate::protocol::edns::EdeCode;
        LAST_DNSSEC_EDE
            .scope(std::cell::Cell::new(None), async {
                let _ = validation_status_for_chain_error(&ChainValidationError::MissingRrset);
                let mut msg = Message::formerr(1);
                add_validation_failure_ede(&mut msg, ValidationStatus::Bogus);
                assert_eq!(
                    msg.edns.unwrap().ede_codes(),
                    vec![EdeCode::RrsigsMissing.as_u16()]
                );

                let _ =
                    validation_status_for_chain_error(&ChainValidationError::TrustAnchorMismatch);
                let mut msg = Message::formerr(2);
                add_validation_failure_ede(&mut msg, ValidationStatus::Bogus);
                assert_eq!(
                    msg.edns.unwrap().ede_codes(),
                    vec![EdeCode::DnskeyMissing.as_u16()]
                );

                let _ = validation_status_for_chain_error(
                    &ChainValidationError::UnsupportedDenialProof,
                );
                let mut msg = Message::formerr(3);
                add_validation_failure_ede(&mut msg, ValidationStatus::Bogus);
                assert_eq!(
                    msg.edns.unwrap().ede_codes(),
                    vec![EdeCode::NsecMissing.as_u16()]
                );

                let _ = validation_status_for_chain_error(&ChainValidationError::SignatureInvalid);
                let mut msg = Message::formerr(4);
                add_validation_failure_ede(&mut msg, ValidationStatus::Bogus);
                assert_eq!(
                    msg.edns.unwrap().ede_codes(),
                    vec![EdeCode::DnssecBogus.as_u16()]
                );
            })
            .await;
    }
}
