use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::record::{RecordClass, RecordType};
use crate::resolver::tcp_pool::TcpUpstreamPool;
use std::net::SocketAddr;
use std::time::Duration;

/// Forward a DNS query to the configured forwarders, failing over within
/// `timeout`. A one-off TCP pool carries any truncated-answer retry.
pub async fn forward(
    question_name: &DnsName,
    question_type: RecordType,
    forwarders: &[SocketAddr],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    forward_with_class(
        question_name,
        question_type,
        RecordClass::IN,
        forwarders,
        timeout,
        dnssec_ok,
        checking_disabled,
    )
    .await
}

/// Forward a DNS query with an explicit QCLASS to the configured forwarders.
pub(crate) async fn forward_with_class(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    forwarders: &[SocketAddr],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    forward_with_tcp_pool(
        question_name,
        question_type,
        question_class,
        forwarders,
        timeout,
        dnssec_ok,
        checking_disabled,
        &TcpUpstreamPool::new(),
    )
    .await
}

/// Forward a DNS query with failover inside one time budget.
///
/// The first forwarder is asked at once. When it has not answered after
/// `UPSTREAM_ATTEMPT_TIMEOUT`, or as soon as it fails (a transport error, a
/// truncated TCP retry, or an RCODE other than NOERROR and NXDOMAIN), the next
/// forwarder is asked as well, while earlier exchanges keep listening until
/// `timeout`. The first NOERROR or NXDOMAIN answer wins. When every forwarder
/// failed, the first error response received is returned so its RCODE reaches
/// the caller; with no response at all the last transport error is returned.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_with_tcp_pool(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    forwarders: &[SocketAddr],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    super::hedged_upstream_query(
        "Forwarder",
        (question_name, question_type),
        forwarders,
        timeout,
        move |server, remaining| {
            let name = question_name.clone();
            let tcp_pool = tcp_pool.clone();
            async move {
                let result = query_forwarder(
                    &name,
                    question_type,
                    question_class,
                    server,
                    remaining,
                    dnssec_ok,
                    checking_disabled,
                    &tcp_pool,
                )
                .await;
                (server, result)
            }
        },
    )
    .await
}

async fn retry_over_tcp(
    query: Message,
    cookie: Option<super::cookies::SentCookie>,
    server: SocketAddr,
    timeout: Duration,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    let tcp_response = tcp_pool.query(server, query.clone(), timeout).await?;
    tcp_pool
        .cookies()
        .judge_tcp(server, cookie, &tcp_response)?;
    if tcp_response.header.id != query.header.id {
        anyhow::bail!("Forwarder TCP response ID mismatch")
    }
    if !tcp_response.header.qr {
        anyhow::bail!("Forwarder TCP response is not marked as a response")
    }
    if tcp_response.header.tc {
        anyhow::bail!("Forwarder TCP DNS response is also truncated")
    }
    let expected = query
        .questions
        .first()
        .expect("forwarder query always contains one question");
    if !tcp_response.questions.first().is_some_and(|question| {
        question.name == expected.name
            && question.qtype == expected.qtype
            && question.qclass == expected.qclass
    }) {
        anyhow::bail!("Forwarder TCP response question mismatch")
    }
    Ok(tcp_response)
}

pub(super) fn response_matches_query(response: &Message, query: &Message) -> bool {
    response.header.id == query.header.id
        && response.header.qr
        && response.header.opcode == query.header.opcode
        && response.questions == query.questions
}

async fn exchange_forwarder_query(
    query: Message,
    server: SocketAddr,
    timeout: Duration,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    let deadline = tokio::time::Instant::now() + timeout;
    if super::resend::prefers_tcp() {
        // Half of the time stays for a server without TCP.
        match retry_over_tcp(query.clone(), None, server, timeout / 2, tcp_pool).await {
            Ok(response) => return Ok(response),
            Err(error) => {
                tracing::debug!(%server, %error, "Second query over TCP failed; using UDP");
            }
        }
    }
    let exchange = async |query| {
        let sent = super::cookies::exchange_udp(query, server, deadline, tcp_pool, || true).await?;
        if let Some(response) = sent.response {
            return Ok(response);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        retry_over_tcp(sent.query, sent.cookie, server, remaining, tcp_pool).await
    };
    tcp_pool
        .outstanding()
        .ask(query, server, deadline, exchange)
        .await
}

fn build_forwarder_query(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    checking_disabled: bool,
    edns_dnssec_ok: Option<bool>,
) -> Message {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::Question;

    Message {
        header: Header {
            id: super::iterator::rand_id(),
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            ad: false,
            cd: checking_disabled,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![Question {
            name: question_name.clone(),
            qtype: question_type,
            qclass: question_class,
        }],
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: edns_dnssec_ok.map(super::outbound_query_edns),
    }
}

/// One forwarded exchange over UDP, retried over TCP when truncated.
///
/// RFC 5452 §9.2: each query uses a new UDP socket on a random port and a
/// random 16-bit ID, so both change on every query and nothing is reused for the life of the process.
/// The socket is connected to the forwarder, so the kernel delivers only
/// datagrams from the queried address and port, and a datagram completes
/// the exchange only when its ID, QR bit, opcode and question match the
/// query (RFC 5452 §9.1). A response can never be matched on the socket of
/// another query.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn query_forwarder(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    server: SocketAddr,
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
    tcp_pool: &TcpUpstreamPool,
) -> anyhow::Result<Message> {
    let deadline = tokio::time::Instant::now() + timeout;
    let build = |edns| {
        build_forwarder_query(
            question_name,
            question_type,
            question_class,
            checking_disabled,
            edns,
        )
    };
    let response =
        exchange_forwarder_query(build(Some(dnssec_ok)), server, timeout, tcp_pool).await?;
    // RFC 3225 §3: a server that does not know EDNS is asked again without it.
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if super::iterator::should_fallback_without_edns(&response)
        && !remaining.is_zero()
        && let Ok(plain) = exchange_forwarder_query(build(None), server, remaining, tcp_pool).await
    {
        return Ok(plain);
    }
    Ok(response)
}

/// Single-shot forward with its own TCP pool.
#[cfg(test)]
async fn forward_single(
    question_name: &DnsName,
    question_type: RecordType,
    server: SocketAddr,
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    query_forwarder(
        question_name,
        question_type,
        RecordClass::IN,
        server,
        timeout,
        dnssec_ok,
        checking_disabled,
        &TcpUpstreamPool::new(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, ResourceRecord};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::net::UdpSocket;

    /// One forwarder used the way the resolver uses it: every query through
    /// `query_forwarder` with one shared TCP pool for truncated answers.
    #[derive(Clone)]
    struct SharedForwarder {
        server: SocketAddr,
        tcp_pool: TcpUpstreamPool,
    }

    impl SharedForwarder {
        async fn new(server: SocketAddr) -> anyhow::Result<Self> {
            Ok(Self {
                server,
                tcp_pool: TcpUpstreamPool::new(),
            })
        }

        async fn query(
            &self,
            name: &DnsName,
            rtype: RecordType,
            timeout: Duration,
            dnssec_ok: bool,
            checking_disabled: bool,
        ) -> anyhow::Result<Message> {
            query_forwarder(
                name,
                rtype,
                RecordClass::IN,
                self.server,
                timeout,
                dnssec_ok,
                checking_disabled,
                &self.tcp_pool,
            )
            .await
        }
    }

    /// A loopback TCP listener and a UDP socket on the same port. The UDP
    /// port of that number may belong to another parallel test; retry then.
    async fn bind_tcp_and_udp() -> (
        tokio::net::TcpListener,
        tokio::net::UdpSocket,
        std::net::SocketAddr,
    ) {
        loop {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = tcp.local_addr().unwrap();
            if let Ok(udp) = tokio::net::UdpSocket::bind(server).await {
                return (tcp, udp, server);
            }
        }
    }

    /// RFC 3225 §3: a server that rejects EDNS is asked again without it, and
    /// its first answer stands when that fails as well.
    #[tokio::test]
    async fn rfc3225_forwarder_that_rejects_edns_is_asked_without_it() {
        use crate::protocol::rcode::Rcode;
        for (rcode, answers_plain) in [
            (Rcode::FormErr, true),
            (Rcode::NotImp, true),
            (Rcode::FormErr, false),
            (Rcode::ServFail, false),
        ] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server = socket.local_addr().unwrap();
            let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
            let log = seen.clone();
            let upstream = tokio::spawn(async move {
                let mut packet = [0u8; 4096];
                loop {
                    let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
                    let mut reply = Message::decode(&packet[..len]).unwrap();
                    let opt = reply.edns.take();
                    log.lock().push(opt.as_ref().map(|opt| opt.dnssec_ok));
                    reply.header.qr = true;
                    if opt.is_some() || !answers_plain {
                        reply.header.rcode = rcode;
                    }
                    socket.send_to(&reply.encode(), peer).await.unwrap();
                }
            });
            let response = forward_single(
                &DnsName::from_str("www.example.").unwrap(),
                RecordType::A,
                server,
                Duration::from_secs(2),
                true,
                false,
            )
            .await
            .unwrap();
            upstream.abort();
            let seen = seen.lock();
            assert_eq!(seen[0], Some(true), "{rcode:?}: {seen:?}");
            if rcode == Rcode::ServFail {
                // Not a sign of missing EDNS (RFC 6891 §7).
                assert!(seen.iter().all(Option::is_some), "{seen:?}");
            } else {
                assert_eq!(seen.last(), Some(&None), "{rcode:?}: {seen:?}");
            }
            let expected = if answers_plain { Rcode::NoError } else { rcode };
            assert_eq!(response.header.rcode, expected);
        }
    }

    async fn read_tcp_message(stream: &mut TcpStream) -> Message {
        let size = stream.read_u16().await.unwrap() as usize;
        let mut wire = vec![0; size];
        stream.read_exact(&mut wire).await.unwrap();
        Message::decode(&wire).unwrap()
    }

    async fn write_tcp_message(stream: &mut TcpStream, message: &Message) {
        let wire = message.encode();
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
    }

    fn full_response(mut query: Message) -> Message {
        query.header.qr = true;
        query.header.ra = true;
        let owner = query.questions[0].name.clone();
        query.answers.push(ResourceRecord {
            name: owner,
            rtype: RecordType::TXT,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::TXT(vec![b"complete answer".to_vec()]),
        });
        query
    }

    #[tokio::test]
    async fn test_forward_no_forwarders() {
        let name = DnsName::from_str("example.com").unwrap();
        let result = forward(
            &name,
            RecordType::A,
            &[],
            Duration::from_secs(2),
            false,
            false,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn single_shot_forwarder_propagates_do_and_cd() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut query = Message::decode(&packet[..len]).unwrap();
            assert!(query.header.cd);
            assert!(query.edns.as_ref().unwrap().dnssec_ok);
            query.header.qr = true;
            query.header.ra = true;
            udp.send_to(&query.encode(), peer).await.unwrap();
        });

        let name = DnsName::from_str("example.test").unwrap();
        forward_single(
            &name,
            RecordType::A,
            server,
            Duration::from_secs(1),
            true,
            true,
        )
        .await
        .unwrap();
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn single_shot_forwarder_ignores_wrong_source_and_mismatched_dns_responses() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let spoof = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();

            let mut wrong_source = query.clone();
            wrong_source.header.qr = true;
            spoof.send_to(&wrong_source.encode(), peer).await.unwrap();

            let mut wrong_question = query.clone();
            wrong_question.header.qr = true;
            wrong_question.questions[0].qtype = RecordType::AAAA;
            udp.send_to(&wrong_question.encode(), peer).await.unwrap();

            let mut valid = query;
            valid.header.qr = true;
            valid.header.ra = true;
            udp.send_to(&valid.encode(), peer).await.unwrap();
        });

        let response = forward_single(
            &DnsName::from_str("one-shot-valid.example.").unwrap(),
            RecordType::A,
            server,
            Duration::from_secs(1),
            false,
            false,
        )
        .await
        .expect("only an exact-source matching DNS response may complete the query");
        assert!(response.header.qr);
        assert_eq!(response.questions[0].qtype, RecordType::A);
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn pooled_forwarder_does_not_consume_pending_query_on_mismatched_udp_response() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();

            let mut mismatched = query.clone();
            mismatched.header.qr = true;
            mismatched.questions[0].name = DnsName::from_str("attacker.example.").unwrap();
            udp.send_to(&mismatched.encode(), peer).await.unwrap();

            let mut invalid_header = query.clone();
            invalid_header.header.qr = false;
            udp.send_to(&invalid_header.encode(), peer).await.unwrap();

            let mut valid = query;
            valid.header.qr = true;
            valid.header.ra = true;
            udp.send_to(&valid.encode(), peer).await.unwrap();
        });

        let pool = SharedForwarder::new(server).await.unwrap();
        let response = pool
            .query(
                &DnsName::from_str("legitimate.example.").unwrap(),
                RecordType::A,
                Duration::from_secs(1),
                false,
                false,
            )
            .await
            .expect("mismatched datagrams must not consume the valid query slot");
        assert!(response.header.qr);
        assert_eq!(
            response.questions[0].name.to_dotted(),
            "legitimate.example."
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn pooled_forwarder_dispatches_reordered_response_bursts_without_crosswiring() {
        const QUERY_COUNT: usize = 64;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let mut responses = Vec::with_capacity(QUERY_COUNT);
            for _ in 0..QUERY_COUNT {
                let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                let mut response = Message::decode(&packet[..len]).unwrap();
                response.header.qr = true;
                response.header.ra = true;
                responses.push((response.encode(), peer));
            }
            for (wire, peer) in responses.into_iter().rev() {
                udp.send_to(&wire, peer).await.unwrap();
            }
        });

        let forwarder = SharedForwarder::new(server).await.unwrap();
        let mut callers = Vec::with_capacity(QUERY_COUNT);
        for index in 0..QUERY_COUNT {
            let forwarder = forwarder.clone();
            callers.push(tokio::spawn(async move {
                let name = DnsName::from_str(&format!("burst-{index}.example.")).unwrap();
                let response = forwarder
                    .query(&name, RecordType::A, Duration::from_secs(3), false, false)
                    .await
                    .unwrap();
                (name, response)
            }));
        }

        let results = tokio::time::timeout(Duration::from_secs(5), async {
            let mut results = Vec::with_capacity(QUERY_COUNT);
            for caller in callers {
                results.push(caller.await.unwrap());
            }
            results
        })
        .await
        .expect("every response in a reordered burst should be dispatched");
        upstream.await.unwrap();
        assert_eq!(results.len(), QUERY_COUNT);
        for (name, response) in results {
            assert!(response.header.qr);
            assert!(response.header.ra);
            assert_eq!(response.questions.len(), 1);
            assert_eq!(response.questions[0].name, name);
        }
    }

    #[tokio::test]
    async fn single_shot_forwarder_preserves_extended_rcode() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut query = Message::decode(&packet[..len]).unwrap();
            query.header.qr = true;
            query.header.ra = true;
            query.header.rcode = crate::protocol::rcode::Rcode::YxRrset;
            query.edns.as_mut().unwrap().extended_rcode = 1;
            query.edns.as_mut().unwrap().options.clear();
            udp.send_to(&query.encode(), peer).await.unwrap();
        });

        let name = DnsName::from_str("example.test").unwrap();
        let response = forward_single(
            &name,
            RecordType::A,
            server,
            Duration::from_secs(1),
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            response.rcode_value(),
            23,
            "BADCOOKIE must survive forwarding"
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn forwarded_ttl_with_the_top_bit_set_reaches_the_resolver_as_seven_days() {
        // RFC 8767 §4: the upstream sends TTL 0x80000001; the response the
        // resolver caches and answers from must carry 7 days, not 2^31+1.
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut response = packet[..len].to_vec();
            response[2] |= 0x80;
            // ANCOUNT 1, then an A answer whose owner points at the question.
            response[7] = 1;
            let opt_and_rest = response.split_off(
                12 + {
                    let (_, used) = DnsName::decode(&packet[..len], 12).unwrap();
                    used + 4
                },
            );
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0x80, 0, 0, 1, 0, 4]);
            response.extend_from_slice(&[192, 0, 2, 1]);
            response.extend_from_slice(&opt_and_rest);
            udp.send_to(&response, peer).await.unwrap();
        });

        let name = DnsName::from_str("example.test").unwrap();
        let response = forward_single(
            &name,
            RecordType::A,
            server,
            Duration::from_secs(1),
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 604_800);
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn single_shot_forwarder_retries_udp_tc_over_tcp() {
        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();
            assert!(query.header.rd);
            assert!(query.header.cd);
            assert!(query.edns.as_ref().unwrap().dnssec_ok);
            let mut truncated = query.clone();
            truncated.header.qr = true;
            truncated.header.tc = true;
            udp.send_to(&truncated.encode(), peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let tcp_query = read_tcp_message(&mut stream).await;
            assert_eq!(tcp_query.header.id, query.header.id);
            assert!(tcp_query.header.rd);
            assert!(tcp_query.header.cd);
            assert!(tcp_query.edns.as_ref().unwrap().dnssec_ok);
            write_tcp_message(&mut stream, &full_response(tcp_query)).await;
        });

        let name = DnsName::from_str("single.example.").unwrap();
        let response = forward_single(
            &name,
            RecordType::TXT,
            server,
            Duration::from_secs(2),
            true,
            true,
        )
        .await
        .unwrap();
        assert!(!response.header.tc);
        assert!(response.header.ra);
        assert_eq!(response.answers.len(), 1);
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn single_shot_forwarder_rejects_a_tcp_response_that_remains_truncated() {
        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut query = Message::decode(&packet[..len]).unwrap();
            query.header.qr = true;
            query.header.tc = true;
            udp.send_to(&query.encode(), peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let query = read_tcp_message(&mut stream).await;
            let mut response = query;
            response.header.qr = true;
            response.header.tc = true;
            write_tcp_message(&mut stream, &response).await;
        });

        let error = forward_single(
            &DnsName::from_str("still-truncated.example.").unwrap(),
            RecordType::TXT,
            server,
            Duration::from_secs(2),
            false,
            false,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("response is also truncated"));
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn pooled_forwarder_rejects_persistent_tcp_tc_for_concurrent_queries() {
        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            let mut udp_queries = Vec::new();
            for _ in 0..4 {
                let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                let mut truncated = query.clone();
                truncated.header.qr = true;
                truncated.header.tc = true;
                udp.send_to(&truncated.encode(), peer).await.unwrap();
                udp_queries.push(query);
            }

            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(1), tcp.accept())
                .await
                .expect("concurrent UDP TC should open one shared TCP connection")
                .unwrap();
            let mut tcp_queries = Vec::new();
            for _ in 0..4 {
                tcp_queries.push(read_tcp_message(&mut stream).await);
            }
            let ids = tcp_queries
                .iter()
                .map(|query| query.header.id)
                .collect::<std::collections::HashSet<_>>();
            assert_eq!(ids.len(), tcp_queries.len(), "TCP query IDs must be unique");
            assert!(
                tcp_queries
                    .iter()
                    .all(|tcp_query| udp_queries.iter().any(|udp_query| {
                        tcp_query.header.id == udp_query.header.id
                            && tcp_query.questions[0].name == udp_query.questions[0].name
                    }))
            );

            for query in tcp_queries.iter().rev() {
                let mut truncated = query.clone();
                truncated.header.qr = true;
                truncated.header.tc = true;
                write_tcp_message(&mut stream, &truncated).await;
            }

            assert!(
                tokio::time::timeout(Duration::from_millis(50), read_tcp_message(&mut stream))
                    .await
                    .is_err(),
                "persistent TCP TC must not trigger another TCP retry"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(50), udp.recv_from(&mut packet))
                    .await
                    .is_err(),
                "persistent TCP TC must not restart the UDP exchange"
            );
        });

        let forwarder = SharedForwarder::new(server).await.unwrap();
        let mut callers = Vec::new();
        for index in 0..4 {
            let forwarder = forwarder.clone();
            callers.push(tokio::spawn(async move {
                forwarder
                    .query(
                        &DnsName::from_str(&format!("persistent-tc-{index}.example.")).unwrap(),
                        RecordType::TXT,
                        Duration::from_secs(2),
                        false,
                        false,
                    )
                    .await
            }));
        }

        let errors = tokio::time::timeout(Duration::from_secs(2), async {
            let mut errors = Vec::new();
            for caller in callers {
                errors.push(caller.await.unwrap().unwrap_err());
            }
            errors
        })
        .await
        .expect("all callers should terminate after the persistent TCP TC response");
        assert_eq!(errors.len(), 4);
        assert!(errors.iter().all(|error| {
            error
                .to_string()
                .contains("Forwarder TCP DNS response is also truncated")
        }));
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn pooled_forwarder_retries_concurrent_udp_tc_over_one_tcp_connection() {
        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            let mut original = Vec::new();
            for _ in 0..2 {
                let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                assert!(query.header.rd);
                let mut truncated = query.clone();
                truncated.header.qr = true;
                truncated.header.tc = true;
                udp.send_to(&truncated.encode(), peer).await.unwrap();
                original.push(query);
            }

            let (mut stream, _) = tcp.accept().await.unwrap();
            let first = read_tcp_message(&mut stream).await;
            let second = read_tcp_message(&mut stream).await;
            assert_ne!(first.header.id, second.header.id);
            write_tcp_message(&mut stream, &full_response(second)).await;
            write_tcp_message(&mut stream, &full_response(first)).await;
            original
        });

        let forwarder = SharedForwarder::new(server).await.unwrap();
        let first_forwarder = forwarder.clone();
        let second_forwarder = forwarder.clone();
        let first = tokio::spawn(async move {
            first_forwarder
                .query(
                    &DnsName::from_str("first.example.").unwrap(),
                    RecordType::TXT,
                    Duration::from_secs(2),
                    false,
                    false,
                )
                .await
                .unwrap()
        });
        let second = tokio::spawn(async move {
            second_forwarder
                .query(
                    &DnsName::from_str("second.example.").unwrap(),
                    RecordType::TXT,
                    Duration::from_secs(2),
                    false,
                    false,
                )
                .await
                .unwrap()
        });
        let (first_response, second_response) =
            tokio::time::timeout(Duration::from_secs(3), async {
                (first.await.unwrap(), second.await.unwrap())
            })
            .await
            .expect("both forwarded queries should recover over TCP");
        let original = upstream.await.unwrap();

        for response in [first_response, second_response] {
            assert!(!response.header.tc);
            assert!(response.header.ra);
            assert_eq!(response.answers.len(), 1);
            assert!(original.iter().any(|query| {
                query.header.id == response.header.id
                    && query.questions[0].name == response.questions[0].name
            }));
        }
    }

    #[tokio::test]
    async fn pooled_forwarder_recovers_all_siblings_after_consecutive_shared_stream_resets() {
        let (tcp, udp, server) = bind_tcp_and_udp().await;
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            for _ in 0..4 {
                let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..len]).unwrap();
                let mut truncated = query;
                truncated.header.qr = true;
                truncated.header.tc = true;
                udp.send_to(&truncated.encode(), peer).await.unwrap();
            }

            // First generation: prove that a request reached the pooled stream,
            // then reset it before returning any response.
            let (mut first, _) = tcp.accept().await.unwrap();
            let mut request_prefix = [0; 1];
            tokio::time::timeout(
                Duration::from_secs(1),
                first.read_exact(&mut request_prefix),
            )
            .await
            .expect("the first pooled request should be written")
            .unwrap();
            socket2::SockRef::from(&first)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(first);

            // Second generation: return only one byte of a response frame and
            // reset. Every pending sibling must be replayed on generation 3.
            // Sending a second byte would complete the length prefix with the
            // response's first ID byte, a random length that is invalid
            // (below 12) about 1 time in 21.
            let (mut second, _) = tokio::time::timeout(Duration::from_secs(2), tcp.accept())
                .await
                .expect("queries should reconnect after the request reset")
                .unwrap();
            let query = read_tcp_message(&mut second).await;
            let response = full_response(query).encode();
            let frame_len = u16::try_from(response.len()).unwrap();
            second
                .write_all(&frame_len.to_be_bytes()[..1])
                .await
                .unwrap();
            second.flush().await.unwrap();
            socket2::SockRef::from(&second)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(second);

            let (mut recovered, _) = tokio::time::timeout(Duration::from_secs(2), tcp.accept())
                .await
                .expect("queries should reconnect after the partial-response reset")
                .unwrap();
            let mut recovered_queries = Vec::new();
            for _ in 0..4 {
                recovered_queries.push(read_tcp_message(&mut recovered).await);
            }
            for query in recovered_queries {
                write_tcp_message(&mut recovered, &full_response(query)).await;
            }
        });

        let forwarder = SharedForwarder::new(server).await.unwrap();
        let callers = (0..4)
            .map(|index| {
                let forwarder = forwarder.clone();
                tokio::spawn(async move {
                    let name = format!("reset-sibling-{index}.example.");
                    let response = forwarder
                        .query(
                            &DnsName::from_str(&name).unwrap(),
                            RecordType::TXT,
                            Duration::from_secs(5),
                            false,
                            false,
                        )
                        .await?;
                    Ok::<_, anyhow::Error>((name, response))
                })
            })
            .collect::<Vec<_>>();

        let outcomes = tokio::time::timeout(Duration::from_secs(7), async {
            let mut outcomes = Vec::new();
            for caller in callers {
                outcomes.push(caller.await.unwrap().unwrap());
            }
            outcomes
        })
        .await
        .expect("all four sibling queries should recover after both resets");
        assert_eq!(outcomes.len(), 4);
        for (name, response) in outcomes {
            assert!(!response.header.tc);
            assert!(response.header.ra);
            assert_eq!(response.questions[0].name.to_dotted(), name);
            assert_eq!(response.answers.len(), 1);
        }
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn pooled_forwarder_propagates_do_and_cd() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut query = Message::decode(&packet[..len]).unwrap();
            assert!(query.header.cd);
            assert!(query.edns.as_ref().unwrap().dnssec_ok);
            query.header.qr = true;
            query.header.ra = true;
            udp.send_to(&query.encode(), peer).await.unwrap();
        });

        let pool = SharedForwarder::new(server).await.unwrap();
        let name = DnsName::from_str("example.test").unwrap();
        pool.query(&name, RecordType::A, Duration::from_secs(1), true, true)
            .await
            .unwrap();
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn forwarder_accepts_upstream_rr_failing_zone_admission_and_rejects_misplaced_opt() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
            let query = Message::decode(&packet[..len]).unwrap();

            // 1. WIRE-A-16: send an invalid response carrying OPT in the answer
            //    section first; forwarder must discard it and keep waiting.
            let mut bad_opt_wire = Vec::new();
            bad_opt_wire.extend_from_slice(&query.header.id.to_be_bytes());
            bad_opt_wire.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            query.questions[0].name.encode(&mut bad_opt_wire);
            bad_opt_wire.extend_from_slice(&[0, 1, 0, 1]);
            crate::protocol::edns::EdnsOpt::default().encode_rr(&mut bad_opt_wire);
            udp.send_to(&bad_opt_wire, peer).await.unwrap();

            // 2. WIRE-A-8: send a valid response carrying a valid A answer plus
            //    an HTTPS additional RR whose dohpath lacks `{dns}` (fails
            //    authoritative zone admission, valid on the wire).
            let bad_https_rdata: &[u8] = &[
                0x00, 0x01, 0x00, 0x00, 0x07, 0x00, 0x0a, b'/', b'd', b'n', b's', b'-', b'q', b'u',
                b'e', b'r', b'y',
            ];
            let mut wire = Vec::new();
            wire.extend_from_slice(&query.header.id.to_be_bytes());
            wire.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1]);
            query.questions[0].name.encode(&mut wire);
            wire.extend_from_slice(&[0, 1, 0, 1]);
            wire.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42]);
            wire.extend_from_slice(&[0xc0, 0x0c]);
            wire.extend_from_slice(&u16::from(RecordType::HTTPS).to_be_bytes());
            wire.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            wire.extend_from_slice(&(bad_https_rdata.len() as u16).to_be_bytes());
            wire.extend_from_slice(bad_https_rdata);
            udp.send_to(&wire, peer).await.unwrap();
        });

        let name = DnsName::from_str("wire-a8.example.test").unwrap();
        let response = forward_single(
            &name,
            RecordType::A,
            server,
            Duration::from_secs(2),
            false,
            false,
        )
        .await
        .expect("forwarder must skip misplaced OPT and accept opaque non-zone-admissible RR");
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 42))
        );
        assert_eq!(response.additional.len(), 1);
        assert!(matches!(
            response.additional[0].rdata,
            RData::Raw { type_code: 65, .. }
        ));
        upstream.await.unwrap();
    }
}
