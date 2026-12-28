//! Encrypted DNS-over-QUIC (RFC 9250) upstream forwarding with strict TLS 1.3
//! PKIX certificate validation, ALPN `"doq"`, 0-RTT disabled, Message ID = 0
//! per RFC 9250 §4.2.1, and multiplexed QUIC connection pooling.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use quinn::VarInt;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};

use crate::listener::doq::{
    DOQ_PROTOCOL_ERROR, DOQ_REQUEST_CANCELLED, MAX_DNS_WIRE_SIZE, has_tcp_keepalive,
};
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{Question, RecordClass, RecordType};

/// Idle timeout for pooled outbound DoQ connections.
const DOQ_UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// RFC 9250 §4.4: a connection that has been quiet for this long is close to
/// its idle timeout, so the next query opens a new one.
const DOQ_UPSTREAM_MAX_QUIET: Duration = Duration::from_secs(20);

/// A server acknowledges a query within a round trip, also when the answer
/// takes longer. After this time without any packet the connection is dead.
const DOQ_UPSTREAM_DEAD_AFTER: Duration = Duration::from_secs(1);

#[derive(Default)]
struct DoqPoolState {
    endpoint: Option<quinn::Endpoint>,
    connection: Option<PooledConnection>,
}

struct PooledConnection {
    conn: quinn::Connection,
    last_answer: Instant,
}

/// Validated DNS-over-QUIC upstream endpoint with a pooled QUIC connection.
#[derive(Clone)]
pub struct DoqUpstreamTarget {
    pub addr: SocketAddr,
    pub server_name: String,
    client_config: quinn::ClientConfig,
    pool: Arc<Mutex<DoqPoolState>>,
    /// Held during a handshake. Queries that arrive meanwhile wait for that
    /// connection instead of opening their own (RFC 9250 §5.5.1), and a server
    /// that is down gets one attempt at a time (§5.2).
    connecting: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for DoqUpstreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoqUpstreamTarget")
            .field("addr", &self.addr)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl DoqUpstreamTarget {
    /// Build a strictly authenticated RFC 9250 DoQ upstream target.
    ///
    /// Uses `ca_file` when provided, otherwise loads standard OS root CA
    /// certificates. Enforces TLS 1.3, ALPN `"doq"`, strict PKIX hostname
    /// verification, and disables 0-RTT early data.
    pub fn new(
        addr: SocketAddr,
        server_name: &str,
        ca_file: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let name = server_name.trim();
        let _ = ServerName::try_from(name.to_string())
            .map_err(|_| anyhow::anyhow!("invalid DoQ upstream TLS server_name '{server_name}'"))?;
        let roots = super::dot_upstream::load_root_cert_store(ca_file)?;
        build_target(addr, name, roots)
    }

    fn pooled_connection(&self) -> Option<quinn::Connection> {
        let pool = self.pool.lock();
        let pooled = pool.connection.as_ref()?;
        (pooled.conn.close_reason().is_none()
            && pooled.last_answer.elapsed() < DOQ_UPSTREAM_MAX_QUIET)
            .then(|| pooled.conn.clone())
    }

    /// The pooled connection, or a new one. The flag says that it is pooled.
    async fn connection(&self) -> anyhow::Result<(quinn::Connection, bool)> {
        if let Some(conn) = self.pooled_connection() {
            return Ok((conn, true));
        }
        let _turn = self.connecting.lock().await;
        if let Some(conn) = self.pooled_connection() {
            return Ok((conn, true));
        }

        let connecting = self
            .endpoint()?
            .connect(self.addr, &self.server_name)
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to initiate DoQ QUIC connection to {} ({}): {e}",
                    self.addr,
                    self.server_name
                )
            })?;
        let conn = connecting.await.map_err(|e| {
            anyhow::anyhow!(
                "DoQ QUIC handshake to {} ({}) failed: {e}",
                self.addr,
                self.server_name
            )
        })?;
        self.pool.lock().connection = Some(PooledConnection {
            conn: conn.clone(),
            last_answer: Instant::now(),
        });
        Ok((conn, false))
    }

    fn endpoint(&self) -> anyhow::Result<quinn::Endpoint> {
        let mut pool = self.pool.lock();
        if let Some(endpoint) = &pool.endpoint {
            return Ok(endpoint.clone());
        }
        let bind_addr = if self.addr.is_ipv4() {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr).map_err(|e| {
            anyhow::anyhow!(
                "failed to bind DoQ client UDP socket for {}: {e}",
                self.addr
            )
        })?;
        endpoint.set_default_client_config(self.client_config.clone());
        pool.endpoint = Some(endpoint.clone());
        Ok(endpoint)
    }

    /// Run `change` on the pool entry of `conn`, if it is still the pooled one.
    fn with_pooled(
        &self,
        conn: &quinn::Connection,
        change: impl FnOnce(&mut Option<PooledConnection>),
    ) {
        let mut pool = self.pool.lock();
        if pool
            .connection
            .as_ref()
            .is_some_and(|pooled| pooled.conn.stable_id() == conn.stable_id())
        {
            change(&mut pool.connection);
        }
    }
}

/// The stream of one query. Dropped before the answer is complete, because of
/// a timeout or because another upstream answered first, it cancels the query
/// (RFC 9250 §4.3.1).
struct QueryStream<'a> {
    target: &'a DoqUpstreamTarget,
    conn: &'a quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    started: Instant,
    datagrams_before: u64,
    sent: bool,
    done: bool,
}

impl QueryStream<'_> {
    /// RFC 9250 §4.3.3: a protocol error is fatal to the connection.
    fn protocol_error(&mut self, reason: &'static str) -> anyhow::Error {
        self.conn
            .close(VarInt::from_u32(DOQ_PROTOCOL_ERROR), reason.as_bytes());
        anyhow::anyhow!("DoQ protocol error of {}: {reason}", self.target.addr)
    }

    /// Send the query and return the one response, without its length field.
    async fn exchange(&mut self, frame: &[u8]) -> anyhow::Result<Vec<u8>> {
        use quinn::{ReadError, ReadToEndError, WriteError};

        match self.send.write_all(frame).await {
            Ok(()) => {}
            Err(WriteError::Stopped(_)) => {
                return Err(self.protocol_error("STOP_SENDING for a query"));
            }
            Err(e) => anyhow::bail!("DoQ write to {} failed: {e}", self.target.addr),
        }
        self.send.finish()?;
        self.sent = true;

        let mut framed = match self.recv.read_to_end(2 + MAX_DNS_WIRE_SIZE).await {
            Ok(framed) => framed,
            Err(ReadToEndError::TooLong) => {
                return Err(self.protocol_error("more than one response to a query"));
            }
            // The server gave up on this query only (RFC 9250 §4.3.2).
            Err(ReadToEndError::Read(ReadError::Reset(code))) => {
                self.done = true;
                anyhow::bail!(
                    "DoQ upstream {} abandoned the query (error code {code})",
                    self.target.addr
                );
            }
            Err(e) => anyhow::bail!("DoQ read from {} failed: {e}", self.target.addr),
        };
        self.done = true;
        let declared = match framed.first_chunk::<2>() {
            Some(len) => usize::from(u16::from_be_bytes(*len)),
            None => return Err(self.protocol_error("FIN before the end of the response")),
        };
        let wire = framed.split_off(2);
        if wire.len() < declared {
            return Err(self.protocol_error("FIN before the end of the response"));
        }
        if wire.len() > declared {
            return Err(self.protocol_error("more than one response to a query"));
        }
        if wire.len() < HEADER_SIZE {
            return Err(self.protocol_error("message without a DNS header"));
        }
        if wire[..2] != [0, 0] {
            return Err(self.protocol_error("non-zero Message ID"));
        }
        Ok(wire)
    }
}

impl Drop for QueryStream<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let cancelled = VarInt::from_u32(DOQ_REQUEST_CANCELLED);
        if !self.sent {
            // Without this the stream would end with a FIN inside the query.
            let _ = self.send.reset(cancelled);
        }
        let _ = self.recv.stop(cancelled);
        if self.started.elapsed() >= DOQ_UPSTREAM_DEAD_AFTER
            && self.conn.stats().udp_rx.datagrams == self.datagrams_before
        {
            self.target.with_pooled(self.conn, |pooled| *pooled = None);
        }
    }
}

fn build_target(
    addr: SocketAddr,
    server_name: &str,
    roots: RootCertStore,
) -> anyhow::Result<DoqUpstreamTarget> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // RFC 9250 §3.1: ALPN token MUST be "doq".
    tls_config.alpn_protocols = vec![b"doq".to_vec()];
    // RFC 9250 §4.5: disable 0-RTT early data to avoid replay risks.
    tls_config.enable_early_data = false;

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| anyhow::anyhow!("failed to build DoQ QUIC TLS client config: {e}"))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = DOQ_UPSTREAM_IDLE_TIMEOUT.try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    // RFC 9250 §4.3.3: a server must not open streams.
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    // RFC 9250 §5.4: hide the size of the messages.
    transport.pad_to_mtu(true);
    client_config.transport_config(Arc::new(transport));

    Ok(DoqUpstreamTarget {
        addr,
        server_name: server_name.to_string(),
        client_config,
        pool: Arc::new(Mutex::new(DoqPoolState::default())),
        connecting: Arc::new(tokio::sync::Mutex::new(())),
    })
}

/// Forward a DNS query to configured RFC 9250 DoQ upstreams with hedged
/// failover inside a single timeout budget.
#[allow(clippy::too_many_arguments)]
impl super::UpstreamTarget for DoqUpstreamTarget {
    fn address(&self) -> SocketAddr {
        self.addr
    }
}

pub(crate) async fn forward_doq(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    upstreams: &[DoqUpstreamTarget],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    super::hedged_upstream_query(
        "DoQ",
        (question_name, question_type),
        upstreams,
        timeout,
        move |target, remaining| {
            let name = question_name.clone();
            async move {
                let result = exchange_doq_query(
                    &name,
                    question_type,
                    question_class,
                    &target,
                    remaining,
                    dnssec_ok,
                    checking_disabled,
                )
                .await;
                (target.addr, result)
            }
        },
    )
    .await
}

async fn exchange_doq_query(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    target: &DoqUpstreamTarget,
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    // RFC 9250 §4.2.1: Message ID MUST be 0 over QUIC.
    let query = Message {
        header: Header {
            id: 0,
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
            ar_count: 1,
        },
        questions: vec![Question {
            name: question_name.clone(),
            qtype: question_type,
            qclass: question_class,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: Some(super::outbound_query_edns(dnssec_ok)),
    };
    let wire = query.encode();
    let wire_len = u16::try_from(wire.len())
        .map_err(|_| anyhow::anyhow!("DoQ query exceeds 65535-byte RFC 9250 frame limit"))?;

    let mut frame = Vec::with_capacity(2 + wire.len());
    frame.extend_from_slice(&wire_len.to_be_bytes());
    frame.extend_from_slice(&wire);

    tokio::time::timeout(timeout, async {
        loop {
            let (conn, pooled) = target.connection().await?;
            let result = exchange_on_connection(target, &conn, &frame, &query).await;
            // The server may close a pooled connection just as it is used
            // again. A QUERY can be repeated, so ask once more on a new one.
            let closed_by_server = conn
                .close_reason()
                .is_some_and(|reason| reason != quinn::ConnectionError::LocallyClosed);
            if result.is_err() && pooled && closed_by_server {
                continue;
            }
            return result;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("DoQ upstream {} timed out", target.addr))?
}

async fn exchange_on_connection(
    target: &DoqUpstreamTarget,
    conn: &quinn::Connection,
    frame: &[u8],
    query: &Message,
) -> anyhow::Result<Message> {
    let datagrams_before = conn.stats().udp_rx.datagrams;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("DoQ stream to {} failed: {e}", target.addr))?;
    let mut stream = QueryStream {
        target,
        conn,
        send,
        recv,
        started: Instant::now(),
        datagrams_before,
        sent: false,
        done: false,
    };
    let wire = stream.exchange(frame).await?;
    target.with_pooled(conn, |pooled| {
        if let Some(pooled) = pooled {
            pooled.last_answer = Instant::now();
        }
    });

    let response = Message::decode(&wire)?;
    if has_tcp_keepalive(response.edns.as_ref()) {
        return Err(stream.protocol_error("edns-tcp-keepalive option"));
    }
    if !super::forwarder::response_matches_query(&response, query) {
        anyhow::bail!("DoQ upstream {} response does not match query", target.addr);
    }
    if response.header.tc {
        anyhow::bail!("DoQ upstream {} has only a truncated answer", target.addr);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::cache::CacheStore;
    use crate::dnssec::DnssecValidator;
    use crate::listener::doq::{
        DEFAULT_DOQ_IDLE_TIMEOUT_SECS, DEFAULT_DOQ_MAX_CONCURRENT_STREAMS, ReloadableDoqConfig,
        bind as bind_doq, serve_listener as serve_doq_listener,
    };
    use crate::listener::{PerSourceStreamLimiter, StreamContext};
    use crate::protocol::rdata::RData;
    use crate::resolver::Resolver;
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use crate::telemetry::MetricsRegistry;
    use tokio::sync::{Semaphore, watch};

    use crate::resolver::dot_upstream::tests::generate_test_pki;

    #[tokio::test]
    async fn doq_upstream_forwards_over_quic_enforces_pkix_san_reuses_conn_and_fails_over() {
        let pki = generate_test_pki("doq-upstream.test");

        let catalog = ZoneCatalog::new();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN doq.test.\n@ 3600 IN SOA ns1.doq.test. admin.doq.test. 1 3600 900 604800 300\n@ 3600 IN NS ns1.doq.test.\nedge 300 IN A 192.0.2.50\nedge2 300 IN A 192.0.2.51\n",
            &DnsName::from_str("doq.test.").unwrap(),
        )
        .unwrap();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let socket = bind_doq(bind_addr).unwrap();
        let doq_addr = socket.local_addr().unwrap();
        let reloadable = ReloadableDoqConfig::from_files(
            pki.server_cert.clone(),
            pki.server_key.clone(),
            DEFAULT_DOQ_MAX_CONCURRENT_STREAMS,
            Duration::from_secs(DEFAULT_DOQ_IDLE_TIMEOUT_SECS),
        )
        .unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = StreamContext {
            cache: CacheStore::new(100, 60, 3600, 300),
            resolver: None,
            auth,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(1000),
            acl: RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
            connection_budget: Arc::new(Semaphore::new(64)),
            per_source_budget: PerSourceStreamLimiter::new(64),
            telemetry: Arc::new(MetricsRegistry::new()),
        };
        let server_task = tokio::spawn(serve_doq_listener(socket, reloadable, ctx, shutdown_rx));

        // 1. Valid CA + matching SNI/SAN -> NOERROR + 192.0.2.50 via Resolver.
        let valid_target =
            DoqUpstreamTarget::new(doq_addr, "doq-upstream.test", Some(&pki.ca_cert)).unwrap();
        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            Vec::new(),
            16,
            DnssecValidator::new(false),
            false,
            30,
        );
        resolver
            .set_doq_forwarders(vec![valid_target.clone()])
            .unwrap();

        let q1 = DnsName::from_str("edge.doq.test.").unwrap();
        let resp1 = resolver
            .resolve(&q1, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(resp1.header.rcode, Rcode::NoError);
        assert_eq!(resp1.answers.len(), 1);
        assert_eq!(
            resp1.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 50))
        );

        // Second query reuses the pooled QUIC connection.
        let q2 = DnsName::from_str("edge2.doq.test.").unwrap();
        let resp2 = resolver
            .resolve(&q2, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(resp2.header.rcode, Rcode::NoError);
        assert_eq!(resp2.answers.len(), 1);
        assert_eq!(
            resp2.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 51))
        );

        // 2. Break-test: wrong SNI/SAN must fail closed.
        let wrong_san =
            DoqUpstreamTarget::new(doq_addr, "wrong-doq-host.test", Some(&pki.ca_cert)).unwrap();
        let err = forward_doq(
            &q1,
            RecordType::A,
            RecordClass::IN,
            &[wrong_san],
            Duration::from_secs(3),
            false,
            false,
        )
        .await;
        assert!(err.is_err(), "wrong SAN must fail DoQ TLS 1.3 verification");

        // 3. Break-test: untrusted CA must fail closed.
        let wrong_ca =
            DoqUpstreamTarget::new(doq_addr, "doq-upstream.test", Some(&pki.other_ca_cert))
                .unwrap();
        let err_ca = forward_doq(
            &q1,
            RecordType::A,
            RecordClass::IN,
            &[wrong_ca],
            Duration::from_secs(3),
            false,
            false,
        )
        .await;
        assert!(
            err_ca.is_err(),
            "untrusted CA must fail DoQ TLS 1.3 verification"
        );

        // 4. Failover: unreachable first DoQ upstream -> falls over to healthy second DoQ upstream.
        let dead_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_udp.local_addr().unwrap();
        drop(dead_udp);
        let dead_target =
            DoqUpstreamTarget::new(dead_addr, "doq-upstream.test", Some(&pki.ca_cert)).unwrap();
        let failover = forward_doq(
            &q1,
            RecordType::A,
            RecordClass::IN,
            &[dead_target, valid_target],
            Duration::from_secs(5),
            false,
            false,
        )
        .await
        .expect("failover to healthy DoQ upstream must succeed");
        assert_eq!(failover.header.rcode, Rcode::NoError);
        assert_eq!(
            failover.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 50))
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    /// What the scripted server does with a query.
    #[derive(Clone)]
    enum Reply {
        /// Send these octets and a FIN.
        Stream(Vec<u8>),
        /// Send these octets and leave the stream open.
        NoFin(Vec<u8>),
        Reset,
        /// Close the connection.
        Close,
        Silent,
    }

    #[derive(Debug, PartialEq)]
    enum Seen {
        Connected,
        Query,
        Cancelled(u64),
        Closed(u64),
    }

    /// A DoQ server that takes its replies from a list, and reports what it sees.
    fn scripted_server(
        pki: &crate::resolver::dot_upstream::tests::EphemeralPki,
        replies: Vec<Reply>,
    ) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
        let (mut tls, _) = crate::listener::tls::build_rustls_server_config_with_sni(
            &pki.server_cert,
            &pki.server_key,
            &[],
            &[b"doq".to_vec()],
        )
        .unwrap();
        tls.max_early_data_size = 0;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (seen, events) = tokio::sync::mpsc::unbounded_channel();
        let replies = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let (seen, replies) = (seen.clone(), replies.clone());
                tokio::spawn(async move {
                    let conn = incoming.await.unwrap();
                    let _ = seen.send(Seen::Connected);
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let _ = seen.send(Seen::Query);
                        let (seen, replies, conn) = (seen.clone(), replies.clone(), conn.clone());
                        tokio::spawn(async move {
                            let query = recv.read_to_end(1000).await.unwrap();
                            assert_eq!(query[2..4], [0, 0], "the Message ID must be 0");
                            let reply = replies.lock().pop_front().unwrap_or(Reply::Silent);
                            match reply {
                                Reply::Stream(octets) => {
                                    let _ = send.write_all(&octets).await;
                                    let _ = send.finish();
                                }
                                Reply::NoFin(octets) => send.write_all(&octets).await.unwrap(),
                                Reply::Reset => send.reset(VarInt::from_u32(1)).unwrap(),
                                Reply::Close => conn.close(VarInt::from_u32(0), b""),
                                Reply::Silent => {}
                            }
                            if let Ok(Some(code)) = send.stopped().await {
                                let _ = seen.send(Seen::Cancelled(code.into_inner()));
                            }
                        });
                    }
                    if let Some(quinn::ConnectionError::ApplicationClosed(close)) =
                        conn.close_reason()
                    {
                        let _ = seen.send(Seen::Closed(close.error_code.into_inner()));
                    }
                });
            }
        });
        (addr, events)
    }

    fn answer(change: impl FnOnce(&mut Message)) -> Vec<u8> {
        let mut message = Message {
            header: Header {
                id: 0,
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
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: DnsName::from_str("a.test.").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        change(&mut message);
        let wire = message.encode();
        [&u16::try_from(wire.len()).unwrap().to_be_bytes(), &wire[..]].concat()
    }

    async fn ask(target: &DoqUpstreamTarget, timeout: Duration) -> anyhow::Result<Message> {
        exchange_doq_query(
            &DnsName::from_str("a.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
            target,
            timeout,
            false,
            false,
        )
        .await
    }

    async fn next(events: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>) -> Seen {
        tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .expect("an event at the server")
            .unwrap()
    }

    const LONG: Duration = Duration::from_secs(5);

    /// RFC 9250 §4.3.3: a protocol error of the server closes the connection.
    #[tokio::test]
    async fn a_protocol_error_of_the_server_closes_the_connection() {
        let pki = generate_test_pki("doq-upstream.test");
        let good = answer(|_| {});
        let keepalive = answer(|message| {
            let mut edns = crate::resolver::outbound_query_edns(false);
            edns.options = vec![crate::protocol::edns::EdnsOption::tcp_keepalive(10)];
            message.header.ar_count = 1;
            message.edns = Some(edns);
        });
        for (octets, reason) in [
            (answer(|m| m.header.id = 9), "non-zero Message ID"),
            (keepalive, "edns-tcp-keepalive option"),
            (
                [good.clone(), good.clone()].concat(),
                "more than one response to a query",
            ),
            (vec![0; 70_000], "more than one response to a query"),
            (
                good[..good.len() - 1].to_vec(),
                "FIN before the end of the response",
            ),
            (Vec::new(), "FIN before the end of the response"),
            (vec![0, 0], "message without a DNS header"),
        ] {
            let (addr, mut events) = scripted_server(
                &pki,
                vec![Reply::Stream(octets), Reply::Stream(good.clone())],
            );
            let target =
                DoqUpstreamTarget::new(addr, "doq-upstream.test", Some(&pki.ca_cert)).unwrap();
            let error = ask(&target, LONG).await.unwrap_err().to_string();
            assert!(error.ends_with(reason), "{error}");
            assert_eq!(next(&mut events).await, Seen::Connected);
            assert_eq!(next(&mut events).await, Seen::Query);
            loop {
                match next(&mut events).await {
                    Seen::Closed(code) => {
                        assert_eq!(code, u64::from(DOQ_PROTOCOL_ERROR));
                        break;
                    }
                    Seen::Cancelled(_) => {}
                    other => panic!("{reason}: {other:?}"),
                }
            }
            ask(&target, LONG).await.expect("a new connection works");
        }
    }

    /// RFC 9250 §4.3.1, §4.3.2 and §4.4.
    #[tokio::test]
    async fn an_unanswered_query_is_cancelled_and_a_closed_connection_replaced() {
        let pki = generate_test_pki("doq-upstream.test");
        let good = answer(|_| {});
        let (addr, mut events) = scripted_server(
            &pki,
            vec![
                Reply::Reset,
                Reply::Silent,
                Reply::NoFin(good.clone()),
                Reply::Stream(answer(|m| m.header.tc = true)),
                Reply::Close,
                Reply::Stream(good.clone()),
                Reply::Stream(good.clone()),
            ],
        );
        let target = DoqUpstreamTarget::new(addr, "doq-upstream.test", Some(&pki.ca_cert)).unwrap();
        let short = Duration::from_millis(300);

        let reset = ask(&target, LONG).await.unwrap_err().to_string();
        assert!(reset.contains("abandoned the query"), "{reset}");
        assert_eq!(next(&mut events).await, Seen::Connected);
        assert_eq!(next(&mut events).await, Seen::Query);

        // No answer, and an answer without a FIN: the query is cancelled.
        for _ in 0..2 {
            assert!(ask(&target, short).await.is_err());
            assert_eq!(next(&mut events).await, Seen::Query);
            assert_eq!(
                next(&mut events).await,
                Seen::Cancelled(u64::from(DOQ_REQUEST_CANCELLED))
            );
        }

        let truncated = ask(&target, LONG).await.unwrap_err().to_string();
        assert!(truncated.contains("truncated"), "{truncated}");
        assert_eq!(next(&mut events).await, Seen::Query);

        // The server closes the connection under the query, which is repeated.
        ask(&target, LONG).await.expect("asked again");
        assert_eq!(next(&mut events).await, Seen::Query);
        assert_eq!(next(&mut events).await, Seen::Connected);
        assert_eq!(next(&mut events).await, Seen::Query);

        // A connection that was quiet for too long is not used again.
        target.pool.lock().connection.as_mut().unwrap().last_answer =
            Instant::now().checked_sub(DOQ_UPSTREAM_MAX_QUIET).unwrap();
        ask(&target, LONG).await.unwrap();
        let mut rest = vec![next(&mut events).await];
        while !rest.contains(&Seen::Query) {
            rest.push(next(&mut events).await);
        }
        assert!(rest.contains(&Seen::Connected), "{rest:?}");
    }

    /// RFC 9250 §5.5.1: queries that arrive together share one connection.
    #[tokio::test]
    async fn concurrent_first_queries_share_one_connection() {
        let pki = generate_test_pki("doq-upstream.test");
        let (addr, mut events) = scripted_server(&pki, vec![Reply::Stream(answer(|_| {})); 20]);
        let target = DoqUpstreamTarget::new(addr, "doq-upstream.test", Some(&pki.ca_cert)).unwrap();
        let mut queries = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let target = target.clone();
            queries.spawn(async move { ask(&target, LONG).await.map(drop) });
        }
        while let Some(result) = queries.join_next().await {
            result.unwrap().unwrap();
        }
        let mut connections = 0;
        while let Ok(event) = events.try_recv() {
            connections += usize::from(event == Seen::Connected);
        }
        assert_eq!(connections, 1);
    }

    /// A server that restarted without a word does not acknowledge anything.
    #[tokio::test]
    async fn a_dead_connection_is_not_used_again() {
        let pki = generate_test_pki("doq-upstream.test");
        let good = Reply::Stream(answer(|_| {}));
        let (server, mut events) = scripted_server(&pki, vec![good.clone(), good]);
        let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = front.local_addr().unwrap();
        // A relay that drops the client's packets when told to.
        let paused = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let relay_paused = paused.clone();
        tokio::spawn(async move {
            let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (mut up, mut down) = (vec![0u8; 65_535], vec![0u8; 65_535]);
            let mut client = None;
            loop {
                tokio::select! {
                    Ok((n, from)) = front.recv_from(&mut up) => {
                        client = Some(from);
                        if relay_paused.load(std::sync::atomic::Ordering::Relaxed) {
                            continue;
                        }
                        let _ = back.send_to(&up[..n], server).await;
                    }
                    Ok(n) = back.recv(&mut down) => {
                        if let Some(client) = client {
                            let _ = front.send_to(&down[..n], client).await;
                        }
                    }
                }
            }
        });
        let target = DoqUpstreamTarget::new(addr, "doq-upstream.test", Some(&pki.ca_cert)).unwrap();
        ask(&target, LONG).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        paused.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(ask(&target, Duration::from_millis(1500)).await.is_err());
        paused.store(false, std::sync::atomic::Ordering::Relaxed);
        ask(&target, LONG).await.expect("a new connection");
        let mut connections = 0;
        while let Ok(event) = events.try_recv() {
            connections += usize::from(event == Seen::Connected);
        }
        assert_eq!(connections, 2);
    }
}
