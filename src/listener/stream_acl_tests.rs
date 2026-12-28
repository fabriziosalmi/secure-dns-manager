//! REC-009: the DNS/TCP and DNS-over-TLS listeners apply the recursion ACL to
//! each connection's source address, as the UDP listener does
//! (`udp::shutdown_tests::empty_acl_refuses_recursive_misses_and_default_acl_allows_loopback`).
//! Every test drives the real listener over loopback, so the client source is
//! 127.0.0.1: a restricted ACL that omits it puts the client outside, and one
//! that lists it puts the client inside.

use super::{StreamContext, tcp, tls};
use crate::auth::{catalog::ZoneCatalog, engine::AuthEngine, zone_parser::parse_zone_str};
use crate::cache::CacheStore;
use crate::dnssec::DnssecValidator;
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

const AUTH_NAME: &str = "www.auth.example.test.";
const AUTH_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const RECURSIVE_NAME: &str = "www.recursive.example.net.";
const UPSTREAM_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 99);

/// A forwarder that answers every question with one A record and counts
/// the queries it receives, so a test can prove recursion did or did not run.
struct FakeUpstream {
    addr: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeUpstream {
    async fn start() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let seen = queries.clone();
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                let query = Message::decode(&packet[..length]).unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                let question = query.questions[0].clone();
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
                        an_count: 1,
                        ns_count: 0,
                        ar_count: 0,
                    },
                    answers: vec![ResourceRecord {
                        name: question.name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::A(UPSTREAM_ADDRESS),
                    }],
                    questions: vec![question],
                    authority: vec![],
                    additional: vec![],
                    edns: None,
                };
                socket.send_to(&response.encode(), peer).await.unwrap();
            }
        });
        Self {
            addr,
            queries,
            task,
        }
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The client is 127.0.0.1; this ACL is restricted and does not list it.
fn acl_without_client() -> RecursionAcl {
    RecursionAcl::from_cidrs(&["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()])
}

/// The client is 127.0.0.1; this ACL is restricted to exactly that address.
fn acl_with_client() -> RecursionAcl {
    RecursionAcl::from_cidrs(&["127.0.0.1/32".to_string()])
}

/// One authoritative zone and a forwarding resolver behind the given ACL.
fn stream_context(acl: RecursionAcl, upstream: SocketAddr) -> StreamContext {
    let origin = DnsName::from_str("auth.example.test.").unwrap();
    let zone = parse_zone_str(
        "$TTL 300\n@ SOA ns.auth.example.test. hostmaster.auth.example.test. 1 3600 900 604800 60\n@ NS ns.auth.example.test.\nns A 192.0.2.53\nwww A 192.0.2.10\n",
        &origin,
    )
    .unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert(zone);
    let cache = CacheStore::new(32, 60, 86400, 60);
    StreamContext {
        cache: cache.clone(),
        resolver: Some(Resolver::new(
            cache,
            vec![upstream],
            5,
            DnssecValidator::new(false),
            false,
            30,
        )),
        auth: Some(AuthEngine::new(catalog)),
        rpz: RpzEngine::new(),
        rate_limiter: RateLimiter::new(0),
        acl,
        connection_budget: Arc::new(tokio::sync::Semaphore::new(
            super::MAX_DNS_STREAM_CONNECTIONS,
        )),
        per_source_budget: std::sync::Arc::new(crate::listener::PerSourceStreamLimiter::default()),
        telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
    }
}

/// A recursive (RD=1) A query with no EDNS.
fn query(id: u16, name: &str) -> Vec<u8> {
    Message {
        header: Header {
            id,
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
            name: DnsName::from_str(name).unwrap(),
            qtype: RecordType::A,
            qclass: RecordClass::IN,
        }],
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: None,
    }
    .encode()
}

/// Send one RFC 7766 framed query and read the framed response.
async fn exchange<S>(stream: &mut S, id: u16, name: &str) -> Message
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let wire = query(id, name);
    stream.write_u16(wire.len() as u16).await.unwrap();
    stream.write_all(&wire).await.unwrap();
    stream.flush().await.unwrap();
    let length = tokio::time::timeout(Duration::from_secs(5), stream.read_u16())
        .await
        .expect("the listener must answer")
        .unwrap();
    let mut response = vec![0; usize::from(length)];
    stream.read_exact(&mut response).await.unwrap();
    let response = Message::decode(&response).unwrap();
    assert_eq!(response.header.id, id);
    assert!(response.header.qr);
    response
}

fn single_a(response: &Message) -> Ipv4Addr {
    assert_eq!(response.answers.len(), 1, "{response:?}");
    match response.answers[0].rdata {
        RData::A(address) => address,
        ref other => panic!("expected one A record, got {other:?}"),
    }
}

/// Outside the ACL: a recursive miss is REFUSED with RD echoed and RA clear,
/// exactly as on UDP, and never reaches the upstream; the authoritative
/// zone still answers, with RA clear.
async fn assert_client_outside_acl<S>(stream: &mut S, upstream: &FakeUpstream)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let refused = exchange(stream, 0x0901, RECURSIVE_NAME).await;
    assert_eq!(refused.header.rcode, Rcode::Refused);
    assert!(refused.header.rd);
    assert!(!refused.header.ra);
    assert!(!refused.header.aa);
    assert!(refused.answers.is_empty());
    assert_eq!(
        upstream.queries(),
        0,
        "recursion must not run for the client"
    );

    let authoritative = exchange(stream, 0x0902, AUTH_NAME).await;
    assert_eq!(authoritative.header.rcode, Rcode::NoError);
    assert!(authoritative.header.aa);
    assert!(!authoritative.header.ra);
    assert_eq!(single_a(&authoritative), AUTH_ADDRESS);
    assert_eq!(upstream.queries(), 0);
}

/// Inside the ACL: the recursive miss is resolved through the upstream and
/// both answers advertise RA.
async fn assert_client_inside_acl<S>(stream: &mut S, upstream: &FakeUpstream)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let recursive = exchange(stream, 0x0903, RECURSIVE_NAME).await;
    assert_eq!(recursive.header.rcode, Rcode::NoError);
    assert!(recursive.header.ra);
    assert_eq!(single_a(&recursive), UPSTREAM_ADDRESS);
    assert_eq!(upstream.queries(), 1, "recursion must reach the upstream");

    let authoritative = exchange(stream, 0x0904, AUTH_NAME).await;
    assert_eq!(authoritative.header.rcode, Rcode::NoError);
    assert!(authoritative.header.aa);
    assert!(authoritative.header.ra);
    assert_eq!(single_a(&authoritative), AUTH_ADDRESS);
}

async fn with_tcp_listener(acl: RecursionAcl, inside: bool) {
    let upstream = FakeUpstream::start().await;
    let listener = tcp::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(tcp::serve_listener(
        listener,
        stream_context(acl, upstream.addr),
        shutdown_rx,
    ));

    let mut client = TcpStream::connect(addr).await.unwrap();
    assert_eq!(client.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    if inside {
        assert_client_inside_acl(&mut client, &upstream).await;
    } else {
        assert_client_outside_acl(&mut client, &upstream).await;
    }

    drop(client);
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("TCP listener should stop")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tcp_listener_refuses_recursion_outside_a_restricted_acl_and_still_answers_authoritatively()
{
    with_tcp_listener(acl_without_client(), false).await;
}

#[tokio::test]
async fn tcp_listener_recurses_for_a_client_inside_a_restricted_acl() {
    with_tcp_listener(acl_with_client(), true).await;
}

/// Test-only DoT plumbing. The repository has no certificate generator or
/// fixture and adding one (rcgen) needs approval, so the server presents a
/// freshly generated ECDSA P-256 key with placeholder certificate bytes, and
/// the client accepts any server certificate. The TLS handshake itself, with
/// its CertificateVerify signature over the transcript, is real; only PKI
/// validation, which the ACL does not depend on, is skipped.
mod dot {
    use rustls::DigitallySignedStruct;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use std::sync::Arc;

    #[derive(Debug)]
    struct OneKey(Arc<CertifiedKey>);

    impl ResolvesServerCert for OneKey {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    pub(super) fn acceptor() -> tokio_rustls::TlsAcceptor {
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&key).unwrap();
        let certified = CertifiedKey::new(
            vec![CertificateDer::from(b"rdns test DoT placeholder".to_vec())],
            signing_key,
        );
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneKey(Arc::new(certified))));
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    #[derive(Debug)]
    struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    pub(super) fn connector() -> tokio_rustls::TlsConnector {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    }
}

async fn with_dot_listener(acl: RecursionAcl, inside: bool) {
    let upstream = FakeUpstream::start().await;
    let listener = tls::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(tls::serve_listener(
        listener,
        dot::acceptor(),
        stream_context(acl, upstream.addr),
        shutdown_rx,
    ));

    let tcp = TcpStream::connect(addr).await.unwrap();
    assert_eq!(tcp.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    let mut client = tokio::time::timeout(
        Duration::from_secs(5),
        dot::connector().connect(
            rustls::pki_types::ServerName::try_from("dot.example.test").unwrap(),
            tcp,
        ),
    )
    .await
    .expect("TLS handshake should complete")
    .expect("TLS handshake should succeed");
    if inside {
        assert_client_inside_acl(&mut client, &upstream).await;
    } else {
        assert_client_outside_acl(&mut client, &upstream).await;
    }

    client.shutdown().await.unwrap();
    drop(client);
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("DoT listener should stop")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn dot_listener_refuses_recursion_outside_a_restricted_acl_and_still_answers_authoritatively()
{
    with_dot_listener(acl_without_client(), false).await;
}

#[tokio::test]
async fn dot_listener_recurses_for_a_client_inside_a_restricted_acl() {
    with_dot_listener(acl_with_client(), true).await;
}

/// TRANS-A-2 / WIRE-A-9: a message with QR=1 is a response and is never
/// answered. The client sends response-shaped copies of a recursive
/// question, then a query on the same connection: the first frame it reads
/// must be the answer to that query, and recursion must not have run.
async fn assert_responses_get_no_reply<S>(stream: &mut S, upstream: &FakeUpstream)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    for (id, flags) in [(0x0A01u16, 0x8180u16), (0x0A02, 0x8100), (0x0A03, 0x8583)] {
        let mut wire = query(id, RECURSIVE_NAME);
        wire[2..4].copy_from_slice(&flags.to_be_bytes());
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
    }
    stream.flush().await.unwrap();
    let authoritative = exchange(stream, 0x0A04, AUTH_NAME).await;
    assert_eq!(single_a(&authoritative), AUTH_ADDRESS);
    assert_eq!(upstream.queries(), 0, "a response must not start recursion");
}

#[tokio::test]
async fn tcp_listener_never_answers_a_response() {
    let upstream = FakeUpstream::start().await;
    let listener = tcp::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(tcp::serve_listener(
        listener,
        stream_context(acl_with_client(), upstream.addr),
        shutdown_rx,
    ));

    let mut client = TcpStream::connect(addr).await.unwrap();
    assert_responses_get_no_reply(&mut client, &upstream).await;

    drop(client);
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("TCP listener should stop")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn dot_listener_never_answers_a_response() {
    let upstream = FakeUpstream::start().await;
    let listener = tls::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(tls::serve_listener(
        listener,
        dot::acceptor(),
        stream_context(acl_with_client(), upstream.addr),
        shutdown_rx,
    ));

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut client = tokio::time::timeout(
        Duration::from_secs(5),
        dot::connector().connect(
            rustls::pki_types::ServerName::try_from("dot.example.test").unwrap(),
            tcp,
        ),
    )
    .await
    .expect("TLS handshake should complete")
    .expect("TLS handshake should succeed");
    assert_responses_get_no_reply(&mut client, &upstream).await;

    client.shutdown().await.unwrap();
    drop(client);
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("DoT listener should stop")
        .unwrap()
        .unwrap();
}
