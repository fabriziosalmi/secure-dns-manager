//! Encrypted DNS-over-TLS (RFC 7858) upstream forwarding with strict PKIX
//! certificate validation and SNI/SAN hostname authentication.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use super::tcp_pool::{TcpUpstreamPool, TlsPeer};
use crate::protocol::edns::{EdnsOption, opt_code};
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{Question, RecordClass, RecordType};

/// Standard system CA bundle locations checked when no custom `ca_file` is configured.
const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
    "/usr/local/etc/openssl@3/cert.pem",
];

/// Validated DNS-over-TLS upstream endpoint. Its queries are pipelined on one
/// connection (RFC 7858 §§3.3, 3.4), which its clones share.
#[derive(Clone)]
pub struct DotUpstreamTarget {
    pub addr: SocketAddr,
    pub server_name: ServerName<'static>,
    pool: TcpUpstreamPool,
}

impl std::fmt::Debug for DotUpstreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DotUpstreamTarget")
            .field("addr", &self.addr)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl DotUpstreamTarget {
    /// Build a strictly authenticated DoT upstream target.
    ///
    /// Uses `ca_file` when provided, otherwise loads standard OS root CA
    /// certificates. Fails closed if no valid trust anchors can be loaded or
    /// if `server_name` is invalid.
    pub fn new(
        addr: SocketAddr,
        server_name: &str,
        ca_file: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let parsed_name = ServerName::try_from(server_name.to_string())
            .map_err(|_| anyhow::anyhow!("invalid DoT upstream TLS server_name '{server_name}'"))?;
        let roots = load_root_cert_store(ca_file)?;
        build_target(addr, parsed_name, roots)
    }

    /// Build a strictly authenticated DoT upstream target from in-memory PEM
    /// CA certificates (used by integration tests and private-PKI fixtures).
    #[cfg(test)]
    #[allow(dead_code)]
    pub fn from_ca_pem_bytes(
        addr: SocketAddr,
        server_name: &str,
        ca_pem: &[u8],
    ) -> anyhow::Result<Self> {
        let parsed_name = ServerName::try_from(server_name.to_string())
            .map_err(|_| anyhow::anyhow!("invalid DoT upstream TLS server_name '{server_name}'"))?;
        let mut roots = RootCertStore::empty();
        let mut loaded = 0usize;
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            let cert = cert.map_err(|e| anyhow::anyhow!("failed to parse PEM CA cert: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| anyhow::anyhow!("failed to add CA cert to trust store: {e}"))?;
            loaded += 1;
        }
        if loaded == 0 {
            anyhow::bail!("no valid CA certificates found in PEM input");
        }
        build_target(addr, parsed_name, roots)
    }
}

fn build_target(
    addr: SocketAddr,
    server_name: ServerName<'static>,
    roots: RootCertStore,
) -> anyhow::Result<DotUpstreamTarget> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // RFC 7858 §3.1 / RFC 8310: advertise the DNS-over-TLS ALPN token "dot".
    config.alpn_protocols = vec![b"dot".to_vec()];
    Ok(DotUpstreamTarget {
        addr,
        server_name: server_name.clone(),
        pool: TcpUpstreamPool::over_tls(TlsPeer {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
        }),
    })
}

pub(crate) fn load_root_cert_store(ca_file: Option<&Path>) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let load_pem_file = |path: &Path, store: &mut RootCertStore| -> anyhow::Result<usize> {
        let mut count = 0usize;
        for cert in CertificateDer::pem_file_iter(path)
            .map_err(|e| anyhow::anyhow!("failed to open CA bundle {}: {e}", path.display()))?
        {
            let cert = cert
                .map_err(|e| anyhow::anyhow!("failed to parse CA cert {}: {e}", path.display()))?;
            if store.add(cert).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    };

    if let Some(path) = ca_file {
        let count = load_pem_file(path, &mut roots)?;
        if count == 0 {
            anyhow::bail!(
                "no valid CA certificates found in configured ca_file {}",
                path.display()
            );
        }
        return Ok(roots);
    }

    for candidate in SYSTEM_CA_BUNDLE_PATHS {
        let path = Path::new(candidate);
        if path.exists()
            && let Ok(count) = load_pem_file(path, &mut roots)
            && count > 0
        {
            return Ok(roots);
        }
    }

    anyhow::bail!(
        "no system CA bundle found for DoT upstream verification; configure resolver.dot_forwarders[].ca_file"
    )
}

/// Forward a DNS query to configured RFC 7858 DoT upstreams with hedged
/// failover inside a single timeout budget.
#[allow(clippy::too_many_arguments)]
impl super::UpstreamTarget for DotUpstreamTarget {
    fn address(&self) -> SocketAddr {
        self.addr
    }
}

pub(crate) async fn forward_dot(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    upstreams: &[DotUpstreamTarget],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    super::hedged_upstream_query(
        "DoT",
        (question_name, question_type),
        upstreams,
        timeout,
        move |target, remaining| {
            let name = question_name.clone();
            async move {
                let result = exchange_dot_query(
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

async fn exchange_dot_query(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    target: &DotUpstreamTarget,
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    let mut id_bytes = [0u8; 2];
    getrandom::fill(&mut id_bytes).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
    let query_id = u16::from_be_bytes(id_bytes);

    // RFC 7828 §3.2.1: ask how long the server keeps an idle connection.
    let mut edns = super::outbound_query_edns(dnssec_ok);
    edns.options.push(EdnsOption {
        code: opt_code::TCP_KEEPALIVE,
        data: Vec::new(),
    });
    let query = Message {
        header: Header {
            id: query_id,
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
        edns: Some(edns),
    };
    let response = target
        .pool
        .query(target.addr, query.clone(), timeout)
        .await
        .map_err(|e| e.context(format!("DoT upstream {}", target.addr)))?;
    if !super::forwarder::response_matches_query(&response, &query) {
        anyhow::bail!(
            "DoT upstream {} response did not match query ID/question (RFC 5452)",
            target.addr
        );
    }
    if response.header.tc {
        anyhow::bail!(
            "DoT upstream {} returned unexpected TC=1 over TLS",
            target.addr
        );
    }
    Ok(response)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::cache::CacheStore;
    use crate::dnssec::DnssecValidator;
    use crate::listener::tls::{ReloadableTlsAcceptor, bind as bind_tls, serve_listener};
    use crate::listener::{PerSourceStreamLimiter, StreamContext};
    use crate::protocol::rdata::RData;
    use crate::resolver::Resolver;
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use crate::telemetry::MetricsRegistry;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::process::Command;
    use tokio::sync::{Semaphore, watch};

    pub(in crate::resolver) struct EphemeralPki {
        pub(in crate::resolver) dir: std::path::PathBuf,
        pub(in crate::resolver) ca_cert: std::path::PathBuf,
        pub(in crate::resolver) other_ca_cert: std::path::PathBuf,
        pub(in crate::resolver) server_cert: std::path::PathBuf,
        pub(in crate::resolver) server_key: std::path::PathBuf,
    }

    impl Drop for EphemeralPki {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    pub(in crate::resolver) fn generate_test_pki(san: &str) -> EphemeralPki {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("rdns-dot-up-test-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();

        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.crt");
        let other_ca_key = dir.join("other-ca.key");
        let other_ca_cert = dir.join("other-ca.crt");
        let server_key = dir.join("server.key");
        let server_csr = dir.join("server.csr");
        let server_cert = dir.join("server.crt");
        let ext_file = dir.join("server.ext");

        let run_openssl = |args: &[&str]| {
            let out = Command::new("openssl").args(args).output().unwrap();
            assert!(
                out.status.success(),
                "openssl test fixture generation failed with status {:?}",
                out.status.code()
            );
        };

        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=rdns test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
        ]);
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=rdns untrusted CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            other_ca_key.to_str().unwrap(),
            "-out",
            other_ca_cert.to_str().unwrap(),
        ]);
        run_openssl(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={san}"),
            "-keyout",
            server_key.to_str().unwrap(),
            "-out",
            server_csr.to_str().unwrap(),
        ]);
        std::fs::write(
            &ext_file,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{san}\n"
            ),
        )
        .unwrap();
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            server_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            ext_file.to_str().unwrap(),
            "-out",
            server_cert.to_str().unwrap(),
        ]);

        EphemeralPki {
            dir,
            ca_cert,
            other_ca_cert,
            server_cert,
            server_key,
        }
    }

    #[tokio::test]
    async fn dot_upstream_forwards_over_tls_enforces_pkix_san_and_fails_over() {
        let pki = generate_test_pki("dot-upstream.test");

        let catalog = ZoneCatalog::new();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN secure.test.\n@ 3600 IN SOA ns1.secure.test. admin.secure.test. 1 3600 900 604800 300\n@ 3600 IN NS ns1.secure.test.\napp 300 IN A 198.51.100.77\n",
            &DnsName::from_str("secure.test.").unwrap(),
        )
        .unwrap();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));

        let bound = bind_tls(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let dot_addr = bound.local_addr().unwrap();
        let acceptor =
            ReloadableTlsAcceptor::from_files(pki.server_cert.clone(), pki.server_key.clone())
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
        let server_task = tokio::spawn(serve_listener(bound, acceptor, ctx, shutdown_rx));

        // 1. Valid CA + matching SNI/SAN -> NOERROR + 198.51.100.77 via Resolver.
        let valid_target =
            DotUpstreamTarget::new(dot_addr, "dot-upstream.test", Some(&pki.ca_cert)).unwrap();
        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            Vec::new(),
            16,
            DnssecValidator::new(false),
            false,
            30,
        );
        resolver
            .set_dot_forwarders(vec![valid_target.clone()])
            .unwrap();

        let qname = DnsName::from_str("app.secure.test.").unwrap();
        let resp = resolver
            .resolve(&qname, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(resp.header.rcode, Rcode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A(Ipv4Addr::new(198, 51, 100, 77))
        );

        // 2. Break-test: wrong SNI/SAN must fail closed (SERVFAIL).
        let wrong_san =
            DotUpstreamTarget::new(dot_addr, "wrong-host.test", Some(&pki.ca_cert)).unwrap();
        let err = forward_dot(
            &qname,
            RecordType::A,
            RecordClass::IN,
            &[wrong_san],
            Duration::from_secs(3),
            false,
            false,
        )
        .await;
        assert!(err.is_err(), "wrong SAN must fail TLS verification");

        // 3. Break-test: untrusted CA must fail closed.
        let wrong_ca =
            DotUpstreamTarget::new(dot_addr, "dot-upstream.test", Some(&pki.other_ca_cert))
                .unwrap();
        let err_ca = forward_dot(
            &qname,
            RecordType::A,
            RecordClass::IN,
            &[wrong_ca],
            Duration::from_secs(3),
            false,
            false,
        )
        .await;
        assert!(err_ca.is_err(), "untrusted CA must fail TLS verification");

        // 4. Failover: unreachable first DoT upstream -> falls over to healthy second DoT upstream.
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_target =
            DotUpstreamTarget::new(dead_addr, "dot-upstream.test", Some(&pki.ca_cert)).unwrap();
        let failover = forward_dot(
            &qname,
            RecordType::A,
            RecordClass::IN,
            &[dead_target, valid_target],
            Duration::from_secs(5),
            false,
            false,
        )
        .await
        .expect("failover to healthy DoT upstream must succeed");
        assert_eq!(failover.header.rcode, Rcode::NoError);
        assert_eq!(
            failover.answers[0].rdata,
            RData::A(Ipv4Addr::new(198, 51, 100, 77))
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    /// A DoT server that a test drives one connection at a time.
    struct ScriptedServer {
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        target: DotUpstreamTarget,
        _pki: EphemeralPki,
    }

    type ServerStream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

    impl ScriptedServer {
        async fn start() -> Self {
            let pki = generate_test_pki("dot-upstream.test");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let config = crate::listener::tls::build_rustls_server_config_with_sni(
                &pki.server_cert,
                &pki.server_key,
                &[],
                &[b"dot".to_vec()],
            )
            .unwrap();
            let target = DotUpstreamTarget::new(
                listener.local_addr().unwrap(),
                "dot-upstream.test",
                Some(&pki.ca_cert),
            )
            .unwrap();
            Self {
                listener,
                acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config.0)),
                target,
                _pki: pki,
            }
        }

        async fn accept(&self) -> ServerStream {
            let (tcp, _) = self.listener.accept().await.unwrap();
            self.acceptor.accept(tcp).await.unwrap()
        }

        async fn no_other_connection(&self) {
            let other =
                tokio::time::timeout(Duration::from_millis(100), self.listener.accept()).await;
            assert!(other.is_err(), "the queries share one connection");
        }

        /// Ask for `name` in the background.
        fn ask(&self, name: &str) -> tokio::task::JoinHandle<anyhow::Result<Message>> {
            let (target, name) = (self.target.clone(), DnsName::from_str(name).unwrap());
            tokio::spawn(async move {
                let limit = Duration::from_secs(8);
                exchange_dot_query(
                    &name,
                    RecordType::A,
                    RecordClass::IN,
                    &target,
                    limit,
                    false,
                    false,
                )
                .await
            })
        }
    }

    async fn read_query(stream: &mut ServerStream) -> Message {
        use tokio::io::AsyncReadExt;
        let len = stream.read_u16().await.unwrap();
        let mut wire = vec![0; len.into()];
        stream.read_exact(&mut wire).await.unwrap();
        Message::decode(&wire).unwrap()
    }

    async fn answer(stream: &mut ServerStream, query: &Message, change: impl Fn(&mut Message)) {
        use tokio::io::AsyncWriteExt;
        let mut response = query.clone();
        response.header.qr = true;
        response.edns = None;
        change(&mut response);
        let wire = response.encode();
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn dot_queries_share_one_connection_and_take_answers_in_any_order() {
        let server = ScriptedServer::start().await;
        let names = ["a.test.", "b.test.", "c.test."];
        let asked = names.map(|name| server.ask(name));
        let mut stream = server.accept().await;
        let mut queries = Vec::new();
        for _ in names {
            // All of them arrive before the first answer.
            queries.push(read_query(&mut stream).await);
        }
        let ids: std::collections::HashSet<u16> =
            queries.iter().map(|query| query.header.id).collect();
        assert_eq!(ids.len(), names.len());
        for query in &queries {
            let options = &query.edns.as_ref().unwrap().options;
            assert!(
                options
                    .iter()
                    .any(|o| o.code == opt_code::TCP_KEEPALIVE && o.data.is_empty())
            );
        }
        for query in queries.iter().rev() {
            answer(&mut stream, query, |_| {}).await;
        }
        for (name, asked) in names.into_iter().zip(asked) {
            let response = asked.await.unwrap().unwrap();
            assert_eq!(response.questions[0].name, DnsName::from_str(name).unwrap());
        }

        // A later query uses the same connection.
        let later = server.ask("later.test.");
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |_| {}).await;
        later.await.unwrap().unwrap();
        server.no_other_connection().await;
    }

    #[tokio::test]
    async fn a_dot_connection_that_ends_is_replaced_and_resumes_the_session() {
        use tokio::io::AsyncWriteExt;
        let server = ScriptedServer::start().await;
        let first = server.ask("first.test.");
        let mut stream = server.accept().await;
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |_| {}).await;
        first.await.unwrap().unwrap();

        // It ends while a query waits: the query is sent again.
        let second = server.ask("second.test.");
        read_query(&mut stream).await;
        stream.shutdown().await.unwrap();
        drop(stream);
        let mut stream = server.accept().await;
        assert_eq!(
            stream.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |_| {}).await;
        second.await.unwrap().unwrap();

        // It ends while it is idle.
        stream.shutdown().await.unwrap();
        drop(stream);
        let third = server.ask("third.test.");
        let mut stream = server.accept().await;
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |_| {}).await;
        third.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dot_answers_that_do_not_fit_the_query_are_not_used() {
        let server = ScriptedServer::start().await;
        let asked = server.ask("asked.test.");
        let mut stream = server.accept().await;
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |m| m.header.id ^= 1).await;
        answer(&mut stream, &query, |m| {
            m.questions[0].name = DnsName::from_str("other.test.").unwrap();
        })
        .await;
        answer(&mut stream, &query, |m| {
            m.questions[0].qtype = RecordType::MX
        })
        .await;
        answer(&mut stream, &query, |m| m.header.aa = true).await;
        assert!(asked.await.unwrap().unwrap().header.aa);

        // An error without a question is the end of that query only.
        let failed = server.ask("failed.test.");
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |m| {
            m.questions.clear();
            m.header.rcode = Rcode::FormErr;
        })
        .await;
        let error = format!("{:#}", failed.await.unwrap().unwrap_err());
        assert!(error.contains("FormErr"), "{error}");

        // Truncation cannot happen over TLS.
        let truncated = server.ask("truncated.test.");
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |m| m.header.tc = true).await;
        assert!(truncated.await.unwrap().is_err());
        server.no_other_connection().await;
    }

    #[tokio::test]
    async fn a_silent_dot_connection_is_replaced_for_the_next_query() {
        let server = ScriptedServer::start().await;
        let abandoned = server.ask("abandoned.test.");
        let mut stream = server.accept().await;
        read_query(&mut stream).await;
        abandoned.abort();

        // The connection is still open, but nobody answers on it.
        tokio::time::sleep(Duration::from_millis(5500)).await;
        let next = server.ask("next.test.");
        let mut stream = tokio::time::timeout(Duration::from_secs(2), server.accept())
            .await
            .expect("a new connection");
        let query = read_query(&mut stream).await;
        answer(&mut stream, &query, |_| {}).await;
        next.await.unwrap().unwrap();
    }
}
