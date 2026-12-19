//! Encrypted DNS-over-TLS (RFC 7858) upstream forwarding with strict PKIX
//! certificate validation and SNI/SAN hostname authentication.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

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

/// Validated DNS-over-TLS upstream endpoint with prebuilt TLS client config.
#[derive(Clone)]
pub struct DotUpstreamTarget {
    pub addr: SocketAddr,
    pub server_name: ServerName<'static>,
    connector: TlsConnector,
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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // RFC 7858 §3.1 / RFC 8310: advertise the DNS-over-TLS ALPN token "dot".
    config.alpn_protocols = vec![b"dot".to_vec()];
    Ok(DotUpstreamTarget {
        addr,
        server_name,
        connector: TlsConnector::from(Arc::new(config)),
    })
}

pub(super) fn load_root_cert_store(ca_file: Option<&Path>) -> anyhow::Result<RootCertStore> {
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
pub(crate) async fn forward_dot(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    upstreams: &[DotUpstreamTarget],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    if upstreams.is_empty() {
        anyhow::bail!("No DoT forwarders configured");
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let attempt = timeout.min(super::UPSTREAM_ATTEMPT_TIMEOUT);
    let mut exchanges = JoinSet::new();
    let mut next = 0usize;
    let mut next_start = tokio::time::Instant::now();
    let mut last_error = None;
    let mut error_response = None;

    loop {
        let now = tokio::time::Instant::now();
        if next < upstreams.len() && (exchanges.is_empty() || now >= next_start) {
            let target = upstreams[next].clone();
            next += 1;
            next_start = now + attempt;
            let name = question_name.clone();
            let remaining = deadline.saturating_duration_since(now);
            exchanges.spawn(async move {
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
            });
        }
        if exchanges.is_empty() {
            break;
        }
        tokio::select! {
            joined = exchanges.join_next() => {
                let Some(joined) = joined else { break };
                match joined {
                    Ok((_, Ok(response))) if matches!(response.rcode_value(), 0 | 3) => {
                        return Ok(response);
                    }
                    Ok((server, Ok(response))) => {
                        tracing::debug!(%server, rcode = response.rcode_value(), "DoT forwarder answered with an error; trying next");
                        error_response.get_or_insert(response);
                    }
                    Ok((server, Err(error))) => {
                        tracing::debug!(%server, %error, "DoT forwarder query failed");
                        last_error = Some(error);
                    }
                    Err(error) => last_error = Some(anyhow::anyhow!("DoT forwarder task failed: {error}")),
                }
                next_start = tokio::time::Instant::now();
            }
            () = tokio::time::sleep_until(next_start), if next < upstreams.len() && !exchanges.is_empty() => {}
            () = tokio::time::sleep_until(deadline) => break,
        }
    }

    if let Some(response) = error_response {
        return Ok(response);
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoT forwarder query timed out")))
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
        edns: Some(super::outbound_query_edns(dnssec_ok)),
    };
    let wire = query.encode();
    let wire_len = u16::try_from(wire.len())
        .map_err(|_| anyhow::anyhow!("DoT query exceeds 65535-byte DNS/TLS frame limit"))?;

    let mut frame = Vec::with_capacity(2 + wire.len());
    frame.extend_from_slice(&wire_len.to_be_bytes());
    frame.extend_from_slice(&wire);

    tokio::time::timeout(timeout, async {
        let tcp = tokio::net::TcpStream::connect(target.addr).await?;
        let _ = tcp.set_nodelay(true);
        let mut tls = target
            .connector
            .connect(target.server_name.clone(), tcp)
            .await
            .map_err(|e| anyhow::anyhow!("DoT TLS handshake to {} failed: {e}", target.addr))?;

        tls.write_all(&frame).await?;
        tls.flush().await?;

        let resp_len = tls.read_u16().await? as usize;
        if resp_len == 0 {
            anyhow::bail!("DoT upstream {} sent empty 0-byte DNS frame", target.addr);
        }
        let mut resp_buf = vec![0u8; resp_len];
        tls.read_exact(&mut resp_buf).await?;

        let response = Message::decode(&resp_buf)?;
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
    })
    .await
    .map_err(|_| anyhow::anyhow!("DoT upstream {} timed out", target.addr))?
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
}
