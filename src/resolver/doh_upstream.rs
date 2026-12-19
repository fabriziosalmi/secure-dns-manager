//! Encrypted DNS-over-HTTPS (RFC 8484) upstream forwarding with strict PKIX
//! certificate validation, SNI/SAN hostname authentication, HTTP/2 + HTTP/1.1
//! connection pooling, and pinned IP:port resolution (no OS DNS bootstrap loop).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::task::JoinSet;

use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{Question, RecordClass, RecordType};

/// Maximum DNS wire message size accepted from a DoH upstream (RFC 8484 / RFC 1035).
const MAX_DOH_RESPONSE_BYTES: usize = 65_535;
const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// Validated DNS-over-HTTPS upstream endpoint with a prebuilt, connection-pooled
/// HTTPS client using strict PKIX verification and pinned socket resolution.
#[derive(Clone)]
pub struct DohUpstreamTarget {
    pub addr: SocketAddr,
    pub server_name: String,
    pub path: String,
    url: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for DohUpstreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DohUpstreamTarget")
            .field("addr", &self.addr)
            .field("server_name", &self.server_name)
            .field("path", &self.path)
            .finish()
    }
}

impl DohUpstreamTarget {
    /// Build a strictly authenticated DoH upstream target.
    ///
    /// Uses `ca_file` when provided, otherwise loads standard OS root CA
    /// certificates. Fails closed if no valid trust anchors can be loaded,
    /// `server_name` is invalid, or `path` is malformed.
    pub fn new(
        addr: SocketAddr,
        server_name: &str,
        path: &str,
        ca_file: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let name = server_name.trim();
        let _ = ServerName::try_from(name.to_string())
            .map_err(|_| anyhow::anyhow!("invalid DoH upstream TLS server_name '{server_name}'"))?;
        validate_doh_path(path)?;
        let roots = super::dot_upstream::load_root_cert_store(ca_file)?;
        build_target(addr, name, path, roots)
    }
}

pub(crate) fn validate_doh_path(path: &str) -> anyhow::Result<()> {
    if !path.starts_with('/')
        || path.len() > 256
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '?' || c == '#')
    {
        anyhow::bail!(
            "DoH path {path:?} must start with '/', be <= 256 bytes, and contain no whitespace, control characters, '?' or '#'"
        );
    }
    Ok(())
}

fn build_target(
    addr: SocketAddr,
    server_name: &str,
    path: &str,
    roots: RootCertStore,
) -> anyhow::Result<DohUpstreamTarget> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // RFC 8484 §5.2: negotiate HTTP/2 when available, falling back to HTTP/1.1.
    tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let host_for_url = if server_name.contains(':') && !server_name.starts_with('[') {
        format!("[{server_name}]")
    } else {
        server_name.to_string()
    };
    let url = format!("https://{host_for_url}:{}{path}", addr.port());

    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls_config)
        // Pin socket address directly so upstream forwarding never depends on OS DNS.
        .resolve(server_name, addr)
        // Never follow HTTP redirects (prevents SSRF or downgrade away from pinned host).
        .redirect(reqwest::redirect::Policy::none())
        // Never route direct DNS-over-HTTPS upstream queries through ambient HTTP_PROXY env vars.
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .pool_idle_timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| anyhow::anyhow!("failed to build DoH upstream client for {addr}: {e}"))?;

    Ok(DohUpstreamTarget {
        addr,
        server_name: server_name.to_string(),
        path: path.to_string(),
        url,
        client,
    })
}

/// Forward a DNS query to configured RFC 8484 DoH upstreams with hedged
/// failover inside a single timeout budget.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_doh(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    upstreams: &[DohUpstreamTarget],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    if upstreams.is_empty() {
        anyhow::bail!("No DoH forwarders configured");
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
                let result = exchange_doh_query(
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
                        tracing::debug!(%server, rcode = response.rcode_value(), "DoH forwarder answered with an error; trying next");
                        error_response.get_or_insert(response);
                    }
                    Ok((server, Err(error))) => {
                        tracing::debug!(%server, %error, "DoH forwarder query failed");
                        last_error = Some(error);
                    }
                    Err(error) => last_error = Some(anyhow::anyhow!("DoH forwarder task failed: {error}")),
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
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoH forwarder query timed out")))
}

async fn exchange_doh_query(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    target: &DohUpstreamTarget,
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    // RFC 8484 §4.1: DNS Message ID SHOULD be set to 0 for DoH queries.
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

    tokio::time::timeout(timeout, async {
        let mut resp = target
            .client
            .post(&target.url)
            .header(reqwest::header::CONTENT_TYPE, DOH_MEDIA_TYPE)
            .header(reqwest::header::ACCEPT, DOH_MEDIA_TYPE)
            .body(wire)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("DoH request to {} failed: {e}", target.addr))?;

        if resp.status() != reqwest::StatusCode::OK {
            anyhow::bail!(
                "DoH upstream {} returned HTTP {}",
                target.addr,
                resp.status().as_u16()
            );
        }

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let media_type = content_type.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case(DOH_MEDIA_TYPE) {
            anyhow::bail!(
                "DoH upstream {} returned unexpected Content-Type {:?}",
                target.addr,
                content_type
            );
        }

        if let Some(len) = resp.content_length()
            && len > MAX_DOH_RESPONSE_BYTES as u64
        {
            anyhow::bail!(
                "DoH upstream {} declared oversized response ({len} bytes)",
                target.addr
            );
        }

        let mut buf = Vec::with_capacity(512);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| anyhow::anyhow!("DoH body read from {} failed: {e}", target.addr))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_DOH_RESPONSE_BYTES {
                anyhow::bail!(
                    "DoH upstream {} exceeded {MAX_DOH_RESPONSE_BYTES}-byte response limit",
                    target.addr
                );
            }
            buf.extend_from_slice(&chunk);
        }
        if buf.is_empty() {
            anyhow::bail!("DoH upstream {} returned empty response body", target.addr);
        }

        let response = Message::decode(&buf)?;
        if !super::forwarder::response_matches_query(&response, &query) {
            anyhow::bail!("DoH upstream {} response does not match query", target.addr);
        }
        Ok(response)
    })
    .await
    .map_err(|_| anyhow::anyhow!("DoH upstream {} timed out", target.addr))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::cache::CacheStore;
    use crate::dnssec::DnssecValidator;
    use crate::listener::doh::{
        DEFAULT_DOH_PATH, bind as bind_doh, serve_listener as serve_doh_listener,
    };
    use crate::listener::tls::ReloadableTlsAcceptor;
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

    struct EphemeralPki {
        dir: std::path::PathBuf,
        ca_cert: std::path::PathBuf,
        other_ca_cert: std::path::PathBuf,
        server_cert: std::path::PathBuf,
        server_key: std::path::PathBuf,
    }

    impl Drop for EphemeralPki {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn generate_test_pki(san: &str) -> EphemeralPki {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("rdns-doh-up-test-{hex}"));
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
            "/CN=rdns doh test CA",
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
            "/CN=rdns doh untrusted CA",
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
    async fn doh_upstream_forwards_over_h2_enforces_pkix_san_and_fails_over() {
        let pki = generate_test_pki("doh-upstream.test");

        let catalog = ZoneCatalog::new();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN doh.test.\n@ 3600 IN SOA ns1.doh.test. admin.doh.test. 1 3600 900 604800 300\n@ 3600 IN NS ns1.doh.test.\napi 300 IN A 203.0.113.84\n",
            &DnsName::from_str("doh.test.").unwrap(),
        )
        .unwrap();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));

        let bound = bind_doh(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let doh_addr = bound.local_addr().unwrap();
        let acceptor = ReloadableTlsAcceptor::from_files_with_alpn(
            pki.server_cert.clone(),
            pki.server_key.clone(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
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
        let server_task = tokio::spawn(serve_doh_listener(
            bound,
            acceptor,
            DEFAULT_DOH_PATH.to_string(),
            ctx,
            shutdown_rx,
        ));

        // 1. Valid CA + matching SNI/SAN -> NOERROR + 203.0.113.84 via Resolver (and pooled reuse).
        let valid_target = DohUpstreamTarget::new(
            doh_addr,
            "doh-upstream.test",
            DEFAULT_DOH_PATH,
            Some(&pki.ca_cert),
        )
        .unwrap();
        let mut resolver = Resolver::new(
            CacheStore::new(100, 60, 3600, 300),
            Vec::new(),
            16,
            DnssecValidator::new(false),
            false,
            30,
        );
        resolver
            .set_doh_forwarders(vec![valid_target.clone()])
            .unwrap();

        let qname = DnsName::from_str("api.doh.test.").unwrap();
        let resp = resolver
            .resolve(&qname, RecordType::A, RecordClass::IN, false)
            .await;
        assert_eq!(resp.header.rcode, Rcode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A(Ipv4Addr::new(203, 0, 113, 84))
        );

        // 2. Break-test: wrong SNI/SAN must fail closed.
        let wrong_san = DohUpstreamTarget::new(
            doh_addr,
            "wrong-doh-host.test",
            DEFAULT_DOH_PATH,
            Some(&pki.ca_cert),
        )
        .unwrap();
        let err = forward_doh(
            &qname,
            RecordType::A,
            RecordClass::IN,
            &[wrong_san],
            Duration::from_secs(3),
            false,
            false,
        )
        .await;
        assert!(err.is_err(), "wrong SAN must fail DoH TLS verification");

        // 3. Break-test: untrusted CA must fail closed.
        let wrong_ca = DohUpstreamTarget::new(
            doh_addr,
            "doh-upstream.test",
            DEFAULT_DOH_PATH,
            Some(&pki.other_ca_cert),
        )
        .unwrap();
        let err_ca = forward_doh(
            &qname,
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
            "untrusted CA must fail DoH TLS verification"
        );

        // 4. Break-test: wrong HTTP path (404) must fail closed.
        let wrong_path = DohUpstreamTarget::new(
            doh_addr,
            "doh-upstream.test",
            "/wrong-path",
            Some(&pki.ca_cert),
        )
        .unwrap();
        let err_path = forward_doh(
            &qname,
            RecordType::A,
            RecordClass::IN,
            &[wrong_path],
            Duration::from_secs(3),
            false,
            false,
        )
        .await;
        assert!(err_path.is_err(), "HTTP 404 must fail DoH upstream query");

        // 5. Failover: dead first DoH upstream -> falls over to healthy second DoH upstream.
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_target = DohUpstreamTarget::new(
            dead_addr,
            "doh-upstream.test",
            DEFAULT_DOH_PATH,
            Some(&pki.ca_cert),
        )
        .unwrap();
        let failover = forward_doh(
            &qname,
            RecordType::A,
            RecordClass::IN,
            &[dead_target, valid_target],
            Duration::from_secs(5),
            false,
            false,
        )
        .await
        .expect("failover to healthy DoH upstream must succeed");
        assert_eq!(failover.header.rcode, Rcode::NoError);
        assert_eq!(
            failover.answers[0].rdata,
            RData::A(Ipv4Addr::new(203, 0, 113, 84))
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[test]
    fn validate_doh_path_rejects_control_characters() {
        assert!(validate_doh_path("/dns-query").is_ok());
        for bad in [
            "/dns\x00query",
            "/dns\rquery",
            "/dns\nquery",
            "/dns\x7fquery",
            "/dns\x07query",
            "/dns query",
            "/dns?query=1",
            "/dns#frag",
            "dns-query",
        ] {
            assert!(
                validate_doh_path(bad).is_err(),
                "expected validate_doh_path({bad:?}) to reject invalid path"
            );
        }
    }
}
