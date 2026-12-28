//! Encrypted DNS-over-HTTPS (RFC 8484) upstream forwarding with strict PKIX
//! certificate validation, SNI/SAN hostname authentication, HTTP/2 + HTTP/1.1
//! connection pooling, and pinned IP:port resolution (no OS DNS bootstrap loop).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};

use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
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
        crate::config::validate_doh_path(path)?;
        let roots = super::dot_upstream::load_root_cert_store(ca_file)?;
        build_target(addr, name, path, roots)
    }
}

fn build_target(
    addr: SocketAddr,
    server_name: &str,
    path: &str,
    roots: RootCertStore,
) -> anyhow::Result<DohUpstreamTarget> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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
impl super::UpstreamTarget for DohUpstreamTarget {
    fn address(&self) -> SocketAddr {
        self.addr
    }
}

pub(crate) async fn forward_doh(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    upstreams: &[DohUpstreamTarget],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    super::hedged_upstream_query(
        "DoH",
        (question_name, question_type),
        upstreams,
        timeout,
        move |target, remaining| {
            let name = question_name.clone();
            async move {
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
            }
        },
    )
    .await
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

        if !resp.status().is_success() {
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

        let age = response_age(resp.headers());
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

        let mut response = Message::decode(&buf)?;
        if !super::forwarder::response_matches_query(&response, &query) {
            anyhow::bail!("DoH upstream {} response does not match query", target.addr);
        }
        if response.header.tc {
            anyhow::bail!("DoH upstream {} has only a truncated answer", target.addr);
        }
        subtract_age(&mut response, age);
        Ok(response)
    })
    .await
    .map_err(|_| anyhow::anyhow!("DoH upstream {} timed out", target.addr))?
}

/// Seconds that HTTP caches held the response (RFC 9111 §5.1). The first of
/// several values counts, and one that is not a number is ignored.
fn response_age(headers: &reqwest::header::HeaderMap) -> u32 {
    let Some(value) = headers
        .get(reqwest::header::AGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
    else {
        return 0;
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    // Only a number that is too large fails to parse here.
    value.parse().unwrap_or(u32::MAX)
}

/// RFC 8484 §5.1: a DNS TTL has already lost the time in HTTP caches. The
/// negative TTL is the smaller of the SOA TTL and MINIMUM (RFC 2308 §5), so
/// the SOA TTL is cut to MINIMUM first.
fn subtract_age(response: &mut Message, age: u32) {
    if age == 0 {
        return;
    }
    for record in &mut response.authority {
        if let RData::SOA(soa) = &record.rdata {
            record.ttl = record.ttl.min(soa.minimum);
        }
    }
    for record in response
        .answers
        .iter_mut()
        .chain(&mut response.authority)
        .chain(&mut response.additional)
    {
        record.ttl = record.ttl.saturating_sub(age);
    }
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
    use crate::protocol::record::ResourceRecord;
    use crate::resolver::Resolver;
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use crate::telemetry::MetricsRegistry;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::sync::{Semaphore, watch};

    use crate::resolver::dot_upstream::tests::generate_test_pki;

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
    fn rfc9111_age_values() {
        use reqwest::header::{AGE, HeaderMap, HeaderValue};
        assert_eq!(response_age(&HeaderMap::new()), 0);
        for (value, age) in [
            ("250", 250),
            (" 7 ", 7),
            ("30, 90", 30),
            ("99999999999999999999", u32::MAX),
            ("", 0),
            ("-5", 0),
            ("+5", 0),
            ("1.5", 0),
            ("soon", 0),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(AGE, HeaderValue::from_str(value).unwrap());
            assert_eq!(response_age(&headers), age, "{value:?}");
        }
    }

    /// Answer every HTTP/1.1 request on one TLS connection each: status line
    /// and extra header lines come from `head`, the DNS message from `reply`.
    async fn serve_http_replies(
        pki: &crate::resolver::dot_upstream::tests::EphemeralPki,
        replies: Vec<(&'static str, Message)>,
    ) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let acceptor = ReloadableTlsAcceptor::from_files_with_alpn(
            pki.server_cert.clone(),
            pki.server_key.clone(),
            vec![b"http/1.1".to_vec()],
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for (head, reply) in replies {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.current().accept(tcp).await.unwrap();
                let mut request = Vec::new();
                let body_start = loop {
                    let mut chunk = [0u8; 1024];
                    let len = tls.read(&mut chunk).await.unwrap();
                    assert_ne!(len, 0, "request ended early");
                    request.extend_from_slice(&chunk[..len]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n")
                        && request.len() > end + 4 + 12
                    {
                        break end + 4;
                    }
                };
                // RFC 8484 §4.1: the DNS ID of a request is 0.
                assert_eq!(request[body_start..body_start + 2], [0, 0]);
                let body = reply.encode();
                let head = format!(
                    "HTTP/1.1 {head}Content-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                tls.write_all(head.as_bytes()).await.unwrap();
                tls.write_all(&body).await.unwrap();
                tls.shutdown().await.unwrap();
            }
        });
        addr
    }

    #[tokio::test]
    async fn rfc8484_age_header_reduces_ttls_and_truncated_answers_fail() {
        let pki = generate_test_pki("doh-upstream.test");
        let qname = DnsName::from_str("a.age.test.").unwrap();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN age.test.\n@ 3600 IN SOA ns.age.test. admin.age.test. 1 3600 900 604800 300\n@ 3600 IN NS ns.age.test.\na 600 IN A 203.0.113.1\na 600 IN A 203.0.113.2\n",
            &DnsName::from_str("age.test.").unwrap(),
        )
        .unwrap();
        let addresses = zone.lookup(&qname, RecordType::A).unwrap().records.to_vec();
        let soa = ResourceRecord {
            name: zone.origin.clone(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::SOA(zone.soa.clone()),
        };
        let reply = |answers: &[ResourceRecord], authority: &[ResourceRecord], tc| {
            let mut message = Message::formerr(0);
            message.header.rcode = Rcode::NoError;
            message.header.tc = tc;
            message.questions = vec![Question {
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }];
            message.answers = answers.to_vec();
            message.authority = authority.to_vec();
            message
        };
        let soa = std::slice::from_ref(&soa);
        let addr = serve_http_replies(
            &pki,
            vec![
                ("200 OK\r\n", reply(&addresses, &[], false)),
                ("200 OK\r\nAge: 250\r\n", reply(&addresses, &[], false)),
                // A proxy may answer with another successful status code.
                (
                    "203 Non-Authoritative Information\r\nAge: 9999\r\n",
                    reply(&addresses, &[], false),
                ),
                ("200 OK\r\nAge: 250\r\n", reply(&[], soa, false)),
                ("200 OK\r\n", reply(&addresses[..1], &[], true)),
            ],
        )
        .await;
        let target = DohUpstreamTarget::new(
            addr,
            "doh-upstream.test",
            DEFAULT_DOH_PATH,
            Some(&pki.ca_cert),
        )
        .unwrap();
        let ask = || {
            exchange_doh_query(
                &qname,
                RecordType::A,
                RecordClass::IN,
                &target,
                Duration::from_secs(5),
                false,
                false,
            )
        };
        let ttls = |records: &[ResourceRecord]| records.iter().map(|r| r.ttl).collect::<Vec<_>>();

        assert_eq!(ttls(&ask().await.unwrap().answers), [600, 600]);
        assert_eq!(ttls(&ask().await.unwrap().answers), [350, 350]);
        assert_eq!(ttls(&ask().await.unwrap().answers), [0, 0]);
        // MINIMUM is 300, so 50 seconds are left of the negative answer.
        assert_eq!(ttls(&ask().await.unwrap().authority), [50]);
        let error = ask().await.unwrap_err().to_string();
        assert!(error.contains("truncated"), "{error}");
    }

    #[test]
    fn validate_doh_path_rejects_control_characters() {
        assert!(crate::config::validate_doh_path("/dns-query").is_ok());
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
                crate::config::validate_doh_path(bad).is_err(),
                "expected validate_doh_path({bad:?}) to reject invalid path"
            );
        }
    }
}
