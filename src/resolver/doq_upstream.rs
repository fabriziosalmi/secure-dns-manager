//! Encrypted DNS-over-QUIC (RFC 9250) upstream forwarding with strict TLS 1.3
//! PKIX certificate validation, ALPN `"doq"`, 0-RTT disabled, Message ID = 0
//! per RFC 9250 §4.2.1, and multiplexed QUIC connection pooling.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{Question, RecordClass, RecordType};

/// Idle timeout for pooled outbound DoQ connections.
const DOQ_UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct DoqPoolState {
    endpoint: Option<quinn::Endpoint>,
    connection: Option<quinn::Connection>,
}

/// Validated DNS-over-QUIC upstream endpoint with a pooled QUIC connection.
#[derive(Clone)]
pub struct DoqUpstreamTarget {
    pub addr: SocketAddr,
    pub server_name: String,
    client_config: quinn::ClientConfig,
    pool: Arc<Mutex<DoqPoolState>>,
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

    /// Acquire a live pooled QUIC connection, establishing a new one if needed.
    async fn get_connection(&self, force_reconnect: bool) -> anyhow::Result<quinn::Connection> {
        let mut guard = self.pool.lock().await;
        if !force_reconnect
            && let Some(ref conn) = guard.connection
            && conn.close_reason().is_none()
        {
            return Ok(conn.clone());
        }
        guard.connection = None;

        let endpoint = match guard.endpoint.clone() {
            Some(ep) => ep,
            None => {
                let bind_addr = if self.addr.is_ipv4() {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                } else {
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                };
                let mut ep = quinn::Endpoint::client(bind_addr).map_err(|e| {
                    anyhow::anyhow!(
                        "failed to bind DoQ client UDP socket for {}: {e}",
                        self.addr
                    )
                })?;
                ep.set_default_client_config(self.client_config.clone());
                guard.endpoint = Some(ep.clone());
                ep
            }
        };
        // Release the mutex before awaiting the network handshake so other
        // tasks are not blocked if this connect stalls.
        drop(guard);

        let connecting = endpoint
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

        let mut guard = self.pool.lock().await;
        guard.connection = Some(conn.clone());
        Ok(conn)
    }

    /// Evict a specific pooled connection after a stream I/O failure without
    /// disturbing a newer connection established concurrently by another task.
    async fn evict_connection(&self, failed: &quinn::Connection) {
        let mut guard = self.pool.lock().await;
        if let Some(ref current) = guard.connection
            && current.stable_id() == failed.stable_id()
        {
            guard.connection = None;
        }
    }
}

fn build_target(
    addr: SocketAddr,
    server_name: &str,
    roots: RootCertStore,
) -> anyhow::Result<DoqUpstreamTarget> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
    client_config.transport_config(Arc::new(transport));

    Ok(DoqUpstreamTarget {
        addr,
        server_name: server_name.to_string(),
        client_config,
        pool: Arc::new(Mutex::new(DoqPoolState::default())),
    })
}

/// Forward a DNS query to configured RFC 9250 DoQ upstreams with hedged
/// failover inside a single timeout budget.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_doq(
    question_name: &DnsName,
    question_type: RecordType,
    question_class: RecordClass,
    upstreams: &[DoqUpstreamTarget],
    timeout: Duration,
    dnssec_ok: bool,
    checking_disabled: bool,
) -> anyhow::Result<Message> {
    if upstreams.is_empty() {
        anyhow::bail!("No DoQ forwarders configured");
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
                        tracing::debug!(%server, rcode = response.rcode_value(), "DoQ forwarder answered with an error; trying next");
                        error_response.get_or_insert(response);
                    }
                    Ok((server, Err(error))) => {
                        tracing::debug!(%server, %error, "DoQ forwarder query failed");
                        last_error = Some(error);
                    }
                    Err(error) => last_error = Some(anyhow::anyhow!("DoQ forwarder task failed: {error}")),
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
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoQ forwarder query timed out")))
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
        // Try pooled connection first; if opening a stream fails on a stale
        // connection, reconnect once cleanly inside the same timeout budget.
        let mut active_conn = target.get_connection(false).await?;
        let (mut send, mut recv) = match active_conn.open_bi().await {
            Ok(streams) => streams,
            Err(_) => {
                target.evict_connection(&active_conn).await;
                let fresh = target.get_connection(true).await?;
                active_conn = fresh;
                active_conn.open_bi().await.map_err(|e| {
                    anyhow::anyhow!("DoQ open_bi on {} failed after reconnect: {e}", target.addr)
                })?
            }
        };

        if let Err(e) = send.write_all(&frame).await {
            target.evict_connection(&active_conn).await;
            anyhow::bail!("DoQ write to {} failed: {e}", target.addr);
        }
        if let Err(e) = send.finish() {
            target.evict_connection(&active_conn).await;
            anyhow::bail!("DoQ stream finish to {} failed: {e}", target.addr);
        }

        let mut len_buf = [0u8; 2];
        if let Err(e) = recv.read_exact(&mut len_buf).await {
            target.evict_connection(&active_conn).await;
            anyhow::bail!("DoQ length read from {} failed: {e}", target.addr);
        }
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len == 0 {
            target.evict_connection(&active_conn).await;
            anyhow::bail!("DoQ upstream {} sent empty 0-byte DNS frame", target.addr);
        }

        let mut resp_buf = vec![0u8; resp_len];
        if let Err(e) = recv.read_exact(&mut resp_buf).await {
            target.evict_connection(&active_conn).await;
            anyhow::bail!("DoQ body read from {} failed: {e}", target.addr);
        }

        let response = Message::decode(&resp_buf)?;
        if !super::forwarder::response_matches_query(&response, &query) {
            anyhow::bail!("DoQ upstream {} response does not match query", target.addr);
        }
        Ok(response)
    })
    .await
    .map_err(|_| anyhow::anyhow!("DoQ upstream {} timed out", target.addr))?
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
        let dir = std::env::temp_dir().join(format!("rdns-doq-up-test-{hex}"));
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
            "/CN=rdns doq test CA",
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
            "/CN=rdns doq untrusted CA",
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
}
