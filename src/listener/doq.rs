//! RFC 9250 DNS-over-QUIC (DoQ) listener.
//!
//! Serves DNS wire messages over QUIC (TLS 1.3, ALPN `"doq"`) on UDP:
//! - One client-initiated bidirectional QUIC stream per DNS query/response
//!   exchange (RFC 9250 §4.2); unidirectional streams are disabled (`0`).
//! - Two-octet big-endian length prefix followed by the DNS message on both
//!   query and response, terminated with QUIC stream FIN (RFC 9250 §4.2.1).
//! - 0-RTT early data disabled (`max_early_data_size = 0`, RFC 9250 §4.5).
//! - RFC 9250 §4.3 application error codes (`DOQ_NO_ERROR`, `DOQ_INTERNAL_ERROR`,
//!   `DOQ_PROTOCOL_ERROR`, `DOQ_REQUEST_CANCELLED`, `DOQ_EXCESSIVE_LOAD`).
//! - Shared process-wide 768 stream connection cap, per-source stream cap,
//!   per-listener cap (256), per-connection concurrent stream cap (default 64),
//!   rate limiting, recursion ACL, hot TLS certificate reload via
//!   `quinn::Endpoint::set_server_config`, and lock-free `Transport::Doq`
//!   telemetry.

use super::StreamContext;
use super::stream_context::ActiveStreamGuard;
use crate::config::TlsSniCertConfig;
use crate::telemetry::{
    DotHandshakeOutcome, QueryPath, RcodeClass, StreamRejectScope, StreamTransport, Transport,
};
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig, TransportConfig, VarInt};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

/// Maximum concurrent DoQ QUIC connections per listener.
pub const MAX_DOQ_CONNECTIONS: usize = 256;

/// Default maximum concurrent bidirectional DNS streams per QUIC connection.
pub const DEFAULT_DOQ_MAX_CONCURRENT_STREAMS: usize = 64;

/// Default QUIC idle timeout in seconds.
pub const DEFAULT_DOQ_IDLE_TIMEOUT_SECS: u64 = 30;

/// Maximum DNS wire payload accepted over DoQ (RFC 9250 §4.2.1 / RFC 1035).
pub const MAX_DNS_WIRE_SIZE: usize = 65_535;

/// RFC 9250 §4.3 application error codes.
pub const DOQ_NO_ERROR: u32 = 0x0;
pub const DOQ_INTERNAL_ERROR: u32 = 0x1;
pub const DOQ_PROTOCOL_ERROR: u32 = 0x2;
pub const DOQ_REQUEST_CANCELLED: u32 = 0x3;
pub const DOQ_EXCESSIVE_LOAD: u32 = 0x4;

/// Timeout for completing a QUIC handshake.
const DOQ_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for reading a single length-prefixed DNS query stream to FIN.
const DOQ_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for writing and finishing a DNS response stream.
const DOQ_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default overall DNS resolution timeout for a single DoQ query.
const DOQ_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Build a `quinn::ServerConfig` from a validated `rustls::ServerConfig` with
/// RFC 9250 ALPN `"doq"`, zero 0-RTT early data, bounded bidirectional streams,
/// and zero unidirectional streams.
fn build_quinn_server_config(
    mut rustls_cfg: rustls::ServerConfig,
    max_concurrent_streams: u32,
    idle_timeout: Duration,
) -> anyhow::Result<QuinnServerConfig> {
    // RFC 9250 §4.5: disable 0-RTT early data to prevent replay attacks.
    rustls_cfg.max_early_data_size = 0;
    rustls_cfg.alpn_protocols = vec![b"doq".to_vec()];

    let quic_crypto = QuicServerConfig::try_from(Arc::new(rustls_cfg))
        .map_err(|e| anyhow::anyhow!("failed to build QUIC TLS server config: {e}"))?;
    let mut server_config = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(max_concurrent_streams));
    // RFC 9250 §4.2: clients MUST use bidirectional streams for DNS queries.
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    let idle: quinn::IdleTimeout = idle_timeout
        .try_into()
        .map_err(|e| anyhow::anyhow!("invalid DoQ idle timeout: {e}"))?;
    transport.max_idle_timeout(Some(idle));
    server_config.transport_config(Arc::new(transport));

    Ok(server_config)
}

/// Lock-free hot-reloadable QUIC server configuration for DoQ listeners.
///
/// Re-reads and validates the TLS certificate/key pair on `SIGHUP` or
/// `rdns-control reload-tls`, then atomically swaps the `quinn::ServerConfig` on
/// every bound DoQ endpoint via `Endpoint::set_server_config`. Existing QUIC
/// connections finish cleanly on the previous certificate while new handshakes
/// immediately use the reloaded certificate.
#[derive(Clone)]
pub struct ReloadableDoqConfig {
    inner: Arc<ReloadableDoqConfigInner>,
}

struct ReloadableDoqConfigInner {
    initial: Mutex<QuinnServerConfig>,
    paths: Option<(PathBuf, PathBuf)>,
    sni_certs: Vec<TlsSniCertConfig>,
    max_concurrent_streams: u32,
    idle_timeout: Duration,
    endpoints: Mutex<Vec<Endpoint>>,
}

impl ReloadableDoqConfig {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_files(
        cert_path: PathBuf,
        key_path: PathBuf,
        max_concurrent_streams: usize,
        idle_timeout: Duration,
    ) -> anyhow::Result<Self> {
        Self::from_files_with_sni(
            cert_path,
            key_path,
            Vec::new(),
            max_concurrent_streams,
            idle_timeout,
        )
    }

    pub fn from_files_with_sni(
        cert_path: PathBuf,
        key_path: PathBuf,
        sni_certs: Vec<TlsSniCertConfig>,
        max_concurrent_streams: usize,
        idle_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let max_streams_u32 = u32::try_from(max_concurrent_streams)
            .map_err(|_| anyhow::anyhow!("DoQ max_concurrent_streams out of range"))?;
        let (rustls_cfg, _) = super::tls::build_rustls_server_config_with_sni(
            &cert_path,
            &key_path,
            &sni_certs,
            &[b"doq".to_vec()],
        )?;
        let quinn_cfg = build_quinn_server_config(rustls_cfg, max_streams_u32, idle_timeout)?;
        Ok(Self {
            inner: Arc::new(ReloadableDoqConfigInner {
                initial: Mutex::new(quinn_cfg),
                paths: Some((cert_path, key_path)),
                sni_certs,
                max_concurrent_streams: max_streams_u32,
                idle_timeout,
                endpoints: Mutex::new(Vec::new()),
            }),
        })
    }

    fn current_config(&self) -> QuinnServerConfig {
        self.inner.initial.lock().clone()
    }

    fn register_endpoint(&self, endpoint: Endpoint) {
        self.inner.endpoints.lock().push(endpoint);
    }

    pub fn max_concurrent_streams(&self) -> usize {
        self.inner.max_concurrent_streams as usize
    }

    /// Re-read and validate default and SNI cert/key pairs from disk, updating all active DoQ endpoints.
    pub fn reload(&self) -> anyhow::Result<()> {
        let Some((cert_path, key_path)) = &self.inner.paths else {
            anyhow::bail!("DoQ config has no backing certificate files");
        };
        let (rustls_cfg, _) = super::tls::build_rustls_server_config_with_sni(
            cert_path,
            key_path,
            &self.inner.sni_certs,
            &[b"doq".to_vec()],
        )?;
        let next = build_quinn_server_config(
            rustls_cfg,
            self.inner.max_concurrent_streams,
            self.inner.idle_timeout,
        )?;
        *self.inner.initial.lock() = next.clone();
        let endpoints = self.inner.endpoints.lock();
        for ep in endpoints.iter() {
            ep.set_server_config(Some(next.clone()));
        }
        Ok(())
    }
}

/// Bind the DNS-over-QUIC UDP socket before privilege drop.
///
/// Enables `SO_REUSEADDR` and sets `IPV6_V6ONLY` on IPv6 sockets so IPv4 and
/// IPv6 wildcard listeners coexist cleanly on Linux.
pub fn bind(addr: SocketAddr) -> anyhow::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// Serve DNS-over-QUIC (RFC 9250) on a pre-bound UDP socket from [`bind`].
/// Serve DNS-over-QUIC (RFC 9250) on a bound UDP socket using the default ceiling.
#[cfg(test)]
pub async fn serve_listener(
    socket: std::net::UdpSocket,
    config: ReloadableDoqConfig,
    ctx: StreamContext,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_listener_with_max_connections(socket, config, ctx, shutdown, MAX_DOQ_CONNECTIONS).await
}

/// Serve DNS-over-QUIC (RFC 9250) on a bound UDP socket with a configurable ceiling.
pub async fn serve_listener_with_max_connections(
    socket: std::net::UdpSocket,
    config: ReloadableDoqConfig,
    ctx: StreamContext,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
) -> anyhow::Result<()> {
    let max_connections = max_connections.max(1);
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(config.current_config()),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let addr = endpoint.local_addr()?;
    config.register_endpoint(endpoint.clone());
    tracing::info!(%addr, max_connections, "DNS-over-QUIC (RFC 9250) listener bound");

    let ctx = Arc::new(ctx);
    let semaphore = Arc::new(Semaphore::new(max_connections));
    let max_streams = config.max_concurrent_streams();
    let (conn_stop_tx, conn_stop_rx) = watch::channel(false);
    let mut connections = JoinSet::new();

    loop {
        let incoming = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            inc = endpoint.accept() => match inc {
                Some(inc) => inc,
                None => break,
            },
        };

        let src = incoming.remote_address();

        if !ctx.rate_limiter.check(src.ip()) {
            ctx.telemetry.record_query_path(QueryPath::RateLimited);
            tracing::debug!(%src, "DoQ connection rate-limited before handshake");
            incoming.refuse();
            continue;
        }

        let listener_permit = match semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Doq, StreamRejectScope::Listener);
                tracing::debug!(%src, "DoQ listener connection limit reached, refusing");
                incoming.refuse();
                continue;
            }
        };
        let process_permit = match ctx.connection_budget.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Doq, StreamRejectScope::Process);
                tracing::debug!(%src, "DNS stream connection limit reached, refusing DoQ");
                incoming.refuse();
                continue;
            }
        };
        let Some(per_source_permit) = ctx.per_source_budget.try_acquire(src.ip()) else {
            ctx.telemetry
                .record_stream_rejection(StreamTransport::Doq, StreamRejectScope::PerSource);
            tracing::debug!(%src, "Per-source stream connection limit reached, refusing DoQ");
            incoming.refuse();
            continue;
        };

        let ctx = ctx.clone();
        let conn_stop = conn_stop_rx.clone();

        connections.spawn(async move {
            let _listener_permit = listener_permit;
            let _process_permit = process_permit;
            let _per_source_permit = per_source_permit;
            let _active = ActiveStreamGuard::new(ctx.telemetry.clone(), StreamTransport::Doq);

            let connecting = match incoming.accept() {
                Ok(c) => c,
                Err(e) => {
                    ctx.telemetry
                        .record_dot_handshake(DotHandshakeOutcome::Failed);
                    tracing::debug!(%src, error = %e, "DoQ incoming accept failed");
                    return;
                }
            };

            let conn = match tokio::time::timeout(DOQ_HANDSHAKE_TIMEOUT, connecting).await {
                Ok(Ok(conn)) => {
                    ctx.telemetry.record_dot_handshake(DotHandshakeOutcome::Ok);
                    conn
                }
                Ok(Err(e)) => {
                    ctx.telemetry
                        .record_dot_handshake(DotHandshakeOutcome::Failed);
                    tracing::debug!(%src, error = %e, "DoQ QUIC handshake error");
                    return;
                }
                Err(_) => {
                    ctx.telemetry
                        .record_dot_handshake(DotHandshakeOutcome::Timeout);
                    tracing::debug!(%src, "DoQ QUIC handshake timed out");
                    return;
                }
            };

            handle_doq_connection(conn, src, ctx, max_streams, conn_stop).await;
        });
    }

    let _ = conn_stop_tx.send(true);
    endpoint.close(VarInt::from_u32(DOQ_NO_ERROR), b"shutdown");

    let drain_deadline = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(drain_deadline);
    while !connections.is_empty() {
        tokio::select! {
            _ = &mut drain_deadline => {
                connections.abort_all();
                break;
            }
            _ = connections.join_next() => {}
        }
    }

    Ok(())
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    let _ = shutdown.changed().await;
}

async fn handle_doq_connection(
    conn: quinn::Connection,
    src: SocketAddr,
    ctx: Arc<StreamContext>,
    max_streams: usize,
    mut stop: watch::Receiver<bool>,
) {
    let stream_sem = Arc::new(Semaphore::new(max_streams));
    let mut streams = JoinSet::new();

    loop {
        let bi = tokio::select! {
            biased;
            _ = wait_shutdown(&mut stop) => {
                conn.close(VarInt::from_u32(DOQ_NO_ERROR), b"shutdown");
                break;
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => continue,
            res = conn.accept_bi() => res,
        };

        let (mut send, recv) = match bi {
            Ok(pair) => pair,
            Err(_) => break,
        };

        let permit = match stream_sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                let _ = send.reset(VarInt::from_u32(DOQ_EXCESSIVE_LOAD));
                continue;
            }
        };

        let ctx = ctx.clone();
        streams.spawn(async move {
            let _permit = permit;
            handle_doq_stream(send, recv, src, ctx).await;
        });
    }

    let drain = tokio::time::sleep(Duration::from_secs(1));
    tokio::pin!(drain);
    while !streams.is_empty() {
        tokio::select! {
            _ = &mut drain => {
                streams.abort_all();
                break;
            }
            _ = streams.join_next() => {}
        }
    }
}

async fn handle_doq_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    src: SocketAddr,
    ctx: Arc<StreamContext>,
) {
    let started = Instant::now();

    // RFC 9250 §4.2.1: client sends a 2-octet big-endian length prefix followed
    // by the exact DNS wire message and then sends FIN on the stream.
    let framed = match tokio::time::timeout(
        DOQ_READ_TIMEOUT,
        recv.read_to_end(2 + MAX_DNS_WIRE_SIZE + 1),
    )
    .await
    {
        Ok(Ok(buf)) => buf,
        Ok(Err(_)) | Err(_) => {
            ctx.telemetry.record_query_path(QueryPath::Malformed);
            ctx.telemetry.record_query_response(
                Transport::Doq,
                RcodeClass::FormErr,
                started.elapsed(),
            );
            let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
            return;
        }
    };

    if framed.len() < 2 {
        ctx.telemetry.record_query_path(QueryPath::Malformed);
        ctx.telemetry
            .record_query_response(Transport::Doq, RcodeClass::FormErr, started.elapsed());
        let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
        return;
    }

    let declared_len = u16::from_be_bytes([framed[0], framed[1]]) as usize;
    // Reject empty frames, truncated frames, or trailing bytes after the DNS message.
    if declared_len < crate::protocol::header::HEADER_SIZE || framed.len() != 2 + declared_len {
        ctx.telemetry.record_query_path(QueryPath::Malformed);
        ctx.telemetry
            .record_query_response(Transport::Doq, RcodeClass::FormErr, started.elapsed());
        let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
        return;
    }

    let wire = &framed[2..];

    if super::is_dns_response(wire) {
        ctx.telemetry.record_query_path(QueryPath::Malformed);
        ctx.telemetry
            .record_query_response(Transport::Doq, RcodeClass::FormErr, started.elapsed());
        let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
        return;
    }

    if !ctx.rate_limiter.check(src.ip()) {
        ctx.telemetry.record_query_path(QueryPath::RateLimited);
        let _ = send.reset(VarInt::from_u32(DOQ_EXCESSIVE_LOAD));
        return;
    }

    let recursion_allowed = ctx.acl.is_allowed(src.ip());
    let query_timeout = super::effective_query_timeout(DOQ_QUERY_TIMEOUT);
    let mut response = match tokio::time::timeout(
        query_timeout,
        super::handle_query_with_meta(
            wire,
            &ctx.cache,
            &ctx.resolver,
            &ctx.auth,
            &ctx.rpz,
            recursion_allowed,
            Some(&ctx.telemetry),
            super::ClientRequestMeta {
                client_ip: Some(src.ip()),
                // RFC 9250 §4.2.2 / RFC 7873 §5.2.3: QUIC validates client address
                // during handshake; do not challenge DoQ with UDP BADCOOKIE.
                is_udp: false,
                // RFC 9250 §5.5.2: edns-tcp-keepalive MUST NOT be sent over DoQ.
                tcp_keepalive_100ms: None,
            },
        ),
    )
    .await
    {
        Ok(resp) => resp,
        Err(_) => {
            ctx.telemetry.record_query_response(
                Transport::Doq,
                RcodeClass::ServFail,
                started.elapsed(),
            );
            let _ = send.reset(VarInt::from_u32(DOQ_INTERNAL_ERROR));
            return;
        }
    };

    if response.is_empty() {
        // RPZ Drop action produces an empty wire buffer.
        ctx.telemetry
            .record_query_response(Transport::Doq, RcodeClass::Refused, started.elapsed());
        super::log_query(src, wire, &response, "doq");
        let _ = send.reset(VarInt::from_u32(DOQ_REQUEST_CANCELLED));
        return;
    }

    if super::limit_dns_stream_response(&mut response).is_err() {
        ctx.telemetry.record_query_response(
            Transport::Doq,
            RcodeClass::ServFail,
            started.elapsed(),
        );
        let _ = send.reset(VarInt::from_u32(DOQ_INTERNAL_ERROR));
        return;
    }

    let resp_len = match u16::try_from(response.len()) {
        Ok(n) => n,
        Err(_) => {
            ctx.telemetry.record_query_response(
                Transport::Doq,
                RcodeClass::ServFail,
                started.elapsed(),
            );
            let _ = send.reset(VarInt::from_u32(DOQ_INTERNAL_ERROR));
            return;
        }
    };

    let mut out = Vec::with_capacity(2 + response.len());
    out.extend_from_slice(&resp_len.to_be_bytes());
    out.extend_from_slice(&response);

    let write_res = tokio::time::timeout(DOQ_WRITE_TIMEOUT, async {
        send.write_all(&out).await?;
        send.finish().map_err(std::io::Error::other)?;
        Ok::<(), std::io::Error>(())
    })
    .await;

    if write_res.is_err() || matches!(write_res, Ok(Err(_))) {
        let _ = send.reset(VarInt::from_u32(DOQ_INTERNAL_ERROR));
        return;
    }

    ctx.telemetry.record_query_response(
        Transport::Doq,
        RcodeClass::from_wire_response(&response),
        started.elapsed(),
    );
    super::log_query(src, wire, &response, "doq");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::ZoneCatalog;
    use crate::cache::CacheStore;
    use crate::listener::PerSourceStreamLimiter;
    use crate::protocol::edns::{EdnsOpt, EdnsOption, opt_code};
    use crate::protocol::header::Header;
    use crate::protocol::message::Message;
    use crate::protocol::name::DnsName;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{Question, RecordClass, RecordType};
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use crate::telemetry::MetricsRegistry;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CERT_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct EphemeralDoqCert {
        dir: PathBuf,
        ca_cert: PathBuf,
        server_cert: PathBuf,
        server_key: PathBuf,
    }

    impl Drop for EphemeralDoqCert {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn generate_ephemeral_doq_cert() -> EphemeralDoqCert {
        let id = CERT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rdns-doq-listener-test-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.pem");
        let server_key = dir.join("server.key");
        let server_csr = dir.join("server.csr");
        let server_cert = dir.join("server.pem");
        let ext_file = dir.join("ext.cnf");

        std::fs::write(
            &ext_file,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:doq.test,IP:127.0.0.1\n",
        )
        .unwrap();

        let run = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("openssl required for DoQ TLS test");
            assert!(
                out.status.success(),
                "openssl fixture generation failed: {:?}",
                out.status.code()
            );
        };

        run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            "/CN=DoQ-Test-CA",
        ]);
        run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            server_key.to_str().unwrap(),
            "-out",
            server_csr.to_str().unwrap(),
            "-subj",
            "/CN=doq.test",
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            server_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            server_cert.to_str().unwrap(),
            "-days",
            "2",
            "-extfile",
            ext_file.to_str().unwrap(),
        ]);

        EphemeralDoqCert {
            dir,
            ca_cert,
            server_cert,
            server_key,
        }
    }

    fn build_doq_client_config(ca_cert_path: &std::path::Path) -> quinn::ClientConfig {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;

        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca_cert_path).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"doq".to_vec()];

        let quic_client =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_tls)).unwrap();
        quinn::ClientConfig::new(Arc::new(quic_client))
    }

    fn test_stream_context() -> (StreamContext, Arc<MetricsRegistry>) {
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN doq.test.\n$TTL 300\n@ IN SOA ns1.doq.test. admin.doq.test. 1 3600 600 86400 300\n@ IN NS ns1.doq.test.\nwww IN A 192.0.2.92\n",
            &DnsName::from_str("doq.test.").unwrap(),
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let telemetry = Arc::new(MetricsRegistry::new());
        let ctx = StreamContext {
            cache: CacheStore::new(100, 60, 3600, 300),
            resolver: None,
            // Updates are enabled for 127.0.0.1 and would reach the store
            // through the UDP, TCP and DoT path; DoQ must not apply them.
            auth: Some(
                crate::auth::ddns::test_support::engine_accepting_updates_from_loopback(&catalog),
            ),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
            connection_budget: Arc::new(Semaphore::new(64)),
            per_source_budget: PerSourceStreamLimiter::new(16),
            telemetry: telemetry.clone(),
        };
        (ctx, telemetry)
    }

    fn build_a_query(name: &str, id: u16, with_keepalive: bool) -> Vec<u8> {
        let mut msg = Message {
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
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        if with_keepalive {
            msg.edns = Some(EdnsOpt {
                udp_payload_size: 1232,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                z: 0,
                options: vec![EdnsOption {
                    code: opt_code::TCP_KEEPALIVE,
                    data: Vec::new(),
                }],
            });
        }
        msg.encode()
    }

    async fn doq_exchange(conn: &quinn::Connection, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (mut send, mut recv) = conn.open_bi().await?;
        let len = u16::try_from(wire.len())?;
        send.write_all(&len.to_be_bytes()).await?;
        send.write_all(wire).await?;
        send.finish()?;
        let raw = recv.read_to_end(2 + MAX_DNS_WIRE_SIZE).await?;
        anyhow::ensure!(raw.len() >= 2, "response too short");
        let resp_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        anyhow::ensure!(raw.len() == 2 + resp_len, "response framing mismatch");
        Ok(raw[2..].to_vec())
    }

    #[tokio::test]
    async fn doq_listener_serves_rfc9250_queries_multiplexing_and_protocol_errors() {
        let cert = generate_ephemeral_doq_cert();
        let doq_cfg = ReloadableDoqConfig::from_files(
            cert.server_cert.clone(),
            cert.server_key.clone(),
            DEFAULT_DOQ_MAX_CONCURRENT_STREAMS,
            Duration::from_secs(DEFAULT_DOQ_IDLE_TIMEOUT_SECS),
        )
        .unwrap();
        let client_cfg = build_doq_client_config(&cert.ca_cert);

        let sock = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = sock.local_addr().unwrap();
        let (ctx, telemetry) = test_stream_context();
        let (stop_tx, stop_rx) = watch::channel(false);

        let server_task = tokio::spawn(async move {
            serve_listener(sock, doq_cfg, ctx, stop_rx).await.unwrap();
        });

        let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);
        let conn = client_ep
            .connect(server_addr, "doq.test")
            .unwrap()
            .await
            .unwrap();

        // 1. Standard RFC 9250 §4.2.1 query with Query ID 0 + edns-tcp-keepalive (MUST NOT be echoed).
        let q = build_a_query("www.doq.test.", 0, true);
        let resp_bytes = doq_exchange(&conn, &q).await.unwrap();
        let resp = Message::decode(&resp_bytes).unwrap();
        assert_eq!(resp.header.id, 0);
        assert_eq!(resp.header.rcode, Rcode::NoError);
        assert!(resp.header.aa);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A("192.0.2.92".parse().unwrap())
        );
        // RFC 9250 §5.5.2: edns-tcp-keepalive MUST NOT be emitted over DoQ.
        if let Some(opt) = &resp.edns {
            assert!(
                !opt.options
                    .iter()
                    .any(|o| o.code == opt_code::TCP_KEEPALIVE),
                "RFC 9250 §5.5.2 forbids edns-tcp-keepalive over DoQ"
            );
        }

        // 1b. An RFC 2136 UPDATE over DoQ is not implemented and changes
        // nothing, also when the zone accepts updates from this client.
        let update = crate::auth::ddns::test_support::add_a_update(
            0,
            "doq.test.",
            "dyn.doq.test.",
            [192, 0, 2, 6],
        );
        let update_reply = Message::decode(&doq_exchange(&conn, &update).await.unwrap()).unwrap();
        assert_eq!(update_reply.header.opcode, Opcode::Update);
        assert_eq!(update_reply.header.rcode, Rcode::NotImp);
        let after = build_a_query("dyn.doq.test.", 0, false);
        let after_reply = Message::decode(&doq_exchange(&conn, &after).await.unwrap()).unwrap();
        assert_eq!(
            after_reply.header.rcode,
            Rcode::NxDomain,
            "an UPDATE over DoQ must not change the zone"
        );

        // 2. Concurrent multiplexed streams on the same QUIC connection.
        let q1 = build_a_query("www.doq.test.", 0, false);
        let q2 = build_a_query("www.doq.test.", 0, false);
        let q3 = build_a_query("missing.doq.test.", 0, false);
        let (r1, r2, r3) = tokio::try_join!(
            doq_exchange(&conn, &q1),
            doq_exchange(&conn, &q2),
            doq_exchange(&conn, &q3),
        )
        .unwrap();
        assert_eq!(Message::decode(&r1).unwrap().header.rcode, Rcode::NoError);
        assert_eq!(Message::decode(&r2).unwrap().header.rcode, Rcode::NoError);
        assert_eq!(Message::decode(&r3).unwrap().header.rcode, Rcode::NxDomain);

        // 3. Malformed framing (trailing byte after declared length) -> DOQ_PROTOCOL_ERROR (0x2).
        let (mut bad_send, mut bad_recv) = conn.open_bi().await.unwrap();
        let mut bad_frame = Vec::new();
        bad_frame.extend_from_slice(&(q.len() as u16).to_be_bytes());
        bad_frame.extend_from_slice(&q);
        bad_frame.push(0xFF); // illegal trailing octet
        bad_send.write_all(&bad_frame).await.unwrap();
        bad_send.finish().unwrap();
        let err = bad_recv.read_to_end(1024).await.unwrap_err();
        match err {
            quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)) => {
                assert_eq!(code, VarInt::from_u32(DOQ_PROTOCOL_ERROR));
            }
            other => panic!("expected DOQ_PROTOCOL_ERROR reset, got {other:?}"),
        }

        // 4. Telemetry recorded under Transport::Doq.
        assert!(telemetry.queries_count(Transport::Doq, RcodeClass::NoError) >= 3);
        assert!(telemetry.queries_count(Transport::Doq, RcodeClass::NxDomain) >= 1);
        assert!(telemetry.queries_count(Transport::Doq, RcodeClass::FormErr) >= 1);

        conn.close(VarInt::from_u32(DOQ_NO_ERROR), b"done");
        let _ = stop_tx.send(true);
        server_task.await.unwrap();
    }
}
