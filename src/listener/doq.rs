//! RFC 9250 DNS-over-QUIC (DoQ) listener.
//!
//! Serves DNS wire messages over QUIC (TLS 1.3, ALPN `"doq"`) on UDP:
//! - One client-initiated bidirectional QUIC stream per DNS query/response
//!   exchange (RFC 9250 §4.2); unidirectional streams are disabled (`0`).
//! - Two-octet big-endian length prefix followed by the DNS message on both
//!   query and response, terminated with QUIC stream FIN (RFC 9250 §4.2.1).
//! - 0-RTT early data disabled (`max_early_data_size = 0`, RFC 9250 §4.5).
//! - A protocol error closes the connection with `DOQ_PROTOCOL_ERROR` (§4.3.3);
//!   a query that the client cancels is abandoned (§4.3.1).
//! - Every datagram with application data is padded to the path MTU (§5.4).
//! - Zone transfers and NOTIFY under the same policy as over TCP and DoT (§5.7).
//! - Address validation with Retry packets while the listener is busy (§5.3).
//! - Shared process-wide 768 stream connection cap, per-source stream cap,
//!   per-listener cap (256), per-connection concurrent stream cap (default 64),
//!   rate limiting, recursion ACL, hot TLS certificate reload via
//!   `quinn::Endpoint::set_server_config`, and lock-free `Transport::Doq`
//!   telemetry.

use super::StreamContext;
use super::stream_context::ActiveStreamGuard;
use crate::config::TlsSniCertConfig;
use crate::protocol::edns::{EdnsOpt, opt_code};
use crate::protocol::message::Message;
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

/// Flow control windows (RFC 9250 §5.8). A client sends one message of at most
/// 65,537 octets on each stream, so the QUIC defaults would only let it make
/// the server buffer more. The stream window is larger than a message so that
/// a stream that is too long is seen.
const DOQ_STREAM_RECEIVE_WINDOW: u32 = 128 * 1024;
const DOQ_CONNECTION_RECEIVE_WINDOW: u32 = 1024 * 1024;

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
    transport.stream_receive_window(VarInt::from_u32(DOQ_STREAM_RECEIVE_WINDOW));
    transport.receive_window(VarInt::from_u32(DOQ_CONNECTION_RECEIVE_WINDOW));
    // RFC 9250 §5.4: hide the size of the messages.
    transport.pad_to_mtu(true);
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

        if !incoming.remote_address_validated()
            && needs_address_validation(semaphore.available_permits(), max_connections)
        {
            if let Err(error) = incoming.retry() {
                error.into_incoming().refuse();
            }
            continue;
        }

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

/// RFC 9250 §5.3: once half of the listener's connections are in use, a client
/// must first prove its address with a Retry packet (RFC 9000 §8.1.2), so that
/// packets with forged sources cannot take the rest. Before that, the extra
/// round trip would only slow clients down.
fn needs_address_validation(available: usize, max_connections: usize) -> bool {
    available < max_connections.div_ceil(2)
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
        let stream_conn = conn.clone();
        streams.spawn(async move {
            let _permit = permit;
            handle_doq_stream(stream_conn, send, recv, src, ctx).await;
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

/// Why a stream gave no query to answer.
enum NoQuery {
    /// A fatal error of the client (RFC 9250 §4.3.3).
    ProtocolError(&'static str),
    /// The client reset the stream before it sent all of the query.
    Cancelled,
    ConnectionLost,
}

/// Read the one query of a stream, up to the FIN (RFC 9250 §4.2).
async fn read_query(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, NoQuery> {
    use NoQuery::ProtocolError;
    use quinn::{ReadError, ReadToEndError};

    let read = recv.read_to_end(2 + MAX_DNS_WIRE_SIZE);
    let mut framed = match tokio::time::timeout(DOQ_READ_TIMEOUT, read).await {
        Ok(Ok(framed)) => framed,
        Ok(Err(ReadToEndError::TooLong)) => {
            return Err(ProtocolError("more than one message on a stream"));
        }
        Ok(Err(ReadToEndError::Read(ReadError::Reset(_)))) => return Err(NoQuery::Cancelled),
        Ok(Err(ReadToEndError::Read(_))) => return Err(NoQuery::ConnectionLost),
        Err(_) => return Err(ProtocolError("no FIN after the query")),
    };
    let declared = match framed.first_chunk::<2>() {
        Some(len) => usize::from(u16::from_be_bytes(*len)),
        None => return Err(ProtocolError("FIN before the end of the message")),
    };
    let wire = framed.split_off(2);
    if wire.len() < declared {
        return Err(ProtocolError("FIN before the end of the message"));
    }
    if wire.len() > declared {
        return Err(ProtocolError("more than one message on a stream"));
    }
    if wire.len() < crate::protocol::header::HEADER_SIZE {
        return Err(ProtocolError("message without a DNS header"));
    }
    if super::is_dns_response(&wire) {
        return Err(ProtocolError("response in place of a query"));
    }
    // A Message ID other than 0 is a protocol error too, but the RFC only says
    // SHOULD, and Knot DNS as a secondary sends one in its requests over QUIC.
    // The query is answered with its own ID.
    if has_tcp_keepalive(super::parse_edns_from_query(&wire).ok().flatten().as_ref()) {
        return Err(ProtocolError("edns-tcp-keepalive option"));
    }
    Ok(wire)
}

/// RFC 9250 §5.5.2: this option must not be in any message over DoQ.
pub(crate) fn has_tcp_keepalive(edns: Option<&EdnsOpt>) -> bool {
    edns.is_some_and(|opt| {
        opt.options
            .iter()
            .any(|option| option.code == opt_code::TCP_KEEPALIVE)
    })
}

/// The answer to an ordinary query. It is empty for an RPZ Drop action.
async fn answer_query(wire: &[u8], src: SocketAddr, ctx: &StreamContext) -> Vec<u8> {
    let answer = super::handle_query_with_meta(
        wire,
        &ctx.cache,
        &ctx.resolver,
        &ctx.auth,
        &ctx.rpz,
        ctx.acl.is_allowed(src.ip()),
        Some(&ctx.telemetry),
        super::ClientRequestMeta {
            client_ip: Some(src.ip()),
            // QUIC validates the client's address in the handshake, so there
            // is no BADCOOKIE challenge as over UDP (RFC 7873 §5.2.3).
            is_udp: false,
            // RFC 9250 §5.5.2: edns-tcp-keepalive MUST NOT be sent over DoQ.
            tcp_keepalive_100ms: None,
        },
    );
    match tokio::time::timeout(super::effective_query_timeout(DOQ_QUERY_TIMEOUT), answer).await {
        Ok(response) => response,
        // RFC 9250 §4.3.2: a failure is reported in a response.
        Err(_) => match Message::decode(wire) {
            Ok(query) => Message::servfail(&query).encode(),
            Err(_) => Message::formerr(0).encode(),
        },
    }
}

async fn handle_doq_stream(
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    src: SocketAddr,
    ctx: Arc<StreamContext>,
) {
    let stopped = send.stopped();
    let abort = tokio::select! {
        biased;
        // RFC 9250 §4.3.1: a client that sends STOP_SENDING has cancelled the
        // query. A lost connection ends its queries too (§4.4).
        _ = stopped => Some(DOQ_NO_ERROR),
        abort = serve_doq_stream(&conn, &mut send, &mut recv, src, &ctx) => abort,
    };
    if let Some(code) = abort {
        let _ = send.reset(VarInt::from_u32(code));
    }
}

/// Answer the query of one stream. Returns the error code to reset the stream
/// with when the answer was not sent in full.
async fn serve_doq_stream(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    src: SocketAddr,
    ctx: &StreamContext,
) -> Option<u32> {
    let started = Instant::now();
    let wire = match read_query(recv).await {
        Ok(wire) => wire,
        Err(NoQuery::ProtocolError(reason)) => {
            ctx.telemetry.record_query_path(QueryPath::Malformed);
            ctx.telemetry.record_query_response(
                Transport::Doq,
                RcodeClass::FormErr,
                started.elapsed(),
            );
            tracing::debug!(%src, reason, "DoQ protocol error; closing the connection");
            conn.close(VarInt::from_u32(DOQ_PROTOCOL_ERROR), reason.as_bytes());
            return None;
        }
        // RFC 9250 §4.3.1: the reply to a reset is a reset.
        Err(NoQuery::Cancelled) => return Some(DOQ_NO_ERROR),
        Err(NoQuery::ConnectionLost) => return None,
    };

    if !ctx.rate_limiter.check(src.ip()) {
        ctx.telemetry.record_query_path(QueryPath::RateLimited);
        return Some(DOQ_EXCESSIVE_LOAD);
    }

    let transfer = ctx.auth.as_ref().and_then(|auth| {
        crate::auth::transfer::handle_stream_transfer(
            &wire,
            src.ip(),
            Some(auth),
            auth.transfer_policy(),
        )
    });
    let responses = match transfer {
        Some(messages) => messages,
        None => vec![answer_query(&wire, src, ctx).await],
    };
    if responses.iter().all(Vec::is_empty) {
        // An RPZ Drop action: there is no answer and nothing went wrong.
        ctx.telemetry
            .record_query_response(Transport::Doq, RcodeClass::Refused, started.elapsed());
        super::log_query(src, &wire, &[], "doq");
        return Some(DOQ_NO_ERROR);
    }

    for mut response in responses {
        if super::limit_dns_stream_response(&mut response).is_err() {
            ctx.telemetry.record_query_response(
                Transport::Doq,
                RcodeClass::ServFail,
                started.elapsed(),
            );
            return Some(DOQ_INTERNAL_ERROR);
        }
        if let Err(error) =
            super::write_dns_stream_frame(send, &response, DOQ_WRITE_TIMEOUT, "DoQ").await
        {
            tracing::debug!(%src, %error, "DoQ response not sent");
            return Some(DOQ_INTERNAL_ERROR);
        }
        ctx.telemetry.record_query_response(
            Transport::Doq,
            RcodeClass::from_wire_response(&response),
            started.elapsed(),
        );
        super::log_query(src, &wire, &response, "doq");
    }
    let _ = send.finish();
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::ZoneCatalog;
    use crate::cache::CacheStore;
    use crate::listener::PerSourceStreamLimiter;
    use crate::protocol::edns::EdnsOption;
    use crate::protocol::header::Header;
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
        let mut messages = doq_messages(conn, wire).await?;
        anyhow::ensure!(messages.len() == 1, "{} responses", messages.len());
        Ok(messages.remove(0).encode())
    }

    struct TestServer {
        addr: SocketAddr,
        client: Endpoint,
        stop: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
        _cert: EphemeralDoqCert,
    }

    impl TestServer {
        fn start(ctx: StreamContext, max_connections: usize) -> Self {
            let cert = generate_ephemeral_doq_cert();
            let config = ReloadableDoqConfig::from_files(
                cert.server_cert.clone(),
                cert.server_key.clone(),
                DEFAULT_DOQ_MAX_CONCURRENT_STREAMS,
                Duration::from_secs(DEFAULT_DOQ_IDLE_TIMEOUT_SECS),
            )
            .unwrap();
            let socket = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = socket.local_addr().unwrap();
            let (stop, stopped) = watch::channel(false);
            let task = tokio::spawn(async move {
                serve_listener_with_max_connections(socket, config, ctx, stopped, max_connections)
                    .await
                    .unwrap();
            });
            let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(build_doq_client_config(&cert.ca_cert));
            Self {
                addr,
                client,
                stop,
                task,
                _cert: cert,
            }
        }

        async fn connect(&self) -> quinn::Connection {
            self.connect_to(self.addr).await
        }

        async fn connect_to(&self, addr: SocketAddr) -> quinn::Connection {
            let connecting = self.client.connect(addr, "doq.test").unwrap();
            connecting.await.unwrap()
        }

        async fn stop(self) {
            let _ = self.stop.send(true);
            self.task.await.unwrap();
        }
    }

    fn framed(wire: &[u8]) -> Vec<u8> {
        let len = u16::try_from(wire.len()).unwrap();
        [&len.to_be_bytes(), wire].concat()
    }

    /// Send `stream` and return the reason with which the server closes the
    /// connection for it.
    async fn protocol_error(conn: &quinn::Connection, stream: &[u8]) -> String {
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let _ = send.write_all(stream).await;
        let _ = send.finish();
        let closed = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await;
        match closed.expect("the server must close the connection") {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, VarInt::from_u32(DOQ_PROTOCOL_ERROR));
                String::from_utf8(close.reason.to_vec()).unwrap()
            }
            other => panic!("expected DOQ_PROTOCOL_ERROR, got {other:?}"),
        }
    }

    async fn wait_for_resets(conn: &quinn::Connection, count: u64) {
        let resets = async {
            while conn.stats().frame_rx.reset_stream < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(1), resets)
            .await
            .expect("the server must reset the stream");
    }

    /// Forward datagrams of any number of clients, and count the Retry packets
    /// (RFC 9000 §17.2.5) of the server.
    async fn retry_counting_relay(server: SocketAddr) -> (SocketAddr, Arc<AtomicU64>) {
        let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = front.local_addr().unwrap();
        let retries = Arc::new(AtomicU64::new(0));
        let client = Arc::new(Mutex::new(None));
        let (count, last, up, down) = (
            retries.clone(),
            client.clone(),
            (front.clone(), back.clone()),
            (back, front),
        );
        tokio::spawn(async move {
            let mut buf = [0u8; 65_535];
            while let Ok((n, from)) = up.0.recv_from(&mut buf).await {
                *client.lock() = Some(from);
                let _ = up.1.send_to(&buf[..n], server).await;
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 65_535];
            while let Ok(n) = down.0.recv(&mut buf).await {
                if buf[0] & 0xf0 == 0xf0 {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                let to = *last.lock();
                if let Some(to) = to {
                    let _ = down.1.send_to(&buf[..n], to).await;
                }
            }
        });
        (addr, retries)
    }

    /// All the messages of the response on one stream.
    async fn doq_messages(conn: &quinn::Connection, wire: &[u8]) -> anyhow::Result<Vec<Message>> {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&framed(wire)).await?;
        send.finish()?;
        let raw = recv.read_to_end(16 * 1024 * 1024).await?;
        let mut rest = raw.as_slice();
        let mut messages = Vec::new();
        while let Some((len, tail)) = rest.split_first_chunk::<2>() {
            let len = usize::from(u16::from_be_bytes(*len));
            messages.push(Message::decode(&tail[..len])?);
            rest = &tail[len..];
        }
        Ok(messages)
    }

    #[tokio::test]
    async fn doq_listener_serves_rfc9250_queries_multiplexing_and_protocol_errors() {
        let (ctx, telemetry) = test_stream_context();
        let server = TestServer::start(ctx, MAX_DOQ_CONNECTIONS);
        let conn = server.connect().await;

        // 1. Standard RFC 9250 §4.2.1 query with Query ID 0.
        let q = build_a_query("www.doq.test.", 0, false);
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

        // 1c. A non-zero Message ID, which Knot DNS sends, is tolerated.
        let with_id = build_a_query("www.doq.test.", 0x1234, false);
        let reply = Message::decode(&doq_exchange(&conn, &with_id).await.unwrap()).unwrap();
        assert_eq!(reply.header.id, 0x1234);
        assert_eq!(reply.header.rcode, Rcode::NoError);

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

        // 3. A second message on a stream is fatal (RFC 9250 §4.3.3).
        assert_eq!(
            protocol_error(&conn, &[framed(&q), framed(&q)].concat()).await,
            "more than one message on a stream"
        );

        // 4. Telemetry recorded under Transport::Doq.
        assert!(telemetry.queries_count(Transport::Doq, RcodeClass::NoError) >= 3);
        assert!(telemetry.queries_count(Transport::Doq, RcodeClass::NxDomain) >= 1);
        assert!(telemetry.queries_count(Transport::Doq, RcodeClass::FormErr) >= 1);

        server.stop().await;
    }

    /// RFC 9250 §4.3.3: these errors close the connection.
    #[tokio::test]
    async fn protocol_errors_close_the_connection() {
        let (ctx, telemetry) = test_stream_context();
        let server = TestServer::start(ctx, MAX_DOQ_CONNECTIONS);
        let query = build_a_query("www.doq.test.", 0, false);
        let mut response = query.clone();
        response[2] |= 0x80;
        let cases = [
            (
                framed(&build_a_query("www.doq.test.", 0, true)),
                "edns-tcp-keepalive option",
            ),
            (framed(&response), "response in place of a query"),
            (
                framed(&query)[..20].to_vec(),
                "FIN before the end of the message",
            ),
            (vec![0], "FIN before the end of the message"),
            (Vec::new(), "FIN before the end of the message"),
            (framed(&[0; 5]), "message without a DNS header"),
            (vec![0; 70_000], "more than one message on a stream"),
        ];
        let errors = cases.len() as u64;
        for (stream, reason) in cases {
            let conn = server.connect().await;
            assert_eq!(protocol_error(&conn, &stream).await, reason);
        }
        assert_eq!(
            telemetry.queries_count(Transport::Doq, RcodeClass::FormErr),
            errors
        );

        // Streams that the server never accepts are refused by QUIC itself.
        let conn = server.connect().await;
        let uni = tokio::time::timeout(Duration::from_millis(200), conn.open_uni()).await;
        assert!(uni.is_err(), "a unidirectional stream must not open");
        server.stop().await;
    }

    /// RFC 9250 §4.3.1: a cancelled query is abandoned and its stream reset,
    /// and the connection goes on.
    #[tokio::test]
    async fn a_cancelled_query_is_abandoned() {
        // A forwarder that never answers keeps the query busy.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut ctx, telemetry) = test_stream_context();
        ctx.resolver = Some(crate::resolver::Resolver::new(
            ctx.cache.clone(),
            vec![silent.local_addr().unwrap()],
            16,
            crate::dnssec::DnssecValidator::new(false),
            false,
            30,
        ));
        let server = TestServer::start(ctx, MAX_DOQ_CONNECTIONS);
        let conn = server.connect().await;

        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let query = framed(&build_a_query("slow.example.", 0, false));
        send.write_all(&query).await.unwrap();
        send.finish().unwrap();
        let mut packet = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(5), silent.recv_from(&mut packet))
            .await
            .expect("the query must reach the forwarder")
            .unwrap();
        recv.stop(VarInt::from_u32(DOQ_REQUEST_CANCELLED)).unwrap();
        wait_for_resets(&conn, 1).await;

        // RESET_STREAM before the FIN, with half of the query sent.
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&query[..10]).await.unwrap();
        send.reset(VarInt::from_u32(DOQ_REQUEST_CANCELLED)).unwrap();
        assert!(matches!(
            recv.read_to_end(100).await,
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))
        ));

        let q = build_a_query("www.doq.test.", 0, false);
        let reply = Message::decode(&doq_exchange(&conn, &q).await.unwrap()).unwrap();
        assert_eq!(reply.header.rcode, Rcode::NoError);
        assert_eq!(
            telemetry.queries_count(Transport::Doq, RcodeClass::ServFail),
            0,
            "nothing is answered for a cancelled query"
        );
        server.stop().await;
    }

    /// RFC 9250 §5.4: the size of a datagram does not tell the size of the
    /// message in it.
    #[tokio::test]
    async fn datagrams_with_answers_are_padded() {
        let (ctx, _) = test_stream_context();
        let server = TestServer::start(ctx, MAX_DOQ_CONNECTIONS);
        let conn = server.connect().await;
        // The handshake and the path MTU probes are over after a while.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for name in ["www.doq.test.", "a-much-longer-name-than-that.doq.test."] {
            let before = conn.stats().udp_rx;
            doq_exchange(&conn, &build_a_query(name, 0, false))
                .await
                .unwrap();
            let after = conn.stats().udp_rx;
            let datagrams = after.datagrams - before.datagrams;
            let bytes = after.bytes - before.bytes;
            assert!(datagrams >= 1);
            assert_eq!(
                bytes,
                datagrams * u64::from(conn.stats().path.current_mtu),
                "{name}: {bytes} octets in {datagrams} datagrams"
            );
        }
        server.stop().await;
    }

    /// RFC 9250 §5.7: concurrent AXFR and IXFR on one connection.
    #[tokio::test]
    async fn zone_transfers_run_concurrently_on_one_connection() {
        use crate::auth::transfer::{TransferPolicy, ZoneTransferRule};
        use crate::protocol::tsig::TsigKeyRing;

        let records: String = (0..6000)
            .map(|i| format!("host{i} IN TXT \"record number {i} of the zone\"\n"))
            .collect();
        let zone = crate::auth::zone_parser::parse_zone_str(
            &format!(
                "$ORIGIN xfr.test.\n$TTL 300\n@ IN SOA ns1.xfr.test. admin.xfr.test. 5 3600 600 86400 300\n@ IN NS ns1.xfr.test.\n{records}"
            ),
            &DnsName::from_str("xfr.test.").unwrap(),
        )
        .unwrap();
        let soa = zone.soa.clone();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = |allowed: &str| {
            let rule = ZoneTransferRule {
                allow_transfer: RecursionAcl::from_cidrs(&[allowed.into()]),
                ..Default::default()
            };
            let policy = TransferPolicy::new(true, TsigKeyRing::new(), rule, Default::default());
            crate::auth::AuthEngine::new(catalog.clone()).with_transfer_policy(Arc::new(policy))
        };
        let request = |qtype: u16, serial: Option<u32>| {
            let mut query = Message::decode(&build_a_query("xfr.test.", 0, false)).unwrap();
            query.questions[0].qtype = RecordType::from(qtype);
            if let Some(serial) = serial {
                let mut soa = soa.clone();
                soa.serial = serial;
                query.header.ns_count = 1;
                query
                    .authority
                    .push(crate::protocol::record::ResourceRecord {
                        name: DnsName::from_str("xfr.test.").unwrap(),
                        rtype: RecordType::SOA,
                        rclass: RecordClass::IN,
                        ttl: 300,
                        rdata: RData::SOA(soa),
                    });
            }
            query.encode()
        };
        let (axfr, ixfr, current) = (
            request(252, None),
            request(251, Some(4)),
            request(251, Some(5)),
        );

        let (mut ctx, telemetry) = test_stream_context();
        ctx.auth = Some(engine("127.0.0.1/32"));
        let server = TestServer::start(ctx, MAX_DOQ_CONNECTIONS);
        let conn = server.connect().await;
        let (a1, a2, i1, i2, up_to_date) = tokio::try_join!(
            doq_messages(&conn, &axfr),
            doq_messages(&conn, &axfr),
            doq_messages(&conn, &ixfr),
            doq_messages(&conn, &ixfr),
            doq_messages(&conn, &current),
        )
        .unwrap();
        for messages in [&a1, &a2, &i1, &i2] {
            assert!(messages.len() > 1, "a transfer in several messages");
            let answers: Vec<_> = messages.iter().flat_map(|m| &m.answers).collect();
            // SOA, NS, 6000 TXT, SOA.
            assert_eq!(answers.len(), 6003);
            assert_eq!(answers[0].rtype, RecordType::SOA);
            assert_eq!(answers[6002].rtype, RecordType::SOA);
            assert!(messages.iter().all(|m| m.header.id == 0));
        }
        assert_eq!(up_to_date.len(), 1);
        assert_eq!(up_to_date[0].answers.len(), 1);
        assert!(telemetry.queries_count(Transport::Doq, RcodeClass::NoError) >= 5);
        server.stop().await;

        // The policy of the zone applies as over TCP.
        let (mut ctx, _) = test_stream_context();
        ctx.auth = Some(engine("192.0.2.1/32"));
        let server = TestServer::start(ctx, MAX_DOQ_CONNECTIONS);
        let refused = doq_messages(&server.connect().await, &axfr).await.unwrap();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].header.rcode, Rcode::Refused);
        server.stop().await;
    }

    /// RFC 9250 §5.3: a busy listener validates addresses with Retry packets.
    #[tokio::test]
    async fn a_busy_listener_sends_retry_packets() {
        assert!(!needs_address_validation(256, 256));
        assert!(!needs_address_validation(128, 256));
        assert!(needs_address_validation(127, 256));
        assert!(!needs_address_validation(1, 1));

        let (ctx, _) = test_stream_context();
        let server = TestServer::start(ctx, 4);
        let (relay, retries) = retry_counting_relay(server.addr).await;
        let mut open = Vec::new();
        for expected_retries in [0, 0, 0, 1] {
            let before = retries.load(Ordering::Relaxed);
            let conn = server.connect_to(relay).await;
            let q = build_a_query("www.doq.test.", 0, false);
            doq_exchange(&conn, &q).await.unwrap();
            assert_eq!(retries.load(Ordering::Relaxed) - before, expected_retries);
            open.push(conn);
        }
        server.stop().await;
    }
}
