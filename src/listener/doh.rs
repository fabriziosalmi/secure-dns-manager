//! RFC 8484 DNS-over-HTTPS (DoH) listener over TLS.
//!
//! Serves `application/dns-message` wire queries over HTTPS (HTTP/1.1 over TLS
//! 1.2/1.3) on a configurable URI path (default `/dns-query`):
//! - `POST /dns-query` with `Content-Type: application/dns-message` and raw
//!   wire body capped at 65,535 bytes (RFC 8484 §4.1).
//! - `GET /dns-query?dns=<base64url-without-padding>` (RFC 8484 §4.1, §6).
//! - RFC 8484 §5.1 `Cache-Control: max-age=<min_ttl>` from the TTLs of
//!   `NOERROR`/`NXDOMAIN` responses (`max-age=0` on errors), and `private` for
//!   a response with a DNS cookie.
//! - Shared process-wide 768 stream connection cap, per-source stream cap,
//!   per-listener cap (256), TLS handshake timeout (5 s), HTTP/1.1 header/idle
//!   timeout (10 s), bounded body read timeout (5 s), per-query rate limiter,
//!   recursion ACL, hot TLS certificate reload, and lock-free `Transport::Doh`
//!   telemetry.

use super::StreamContext;
use super::stream_context::ActiveStreamGuard;
use super::tls::ReloadableTlsAcceptor;
use crate::protocol::edns::opt_code;
use crate::protocol::message::Message;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::telemetry::{
    DotHandshakeOutcome, QueryPath, RcodeClass, StreamRejectScope, StreamTransport, Transport,
};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, Response, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

/// Default RFC 8484 URI template path.
pub const DEFAULT_DOH_PATH: &str = "/dns-query";

/// Maximum concurrent DoH TLS connections per listener.
pub const MAX_DOH_CONNECTIONS: usize = 256;

/// Maximum DNS wire payload accepted over DoH (RFC 8484 §6 / RFC 1035).
pub const MAX_DNS_WIRE_SIZE: usize = 65_535;

/// Maximum base64url-no-pad length for a 65,535-byte DNS wire query (`ceil(65535*4/3)`).
const MAX_DOH_GET_PARAM_LEN: usize = 87_380;

/// Timeout for TLS handshake completion.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for receiving an HTTP/1.1 request head (also acts as keep-alive idle timeout).
const DOH_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for reading the POST request body.
const DOH_BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for flushing an HTTP/1.1 response to a slow-reading peer (matches TCP/DoT 5 s cap).
const DOH_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default overall DNS resolution timeout for a single DoH query.
const DOH_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Bind the DNS-over-HTTPS listening socket.
///
/// Mirrors `tls::bind`: enables `SO_REUSEADDR` and sets `IPV6_V6ONLY` on IPv6
/// sockets so configured IPv4 and IPv6 wildcard listeners can coexist on Linux.
pub fn bind(addr: SocketAddr) -> anyhow::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(MAX_DOH_CONNECTIONS as i32)?;
    Ok(socket.into())
}

#[derive(Clone)]
struct DohConnectionState {
    src: SocketAddr,
    ctx: Arc<StreamContext>,
    path: Arc<str>,
}

/// Serve DNS-over-HTTPS (RFC 8484) on a listener from [`bind`] using the default ceiling.
#[cfg(test)]
pub async fn serve_listener(
    listener: std::net::TcpListener,
    acceptor: impl Into<ReloadableTlsAcceptor>,
    path: String,
    ctx: StreamContext,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_listener_with_max_connections(
        listener,
        acceptor,
        path,
        ctx,
        shutdown,
        MAX_DOH_CONNECTIONS,
    )
    .await
}

/// Serve DNS-over-HTTPS (RFC 8484) on a listener from [`bind`] with a configurable ceiling.
pub async fn serve_listener_with_max_connections(
    listener: std::net::TcpListener,
    acceptor: impl Into<ReloadableTlsAcceptor>,
    path: String,
    ctx: StreamContext,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
) -> anyhow::Result<()> {
    let max_connections = max_connections.max(1);
    let acceptor = acceptor.into();
    let listener = TcpListener::from_std(listener)?;
    let addr = listener.local_addr()?;
    let path: Arc<str> = Arc::from(if path.is_empty() {
        DEFAULT_DOH_PATH.to_string()
    } else {
        path
    });
    tracing::info!(%addr, path = %path, max_connections, "DNS-over-HTTPS listener bound");

    let ctx = Arc::new(ctx);
    let semaphore = Arc::new(Semaphore::new(max_connections));
    let (conn_stop_tx, conn_stop_rx) = watch::channel(false);
    let mut connections = JoinSet::new();

    loop {
        let accepted = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            res = listener.accept() => res,
        };

        let (tcp_stream, src) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                ) {
                    tracing::error!(error = %e, "DoH accept error");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                continue;
            }
        };

        super::configure_dns_tcp_stream(&tcp_stream);

        if !ctx.rate_limiter.check(src.ip()) {
            ctx.telemetry.record_query_path(QueryPath::RateLimited);
            tracing::debug!(%src, "DoH connection rate-limited before handshake");
            drop(tcp_stream);
            continue;
        }

        let listener_permit = match semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Doh, StreamRejectScope::Listener);
                tracing::debug!(%src, "DoH listener connection limit reached, rejecting");
                drop(tcp_stream);
                continue;
            }
        };
        let process_permit = match ctx.connection_budget.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Doh, StreamRejectScope::Process);
                tracing::debug!(%src, "DNS stream connection limit reached, rejecting DoH");
                drop(tcp_stream);
                continue;
            }
        };
        let Some(per_source_permit) = ctx.per_source_budget.try_acquire(src.ip()) else {
            ctx.telemetry
                .record_stream_rejection(StreamTransport::Doh, StreamRejectScope::PerSource);
            tracing::debug!(%src, "Per-source stream connection limit reached, rejecting DoH");
            drop(tcp_stream);
            continue;
        };

        let acceptor = acceptor.current();
        let ctx = ctx.clone();
        let path = path.clone();
        let mut conn_stop = conn_stop_rx.clone();

        connections.spawn(async move {
            let _listener_permit = listener_permit;
            let _process_permit = process_permit;
            let _per_source_permit = per_source_permit;
            let _active = ActiveStreamGuard::new(ctx.telemetry.clone(), StreamTransport::Doh);

            let tls_stream = match tokio::time::timeout(
                TLS_HANDSHAKE_TIMEOUT,
                acceptor.accept(tcp_stream),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    ctx.telemetry.record_dot_handshake(DotHandshakeOutcome::Ok);
                    stream
                }
                Ok(Err(e)) => {
                    ctx.telemetry
                        .record_dot_handshake(DotHandshakeOutcome::Failed);
                    tracing::debug!(%src, error = %e, "DoH TLS handshake failed");
                    return;
                }
                Err(_) => {
                    ctx.telemetry
                        .record_dot_handshake(DotHandshakeOutcome::Timeout);
                    tracing::debug!(%src, "DoH TLS handshake timed out");
                    return;
                }
            };

            let state = DohConnectionState { src, ctx, path };
            let app = Router::new().fallback(handle_doh_request).with_state(state);

            let mut builder = AutoHttpBuilder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(DOH_HEADER_TIMEOUT);
            builder
                .http2()
                .timer(TokioTimer::new())
                .max_concurrent_streams(64);
            let io = TokioIo::new(super::WriteTimeoutIo::new(tls_stream, DOH_WRITE_TIMEOUT));
            let conn = builder.serve_connection(io, TowerToHyperService::new(app));
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => return,
                _ = wait_shutdown(&mut conn_stop) => {}
            }
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(DOH_WRITE_TIMEOUT, conn).await;
        });
    }

    drop(listener);
    let _ = conn_stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if !*shutdown.borrow() {
        let _ = shutdown.changed().await;
    }
}

fn plain_status(status: StatusCode, msg: &'static str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(msg))
        .expect("static HTTP status response")
}

/// Check that the `Content-Type` header media type is `application/dns-message`
/// (ignoring optional parameters such as `; charset=...`, RFC 8484 §4.1).
fn is_dns_message_content_type(req: &Request) -> bool {
    let Some(raw) = req.headers().get(header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(text) = raw.to_str() else {
        return false;
    };
    let media_type = text.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/dns-message")
}

/// Extract and decode the RFC 8484 §4.1/§6 `dns` base64url-without-padding query parameter.
fn extract_get_dns_wire(query: Option<&str>) -> Result<Vec<u8>, &'static str> {
    let query = query.ok_or("missing query string")?;
    let mut found: Option<&str> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((key, value)) = pair.split_once('=')
            && key == "dns"
        {
            if found.is_some() {
                return Err("duplicate dns parameter");
            }
            found = Some(value);
        }
    }
    let encoded = found.ok_or("missing dns query parameter")?;
    if encoded.is_empty() || encoded.len() > MAX_DOH_GET_PARAM_LEN || encoded.contains('=') {
        return Err("invalid base64url dns parameter");
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| "invalid base64url dns parameter")?;
    if decoded.is_empty() || decoded.len() > MAX_DNS_WIRE_SIZE {
        return Err("invalid DNS wire message size");
    }
    Ok(decoded)
}

/// The `Cache-Control` value for a DNS response (RFC 8484 §5.1).
///
/// The lifetime is the smallest TTL of the Answer section. An SOA in the
/// Authority section marks a negative answer, also at the end of a CNAME
/// chain, and limits it to the smaller of its TTL and MINIMUM (RFC 2308 §5).
/// Without either, as in a referral, the Authority TTLs count. Errors and
/// truncated answers are not reused.
fn cache_control(wire: &[u8]) -> String {
    let Ok(msg) = Message::decode(wire) else {
        return "max-age=0".into();
    };
    let reusable = matches!(msg.header.rcode, Rcode::NoError | Rcode::NxDomain) && !msg.header.tc;
    let negative = msg.authority.iter().filter_map(|rr| match &rr.rdata {
        RData::SOA(soa) => Some(rr.ttl.min(soa.minimum)),
        _ => None,
    });
    let max_age = msg
        .answers
        .iter()
        .map(|rr| rr.ttl)
        .chain(negative)
        .min()
        .or_else(|| msg.authority.iter().map(|rr| rr.ttl).min())
        .filter(|_| reusable)
        .unwrap_or(0);
    // A server cookie is bound to the address of one client.
    let has_cookie = msg
        .edns
        .is_some_and(|opt| opt.options.iter().any(|o| o.code == opt_code::COOKIE));
    let scope = if has_cookie { "private, " } else { "" };
    format!("{scope}max-age={max_age}")
}

async fn handle_doh_request(
    State(state): State<DohConnectionState>,
    req: Request,
) -> Response<Body> {
    let started = Instant::now();
    if !state.ctx.rate_limiter.check(state.src.ip()) {
        state
            .ctx
            .telemetry
            .record_query_path(QueryPath::RateLimited);
        state.ctx.telemetry.record_query_response(
            Transport::Doh,
            RcodeClass::Refused,
            started.elapsed(),
        );
        let mut resp = plain_status(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return resp;
    }

    if req.uri().path() != state.path.as_ref() {
        return plain_status(StatusCode::NOT_FOUND, "not found");
    }

    let method = req.method().clone();
    let wire: Vec<u8> = match method {
        Method::POST => {
            if !is_dns_message_content_type(&req) {
                return plain_status(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected Content-Type: application/dns-message",
                );
            }
            if let Some(cl) = req
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                && cl > MAX_DNS_WIRE_SIZE
            {
                return plain_status(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "DNS query exceeds 65535 bytes",
                );
            }
            match tokio::time::timeout(
                DOH_BODY_TIMEOUT,
                axum::body::to_bytes(req.into_body(), MAX_DNS_WIRE_SIZE),
            )
            .await
            {
                Ok(Ok(bytes)) => {
                    if bytes.is_empty() {
                        return plain_status(StatusCode::BAD_REQUEST, "empty DNS query");
                    }
                    bytes.to_vec()
                }
                Ok(Err(_)) => {
                    return plain_status(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "DNS query exceeds 65535 bytes or body read failed",
                    );
                }
                Err(_) => {
                    return plain_status(
                        StatusCode::REQUEST_TIMEOUT,
                        "request body read timed out",
                    );
                }
            }
        }
        Method::GET => match extract_get_dns_wire(req.uri().query()) {
            Ok(bytes) => bytes,
            Err(reason) => return plain_status(StatusCode::BAD_REQUEST, reason),
        },
        _ => {
            let mut resp = plain_status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            resp.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, POST"));
            return resp;
        }
    };

    if super::is_dns_response(&wire) {
        state.ctx.telemetry.record_query_path(QueryPath::Malformed);
        state.ctx.telemetry.record_query_response(
            Transport::Doh,
            RcodeClass::FormErr,
            started.elapsed(),
        );
        return plain_status(StatusCode::BAD_REQUEST, "DNS response packet rejected");
    }

    let recursion_allowed = state.ctx.acl.is_allowed(state.src.ip());
    let query_timeout = super::effective_query_timeout(DOH_QUERY_TIMEOUT);
    let mut response = match tokio::time::timeout(
        query_timeout,
        super::handle_query_with_meta(
            &wire,
            &state.ctx.cache,
            &state.ctx.resolver,
            &state.ctx.auth,
            &state.ctx.rpz,
            recursion_allowed,
            Some(&state.ctx.telemetry),
            super::ClientRequestMeta {
                client_ip: Some(state.src.ip()),
                // RFC 7873 §5.2.3: never challenge stream/HTTPS clients with BADCOOKIE.
                is_udp: false,
                // RFC 7828 applies to TCP/DoT streams, never HTTP/DoH.
                tcp_keepalive_100ms: None,
            },
        ),
    )
    .await
    {
        Ok(resp) => resp,
        Err(_) => {
            state.ctx.telemetry.record_query_response(
                Transport::Doh,
                RcodeClass::ServFail,
                started.elapsed(),
            );
            return plain_status(StatusCode::GATEWAY_TIMEOUT, "DNS resolution timed out");
        }
    };

    if response.is_empty() {
        // RPZ Drop action produces an empty wire buffer.
        state.ctx.telemetry.record_query_response(
            Transport::Doh,
            RcodeClass::Refused,
            started.elapsed(),
        );
        super::log_query(state.src, &wire, &response, "doh");
        return plain_status(StatusCode::FORBIDDEN, "query blocked by policy");
    }

    // Enforce RFC 8484 §6 65,535-byte DNS wire response limit (matching TCP/DoT).
    if super::limit_dns_stream_response(&mut response).is_err() {
        state.ctx.telemetry.record_query_response(
            Transport::Doh,
            RcodeClass::ServFail,
            started.elapsed(),
        );
        return plain_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DNS response exceeds 65535-byte wire limit",
        );
    }

    let cache_control = cache_control(&response);
    state.ctx.telemetry.record_query_response(
        Transport::Doh,
        RcodeClass::from_wire_response(&response),
        started.elapsed(),
    );
    super::log_query(state.src, &wire, &response, "doh");

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(header::CACHE_CONTROL, cache_control)
        .header("x-content-type-options", "nosniff")
        .body(Body::from(Bytes::from(response)))
        .expect("valid DoH DNS response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::ZoneCatalog;
    use crate::cache::CacheStore;
    use crate::listener::PerSourceStreamLimiter;
    use crate::protocol::edns::{EdnsOpt, EdnsOption};
    use crate::protocol::header::Header;
    use crate::protocol::name::DnsName;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use crate::telemetry::MetricsRegistry;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CERT_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct EphemeralHttpsCert {
        dir: PathBuf,
        ca_cert: PathBuf,
        server_cert: PathBuf,
        server_key: PathBuf,
    }

    impl Drop for EphemeralHttpsCert {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn generate_ephemeral_https_cert() -> EphemeralHttpsCert {
        let id = CERT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rdns-doh-listener-test-{}-{id}",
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
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )
        .unwrap();

        let run = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("openssl required for DoH TLS test");
            assert!(
                out.status.success(),
                "openssl test fixture generation failed with status {:?}",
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
            "/CN=DoH-Test-CA",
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
            "/CN=localhost",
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

        EphemeralHttpsCert {
            dir,
            ca_cert,
            server_cert,
            server_key,
        }
    }

    fn build_query_wire(name: &str, rtype: RecordType, with_cookie_and_keepalive: bool) -> Vec<u8> {
        let mut msg = Message {
            header: Header {
                id: 0x4242,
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
                qtype: rtype,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        if with_cookie_and_keepalive {
            msg.edns = Some(EdnsOpt {
                udp_payload_size: 512,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                z: 0,
                options: vec![
                    EdnsOption {
                        code: opt_code::COOKIE,
                        data: vec![1, 2, 3, 4, 5, 6, 7, 8],
                    },
                    // RFC 8484 §10: not applicable to DoH, so its data,
                    // which RFC 7828 forbids, does not matter.
                    EdnsOption {
                        code: opt_code::TCP_KEEPALIVE,
                        data: vec![0, 100],
                    },
                ],
            });
        }
        msg.encode()
    }

    #[test]
    fn rfc8484_freshness_lifetime_follows_answer_ttls_and_soa_minimum() {
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN doh.test.\n@ 3600 IN SOA ns1.doh.test. hostmaster.doh.test. 1 3600 600 86400 300\n@ 20 IN NS ns1.doh.test.\n",
            &DnsName::from_str("doh.test.").unwrap(),
        )
        .unwrap();
        let record = |rtype, ttl, rdata| ResourceRecord {
            name: zone.origin.clone(),
            rtype,
            rclass: RecordClass::IN,
            ttl,
            rdata,
        };
        let a = |ttl| record(RecordType::A, ttl, RData::A(Ipv4Addr::LOCALHOST));
        let ns = |ttl| record(RecordType::NS, ttl, RData::NS(zone.origin.clone()));
        let soa = |ttl| record(RecordType::SOA, ttl, RData::SOA(zone.soa.clone()));
        let control = |rcode, tc, answers, authority| {
            let mut message = Message::formerr(0);
            message.header.rcode = rcode;
            message.header.tc = tc;
            message.answers = answers;
            message.authority = authority;
            cache_control(&message.encode())
        };
        let ok = Rcode::NoError;
        for (rcode, tc, answers, authority, expected) in [
            // The smallest Answer TTL, whatever the other sections hold.
            (ok, false, vec![a(600), a(30)], vec![ns(20)], 30),
            // No answer: never more than MINIMUM (300), nor than the SOA TTL.
            (ok, false, vec![], vec![soa(3600)], 300),
            (Rcode::NxDomain, false, vec![], vec![soa(120)], 120),
            // A negative answer at the end of a CNAME chain.
            (Rcode::NxDomain, false, vec![a(900)], vec![soa(3600)], 300),
            (ok, false, vec![], vec![ns(20)], 20),
            (ok, false, vec![], vec![], 0),
            (Rcode::ServFail, false, vec![a(600)], vec![], 0),
            (ok, true, vec![a(600)], vec![], 0),
        ] {
            assert_eq!(
                control(rcode, tc, answers, authority),
                format!("max-age={expected}")
            );
        }
        assert_eq!(cache_control(b"not DNS"), "max-age=0");
    }

    #[tokio::test]
    async fn doh_listener_serves_rfc8484_post_get_cache_control_and_error_matrix() {
        let cert = generate_ephemeral_https_cert();
        let acceptor = ReloadableTlsAcceptor::from_files_with_alpn(
            cert.server_cert.clone(),
            cert.server_key.clone(),
            vec![b"http/1.1".to_vec()],
        )
        .unwrap();

        let catalog = ZoneCatalog::new();
        let zone = crate::auth::zone_parser::parse_zone_str(
            &format!("$ORIGIN doh.test.\n@ 300 IN SOA ns1.doh.test. hostmaster.doh.test. 2026041701 3600 600 86400 300\n@ 300 IN NS ns1.doh.test.\nwww 180 IN A 203.0.113.44\nwide 60 IN TXT {}\n", format!("\"{}\" ", "w".repeat(200)).repeat(8)),
            &DnsName::from_str("doh.test.").unwrap(),
        )
        .unwrap();
        catalog.insert(zone);

        let telemetry = Arc::new(MetricsRegistry::new());
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let doh_addr = bound.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = StreamContext {
            cache: CacheStore::new(100, 60, 3600, 300),
            resolver: None,
            // Updates are enabled for 127.0.0.1 and would reach the store
            // through the UDP, TCP and DoT path; DoH must not apply them.
            auth: Some(
                crate::auth::ddns::test_support::engine_accepting_updates_from_loopback(&catalog),
            ),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
            connection_budget: Arc::new(Semaphore::new(64)),
            per_source_budget: PerSourceStreamLimiter::new(64),
            telemetry: telemetry.clone(),
        };
        let server_task = tokio::spawn(serve_listener(
            bound,
            acceptor,
            DEFAULT_DOH_PATH.to_string(),
            ctx,
            shutdown_rx,
        ));

        let ca_pem = std::fs::read(&cert.ca_cert).unwrap();
        let reqwest_ca = reqwest::Certificate::from_pem(&ca_pem).unwrap();
        let client = reqwest::Client::builder()
            .add_root_certificate(reqwest_ca)
            .use_rustls_tls()
            .build()
            .unwrap();
        let base_url = format!("https://127.0.0.1:{}", doh_addr.port());

        // 1. POST /dns-query with application/dns-message (+ DNS Cookie & TCP keepalive probe)
        let wire_post = build_query_wire("www.doh.test.", RecordType::A, true);
        let resp = client
            .post(format!("{base_url}/dns-query"))
            .header("content-type", "application/dns-message")
            .body(wire_post)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/dns-message"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "private, max-age=180"
        );
        let body = resp.bytes().await.unwrap();
        let parsed = Message::decode(&body).unwrap();
        assert_eq!(parsed.header.rcode, Rcode::NoError);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0].rdata,
            RData::A(Ipv4Addr::new(203, 0, 113, 44))
        );
        // RFC 7828 edns-tcp-keepalive must NOT be emitted over DoH; DNS Cookie must be echoed (24 bytes: 8 client + 16 server).
        let opt = parsed.edns.as_ref().expect("EDNS OPT echoed");
        assert!(
            opt.options
                .iter()
                .any(|o| o.code == opt_code::COOKIE && o.data.len() == 24),
            "expected 24-byte client+server COOKIE over DoH"
        );
        assert!(
            !opt.options
                .iter()
                .any(|o| o.code == opt_code::TCP_KEEPALIVE),
            "edns-tcp-keepalive must never be emitted over DoH"
        );

        // RFC 8484 §6: the EDNS payload size of 512 in the query is ignored.
        let resp_wide = client
            .post(format!("{base_url}/dns-query"))
            .header("content-type", "application/dns-message")
            .body(build_query_wire("wide.doh.test.", RecordType::TXT, true))
            .send()
            .await
            .unwrap();
        let body = resp_wide.bytes().await.unwrap();
        let parsed = Message::decode(&body).unwrap();
        assert!(body.len() > 1600 && !parsed.header.tc, "{}", body.len());
        assert_eq!(parsed.answers.len(), 1);

        // 1b. An RFC 2136 UPDATE over DoH is not implemented and changes
        // nothing, also when the zone accepts updates from this client.
        let update = crate::auth::ddns::test_support::add_a_update(
            0x0d05,
            "doh.test.",
            "dyn.doh.test.",
            [192, 0, 2, 5],
        );
        let resp_update = client
            .post(format!("{base_url}/dns-query"))
            .header("content-type", "application/dns-message")
            .body(update)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_update.status(), StatusCode::OK);
        let parsed_update = Message::decode(&resp_update.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed_update.header.opcode, Opcode::Update);
        assert_eq!(parsed_update.header.rcode, Rcode::NotImp);
        let doh_zone = catalog
            .find_zone(&DnsName::from_str("doh.test.").unwrap())
            .unwrap();
        assert!(
            doh_zone
                .lookup(&DnsName::from_str("dyn.doh.test.").unwrap(), RecordType::A)
                .is_none(),
            "an UPDATE over DoH must not change the zone"
        );

        // 2. GET /dns-query?dns=<base64url-no-pad>
        let wire_get = build_query_wire("www.doh.test.", RecordType::A, false);
        let encoded = URL_SAFE_NO_PAD.encode(&wire_get);
        let resp_get = client
            .get(format!("{base_url}/dns-query?dns={encoded}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_get.status(), StatusCode::OK);
        assert_eq!(
            resp_get.headers().get(header::CACHE_CONTROL).unwrap(),
            "max-age=180"
        );
        let parsed_get = Message::decode(&resp_get.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed_get.header.rcode, Rcode::NoError);
        assert_eq!(
            parsed_get.answers[0].rdata,
            RData::A(Ipv4Addr::new(203, 0, 113, 44))
        );

        // 3. Error matrix (break-tests)
        // 404 wrong path
        let r404 = client
            .get(format!("{base_url}/wrong-path?dns={encoded}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r404.status(), StatusCode::NOT_FOUND);

        // 405 unsupported method + Allow header
        let r405 = client
            .put(format!("{base_url}/dns-query"))
            .send()
            .await
            .unwrap();
        assert_eq!(r405.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r405.headers().get(header::ALLOW).unwrap(), "GET, POST");

        // 415 wrong content-type
        let r415 = client
            .post(format!("{base_url}/dns-query"))
            .header("content-type", "application/json")
            .body(wire_get.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r415.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 413 oversized payload (> 65535 bytes)
        let r413 = client
            .post(format!("{base_url}/dns-query"))
            .header("content-type", "application/dns-message")
            .body(vec![0u8; MAX_DNS_WIRE_SIZE + 1])
            .send()
            .await
            .unwrap();
        assert_eq!(r413.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 400 padded base64url (RFC 8484 §6 forbids padding)
        let r400_pad = client
            .get(format!("{base_url}/dns-query?dns={encoded}="))
            .send()
            .await
            .unwrap();
        assert_eq!(r400_pad.status(), StatusCode::BAD_REQUEST);

        // 400 missing dns parameter
        let r400_missing = client
            .get(format!("{base_url}/dns-query"))
            .send()
            .await
            .unwrap();
        assert_eq!(r400_missing.status(), StatusCode::BAD_REQUEST);

        // Telemetry recorded under Transport::Doh
        assert_eq!(
            telemetry.queries_count(Transport::Doh, RcodeClass::NoError),
            3
        );

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }
}
