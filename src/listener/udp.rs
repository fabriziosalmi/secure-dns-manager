use crate::auth::engine::{AuthEngine, AuthResult};
use crate::cache::CacheStore;
use crate::cache::entry::CacheKey;
use crate::protocol::message::Message;
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::RateLimiter;
use crate::security::rrl::{ResponseRateLimiter, RrlDecision};
use crate::telemetry::{MetricsRegistry, QueryPath, RcodeClass, Transport};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const MAX_UDP_RECV: usize = 4096;
/// Datagrams to drain per `recvmmsg`/`sendmmsg` syscall on Linux. Matches the
/// batch module's internal cap; one reactor wakeup amortizes up to this many
/// packets.
#[cfg(target_os = "linux")]
const UDP_BATCH_SIZE: usize = 64;

/// Hard ceiling on how long a single UDP query's resolution may take before
/// its task is cancelled and its inflight permit released. Without this,
/// recursive resolution (which can legitimately touch multiple upstream
/// servers with 5 s timeouts each, per level, up to `max_recursion_depth`)
/// can hold a permit for minutes on a single slow or adversarial query. A
/// sustained cache-miss flood (classic DNS water torture) then pins every
/// permit and the server appears to hang even though it is alive — the
/// symptom the "hangs after ~15 min" reports describe. 3 s is below the
/// typical DNS stub-resolver first retry (5 s on glibc / BSD libc / dig),
/// so a client that doesn't get an answer in this window will retry before
/// its own deadline rather than timing out on the user.
const UDP_QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Shared context for all UDP query handlers.
struct QueryContext {
    cache: CacheStore,
    resolver: Option<Resolver>,
    auth: Option<AuthEngine>,
    rpz: RpzEngine,
    rate_limiter: RateLimiter,
    acl: RecursionAcl,
    inflight: Arc<Semaphore>,
    telemetry: Arc<MetricsRegistry>,
    rrl: ResponseRateLimiter,
}

/// Apply RRL to a prepared UDP response. Returns `true` if `response` should
/// be sent (unmodified on `Allow`, or truncated to header+question+OPT with
/// `TC=1` on `Slip`), and `false` if silently dropped.
fn apply_rrl(
    ctx: &QueryContext,
    src: &SocketAddr,
    query: &[u8],
    response: &mut Vec<u8>,
    server_opt: Option<&crate::protocol::edns::EdnsOpt>,
) -> bool {
    let qname_hash = qname_hash_from_buf(query);
    let rcode = if response.len() >= 4 {
        response[3] & 0x0F
    } else {
        0
    };
    match ctx.rrl.check(src, qname_hash, rcode) {
        RrlDecision::Allow => true,
        // Only a client that has the key gets a signed reply, so the source is
        // not forged; and cutting the reply would break its signature.
        _ if crate::auth::transfer::is_signed(response) => true,
        RrlDecision::Slip => {
            super::truncate_for_rrl_slip(response, server_opt);
            ctx.telemetry.record_query_path(QueryPath::RrlSlipped);
            true
        }
        RrlDecision::Drop => {
            ctx.telemetry.record_query_path(QueryPath::RrlDropped);
            false
        }
    }
}

async fn reap_one_query_task(queries: &mut JoinSet<()>) {
    if let Some(Err(error)) = queries.join_next().await {
        tracing::warn!(%error, "UDP query task failed");
    }
}

pub struct UdpListenerContext {
    pub cache: CacheStore,
    pub resolver: Option<Resolver>,
    pub auth: Option<AuthEngine>,
    pub rpz: RpzEngine,
    pub rate_limiter: RateLimiter,
    pub rrl: ResponseRateLimiter,
    pub acl: RecursionAcl,
    /// Process-wide budget shared by every configured UDP listener.
    pub inflight: Arc<Semaphore>,
    /// Shared lock-free runtime metrics registry.
    pub telemetry: Arc<MetricsRegistry>,
}

/// Bound UDP listener sockets: one SO_REUSEPORT socket per worker, or one
/// socket shared by every worker where SO_REUSEPORT is unavailable.
pub struct UdpSockets {
    sockets: Vec<UdpSocket>,
    shared: bool,
}

impl UdpSockets {
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.sockets[0].local_addr()
    }
}

/// Bind the UDP listener sockets. With port 0 the first socket takes an
/// ephemeral port and the remaining workers bind that same port.
pub fn bind(addr: SocketAddr) -> anyhow::Result<UdpSockets> {
    let workers = udp_worker_count();
    let mut sockets = Vec::with_capacity(workers);
    let mut bound = addr;
    for _ in 0..workers {
        match bind_reuseport(bound) {
            Ok(socket) => {
                bound = socket.local_addr()?;
                sockets.push(socket);
            }
            Err(_) => break,
        }
    }
    if sockets.len() == workers {
        return Ok(UdpSockets {
            sockets,
            shared: false,
        });
    }
    drop(sockets);
    let socket = std::net::UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    super::udp_batch::receive_destination_address(&socket, addr.ip())?;
    Ok(UdpSockets {
        sockets: vec![UdpSocket::from_std(socket)?],
        shared: true,
    })
}

/// Serve DNS over UDP on sockets from [`bind`].
pub async fn serve_sockets(
    bound: UdpSockets,
    listener_ctx: UdpListenerContext,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let addr = bound.local_addr()?;
    let ctx = Arc::new(QueryContext {
        cache: listener_ctx.cache,
        resolver: listener_ctx.resolver,
        auth: listener_ctx.auth,
        rpz: listener_ctx.rpz,
        rate_limiter: listener_ctx.rate_limiter,
        acl: listener_ctx.acl,
        inflight: listener_ctx.inflight,
        telemetry: listener_ctx.telemetry,
        rrl: listener_ctx.rrl,
    });

    let num_workers = udp_worker_count();

    // With SO_REUSEPORT each worker owns a socket and the kernel distributes
    // packets, zero contention. On Linux each worker drains its socket with
    // recvmmsg/sendmmsg (see recv_loop_batched); elsewhere it falls back to
    // per-datagram recv_from/send_to.
    let mut workers = JoinSet::new();

    if !bound.shared {
        tracing::info!(%addr, workers = bound.sockets.len(), "UDP listeners bound (SO_REUSEPORT)");
        for socket in bound.sockets {
            let ctx = ctx.clone();
            workers.spawn(recv_worker(Arc::new(socket), ctx, shutdown.clone()));
        }
    } else {
        // Fallback: shared socket with multiple recv tasks
        let socket = Arc::new(
            bound
                .sockets
                .into_iter()
                .next()
                .expect("a shared binding holds one socket"),
        );
        tracing::info!(%addr, workers = num_workers, "UDP listener bound (shared)");
        for _ in 0..num_workers {
            let socket = socket.clone();
            let ctx = ctx.clone();
            workers.spawn(recv_worker(socket, ctx, shutdown.clone()));
        }
    }

    // Spawn RRL cleanup task
    let rrl_ref = ctx.clone();
    let mut cleanup_shutdown = shutdown.clone();
    workers.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            tokio::select! {
                changed = cleanup_shutdown.changed() => {
                    if changed.is_err() || *cleanup_shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => rrl_ref.rrl.evict_stale(),
            }
        }
    });

    while workers.join_next().await.is_some() {}
    Ok(())
}

/// Drive one receive worker. Its JoinSet owns all in-flight cache-miss query
/// tasks, so aborting this future cannot leave detached query work behind.
async fn recv_worker(
    socket: Arc<UdpSocket>,
    ctx: Arc<QueryContext>,
    shutdown: watch::Receiver<bool>,
) {
    #[cfg(target_os = "linux")]
    {
        // Batched recvmmsg/sendmmsg is the default on Linux. RDNS_UDP_BATCH
        // tunes it: "0" handles one datagram at a time; "N" sets the batch size
        // (clamped to 1..=UDP_BATCH_SIZE); unset uses the default.
        match udp_batch_setting() {
            Some(0) => recv_loop_batched(socket, ctx, 1, shutdown).await,
            Some(n) => recv_loop_batched(socket, ctx, n, shutdown).await,
            None => recv_loop_batched(socket, ctx, UDP_BATCH_SIZE, shutdown).await,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        recv_loop(socket, ctx, shutdown).await
    }
}

/// Main receive loop — cache hits handled inline, misses spawn a task.
/// On Linux this is superseded by [`recv_loop_batched`]; kept for other
/// platforms. It cannot choose the source address of a reply (RFC 2181 §4.1),
/// so there a host with several addresses must list each one in `udp`.
#[cfg_attr(target_os = "linux", allow(dead_code))]
async fn recv_loop(
    socket: Arc<UdpSocket>,
    ctx: Arc<QueryContext>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = [0u8; MAX_UDP_RECV];
    let mut queries = JoinSet::new();

    loop {
        let received = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            _ = reap_one_query_task(&mut queries), if !queries.is_empty() => continue,
            received = socket.recv_from(&mut buf) => received,
        };
        let (len, src) = match received {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "UDP recv_from error");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            }
        };

        // A response (QR=1) is never answered.
        if super::is_dns_response(&buf[..len]) {
            continue;
        }

        // Rate limit check — drop packet silently if over limit
        let started = Instant::now();
        if !ctx.rate_limiter.check(src.ip()) {
            ctx.telemetry.record_query_path(QueryPath::RateLimited);
            continue;
        }

        let recursion_allowed = ctx.acl.is_allowed(src.ip());

        // EDNS / buffer-size negotiation — parsed once and reused for the
        // fast-path fall-through and truncation.
        let client_edns = super::parse_edns_from_query(&buf[..len]);
        let client_edns_ref = client_edns.as_ref().ok().and_then(Option::as_ref);
        let effective_size = super::effective_udp_response_size(client_edns_ref);
        let server_opt =
            super::server_edns_opt_for_query(client_edns_ref, client_edns.as_ref().err());

        let req_meta = super::ClientRequestMeta {
            client_ip: Some(src.ip()),
            is_udp: true,
            tcp_keepalive_100ms: None,
        };

        // Sync fast path: cache hit, auth, RPZ — no task spawn
        if let Some(mut response) = try_handle_sync_with_meta(
            &buf[..len],
            &ctx,
            recursion_allowed,
            client_edns.as_ref().map(|opt| opt.as_ref()),
            req_meta,
        ) {
            if !response.is_empty() {
                super::truncate_udp_response(&mut response, effective_size, server_opt.as_ref());
                if apply_rrl(&ctx, &src, &buf[..len], &mut response, server_opt.as_ref()) {
                    let _ = socket.send_to(&response, src).await;
                    ctx.telemetry.record_query_response(
                        Transport::Udp,
                        RcodeClass::from_wire_response(&response),
                        started.elapsed(),
                    );
                    super::log_query(src, &buf[..len], &response, "udp");
                }
            }
            // Empty response = RPZ Drop — silently discard
            continue;
        }

        // Cache miss — spawn async task for resolution
        let permit = match ctx.inflight.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                ctx.telemetry.record_udp_inflight_rejection();
                continue; // At capacity, drop query
            }
        };

        let query_data = buf[..len].to_vec();
        let socket = socket.clone();
        let ctx = ctx.clone();
        queries.spawn(async move {
            let _permit = permit;
            let mut resp = match tokio::time::timeout(
                super::effective_query_timeout(UDP_QUERY_TIMEOUT),
                super::handle_update_or_query(
                    &query_data,
                    &ctx.cache,
                    &ctx.resolver,
                    &ctx.auth,
                    &ctx.rpz,
                    recursion_allowed,
                    Some(&ctx.telemetry),
                    req_meta,
                ),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => {
                    // Resolution exceeded the UDP ceiling. Drop silently —
                    // the permit releases as this task returns, the client
                    // will retry, and we avoid pinning permits on slow or
                    // adversarial queries.
                    tracing::debug!("UDP query resolution timed out");
                    ctx.telemetry.record_udp_resolution_timeout();
                    return;
                }
            };
            if !resp.is_empty() {
                super::truncate_udp_response(&mut resp, effective_size, server_opt.as_ref());
                if apply_rrl(&ctx, &src, &query_data, &mut resp, server_opt.as_ref()) {
                    let _ = socket.send_to(&resp, src).await;
                    ctx.telemetry.record_query_response(
                        Transport::Udp,
                        RcodeClass::from_wire_response(&resp),
                        started.elapsed(),
                    );
                    super::log_query(src, &query_data, &resp, "udp");
                }
            }
        });
    }

    while queries.join_next().await.is_some() {}
}

/// Batched receive loop (Linux). One `recvmmsg` drains up to
/// [`UDP_BATCH_SIZE`] datagrams per reactor wakeup; each is run through the
/// same fast path as [`recv_loop`], and every cache-hit response is sent back
/// in a single `sendmmsg`. This amortizes the per-datagram syscall and
/// reactor-wakeup overhead that dominated the profile after the hot-path
/// allocation/hashing fixes. Behaviour per datagram is identical to
/// `recv_loop`; only the I/O is batched.
#[cfg(target_os = "linux")]
async fn recv_loop_batched(
    socket: Arc<UdpSocket>,
    ctx: Arc<QueryContext>,
    batch_size: usize,
    mut shutdown: watch::Receiver<bool>,
) {
    use super::udp_batch::{self, SendPacket};
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    let batch_size = batch_size.clamp(1, UDP_BATCH_SIZE);
    let fd = socket.as_raw_fd();
    let mut recv_batch = udp_batch::alloc_recv_batch(batch_size);
    let mut send_batch: Vec<SendPacket> = Vec::with_capacity(batch_size);
    let mut queries = JoinSet::new();

    loop {
        // Block (via the reactor) until at least one datagram is ready, then
        // drain up to UDP_BATCH_SIZE of them in one syscall.
        let received = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            _ = reap_one_query_task(&mut queries), if !queries.is_empty() => continue,
            received = socket.async_io(Interest::READABLE, || {
                udp_batch::recvmmsg_batch(fd, &mut recv_batch)
            }) => received,
        };
        let n = match received {
            Ok(n) => n,
            Err(e) => {
                tracing::debug!(error = %e, "UDP recvmmsg error");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            }
        };

        send_batch.clear();
        for pkt in recv_batch.iter().take(n) {
            let len = pkt.len;
            let src = pkt.src;
            let local = pkt.local;
            let buf = &pkt.buf[..len];

            // A response (QR=1) is never answered.
            if super::is_dns_response(buf) {
                continue;
            }

            let started = Instant::now();
            // Rate limit — drop silently if over limit.
            if !ctx.rate_limiter.check(src.ip()) {
                ctx.telemetry.record_query_path(QueryPath::RateLimited);
                continue;
            }

            let recursion_allowed = ctx.acl.is_allowed(src.ip());
            let client_edns = super::parse_edns_from_query(buf);
            let client_edns_ref = client_edns.as_ref().ok().and_then(Option::as_ref);
            let effective_size = super::effective_udp_response_size(client_edns_ref);
            let server_opt =
                super::server_edns_opt_for_query(client_edns_ref, client_edns.as_ref().err());

            let req_meta = super::ClientRequestMeta {
                client_ip: Some(src.ip()),
                is_udp: true,
                tcp_keepalive_100ms: None,
            };

            // Sync fast path: cache hit, auth, RPZ — queue the reply for the
            // batched send instead of sending it inline.
            if let Some(mut response) = try_handle_sync_with_meta(
                buf,
                &ctx,
                recursion_allowed,
                client_edns.as_ref().map(|opt| opt.as_ref()),
                req_meta,
            ) {
                if !response.is_empty() {
                    super::truncate_udp_response(
                        &mut response,
                        effective_size,
                        server_opt.as_ref(),
                    );
                    if apply_rrl(&ctx, &src, buf, &mut response, server_opt.as_ref()) {
                        ctx.telemetry.record_query_response(
                            Transport::Udp,
                            RcodeClass::from_wire_response(&response),
                            started.elapsed(),
                        );
                        super::log_query(src, buf, &response, "udp");
                        send_batch.push(SendPacket {
                            data: response,
                            dest: src,
                            local,
                        });
                    }
                }
                // Empty response = RPZ Drop — silently discard.
                continue;
            }

            // Cache miss — spawn an async task for resolution (sends inline).
            let permit = match ctx.inflight.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    ctx.telemetry.record_udp_inflight_rejection();
                    continue; // At capacity, drop query
                }
            };
            let query_data = buf.to_vec();
            let socket = socket.clone();
            let ctx = ctx.clone();
            queries.spawn(async move {
                let _permit = permit;
                let mut resp = match tokio::time::timeout(
                    super::effective_query_timeout(UDP_QUERY_TIMEOUT),
                    super::handle_update_or_query(
                        &query_data,
                        &ctx.cache,
                        &ctx.resolver,
                        &ctx.auth,
                        &ctx.rpz,
                        recursion_allowed,
                        Some(&ctx.telemetry),
                        req_meta,
                    ),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        tracing::debug!("UDP query resolution timed out");
                        ctx.telemetry.record_udp_resolution_timeout();
                        return;
                    }
                };
                if !resp.is_empty() {
                    super::truncate_udp_response(&mut resp, effective_size, server_opt.as_ref());
                    if apply_rrl(&ctx, &src, &query_data, &mut resp, server_opt.as_ref()) {
                        let _ = udp_batch::send_reply(&socket, &resp, src, local).await;
                        ctx.telemetry.record_query_response(
                            Transport::Udp,
                            RcodeClass::from_wire_response(&resp),
                            started.elapsed(),
                        );
                        super::log_query(src, &query_data, &resp, "udp");
                    }
                }
            });
        }

        // Batch-send all queued cache-hit responses. sendmmsg may send fewer
        // than requested under pressure; loop over the remainder.
        let mut sent = 0;
        while sent < send_batch.len() {
            match socket
                .async_io(Interest::WRITABLE, || {
                    udp_batch::sendmmsg_batch(fd, &send_batch[sent..])
                })
                .await
            {
                Ok(0) => break, // avoid spinning if nothing progressed
                Ok(c) => sent += c,
                // The error is about the first packet left, for example because
                // the address it must leave from was removed: skip only that.
                Err(e) => {
                    tracing::debug!(error = %e, "UDP sendmmsg error");
                    sent += 1;
                }
            }
        }
    }

    while queries.join_next().await.is_some() {}
}

/// Synchronous fast path for cache hits, auth answers, RPZ blocks.
/// BADVERS (unsupported EDNS version) is also handled here so we avoid the
/// task-spawn cost on obviously-short responses.
#[cfg(test)]
fn try_handle_sync(
    buf: &[u8],
    ctx: &QueryContext,
    recursion_allowed: bool,
    client_edns: Result<Option<&crate::protocol::edns::EdnsOpt>, &super::EdnsQueryError>,
) -> Option<Vec<u8>> {
    try_handle_sync_with_meta(
        buf,
        ctx,
        recursion_allowed,
        client_edns,
        super::ClientRequestMeta::default(),
    )
}

#[inline(always)]
fn try_handle_sync_with_meta(
    buf: &[u8],
    ctx: &QueryContext,
    recursion_allowed: bool,
    client_edns: Result<Option<&crate::protocol::edns::EdnsOpt>, &super::EdnsQueryError>,
    meta: super::ClientRequestMeta,
) -> Option<Vec<u8>> {
    let mut cookie = None;
    let response =
        try_handle_sync_inner(buf, ctx, recursion_allowed, client_edns, meta, &mut cookie)?;
    // Without a response the async path takes the query and counts it.
    if let Some((cookie, refused)) = cookie {
        ctx.telemetry.record_cookie_request(cookie, refused);
    }
    Some(response)
}

#[inline(always)]
fn try_handle_sync_inner(
    buf: &[u8],
    ctx: &QueryContext,
    recursion_allowed: bool,
    client_edns: Result<Option<&crate::protocol::edns::EdnsOpt>, &super::EdnsQueryError>,
    meta: super::ClientRequestMeta,
    cookie_seen: &mut Option<(crate::telemetry::CookieRequest, bool)>,
) -> Option<Vec<u8>> {
    let (name, qtype, qclass, id, rd) = super::parse_query_fast(buf)?;
    let client_edns = match client_edns {
        Ok(opt) => opt,
        Err(error) => {
            let query_header = crate::protocol::header::Header::decode(buf).ok()?;
            return Some(super::build_formerr_fast(
                &query_header,
                &name,
                qtype,
                qclass,
                error.has_opt(),
                error.dnssec_ok(),
                recursion_allowed && ctx.resolver.is_some(),
                &[],
            ));
        }
    };

    // BADVERS short-circuit — no point consulting auth / cache / resolver.
    if let Some(opt) = client_edns
        && opt.is_unsupported_version()
    {
        let query_header = crate::protocol::header::Header::decode(buf).ok()?;
        debug_assert_eq!(id, query_header.id);
        return Some(super::build_badvers_fast(
            &query_header,
            &name,
            qtype,
            qclass,
            opt.dnssec_ok,
            recursion_allowed && ctx.resolver.is_some(),
        ));
    }

    let (action, cookie) = super::evaluate_client_edns(client_edns, meta);
    *cookie_seen = cookie.map(|cookie| {
        let refused = matches!(action, super::ClientEdnsAction::BadCookie { .. });
        (cookie, refused)
    });
    let response_options = match action {
        super::ClientEdnsAction::FormErr => {
            ctx.telemetry.record_query_path(QueryPath::Malformed);
            let query_header = crate::protocol::header::Header::decode(buf).ok()?;
            return Some(super::build_formerr_fast(
                &query_header,
                &name,
                qtype,
                qclass,
                true,
                client_edns.is_some_and(|opt| opt.dnssec_ok),
                recursion_allowed && ctx.resolver.is_some(),
                &[],
            ));
        }
        super::ClientEdnsAction::BadCookie { response_options } => {
            let query_header = crate::protocol::header::Header::decode(buf).ok()?;
            return Some(super::build_badcookie_fast(
                &query_header,
                &name,
                qtype,
                qclass,
                client_edns.is_some_and(|opt| opt.dnssec_ok),
                recursion_allowed && ctx.resolver.is_some(),
                &response_options,
            ));
        }
        super::ClientEdnsAction::Continue { response_options } => response_options,
    };

    if let Some(auth) = ctx.auth.as_ref()
        && auth.transfer_policy().is_enabled()
    {
        // An RFC 2136 UPDATE is stored before it is answered: async path.
        if crate::auth::ddns::is_update(buf) {
            return None;
        }
        if let Some(client_ip) = meta.client_ip
            && let Some(resp) = crate::auth::transfer::handle_udp_transfer_or_notify(
                buf,
                client_ip,
                Some(auth),
                auth.transfer_policy(),
            )
        {
            return Some(resp);
        }
        // RFC 8945 §5.2: TSIG-signed ordinary queries (e.g. BIND secondary SOA refresh)
        // must be verified and TSIG-signed via the async handler path.
        if !auth.transfer_policy().keyring().is_empty() && crate::auth::transfer::wire_has_tsig(buf)
        {
            return None;
        }
    }

    if let Some(response) = super::unsupported_operation_fast_response(
        buf,
        client_edns,
        recursion_allowed && ctx.resolver.is_some(),
        &response_options,
    ) {
        return Some(response);
    }

    // RFC 9824: NXNAME is a meta-type and explicit queries must not be
    // answered from cache or sent to the recursive resolver.
    if qtype == crate::protocol::record::RecordType::Unknown(128) {
        ctx.telemetry.record_query_path(QueryPath::Malformed);
        let query_header = crate::protocol::header::Header::decode(buf).ok()?;
        return Some(super::build_formerr_fast(
            &query_header,
            &name,
            qtype,
            qclass,
            client_edns.is_some(),
            client_edns.is_some_and(|opt| opt.dnssec_ok),
            recursion_allowed && ctx.resolver.is_some(),
            &response_options,
        ));
    }

    // RPZ
    if let Some(action) = ctx.rpz.check(&name) {
        ctx.telemetry.record_query_path(QueryPath::Rpz);
        // Drop action: return empty vec (caller must not send anything)
        if action == crate::rpz::policy::PolicyAction::Drop {
            return Some(Vec::new());
        }
        if let Ok(query) = Message::decode(buf)
            && let Some(mut response) = ctx.rpz.apply_action(&action, &query)
        {
            response.header.ra = recursion_allowed && ctx.resolver.is_some();
            super::set_client_response_edns_with_options(
                &mut response,
                client_edns,
                &response_options,
                super::rpz_ede_for_action(&action),
            );
            return Some(response.encode());
        }
    }

    // Authoritative (always allowed)
    if let Some(ref auth_engine) = ctx.auth {
        let auth_result = if recursion_allowed && ctx.resolver.is_some() {
            auth_engine.query_with_recursion(
                &name,
                qtype,
                qclass,
                client_edns.is_some_and(|edns| edns.dnssec_ok),
                rd,
            )
        } else {
            auth_engine.query(
                &name,
                qtype,
                qclass,
                client_edns.is_some_and(|edns| edns.dnssec_ok),
            )
        };
        match auth_result {
            AuthResult::Answer(mut response) => {
                ctx.telemetry.record_query_path(QueryPath::Authoritative);
                super::record_authoritative_zone_query(
                    &ctx.telemetry,
                    auth_engine,
                    &name,
                    &response,
                );
                response.header.id = id;
                response.header.rd = rd;
                response.header.ra = recursion_allowed && ctx.resolver.is_some();
                super::set_client_response_edns_with_options(
                    &mut response,
                    client_edns,
                    &response_options,
                    None,
                );
                return Some(response.encode());
            }
            AuthResult::NotAuthoritative => {}
        }
    }

    // If recursion is not allowed, don't check cache from resolver or fall through to resolver
    if !recursion_allowed && ctx.resolver.is_some() {
        ctx.telemetry.record_query_path(QueryPath::RefusedAcl);
        let query_header = crate::protocol::header::Header::decode(buf).ok()?;
        debug_assert_eq!(id, query_header.id);
        return Some(super::build_refused_fast_with_options(
            &query_header,
            &name,
            qtype,
            qclass,
            client_edns,
            &response_options,
            Some(crate::protocol::edns::EdeCode::Prohibited),
        ));
    }

    // A validating resolver must revalidate cache hits before setting AD and
    // must not serve data whose RRSIG has expired. Keep its cache path async.
    // Non-validating resolver and authoritative-only cache hits remain fast.
    let dnssec_validation = ctx
        .resolver
        .as_ref()
        .is_some_and(Resolver::dnssec_validation_enabled);
    if !dnssec_validation {
        let key = CacheKey::new(name.clone(), qtype, qclass);
        // An entry fetched without DO has no RRSIGs for a DO=1 client: the
        // resolver path fetches the data again with DO.
        let client_dnssec_ok = client_edns.is_some_and(|opt| opt.dnssec_ok);
        if let Some(entry) = ctx
            .cache
            .lookup_where(&key, |entry| !client_dnssec_ok || entry.dnssec_ok)
        {
            ctx.telemetry.record_query_path(QueryPath::CacheHit);
            return Some(super::build_cached_response_fast_with_options(
                &entry,
                super::CachedResponseContext {
                    id,
                    rd,
                    recursion_available: recursion_allowed && ctx.resolver.is_some(),
                    checking_disabled: buf.get(3).is_some_and(|flags| flags & 0x10 != 0),
                },
                &name,
                qtype,
                qclass,
                client_edns,
                &response_options,
            ));
        }
    }

    // Authoritative-only: a name or class outside every served zone is
    // REFUSED (RFC 1035 §4.1.1 RCODE 5), the same as `handle_query`.
    if ctx.resolver.is_none() {
        let query_header = crate::protocol::header::Header::decode(buf).ok()?;
        return Some(super::build_refused_fast_with_options(
            &query_header,
            &name,
            qtype,
            qclass,
            client_edns,
            &response_options,
            Some(crate::protocol::edns::EdeCode::NotAuthoritative),
        ));
    }

    None
}

/// Bind a UDP socket with SO_REUSEPORT using the safe socket2 wrappers.
fn bind_reuseport(addr: SocketAddr) -> anyhow::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| anyhow::anyhow!("socket(): {}", e))?;

    socket
        .set_nonblocking(true)
        .map_err(|e| anyhow::anyhow!("set_nonblocking: {}", e))?;
    // O_CLOEXEC is set by default on Linux by socket2 >= 0.5.

    if let Err(e) = socket.set_reuse_address(true) {
        tracing::warn!("Failed to set SO_REUSEADDR: {}", e);
    }

    socket
        .set_reuse_port(true)
        .map_err(|e| anyhow::anyhow!("SO_REUSEPORT not supported: {}", e))?;

    // Increase receive buffer for burst absorption
    if let Err(e) = socket.set_recv_buffer_size(4 * 1024 * 1024) {
        tracing::debug!("Could not set SO_RCVBUF to 4MB: {}", e);
    }

    socket
        .bind(&addr.into())
        .map_err(|e| anyhow::anyhow!("bind(): {}", e))?;

    #[cfg(target_os = "linux")]
    super::udp_batch::receive_destination_address(&socket, addr.ip())
        .map_err(|e| anyhow::anyhow!("packet information: {}", e))?;

    let std_socket: std::net::UdpSocket = socket.into();
    Ok(UdpSocket::from_std(std_socket)?)
}

/// Quick hash of the QNAME from a raw DNS query buffer for RRL keying.
fn qname_hash_from_buf(buf: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    // Hash the question section bytes (starting at offset 12)
    if buf.len() > 12 {
        let qsection = &buf[12..buf.len().min(128)];
        qsection.hash(&mut hasher);
    }
    hasher.finish()
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

/// Parse `RDNS_UDP_BATCH`: `Some(0)` = one datagram at a time, `Some(n)` = batch
/// size n, `None` = use the default batch size. Only consulted on Linux.
#[cfg(target_os = "linux")]
fn udp_batch_setting() -> Option<usize> {
    let raw = std::env::var("RDNS_UDP_BATCH").ok()?;
    match raw.parse::<usize>() {
        Ok(n) => Some(n),
        Err(err) => {
            tracing::warn!(value = %raw, error = %err, "ignoring invalid RDNS_UDP_BATCH; using default");
            None
        }
    }
}

/// Number of SO_REUSEPORT recv workers to spawn per UDP listen address.
///
/// Defaults to ~3/4 of the cores. The cached hot path is CPU-bound, so the
/// prior `cores/2` (capped at 16 → 12 on a 24-core box) left throughput on
/// the table; but benchmarking showed one-worker-per-core *regresses* under
/// load — the recv workers then contend with tokio's runtime threads, the
/// cache-miss resolution tasks, and the OS for the last cores. Three quarters
/// is the measured sweet spot: it uses most of the machine while leaving
/// headroom for everything else. Operators can override with
/// `RDNS_UDP_WORKERS` to pin an exact count (e.g. to share a box with other
/// services, or to match a specific core layout).
fn udp_worker_count() -> usize {
    if let Ok(v) = std::env::var("RDNS_UDP_WORKERS") {
        match v.parse::<usize>() {
            Ok(n) if n >= 1 => {
                if n > 256 {
                    tracing::warn!(
                        requested = n,
                        effective = 256,
                        "clamping RDNS_UDP_WORKERS to maximum"
                    );
                    return 256;
                }
                return n;
            }
            Ok(n) => {
                tracing::warn!(value = n, "ignoring RDNS_UDP_WORKERS < 1; using default");
            }
            Err(err) => {
                tracing::warn!(value = %v, error = %err, "ignoring invalid RDNS_UDP_WORKERS; using default");
            }
        }
    }
    (num_cpus() * 3 / 4).clamp(2, 32)
}

#[cfg(test)]
mod shutdown_tests {
    use super::{
        QueryContext, ResponseRateLimiter, RrlDecision, UdpListenerContext, apply_rrl,
        reap_one_query_task, try_handle_sync,
    };
    use crate::auth::zone::Zone;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::cache::CacheStore;
    use crate::cache::entry::{CacheEntry, CacheKey};
    use crate::dnssec::DnssecValidator;
    use crate::protocol::edns::EdnsOpt;
    use crate::protocol::header::Header;
    use crate::protocol::message::Message;
    use crate::protocol::name::DnsName;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::rdata::{RData, SoaData};
    use crate::protocol::record::{Question, RecordClass, RecordType};
    use crate::resolver::Resolver;
    use crate::rpz::RpzEngine;
    use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};
    use crate::telemetry::MetricsRegistry;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn unsupported_zone_transfer_and_notify_requests_use_sync_notimp_path() {
        let origin = DnsName::from_str("example.test.").unwrap();
        let mut zone = Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns.example.test.").unwrap(),
                rname: DnsName::from_str("hostmaster.example.test.").unwrap(),
                serial: 7,
                refresh: 3600,
                retry: 600,
                expire: 604800,
                minimum: 300,
            },
            3600,
        );
        zone.add_record(crate::protocol::record::ResourceRecord {
            name: DnsName::from_str("existing.example.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);
        let cache = CacheStore::new(16, 60, 3600, 300);
        let resolver = Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let context = QueryContext {
            cache,
            resolver: Some(resolver),
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };

        for (opcode, qtype) in [
            (Opcode::Notify, RecordType::A),
            (Opcode::Query, RecordType::Unknown(251)),
            (Opcode::Query, RecordType::Unknown(252)),
        ] {
            let query = Message {
                header: Header {
                    id: 0xA006,
                    qr: false,
                    opcode,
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
                    ar_count: 1,
                },
                questions: vec![Question {
                    name: DnsName::from_str("www.example.test.").unwrap(),
                    qtype,
                    qclass: RecordClass::IN,
                }],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: Some(EdnsOpt {
                    dnssec_ok: true,
                    ..Default::default()
                }),
            }
            .encode();
            let response = try_handle_sync(
                &query,
                &context,
                true,
                Ok(Some(&EdnsOpt {
                    dnssec_ok: true,
                    ..Default::default()
                })),
            )
            .expect("unsupported operation should be handled synchronously");
            let response = Message::decode(&response).unwrap();
            assert_eq!(
                response.header.rcode,
                Rcode::NotImp,
                "opcode={opcode:?}, qtype={qtype:?}"
            );
            assert_eq!(response.header.opcode, opcode);
            assert!(response.header.ra);
            assert!(response.edns.expect("EDNS response").dnssec_ok);
        }

        let target = DnsName::from_str("injected.example.test.").unwrap();
        let update = Message {
            header: Header {
                id: 0xA007,
                qr: false,
                opcode: Opcode::Update,
                aa: false,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 1,
                ar_count: 0,
            },
            questions: vec![Question {
                name: origin,
                qtype: RecordType::SOA,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: vec![crate::protocol::record::ResourceRecord {
                name: target.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(203, 0, 113, 99)),
            }],
            additional: Vec::new(),
            edns: None,
        }
        .encode();
        let response = try_handle_sync(&update, &context, false, Ok(None))
            .expect("UPDATE must be rejected on the UDP synchronous path");
        let response = Message::decode(&response).unwrap();
        assert_eq!(response.header.rcode, Rcode::NotImp);
        assert_eq!(response.header.opcode, Opcode::Update);
        let crate::auth::engine::AuthResult::Answer(after) =
            auth.query(&target, RecordType::A, RecordClass::IN, false)
        else {
            panic!("the zone remains authoritative for the attempted owner");
        };
        assert_eq!(after.header.rcode, Rcode::NxDomain);
        assert!(after.answers.is_empty(), "UPDATE data must not be applied");
    }

    #[tokio::test]
    async fn completed_udp_query_tasks_are_reaped() {
        let mut queries = tokio::task::JoinSet::new();
        for _ in 0..128 {
            queries.spawn(async {});
        }

        while !queries.is_empty() {
            reap_one_query_task(&mut queries).await;
        }

        assert!(queries.is_empty());
    }

    #[test]
    fn rfc2544_benchmark_clients_bypass_rrl_rate_and_state_caps() {
        let limiter = ResponseRateLimiter::new(1);
        let first = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 53000));
        let last = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 19, 255, 254), 53000));

        for qname_hash in 0..=100_000 {
            assert_eq!(limiter.check(&first, qname_hash, 0), RrlDecision::Allow);
            assert_eq!(limiter.check(&last, qname_hash, 0), RrlDecision::Allow);
        }
        for _ in 0..=100 {
            assert_eq!(limiter.check(&first, u64::MAX, 0), RrlDecision::Allow);
            assert_eq!(limiter.check(&last, u64::MAX, 0), RrlDecision::Allow);
        }
        assert!(limiter.is_empty());
    }

    #[test]
    fn rfc2544_benchmark_exemption_does_not_extend_to_adjacent_networks() {
        let limiter = ResponseRateLimiter::new(1);
        let before = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 17, 255, 254), 53000));
        let after = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 20, 0, 1), 53000));

        assert_eq!(limiter.check(&before, 42, 0), RrlDecision::Allow);
        assert_ne!(limiter.check(&before, 42, 0), RrlDecision::Allow);
        assert_eq!(limiter.check(&after, 42, 0), RrlDecision::Allow);
        assert_ne!(limiter.check(&after, 42, 0), RrlDecision::Allow);
    }

    #[test]
    fn authoritative_fast_path_sets_ra_from_client_recursion_policy() {
        let origin = DnsName::from_str("example.test.").unwrap();
        let mut zone = Zone::new(
            origin,
            SoaData {
                mname: DnsName::from_str("ns.example.test.").unwrap(),
                rname: DnsName::from_str("hostmaster.example.test.").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 604800,
                minimum: 300,
            },
            3600,
        );
        zone.add_record(crate::protocol::record::ResourceRecord {
            name: DnsName::from_str("www.example.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 80)),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let cache = CacheStore::new(16, 60, 3600, 300);
        let context = QueryContext {
            cache,
            resolver: Some(Resolver::new(
                CacheStore::new(16, 60, 3600, 300),
                Vec::new(),
                5,
                DnssecValidator::new(false),
                false,
                30,
            )),
            auth: Some(AuthEngine::new(catalog)),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let query = Message {
            header: Header {
                id: 0xA105,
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
                name: DnsName::from_str("www.example.test.").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();
        let response = try_handle_sync(&query, &context, true, Ok(None)).unwrap();
        let response = Message::decode(&response).unwrap();
        assert!(response.header.aa);
        assert!(response.header.ra);

        let denied = try_handle_sync(&query, &context, false, Ok(None)).unwrap();
        let denied = Message::decode(&denied).unwrap();
        assert!(denied.header.aa);
        assert!(!denied.header.ra);
    }

    #[test]
    fn authoritative_only_refused_does_not_claim_recursion_on_the_udp_sync_path() {
        // WIRE-A-10: without a resolver, a name outside every zone gets
        // REFUSED from the synchronous builder (issue #39; SERVFAIL before).
        // RA must be 0 (RFC 1035 §4.1.1), whatever the client's ACL says.
        let context = QueryContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: Some(AuthEngine::new(ZoneCatalog::new())),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let mut query = Vec::new();
        Header {
            id: 0xA10A,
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
        }
        .encode(&mut query);
        DnsName::from_str("other.test").unwrap().encode(&mut query);
        query.extend_from_slice(&[0, 1, 0, 1]);
        for recursion_allowed in [true, false] {
            let response = try_handle_sync(&query, &context, recursion_allowed, Ok(None))
                .expect("no resolver: the sync path answers");
            let response = Message::decode(&response).unwrap();
            assert_eq!(response.header.rcode, Rcode::Refused);
            assert!(!response.header.aa);
            assert_eq!(response.header.id, 0xA10A);
            assert!(response.header.rd);
            assert!(!response.header.ra, "acl allows: {recursion_allowed}");
        }
    }

    /// RFC 2181 §4.1: on a host with several addresses, the reply comes from
    /// the address the query was sent to. A connected client, like most
    /// resolvers, drops any other.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rfc2181_reply_comes_from_the_address_the_query_was_sent_to() {
        use super::super::udp_batch::{self, SendPacket};
        use std::os::fd::AsRawFd;
        use tokio::io::Interest;

        for (bound, targets) in [
            ("0.0.0.0:0", vec!["127.0.0.2", "127.0.0.3", "127.0.0.2"]),
            ("[::]:0", vec!["::1", "127.0.0.2", "127.0.0.3"]),
        ] {
            let Ok(server) = super::bind_reuseport(bound.parse().unwrap()) else {
                continue; // no IPv6 on this host
            };
            let port = server.local_addr().unwrap().port();
            for one_by_one in [false, true] {
                let mut clients = Vec::new();
                for (index, target) in targets.iter().enumerate() {
                    let target: std::net::IpAddr = target.parse().unwrap();
                    let any = if target.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    };
                    let Ok(client) = UdpSocket::bind(any).await else {
                        continue;
                    };
                    if client.connect((target, port)).await.is_err() {
                        continue;
                    }
                    client.send(&[index as u8]).await.unwrap();
                    clients.push((index as u8, client));
                }
                let mut batch = udp_batch::alloc_recv_batch(8);
                let mut replies = Vec::new();
                while replies.len() < clients.len() {
                    let count = server
                        .async_io(Interest::READABLE, || {
                            udp_batch::recvmmsg_batch(server.as_raw_fd(), &mut batch)
                        })
                        .await
                        .unwrap();
                    replies.extend(batch[..count].iter().map(|packet| {
                        assert!(packet.local.is_some());
                        SendPacket {
                            data: packet.buf[..packet.len].to_vec(),
                            dest: packet.src,
                            local: packet.local,
                        }
                    }));
                }
                let mut sent = 0;
                while sent < replies.len() {
                    if one_by_one {
                        let reply = &replies[sent];
                        udp_batch::send_reply(&server, &reply.data, reply.dest, reply.local)
                            .await
                            .unwrap();
                        sent += 1;
                    } else {
                        sent += udp_batch::sendmmsg_batch(server.as_raw_fd(), &replies[sent..])
                            .unwrap();
                    }
                }
                for (index, client) in clients {
                    let mut buf = [0u8; 8];
                    let received = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        client.recv(&mut buf),
                    )
                    .await
                    .unwrap_or_else(|_| panic!("no reply from {}", targets[index as usize]))
                    .unwrap();
                    assert_eq!(buf[..received], [index]);
                }
            }
        }
    }

    #[tokio::test]
    async fn udp_listener_never_answers_a_response() {
        // TRANS-A-2 / WIRE-A-9: a message with QR=1 is dropped. The client
        // first waits for an answer to a normal query (the listener is up),
        // then sends a QR=1 copy and another normal query, and must get the
        // second query's answer and nothing for the QR=1 message.
        let sockets =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = sockets.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_sockets(
            sockets,
            UdpListenerContext {
                cache: CacheStore::new(32, 60, 86400, 60),
                resolver: None,
                auth: None,
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            shutdown_rx,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let message = |id: u16, flags: u16| {
            let mut wire = Vec::new();
            wire.extend_from_slice(&id.to_be_bytes());
            wire.extend_from_slice(&flags.to_be_bytes());
            wire.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
            DnsName::from_str("www.example.test")
                .unwrap()
                .encode(&mut wire);
            wire.extend_from_slice(&[0, 1, 0, 1]);
            wire
        };
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                client.send_to(&message(1, 0x0100), addr).await.unwrap();
                if tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buf))
                    .await
                    .is_ok()
                {
                    break;
                }
            }
        })
        .await
        .expect("listener should answer a query");
        // Drain duplicates of the readiness probe.
        while tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buf))
            .await
            .is_ok()
        {}

        for flags in [0x8180u16, 0x8100, 0x8000, 0x8583] {
            client.send_to(&message(2, flags), addr).await.unwrap();
        }
        client.send_to(&message(3, 0x0100), addr).await.unwrap();
        let mut ids = Vec::new();
        while let Ok(received) =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await
        {
            let (len, _) = received.unwrap();
            ids.push(u16::from_be_bytes([buf[0], buf[1]]));
            assert!(len >= 12);
        }
        assert_eq!(ids, [3], "only the query is answered");

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("UDP listener should stop")
            .expect("UDP listener task should join")
            .expect("UDP listener should shut down cleanly");
    }

    #[test]
    fn empty_acl_refuses_recursive_misses_and_default_acl_allows_loopback() {
        let default_acl =
            RecursionAcl::from_cidrs(&crate::config::SecurityConfig::default().allow_recursion);
        assert!(default_acl.is_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(default_acl.is_allowed(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
        assert!(!default_acl.is_allowed(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));

        let context = QueryContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: Some(Resolver::new(
                CacheStore::new(16, 60, 3600, 300),
                Vec::new(),
                5,
                DnssecValidator::new(false),
                false,
                30,
            )),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::from_cidrs(&[]),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let client = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let recursion_allowed = context.acl.is_allowed(client);
        assert!(!recursion_allowed);

        let query = Message {
            header: Header {
                id: 0xA106,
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
                name: DnsName::from_str("outside.example.net.").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();

        let response = try_handle_sync(&query, &context, recursion_allowed, Ok(None)).unwrap();
        let response = Message::decode(&response).unwrap();
        assert_eq!(response.header.rcode, Rcode::Refused);
        assert!(response.header.rd);
        assert!(!response.header.ra);
        assert!(response.answers.is_empty());
    }
    use tokio::net::UdpSocket;
    use tokio::sync::{Semaphore, watch};

    #[test]
    fn validating_resolver_cache_hit_uses_async_revalidation_path() {
        let cache = CacheStore::new(16, 60, 3600, 300);
        let name = DnsName::from_str("www.example.test").unwrap();
        let key = CacheKey::new(name.clone(), RecordType::A, RecordClass::IN);
        let mut entry = CacheEntry::new(
            vec![crate::protocol::record::ResourceRecord {
                name: name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: crate::protocol::rdata::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 80)),
            }],
            Vec::new(),
            Vec::new(),
            300,
            false,
            Rcode::NoError,
        );
        entry.validation_status = Some(crate::dnssec::trust_anchor::ValidationStatus::Secure);
        cache.insert(key, entry);
        let resolver = Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            DnssecValidator::new(true),
            false,
            30,
        );
        let context = QueryContext {
            cache,
            resolver: Some(resolver),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let query = Message {
            header: Header {
                id: 123,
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
                name,
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                dnssec_ok: true,
                ..EdnsOpt::default()
            }),
        }
        .encode();
        let parsed_edns = super::super::parse_edns_from_query(&query);
        assert!(
            try_handle_sync(
                &query,
                &context,
                true,
                parsed_edns.as_ref().map(|edns| edns.as_ref()),
            )
            .is_none(),
            "the DNSSEC validator must recheck a cached answer before serving it"
        );
    }

    #[test]
    fn malformed_duplicate_opt_cannot_reach_the_authoritative_fast_path() {
        let context = QueryContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let mut query = Vec::new();
        Header {
            id: 0xA11D,
            qr: false,
            opcode: crate::protocol::opcode::Opcode::Query,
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
            ar_count: 2,
        }
        .encode(&mut query);
        DnsName::from_str("example.test")
            .unwrap()
            .encode(&mut query);
        query.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        query.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        let client_opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        client_opt.encode_rr(&mut query);
        EdnsOpt::default().encode_rr(&mut query);

        let client_edns = super::super::parse_edns_from_query(&query);
        let response = try_handle_sync(
            &query,
            &context,
            true,
            client_edns.as_ref().map(|opt| opt.as_ref()),
        )
        .expect("a malformed EDNS query gets a synchronous error response");
        let decoded = Message::decode(&response).expect("valid FORMERR response");

        assert_eq!(decoded.header.rcode, Rcode::FormErr);
        assert_eq!(decoded.header.id, 0xA11D);
        assert_eq!(decoded.questions.len(), 1);
        assert!(
            decoded.edns.is_some(),
            "malformed OPT requires an OPT response"
        );
        assert!(
            decoded.answers.is_empty(),
            "must not answer the DNS question"
        );
        assert!(decoded.edns.unwrap().dnssec_ok);

        let mut trailing_query = query;
        trailing_query[10..12].copy_from_slice(&1u16.to_be_bytes());
        trailing_query.truncate(trailing_query.len() - 11);
        trailing_query.extend_from_slice(&[0xDE, 0xAD]);
        let trailing_edns = super::super::parse_edns_from_query(&trailing_query);
        let trailing_response = try_handle_sync(
            &trailing_query,
            &context,
            true,
            trailing_edns.as_ref().map(|opt| opt.as_ref()),
        )
        .expect("trailing octets after OPT get a synchronous FORMERR");
        let trailing_response = Message::decode(&trailing_response).unwrap();
        assert_eq!(trailing_response.header.rcode, Rcode::FormErr);
        assert!(trailing_response.edns.unwrap().dnssec_ok);
    }

    #[test]
    fn rpz_udp_fast_path_echoes_edns_do() {
        let rpz = RpzEngine::new();
        let zone = DnsName::from_str("rpz.test").unwrap();
        rpz.load_zone_str("blocked.example.test CNAME .\n", &zone)
            .unwrap();
        let context = QueryContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: None,
            rpz,
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let query = Message {
            header: Header {
                id: 0x3225,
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
                ar_count: 1,
            },
            questions: vec![Question {
                name: DnsName::from_str("blocked.example.test").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                dnssec_ok: true,
                ..EdnsOpt::default()
            }),
        }
        .encode();
        let client_edns = super::super::parse_edns_from_query(&query);
        let response = try_handle_sync(
            &query,
            &context,
            true,
            client_edns.as_ref().map(|opt| opt.as_ref()),
        )
        .expect("RPZ action is handled synchronously");
        let response = Message::decode(&response).unwrap();

        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert!(response.edns.expect("EDNS response has OPT").dnssec_ok);
    }

    /// REC-A-17: the UDP cache fast path of a non-validating resolver copies
    /// CD (RFC 4035 section 3.1.6), gives a DO=0 client no DNSSEC records it
    /// did not ask for (section 3.2.1), and does not answer a DO=1 client
    /// from an entry fetched without DO (no RRSIGs to give).
    #[test]
    fn rec_a17_udp_cache_fast_path_honors_do_and_copies_cd() {
        use crate::protocol::record::ResourceRecord;

        let cache = CacheStore::new(16, 0, 3600, 300);
        let context = QueryContext {
            cache: cache.clone(),
            resolver: Some(Resolver::new(
                cache.clone(),
                Vec::new(),
                5,
                DnssecValidator::new(false),
                false,
                30,
            )),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let signed = DnsName::from_str("signed.example.test").unwrap();
        let unsigned = DnsName::from_str("plain.example.test").unwrap();
        let a = |owner: &DnsName| ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 7)),
        };
        let rrsig = ResourceRecord {
            name: signed.clone(),
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::Raw {
                type_code: u16::from(RecordType::RRSIG),
                data: vec![
                    0, 1, 15, 3, 0, 0, 1, 44, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0, 1, 2,
                ],
            },
        };
        // Fetched with DO: the answer carries its RRSIG.
        let mut entry = CacheEntry::new(
            vec![a(&signed), rrsig],
            vec![],
            vec![],
            300,
            false,
            Rcode::NoError,
        );
        entry.dnssec_ok = true;
        cache.insert(
            CacheKey::new(signed.clone(), RecordType::A, RecordClass::IN),
            entry,
        );
        // Fetched without DO.
        cache.insert(
            CacheKey::new(unsigned.clone(), RecordType::A, RecordClass::IN),
            CacheEntry::new(
                vec![a(&unsigned)],
                vec![],
                vec![],
                300,
                false,
                Rcode::NoError,
            ),
        );

        let query = |qname: &DnsName, dnssec_ok: bool, cd: bool| {
            let wire = Message {
                header: Header {
                    id: 0x1717,
                    qr: false,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: true,
                    ra: false,
                    ad: false,
                    cd,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 0,
                    ns_count: 0,
                    ar_count: 1,
                },
                questions: vec![Question {
                    name: qname.clone(),
                    qtype: RecordType::A,
                    qclass: RecordClass::IN,
                }],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: Some(EdnsOpt {
                    dnssec_ok,
                    ..EdnsOpt::default()
                }),
            }
            .encode();
            let client_edns = super::super::parse_edns_from_query(&wire);
            try_handle_sync(
                &wire,
                &context,
                true,
                client_edns.as_ref().map(|opt| opt.as_ref()),
            )
            .map(|response| Message::decode(&response).unwrap())
        };
        let has_rrsig = |response: &Message| {
            response
                .answers
                .iter()
                .any(|record| record.rtype == RecordType::RRSIG)
        };

        for cd in [false, true] {
            let plain = query(&signed, false, cd).expect("a DO=0 hit stays on the fast path");
            assert_eq!(plain.header.cd, cd, "CD is copied from the query");
            assert_eq!(plain.answers.len(), 1);
            assert!(!has_rrsig(&plain), "a DO=0 client gets no RRSIG");

            let dnssec = query(&signed, true, cd).expect("a DO=1 hit on a DO entry");
            assert_eq!(dnssec.header.cd, cd, "CD is copied from the query");
            assert!(has_rrsig(&dnssec), "a DO=1 client gets the RRSIG");

            // A DO=0 hit after the DO=1 one still gets the stripped body.
            let again = query(&signed, false, cd).unwrap();
            assert!(!has_rrsig(&again));
        }

        assert!(
            query(&unsigned, false, false).is_some(),
            "a DO=0 client is served an entry fetched without DO"
        );
        assert!(
            query(&unsigned, true, false).is_none(),
            "a DO=1 client is not served an entry fetched without DO"
        );
    }

    #[test]
    fn badvers_preserves_opcode_rd_and_cd_on_udp_sync_path() {
        let cache = CacheStore::new(16, 60, 3600, 300);
        let context = QueryContext {
            cache: cache.clone(),
            resolver: Some(Resolver::new(
                cache,
                Vec::new(),
                5,
                DnssecValidator::new(false),
                false,
                30,
            )),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let query = Message {
            header: Header {
                id: 0xBADA,
                qr: false,
                opcode: Opcode::Update,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                ad: false,
                cd: true,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 1,
            },
            questions: vec![Question {
                name: DnsName::from_str("example.test").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                version: 1,
                dnssec_ok: true,
                ..EdnsOpt::default()
            }),
        }
        .encode();
        let client_edns = super::super::parse_edns_from_query(&query);
        let response = try_handle_sync(
            &query,
            &context,
            true,
            client_edns.as_ref().map(|opt| opt.as_ref()),
        )
        .expect("unsupported EDNS version is answered on the synchronous path");
        let response = Message::decode(&response).expect("valid BADVERS response");

        assert_eq!(response.rcode_value(), 16);
        assert_eq!(response.header.opcode, Opcode::Update);
        assert!(response.header.qr);
        assert!(response.header.rd);
        assert!(response.header.cd);
        assert!(response.header.ra, "recursion is available to this client");
        assert!(!response.header.ad);
        let response_opt = response.edns.unwrap();
        assert_eq!(response_opt.version, 0);
        assert!(
            response_opt.dnssec_ok,
            "RFC 3225 requires copying the DO bit"
        );

        let unavailable = try_handle_sync(
            &query,
            &context,
            false,
            client_edns.as_ref().map(|opt| opt.as_ref()),
        )
        .expect("BADVERS remains synchronous when recursion is disallowed");
        let unavailable = Message::decode(&unavailable).expect("valid BADVERS response");
        assert!(
            !unavailable.header.ra,
            "recursion must not be advertised to a client denied by policy"
        );

        let mut refused_query = Message::decode(&query).unwrap();
        refused_query.header.opcode = Opcode::Query;
        refused_query.edns.as_mut().unwrap().version = 0;
        let refused_query = refused_query.encode();
        let refused_edns = super::super::parse_edns_from_query(&refused_query);
        let refused = try_handle_sync(
            &refused_query,
            &context,
            false,
            refused_edns.as_ref().map(|opt| opt.as_ref()),
        )
        .expect("ACL refusal is synchronous");
        let refused = Message::decode(&refused).expect("valid REFUSED response");
        assert_eq!(refused.header.rcode, Rcode::Refused);
        assert_eq!(refused.header.opcode, Opcode::Query);
        assert!(refused.header.rd);
        assert!(refused.header.cd);
        assert!(!refused.header.ra);
        assert!(refused.edns.unwrap().dnssec_ok);
    }

    #[test]
    fn rfc9824_nxname_is_rejected_on_udp_synchronous_path() {
        let context = QueryContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::new(0),
        };
        let mut query = Vec::new();
        Header {
            id: 0x9824,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            ad: false,
            cd: true,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 1,
        }
        .encode(&mut query);
        let name = DnsName::from_str("example.test").unwrap();
        name.encode(&mut query);
        query.extend_from_slice(&128u16.to_be_bytes());
        query.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        }
        .encode_rr(&mut query);

        let client_edns = super::super::parse_edns_from_query(&query);
        let response = try_handle_sync(
            &query,
            &context,
            true,
            client_edns.as_ref().map(|opt| opt.as_ref()),
        )
        .expect("NXNAME must fail in the sync path without scheduling resolution");
        let decoded = Message::decode(&response).unwrap();
        assert_eq!(decoded.header.rcode, Rcode::FormErr);
        assert_eq!(decoded.header.id, 0x9824);
        assert!(decoded.header.rd);
        assert!(decoded.header.cd);
        assert_eq!(decoded.questions[0].qtype, RecordType::Unknown(128));
        assert!(decoded.answers.is_empty());
        assert!(decoded.edns.unwrap().dnssec_ok);
    }

    #[tokio::test]
    async fn shutdown_stops_udp_workers_and_releases_listener_port() {
        let sockets =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = sockets.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_sockets(
            sockets,
            UdpListenerContext {
                cache: CacheStore::new(32, 60, 86400, 60),
                resolver: None,
                auth: None,
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            shutdown_rx,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let query = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if client.send_to(&query, addr).await.is_ok() {
                    let mut response = [0u8; 64];
                    if tokio::time::timeout(
                        Duration::from_millis(100),
                        client.recv_from(&mut response),
                    )
                    .await
                    .is_ok()
                    {
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("UDP listener should receive and answer the probe");

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("UDP workers should stop on shutdown")
            .expect("UDP listener task should join")
            .expect("UDP listener should shut down cleanly");

        let rebound = UdpSocket::bind(addr).await;
        assert!(rebound.is_ok(), "UDP listener port should be released");
    }

    #[tokio::test]
    async fn udp_cache_hit_echoes_each_clients_qname_case() {
        use crate::cache::entry::CacheEntry;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::ResourceRecord;

        let cache = CacheStore::new(32, 60, 86400, 60);
        let canonical = DnsName::from_str("www.example.test").unwrap();
        cache.insert(
            CacheKey::new(canonical.clone(), RecordType::A, RecordClass::IN),
            CacheEntry::new(
                vec![ResourceRecord {
                    name: canonical.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, 80)),
                }],
                Vec::new(),
                Vec::new(),
                300,
                false,
                Rcode::NoError,
            ),
        );

        let sockets =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = sockets.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_sockets(
            sockets,
            UdpListenerContext {
                cache,
                resolver: None,
                auth: None,
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            shutdown_rx,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        for (id, spelling) in [(1, "WwW.Example.TEST"), (2, "wWw.eXAMPLE.test")] {
            let query_name = DnsName::from_str(spelling).unwrap();
            let mut query = Vec::new();
            Header {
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
            }
            .encode(&mut query);
            query_name.encode(&mut query);
            query.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
            query.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());

            let mut response = [0u8; 512];
            let (len, _) = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    client.send_to(&query, addr).await.unwrap();
                    if let Ok(result) = tokio::time::timeout(
                        Duration::from_millis(50),
                        client.recv_from(&mut response),
                    )
                    .await
                    {
                        break result.unwrap();
                    }
                }
            })
            .await
            .expect("cached UDP response should arrive");

            let mut expected_name = Vec::new();
            query_name.encode(&mut expected_name);
            assert_eq!(&response[12..12 + expected_name.len()], expected_name);
            let decoded = Message::decode(&response[..len]).expect("response must decode");
            assert_eq!(decoded.header.id, id);
            assert_eq!(decoded.questions[0].name, query_name);
            assert_eq!(decoded.answers.len(), 1);
        }

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("UDP listener should stop")
            .expect("UDP listener task should join")
            .expect("UDP listener should shut down cleanly");
    }

    #[tokio::test]
    async fn rfc2308_negative_cache_ages_authority_soa_ttl_on_udp_wire() {
        use crate::protocol::record::ResourceRecord;

        // Prediction: a cached NXDOMAIN whose lifetime is 300 seconds and
        // whose age is 123 seconds must leave the real UDP listener with an
        // Authority SOA TTL no greater than 177 seconds.
        let qname = DnsName::from_str("missing.example.test").unwrap();
        let zone = DnsName::from_str("example.test").unwrap();
        let soa = ResourceRecord {
            name: zone.clone(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::SOA(SoaData {
                mname: DnsName::from_str("ns.example.test").unwrap(),
                rname: DnsName::from_str("hostmaster.example.test").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            }),
        };
        let cache = CacheStore::new(32, 60, 86400, 3600);
        let mut entry = CacheEntry::new(
            Vec::new(),
            vec![soa.clone()],
            Vec::new(),
            300,
            true,
            Rcode::NxDomain,
        );
        entry.inserted_at = std::time::Instant::now() - Duration::from_secs(123);
        cache.insert_preserving_ttl(CacheKey::nxdomain(qname.clone(), RecordClass::IN), entry);

        let sockets =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = sockets.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_sockets(
            sockets,
            UdpListenerContext {
                cache: cache.clone(),
                resolver: Some(Resolver::new(
                    cache,
                    Vec::new(),
                    5,
                    DnssecValidator::new(false),
                    false,
                    30,
                )),
                auth: None,
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            shutdown_rx,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let query = Message {
            header: Header {
                id: 0x2308,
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
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();

        let mut packet = [0u8; 512];
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                client.send_to(&query, addr).await.unwrap();
                if let Ok(received) =
                    tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut packet))
                        .await
                {
                    break received.unwrap();
                }
            }
        })
        .await
        .expect("aged negative answer should arrive on UDP");
        let response = Message::decode(&packet[..length]).expect("wire response should decode");
        assert_eq!(response.header.id, 0x2308);
        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert_eq!(response.questions[0].name, qname);
        assert_eq!(response.authority.len(), 1);
        assert_eq!(response.authority[0].name, zone);
        assert_eq!(response.authority[0].rtype, RecordType::SOA);
        assert_eq!(response.authority[0].rdata, soa.rdata);
        assert!(
            (176..=177).contains(&response.authority[0].ttl),
            "negative SOA TTL on UDP wire must age from 300 seconds; got {}",
            response.authority[0].ttl
        );

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("UDP listener should stop")
            .expect("UDP listener task should join")
            .expect("UDP listener should shut down cleanly");
    }

    #[tokio::test]
    async fn rfc2308_negative_cache_ages_authority_soa_ttl_by_elapsed_time_on_udp_wire() {
        use crate::protocol::record::ResourceRecord;

        // Prediction: after a real two-second delay, the UDP listener must
        // return the cached negative SOA with TTL below 300 and no lower than
        // 297 seconds, allowing one second of scheduler and wire-time slack.
        let qname = DnsName::from_str("missing.example.test").unwrap();
        let zone = DnsName::from_str("example.test").unwrap();
        let soa = ResourceRecord {
            name: zone.clone(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::SOA(SoaData {
                mname: DnsName::from_str("ns.example.test").unwrap(),
                rname: DnsName::from_str("hostmaster.example.test").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            }),
        };
        let cache = CacheStore::new(32, 60, 86400, 3600);
        let entry = CacheEntry::new(
            Vec::new(),
            vec![soa.clone()],
            Vec::new(),
            300,
            true,
            Rcode::NxDomain,
        );
        cache.insert_preserving_ttl(CacheKey::nxdomain(qname.clone(), RecordClass::IN), entry);

        let sockets =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = sockets.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_sockets(
            sockets,
            UdpListenerContext {
                cache: cache.clone(),
                resolver: Some(Resolver::new(
                    cache,
                    Vec::new(),
                    5,
                    DnssecValidator::new(false),
                    false,
                    30,
                )),
                auth: None,
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            shutdown_rx,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let query = Message {
            header: Header {
                id: 0x2308,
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
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();

        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut packet = [0u8; 512];
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                client.send_to(&query, addr).await.unwrap();
                if let Ok(received) =
                    tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut packet))
                        .await
                {
                    break received.unwrap();
                }
            }
        })
        .await
        .expect("aged negative answer should arrive on UDP");
        let response = Message::decode(&packet[..length]).expect("wire response should decode");
        assert_eq!(response.header.id, 0x2308);
        assert_eq!(response.header.rcode, Rcode::NxDomain);
        assert_eq!(response.questions[0].name, qname);
        assert_eq!(response.authority.len(), 1);
        assert_eq!(response.authority[0].name, zone);
        assert_eq!(response.authority[0].rtype, RecordType::SOA);
        assert_eq!(response.authority[0].rdata, soa.rdata);
        assert!(
            (297..300).contains(&response.authority[0].ttl),
            "negative SOA TTL on UDP wire must decrease during elapsed wall time; got {}",
            response.authority[0].ttl
        );

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("UDP listener should stop")
            .expect("UDP listener task should join")
            .expect("UDP listener should shut down cleanly");
    }

    #[tokio::test]
    async fn process_udp_budget_caps_cache_misses_across_multiple_listeners() {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let cache = CacheStore::new(32, 60, 86400, 60);
        // Synchronous paths that must stay outside the asynchronous budget:
        // a positive cache hit (non-validating resolver) and an authoritative
        // zone.
        let cached_name = DnsName::from_str("cached-hit.example").unwrap();
        cache.insert_preserving_ttl(
            CacheKey::new(cached_name.clone(), RecordType::A, RecordClass::IN),
            CacheEntry::new(
                vec![crate::protocol::record::ResourceRecord {
                    name: cached_name.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, 81)),
                }],
                Vec::new(),
                Vec::new(),
                300,
                false,
                Rcode::NoError,
            ),
        );
        let auth_origin = DnsName::from_str("auth.test.").unwrap();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ IN SOA ns.auth.test. hostmaster.auth.test. 1 3600 900 604800 300\n@ IN NS ns.auth.test.\nns IN A 192.0.2.53\nwww IN A 192.0.2.80\n",
            &auth_origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            5,
            DnssecValidator::new(false),
            false,
            30,
        );
        let inflight = Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT));
        let held_permit = inflight
            .clone()
            .acquire_many_owned(u32::try_from(crate::config::DEFAULT_UDP_MAX_INFLIGHT).unwrap())
            .await
            .unwrap();
        let sockets_one = super::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr_one = sockets_one.local_addr().unwrap();
        let sockets_two = super::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr_two = sockets_two.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let telemetry = Arc::new(crate::telemetry::MetricsRegistry::new());
        let listener_context = || UdpListenerContext {
            cache: cache.clone(),
            resolver: Some(resolver.clone()),
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            rrl: ResponseRateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: inflight.clone(),
            telemetry: telemetry.clone(),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker_one = tokio::spawn(super::serve_sockets(
            sockets_one,
            listener_context(),
            shutdown_rx.clone(),
        ));
        let worker_two = tokio::spawn(super::serve_sockets(
            sockets_two,
            listener_context(),
            shutdown_rx,
        ));

        let query = Message {
            header: Header {
                id: 0x5011,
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
                name: DnsName::from_str("capacity.example").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();

        let mut second_msg = Message::decode(&query).unwrap();
        second_msg.header.id = 0x5012;
        second_msg.questions[0].name = DnsName::from_str("capacity-two.example").unwrap();
        let second_query = second_msg.encode();
        client.send_to(&query, addr_one).await.unwrap();
        client.send_to(&second_query, addr_two).await.unwrap();
        let mut packet = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), upstream.recv_from(&mut packet))
                .await
                .is_err(),
            "cache misses on either listener must not reach upstream while the shared budget is saturated"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), client.recv_from(&mut packet))
                .await
                .is_err(),
            "dropped cache misses must not produce a response"
        );
        assert_eq!(
            telemetry.udp_counters().inflight_rejections,
            2,
            "both over-budget cache misses must increment the UDP rejection counter"
        );

        let synchronous = |id: u16, name: &str| {
            let mut message = Message::decode(&query).unwrap();
            message.header.id = id;
            message.questions[0].name = DnsName::from_str(name).unwrap();
            message.encode()
        };
        client
            .send_to(&synchronous(0x5013, "www.auth.test."), addr_one)
            .await
            .unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut packet))
            .await
            .expect("authoritative fast path must answer while the budget is saturated")
            .unwrap();
        let authoritative = Message::decode(&packet[..len]).unwrap();
        assert_eq!(authoritative.header.id, 0x5013);
        assert!(authoritative.header.aa);
        assert_eq!(authoritative.answers.len(), 1);
        client
            .send_to(&synchronous(0x5014, "cached-hit.example"), addr_two)
            .await
            .unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut packet))
            .await
            .expect("a cache hit must answer while the budget is saturated")
            .unwrap();
        let cached = Message::decode(&packet[..len]).unwrap();
        assert_eq!(cached.header.id, 0x5014);
        assert_eq!(cached.answers.len(), 1);
        assert_eq!(
            cached.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 81))
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), upstream.recv_from(&mut packet))
                .await
                .is_err(),
            "synchronous answers must not dispatch upstream work"
        );

        drop(held_permit);
        client.send_to(&query, addr_one).await.unwrap();
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut packet))
                .await
                .expect("query should reach upstream after shared capacity returns")
                .unwrap();
        let mut response = Message::decode(&packet[..len]).unwrap();
        response.header.qr = true;
        response.header.ra = true;
        response.header.rcode = Rcode::ServFail;
        upstream.send_to(&response.encode(), peer).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut packet))
            .await
            .expect("client should receive the forwarded upstream response")
            .unwrap();
        let response = Message::decode(&packet[..len]).unwrap();
        assert_eq!(response.header.id, 0x5011);
        assert_eq!(response.header.rcode, Rcode::ServFail);

        client.send_to(&second_query, addr_two).await.unwrap();
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut packet))
                .await
                .expect("second listener should recover after shared capacity returns")
                .unwrap();
        let mut response = Message::decode(&packet[..len]).unwrap();
        response.header.qr = true;
        response.header.ra = true;
        response.header.rcode = Rcode::ServFail;
        upstream.send_to(&response.encode(), peer).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut packet))
            .await
            .expect("second listener client should receive the upstream response")
            .unwrap();
        let response = Message::decode(&packet[..len]).unwrap();
        assert_eq!(response.header.id, 0x5012);
        assert_eq!(response.header.rcode, Rcode::ServFail);

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), worker_one)
            .await
            .expect("first UDP listener should stop")
            .expect("first UDP listener task should join")
            .expect("first UDP listener should shut down cleanly");
        tokio::time::timeout(Duration::from_secs(2), worker_two)
            .await
            .expect("second UDP listener should stop")
            .expect("second UDP listener task should join")
            .expect("second UDP listener should shut down cleanly");
    }

    #[tokio::test]
    async fn udp_child_apex_ds_falls_through_to_configured_resolver() {
        use crate::protocol::record::ResourceRecord;

        let child_origin = DnsName::from_str("child.example.test.").unwrap();
        let mut child_zone = Zone::new(
            child_origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns.child.example.test.").unwrap(),
                rname: DnsName::from_str("hostmaster.child.example.test.").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 604800,
                minimum: 300,
            },
            300,
        );
        child_zone
            .add_record(ResourceRecord {
                name: child_origin.clone(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::NS(DnsName::from_str("ns.child.example.test.").unwrap()),
            })
            .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(child_zone);
        let auth = AuthEngine::new(catalog);

        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let cache = CacheStore::new(16, 60, 3600, 300);
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            2,
            DnssecValidator::new(false),
            false,
            30,
        );
        let sockets = super::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let listener_addr = sockets.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_sockets(
            sockets,
            UdpListenerContext {
                cache,
                resolver: Some(resolver),
                auth: Some(auth),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            shutdown_rx,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let query = Message {
            header: Header {
                id: 0xD502,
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
                name: child_origin.clone(),
                qtype: RecordType::DS,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();

        let upstream_task = tokio::spawn(async move {
            let mut packet = [0; 512];
            let (length, client) = upstream.recv_from(&mut packet).await.unwrap();
            let forwarded = Message::decode(&packet[..length]).unwrap();
            assert_eq!(forwarded.questions[0].qtype, RecordType::DS);
            let response = Message {
                header: Header {
                    id: forwarded.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: false,
                    ra: false,
                    ad: false,
                    cd: false,
                    rcode: Rcode::NoError,
                    qd_count: 1,
                    an_count: 1,
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: forwarded.questions,
                answers: vec![ResourceRecord {
                    name: child_origin,
                    rtype: RecordType::DS,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::DS),
                        data: vec![0x30, 0x39, 15, 2, 0, 1, 2, 3],
                    },
                }],
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            }
            .encode();
            upstream.send_to(&response, client).await.unwrap();
        });

        client.send_to(&query, listener_addr).await.unwrap();
        let mut packet = [0; 2048];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut packet))
                .await
                .expect("UDP DS response must arrive")
                .unwrap();
        let response = Message::decode(&packet[..length]).unwrap();
        assert_eq!(response.header.id, 0xD502);
        assert!(response.answers.iter().any(|rr| rr.rtype == RecordType::DS));
        upstream_task.await.unwrap();

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("UDP listener should stop")
            .expect("UDP listener task should join")
            .expect("UDP listener should shut down cleanly");
    }

    #[tokio::test]
    async fn oversized_authoritative_referral_sets_udp_tc_and_tcp_returns_all_glue() {
        use crate::auth::zone_parser::parse_zone_str;
        use crate::listener::StreamContext;
        use crate::protocol::record::ResourceRecord;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpStream, UdpSocket};
        use tokio::sync::Semaphore;

        let origin = DnsName::from_str("example.test.").unwrap();
        let mut zone_text = String::from(
            "$TTL 300\n@ IN SOA ns.example.test. hostmaster.example.test. 1 3600 900 604800 300\n@ IN NS ns.example.test.\nns IN A 192.0.2.53\nchild IN NS ns1.child.example.test.\n",
        );
        for index in 1..=8 {
            if index > 1 {
                zone_text.push_str(&format!("child IN NS ns{index}.child.example.test.\n"));
            }
            zone_text.push_str(&format!(
                "ns{index}.child IN A 192.0.2.{index}\nns{index}.child IN AAAA 2001:db8::{index:x}\n"
            ));
        }
        let zone = parse_zone_str(&zone_text, &origin).unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);
        let cache = CacheStore::new(16, 60, 3600, 300);

        // Bind the UDP sockets on an ephemeral port, then TCP on the same
        // number; if another test holds that TCP port, try another one.
        let (udp_sockets, tcp_listener) = loop {
            let udp_sockets = super::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            if let Ok(tcp_listener) = crate::listener::tcp::bind(udp_sockets.local_addr().unwrap())
            {
                break (udp_sockets, tcp_listener);
            }
        };
        let listener_addr = udp_sockets.local_addr().unwrap();
        let (udp_shutdown_tx, udp_shutdown_rx) = watch::channel(false);
        let udp_server = tokio::spawn(super::serve_sockets(
            udp_sockets,
            UdpListenerContext {
                cache: cache.clone(),
                resolver: None,
                auth: Some(auth.clone()),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: Arc::new(Semaphore::new(crate::config::DEFAULT_UDP_MAX_INFLIGHT)),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            udp_shutdown_rx,
        ));
        let (tcp_shutdown_tx, tcp_shutdown_rx) = watch::channel(false);
        let tcp_server = tokio::spawn(crate::listener::tcp::serve_listener(
            tcp_listener,
            StreamContext {
                cache,
                resolver: None,
                auth: Some(auth),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                connection_budget: Arc::new(Semaphore::new(
                    crate::listener::MAX_DNS_STREAM_CONNECTIONS,
                )),
                per_source_budget: std::sync::Arc::new(
                    crate::listener::PerSourceStreamLimiter::default(),
                ),
                telemetry: Arc::new(MetricsRegistry::new()),
            },
            tcp_shutdown_rx,
        ));

        let query = Message {
            header: Header {
                id: 0x9471,
                qr: false,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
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
                name: DnsName::from_str("www.child.example.test.").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.send_to(&query, listener_addr).await.unwrap();
        let mut udp_wire = [0u8; 4096];
        let (udp_len, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut udp_wire))
                .await
                .expect("UDP referral should arrive")
                .unwrap();
        assert!(udp_len <= super::super::LEGACY_UDP_LIMIT);
        let udp_response = Message::decode(&udp_wire[..udp_len]).unwrap();
        assert!(udp_response.header.tc, "missing in-domain glue must set TC");
        assert!(!udp_response.header.aa, "referral must not set AA");
        assert_eq!(udp_response.authority.len(), 8, "retain the full NS RRset");
        assert!(
            !udp_response.additional.is_empty() && udp_response.additional.len() < 16,
            "UDP should retain fitting glue and signal that the rest is missing"
        );

        assert!(
            !tcp_server.is_finished(),
            "TCP listener exited before the query; its bind to {listener_addr} failed"
        );
        let mut tcp_stream =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(listener_addr))
                .await
                .expect("TCP connect to the listener should not hang")
                .unwrap();
        tcp_stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp_stream.write_all(&query).await.unwrap();
        let tcp_len = tcp_stream.read_u16().await.unwrap() as usize;
        let mut tcp_wire = vec![0u8; tcp_len];
        tcp_stream.read_exact(&mut tcp_wire).await.unwrap();
        let tcp_response = Message::decode(&tcp_wire).unwrap();
        assert!(
            !tcp_response.header.tc,
            "TCP must return the complete referral"
        );
        assert!(!tcp_response.header.aa);
        assert_eq!(tcp_response.authority.len(), 8);
        assert_eq!(tcp_response.additional.len(), 16);
        assert!(
            tcp_response
                .additional
                .iter()
                .all(|record: &ResourceRecord| {
                    matches!(record.rtype, RecordType::A | RecordType::AAAA)
                })
        );

        drop(tcp_stream);
        udp_shutdown_tx.send(true).unwrap();
        tcp_shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), udp_server)
            .await
            .expect("UDP listener should stop")
            .expect("UDP listener task should join")
            .expect("UDP listener should shut down cleanly");
        tokio::time::timeout(Duration::from_secs(2), tcp_server)
            .await
            .expect("TCP listener should stop")
            .expect("TCP listener task should join")
            .expect("TCP listener should shut down cleanly");
    }

    #[test]
    fn apply_rrl_never_cuts_or_drops_a_signed_reply() {
        use crate::protocol::tsig::{TsigAlgorithm, TsigKey, sign_request};
        use crate::security::rrl::RrlConfig;

        let ctx = QueryContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: Arc::new(MetricsRegistry::new()),
            rrl: ResponseRateLimiter::from_config(RrlConfig {
                responses_per_second: 1,
                slip: 2,
                ipv4_prefix_len: 24,
                ipv6_prefix_len: 56,
            }),
        };
        let name = DnsName::from_str("signed.example.").unwrap();
        let key = TsigKey::new(name, TsigAlgorithm::HmacSha256, vec![7; 32]).unwrap();
        let query = [0u8; 12];
        let mut signed = query.to_vec();
        sign_request(&mut signed, &key).unwrap();
        let source: SocketAddr = "203.0.113.78:53000".parse().unwrap();
        let mut limited = 0;
        for _ in 0..8 {
            let mut reply = signed.clone();
            assert!(apply_rrl(&ctx, &source, &query, &mut reply, None));
            assert_eq!(reply, signed);
            let mut unsigned = query.to_vec();
            let sent = apply_rrl(&ctx, &source, &query, &mut unsigned, None);
            limited += usize::from(!sent || unsigned != query);
        }
        assert!(limited > 0);
    }

    #[test]
    fn apply_rrl_slips_truncated_tc_response_preserving_question_and_opt_and_counts_metrics() {
        use crate::protocol::edns::EdnsOpt;
        use crate::protocol::record::ResourceRecord;
        use crate::security::rrl::RrlConfig;
        use crate::telemetry::QueryPath;

        let telemetry = Arc::new(MetricsRegistry::new());
        let ctx = QueryContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(Semaphore::new(1)),
            telemetry: telemetry.clone(),
            rrl: ResponseRateLimiter::from_config(RrlConfig {
                responses_per_second: 1,
                slip: 2,
                ipv4_prefix_len: 24,
                ipv6_prefix_len: 56,
            }),
        };

        let qname = DnsName::from_str("amp.example.").unwrap();
        let query = Message {
            header: Header {
                id: 0x5119,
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
                name: qname.clone(),
                qtype: RecordType::TXT,
                qclass: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
        .encode();

        let full_response = Message {
            header: Header {
                id: 0x5119,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: true,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: qname.clone(),
                qtype: RecordType::TXT,
                qclass: RecordClass::IN,
            }],
            answers: vec![ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::TXT(vec![vec![b'A'; 200]]),
            }],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
        .encode();

        let server_opt = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: true,
            z: 0,
            options: vec![],
        };
        let public_src: SocketAddr = "203.0.113.77:53000".parse().unwrap();

        // 1st reply: Allow (full answer)
        let mut r1 = full_response.clone();
        assert!(apply_rrl(
            &ctx,
            &public_src,
            &query,
            &mut r1,
            Some(&server_opt)
        ));
        let d1 = Message::decode(&r1).unwrap();
        assert!(!d1.header.tc);
        assert_eq!(d1.answers.len(), 1);

        // 2nd reply: Drop
        let mut r2 = full_response.clone();
        assert!(!apply_rrl(
            &ctx,
            &public_src,
            &query,
            &mut r2,
            Some(&server_opt)
        ));

        // 3rd reply: Slip (TC=1, no answers, question + OPT preserved)
        let mut r3 = full_response.clone();
        assert!(apply_rrl(
            &ctx,
            &public_src,
            &query,
            &mut r3,
            Some(&server_opt)
        ));
        assert!(
            r3.len() < full_response.len(),
            "slipped response must be much smaller than full TXT answer"
        );
        let d3 = Message::decode(&r3).unwrap();
        assert!(d3.header.tc, "slipped response must set TC=1");
        assert_eq!(d3.header.id, 0x5119);
        assert_eq!(d3.questions.len(), 1);
        assert_eq!(d3.questions[0].name, qname);
        assert!(d3.answers.is_empty());
        assert!(d3.authority.is_empty());
        assert!(d3.additional.is_empty());
        let opt = d3.edns.expect("slipped EDNS response must retain OPT");
        assert!(opt.dnssec_ok);

        assert_eq!(telemetry.query_path_count(QueryPath::RrlDropped), 1);
        assert_eq!(telemetry.query_path_count(QueryPath::RrlSlipped), 1);
    }
}
