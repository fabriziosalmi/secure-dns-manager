use super::StreamContext;
use super::stream_context::ActiveStreamGuard;
use crate::telemetry::{QueryPath, RcodeClass, StreamRejectScope, StreamTransport, Transport};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

/// Maximum concurrent TCP connections.
const MAX_TCP_CONNECTIONS: usize = 512;

/// Idle timeout for TCP connections waiting for the next query.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for reading a single DNS query payload after the length prefix.
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for writing a response back to the client.
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for overall query resolution.
const TCP_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Bind and listen on the DNS/TCP socket.
pub fn bind(addr: SocketAddr) -> anyhow::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        // An IPv6 wildcard socket is dual-stack by default on Linux. Set
        // IPV6_V6ONLY so the configured IPv4 and IPv6 listeners can coexist.
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(MAX_TCP_CONNECTIONS as i32)?;
    Ok(socket.into())
}

/// Serve DNS over TCP on a listener from [`bind`] using the default ceiling.
#[cfg(test)]
pub async fn serve_listener(
    listener: std::net::TcpListener,
    ctx: StreamContext,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_listener_with_max_connections(listener, ctx, shutdown, MAX_TCP_CONNECTIONS).await
}

/// Serve DNS over TCP on a listener from [`bind`] with a configurable ceiling.
pub async fn serve_listener_with_max_connections(
    listener: std::net::TcpListener,
    ctx: StreamContext,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
) -> anyhow::Result<()> {
    let max_connections = max_connections.max(1);
    let addr = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    let semaphore = Arc::new(Semaphore::new(max_connections));
    let ctx = Arc::new(ctx);
    let mut connections = JoinSet::new();
    tracing::info!(%addr, max_connections, "TCP listener bound");

    loop {
        let accepted = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            _ = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        let (stream, src) = match accepted {
            Ok(pair) => pair,
            Err(e) if super::is_resource_exhaustion(&e) => {
                tracing::warn!(%addr, error = %e, "TCP accept() failed: resource exhaustion (EMFILE/ENFILE); backing off");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(e) if super::is_transient_accept_error(&e) => {
                // Peer aborted before accept(); kernel discards the queued
                // sockaddr, so source IP is unrecoverable here. Use tcpdump
                // on the listening interface if you need to identify the client.
                tracing::debug!(%addr, error = %e, "TCP accept() aborted before peer address available (peer RST mid-handshake)");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        tracing::debug!(%src, "TCP connection accepted");
        super::configure_dns_tcp_stream(&stream);
        if !ctx.rate_limiter.check(src.ip()) {
            ctx.telemetry.record_query_path(QueryPath::RateLimited);
            drop(stream);
            continue;
        }

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Tcp, StreamRejectScope::Listener);
                tracing::debug!(%src, "TCP connection rejected: at capacity");
                drop(stream);
                continue;
            }
        };
        let process_permit = match ctx.connection_budget.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                ctx.telemetry
                    .record_stream_rejection(StreamTransport::Tcp, StreamRejectScope::Process);
                tracing::debug!(%src, "TCP connection rejected: process-wide capacity reached");
                drop(stream);
                continue;
            }
        };
        let Some(per_source_permit) = ctx.per_source_budget.try_acquire(src.ip()) else {
            ctx.telemetry
                .record_stream_rejection(StreamTransport::Tcp, StreamRejectScope::PerSource);
            tracing::debug!(%src, "TCP connection rejected: per-source capacity reached");
            drop(stream);
            continue;
        };

        let ctx = ctx.clone();
        let recursion_allowed = ctx.acl.is_allowed(src.ip());
        let (listener_budget, shutdown) = (semaphore.clone(), shutdown.clone());
        connections.spawn(async move {
            let _permits = (permit, process_permit, per_source_permit); // held until task completes
            let _active = ActiveStreamGuard::new(ctx.telemetry.clone(), StreamTransport::Tcp);
            if let Err(e) = handle_connection_inner(
                stream,
                &ctx,
                recursion_allowed,
                src,
                &listener_budget,
                &shutdown,
            )
            .await
            {
                tracing::debug!(%src, error = %e, "TCP connection error");
            }
        });
    }

    // Stop accepting new connections, then drain accepted clients. The
    // server coordinator applies a shared, finite deadline to this listener.
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn handle_connection_inner(
    mut stream: tokio::net::TcpStream,
    ctx: &StreamContext,
    recursion_allowed: bool,
    src: SocketAddr,
    listener_budget: &Semaphore,
    shutdown: &watch::Receiver<bool>,
) -> anyhow::Result<()> {
    loop {
        // Per-query rate limit check
        if !ctx.rate_limiter.check(src.ip()) {
            ctx.telemetry.record_query_path(QueryPath::RateLimited);
            // Rate limited — close connection
            return Ok(());
        }

        let Some(buf) =
            super::read_dns_stream_frame(&mut stream, TCP_IDLE_TIMEOUT, TCP_READ_TIMEOUT, "TCP")
                .await?
        else {
            return Ok(());
        };

        // A response (QR=1) is never answered. Skip the frame and keep the
        // connection for the queries that follow it.
        if super::is_dns_response(&buf) {
            continue;
        }

        let started = Instant::now();
        if let Some(auth) = ctx.auth.as_ref()
            && let Some(frames) = crate::auth::transfer::handle_stream_transfer(
                &buf,
                src.ip(),
                Some(auth),
                auth.transfer_policy(),
            )
        {
            for mut frame in frames {
                super::limit_dns_stream_response(&mut frame)?;
                super::write_dns_stream_frame(&mut stream, &frame, TCP_WRITE_TIMEOUT, "TCP")
                    .await?;
                ctx.telemetry.record_query_response(
                    Transport::Tcp,
                    RcodeClass::from_wire_response(&frame),
                    started.elapsed(),
                );
                super::log_query(src, &buf, &frame, "tcp");
            }
            continue;
        }
        let req_meta = super::ClientRequestMeta {
            client_ip: Some(src.ip()),
            is_udp: false,
            tcp_keepalive_100ms: Some(super::stream_keepalive_100ms(
                TCP_IDLE_TIMEOUT,
                listener_budget,
                &ctx.connection_budget,
                shutdown,
            )),
        };
        let mut response = match tokio::time::timeout(
            super::effective_query_timeout(TCP_QUERY_TIMEOUT),
            super::handle_update_or_query(
                &buf,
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
            Ok(resp) => resp,
            Err(_) => {
                tracing::debug!("TCP query resolution timed out");
                continue; // Skip this query, wait for next
            }
        };

        // Empty response = RPZ Drop — close connection silently
        if response.is_empty() {
            return Ok(());
        }

        super::limit_dns_stream_response(&mut response)?;
        super::write_dns_stream_frame(&mut stream, &response, TCP_WRITE_TIMEOUT, "TCP").await?;

        ctx.telemetry.record_query_response(
            Transport::Tcp,
            RcodeClass::from_wire_response(&response),
            started.elapsed(),
        );
        super::log_query(src, &buf, &response, "tcp");
    }
}

#[cfg(test)]
mod shutdown_tests {
    use crate::cache::CacheStore;
    use crate::listener::StreamContext;
    use crate::rpz::RpzEngine;
    use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio::sync::watch;

    fn maximum_dns_tcp_query() -> Vec<u8> {
        // A valid 65535-octet query: root/A/IN question and an OPT RR with
        // one unknown EDNS option filling the remaining frame.
        let mut wire = vec![0x50, 0x01, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        wire.extend_from_slice(&[0, 0, 1, 0, 1]);
        wire.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0xff, 0xe3]);
        // OPT RDLENGTH is 65507, including the 4-octet option header.
        wire.extend_from_slice(&[0xfd, 0xe8, 0xff, 0xdf]); // private option 65000
        wire.resize(65535, 0);
        assert_eq!(wire.len(), u16::MAX as usize);
        wire
    }

    #[tokio::test]
    async fn accepts_maximum_dns_tcp_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: std::sync::Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));
        let mut client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("listener should bind");

        client.write_u16(u16::MAX).await.unwrap();
        client.write_all(&maximum_dns_tcp_query()).await.unwrap();
        let response_len = tokio::time::timeout(Duration::from_secs(2), client.read_u16())
            .await
            .expect("server should answer a maximum-size frame")
            .expect("response frame length should be readable");
        assert!(response_len > 0);
        let mut response = vec![0; response_len as usize];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..2], &[0x50, 0x01]);
        assert_ne!(response[2] & 0x80, 0, "response QR bit must be set");

        shutdown_tx.send(true).unwrap();
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn accepts_dns_tcp_frame_fragmented_at_every_payload_boundary() {
        use crate::protocol::{message::Message, record::RecordType};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: std::sync::Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));
        let wire = [
            0x51, 0x23, 0x01, 0x00, // ID, standard query flags
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // section counts
            0x00, 0x00, 0x01, 0x00, 0x01, // root A IN question
        ];

        for split in 0..=wire.len() {
            let mut client = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match TcpStream::connect(addr).await {
                        Ok(stream) => break stream,
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            })
            .await
            .expect("listener should bind");
            client.set_nodelay(true).unwrap();

            // Fragment both the length prefix and the DNS payload. A short
            // delay between writes gives the peer an opportunity to observe
            // each boundary; TCP itself may still coalesce segments.
            client.write_all(&[0]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
            client.write_all(&[wire.len() as u8]).await.unwrap();
            client.write_all(&wire[..split]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
            client.write_all(&wire[split..]).await.unwrap();

            let response_len = tokio::time::timeout(Duration::from_secs(2), client.read_u16())
                .await
                .expect("fragmented query should receive a response")
                .expect("response frame length should be readable");
            let mut response = vec![0; response_len as usize];
            client.read_exact(&mut response).await.unwrap();
            let decoded = Message::decode(&response).unwrap();
            assert_eq!(decoded.header.id, 0x5123, "split={split}");
            assert!(decoded.header.qr, "split={split}");
            assert_eq!(decoded.questions.len(), 1, "split={split}");
            assert_eq!(decoded.questions[0].qtype, RecordType::A);
            drop(client);
        }

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn rfc1034_authoritative_answer_follows_an_in_zone_cname_on_the_tcp_wire() {
        use crate::auth::{catalog::ZoneCatalog, engine::AuthEngine, zone_parser::parse_zone_str};
        use crate::protocol::{
            message::Message, name::DnsName, rcode::Rcode, rdata::RData, record::RecordType,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The measured defect: www.shop.example.test. CNAME shop.example.test.
        // with an apex A answered only the CNAME.
        let origin = DnsName::from_str("shop.example.test.").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ SOA ns.shop.example.test. hostmaster.shop.example.test. 1 3600 900 604800 60\n@ NS ns.shop.example.test.\nns A 192.0.2.53\n@ A 192.0.2.10\nwww CNAME shop.example.test.\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: Some(AuthEngine::new(catalog)),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: std::sync::Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));
        let mut query = vec![
            0x4c, 0x01, 0x00, 0x00, // ID, RD=0 (dig +norec)
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        DnsName::from_str("www.shop.example.test.")
            .unwrap()
            .encode(&mut query);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let mut client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("listener should bind");
        client.write_u16(query.len() as u16).await.unwrap();
        client.write_all(&query).await.unwrap();
        let response_len = tokio::time::timeout(Duration::from_secs(2), client.read_u16())
            .await
            .expect("the authoritative query should receive a response")
            .unwrap();
        let mut response = vec![0; response_len as usize];
        client.read_exact(&mut response).await.unwrap();
        let decoded = Message::decode(&response).unwrap();

        assert_eq!(decoded.header.id, 0x4c01);
        assert!(decoded.header.aa);
        assert_eq!(decoded.header.rcode, Rcode::NoError);
        assert_eq!(decoded.header.an_count, 2);
        assert_eq!(
            decoded.answers[0].name.to_dotted(),
            "www.shop.example.test."
        );
        assert_eq!(decoded.answers[0].rtype, RecordType::CNAME);
        assert_eq!(
            decoded.answers[0].rdata,
            RData::CNAME(DnsName::from_str("shop.example.test.").unwrap())
        );
        assert_eq!(decoded.answers[1].name.to_dotted(), "shop.example.test.");
        assert_eq!(decoded.answers[1].rtype, RecordType::A);
        // The A RDATA octets are on the wire as the last answer's RDATA.
        let a_rdata = [192, 0, 2, 10];
        assert!(
            response
                .windows(6)
                .any(|window| window == [0, 4, 192, 0, 2, 10]),
            "the A RDATA {a_rdata:?} must follow RDLENGTH 4 on the wire"
        );

        shutdown_tx.send(true).unwrap();
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn answers_all_pipelined_dns_tcp_queries_on_the_same_connection() {
        use crate::protocol::message::Message;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: std::sync::Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));
        let mut client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("listener should bind");

        // Put four complete frames into one write before reading any reply.
        // This verifies the server consumes a pipelined stream without losing
        // a message boundary and sends one response per accepted query.
        let mut pipeline = Vec::new();
        for id in [0x1101u16, 0x2202, 0x3303, 0x4404] {
            let query = [
                (id >> 8) as u8,
                id as u8,
                0x01,
                0x00,
                0x00,
                0x01,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x01,
                0x00,
                0x01,
            ];
            pipeline.extend_from_slice(&(query.len() as u16).to_be_bytes());
            pipeline.extend_from_slice(&query);
        }
        client.write_all(&pipeline).await.unwrap();

        let mut response_ids = Vec::new();
        for _ in 0..4 {
            let response_len = tokio::time::timeout(Duration::from_secs(2), client.read_u16())
                .await
                .expect("each pipelined query should receive a response")
                .expect("response frame prefix should be readable");
            assert!(response_len >= crate::listener::HEADER_SIZE as u16);
            let mut response_wire = vec![0; response_len as usize];
            client.read_exact(&mut response_wire).await.unwrap();
            let response = Message::decode(&response_wire).expect("decode DNS response");
            assert!(response.header.qr, "response QR bit must be set");
            response_ids.push(response.header.id);
        }
        response_ids.sort_unstable();
        assert_eq!(response_ids, [0x1101, 0x2202, 0x3303, 0x4404]);

        shutdown_tx.send(true).unwrap();
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn rejects_zero_length_and_recovers_after_short_dns_tcp_messages() {
        use crate::protocol::{Rcode, message::Message};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: std::sync::Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));

        let connect = || async {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match TcpStream::connect(addr).await {
                        Ok(stream) => break stream,
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            })
            .await
            .expect("listener should accept TCP connections")
        };

        let mut zero_length_client = connect().await;
        zero_length_client.write_u16(0).await.unwrap();
        let mut byte = [0];
        let closed = tokio::time::timeout(
            Duration::from_secs(2),
            zero_length_client.read_exact(&mut byte),
        )
        .await
        .expect("zero-length frame must not hang");
        assert!(
            closed.is_err(),
            "zero-length DNS frame must close the stream"
        );

        for invalid_len in 1usize..crate::listener::HEADER_SIZE {
            let mut client = connect().await;
            let id = [0x63, invalid_len as u8];
            let mut malformed = vec![0; invalid_len];
            if invalid_len >= 2 {
                malformed[..2].copy_from_slice(&id);
            }
            client.write_u16(invalid_len as u16).await.unwrap();
            client.write_all(&malformed).await.unwrap();

            let response_len = tokio::time::timeout(Duration::from_secs(2), client.read_u16())
                .await
                .expect("short DNS message should receive FORMERR")
                .expect("FORMERR frame length should be readable");
            assert_eq!(response_len as usize, crate::listener::HEADER_SIZE);
            let mut response_wire = vec![0; response_len as usize];
            client.read_exact(&mut response_wire).await.unwrap();
            let response = Message::decode(&response_wire).expect("decode FORMERR");
            let expected_id = if invalid_len >= 2 {
                u16::from_be_bytes(id)
            } else {
                0
            };
            assert_eq!(response.header.id, expected_id);
            assert_eq!(response.header.rcode, Rcode::FormErr);

            // A malformed message must not desynchronize the next length
            // prefix on a persistent DNS/TCP connection.
            let valid_query = [
                0x51, 0x23, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x01,
            ];
            client.write_u16(valid_query.len() as u16).await.unwrap();
            client.write_all(&valid_query).await.unwrap();
            let response_len = tokio::time::timeout(Duration::from_secs(2), client.read_u16())
                .await
                .expect("valid query following a short message should receive a response")
                .expect("response frame length should be readable");
            let mut response_wire = vec![0; response_len as usize];
            client.read_exact(&mut response_wire).await.unwrap();
            let response = Message::decode(&response_wire).expect("decode following response");
            assert_eq!(response.header.id, 0x5123);
            assert!(response.header.qr);
        }

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn incomplete_tcp_payload_times_out_and_releases_process_connection_budget() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));

        let connect = || async {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match TcpStream::connect(addr).await {
                        Ok(stream) => break stream,
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            })
            .await
            .expect("TCP listener should accept clients")
        };

        let mut stalled = connect().await;
        stalled.write_u16(12).await.unwrap();
        stalled.write_all(&[0; 11]).await.unwrap();
        let mut byte = [0];
        let closed = tokio::time::timeout(Duration::from_secs(7), stalled.read(&mut byte))
            .await
            .expect("TCP read deadline should terminate the incomplete frame")
            .expect("read the peer close");
        assert_eq!(closed, 0, "the incomplete-frame connection must close");
        drop(stalled);

        let mut recovered = connect().await;
        let valid_query = [
            0x51, 0x23, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];
        recovered.write_u16(valid_query.len() as u16).await.unwrap();
        recovered.write_all(&valid_query).await.unwrap();
        let response_len = tokio::time::timeout(Duration::from_secs(2), recovered.read_u16())
            .await
            .expect("recovered client should receive a response")
            .expect("response frame prefix should be readable");
        let mut response = vec![0; response_len as usize];
        recovered.read_exact(&mut response).await.unwrap();
        let response = crate::protocol::message::Message::decode(&response).unwrap();
        assert_eq!(response.header.id, 0x5123);
        assert!(response.header.qr);

        shutdown_tx.send(true).unwrap();
        drop(recovered);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn idle_and_partial_prefix_tcp_sockets_close_and_release_process_budget() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));

        let connect = || async {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match TcpStream::connect(addr).await {
                        Ok(stream) => break stream,
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            })
            .await
            .expect("TCP listener should accept clients")
        };

        let mut idle = connect().await;
        let mut partial_prefix = connect().await;
        partial_prefix.write_all(&[0]).await.unwrap();
        let mut idle_byte = [0];
        let mut prefix_byte = [0];
        let (idle_result, prefix_result) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(12), idle.read(&mut idle_byte)),
            tokio::time::timeout(
                Duration::from_secs(12),
                partial_prefix.read(&mut prefix_byte)
            ),
        );
        assert_eq!(
            idle_result
                .expect("idle timeout should close within 12 seconds")
                .unwrap(),
            0,
            "idle socket must close without a DNS frame"
        );
        assert_eq!(
            prefix_result
                .expect("partial-prefix timeout should close within 12 seconds")
                .unwrap(),
            0,
            "one-octet length prefix must close at the idle deadline"
        );
        drop(idle);
        drop(partial_prefix);

        let mut recovered = connect().await;
        let valid_query = [
            0x51, 0x23, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];
        recovered.write_u16(valid_query.len() as u16).await.unwrap();
        recovered.write_all(&valid_query).await.unwrap();
        let response_len = tokio::time::timeout(Duration::from_secs(2), recovered.read_u16())
            .await
            .expect("recovered client should receive a response")
            .expect("response frame prefix should be readable");
        let mut response = vec![0; response_len as usize];
        recovered.read_exact(&mut response).await.unwrap();
        let response = crate::protocol::message::Message::decode(&response).unwrap();
        assert_eq!(response.header.id, 0x5123);
        assert!(response.header.qr);

        shutdown_tx.send(true).unwrap();
        drop(recovered);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn process_stream_budget_caps_connections_across_tcp_and_dot() {
        use tokio::io::AsyncReadExt;
        use tokio_rustls::TlsAcceptor;

        let configured_budget = std::sync::Arc::new(tokio::sync::Semaphore::new(
            crate::listener::MAX_DNS_STREAM_CONNECTIONS,
        ));
        assert!(
            configured_budget.available_permits() >= 512 + 256,
            "the aggregate ceiling must preserve the prior TCP and DoT limits"
        );

        #[derive(Debug)]
        struct NoCertificates;

        impl rustls::server::ResolvesServerCert for NoCertificates {
            fn resolve(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
                None
            }
        }

        let listener_one =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let listener_two =
            crate::listener::tls::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        let addr_one = listener_one.local_addr().unwrap();
        let addr_two = listener_two.local_addr().unwrap();
        let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let tls_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(std::sync::Arc::new(NoCertificates));
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(tls_config));
        let context = || StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: budget.clone(),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_one = tokio::spawn(super::serve_listener(
            listener_one,
            context(),
            shutdown_rx.clone(),
        ));
        let server_two = tokio::spawn(crate::listener::tls::serve_listener(
            listener_two,
            acceptor,
            context(),
            shutdown_rx,
        ));

        let first = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr_one).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("first TCP listener should accept a connection");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut rejected_dot = TcpStream::connect(addr_two)
            .await
            .expect("DoT listener may complete the kernel handshake before admission");
        let rejected_read = tokio::time::timeout(Duration::from_secs(1), rejected_dot.read_u8())
            .await
            .expect("over-capacity connection should be closed promptly");
        assert!(
            rejected_read.is_err(),
            "DoT must reject while the shared TCP/DoT process slot is held by TCP"
        );
        drop(rejected_dot);

        drop(first);
        tokio::time::timeout(Duration::from_secs(1), async {
            while budget.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("TCP close should release the process-wide connection slot");
        let mut recovered_dot = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr_two).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("DoT should accept after shared capacity is released");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(30), recovered_dot.read_u8())
                .await
                .is_err(),
            "recovered DoT connection should remain admitted during its TLS handshake"
        );

        tokio::time::timeout(Duration::from_secs(7), async {
            while budget.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("TLS handshake timeout should release the process-wide slot");
        assert_eq!(budget.available_permits(), 1);

        let accepted_tcp =
            tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr_one))
                .await
                .expect("TCP listener connect should complete")
                .expect("TCP listener should be reachable after the TLS timeout");
        tokio::time::timeout(Duration::from_secs(1), async {
            while budget.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("TCP listener should consume the slot released by the TLS timeout");
        drop(recovered_dot);
        drop(accepted_tcp);
        shutdown_tx.send(true).unwrap();
        for server in [server_one, server_two] {
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .expect("TCP listener should shut down")
                .expect("TCP listener task should join")
                .expect("TCP listener should shut down cleanly");
        }
    }

    #[tokio::test]
    async fn shutdown_stops_accepting_and_drains_open_connection() {
        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();

        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: std::sync::Arc::new(
                crate::listener::PerSourceStreamLimiter::default(),
            ),
            telemetry: std::sync::Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));
        let client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("listener should bind");

        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!server.is_finished(), "open connection should be draining");

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should finish after connection closes")
            .expect("listener task should join")
            .expect("listener should shut down cleanly");

        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn per_source_stream_budget_caps_single_ip_and_releases_on_close() {
        use tokio::io::AsyncReadExt;

        assert_eq!(
            crate::listener::PerSourceStreamLimiter::default().max_per_ip(),
            crate::config::DEFAULT_TCP_MAX_CONNECTIONS_PER_IP
        );

        let listener =
            super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let telemetry = std::sync::Arc::new(crate::telemetry::MetricsRegistry::new());
        let per_source = crate::listener::PerSourceStreamLimiter::new(2);
        let ctx = StreamContext {
            cache: CacheStore::new(32, 60, 86400, 60),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::listener::MAX_DNS_STREAM_CONNECTIONS,
            )),
            per_source_budget: per_source.clone(),
            telemetry: telemetry.clone(),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(super::serve_listener(listener, ctx, shutdown_rx));

        let c1 = TcpStream::connect(addr).await.unwrap();
        let c2 = TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while per_source.active_for(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("two connections from 127.0.0.1 should be admitted");

        let mut c3 = TcpStream::connect(addr).await.unwrap();
        let rejected = tokio::time::timeout(Duration::from_secs(1), c3.read_u8())
            .await
            .expect("third connection above per-source cap should close promptly");
        assert!(
            rejected.is_err(),
            "third simultaneous TCP stream from the same IP must be rejected"
        );
        drop(c3);

        // Another IP must remain unaffected when 127.0.0.1 is saturated.
        let other_ip = std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        assert!(
            per_source.try_acquire(other_ip).is_some(),
            "per-source saturation on one IP must not starve another source IP"
        );

        drop(c1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while per_source.active_for(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("closing a stream must release its per-source slot");

        let c4 = TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while per_source.active_for(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("new connection should be admitted after slot release");

        drop(c2);
        drop(c4);
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("listener should shut down")
            .unwrap()
            .unwrap();
    }

    /// WIRE-001 (RFC 7766 §§5, 6.2.1–6.2.4, 7, 8 + RFC 1035 §§4.2.1–4.2.2):
    /// Explicit negative-input, truncation, pipelining, fragmented-read, and
    /// partial-frame timeout matrix executed independently for EVERY supported
    /// server mode (`authoritative`, `resolver`, `both`) on both UDP and TCP.
    #[tokio::test]
    async fn wire001_all_server_modes_udp_tcp_negative_input_truncation_and_timeout_matrix() {
        use crate::auth::{AuthEngine, ZoneCatalog};
        use crate::dnssec::DnssecValidator;
        use crate::protocol::header::Header;
        use crate::protocol::message::Message;
        use crate::protocol::name::DnsName;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
        use crate::resolver::Resolver;
        use crate::security::rrl::ResponseRateLimiter;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UdpSocket;

        async fn spawn_upstream_mock() -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let sock = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
            let addr = sock.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    let Ok(req) = Message::decode(&buf[..len]) else {
                        continue;
                    };
                    let q = &req.questions[0];
                    let mut resp = Message {
                        header: Header {
                            id: req.header.id,
                            qr: true,
                            opcode: req.header.opcode,
                            aa: false,
                            tc: false,
                            rd: req.header.rd,
                            ra: true,
                            ad: false,
                            cd: req.header.cd,
                            rcode: Rcode::NoError,
                            qd_count: 1,
                            an_count: 0,
                            ns_count: 0,
                            ar_count: 0,
                        },
                        questions: req.questions.clone(),
                        answers: Vec::new(),
                        authority: Vec::new(),
                        additional: Vec::new(),
                        edns: None,
                    };
                    if q.name.to_dotted() == "big.remote.test." {
                        for i in 0..6u8 {
                            resp.answers.push(ResourceRecord {
                                name: q.name.clone(),
                                rtype: RecordType::TXT,
                                rclass: RecordClass::IN,
                                ttl: 60,
                                rdata: RData::TXT(vec![vec![b'x'; 130], vec![b'0' + (i % 10); 20]]),
                            });
                        }
                    } else {
                        resp.answers.push(ResourceRecord {
                            name: q.name.clone(),
                            rtype: RecordType::A,
                            rclass: RecordClass::IN,
                            ttl: 60,
                            rdata: RData::A(Ipv4Addr::new(198, 51, 100, 42)),
                        });
                    }
                    resp.header.an_count = resp.answers.len() as u16;
                    let wire = resp.encode();
                    let _ = sock.send_to(&wire, peer).await;
                }
            });
            (addr, task)
        }

        fn build_auth_engine() -> AuthEngine {
            let origin = DnsName::from_str("local.test").unwrap();
            let mut text = String::from(
                "$TTL 300\n@ SOA ns.local.test. hostmaster.local.test. 1 3600 900 604800 300\n@ NS ns.local.test.\nns A 192.0.2.1\nsmall A 192.0.2.10\n",
            );
            for i in 0..18 {
                let payload = "a".repeat(200);
                text.push_str(&format!("big TXT \"{payload}-{i}\"\n"));
            }
            let zone = crate::auth::zone_parser::parse_zone_str(&text, &origin).unwrap();
            let catalog = ZoneCatalog::new();
            catalog.insert(zone);
            AuthEngine::new(catalog)
        }

        fn make_query(id: u16, qname: &str, qtype: RecordType) -> Vec<u8> {
            let msg = Message {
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
                    name: DnsName::from_str(qname).unwrap(),
                    qtype,
                    qclass: RecordClass::IN,
                }],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            };
            msg.encode()
        }

        async fn read_tcp_frame(stream: &mut TcpStream) -> Message {
            let len = tokio::time::timeout(Duration::from_secs(3), stream.read_u16())
                .await
                .expect("TCP response length should arrive")
                .expect("TCP response length should read") as usize;
            let mut body = vec![0u8; len];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut body))
                .await
                .expect("TCP response body should arrive")
                .expect("TCP response body should read");
            Message::decode(&body).expect("TCP response must decode")
        }

        async fn verify_mode(
            mode_label: &'static str,
            auth: Option<AuthEngine>,
            resolver: Option<Resolver>,
            small_qname: &'static str,
            big_qname: &'static str,
            expected_ra: bool,
        ) {
            let cache = CacheStore::new(64, 0, 3600, 60);
            let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
            let telemetry = std::sync::Arc::new(crate::telemetry::MetricsRegistry::new());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let udp_sockets = crate::listener::udp::bind(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                0,
            )))
            .unwrap();
            let udp_addr = udp_sockets.local_addr().unwrap();
            let udp_ctx = crate::listener::udp::UdpListenerContext {
                cache: cache.clone(),
                resolver: resolver.clone(),
                auth: auth.clone(),
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                rrl: ResponseRateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                inflight: std::sync::Arc::new(tokio::sync::Semaphore::new(64)),
                telemetry: telemetry.clone(),
            };
            let udp_task = tokio::spawn(crate::listener::udp::serve_sockets(
                udp_sockets,
                udp_ctx,
                shutdown_rx.clone(),
            ));

            let tcp_listener =
                super::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();
            let tcp_ctx = StreamContext {
                cache,
                resolver,
                auth,
                rpz: RpzEngine::new(),
                rate_limiter: RateLimiter::new(0),
                acl: RecursionAcl::allow_all_for_test(),
                connection_budget: budget.clone(),
                per_source_budget: std::sync::Arc::new(
                    crate::listener::PerSourceStreamLimiter::default(),
                ),
                telemetry,
            };
            let tcp_task = tokio::spawn(super::serve_listener(tcp_listener, tcp_ctx, shutdown_rx));

            // 1. UDP valid query + RA discipline for this mode.
            let client_udp =
                UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .unwrap();
            let q_small = make_query(0x1101, small_qname, RecordType::A);
            client_udp.send_to(&q_small, udp_addr).await.unwrap();
            let mut buf = [0u8; 4096];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("{mode_label}: UDP small query timed out"))
                    .unwrap();
            let resp_small = Message::decode(&buf[..n]).unwrap();
            assert_eq!(resp_small.header.id, 0x1101, "{mode_label}: UDP ID");
            assert_eq!(
                resp_small.header.rcode,
                Rcode::NoError,
                "{mode_label}: UDP small"
            );
            assert_eq!(resp_small.header.ra, expected_ra, "{mode_label}: UDP RA");

            // 2. UDP negative input: malformed truncated question -> FORMERR.
            let malformed = [
                0x11, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, b'a',
                b'b',
            ];
            client_udp.send_to(&malformed, udp_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("{mode_label}: UDP malformed query timed out"))
                    .unwrap();
            let formerr = Message::decode(&buf[..n]).unwrap();
            assert_eq!(formerr.header.id, 0x1102, "{mode_label}: FORMERR ID");
            assert_eq!(
                formerr.header.rcode,
                Rcode::FormErr,
                "{mode_label}: UDP FORMERR"
            );

            // 3. UDP negative input: QR=1 packet must be silently dropped.
            let mut qr1 = make_query(0x1103, small_qname, RecordType::A);
            qr1[2] |= 0x80;
            client_udp.send_to(&qr1, udp_addr).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(80), client_udp.recv_from(&mut buf))
                    .await
                    .is_err(),
                "{mode_label}: UDP listener must never answer a QR=1 message"
            );

            // 4. UDP truncation (512-byte legacy payload -> TC=1) + TCP full untruncated retry.
            let q_big = make_query(0x1104, big_qname, RecordType::TXT);
            client_udp.send_to(&q_big, udp_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("{mode_label}: UDP big query timed out"))
                    .unwrap();
            let udp_tc = Message::decode(&buf[..n]).unwrap();
            assert!(
                udp_tc.header.tc,
                "{mode_label}: oversized UDP answer must set TC=1"
            );
            assert!(
                n <= 512,
                "{mode_label}: legacy UDP response must stay <= 512 bytes"
            );

            // 5. TCP fragmented 2-octet prefix/body + pipelined queries on the same connection (RFC 7766 §§6.2.1, 8).
            let mut tcp = TcpStream::connect(tcp_addr).await.unwrap();
            let frame_big_len = (q_big.len() as u16).to_be_bytes();
            tcp.write_all(&frame_big_len[..1]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            tcp.write_all(&frame_big_len[1..]).await.unwrap();
            tcp.write_all(&q_big[..6]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            tcp.write_all(&q_big[6..]).await.unwrap();

            // Pipeline a second query immediately on the same TCP stream.
            let q_pipe = make_query(0x1105, small_qname, RecordType::A);
            let mut pipe_frame = Vec::with_capacity(2 + q_pipe.len());
            pipe_frame.extend_from_slice(&(q_pipe.len() as u16).to_be_bytes());
            pipe_frame.extend_from_slice(&q_pipe);
            tcp.write_all(&pipe_frame).await.unwrap();

            let r1 = read_tcp_frame(&mut tcp).await;
            let r2 = read_tcp_frame(&mut tcp).await;
            let mut by_id =
                std::collections::HashMap::from([(r1.header.id, r1), (r2.header.id, r2)]);
            let tcp_big = by_id.remove(&0x1104).expect("pipelined big response");
            let tcp_small = by_id.remove(&0x1105).expect("pipelined small response");
            assert!(
                !tcp_big.header.tc,
                "{mode_label}: TCP retry must not be truncated"
            );
            assert!(
                tcp_big.answers.len() >= 6,
                "{mode_label}: TCP retry must carry full RRset"
            );
            assert_eq!(
                tcp_small.header.rcode,
                Rcode::NoError,
                "{mode_label}: TCP pipelined small"
            );
            drop(tcp);

            // 6. TCP negative input: zero-length frame closes connection cleanly.
            let mut zero_conn = TcpStream::connect(tcp_addr).await.unwrap();
            zero_conn.write_all(&[0, 0]).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_secs(2), zero_conn.read_u8())
                    .await
                    .expect("zero-length TCP frame should close")
                    .is_err(),
                "{mode_label}: zero-length TCP frame must close stream"
            );
            drop(zero_conn);

            // 7. TCP frame-read timeout on partial payload closes stream and releases connection budget.
            let mut slow_conn = TcpStream::connect(tcp_addr).await.unwrap();
            slow_conn
                .write_all(&[0x00, 0x20, 0x11, 0x06])
                .await
                .unwrap();
            let timeout_res = tokio::time::timeout(Duration::from_secs(7), slow_conn.read_u8())
                .await
                .unwrap_or_else(|_| panic!("{mode_label}: partial TCP payload must time out"));
            assert!(
                timeout_res.is_err(),
                "{mode_label}: partial TCP payload must be closed on frame timeout"
            );
            drop(slow_conn);

            tokio::time::timeout(Duration::from_secs(2), async {
                while budget.available_permits() != 4 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!("{mode_label}: connection budget must recover after timeout")
            });

            shutdown_tx.send(true).unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), udp_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), tcp_task).await;
        }

        let (upstream_addr, upstream_task) = spawn_upstream_mock().await;
        let auth = build_auth_engine();
        let make_resolver = || {
            Resolver::new(
                CacheStore::new(64, 0, 3600, 60),
                vec![upstream_addr],
                8,
                DnssecValidator::new(false),
                false,
                30,
            )
        };

        // Run all 3 server modes concurrently so the 5s TCP partial-frame timeouts overlap.
        tokio::join!(
            verify_mode(
                "authoritative",
                Some(auth.clone()),
                None,
                "small.local.test.",
                "big.local.test.",
                false,
            ),
            verify_mode(
                "resolver",
                None,
                Some(make_resolver()),
                "small.remote.test.",
                "big.remote.test.",
                true,
            ),
            verify_mode(
                "both",
                Some(auth),
                Some(make_resolver()),
                "small.local.test.",
                "big.remote.test.",
                true,
            ),
        );
        upstream_task.abort();
    }
}
