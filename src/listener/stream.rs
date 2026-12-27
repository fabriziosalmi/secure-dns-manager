//! One client connection of the DNS over TCP and DNS over TLS listeners.
//!
//! Queries that a client pipelines are processed concurrently and answered as
//! soon as each answer is ready (RFC 7766 §§6.2.1.1, 7; RFC 7858 §3.3).

use super::StreamContext;
use crate::protocol::opcode::Opcode;
use crate::telemetry::{QueryPath, RcodeClass, Transport};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

/// Queries of one connection in progress at the same time. While it is
/// reached, the next ones wait in the socket buffers.
const MAX_CONCURRENT_QUERIES: usize = 32;

/// How long an idle connection stays open while the listener or the process
/// has no place for another one (RFC 7766 §6.2.3).
const IDLE_TIMEOUT_WHEN_FULL: Duration = Duration::from_secs(1);

/// What differs between the transports.
pub(super) struct StreamProfile {
    pub name: &'static str,
    pub log_name: &'static str,
    pub transport: Transport,
    /// How long a connection without queries in progress stays open.
    pub idle_timeout: Duration,
    /// For the rest of a message after its length field.
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub query_timeout: Duration,
}

/// The connection's peer, and what its idle timeout depends on.
#[derive(Clone)]
pub(super) struct StreamPeer {
    pub src: SocketAddr,
    pub recursion_allowed: bool,
    pub listener_budget: Arc<Semaphore>,
    pub shutdown: watch::Receiver<bool>,
}

struct Reply {
    query: Vec<u8>,
    started: Instant,
    messages: Vec<Vec<u8>>,
    /// An RPZ Drop action: no answer, and the connection ends.
    dropped: bool,
    exclusive: bool,
}

/// Serve a connection until the client closes it, it is idle or it fails.
pub(super) async fn serve_connection<S>(
    stream: S,
    ctx: Arc<StreamContext>,
    peer: StreamPeer,
    profile: &'static StreamProfile,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut queries = JoinSet::new();
    let mut exclusive = false;
    let result = serve_queries(
        reader,
        &mut writer,
        &mut queries,
        &mut exclusive,
        ctx,
        peer,
        profile,
    )
    .await;
    // The client may be gone, but an update that has begun is completed.
    while exclusive && let Some(reply) = queries.join_next().await {
        exclusive = reply.is_ok_and(|reply| !reply.exclusive);
    }
    // RFC 7858 §3.4: over TLS this sends close_notify before the FIN.
    let _ = tokio::time::timeout(profile.write_timeout, writer.shutdown()).await;
    result
}

/// `exclusive` is set while the message in progress is one that the next has to
/// wait for, see [`is_exclusive`].
async fn serve_queries<R, W>(
    reader: R,
    writer: &mut W,
    queries: &mut JoinSet<Reply>,
    exclusive: &mut bool,
    ctx: Arc<StreamContext>,
    peer: StreamPeer,
    profile: &'static StreamProfile,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Dropped by the caller, which aborts the queries of a lost client.
    let mut reading = true;
    let mut idle_since = tokio::time::Instant::now();
    // The same read goes on while answers are sent, so no octet is lost.
    let read = next_message(reader, profile);
    tokio::pin!(read);

    while reading || !queries.is_empty() {
        tokio::select! {
            biased;
            Some(reply) = queries.join_next() => {
                let reply = reply?;
                *exclusive &= !reply.exclusive;
                reading &= !reply.dropped;
                send_reply(writer, &ctx, &peer, profile, reply).await?;
                idle_since = tokio::time::Instant::now();
            }
            (reader, message) = &mut read,
                if reading && !*exclusive && queries.len() < MAX_CONCURRENT_QUERIES =>
            {
                let Some(query) = message? else {
                    // The client sends no more, but may still read answers.
                    reading = false;
                    continue;
                };
                read.set(next_message(reader, profile));
                idle_since = tokio::time::Instant::now();
                if !ctx.rate_limiter.check(peer.src.ip()) {
                    ctx.telemetry.record_query_path(QueryPath::RateLimited);
                    reading = false;
                    continue;
                }
                // A response (QR=1) is never answered. The connection stays
                // for the queries that follow it.
                if super::is_dns_response(&query) {
                    continue;
                }
                *exclusive = is_exclusive(&query);
                queries.spawn(answer(query, *exclusive, ctx.clone(), peer.clone(), profile));
            }
            () = tokio::time::sleep(IDLE_TIMEOUT_WHEN_FULL.min(profile.idle_timeout)),
                if reading && queries.is_empty() =>
            {
                let full = super::streams_are_exhausted(
                    &peer.listener_budget,
                    &ctx.connection_budget,
                );
                let limit = if full {
                    IDLE_TIMEOUT_WHEN_FULL.min(profile.idle_timeout)
                } else {
                    profile.idle_timeout
                };
                reading = idle_since.elapsed() < limit;
            }
        }
    }
    Ok(())
}

/// Read one message. It hands the reader back so that it can be called again
/// without a borrow that outlives the call.
async fn next_message<R>(
    mut reader: R,
    profile: &'static StreamProfile,
) -> (R, anyhow::Result<Option<Vec<u8>>>)
where
    R: AsyncRead + Unpin,
{
    // The caller decides when the connection is idle: not while it works on a
    // query, however long that takes.
    let message = super::read_dns_stream_frame(
        &mut reader,
        Duration::MAX,
        profile.read_timeout,
        profile.name,
    )
    .await;
    (reader, message)
}

/// Updates are applied in the order in which they arrive and before any query
/// that follows them. A transfer is held in memory while it is sent, so a
/// connection gets one at a time.
fn is_exclusive(message: &[u8]) -> bool {
    let opcode = |flags: &u8| Opcode::from((flags >> 3) & 0x0f);
    message.get(2).map(opcode) == Some(Opcode::Update)
        || crate::auth::transfer::is_transfer_or_notify(message).is_some()
}

async fn answer(
    query: Vec<u8>,
    exclusive: bool,
    ctx: Arc<StreamContext>,
    peer: StreamPeer,
    profile: &'static StreamProfile,
) -> Reply {
    let started = Instant::now();
    let src = peer.src;
    let transfer = ctx.auth.as_ref().and_then(|auth| {
        crate::auth::transfer::handle_stream_transfer(
            &query,
            src.ip(),
            Some(auth),
            auth.transfer_policy(),
        )
    });
    if let Some(messages) = transfer {
        return Reply {
            query,
            started,
            messages,
            dropped: false,
            exclusive,
        };
    }

    let meta = super::ClientRequestMeta {
        client_ip: Some(src.ip()),
        is_udp: false,
        tcp_keepalive_100ms: Some(super::stream_keepalive_100ms(
            profile.idle_timeout,
            &peer.listener_budget,
            &ctx.connection_budget,
            &peer.shutdown,
        )),
    };
    let work = super::handle_update_or_query(
        &query,
        &ctx.cache,
        &ctx.resolver,
        &ctx.auth,
        &ctx.rpz,
        peer.recursion_allowed,
        Some(&ctx.telemetry),
        meta,
    );
    let timeout = super::effective_query_timeout(profile.query_timeout);
    let response = match tokio::time::timeout(timeout, work).await {
        Ok(response) => response,
        Err(_) => super::timeout_response(&query),
    };
    let dropped = response.is_empty();
    Reply {
        query,
        started,
        messages: if dropped { Vec::new() } else { vec![response] },
        dropped,
        exclusive,
    }
}

async fn send_reply<W>(
    writer: &mut W,
    ctx: &StreamContext,
    peer: &StreamPeer,
    profile: &StreamProfile,
    reply: Reply,
) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
{
    for mut message in reply.messages {
        super::limit_dns_stream_response(&mut message)?;
        super::write_dns_stream_frame(writer, &message, profile.write_timeout, profile.name)
            .await?;
        ctx.telemetry.record_query_response(
            profile.transport,
            RcodeClass::from_wire_response(&message),
            reply.started.elapsed(),
        );
        super::log_query(peer.src, &reply.query, &message, profile.log_name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::cache::CacheStore;
    use crate::protocol::header::Header;
    use crate::protocol::name::DnsName;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::{Question, RecordClass, RecordType};
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use crate::telemetry::MetricsRegistry;
    use tokio::io::{AsyncReadExt, DuplexStream};

    static SHORT: StreamProfile = StreamProfile {
        name: "test",
        log_name: "test",
        transport: Transport::Dot,
        idle_timeout: Duration::from_millis(300),
        read_timeout: Duration::from_millis(300),
        write_timeout: Duration::from_millis(300),
        query_timeout: Duration::from_millis(900),
    };

    fn message(id: u16, opcode: Opcode, qname: &str, qtype: RecordType) -> Vec<u8> {
        let message = crate::protocol::message::Message {
            header: Header {
                id,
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
        }
        .encode();
        let mut frame = (message.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&message);
        frame
    }

    /// Serves `fast.test.` itself and asks a silent upstream for the rest.
    async fn serve() -> (
        DuplexStream,
        tokio::task::JoinHandle<anyhow::Result<()>>,
        tokio::net::UdpSocket,
    ) {
        serve_with(&SHORT, 8).await
    }

    async fn serve_with(
        profile: &'static StreamProfile,
        free_places: usize,
    ) -> (
        DuplexStream,
        tokio::task::JoinHandle<anyhow::Result<()>>,
        tokio::net::UdpSocket,
    ) {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(
            crate::auth::zone_parser::parse_zone_str(
                "$ORIGIN fast.test.\n@ 300 IN SOA ns.fast.test. h.fast.test. 1 3600 900 604800 300\n@ 300 IN NS ns.fast.test.\nns 300 IN A 192.0.2.1\n",
                &DnsName::from_str("fast.test.").unwrap(),
            )
            .unwrap(),
        );
        let cache = CacheStore::new(16, 0, 60, 60);
        let mut resolver = crate::resolver::Resolver::new(
            cache.clone(),
            vec![silent.local_addr().unwrap()],
            16,
            crate::dnssec::DnssecValidator::new(false),
            false,
            30,
        );
        resolver.set_query_timeout(Duration::from_secs(20)).unwrap();
        let ctx = StreamContext {
            cache,
            resolver: Some(resolver),
            auth: Some(AuthEngine::new(catalog)),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(Semaphore::new(8)),
            per_source_budget: super::super::PerSourceStreamLimiter::new(8),
            telemetry: Arc::new(MetricsRegistry::new()),
        };
        let peer = StreamPeer {
            src: "127.0.0.1:5353".parse().unwrap(),
            recursion_allowed: true,
            listener_budget: Arc::new(Semaphore::new(free_places)),
            shutdown: watch::channel(false).1,
        };
        let (client, server) = tokio::io::duplex(1 << 17);
        let task = tokio::spawn(serve_connection(server, Arc::new(ctx), peer, profile));
        (client, task, silent)
    }

    /// The ID and response code of the next message.
    async fn next(client: &mut DuplexStream) -> (u16, u8) {
        let read = async {
            let len = client.read_u16().await.unwrap();
            let mut message = vec![0; len.into()];
            client.read_exact(&mut message).await.unwrap();
            message
        };
        let message = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .unwrap();
        (
            u16::from_be_bytes([message[0], message[1]]),
            message[3] & 0x0f,
        )
    }

    #[tokio::test]
    async fn a_slow_query_does_not_delay_the_ones_that_follow_it() {
        let (mut client, task, _silent) = serve().await;
        let mut queries = message(1, Opcode::Query, "slow.example.", RecordType::A);
        for id in 2..=100 {
            queries.extend(message(id, Opcode::Query, "ns.fast.test.", RecordType::A));
        }
        let started = Instant::now();
        client.write_all(&queries).await.unwrap();

        let mut ids = Vec::new();
        for _ in 2..=100 {
            let (id, rcode) = next(&mut client).await;
            assert_eq!(rcode, 0);
            ids.push(id);
        }
        ids.sort_unstable();
        assert_eq!(ids, (2..=100).collect::<Vec<u16>>());
        assert!(started.elapsed() < SHORT.query_timeout);

        // The slow one ends in a failure that the client is told about, and
        // the connection was not idle while it was in progress.
        assert_eq!(next(&mut client).await, (1, 2));
        client
            .write_all(&message(101, Opcode::Query, "ns.fast.test.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(next(&mut client).await, (101, 0));

        // Then it is idle, and closes.
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pending_answers_are_sent_after_the_client_has_sent_its_last_query() {
        let (mut client, task, _silent) = serve().await;
        client
            .write_all(&message(7, Opcode::Query, "slow.example.", RecordType::A))
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(next(&mut client).await, (7, 2));
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        task.await.unwrap().unwrap();
    }

    /// RFC 7766 §6.2.3: when no further connection would be accepted, an idle
    /// one makes place, but not before its queries are answered.
    #[tokio::test]
    async fn an_idle_connection_closes_early_when_the_listener_is_full() {
        static PATIENT: StreamProfile = StreamProfile {
            idle_timeout: Duration::from_secs(60),
            query_timeout: Duration::from_millis(2500),
            ..SHORT
        };
        for (free_places, closes) in [(0, true), (1, false)] {
            let (mut client, task, _silent) = serve_with(&PATIENT, free_places).await;
            client
                .write_all(&message(1, Opcode::Query, "slow.example.", RecordType::A))
                .await
                .unwrap();
            assert_eq!(next(&mut client).await, (1, 2));
            let mut octet = [0; 1];
            let end =
                tokio::time::timeout(IDLE_TIMEOUT_WHEN_FULL * 5 / 2, client.read(&mut octet)).await;
            assert_eq!(matches!(end, Ok(Ok(0))), closes);
            task.abort();
        }
    }

    #[test]
    fn updates_and_transfers_hold_back_the_next_message() {
        let exclusive = |opcode, qtype| is_exclusive(&message(1, opcode, "fast.test.", qtype)[2..]);
        assert!(exclusive(Opcode::Update, RecordType::SOA));
        assert!(exclusive(Opcode::Query, RecordType::from(252)));
        assert!(exclusive(Opcode::Query, RecordType::from(251)));
        assert!(!exclusive(Opcode::Query, RecordType::SOA));
        assert!(!is_exclusive(&[]));
    }
}
