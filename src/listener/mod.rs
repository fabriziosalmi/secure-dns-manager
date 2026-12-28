pub mod doh;
pub mod doq;
mod stream;
#[cfg(test)]
mod stream_acl_tests;
mod stream_context;
pub mod tcp;
pub mod tls;
#[cfg(test)]
mod truncation_tests;
pub mod udp;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub mod udp_batch;

pub(crate) use stream_context::MAX_DNS_STREAM_CONNECTIONS;
pub use stream_context::{PerSourceStreamLimiter, StreamContext};

use crate::auth::engine::{AuthEngine, AuthResult};
use crate::cache::CacheStore;
use crate::cache::entry::CacheKey;
use crate::protocol::cookie::CookieValidation;
use crate::protocol::edns::{self, EdeCode, EdnsOpt, EdnsOption, MIN_UDP_PAYLOAD_SIZE};
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{Question, RecordClass, RecordType};
use crate::resolver::Resolver;
use crate::resolver::recursive::set_compact_denial_rcode;
use crate::rpz::RpzEngine;
use crate::telemetry::{CookieRequest, MetricsRegistry, QueryPath};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

/// Global flag driving per-query logging. Set once at startup from
/// `[logging].query_log`. Checked on the hot path, so keep this branch
/// predictable and allocation-free when disabled.
static QUERY_LOG_ENABLED: AtomicBool = AtomicBool::new(false);

/// Redact client IPs and QNAME subdomains in query logs by default (OPS-002).
static QUERY_LOG_REDACT: AtomicBool = AtomicBool::new(true);

/// Optional owner-only (`0600`) dedicated query-log writer channel when
/// `[logging].query_log_file` is configured. Uses a bounded non-blocking
/// channel drained by a dedicated thread so DNS worker tasks never stall on
/// disk I/O or a global mutex.
const QUERY_LOG_QUEUE_CAPACITY: usize = 4096;
static QUERY_LOG_TX: std::sync::OnceLock<std::sync::mpsc::SyncSender<String>> =
    std::sync::OnceLock::new();

/// Optional operator-configurable ceiling on a single query's resolution.
/// 0 = unset → listeners fall back to their per-transport defaults. Set
/// once at startup; read once per query via `Ordering::Relaxed` — cheaper
/// than reloading config on every packet.
static QUERY_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);

pub fn set_query_log_enabled(enabled: bool) {
    QUERY_LOG_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn set_query_log_redact(enabled: bool) {
    QUERY_LOG_REDACT.store(enabled, Ordering::Relaxed);
}

pub fn set_query_log_file(mut file: std::fs::File) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(QUERY_LOG_QUEUE_CAPACITY);
    if QUERY_LOG_TX.set(tx).is_err() {
        return;
    }
    let spawn_res = std::thread::Builder::new()
        .name("rdns-query-log".into())
        .spawn(move || {
            use std::io::Write;
            while let Ok(line) = rx.recv() {
                if let Err(err) = file.write_all(line.as_bytes()) {
                    tracing::warn!(error = %err, "query log write failed");
                }
            }
            let _ = file.flush();
        });
    if let Err(err) = spawn_res {
        tracing::error!(error = %err, "failed to spawn dedicated query-log writer thread");
    }
}

pub fn set_query_timeout_ms(ms: u64) {
    QUERY_TIMEOUT_MS.store(ms, Ordering::Relaxed);
}

/// Resolve the effective query timeout for a listener, honoring the
/// operator override when set and otherwise returning the transport
/// default. Called once per query — branch-light and allocation-free.
#[inline]
pub(crate) fn effective_query_timeout(default: Duration) -> Duration {
    let override_ms = QUERY_TIMEOUT_MS.load(Ordering::Relaxed);
    if override_ms == 0 {
        default
    } else {
        Duration::from_millis(override_ms)
    }
}

/// How long an update may wait for the primary of a secondary zone. A little
/// less than the listener waits, so that the client gets SERVFAIL (RFC 2136
/// §2.2) and not silence.
fn forward_budget(is_udp: bool) -> Duration {
    let limit = if is_udp {
        udp::UDP_QUERY_TIMEOUT
    } else {
        tcp::TCP_QUERY_TIMEOUT.min(tls::DOT_QUERY_TIMEOUT)
    };
    effective_query_timeout(limit) * 9 / 10
}

/// Read one framed DNS message from a stream shared by DNS/TCP and DoT.
///
/// Both transports use the RFC 7766 two-octet length prefix. Keep prefix,
/// zero-length, partial-payload, and timeout behavior in one implementation
/// so the plaintext and TLS listeners cannot drift apart.
pub(crate) async fn read_dns_stream_frame<R>(
    stream: &mut R,
    idle_timeout: Duration,
    read_timeout: Duration,
    transport: &'static str,
) -> anyhow::Result<Option<Vec<u8>>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let len = match tokio::time::timeout(idle_timeout, stream.read_u16()).await {
        Ok(Ok(len)) => len as usize,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => return Ok(None),
    };

    // RFC 7766 frames a DNS message, whose fixed header is 12 octets.
    // A zero-length frame is invalid and terminates this stream without an
    // attempt to decode an empty DNS message.
    if len == 0 {
        return Ok(None);
    }

    // The u16 prefix bounds allocation to the protocol maximum of 65535.
    let mut message = vec![0; len];
    match tokio::time::timeout(read_timeout, stream.read_exact(&mut message)).await {
        Ok(Ok(_)) => Ok(Some(message)),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => anyhow::bail!("{transport} read timeout"),
    }
}

/// Configure an accepted DNS stream socket for low-latency request/response traffic.
///
/// Disables Nagle's algorithm (`TCP_NODELAY`) so short DNS/TCP and DoT frames
/// are transmitted immediately instead of stalling on delayed ACKs (RFC 7766 §6.2).
pub(crate) fn configure_dns_tcp_stream(stream: &tokio::net::TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(error = %error, "failed to set TCP_NODELAY on DNS stream socket");
    }
}

/// Write one RFC 7766 length-prefixed DNS message in a single contiguous buffer.
///
/// Coalescing the two-octet length prefix with the payload avoids splitting one
/// DNS reply across two TCP segments (preventing Nagle + Delayed ACK stalls) and
/// emits a single TLS application-data record per DoT reply instead of two.
pub(crate) async fn write_dns_stream_frame<W>(
    stream: &mut W,
    response: &[u8],
    write_timeout: Duration,
    transport: &'static str,
) -> anyhow::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let frame_len = u16::try_from(response.len())?;
    let mut frame = Vec::with_capacity(2 + response.len());
    frame.extend_from_slice(&frame_len.to_be_bytes());
    frame.extend_from_slice(response);

    match tokio::time::timeout(write_timeout, async {
        stream.write_all(&frame).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => anyhow::bail!("{transport} write timeout"),
    }
}

/// `AsyncRead + AsyncWrite` adapter that enforces an upper bound on any stalled
/// write, flush, or shutdown operation so a slow-reading HTTP/1.1 peer cannot
/// permanently pin listener/process connection permits while TCP send buffers
/// remain full.
pub(crate) struct WriteTimeoutIo<T> {
    inner: T,
    timeout: Duration,
    deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<T> WriteTimeoutIo<T> {
    pub(crate) fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            deadline: None,
        }
    }

    fn poll_write_op<R>(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        op: impl FnOnce(
            std::pin::Pin<&mut T>,
            &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<R>>,
    ) -> std::task::Poll<std::io::Result<R>>
    where
        T: Unpin,
    {
        use std::future::Future;
        use std::task::Poll;

        let this = self.get_mut();
        match op(std::pin::Pin::new(&mut this.inner), cx) {
            Poll::Ready(res) => {
                this.deadline = None;
                Poll::Ready(res)
            }
            Poll::Pending => {
                let sleep = this
                    .deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.timeout)));
                if sleep.as_mut().poll(cx).is_ready() {
                    this.deadline = None;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "HTTP response write timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteTimeoutIo<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteTimeoutIo<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.poll_write_op(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_write_op(cx, |inner, cx| inner.poll_flush(cx))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_write_op(cx, |inner, cx| inner.poll_shutdown(cx))
    }
}

#[cfg(test)]
mod shared_stream_frame_tests {
    use super::{CacheStore, HEADER_SIZE, Rcode, read_dns_stream_frame};
    use crate::protocol::message::Message;
    use crate::rpz::RpzEngine;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn shared_tcp_and_dot_frame_reader_handles_short_and_persistent_frames() {
        let (mut writer, mut reader) = tokio::io::duplex(512);
        let valid_query = [
            0x51, 0x23, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];

        for short_len in 1usize..HEADER_SIZE {
            writer.write_u16(short_len as u16).await.unwrap();
            let mut short_message = vec![0; short_len];
            if short_len >= 2 {
                short_message[..2].copy_from_slice(&[0x64, short_len as u8]);
            }
            writer.write_all(&short_message).await.unwrap();
            writer.write_u16(valid_query.len() as u16).await.unwrap();
            writer.write_all(&valid_query).await.unwrap();

            let framed = read_dns_stream_frame(
                &mut reader,
                Duration::from_secs(1),
                Duration::from_secs(1),
                "DNS stream",
            )
            .await
            .unwrap()
            .expect("non-empty framed message");
            let malformed_response = super::handle_query(
                &framed,
                &CacheStore::new(8, 60, 3600, 30),
                &None,
                &None,
                &RpzEngine::new(),
                false,
            )
            .await;
            let malformed_response = Message::decode(&malformed_response).unwrap();
            assert_eq!(malformed_response.header.rcode, Rcode::FormErr);
            assert_eq!(
                malformed_response.header.id,
                if short_len >= 2 {
                    u16::from_be_bytes([0x64, short_len as u8])
                } else {
                    0
                }
            );

            let next_frame = read_dns_stream_frame(
                &mut reader,
                Duration::from_secs(1),
                Duration::from_secs(1),
                "DNS stream",
            )
            .await
            .unwrap()
            .expect("persistent stream must preserve the next frame boundary");
            assert_eq!(next_frame, valid_query);
        }
    }

    #[tokio::test]
    async fn shared_tcp_and_dot_frame_reader_closes_on_zero_and_times_out_partial_payloads() {
        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer.write_u16(0).await.unwrap();
        assert!(
            read_dns_stream_frame(
                &mut reader,
                Duration::from_secs(1),
                Duration::from_secs(1),
                "DNS stream",
            )
            .await
            .unwrap()
            .is_none()
        );

        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer.write_u16(12).await.unwrap();
        writer.write_all(&[0; 11]).await.unwrap();
        let error = read_dns_stream_frame(
            &mut reader,
            Duration::from_secs(1),
            Duration::from_millis(10),
            "DoT",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("DoT read timeout"));
    }

    #[tokio::test]
    async fn shared_stream_frame_reader_handles_idle_prefix_and_every_incomplete_payload_eof() {
        use tokio::io::AsyncWriteExt;

        let (_writer, mut reader) = tokio::io::duplex(32);
        assert!(
            read_dns_stream_frame(
                &mut reader,
                Duration::from_millis(10),
                Duration::from_millis(10),
                "TCP",
            )
            .await
            .unwrap()
            .is_none(),
            "an idle stream must be closed at the idle deadline"
        );

        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer.write_all(&[0]).await.unwrap();
        assert!(
            read_dns_stream_frame(
                &mut reader,
                Duration::from_millis(10),
                Duration::from_millis(10),
                "TCP",
            )
            .await
            .unwrap()
            .is_none(),
            "a one-octet length prefix must time out and close the stream"
        );

        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer.write_all(&[0]).await.unwrap();
        drop(writer);
        assert!(
            read_dns_stream_frame(
                &mut reader,
                Duration::from_secs(1),
                Duration::from_secs(1),
                "TCP",
            )
            .await
            .unwrap()
            .is_none(),
            "EOF after the first length-prefix octet must close the stream"
        );

        for available_payload_octets in 0..crate::listener::HEADER_SIZE {
            let (mut writer, mut reader) = tokio::io::duplex(32);
            writer
                .write_u16(crate::listener::HEADER_SIZE as u16)
                .await
                .unwrap();
            writer
                .write_all(&vec![0; available_payload_octets])
                .await
                .unwrap();
            drop(writer);

            let error = read_dns_stream_frame(
                &mut reader,
                Duration::from_secs(1),
                Duration::from_secs(1),
                "TCP",
            )
            .await
            .expect_err("EOF inside an advertised payload must reject the frame");
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::UnexpectedEof),
                "payload cut after {available_payload_octets} octets"
            );

            let (mut writer, mut reader) = tokio::io::duplex(32);
            writer
                .write_u16(crate::listener::HEADER_SIZE as u16)
                .await
                .unwrap();
            writer
                .write_all(&vec![0; available_payload_octets])
                .await
                .unwrap();
            let error = read_dns_stream_frame(
                &mut reader,
                Duration::from_secs(1),
                Duration::from_millis(5),
                "TCP",
            )
            .await
            .expect_err("an incomplete payload must not remain open beyond read timeout");
            assert!(
                error.to_string().contains("TCP read timeout"),
                "payload stalled after {available_payload_octets} octets: {error}"
            );
        }
    }

    #[tokio::test]
    async fn shared_stream_frame_reader_times_out_an_incomplete_length_prefix() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer.write_all(&[0]).await.unwrap();
        assert!(
            read_dns_stream_frame(
                &mut reader,
                Duration::from_millis(10),
                Duration::from_secs(1),
                "DoT",
            )
            .await
            .unwrap()
            .is_none(),
            "the second length-prefix octet must arrive before idle timeout"
        );
    }

    #[tokio::test]
    async fn shared_stream_frame_writer_coalesces_prefix_and_payload_into_one_write() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::AsyncWrite;

        struct CountingWriter {
            writes: usize,
            flushes: usize,
            buf: Vec<u8>,
        }

        impl AsyncWrite for CountingWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.writes += 1;
                self.buf.extend_from_slice(data);
                Poll::Ready(Ok(data.len()))
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let payload = [
            0x12u8, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1,
        ];
        let mut writer = CountingWriter {
            writes: 0,
            flushes: 0,
            buf: Vec::new(),
        };
        super::write_dns_stream_frame(&mut writer, &payload, Duration::from_secs(1), "TCP")
            .await
            .unwrap();

        assert_eq!(
            writer.writes, 1,
            "RFC 7766 length prefix and payload must be written in one coalesced syscall"
        );
        assert_eq!(writer.flushes, 1);
        assert_eq!(&writer.buf[..2], &(payload.len() as u16).to_be_bytes());
        assert_eq!(&writer.buf[2..], &payload);
    }

    #[tokio::test]
    async fn configure_dns_tcp_stream_enables_tcp_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client, accepted) = tokio::join!(client_fut, accept_fut);
        let _client = client.unwrap();
        let (server_stream, _) = accepted.unwrap();
        super::configure_dns_tcp_stream(&server_stream);
        assert!(
            server_stream.nodelay().unwrap(),
            "DNS stream sockets must enable TCP_NODELAY"
        );
    }
}

#[inline]
fn query_log_enabled() -> bool {
    QUERY_LOG_ENABLED.load(Ordering::Relaxed)
}

/// Mask a client IP address for privacy-preserving query logging (OPS-002):
/// IPv4 is zeroed to `/24`, IPv6 to `/48`, and ephemeral source ports are never logged.
pub(crate) fn redact_client_ip(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            let masked = std::net::Ipv6Addr::new(seg[0], seg[1], seg[2], 0, 0, 0, 0, 0);
            format!("{masked}/48")
        }
    }
}

/// Redact user-controlled subdomain labels from a QNAME (OPS-002):
/// keeps only the final two labels prefixed with `*.` when a name has more
/// than two labels, and replaces single-label or root queries with `<redacted>`.
pub(crate) fn redact_qname(name: &DnsName) -> String {
    let labels = name.labels();
    if labels.len() < 2 {
        return "<redacted>".to_string();
    }
    let tail = &labels[labels.len() - 2..];
    let suffix = tail
        .iter()
        .map(|l| l.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".");
    if labels.len() > 2 {
        format!("*.{suffix}.")
    } else {
        format!("{suffix}.")
    }
}

/// Emit one INFO line per resolved query, when `[logging].query_log = true`.
/// Redacts client IP (/24 or /48, no port) and subdomain QNAME labels by
/// default (`[logging].query_log_redact = true`, OPS-002). Writes to the
/// access-controlled (`0600`) query log file when configured, otherwise to
/// tracing target `rdns::query`.
pub(crate) fn log_query(src: SocketAddr, query: &[u8], response: &[u8], transport: &'static str) {
    if !query_log_enabled() {
        return;
    }
    let Some((name, qtype, _qclass, _id, _rd)) = parse_query_fast(query) else {
        return;
    };
    let rcode = if response.len() >= 4 {
        response[3] & 0x0F
    } else {
        0
    };
    let redacted = QUERY_LOG_REDACT.load(Ordering::Relaxed);
    let client = if redacted {
        redact_client_ip(src.ip())
    } else {
        src.ip().to_string()
    };
    let qname = if redacted {
        redact_qname(&name)
    } else {
        name.to_dotted()
    };

    if let Some(tx) = QUERY_LOG_TX.get() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = format!(
            "{{\"ts\":{ts},\"client\":{:?},\"qname\":{:?},\"qtype\":{:?},\"rcode\":{rcode},\"transport\":{:?},\"redacted\":{redacted}}}\n",
            client,
            qname,
            qtype.to_string(),
            transport
        );
        let _ = tx.try_send(line);
        return;
    }

    tracing::info!(
        target: "rdns::query",
        client = %client,
        qname = %qname,
        qtype = %qtype,
        rcode = rcode,
        transport = transport,
        redacted = redacted,
        "query"
    );
}

/// Maximum UDP response size when the client did not advertise EDNS0 —
/// RFC 1035 §2.3.4.
const LEGACY_UDP_LIMIT: usize = 512;

/// RFC 6891 §9: BADVERS is extended RCODE 16. Low 4 bits (0) go in the
/// header rcode; high 8 bits (1) go in the OPT TTL's extended-rcode byte.
const BADVERS_EXTENDED_RCODE_HI: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EdnsQueryError {
    MalformedMessage,
    MessageWithOpt { dnssec_ok: bool },
    MalformedOpt { dnssec_ok: bool },
}

impl EdnsQueryError {
    pub(crate) fn has_opt(&self) -> bool {
        matches!(
            self,
            Self::MessageWithOpt { .. } | Self::MalformedOpt { .. }
        )
    }

    pub(crate) fn dnssec_ok(&self) -> bool {
        matches!(
            self,
            Self::MessageWithOpt { dnssec_ok: true } | Self::MalformedOpt { dnssec_ok: true }
        )
    }
}

fn opt_do_bit_at(buf: &[u8], rr_offset: usize) -> bool {
    if rr_offset
        .checked_add(8)
        .filter(|end| *end <= buf.len())
        .is_none_or(|_| {
            u16::from_be_bytes([buf[rr_offset], buf[rr_offset + 1]]) != u16::from(RecordType::OPT)
        })
    {
        return false;
    }
    let ttl = u32::from_be_bytes([
        buf[rr_offset + 4],
        buf[rr_offset + 5],
        buf[rr_offset + 6],
        buf[rr_offset + 7],
    ]);
    ttl & 0x0000_8000 != 0
}

fn malformed_opt(dnssec_ok: bool) -> EdnsQueryError {
    EdnsQueryError::MalformedOpt { dnssec_ok }
}

/// Extract the client's OPT pseudo-record from a raw DNS query, if any.
///
/// Walks the question and RR sections just enough to locate records in
/// additional and validates all OPT placement and multiplicity rules. Queries
/// in the wild nearly always have qd=1, an=ns=0, and ar∈{0,1} so the walk is
/// short. Malformed packets must stay distinct from valid messages without
/// EDNS: treating a malformed OPT as absent lets the sync fast path answer it.
pub(crate) fn parse_edns_from_query(buf: &[u8]) -> Result<Option<EdnsOpt>, EdnsQueryError> {
    if buf.len() < HEADER_SIZE {
        return Err(EdnsQueryError::MalformedMessage);
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    let ns = u16::from_be_bytes([buf[8], buf[9]]);
    let ar = u16::from_be_bytes([buf[10], buf[11]]);
    let mut offset = HEADER_SIZE;
    for _ in 0..qd {
        let (_, consumed) =
            DnsName::decode(buf, offset).map_err(|_| EdnsQueryError::MalformedMessage)?;
        offset = offset
            .checked_add(consumed)
            .and_then(|pos| pos.checked_add(4))
            .filter(|end| *end <= buf.len())
            .ok_or(EdnsQueryError::MalformedMessage)?; // qtype + qclass
    }
    let mut opt = None;
    for _ in 0..(an as u32 + ns as u32) {
        let (_, consumed) =
            DnsName::decode(buf, offset).map_err(|_| EdnsQueryError::MalformedMessage)?;
        offset = offset
            .checked_add(consumed)
            .ok_or(EdnsQueryError::MalformedMessage)?;
        if offset
            .checked_add(2)
            .filter(|end| *end <= buf.len())
            .is_some_and(|_| {
                u16::from_be_bytes([buf[offset], buf[offset + 1]]) == u16::from(RecordType::OPT)
            })
        {
            return Err(malformed_opt(opt_do_bit_at(buf, offset)));
        }
        if offset
            .checked_add(10)
            .filter(|end| *end <= buf.len())
            .is_none()
        {
            return Err(EdnsQueryError::MalformedMessage);
        }
        let rtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let rdlen = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
        if rtype == u16::from(RecordType::OPT) {
            return Err(malformed_opt(opt_do_bit_at(buf, offset)));
        }
        offset = offset
            .checked_add(10)
            .and_then(|pos| pos.checked_add(rdlen))
            .filter(|end| *end <= buf.len())
            .ok_or(EdnsQueryError::MalformedMessage)?;
    }
    for _ in 0..ar {
        let (owner, consumed) =
            DnsName::decode(buf, offset).map_err(|_| EdnsQueryError::MalformedMessage)?;
        offset = offset
            .checked_add(consumed)
            .ok_or(EdnsQueryError::MalformedMessage)?;
        let has_type = offset
            .checked_add(2)
            .filter(|end| *end <= buf.len())
            .is_some();
        let rtype = if has_type {
            u16::from_be_bytes([buf[offset], buf[offset + 1]])
        } else {
            return Err(EdnsQueryError::MalformedMessage);
        };
        if offset
            .checked_add(10)
            .filter(|end| *end <= buf.len())
            .is_none()
        {
            return Err(if rtype == u16::from(RecordType::OPT) {
                malformed_opt(
                    opt_do_bit_at(buf, offset)
                        || opt
                            .as_ref()
                            .is_some_and(|existing: &EdnsOpt| existing.dnssec_ok),
                )
            } else {
                EdnsQueryError::MalformedMessage
            });
        }
        let class = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
        let ttl = u32::from_be_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]);
        let rdlen = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
        let rdata_start = offset
            .checked_add(10)
            .ok_or(EdnsQueryError::MalformedMessage)?;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(EdnsQueryError::MalformedMessage)?;
        if rdata_end > buf.len() {
            return Err(if rtype == u16::from(RecordType::OPT) {
                malformed_opt(
                    opt_do_bit_at(buf, offset)
                        || opt
                            .as_ref()
                            .is_some_and(|existing: &EdnsOpt| existing.dnssec_ok),
                )
            } else {
                EdnsQueryError::MalformedMessage
            });
        }
        if rtype == u16::from(RecordType::OPT) {
            if owner != DnsName::root() || opt.is_some() {
                return Err(malformed_opt(
                    opt_do_bit_at(buf, offset)
                        || opt
                            .as_ref()
                            .is_some_and(|existing: &EdnsOpt| existing.dnssec_ok),
                ));
            }
            opt = Some(
                EdnsOpt::from_rr_fields(class, ttl, &buf[rdata_start..rdata_end])
                    .map_err(|_| malformed_opt(ttl & 0x0000_8000 != 0))?,
            );
        }
        offset = rdata_end;
    }
    if offset != buf.len() {
        return Err(match opt {
            Some(opt) => EdnsQueryError::MessageWithOpt {
                dnssec_ok: opt.dnssec_ok,
            },
            None => EdnsQueryError::MalformedMessage,
        });
    }
    Ok(opt)
}

/// Effective UDP response size for this query: honor the client's EDNS
/// advertisement, clamped into [MIN_UDP_PAYLOAD_SIZE, server runtime size].
/// No EDNS ⇒ RFC 1035 legacy 512 B ceiling.
pub(crate) fn effective_udp_response_size(client_edns: Option<&EdnsOpt>) -> usize {
    match client_edns {
        Some(opt) => opt
            .udp_payload_size
            .max(MIN_UDP_PAYLOAD_SIZE)
            .min(edns::runtime().udp_payload_size) as usize,
        None => LEGACY_UDP_LIMIT,
    }
}

/// The OPT record we attach to a response. Emitted only when the query
/// carried OPT — RFC 6891 §6.1.1 forbids introducing an OPT the client
/// did not ask for.
pub(crate) fn server_edns_opt() -> EdnsOpt {
    EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: 0,
        version: 0,
        // Response paths echo the client DO bit per RFC 3225.
        dnssec_ok: false,
        z: 0,
        options: Vec::new(),
    }
}

/// Build the OPT that UDP truncation must append after stripping a response.
/// Preserve the client's DO bit for valid EDNS requests and malformed OPTs
/// whose DO bit was available to the parser.
pub(crate) fn server_edns_opt_for_query(
    client_edns: Option<&EdnsOpt>,
    query_error: Option<&EdnsQueryError>,
) -> Option<EdnsOpt> {
    let dnssec_ok = client_edns.map(|opt| opt.dnssec_ok).or_else(|| {
        query_error
            .filter(|error| error.has_opt())
            .map(EdnsQueryError::dnssec_ok)
    })?;
    let mut opt = server_edns_opt();
    opt.dnssec_ok = dnssec_ok;
    Some(opt)
}

/// Per-request transport metadata needed for RFC 7873/9018 DNS Cookies and
/// RFC 7828 `edns-tcp-keepalive`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ClientRequestMeta {
    /// Client IP address for RFC 9018 cookie binding. `None` when no peer IP
    /// is available (for example internal diagnostics or synthetic tests).
    pub client_ip: Option<std::net::IpAddr>,
    /// True for connectionless transports (UDP) where `BADCOOKIE` may be
    /// enforced and `edns-tcp-keepalive` MUST NOT be emitted (RFC 7828 §3.3.1).
    pub is_udp: bool,
    /// Listener idle timeout in units of 100 ms for RFC 7828 `edns-tcp-keepalive`
    /// on TCP/DoT transports, 0 to ask the client to close the connection.
    /// Must be `None` for UDP.
    pub tcp_keepalive_100ms: Option<u16>,
}

/// The RFC 7828 timeout to announce on a TCP or DoT connection, in units of
/// 100 ms: the idle timeout, or 0 (§3.3.2) when no further connection would be
/// accepted, for the listener or the process, or when the server is stopping.
pub(crate) fn stream_keepalive_100ms(
    idle_timeout: Duration,
    listener_budget: &tokio::sync::Semaphore,
    process_budget: &tokio::sync::Semaphore,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> u16 {
    if listener_budget.available_permits() == 0
        || process_budget.available_permits() == 0
        || *shutdown.borrow()
    {
        return 0;
    }
    u16::try_from(idle_timeout.as_millis() / 100).unwrap_or(u16::MAX)
}

/// Outcome of validating and preparing client-scoped EDNS0 options
/// (`COOKIE`, `NSID`, `edns-tcp-keepalive`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ClientEdnsAction {
    /// Query carried a malformed COOKIE option (RFC 7873 §5.2.2) or non-empty
    /// `edns-tcp-keepalive` option (RFC 7828 §3.2.1): return `FORMERR`.
    FormErr,
    /// UDP query failed required server-cookie verification (RFC 7873 §5.2.3):
    /// return `BADCOOKIE` (extended RCODE 23) with a fresh server cookie.
    BadCookie { response_options: Vec<EdnsOption> },
    /// Proceed with normal query processing and attach `response_options` to
    /// the client OPT record.
    Continue { response_options: Vec<EdnsOption> },
}

/// Evaluate RFC 7873/9018 DNS Cookies, RFC 5001 NSID, and RFC 7828
/// `edns-tcp-keepalive` options present on a client query.
///
/// Also says what the query's COOKIE option held, if DNS cookies are enabled.
/// Extract the validated RFC 7871 client ECS option when `ecs_enabled = true`.
pub(super) fn extract_client_ecs(client_edns: Option<&EdnsOpt>) -> Option<edns::ClientSubnet> {
    if !edns::runtime().ecs_enabled {
        return None;
    }
    client_edns?
        .options
        .iter()
        .find(|opt| opt.code == edns::opt_code::CLIENT_SUBNET)
        .and_then(|opt| edns::ClientSubnet::decode_query(&opt.data).ok())
}

/// Build the privacy-clamped outbound RFC 7871 ECS option for upstream queries.
/// Returns `None` when `[edns].ecs_enabled = false`.
pub(super) fn effective_outbound_ecs(
    client_ecs: Option<&edns::ClientSubnet>,
    client_ip: Option<std::net::IpAddr>,
) -> Option<edns::ClientSubnet> {
    let rt = edns::runtime();
    if !rt.ecs_enabled {
        return None;
    }
    if let Some(ecs) = client_ecs {
        Some(ecs.truncate_for_privacy(rt.ecs_ipv4_prefix_len, rt.ecs_ipv6_prefix_len))
    } else {
        client_ip.map(|ip| {
            edns::ClientSubnet::from_client_ip(ip, rt.ecs_ipv4_prefix_len, rt.ecs_ipv6_prefix_len)
        })
    }
}

/// Replace any `CLIENT_SUBNET` entry in `response_options` with `ecs`.
pub(super) fn set_response_ecs_option(
    response_options: &mut Vec<EdnsOption>,
    ecs: Option<&edns::ClientSubnet>,
) {
    response_options.retain(|opt| opt.code != edns::opt_code::CLIENT_SUBNET);
    if let Some(ecs) = ecs {
        response_options.push(EdnsOption::client_subnet(ecs));
    }
}

pub(super) fn evaluate_client_edns(
    client_edns: Option<&EdnsOpt>,
    meta: ClientRequestMeta,
) -> (ClientEdnsAction, Option<CookieRequest>) {
    let mut cookie = None;
    let action = client_edns_action(client_edns, meta, &mut cookie);
    (action, cookie)
}

fn client_edns_action(
    client_edns: Option<&EdnsOpt>,
    meta: ClientRequestMeta,
    cookie: &mut Option<CookieRequest>,
) -> ClientEdnsAction {
    let Some(opt) = client_edns else {
        return ClientEdnsAction::Continue {
            response_options: Vec::new(),
        };
    };

    let rt = edns::runtime();
    let mut response_options = Vec::new();
    let mut badcookie = false;
    let mut seen_nsid = false;
    let mut seen_keepalive = false;
    let mut seen_cookie = false;
    let mut seen_ecs = false;

    for option in &opt.options {
        match option.code {
            // RFC 7828 §3.3.1: ignored over UDP, whatever it holds. It does
            // not apply to DoH either (RFC 8484 §10).
            edns::opt_code::TCP_KEEPALIVE if meta.tcp_keepalive_100ms.is_none() => {}
            edns::opt_code::TCP_KEEPALIVE => {
                // RFC 7828 §3.2.1: clients MUST specify OPTION-LENGTH of 0.
                if !option.data.is_empty() {
                    return ClientEdnsAction::FormErr;
                }
                if !seen_keepalive
                    && rt.tcp_keepalive_enabled
                    && let Some(timeout_100ms) = meta.tcp_keepalive_100ms
                {
                    response_options.push(EdnsOption::tcp_keepalive(timeout_100ms));
                    seen_keepalive = true;
                }
            }
            edns::opt_code::NSID => {
                // RFC 5001 §2.2: ignore any NSID payload data in the query and
                // emit our configured NSID at most once.
                if !seen_nsid && let Some(ref nsid) = rt.nsid {
                    response_options.push(EdnsOption::nsid(nsid));
                    seen_nsid = true;
                }
            }
            edns::opt_code::COOKIE => {
                // RFC 7873 §5.2: ignored where cookies are not enabled, and
                // only the first of several options counts.
                if seen_cookie || !rt.cookies_enabled {
                    continue;
                }
                seen_cookie = true;
                // RFC 7873 §5.2.2: option length MUST be 8 or 16..=40,
                // otherwise MUST respond with FORMERR.
                let len = option.data.len();
                if len != crate::protocol::cookie::CLIENT_COOKIE_LEN
                    && !(crate::protocol::cookie::MIN_COMBINED_COOKIE_LEN
                        ..=crate::protocol::cookie::MAX_COMBINED_COOKIE_LEN)
                        .contains(&len)
                {
                    *cookie = Some(CookieRequest::Malformed);
                    return ClientEdnsAction::FormErr;
                }
                let Some(client_ip) = meta.client_ip else {
                    continue;
                };
                let validation = rt.cookie_engine.validate(&option.data, client_ip);
                *cookie = Some(match validation {
                    CookieValidation::Malformed => CookieRequest::Malformed,
                    CookieValidation::ClientOnly { .. } => CookieRequest::ClientOnly,
                    CookieValidation::InvalidServerCookie { .. } => CookieRequest::Invalid,
                    CookieValidation::Valid { .. } => CookieRequest::Valid,
                });
                match validation {
                    CookieValidation::Malformed => return ClientEdnsAction::FormErr,
                    CookieValidation::Valid {
                        client_cookie,
                        server_cookie,
                        needs_refresh,
                    } => {
                        let out_server = if needs_refresh {
                            rt.cookie_engine.generate(client_cookie, client_ip)
                        } else {
                            server_cookie
                        };
                        response_options.push(EdnsOption::cookie(client_cookie, out_server));
                    }
                    CookieValidation::ClientOnly { client_cookie }
                    | CookieValidation::InvalidServerCookie { client_cookie } => {
                        let fresh = rt.cookie_engine.generate(client_cookie, client_ip);
                        response_options.push(EdnsOption::cookie(client_cookie, fresh));
                        // RFC 7873 §5.2.3: BADCOOKIE applies only on
                        // connectionless transports (UDP), never TCP/DoT.
                        if rt.cookies_require_valid && meta.is_udp {
                            badcookie = true;
                        }
                    }
                }
            }
            edns::opt_code::CLIENT_SUBNET => {
                if !rt.ecs_enabled {
                    continue;
                }
                // RFC 7871 §7.2.2: at most one ECS option per query.
                if seen_ecs {
                    return ClientEdnsAction::FormErr;
                }
                seen_ecs = true;
                let Ok(ecs) = edns::ClientSubnet::decode_query(&option.data) else {
                    return ClientEdnsAction::FormErr;
                };
                response_options.push(EdnsOption::client_subnet(&ecs.to_global_scope_response()));
            }
            _ => {}
        }
    }

    // RFC 7828 §3.3.2: a server that wants connections closed says so with a
    // timeout of 0, also to a client that sent an OPT without the option.
    if !seen_keepalive
        && rt.tcp_keepalive_enabled
        && !meta.is_udp
        && meta.tcp_keepalive_100ms == Some(0)
    {
        response_options.push(EdnsOption::tcp_keepalive(0));
    }

    if badcookie {
        ClientEdnsAction::BadCookie { response_options }
    } else {
        ClientEdnsAction::Continue { response_options }
    }
}

/// Map an RPZ policy action to its RFC 8914 Extended DNS Error code.
pub(super) fn rpz_ede_for_action(
    action: &crate::rpz::policy::PolicyAction,
) -> Option<(EdeCode, &'static str)> {
    use crate::rpz::policy::PolicyAction;
    match action {
        PolicyAction::NxDomain | PolicyAction::NoData => Some((EdeCode::Blocked, "")),
        PolicyAction::RedirectA(_)
        | PolicyAction::RedirectAAAA(_)
        | PolicyAction::RedirectCname(_) => Some((EdeCode::ForgedAnswer, "")),
        PolicyAction::Passthru | PolicyAction::Drop => None,
    }
}

/// Build an RFC 7873 `BADCOOKIE` response (extended RCODE 23: header RCODE 7
/// plus OPT `extended_rcode = 1`) carrying the newly generated server cookie.
pub(super) fn build_badcookie_fast(
    query_header: &Header,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    dnssec_ok: bool,
    recursion_available: bool,
    response_options: &[EdnsOption],
) -> Vec<u8> {
    let header = Header {
        id: query_header.id,
        qr: true,
        opcode: query_header.opcode,
        aa: false,
        tc: false,
        rd: query_header.rd,
        ra: recursion_available,
        ad: false,
        cd: query_header.cd,
        rcode: Rcode::from(edns::BADCOOKIE_RCODE_LO),
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: 1,
    };
    let mut buf = Vec::with_capacity(96);
    header.encode(&mut buf);
    name.encode(&mut buf);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());
    let opt = EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: edns::BADCOOKIE_EXTENDED_RCODE_HI,
        version: 0,
        dnssec_ok,
        z: 0,
        options: response_options.to_vec(),
    };
    opt.encode_rr(&mut buf);
    buf
}

/// Construct the EDNS response metadata for the original client request.
/// Upstream OPT records are transaction-local and must not be forwarded.
/// Preserve only the extended RCODE, echo the client's DO bit, advertise
/// this server's payload limit, retain RFC 8914 EDEs when enabled, and
/// attach client-scoped server options (`COOKIE`, `NSID`, `TCP_KEEPALIVE`).
pub(super) fn set_client_response_edns_with_options(
    response: &mut Message,
    client_edns: Option<&EdnsOpt>,
    response_options: &[EdnsOption],
    extra_ede: Option<(EdeCode, &str)>,
) {
    let upstream_edns = response.edns.take();
    let Some(client_edns) = client_edns else {
        // Extended RCODEs cannot be represented in a classic DNS header.
        // Do not silently turn (for example) BADVERS into NOERROR when
        // translating an EDNS upstream response for a non-EDNS client.
        if upstream_edns.is_some_and(|opt| opt.extended_rcode != 0) {
            response.header.rcode = Rcode::ServFail;
        }
        return;
    };

    let rt = edns::runtime();
    let mut server_edns = server_edns_opt();
    server_edns.dnssec_ok = client_edns.dnssec_ok;

    // Reserve exact OPT RDATA budget for mandatory server-generated options
    // (COOKIE, TCP_KEEPALIVE, NSID) and any local EDE before retaining upstream
    // EDEs so total OPT RDLENGTH can never exceed u16::MAX (65,535 octets).
    const MAX_UPSTREAM_EDE_COUNT: usize = 4;
    const MAX_UPSTREAM_EDE_DATA_LEN: usize = 512;
    let response_opts_wire_len: usize = response_options
        .iter()
        .map(|opt| 4usize.saturating_add(opt.data.len()))
        .sum();
    let local_ede_wire_len: usize = if rt.extended_dns_errors {
        extra_ede
            .map(|(_, text)| 4usize.saturating_add(2).saturating_add(text.len()))
            .unwrap_or(0)
    } else {
        0
    };
    let mut opt_wire_used = response_opts_wire_len.saturating_add(local_ede_wire_len);

    if let Some(upstream_edns) = upstream_edns {
        server_edns.extended_rcode = upstream_edns.extended_rcode;
        if rt.extended_dns_errors {
            let mut retained = 0usize;
            for option in upstream_edns.options {
                if option.code != edns::opt_code::EXTENDED_DNS_ERROR {
                    continue;
                }
                if retained >= MAX_UPSTREAM_EDE_COUNT
                    || option.data.len() > MAX_UPSTREAM_EDE_DATA_LEN
                {
                    continue;
                }
                let wire_len = 4usize.saturating_add(option.data.len());
                if opt_wire_used.saturating_add(wire_len) > usize::from(u16::MAX) {
                    break;
                }
                opt_wire_used += wire_len;
                retained += 1;
                server_edns.options.push(option);
            }
        }
    }
    if rt.extended_dns_errors
        && let Some((code, text)) = extra_ede
        && response_opts_wire_len.saturating_add(local_ede_wire_len) <= usize::from(u16::MAX)
    {
        server_edns.push_ede(code, text);
    }
    let mut current_wire_len: usize = server_edns
        .options
        .iter()
        .map(|opt| 4usize.saturating_add(opt.data.len()))
        .sum();
    for opt in response_options {
        let wire_len = 4usize.saturating_add(opt.data.len());
        if current_wire_len.saturating_add(wire_len) <= usize::from(u16::MAX) {
            current_wire_len += wire_len;
            server_edns.options.push(opt.clone());
        }
    }
    response.edns = Some(server_edns);
}

/// Fallibly encode a DNS response on a network-facing listener path, dropping
/// optional EDNS options rather than panicking if OPT RDLENGTH ever exceeds `u16::MAX`.
fn encode_response_safe(response: &mut Message) -> Vec<u8> {
    if let Ok(wire) = response.try_encode() {
        return wire;
    }
    if let Some(edns) = response.edns.as_mut() {
        edns.options.clear();
        if let Ok(wire) = response.try_encode() {
            return wire;
        }
    }
    Message::servfail(response).encode()
}

#[cfg(test)]
fn set_client_response_edns(response: &mut Message, client_edns: Option<&EdnsOpt>) {
    set_client_response_edns_with_options(response, client_edns, &[], None);
}

/// RFC 6891 §6.2: when an OPT is malformed, return FORMERR with the parsed
/// question and an OPT in the response. For other malformed messages retain
/// the minimal header-only FORMERR.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_formerr_fast(
    query_header: &Header,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    include_opt: bool,
    dnssec_ok: bool,
    recursion_available: bool,
    response_options: &[EdnsOption],
) -> Vec<u8> {
    let mut response = Message::formerr(query_header.id);
    response.header.opcode = query_header.opcode;
    response.header.rd = query_header.rd;
    response.header.ra = recursion_available;
    response.header.cd = query_header.cd;
    response.questions.push(Question {
        name: name.clone(),
        qtype,
        qclass,
    });
    if include_opt {
        let mut opt = server_edns_opt();
        opt.dnssec_ok = dnssec_ok;
        opt.options.extend_from_slice(response_options);
        response.edns = Some(opt);
    }
    response.encode()
}

/// The options of the FORMERR for a QTYPE that is never data, with EDE 30
/// (RFC 9824 section 3.5).
pub(super) fn invalid_qtype_options(response_options: &[EdnsOption]) -> Vec<EdnsOption> {
    edns::runtime()
        .extended_dns_errors
        .then(|| EdnsOption::extended_dns_error(EdeCode::InvalidQueryType, ""))
        .into_iter()
        .chain(response_options.iter().cloned())
        .collect()
}

/// The error reply to a request whose OPT stops it: FORMERR for a malformed
/// OPT, BADVERS for another version (RFC 6891 §§6.1.1, 6.1.3, 7).
pub(crate) struct BadEdns {
    pub(crate) rcode: Rcode,
    pub(crate) opt: EdnsOpt,
    pub(crate) question: Option<Question>,
}

/// The OPT for the reply to a zone transfer, NOTIFY or UPDATE request, with
/// its COOKIE option (RFC 7873 §§5.2.3-5.2.5), or what to answer instead of
/// running the request. BADCOOKIE is for UDP and decided before that.
pub(crate) fn reply_opt(
    wire: &[u8],
    client_ip: std::net::IpAddr,
) -> Result<Option<EdnsOpt>, Box<BadEdns>> {
    let mut opt = server_edns_opt();
    let bad = |rcode, opt| {
        Err(Box::new(BadEdns {
            rcode,
            opt,
            question: parse_questions_for_error(wire).and_then(|all| all.into_iter().next()),
        }))
    };
    let client = match parse_edns_from_query(wire) {
        Ok(Some(client)) => client,
        Err(error) if error.has_opt() => {
            opt.dnssec_ok = error.dnssec_ok();
            return bad(Rcode::FormErr, opt);
        }
        // The caller finds what else is wrong with the message.
        Ok(None) | Err(_) => return Ok(None),
    };
    opt.dnssec_ok = client.dnssec_ok;
    if client.is_unsupported_version() {
        opt.extended_rcode = BADVERS_EXTENDED_RCODE_HI;
        return bad(Rcode::NoError, opt);
    }
    let meta = ClientRequestMeta {
        client_ip: Some(client_ip),
        is_udp: true,
        tcp_keepalive_100ms: None,
    };
    match evaluate_client_edns(Some(&client), meta).0 {
        ClientEdnsAction::FormErr => return bad(Rcode::FormErr, opt),
        ClientEdnsAction::BadCookie { response_options }
        | ClientEdnsAction::Continue { response_options } => opt.options = response_options,
    }
    Ok(Some(opt))
}

/// The answer to a query that took too long: a failure is reported rather than
/// left to the client's own timeout (RFC 7766 §6.2.1.1, RFC 9250 §4.3.2).
pub(crate) fn timeout_response(query: &[u8]) -> Vec<u8> {
    match Message::decode(query) {
        Ok(query) => Message::servfail(&query).encode(),
        Err(_) => {
            let id = query
                .first_chunk::<2>()
                .map_or(0, |id| u16::from_be_bytes(*id));
            Message::formerr(id).encode()
        }
    }
}

/// Append `opt` as a pseudo-RR to `buf` and increment the header's AR count.
/// Used by fast-path builders that produce raw wire bytes directly.
pub(crate) fn append_opt_and_bump_ar(buf: &mut Vec<u8>, opt: &EdnsOpt) {
    opt.encode_rr(buf);
    if buf.len() >= HEADER_SIZE {
        let ar = u16::from_be_bytes([buf[10], buf[11]]).saturating_add(1);
        buf[10..12].copy_from_slice(&ar.to_be_bytes());
    }
}

/// RFC 1035 §4.1.1: QR=1 marks a message as a response. A server never
/// answers one: a reply would be reflected to a possibly spoofed source and
/// two servers could answer each other forever. Listeners drop such a
/// message without a reply and without spending a task or an in-flight slot.
pub(crate) fn is_dns_response(buf: &[u8]) -> bool {
    buf.get(2).is_some_and(|flags| flags & 0x80 != 0)
}

/// Fast-path: extract query name and type from raw wire format without full decode.
/// Returns (name, qtype, qclass, id, rd_flag) or None if parse fails.
pub(crate) fn parse_query_fast(
    buf: &[u8],
) -> Option<(DnsName, RecordType, RecordClass, u16, bool)> {
    if buf.len() < HEADER_SIZE + 5 {
        return None;
    }

    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qr = (flags >> 15) & 1 == 1;
    if qr {
        return None; // This is a response, not a query
    }
    let rd = (flags >> 8) & 1 == 1;
    let qd_count = u16::from_be_bytes([buf[4], buf[5]]);
    if qd_count != 1 {
        return None; // Multi-question queries are rare, fall back to full parse
    }

    let (name, name_len) = DnsName::decode(buf, HEADER_SIZE).ok()?;
    let pos = HEADER_SIZE + name_len;
    if pos + 4 > buf.len() {
        return None;
    }

    let qtype = RecordType::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    let qclass = RecordClass::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));

    Some((name, qtype, qclass, id, rd))
}

/// Recover a complete Question section for error responses when the single-
/// question fast parser declines the packet (for example, QDCOUNT > 1).
fn parse_questions_for_error(buf: &[u8]) -> Option<Vec<Question>> {
    let header = Header::decode(buf).ok()?;
    let mut offset = HEADER_SIZE;
    let mut questions = Vec::with_capacity((header.qd_count as usize).min(16));
    for _ in 0..header.qd_count {
        let (name, consumed) = DnsName::decode(buf, offset).ok()?;
        offset = offset.checked_add(consumed)?;
        let end = offset.checked_add(4)?;
        if end > buf.len() {
            return None;
        }
        questions.push(Question {
            name,
            qtype: RecordType::from(u16::from_be_bytes([buf[offset], buf[offset + 1]])),
            qclass: RecordClass::from(u16::from_be_bytes([buf[offset + 2], buf[offset + 3]])),
        });
        offset = end;
    }
    Some(questions)
}

#[derive(Clone, Copy)]
pub(super) struct CachedResponseContext {
    id: u16,
    rd: bool,
    recursion_available: bool,
    /// The query's CD bit, copied into the response (RFC 4035 section
    /// 3.1.6: "the CD bit MUST be copied from the query").
    checking_disabled: bool,
}

/// Build a cached response directly into wire format, avoiding full Message construction.
/// When `client_edns` is `Some`, appends our server OPT as the final
/// additional record and bumps ar_count accordingly (RFC 6891 §6.1.1).
fn build_cached_response_fast_with_options(
    entry: &crate::cache::entry::CacheEntry,
    context: CachedResponseContext,
    qname: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    client_edns: Option<&EdnsOpt>,
    response_options: &[EdnsOption],
) -> Vec<u8> {
    // The response body (question + answers + authority, compression
    // resolved) is identical for every hit on this entry — the entry is
    // keyed by exactly this (qname, qtype, qclass), so build it once and
    // reuse. Only the header and the record TTLs vary per hit.
    let wire = entry
        .wire
        .get_or_init(|| encode_cached_wire(entry, qname, qtype, qclass, true));
    // RFC 4035 section 3.2.1: a client without DO gets no DNSSEC
    // authentication records it did not ask for. That body is built once too.
    let wire = if wire.has_dnssec_records && !client_edns.is_some_and(|opt| opt.dnssec_ok) {
        entry
            .wire_without_dnssec
            .get_or_init(|| encode_cached_wire(entry, qname, qtype, qclass, false))
    } else {
        wire
    };

    let rcode = if entry.negative {
        entry.negative_rcode
    } else {
        Rcode::NoError
    };
    let remaining_ttl = entry.remaining_ttl();
    let extra_ar = if client_edns.is_some() { 1 } else { 0 };

    let header = Header {
        id: context.id,
        qr: true,
        opcode: crate::protocol::Opcode::from(0),
        aa: false,
        tc: false,
        rd: context.rd,
        ra: context.recursion_available,
        ad: false,
        cd: context.checking_disabled,
        rcode,
        qd_count: 1,
        an_count: wire.an_count,
        ns_count: wire.ns_count,
        ar_count: extra_ar,
    };

    let mut buf = Vec::with_capacity(HEADER_LEN + wire.body.len() + OPT_RR_LEN);
    header.encode(&mut buf);
    debug_assert_eq!(buf.len(), HEADER_LEN, "header must encode to 12 bytes");

    // Copy the precomputed body; its compression pointers are absolute
    // offsets valid because the body sits right after the 12-byte header.
    buf.extend_from_slice(&wire.body);

    // Cache keys compare DNS names case-insensitively, but RFC 4343 requires
    // ordinary DNS output to preserve the query's case where possible. The
    // cached answer layout and compression offsets remain valid because a
    // case-only name change has exactly the same wire length, guaranteed by
    // the case-insensitive cache key.
    let mut question_name = Vec::with_capacity(qname.wire_len());
    qname.encode(&mut question_name);
    buf[HEADER_LEN..HEADER_LEN + question_name.len()].copy_from_slice(&question_name);

    // Patch each RR's TTL to the entry's current remaining TTL.
    let remaining = remaining_ttl.to_be_bytes();
    for &off in &wire.ttl_offsets {
        let pos = HEADER_LEN + off as usize;
        buf[pos..pos + 4].copy_from_slice(&remaining);
    }

    // OPT is always owner-name "." with no compressible rdata.
    if let Some(client_edns) = client_edns {
        let mut response_opt = server_edns_opt();
        response_opt.dnssec_ok = client_edns.dnssec_ok;
        response_opt
            .options
            .extend(response_options.iter().cloned());
        response_opt.encode_rr(&mut buf);
    }

    buf
}

#[cfg(test)]
fn build_cached_response_fast(
    entry: &crate::cache::entry::CacheEntry,
    context: CachedResponseContext,
    qname: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    client_edns: Option<&EdnsOpt>,
) -> Vec<u8> {
    build_cached_response_fast_with_options(entry, context, qname, qtype, qclass, client_edns, &[])
}

/// DNS message header length in bytes.
const HEADER_LEN: usize = 12;
/// Wire length of the server's fixed EDNS OPT record (owner "." + fixed
/// fields); used only to size the response buffer.
const OPT_RR_LEN: usize = 11;

/// Encode a cache entry's response body once: question section + answer
/// records + (for negative entries) authority records, per minimal
/// responses. Compression is resolved against the canonical layout (a
/// 12-byte header, so the question starts at offset 12) by encoding into a
/// buffer seeded with a 12-byte placeholder that is then stripped. TTL
/// fields are written as zero and their offsets recorded so the sender can
/// patch them per hit. See [`crate::cache::entry::CachedWire`].
fn encode_cached_wire(
    entry: &crate::cache::entry::CacheEntry,
    qname: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    keep_dnssec_records: bool,
) -> crate::cache::entry::CachedWire {
    let keep_authority = crate::protocol::minimal_keep_authority(entry.negative);
    let is_dnssec_record = |record: &crate::protocol::record::ResourceRecord| {
        crate::cache::entry::is_dnssec_authentication_type(record.rtype) && record.rtype != qtype
    };
    let select = |records: &[crate::protocol::record::ResourceRecord]| {
        records
            .iter()
            .filter(|record| keep_dnssec_records || !is_dnssec_record(record))
            .cloned()
            .collect::<Vec<_>>()
    };
    let answers = select(&entry.answers);
    let authority = if keep_authority {
        select(&entry.authority)
    } else if keep_dnssec_records {
        // RFC 4035 §3.1.3.3: the proof of a wildcard expansion.
        entry.denial_proof()
    } else {
        Vec::new()
    };
    let has_dnssec_records = answers.iter().chain(&authority).any(is_dnssec_record);

    // Seed with a 12-byte placeholder header so recorded offsets and
    // compression pointers are message-absolute (matching the real layout).
    let mut buf = vec![0u8; HEADER_LEN];
    let mut map = crate::protocol::name::CompressionMap::default();

    // Question (seeds the compression map with the qname).
    qname.encode_compressed(&mut buf, &mut map);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());

    let mut ttl_offsets = Vec::new();
    encode_records_collect_ttl(&mut buf, &mut map, &answers, &mut ttl_offsets);
    let an_count = answers.len() as u16;
    encode_records_collect_ttl(&mut buf, &mut map, &authority, &mut ttl_offsets);
    let ns_count = authority.len() as u16;

    // Strip the placeholder header; rebase TTL offsets to body-relative.
    let body = buf[HEADER_LEN..].to_vec();
    let ttl_offsets = ttl_offsets
        .into_iter()
        .map(|o| o - HEADER_LEN as u32)
        .collect();

    crate::cache::entry::CachedWire {
        body,
        ttl_offsets,
        an_count,
        ns_count,
        has_dnssec_records,
    }
}

/// Encode resource records with RFC 1035 §4.1.4 label compression, writing a
/// zero placeholder for each TTL and recording the absolute buffer offset of
/// that 4-byte TTL field into `ttl_offsets` for later patching.
fn encode_records_collect_ttl(
    buf: &mut Vec<u8>,
    map: &mut crate::protocol::name::CompressionMap,
    records: &[crate::protocol::record::ResourceRecord],
    ttl_offsets: &mut Vec<u32>,
) {
    for rr in records {
        rr.name.encode_compressed(buf, map);
        buf.extend_from_slice(&u16::from(rr.rtype).to_be_bytes());
        buf.extend_from_slice(&u16::from(rr.rclass).to_be_bytes());
        ttl_offsets.push(buf.len() as u32);
        buf.extend_from_slice(&0u32.to_be_bytes()); // TTL placeholder, patched per hit

        // Reserve rdlength, encode rdata in place so any compression
        // pointers inside resolve against absolute buffer offsets, then
        // back-patch the length.
        let rdata_len_pos = buf.len();
        buf.extend_from_slice(&[0, 0]);
        let rdata_start = buf.len();
        rr.rdata.encode_compressed(buf, map);
        let rdata_len = (buf.len() - rdata_start) as u16;
        buf[rdata_len_pos..rdata_len_pos + 2].copy_from_slice(&rdata_len.to_be_bytes());
    }
}

/// Build a REFUSED response with optional RFC 8914 EDE and client EDNS options.
fn build_refused_fast_with_options(
    query_header: &Header,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    client_edns: Option<&EdnsOpt>,
    response_options: &[EdnsOption],
    ede: Option<EdeCode>,
) -> Vec<u8> {
    let extra_ar = if client_edns.is_some() { 1 } else { 0 };
    let header = Header {
        id: query_header.id,
        qr: true,
        opcode: query_header.opcode,
        aa: false,
        tc: false,
        rd: query_header.rd,
        ra: false,
        ad: false,
        cd: query_header.cd,
        rcode: Rcode::Refused,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: extra_ar,
    };

    let mut buf = Vec::with_capacity(96);
    header.encode(&mut buf);
    name.encode(&mut buf);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());
    if let Some(client_edns) = client_edns {
        let mut response_opt = server_edns_opt();
        response_opt.dnssec_ok = client_edns.dnssec_ok;
        if edns::runtime().extended_dns_errors
            && let Some(code) = ede
        {
            response_opt.push_ede(code, "");
        }
        response_opt
            .options
            .extend(response_options.iter().cloned());
        response_opt.encode_rr(&mut buf);
    }
    buf
}

#[cfg(test)]
fn build_refused_fast(
    query_header: &Header,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    client_edns: Option<&EdnsOpt>,
) -> Vec<u8> {
    build_refused_fast_with_options(query_header, name, qtype, qclass, client_edns, &[], None)
}

/// Build NOTIMP for DNS operations that this server does not implement.
/// This keeps unsupported opcodes and AXFR/IXFR requests out of the normal
/// query, cache, RPZ, and recursion paths.
fn build_notimp_fast(
    query_header: &Header,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    client_edns: Option<&EdnsOpt>,
    recursion_available: bool,
    response_options: &[EdnsOption],
) -> Vec<u8> {
    let header = Header {
        id: query_header.id,
        qr: true,
        opcode: query_header.opcode,
        aa: false,
        tc: false,
        rd: query_header.rd,
        ra: recursion_available,
        ad: false,
        cd: query_header.cd,
        rcode: Rcode::NotImp,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: if client_edns.is_some() { 1 } else { 0 },
    };

    let mut buf = Vec::with_capacity(96);
    header.encode(&mut buf);
    name.encode(&mut buf);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());
    if let Some(client_edns) = client_edns {
        let mut opt = server_edns_opt();
        opt.dnssec_ok = client_edns.dnssec_ok;
        if edns::runtime().extended_dns_errors {
            opt.push_ede(EdeCode::NotSupported, "");
        }
        opt.options.extend(response_options.iter().cloned());
        opt.encode_rr(&mut buf);
    }
    buf
}

/// Return NOTIMP for non-QUERY opcodes, zone-transfer QTYPEs, and the obsolete
/// QTYPEs MAILB and MAILA. None of them is implemented here, so they must not
/// enter ordinary query paths.
fn unsupported_operation_fast_response(
    buf: &[u8],
    client_edns: Option<&EdnsOpt>,
    recursion_available: bool,
    response_options: &[EdnsOption],
) -> Option<Vec<u8>> {
    let (name, qtype, qclass, _, _) = parse_query_fast(buf)?;
    let query_header = Header::decode(buf).ok()?;
    let unsupported_type = matches!(u16::from(qtype), 251..=254);
    if query_header.opcode == crate::protocol::opcode::Opcode::Query && !unsupported_type {
        return None;
    }
    Some(build_notimp_fast(
        &query_header,
        &name,
        qtype,
        qclass,
        client_edns,
        recursion_available,
        response_options,
    ))
}

/// Build a BADVERS response (RFC 6891 §6.1.3) for a query carrying an EDNS
/// version we do not support. Header rcode stays NoError (low 4 bits of
/// extended rcode 16 are 0); OPT TTL carries the extended-rcode high byte
/// = 1 and advertises our highest supported VERSION (0). The client will
/// retry with that lower version.
fn build_badvers_fast(
    query_header: &Header,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    dnssec_ok: bool,
    recursion_available: bool,
) -> Vec<u8> {
    let header = Header {
        id: query_header.id,
        qr: true,
        opcode: query_header.opcode,
        aa: false,
        tc: false,
        rd: query_header.rd,
        ra: recursion_available,
        ad: false,
        cd: query_header.cd,
        rcode: Rcode::NoError,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: 1,
    };
    let mut buf = Vec::with_capacity(64);
    header.encode(&mut buf);
    name.encode(&mut buf);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());
    let opt = EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: BADVERS_EXTENDED_RCODE_HI,
        version: 0,
        dnssec_ok,
        z: 0,
        options: Vec::new(),
    };
    opt.encode_rr(&mut buf);
    buf
}

/// Process an incoming DNS query and produce a response.
/// Uses fast-path for cache hits to minimize allocations.
/// `recursion_allowed` controls whether the source IP is permitted to use the resolver.
#[cfg(test)]
pub(crate) async fn handle_query(
    buf: &[u8],
    cache: &CacheStore,
    resolver: &Option<Resolver>,
    auth: &Option<AuthEngine>,
    rpz: &RpzEngine,
    recursion_allowed: bool,
) -> Vec<u8> {
    handle_query_observed(buf, cache, resolver, auth, rpz, recursion_allowed, None).await
}

pub(super) fn record_authoritative_zone_query(
    telemetry: &MetricsRegistry,
    auth_engine: &AuthEngine,
    qname: &DnsName,
    response: &Message,
) {
    if let Some(origin) = auth_engine.zone_origin_for(qname) {
        let rcode_class = match response.header.rcode {
            crate::protocol::Rcode::NoError => crate::telemetry::RcodeClass::NoError,
            crate::protocol::Rcode::NxDomain => crate::telemetry::RcodeClass::NxDomain,
            crate::protocol::Rcode::FormErr => crate::telemetry::RcodeClass::FormErr,
            crate::protocol::Rcode::ServFail => crate::telemetry::RcodeClass::ServFail,
            crate::protocol::Rcode::NotImp => crate::telemetry::RcodeClass::NotImp,
            crate::protocol::Rcode::Refused => crate::telemetry::RcodeClass::Refused,
            _ => crate::telemetry::RcodeClass::Other,
        };
        let is_nodata =
            response.header.rcode == crate::protocol::Rcode::NoError && response.answers.is_empty();
        telemetry.record_zone_query(&origin.to_dotted(), rcode_class, is_nodata);
    }
}

/// Process a single DNS query, optionally recording path telemetry.
pub(crate) async fn handle_query_observed(
    buf: &[u8],
    cache: &CacheStore,
    resolver: &Option<Resolver>,
    auth: &Option<AuthEngine>,
    rpz: &RpzEngine,
    recursion_allowed: bool,
    telemetry: Option<&MetricsRegistry>,
) -> Vec<u8> {
    handle_query_with_meta(
        buf,
        cache,
        resolver,
        auth,
        rpz,
        recursion_allowed,
        telemetry,
        ClientRequestMeta::default(),
    )
    .await
}

/// Process a single DNS query with transport metadata for RFC 7873/9018 DNS
/// Cookies, RFC 5001 NSID, RFC 7828 `edns-tcp-keepalive`, and RFC 8914 EDE.
/// The entry point of the UDP, TCP and DoT listeners: an RFC 2136 UPDATE goes
/// to the update path, which stores it before it answers; anything else is
/// a query. DoH and DoQ call `handle_query_with_meta` and answer UPDATE with
/// NOTIMP.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_update_or_query(
    buf: &[u8],
    cache: &CacheStore,
    resolver: &Option<Resolver>,
    auth: &Option<AuthEngine>,
    rpz: &RpzEngine,
    recursion_allowed: bool,
    telemetry: Option<&MetricsRegistry>,
    meta: ClientRequestMeta,
) -> Vec<u8> {
    if let (Some(engine), Some(client_ip)) = (auth.as_ref(), meta.client_ip)
        && let Some(reply) =
            crate::auth::ddns::handle_update(buf, client_ip, engine, forward_budget(meta.is_udp))
                .await
    {
        return reply;
    }
    handle_query_with_meta(
        buf,
        cache,
        resolver,
        auth,
        rpz,
        recursion_allowed,
        telemetry,
        meta,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_query_with_meta(
    buf: &[u8],
    cache: &CacheStore,
    resolver: &Option<Resolver>,
    auth: &Option<AuthEngine>,
    rpz: &RpzEngine,
    recursion_allowed: bool,
    telemetry: Option<&MetricsRegistry>,
    meta: ClientRequestMeta,
) -> Vec<u8> {
    // An empty reply means "send nothing" to every transport.
    if is_dns_response(buf) {
        return Vec::new();
    }

    // RFC 8945 §5.2: if a TSIG keyring is active and the incoming query carries
    // a TSIG record (e.g. a secondary server's TSIG-signed SOA refresh query),
    // verify the TSIG before resolving and sign the response with the same key.
    if let Some(a) = auth.as_ref()
        && a.transfer_policy().is_enabled()
        && !a.transfer_policy().keyring().is_empty()
        && buf.len() >= HEADER_SIZE
        && (buf[10] != 0 || buf[11] != 0)
    {
        match crate::protocol::tsig::extract_tsig(buf) {
            Ok(Some(extracted)) => {
                match crate::protocol::tsig::verify_request(
                    &extracted,
                    a.transfer_policy().keyring(),
                ) {
                    Ok(verified) => {
                        let resp = handle_query_with_meta_inner(
                            &extracted.unsigned_message,
                            cache,
                            resolver,
                            auth,
                            rpz,
                            recursion_allowed,
                            telemetry,
                            meta,
                        )
                        .await;
                        if resp.is_empty() {
                            return resp;
                        }
                        let limit = if meta.is_udp {
                            let edns = parse_edns_from_query(buf).ok().flatten();
                            effective_udp_response_size(edns.as_ref())
                        } else {
                            usize::from(u16::MAX)
                        };
                        return crate::auth::transfer::sign_reply(resp, &verified, limit);
                    }
                    Err(tsig_err) => {
                        return crate::auth::transfer::build_tsig_error_reply(
                            buf,
                            Some(&extracted.unsigned_message),
                            &tsig_err,
                            a.transfer_policy().keyring(),
                            meta.client_ip,
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(tsig_err) => {
                return crate::auth::transfer::build_tsig_error_reply(
                    buf,
                    None,
                    &tsig_err,
                    a.transfer_policy().keyring(),
                    meta.client_ip,
                );
            }
        }
    }

    handle_query_with_meta_inner(
        buf,
        cache,
        resolver,
        auth,
        rpz,
        recursion_allowed,
        telemetry,
        meta,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_query_with_meta_inner(
    buf: &[u8],
    cache: &CacheStore,
    resolver: &Option<Resolver>,
    auth: &Option<AuthEngine>,
    rpz: &RpzEngine,
    recursion_allowed: bool,
    telemetry: Option<&MetricsRegistry>,
    meta: ClientRequestMeta,
) -> Vec<u8> {
    let record_path = |path: QueryPath| {
        if let Some(t) = telemetry {
            t.record_query_path(path);
        }
    };
    let client_edns = match parse_edns_from_query(buf) {
        Ok(opt) => opt,
        Err(error) => {
            record_path(QueryPath::Malformed);
            let id = if buf.len() >= 2 {
                u16::from_be_bytes([buf[0], buf[1]])
            } else {
                0
            };
            if let Some((name, qtype, qclass, parsed_id, _)) = parse_query_fast(buf)
                && let Ok(query_header) = Header::decode(buf)
            {
                debug_assert_eq!(parsed_id, query_header.id);
                return build_formerr_fast(
                    &query_header,
                    &name,
                    qtype,
                    qclass,
                    error.has_opt(),
                    error.dnssec_ok(),
                    recursion_allowed && resolver.is_some(),
                    &[],
                );
            }
            let mut response = Message::formerr(id);
            if let Ok(query_header) = Header::decode(buf) {
                response.header.opcode = query_header.opcode;
                response.header.rd = query_header.rd;
                response.header.cd = query_header.cd;
            }
            response.questions = parse_questions_for_error(buf).unwrap_or_default();
            response.header.ra = recursion_allowed && resolver.is_some();
            if error.has_opt() {
                let mut opt = server_edns_opt();
                opt.dnssec_ok = error.dnssec_ok();
                response.edns = Some(opt);
            }
            return response.encode();
        }
    };

    // BADVERS short-circuit (RFC 6891 §6.1.3): an EDNS version we don't
    // implement is answered only with an OPT that advertises our highest
    // supported version, nothing else.
    if let Some(opt) = &client_edns
        && opt.is_unsupported_version()
        && let Some((name, qtype, qclass, id, _rd)) = parse_query_fast(buf)
        && let Ok(query_header) = Header::decode(buf)
    {
        debug_assert_eq!(id, query_header.id);
        return build_badvers_fast(
            &query_header,
            &name,
            qtype,
            qclass,
            opt.dnssec_ok,
            recursion_allowed && resolver.is_some(),
        );
    }
    // Fall through to FORMERR if we can't even parse the question.

    let client_edns_ref = client_edns.as_ref();

    // Evaluate client-scoped EDNS0 options (RFC 7873/9018 COOKIE, RFC 5001 NSID,
    // RFC 7828 edns-tcp-keepalive).
    let (action, cookie) = evaluate_client_edns(client_edns_ref, meta);
    // RFC 7873 §5.4: a query without a question asks for a server cookie.
    let cookie_query = Header::decode(buf)
        .ok()
        .filter(|header| {
            header.opcode == crate::protocol::opcode::Opcode::Query
                && (header.qd_count, header.an_count, header.ns_count) == (0, 0, 0)
        })
        .zip(cookie.filter(|cookie| *cookie != CookieRequest::Malformed));
    let refused = match cookie_query {
        Some((_, cookie)) => cookie == CookieRequest::Invalid,
        None => matches!(action, ClientEdnsAction::BadCookie { .. }),
    };
    if let (Some(telemetry), Some(cookie)) = (telemetry, cookie) {
        telemetry.record_cookie_request(cookie, refused);
    }
    if let (
        Some((header, _)),
        ClientEdnsAction::BadCookie { response_options }
        | ClientEdnsAction::Continue { response_options },
    ) = (&cookie_query, &action)
    {
        let mut opt = server_edns_opt();
        opt.dnssec_ok = client_edns_ref.is_some_and(|opt| opt.dnssec_ok);
        opt.options.clone_from(response_options);
        let mut response = Message::formerr(header.id);
        response.header.rcode = Rcode::NoError;
        if refused {
            response.header.rcode = Rcode::from(edns::BADCOOKIE_RCODE_LO);
            opt.extended_rcode = edns::BADCOOKIE_EXTENDED_RCODE_HI;
        }
        response.header.rd = header.rd;
        response.header.cd = header.cd;
        response.header.ra = recursion_allowed && resolver.is_some();
        response.edns = Some(opt);
        return response.encode();
    }
    let mut response_options = match action {
        ClientEdnsAction::FormErr => {
            record_path(QueryPath::Malformed);
            if let Some((name, qtype, qclass, parsed_id, _)) = parse_query_fast(buf)
                && let Ok(query_header) = Header::decode(buf)
            {
                debug_assert_eq!(parsed_id, query_header.id);
                return build_formerr_fast(
                    &query_header,
                    &name,
                    qtype,
                    qclass,
                    true,
                    client_edns_ref.is_some_and(|opt| opt.dnssec_ok),
                    recursion_allowed && resolver.is_some(),
                    &[],
                );
            }
            let id = if buf.len() >= 2 {
                u16::from_be_bytes([buf[0], buf[1]])
            } else {
                0
            };
            let mut response = Message::formerr(id);
            if let Ok(query_header) = Header::decode(buf) {
                response.header.opcode = query_header.opcode;
                response.header.rd = query_header.rd;
                response.header.cd = query_header.cd;
            }
            response.questions = parse_questions_for_error(buf).unwrap_or_default();
            response.header.ra = recursion_allowed && resolver.is_some();
            let mut opt = server_edns_opt();
            opt.dnssec_ok = client_edns_ref.is_some_and(|o| o.dnssec_ok);
            response.edns = Some(opt);
            return response.encode();
        }
        ClientEdnsAction::BadCookie { response_options } => {
            if let Some((name, qtype, qclass, parsed_id, _)) = parse_query_fast(buf)
                && let Ok(query_header) = Header::decode(buf)
            {
                debug_assert_eq!(parsed_id, query_header.id);
                return build_badcookie_fast(
                    &query_header,
                    &name,
                    qtype,
                    qclass,
                    client_edns_ref.is_some_and(|opt| opt.dnssec_ok),
                    recursion_allowed && resolver.is_some(),
                    &response_options,
                );
            }
            response_options
        }
        ClientEdnsAction::Continue { response_options } => response_options,
    };

    if let Some(response) = unsupported_operation_fast_response(
        buf,
        client_edns_ref,
        recursion_allowed && resolver.is_some(),
        &response_options,
    ) {
        return response;
    }

    // Fast path: parse just the question from wire format
    if let Some((name, qtype, qclass, id, rd)) = parse_query_fast(buf) {
        // Meta-types, NXNAME among them (RFC 9824 §3.5), are never data. Fail
        // before RPZ, authoritative lookup, cache, or recursion.
        if qtype.is_invalid_question() {
            record_path(QueryPath::Malformed);
            let Ok(query_header) = Header::decode(buf) else {
                return Message::formerr(id).encode();
            };
            return build_formerr_fast(
                &query_header,
                &name,
                qtype,
                qclass,
                client_edns_ref.is_some(),
                client_edns_ref.is_some_and(|opt| opt.dnssec_ok),
                recursion_allowed && resolver.is_some(),
                &invalid_qtype_options(&response_options),
            );
        }

        // RPZ check (client-ip + QNAME triggers)
        if let Some(action) = rpz.check_client_ip(&name, meta.client_ip) {
            record_path(QueryPath::Rpz);
            // Drop action: return empty response (caller must not send anything)
            if action == crate::rpz::policy::PolicyAction::Drop {
                return Vec::new();
            }
            // Need full decode for RPZ response building
            if let Ok(query) = Message::decode(buf)
                && let Some(mut response) = rpz.apply_action(&action, &query)
            {
                response.header.ra = recursion_allowed && resolver.is_some();
                set_client_response_edns_with_options(
                    &mut response,
                    client_edns_ref,
                    &response_options,
                    rpz_ede_for_action(&action),
                );
                return response.encode();
            }
        }

        // Authoritative check (always allowed regardless of ACL)
        if let Some(auth_engine) = auth {
            let auth_result = if recursion_allowed && resolver.is_some() && rd {
                auth_engine.query_with_recursion(
                    &name,
                    qtype,
                    qclass,
                    client_edns_ref.is_some_and(|edns| edns.dnssec_ok),
                    true,
                )
            } else {
                auth_engine.query(
                    &name,
                    qtype,
                    qclass,
                    client_edns_ref.is_some_and(|edns| edns.dnssec_ok),
                )
            };
            match auth_result {
                AuthResult::Answer(mut response) => {
                    record_path(QueryPath::Authoritative);
                    if let Some(reg) = telemetry {
                        record_authoritative_zone_query(reg, auth_engine, &name, &response);
                    }
                    if edns::runtime().ecs_enabled {
                        let client_ecs = extract_client_ecs(client_edns_ref);
                        let resp_ecs = auth_engine.apply_ecs_views(
                            &name,
                            qtype,
                            qclass,
                            client_ecs.as_ref(),
                            meta.client_ip,
                            &mut response,
                        );
                        set_response_ecs_option(&mut response_options, resp_ecs.as_ref());
                    }
                    response.header.id = id;
                    response.header.rd = rd;
                    response.header.ra = recursion_allowed && resolver.is_some();
                    set_client_response_edns_with_options(
                        &mut response,
                        client_edns_ref,
                        &response_options,
                        None,
                    );
                    return response.encode();
                }
                AuthResult::NotAuthoritative => {}
            }
        }

        // Resolver (checks cache internally first) — only if source is allowed
        if let Some(resolver) = resolver {
            if recursion_allowed {
                record_path(QueryPath::Recursive);
                let checking_disabled = buf.get(3).is_some_and(|flags| flags & 0x10 != 0);
                let client_dnssec_ok = client_edns_ref.is_some_and(|edns| edns.dnssec_ok);
                let client_ecs = extract_client_ecs(client_edns_ref);
                let outbound_ecs = effective_outbound_ecs(client_ecs.as_ref(), meta.client_ip);
                // RFC 1034 §4.3.1: RD=0 never starts recursion; the resolver
                // answers from its cache or REFUSED.
                let (mut response, ns_rpz_action) =
                    crate::resolver::recursive::with_ns_rpz(rpz.clone(), async {
                        if rd {
                            resolver
                                .resolve_with_ecs(
                                    &name,
                                    qtype,
                                    qclass,
                                    checking_disabled,
                                    client_dnssec_ok,
                                    outbound_ecs,
                                )
                                .await
                        } else {
                            resolver
                                .resolve_without_recursion_with_ecs(
                                    &name,
                                    qtype,
                                    qclass,
                                    checking_disabled,
                                    client_dnssec_ok,
                                    outbound_ecs,
                                )
                                .await
                        }
                    })
                    .await;
                if let Some(action) = ns_rpz_action {
                    if action == crate::rpz::policy::PolicyAction::Drop {
                        return Vec::new();
                    }
                    if let Ok(query) = Message::decode(buf)
                        && let Some(mut rpz_resp) = rpz.apply_action(&action, &query)
                    {
                        rpz_resp.header.ra = recursion_allowed;
                        set_client_response_edns_with_options(
                            &mut rpz_resp,
                            client_edns_ref,
                            &response_options,
                            rpz_ede_for_action(&action),
                        );
                        return encode_response_safe(&mut rpz_resp);
                    }
                }
                if let Some(ref ce) = client_ecs {
                    let scope = crate::resolver::recursive::extract_response_ecs(&response)
                        .map(|u| u.scope_prefix_len)
                        .unwrap_or(0);
                    set_response_ecs_option(&mut response_options, Some(&ce.with_scope(scope)));
                }
                // RPZ response-IP check (`rpz-ip` trigger)
                if let Some(action) = rpz.check_response_ip(&name, &response) {
                    if action == crate::rpz::policy::PolicyAction::Drop {
                        return Vec::new();
                    }
                    if action != crate::rpz::policy::PolicyAction::Passthru
                        && let Ok(query) = Message::decode(buf)
                        && let Some(mut rpz_resp) = rpz.apply_action(&action, &query)
                    {
                        rpz_resp.header.ra = recursion_allowed;
                        set_client_response_edns_with_options(
                            &mut rpz_resp,
                            client_edns_ref,
                            &response_options,
                            rpz_ede_for_action(&action),
                        );
                        return encode_response_safe(&mut rpz_resp);
                    }
                }
                response.header.id = id;
                response.header.rd = rd;
                response.header.cd = checking_disabled;
                // RFC 9824 §5.1: a client with DO gets NXDOMAIN with a compact
                // denial only when it sent the CO flag, which is echoed.
                let compact_ok = client_dnssec_ok
                    && client_edns_ref.is_some_and(|edns| edns.z & edns::COMPACT_ANSWERS_OK != 0);
                if client_dnssec_ok {
                    let restore = compact_ok && (response.header.ad || checking_disabled);
                    set_compact_denial_rcode(&mut response, restore);
                }
                // RFC 6840 §5.8: AD only for a client that set DO or AD.
                let client_ad = buf.get(3).is_some_and(|flags| flags & 0x20 != 0);
                response.header.ad &= client_dnssec_ok || client_ad;
                set_client_response_edns_with_options(
                    &mut response,
                    client_edns_ref,
                    &response_options,
                    None,
                );
                if compact_ok && let Some(opt) = response.edns.as_mut() {
                    opt.z |= edns::COMPACT_ANSWERS_OK;
                }
                return encode_response_safe(&mut response);
            } else {
                record_path(QueryPath::RefusedAcl);
                // Client wants recursion but is not allowed — return REFUSED
                let Ok(query_header) = Header::decode(buf) else {
                    return Message::formerr(id).encode();
                };
                return build_refused_fast_with_options(
                    &query_header,
                    &name,
                    qtype,
                    qclass,
                    client_edns_ref,
                    &response_options,
                    Some(EdeCode::Prohibited),
                );
            }
        }

        // Direct cache lookup (no resolver mode)
        let key = CacheKey::new(name.clone(), qtype, qclass);
        if let Some(entry) = cache.lookup(&key) {
            record_path(QueryPath::CacheHit);
            return build_cached_response_fast_with_options(
                &entry,
                CachedResponseContext {
                    id,
                    rd,
                    recursion_available: recursion_allowed && resolver.is_some(),
                    checking_disabled: buf.get(3).is_some_and(|flags| flags & 0x10 != 0),
                },
                &name,
                qtype,
                qclass,
                client_edns_ref,
                &response_options,
            );
        }

        // No resolver, and no served zone answers the name or class: the
        // server refuses the query by policy (RFC 1035 §4.1.1 RCODE 5). It
        // is not a server failure, which a client would retry elsewhere as
        // a fault; RA stays 0 because nothing could recurse for it.
        let Ok(query_header) = Header::decode(buf) else {
            return Message::formerr(id).encode();
        };
        return build_refused_fast_with_options(
            &query_header,
            &name,
            qtype,
            qclass,
            client_edns_ref,
            &response_options,
            Some(EdeCode::NotAuthoritative),
        );
    }

    // Slow path: full decode for malformed/multi-question queries
    record_path(QueryPath::Malformed);
    slow_path_response(
        buf,
        client_edns_ref,
        recursion_allowed && resolver.is_some(),
        &response_options,
    )
}

/// Answer a query the single-question fast parser declined (QDCOUNT other
/// than 1, or a question it could not read): SERVFAIL when the message
/// decodes, FORMERR when it does not. The EDNS rules hold here as on the
/// fast path: an unsupported VERSION gets BADVERS (RFC 6891 §6.1.3) and a
/// query with a valid OPT gets an OPT back (§6.1.1). OPCODE, RD and CD are
/// echoed, and RA states whether recursion is available to this client.
fn slow_path_response(
    buf: &[u8],
    client_edns: Option<&EdnsOpt>,
    recursion_available: bool,
    response_options: &[EdnsOption],
) -> Vec<u8> {
    let mut response = match Message::decode(buf) {
        Ok(query) => Message::servfail(&query),
        Err(e) => {
            // DEBUG-level: every malformed UDP packet (including unsolicited
            // noise from scanners, mis-routed traffic, and deliberate floods)
            // lands here. WARN was a log-DoS: one attacker flooding garbage
            // could trivially fill disks / overwhelm syslog. A well-formed
            // FORMERR response still goes back to the sender.
            tracing::debug!(error = %e, "Failed to parse query");
            let id = if buf.len() >= 2 {
                u16::from_be_bytes([buf[0], buf[1]])
            } else {
                0
            };
            let mut response = Message::formerr(id);
            response.questions = parse_questions_for_error(buf).unwrap_or_default();
            response
        }
    };
    if let Ok(query_header) = Header::decode(buf) {
        response.header.opcode = query_header.opcode;
        response.header.rd = query_header.rd;
        response.header.cd = query_header.cd;
    }
    response.header.ra = recursion_available;
    response.edns = client_edns.map(|client_opt| {
        let mut opt = server_edns_opt();
        opt.dnssec_ok = client_opt.dnssec_ok;
        if client_opt.is_unsupported_version() {
            // BADVERS is 16: header RCODE 0, upper eight bits 1 in the OPT.
            response.header.rcode = Rcode::NoError;
            opt.extended_rcode = BADVERS_EXTENDED_RCODE_HI;
        } else {
            opt.options.extend(response_options.iter().cloned());
        }
        opt
    });
    response.encode()
}

/// Truncate a UDP response if it exceeds the effective size negotiated with
/// the client. If `server_opt` is `Some`, an OPT is re-appended after the
/// stripped question section so the client still learns our advertised
/// payload size (RFC 6891 §7 recommends keeping OPT on truncated replies).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RrsetKey {
    name: DnsName,
    rtype: RecordType,
    rclass: RecordClass,
}

#[derive(Debug, Clone)]
struct RrsetGroup {
    key: RrsetKey,
    records: Vec<crate::protocol::record::ResourceRecord>,
    wire_size: usize,
    is_required: bool,
}

#[cfg(test)]
thread_local! {
    pub(crate) static TRUNCATE_ENCODE_COUNTER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn encode_message(message: &Message) -> Vec<u8> {
    #[cfg(test)]
    TRUNCATE_ENCODE_COUNTER.with(|c| c.set(c.get() + 1));
    message.encode()
}

fn group_records(
    records: Vec<crate::protocol::record::ResourceRecord>,
    sizes: &[usize],
) -> Vec<RrsetGroup> {
    let mut groups: Vec<RrsetGroup> = Vec::new();
    let mut index_map: std::collections::HashMap<RrsetKey, usize> =
        std::collections::HashMap::new();
    for (idx_rr, rr) in records.into_iter().enumerate() {
        let size = sizes.get(idx_rr).copied().unwrap_or(0);
        let key = RrsetKey {
            name: rr.name.clone(),
            rtype: rr.rtype,
            rclass: rr.rclass,
        };
        if let Some(&idx) = index_map.get(&key) {
            groups[idx].records.push(rr);
            groups[idx].wire_size += size;
        } else {
            let idx = groups.len();
            index_map.insert(key.clone(), idx);
            groups.push(RrsetGroup {
                key,
                records: vec![rr],
                wire_size: size,
                is_required: false,
            });
        }
    }
    groups
}

fn apply_groups(
    message: &mut Message,
    answers: &[RrsetGroup],
    authority: &[RrsetGroup],
    additional: &[RrsetGroup],
) {
    message.answers = answers.iter().flat_map(|g| g.records.clone()).collect();
    message.authority = authority.iter().flat_map(|g| g.records.clone()).collect();
    message.additional = additional.iter().flat_map(|g| g.records.clone()).collect();
    message.header.an_count = message.answers.len() as u16;
    message.header.ns_count = message.authority.len() as u16;
    message.header.ar_count = message.additional.len() as u16;
}

fn estimate_sizes(records: &[crate::protocol::record::ResourceRecord]) -> Vec<usize> {
    records
        .iter()
        .map(|rr| {
            let mut v = Vec::new();
            rr.name.encode(&mut v);
            rr.rdata.encode(&mut v);
            v.len() + 10
        })
        .collect()
}

fn scan_section_record_sizes(
    buf: &[u8],
    qd_count: usize,
    section_counts: [usize; 3],
) -> Option<[Vec<usize>; 3]> {
    let mut pos = HEADER_SIZE;
    for _ in 0..qd_count {
        pos = skip_name_wire(buf, pos)?;
        pos = pos.checked_add(4)?;
        if pos > buf.len() {
            return None;
        }
    }
    let mut result = [Vec::new(), Vec::new(), Vec::new()];
    for (section_index, count) in section_counts.iter().copied().enumerate() {
        for _ in 0..count {
            let next = skip_rr_wire(buf, pos)?;
            let is_opt =
                section_index == 2 && rr_type_wire(buf, pos) == Some(u16::from(RecordType::OPT));
            if !is_opt {
                result[section_index].push(next - pos);
            }
            pos = next;
        }
    }
    Some(result)
}

fn truncate_message(
    message: &mut Message,
    effective_size: usize,
    server_opt: Option<&EdnsOpt>,
    wire_sizes: Option<[Vec<usize>; 3]>,
    mut initial_wire_len: usize,
) -> Vec<u8> {
    if let Some(opt) = server_opt {
        match &mut message.edns {
            Some(existing) => {
                existing.udp_payload_size = opt.udp_payload_size;
                existing.dnssec_ok = existing.dnssec_ok || opt.dnssec_ok;
                if existing.options.is_empty() && !opt.options.is_empty() {
                    existing.options = opt.options.clone();
                }
            }
            None => {
                message.edns = Some(opt.clone());
            }
        }
    }

    if initial_wire_len <= effective_size {
        return encode_message(message);
    }

    // RFC 8914 §3: EDE options go before any other data, and dropping one sets TC.
    if let Some(opt) = &mut message.edns {
        opt.options.retain(|option| {
            let is_ede = option.code == edns::opt_code::EXTENDED_DNS_ERROR;
            if is_ede {
                initial_wire_len = initial_wire_len.saturating_sub(4 + option.data.len());
                message.header.tc = true;
            }
            !is_ede
        });
    }

    let is_referral = !message.header.aa
        && message.answers.is_empty()
        && message
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::NS);

    // F2: SOA, NSEC/NSEC3 and DO=1 RRSIGs are required in every negative answer,
    // whatever is in the answer section (e.g. CNAME/DNAME chain ending in NXDOMAIN or NODATA).
    let is_negative = message.header.rcode == Rcode::NxDomain
        || message
            .authority
            .iter()
            .any(|rr| rr.rtype == RecordType::SOA);

    let dnssec_ok = server_opt.as_ref().is_some_and(|o| o.dnssec_ok)
        || message.edns.as_ref().is_some_and(|o| o.dnssec_ok);

    let delegation_names: Vec<DnsName> = if is_referral {
        message
            .authority
            .iter()
            .filter(|rr| rr.rtype == RecordType::NS)
            .map(|rr| rr.name.clone())
            .collect()
    } else {
        Vec::new()
    };

    let (an_sizes, ns_sizes, ar_sizes) = match wire_sizes {
        Some([an, ns, ar])
            if an.len() == message.answers.len()
                && ns.len() == message.authority.len()
                && ar.len() == message.additional.len() =>
        {
            (an, ns, ar)
        }
        _ => (
            estimate_sizes(&message.answers),
            estimate_sizes(&message.authority),
            estimate_sizes(&message.additional),
        ),
    };

    let mut answer_groups = group_records(std::mem::take(&mut message.answers), &an_sizes);
    for group in &mut answer_groups {
        if group.key.rtype == RecordType::RRSIG {
            group.is_required = dnssec_ok;
        } else {
            group.is_required = true;
        }
    }

    let mut authority_groups = group_records(std::mem::take(&mut message.authority), &ns_sizes);
    for group in &mut authority_groups {
        if is_negative {
            match group.key.rtype {
                RecordType::SOA => group.is_required = true,
                RecordType::NSEC | RecordType::NSEC3 => group.is_required = true,
                RecordType::RRSIG => group.is_required = dnssec_ok,
                _ => group.is_required = false,
            }
        } else if is_referral {
            match group.key.rtype {
                RecordType::NS => group.is_required = true,
                RecordType::DS => group.is_required = dnssec_ok,
                RecordType::NSEC | RecordType::NSEC3 => group.is_required = dnssec_ok,
                RecordType::RRSIG => group.is_required = dnssec_ok,
                _ => group.is_required = false,
            }
        } else {
            // F3 (amended decision 2): in positive answers (e.g. wildcard expansion),
            // DO=1 NSEC/NSEC3 denial proof and its covering RRSIG in authority are required.
            match group.key.rtype {
                RecordType::NSEC | RecordType::NSEC3 => group.is_required = dnssec_ok,
                RecordType::RRSIG => group.is_required = dnssec_ok,
                _ => group.is_required = false,
            }
        }
    }

    let mut additional_groups = group_records(std::mem::take(&mut message.additional), &ar_sizes);
    for group in &mut additional_groups {
        if is_referral {
            let is_address =
                group.key.rtype == RecordType::A || group.key.rtype == RecordType::AAAA;
            let is_in_domain = is_address
                && delegation_names
                    .iter()
                    .any(|del| group.key.name.is_subdomain_of(del));
            group.is_required = is_in_domain;
        } else {
            group.is_required = false;
        }
    }

    let has_glue = is_referral && !additional_groups.is_empty();

    let mut current_size = initial_wire_len;

    // Step 1: Drop whole optional RRsets starting from the end of the message.
    while current_size > effective_size {
        if let Some(pos) = additional_groups.iter().rposition(|g| !g.is_required) {
            current_size = current_size.saturating_sub(additional_groups[pos].wire_size);
            additional_groups.remove(pos);
        } else if let Some(pos) = authority_groups.iter().rposition(|g| !g.is_required) {
            current_size = current_size.saturating_sub(authority_groups[pos].wire_size);
            authority_groups.remove(pos);
        } else if let Some(pos) = answer_groups.iter().rposition(|g| !g.is_required) {
            current_size = current_size.saturating_sub(answer_groups[pos].wire_size);
            answer_groups.remove(pos);
        } else {
            break;
        }
    }

    // Step 2: Message still exceeds budget. Required data must be cut.
    let mut tc = false;
    if current_size > effective_size {
        tc = true;
        while current_size > effective_size {
            if let Some(group) = additional_groups.pop() {
                current_size = current_size.saturating_sub(group.wire_size);
            } else if let Some(group) = authority_groups.pop() {
                current_size = current_size.saturating_sub(group.wire_size);
            } else if let Some(group) = answer_groups.pop() {
                current_size = current_size.saturating_sub(group.wire_size);
            } else {
                break;
            }
        }
    }

    apply_groups(
        message,
        &answer_groups,
        &authority_groups,
        &additional_groups,
    );
    if tc {
        message.header.tc = true;
    }

    let mut encoded = encode_message(message);

    // If still over effective_size due to compression boundary, drop trailing groups in batches
    for _ in 0..2 {
        if encoded.len() <= effective_size {
            break;
        }
        let mut excess = encoded.len() - effective_size;
        while excess > 0 {
            let removed = if let Some(g) = additional_groups.pop() {
                if g.is_required {
                    message.header.tc = true;
                }
                Some(g.wire_size.max(1))
            } else if let Some(g) = authority_groups.pop() {
                if g.is_required {
                    message.header.tc = true;
                }
                Some(g.wire_size.max(1))
            } else if let Some(g) = answer_groups.pop() {
                if g.is_required {
                    message.header.tc = true;
                }
                Some(g.wire_size.max(1))
            } else {
                None
            };
            match removed {
                Some(sz) => excess = excess.saturating_sub(sz),
                None => break,
            }
        }
        apply_groups(
            message,
            &answer_groups,
            &authority_groups,
            &additional_groups,
        );
        encoded = encode_message(message);
    }

    // RFC 9471 §3.2 warns that zones whose name servers depend on each other
    // fail to resolve without sibling glue. TC=1 lets the client get it when
    // the referral has no address left at all.
    if has_glue && additional_groups.is_empty() && !message.header.tc {
        message.header.tc = true;
        encoded = encode_message(message);
    }

    // F4: If header, question and OPT alone exceed the limit, send header and question
    // with TC=1 and every count but QDCOUNT at 0. Never cut raw bytes!
    if encoded.len() > effective_size {
        message.answers.clear();
        message.authority.clear();
        message.additional.clear();
        message.edns = None;
        message.header.tc = true;
        message.header.an_count = 0;
        message.header.ns_count = 0;
        message.header.ar_count = 0;
        encoded = encode_message(message);
    }
    encoded
}

fn truncate_raw_wire(response: &mut Vec<u8>, effective_size: usize, server_opt: Option<&EdnsOpt>) {
    let reserved_opt = server_opt.map_or(0, |opt| {
        let mut encoded = Vec::new();
        opt.encode_rr(&mut encoded);
        encoded.len()
    });
    let budget = effective_size.saturating_sub(reserved_opt);

    let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
    let section_counts = [
        u16::from_be_bytes([response[6], response[7]]) as usize,
        u16::from_be_bytes([response[8], response[9]]) as usize,
        u16::from_be_bytes([response[10], response[11]]) as usize,
    ];

    let after_questions: Option<usize> = (|| {
        let mut pos = HEADER_SIZE;
        for _ in 0..qd {
            pos = skip_name_wire(response, pos)?;
            if pos.checked_add(4)? > response.len() {
                return None;
            }
            pos += 4;
        }
        Some(pos)
    })();

    let mut kept_counts = [0usize; 3];
    let mut kept_end = after_questions.unwrap_or(HEADER_SIZE);
    let mut stopped = false;

    if let Some(mut pos) = after_questions {
        for (section_index, count) in section_counts.iter().copied().enumerate() {
            for _ in 0..count {
                let Some(next) = skip_rr_wire(response, pos) else {
                    stopped = true;
                    break;
                };
                if next > budget {
                    stopped = true;
                    break;
                }
                let is_opt = section_index == 2
                    && rr_type_wire(response, pos) == Some(u16::from(RecordType::OPT));
                pos = next;
                if !is_opt {
                    kept_end = next;
                    kept_counts[section_index] += 1;
                }
            }
            if stopped {
                break;
            }
        }
    }

    response[2] |= 0x02; // TC = 1
    for (offset, count) in [6usize, 8, 10].into_iter().zip(kept_counts) {
        response[offset..offset + 2].copy_from_slice(&(count as u16).to_be_bytes());
    }
    response.truncate(kept_end);

    if let Some(opt) = server_opt {
        append_opt_and_bump_ar(response, opt);
    }
}

/// Strip answer, authority and additional sections and set `TC=1` for an RRL
/// slip response, keeping header + question (+ server OPT when the query used
/// EDNS). This prompts legitimate clients to retry over TCP while capping
/// amplification to <= 1x.
pub(crate) fn truncate_for_rrl_slip(response: &mut Vec<u8>, server_opt: Option<&EdnsOpt>) {
    if response.len() < HEADER_SIZE {
        return;
    }
    // RFC 7873 §§5.2.3, 5.2.5: the reply to a query with a cookie has one.
    let server_opt = server_opt.cloned().map(|mut opt| {
        let sent = Message::decode(response).ok().and_then(|sent| sent.edns);
        opt.options.extend(
            sent.into_iter()
                .flat_map(|sent| sent.options)
                .filter(|option| option.code == edns::opt_code::COOKIE),
        );
        opt
    });
    let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
    let after_questions = (|| {
        let mut pos = HEADER_SIZE;
        for _ in 0..qd {
            pos = skip_name_wire(response, pos)?;
            if pos.checked_add(4)? > response.len() {
                return None;
            }
            pos += 4;
        }
        Some(pos)
    })();

    let end = match after_questions {
        Some(pos) => pos,
        None => {
            response[4..6].copy_from_slice(&0u16.to_be_bytes());
            HEADER_SIZE
        }
    };

    response[2] |= 0x02; // TC = 1
    response[6..12].fill(0); // ANCOUNT = NSCOUNT = ARCOUNT = 0
    response.truncate(end);

    if let Some(opt) = server_opt {
        append_opt_and_bump_ar(response, &opt);
    }
}

/// Truncate a UDP response if it exceeds the effective size negotiated with
/// the client.
///
/// Implements RFC 2181 §9: TC is set only when required data is cut.
/// Implements RFC 2181 §5: whole RRsets are dropped, never partial RRsets.
/// Implements RFC 9471 §3.1 / §3.2: referral in-domain glue is required,
/// sibling glue is optional as long as some glue is left.
pub(crate) fn truncate_udp_response(
    response: &mut Vec<u8>,
    effective_size: usize,
    server_opt: Option<&EdnsOpt>,
) {
    if response.len() <= effective_size {
        return;
    }
    if response.len() < HEADER_SIZE {
        return;
    }

    if let Ok(mut message) = Message::decode(response) {
        let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
        let section_counts = [
            u16::from_be_bytes([response[6], response[7]]) as usize,
            u16::from_be_bytes([response[8], response[9]]) as usize,
            u16::from_be_bytes([response[10], response[11]]) as usize,
        ];
        let initial_wire_len = response.len();
        let wire_sizes = scan_section_record_sizes(response, qd, section_counts);
        let encoded = truncate_message(
            &mut message,
            effective_size,
            server_opt,
            wire_sizes,
            initial_wire_len,
        );
        *response = encoded;
        return;
    }

    truncate_raw_wire(response, effective_size, server_opt);
}

/// Keep DNS stream responses within the 16-bit message length allowed by
/// DNS/TCP and DNS-over-TLS. Preserve the response OPT while dropping only
/// complete trailing records; the shared truncator updates section counts
/// and sets TC when the original answer cannot fit.
pub(crate) fn limit_dns_stream_response(response: &mut Vec<u8>) -> anyhow::Result<()> {
    if response.len() <= u16::MAX as usize {
        return Ok(());
    }

    let input_len = response.len();
    let input_header = Header::decode(response).ok();
    let response_opt = Message::decode(response)?.edns;
    truncate_udp_response(response, u16::MAX as usize, response_opt.as_ref());
    anyhow::ensure!(
        response.len() <= u16::MAX as usize,
        "DNS stream response remains larger than 65535 octets after truncation"
    );
    tracing::debug!(
        input_len,
        input_tc = input_header.as_ref().is_some_and(|header| header.tc),
        input_answers = input_header.as_ref().map(|header| header.an_count),
        input_authority = input_header.as_ref().map(|header| header.ns_count),
        input_additional = input_header.as_ref().map(|header| header.ar_count),
        output_len = response.len(),
        output_tc = response.get(2).is_some_and(|flags| flags & 0x02 != 0),
        "bounded oversized DNS stream response"
    );
    Ok(())
}

/// Skip one wire-format DNS name starting at `pos` in `buf`. Returns the
/// position just past the end of the name, or `None` if the wire bytes
/// are malformed. Handles both label sequences and 14-bit compression
/// pointers; a pointer always ends the name (2 bytes total).
fn skip_name_wire(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: always 2 bytes regardless of target.
            if pos + 2 > buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            // Reserved label type — malformed.
            return None;
        }
        let label_len = len as usize;
        pos = pos.checked_add(1)?.checked_add(label_len)?;
        if pos > buf.len() {
            return None;
        }
    }
}

/// Return the TYPE field offset safely, without decoding or allocating an RR.
fn rr_type_wire(buf: &[u8], start: usize) -> Option<u16> {
    let type_offset = skip_name_wire(buf, start)?;
    let type_bytes = buf.get(type_offset..type_offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([type_bytes[0], type_bytes[1]]))
}

/// Skip one wire-format resource record starting at `pos`. Returns the
/// position just past RDATA, or `None` on malformed input.
fn skip_rr_wire(buf: &[u8], pos: usize) -> Option<usize> {
    let after_name = skip_name_wire(buf, pos)?;
    // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes
    if after_name.checked_add(10)? > buf.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
    let end = after_name.checked_add(10)?.checked_add(rdlen)?;
    if end > buf.len() {
        return None;
    }
    Some(end)
}

/// Validate that a byte slice is either empty (a Drop response) or a
/// syntactically valid DNS reply: parseable header with QR=1 and an
/// rcode in the well-known set. Used by the fuzz-lite tests.
#[cfg(test)]
pub(crate) fn is_valid_response(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    if buf.len() < HEADER_SIZE {
        return false;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qr = (flags >> 15) & 1 == 1;
    let rcode = (flags & 0x000F) as u8;
    qr && matches!(rcode, 0..=5)
}

/// Classify an error from `TcpListener::accept()` as recoverable.
///
/// A transient error means the listening socket itself is still healthy —
/// a client aborted mid-handshake, the process was interrupted by a signal,
/// or we are briefly out of file descriptors. The accept loop must continue
/// on these, or a single probe can permanently disable TCP DNS (see #72).
///
/// Fatal errors (e.g. `EBADF`, `EINVAL`) indicate the listener socket is
/// broken and the loop should surface the error to its supervisor.
pub(crate) fn is_transient_accept_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::TimedOut
    ) {
        return true;
    }
    if let Some(code) = err.raw_os_error() {
        return code == libc::ECONNABORTED
            || code == libc::ECONNRESET
            || code == libc::EINTR
            || code == libc::EMFILE
            || code == libc::ENFILE
            || code == libc::EPROTO
            || code == libc::ETIMEDOUT;
    }
    false
}

/// Per-process / per-system fd exhaustion. The accept loop should back off
/// briefly instead of hot-spinning, since every call will fail until some
/// existing connection closes.
pub(crate) fn is_resource_exhaustion(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE))
}

#[cfg(test)]
mod ra_header_tests {
    use super::handle_query;
    use crate::auth::zone::Zone;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::cache::CacheStore;
    use crate::dnssec::DnssecValidator;
    use crate::protocol::edns::EdnsOpt;
    use crate::protocol::header::Header;
    use crate::protocol::message::Message;
    use crate::protocol::name::DnsName;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::rdata::{RData, SoaData};
    use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
    use crate::resolver::Resolver;
    use crate::rpz::RpzEngine;

    #[tokio::test]
    async fn unsupported_opcodes_and_zone_transfer_types_return_notimp() {
        let origin = DnsName::from_str("example.test.").unwrap();
        let mut zone = Zone::new(
            origin.clone(),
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
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 80)),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));
        let cache = CacheStore::new(16, 60, 3600, 300);
        let resolver = Some(Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        ));
        let rpz = RpzEngine::new();
        let cases = [
            (Opcode::Notify, RecordType::A),
            (Opcode::Update, RecordType::A),
            (Opcode::IQuery, RecordType::A),
            (Opcode::Unknown(6), RecordType::A),
            (Opcode::Query, RecordType::Unknown(251)),
            (Opcode::Query, RecordType::Unknown(252)),
            (Opcode::Query, RecordType::Unknown(253)),
            (Opcode::Query, RecordType::Unknown(254)),
        ];

        for (opcode, qtype) in cases {
            let wire = Message {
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
                edns: Some(crate::protocol::edns::EdnsOpt {
                    dnssec_ok: true,
                    ..Default::default()
                }),
            }
            .encode();
            let response = handle_query(&wire, &cache, &resolver, &auth, &rpz, true).await;
            let response = Message::decode(&response).unwrap();
            assert_eq!(
                response.header.rcode,
                Rcode::NotImp,
                "opcode={opcode:?}, qtype={qtype:?}"
            );
            assert_eq!(response.header.opcode, opcode);
            assert!(response.header.qr);
            assert!(response.header.rd);
            assert!(response.header.ra);
            assert!(response.answers.is_empty());
            assert_eq!(response.questions[0].qtype, qtype);
            assert!(response.edns.expect("EDNS is retained").dnssec_ok);
        }
    }

    #[tokio::test]
    async fn valid_dns_update_is_not_implemented_and_cannot_change_zone_data() {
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
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("existing.example.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 10)),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);
        let cache = CacheStore::new(16, 60, 3600, 300);
        let resolver = Some(Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        ));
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
            authority: vec![ResourceRecord {
                name: target.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(std::net::Ipv4Addr::new(203, 0, 113, 99)),
            }],
            additional: Vec::new(),
            edns: None,
        }
        .encode();

        let response = handle_query(
            &update,
            &cache,
            &resolver,
            &Some(auth.clone()),
            &RpzEngine::new(),
            false,
        )
        .await;
        let response = Message::decode(&response).unwrap();
        assert_eq!(response.header.rcode, Rcode::NotImp);
        assert_eq!(response.header.opcode, Opcode::Update);
        assert!(response.header.qr);
        assert!(response.answers.is_empty());

        let crate::auth::engine::AuthResult::Answer(after) =
            auth.query(&target, RecordType::A, RecordClass::IN, false)
        else {
            panic!("the zone remains authoritative for the attempted owner");
        };
        assert_eq!(after.header.rcode, Rcode::NxDomain);
        assert!(after.answers.is_empty(), "UPDATE data must not be applied");
    }

    #[tokio::test]
    async fn auth007_dynamic_update_disabled_across_udp_tcp_and_config_fail_closed() {
        use super::{MetricsRegistry, PerSourceStreamLimiter, StreamContext, tcp, udp};
        use crate::auth::{AuthEngine, ZoneCatalog};
        use crate::protocol::edns::EdnsOpt;
        use crate::protocol::rdata::SoaData;
        use crate::security::{acl::RecursionAcl, rate_limit::RateLimiter};
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::watch;

        // 1. Config rejects unknown dynamic-update toggles fail-closed.
        for bad_toml in [
            "[server]\ndynamic_update = true\n",
            "[server]\nallow_update = [\"127.0.0.1/32\"]\n",
        ] {
            assert!(
                toml::from_str::<crate::config::Config>(bad_toml).is_err(),
                "config must reject unrecognized dynamic update option: {bad_toml}"
            );
        }

        // 2. Live authoritative zone served on real UDP and TCP sockets.
        let origin = DnsName::from_str("example.test.").unwrap();
        let mut zone = Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns.example.test.").unwrap(),
                rname: DnsName::from_str("hostmaster.example.test.").unwrap(),
                serial: 42,
                refresh: 3600,
                retry: 900,
                expire: 604_800,
                minimum: 300,
            },
            300,
        );
        zone.add_record(ResourceRecord {
            name: origin.clone(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(DnsName::from_str("ns.example.test.").unwrap()),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);

        let target = DnsName::from_str("pwn.example.test.").unwrap();
        let update_wire = Message {
            header: Header {
                id: 0xA707,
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
                ar_count: 1,
            },
            questions: vec![Question {
                name: origin.clone(),
                qtype: RecordType::SOA,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: vec![ResourceRecord {
                name: target.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(203, 0, 113, 77)),
            }],
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                dnssec_ok: true,
                ..EdnsOpt::default()
            }),
        }
        .encode();

        let telemetry = Arc::new(MetricsRegistry::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Live UDP listener test
        let udp_sock =
            udp::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();
        let udp_ctx = udp::UdpListenerContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            rrl: crate::security::rrl::ResponseRateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(tokio::sync::Semaphore::new(64)),
            telemetry: telemetry.clone(),
        };
        let udp_task = tokio::spawn(udp::serve_sockets(udp_sock, udp_ctx, shutdown_rx.clone()));

        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp.send_to(&update_wire, udp_addr).await.unwrap();
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), client_udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let udp_resp = Message::decode(&buf[..n]).unwrap();
        assert_eq!(udp_resp.header.rcode, Rcode::NotImp);
        assert_eq!(udp_resp.header.opcode, Opcode::Update);
        assert!(!udp_resp.header.aa);
        assert!(udp_resp.answers.is_empty());

        // Live TCP listener test
        let tcp_sock =
            tcp::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let tcp_addr = tcp_sock.local_addr().unwrap();
        let tcp_ctx = StreamContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(64)),
            per_source_budget: Arc::new(PerSourceStreamLimiter::default()),
            telemetry: telemetry.clone(),
        };
        let tcp_task = tokio::spawn(tcp::serve_listener(tcp_sock, tcp_ctx, shutdown_rx));

        let mut tcp_stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        tcp_stream
            .write_all(&(update_wire.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp_stream.write_all(&update_wire).await.unwrap();
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), tcp_stream.read_exact(&mut len_buf))
            .await
            .unwrap()
            .unwrap();
        let mut tcp_buf = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        tcp_stream.read_exact(&mut tcp_buf).await.unwrap();
        let tcp_resp = Message::decode(&tcp_buf).unwrap();
        assert_eq!(tcp_resp.header.rcode, Rcode::NotImp);
        assert_eq!(tcp_resp.header.opcode, Opcode::Update);
        assert!(!tcp_resp.header.aa);
        assert!(tcp_resp.answers.is_empty());
        drop(tcp_stream);

        // Verify SOA serial and zone contents remain completely untouched.
        let crate::auth::engine::AuthResult::Answer(soa_after) =
            auth.query(&origin, RecordType::SOA, RecordClass::IN, false)
        else {
            panic!("zone apex must still be authoritative");
        };
        assert!(matches!(
            soa_after.answers.first().map(|r| &r.rdata),
            Some(RData::SOA(soa)) if soa.serial == 42
        ));
        let crate::auth::engine::AuthResult::Answer(target_after) =
            auth.query(&target, RecordType::A, RecordClass::IN, false)
        else {
            panic!("zone must remain authoritative");
        };
        assert_eq!(target_after.header.rcode, Rcode::NxDomain);

        shutdown_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), udp_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), tcp_task).await;
    }

    /// Zone transfers (AXFR/IXFR) and DNS NOTIFY are not claimed as supported
    /// (AUTH-006); they fail closed with NOTIMP over live UDP and TCP listeners
    /// without disclosing zone records, and capabilities explicitly report
    /// `features.zone_transfers = "unsupported"`.
    #[tokio::test]
    async fn auth006_transfers_and_notify_fail_closed_notimp_across_udp_tcp_and_capabilities() {
        use crate::listener::{PerSourceStreamLimiter, StreamContext, tcp, udp};
        use crate::security::acl::RecursionAcl;
        use crate::security::rate_limit::RateLimiter;
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin = DnsName::from_str("xfer.example.test").unwrap();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns1.xfer.example.test. hostmaster.xfer.example.test. 7 3600 900 604800 300\n@ NS ns1.xfer.example.test.\nns1 A 192.0.2.1\nsecret-host A 192.0.2.99\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = AuthEngine::new(catalog);

        let telemetry = Arc::new(crate::telemetry::MetricsRegistry::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let udp_sock =
            udp::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();
        let udp_ctx = udp::UdpListenerContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            rrl: crate::security::rrl::ResponseRateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            inflight: Arc::new(tokio::sync::Semaphore::new(64)),
            telemetry: telemetry.clone(),
        };
        let udp_task = tokio::spawn(udp::serve_sockets(udp_sock, udp_ctx, shutdown_rx.clone()));

        let tcp_sock =
            tcp::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let tcp_addr = tcp_sock.local_addr().unwrap();
        let tcp_ctx = StreamContext {
            cache: CacheStore::new(16, 60, 3600, 300),
            resolver: None,
            auth: Some(auth.clone()),
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all_for_test(),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(64)),
            per_source_budget: Arc::new(PerSourceStreamLimiter::default()),
            telemetry: telemetry.clone(),
        };
        let tcp_task = tokio::spawn(tcp::serve_listener(tcp_sock, tcp_ctx, shutdown_rx));

        let cases = [
            ("AXFR", Opcode::Query, RecordType::Unknown(252)),
            ("IXFR", Opcode::Query, RecordType::Unknown(251)),
            ("NOTIFY", Opcode::Notify, RecordType::SOA),
        ];
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut tcp_stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();

        for (index, (label, opcode, qtype)) in cases.iter().enumerate() {
            let id = 0x6600 + index as u16;
            let req = Message {
                header: Header {
                    id,
                    qr: false,
                    opcode: *opcode,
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
                    name: origin.clone(),
                    qtype: *qtype,
                    qclass: RecordClass::IN,
                }],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            }
            .encode();

            client_udp.send_to(&req, udp_addr).await.unwrap();
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(2), client_udp.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let udp_resp = Message::decode(&buf[..n]).unwrap();
            assert_eq!(udp_resp.header.rcode, Rcode::NotImp, "UDP {label}");
            assert_eq!(udp_resp.header.opcode, *opcode, "UDP {label} opcode");
            assert!(
                udp_resp.answers.is_empty(),
                "UDP {label} must not leak records"
            );

            tcp_stream
                .write_all(&(req.len() as u16).to_be_bytes())
                .await
                .unwrap();
            tcp_stream.write_all(&req).await.unwrap();
            let mut len_buf = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(2), tcp_stream.read_exact(&mut len_buf))
                .await
                .unwrap()
                .unwrap();
            let mut tcp_buf = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
            tcp_stream.read_exact(&mut tcp_buf).await.unwrap();
            let tcp_resp = Message::decode(&tcp_buf).unwrap();
            assert_eq!(tcp_resp.header.rcode, Rcode::NotImp, "TCP {label}");
            assert_eq!(tcp_resp.header.opcode, *opcode, "TCP {label} opcode");
            assert!(
                tcp_resp.answers.is_empty(),
                "TCP {label} must not leak records"
            );
        }
        drop(tcp_stream);

        #[cfg(feature = "postgres")]
        {
            let caps =
                crate::api::capabilities::payload(&crate::api::capabilities::CapabilitiesInput {
                    mode: "both",
                    resolution_mode: "iterative",
                    udp_addresses: &[udp_addr],
                    tcp_addresses: &[tcp_addr],
                    dot_addresses: None,
                    doh_addresses: None,
                    doh_path: None,
                    doq_addresses: None,
                    dot_upstream_configured: false,
                    doh_upstream_configured: false,
                    doq_upstream_configured: false,
                    zone_transfers_configured: false,
                    online_dnssec_signing_configured: false,
                    resolver_enabled: true,
                    dnssec_enabled: true,
                    qname_minimization_configured: true,
                    rpz_enabled: false,
                    dns64_enabled: false,
                    udp_inflight_limit: 1024,
                    tcp_per_source_limit: 64,
                    query_timeout_ms: 0,
                });
            assert_eq!(caps["features"]["zone_transfers"], "disabled");
        }

        shutdown_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), udp_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), tcp_task).await;
    }

    #[tokio::test]
    async fn authoritative_answer_advertises_recursion_only_when_available_to_client() {
        let origin = DnsName::from_str("example.test.").unwrap();
        let mut zone = Zone::new(
            origin.clone(),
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
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 80)),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));
        let cache = CacheStore::new(16, 60, 3600, 300);
        let resolver = Some(Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        ));
        let query = Message {
            header: Header {
                id: 0xA103,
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

        let allowed = handle_query(&query, &cache, &resolver, &auth, &RpzEngine::new(), true).await;
        let allowed = Message::decode(&allowed).unwrap();
        assert!(allowed.header.aa);
        assert!(
            allowed.header.ra,
            "authoritative answers still advertise available recursion"
        );

        let denied = handle_query(&query, &cache, &resolver, &auth, &RpzEngine::new(), false).await;
        let denied = Message::decode(&denied).unwrap();
        assert!(denied.header.aa);
        assert!(
            !denied.header.ra,
            "recursion denied to this client must not be advertised"
        );
    }

    #[tokio::test]
    async fn ds_at_child_apex_uses_recursive_parent_lookup_when_allowed() {
        use tokio::net::UdpSocket;
        use tokio::time::{Duration, timeout};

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
        let auth = Some(AuthEngine::new(catalog));

        let cache = CacheStore::new(16, 60, 3600, 300);
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let resolver = Some(Resolver::new(
            cache.clone(),
            vec![upstream_addr],
            2,
            DnssecValidator::new(false),
            false,
            30,
        ));
        let query = Message {
            header: Header {
                id: 0xD501,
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

        let query_cache = cache.clone();
        let query_auth = auth.clone();
        let query_resolver = resolver.clone();
        let query_rpz = RpzEngine::new();
        let exchange = async {
            let response = handle_query(
                &query,
                &query_cache,
                &query_resolver,
                &query_auth,
                &query_rpz,
                true,
            );
            let upstream_exchange = async {
                let mut packet = [0; 512];
                let (length, client) = upstream.recv_from(&mut packet).await.unwrap();
                let forwarded = Message::decode(&packet[..length]).unwrap();
                assert_eq!(forwarded.questions[0].name, child_origin);
                assert_eq!(forwarded.questions[0].qtype, RecordType::DS);
                let ds = ResourceRecord {
                    name: child_origin.clone(),
                    rtype: RecordType::DS,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::DS),
                        data: vec![0x30, 0x39, 15, 2, 0, 1, 2, 3],
                    },
                };
                let upstream_response = Message {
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
                    answers: vec![ds],
                    authority: Vec::new(),
                    additional: Vec::new(),
                    edns: None,
                }
                .encode();
                upstream.send_to(&upstream_response, client).await.unwrap();
            };
            let (wire, ()) = tokio::join!(response, upstream_exchange);
            wire
        };
        let wire = timeout(Duration::from_secs(2), exchange)
            .await
            .expect("DS query should fall through to the configured recursive resolver");
        let response = Message::decode(&wire).unwrap();
        assert_eq!(response.header.rcode, Rcode::NoError);
        assert!(response.answers.iter().any(|rr| rr.rtype == RecordType::DS));

        let mut no_rd_query = Message::decode(&query).unwrap();
        no_rd_query.header.rd = false;
        let no_rd_query = no_rd_query.encode();
        let no_rd_rpz = RpzEngine::new();
        let no_rd_wire = timeout(
            Duration::from_millis(200),
            handle_query(&no_rd_query, &cache, &resolver, &auth, &no_rd_rpz, true),
        )
        .await
        .expect("RD=0 child DS query must not wait for recursive resolution");
        let no_rd_response = Message::decode(&no_rd_wire).unwrap();
        assert!(no_rd_response.header.aa);
        assert!(!no_rd_response.header.rd);
        assert!(no_rd_response.answers.is_empty());
        let mut unexpected_forward = [0; 512];
        assert!(
            timeout(
                Duration::from_millis(50),
                upstream.recv_from(&mut unexpected_forward),
            )
            .await
            .is_err(),
            "RD=0 must not forward the DS query upstream"
        );
    }

    fn test_resolver(cache: &CacheStore) -> Option<Resolver> {
        Some(Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            DnssecValidator::new(false),
            false,
            30,
        ))
    }

    /// A query header with the given QDCOUNT; other counts are recomputed by
    /// `Message::encode`.
    fn header(id: u16, opcode: Opcode, qd_count: u16) -> Header {
        Header {
            id,
            qr: false,
            opcode,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            ad: false,
            cd: true,
            rcode: Rcode::NoError,
            qd_count,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        }
    }

    fn question(name: &str, qtype: RecordType) -> Question {
        Question {
            name: DnsName::from_str(name).unwrap(),
            qtype,
            qclass: RecordClass::IN,
        }
    }

    #[tokio::test]
    async fn a_response_is_never_answered() {
        // TRANS-A-2 / WIRE-A-9: QR=1 marks a response; answering it reflects
        // traffic and lets two servers loop. An empty reply means "send
        // nothing" on every transport.
        let cache = CacheStore::new(16, 60, 3600, 300);
        let resolver = test_resolver(&cache);
        let rpz = RpzEngine::new();
        let mut response = Message {
            header: header(0xA009, Opcode::Query, 1),
            questions: vec![question("www.example.test.", RecordType::A)],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        for (qr_flags, edns, qd) in [
            (0x8180u16, false, 1usize),
            (0x8000, true, 1),
            (0x8583, false, 2),
            (0x8000, false, 0),
        ] {
            response.edns = edns.then(EdnsOpt::default);
            response.questions = vec![question("www.example.test.", RecordType::A); qd];
            let mut wire = response.encode();
            wire[2..4].copy_from_slice(&qr_flags.to_be_bytes());
            for recursion_allowed in [true, false] {
                let reply =
                    handle_query(&wire, &cache, &resolver, &None, &rpz, recursion_allowed).await;
                assert!(reply.is_empty(), "flags {qr_flags:#06x} qd {qd}: {reply:?}");
            }
        }
        // A truncated header with QR=1 is dropped too.
        assert!(
            handle_query(&[0, 1, 0x80], &cache, &resolver, &None, &rpz, true)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn known_types_loaded_in_generic_form_are_chased_and_get_additional_data() {
        // WIRE-A-5, RFC 3597 §5: a CNAME written as `CNAME \# ...` is
        // followed, and an MX written in \# form gets its exchange's address
        // in the additional section, exactly as in their usual form.
        let origin = DnsName::from_str("example.com.").unwrap();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$TTL 300\n@ SOA ns admin 1 3600 900 604800 300\n@ NS ns\n\
             www CNAME \\# 15 0174076578616d706c6503636f6d00\n\
             t A 192.0.2.1\n\
             @ MX \\# 18 000a026d78076578616d706c6503636f6d00\n\
             mx A 192.0.2.25\n",
            &origin,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));
        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let ask = |name: &str, qtype: RecordType| {
            Message {
                header: header(0xA015, Opcode::Query, 1),
                questions: vec![question(name, qtype)],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            }
            .encode()
        };

        let reply = handle_query(
            &ask("www.example.com.", RecordType::A),
            &cache,
            &None,
            &auth,
            &rpz,
            false,
        )
        .await;
        let reply = Message::decode(&reply).unwrap();
        assert_eq!(reply.header.rcode, Rcode::NoError);
        assert_eq!(
            reply
                .answers
                .iter()
                .map(|rr| rr.rdata.clone())
                .collect::<Vec<_>>(),
            [
                RData::CNAME(DnsName::from_str("t.example.com.").unwrap()),
                RData::A("192.0.2.1".parse().unwrap()),
            ]
        );

        let reply = handle_query(
            &ask("example.com.", RecordType::MX),
            &cache,
            &None,
            &auth,
            &rpz,
            false,
        )
        .await;
        let reply = Message::decode(&reply).unwrap();
        assert!(matches!(
            reply.answers[0].rdata,
            RData::MX { preference: 10, .. }
        ));
        assert!(
            reply
                .additional
                .iter()
                .any(|rr| rr.rdata == RData::A("192.0.2.25".parse().unwrap())),
            "{:?}",
            reply.additional
        );
    }

    /// Issue #39, RFC 1035 §4.1.1: an authoritative-only server refuses a
    /// name outside every served zone and a class no zone serves (RCODE 5,
    /// AA=0, RA=0) and still answers its own zone authoritatively.
    #[tokio::test]
    async fn authoritative_only_server_refuses_names_and_classes_it_does_not_serve() {
        let origin = DnsName::from_str("example.test.").unwrap();
        let mut zone = Zone::new(
            origin.clone(),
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
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 80)),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));
        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let wire = |id: u16, name: &str, qclass: RecordClass| {
            let mut question = question(name, RecordType::A);
            question.qclass = qclass;
            Message {
                header: header(id, Opcode::Query, 1),
                questions: vec![question],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            }
            .encode()
        };
        for recursion_allowed in [true, false] {
            for (query, rcode, aa) in [
                (
                    wire(0xA101, "www.example.net.", RecordClass::IN),
                    Rcode::Refused,
                    false,
                ),
                (
                    wire(0xA102, "www.example.test.", RecordClass::CH),
                    Rcode::Refused,
                    false,
                ),
                (
                    wire(0xA103, "www.example.test.", RecordClass::IN),
                    Rcode::NoError,
                    true,
                ),
            ] {
                let reply =
                    handle_query(&query, &cache, &None, &auth, &rpz, recursion_allowed).await;
                let reply = Message::decode(&reply).unwrap();
                assert_eq!(reply.header.rcode, rcode, "{:?}", reply.questions);
                assert_eq!(reply.header.aa, aa, "{:?}", reply.questions);
                assert!(!reply.header.ra);
                assert!(reply.header.rd, "RD is echoed");
                assert_eq!(reply.questions.len(), 1, "the question is echoed");
            }
        }
    }

    #[tokio::test]
    async fn refused_without_a_resolver_does_not_claim_recursion() {
        // WIRE-A-10: authoritative-only mode, a name outside every zone.
        // Issue #39: the answer is REFUSED (a policy refusal, RFC 1035
        // §4.1.1), not SERVFAIL (a server fault); it was SERVFAIL before.
        let cache = CacheStore::new(16, 60, 3600, 300);
        let auth = Some(AuthEngine::new(ZoneCatalog::new()));
        let rpz = RpzEngine::new();
        let wire = Message {
            header: header(0xA010, Opcode::Query, 1),
            questions: vec![question("other.test.", RecordType::A)],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();
        for recursion_allowed in [true, false] {
            let reply = handle_query(&wire, &cache, &None, &auth, &rpz, recursion_allowed).await;
            let reply = Message::decode(&reply).unwrap();
            assert_eq!(reply.header.rcode, Rcode::Refused);
            assert!(!reply.header.aa, "acl allows: {recursion_allowed}");
            assert!(!reply.header.ra, "acl allows: {recursion_allowed}");
        }
    }

    #[tokio::test]
    async fn slow_path_errors_echo_opcode_and_state_recursion_availability() {
        // WIRE-A-10: QDCOUNT=2 skips the fast parser. SERVFAIL (decodable)
        // and FORMERR (undecodable) must echo OPCODE, RD and CD, and set RA
        // exactly when recursion is available to this client.
        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let decodable = Message {
            header: header(0xA011, Opcode::Query, 2),
            questions: vec![
                question("one.example.test.", RecordType::A),
                question("two.example.test.", RecordType::AAAA),
            ],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();
        // The same question section, then an A RR in Additional with
        // RDLENGTH 3: the framing is valid but the message does not decode.
        let mut undecodable = decodable.clone();
        undecodable[11] = 1;
        undecodable.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
        assert!(Message::decode(&undecodable).is_err());

        for (wire, rcode) in [
            (&decodable, Rcode::ServFail),
            (&undecodable, Rcode::FormErr),
        ] {
            for (resolver, recursion_allowed, ra) in [
                (test_resolver(&cache), true, true),
                (test_resolver(&cache), false, false),
                (None, true, false),
            ] {
                let reply =
                    handle_query(wire, &cache, &resolver, &None, &rpz, recursion_allowed).await;
                let reply = Message::decode(&reply).unwrap();
                assert_eq!(reply.header.rcode, rcode);
                assert_eq!(reply.header.id, 0xA011);
                assert_eq!(reply.header.opcode, Opcode::Query);
                assert!(reply.header.rd);
                assert!(reply.header.cd);
                assert_eq!(reply.header.ra, ra, "{rcode:?} acl {recursion_allowed}");
                assert_eq!(reply.questions.len(), 2);
                assert!(reply.edns.is_none(), "no OPT without a client OPT");
            }
        }
    }

    #[tokio::test]
    async fn slow_path_answers_badvers_for_an_unsupported_edns_version() {
        // WIRE-A-12 (a), RFC 6891 §6.1.3: QDCOUNT 0 or 2 with OPT VERSION 1
        // gets BADVERS (16), with an OPT that advertises version 0.
        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        for questions in [
            Vec::new(),
            vec![
                question("one.example.test.", RecordType::A),
                question("two.example.test.", RecordType::AAAA),
            ],
        ] {
            let wire = Message {
                header: header(0xA012, Opcode::Query, questions.len() as u16),
                questions: questions.clone(),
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
            let reply = handle_query(&wire, &cache, &None, &None, &rpz, true).await;
            let reply = Message::decode(&reply).unwrap();
            assert_eq!(reply.rcode_value(), 16, "QDCOUNT {}", questions.len());
            assert_eq!(reply.header.rcode, Rcode::NoError);
            assert_eq!(reply.questions, questions);
            assert!(!reply.header.ra);
            let opt = reply.edns.expect("BADVERS travels in the OPT");
            assert_eq!(opt.version, 0);
            assert!(opt.dnssec_ok, "DO is echoed");
        }
    }

    #[tokio::test]
    async fn slow_path_formerr_after_a_valid_opt_carries_an_opt() {
        // WIRE-A-12 (b), RFC 6891 §6.1.1: QDCOUNT 2, an A RR with RDLENGTH 3
        // in Additional, then a valid OPT. The framing is valid, so the OPT
        // was read; the message does not decode, so the answer is FORMERR,
        // and it must carry an OPT that echoes DO.
        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let mut wire = Message {
            header: header(0xA013, Opcode::Query, 2),
            questions: vec![
                question("one.example.test.", RecordType::A),
                question("two.example.test.", RecordType::AAAA),
            ],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
        .encode();
        wire[11] = 2;
        wire.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
        EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        }
        .encode_rr(&mut wire);
        assert!(Message::decode(&wire).is_err());
        assert!(super::parse_edns_from_query(&wire).unwrap().is_some());

        let reply = handle_query(&wire, &cache, &None, &None, &rpz, true).await;
        let reply = Message::decode(&reply).unwrap();
        assert_eq!(reply.header.rcode, Rcode::FormErr);
        assert_eq!(reply.questions.len(), 2);
        let opt = reply.edns.expect("FORMERR to an EDNS query carries OPT");
        assert!(opt.dnssec_ok);
        assert_eq!(opt.extended_rcode, 0);
    }
}

#[cfg(test)]
mod accept_error_tests {
    //! Regression tests for #72: a single transient accept() error must not
    //! permanently kill the TCP / DoT listener.

    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn econnaborted_is_transient() {
        // The exact error observed in production (FreeBSD errno 53).
        let err = Error::from_raw_os_error(libc::ECONNABORTED);
        assert!(is_transient_accept_error(&err));
        assert!(!is_resource_exhaustion(&err));
    }

    #[test]
    fn connection_reset_is_transient() {
        let err = Error::from_raw_os_error(libc::ECONNRESET);
        assert!(is_transient_accept_error(&err));
    }

    #[test]
    fn interrupted_is_transient() {
        let err = Error::from(ErrorKind::Interrupted);
        assert!(is_transient_accept_error(&err));
        let err_raw = Error::from_raw_os_error(libc::EINTR);
        assert!(is_transient_accept_error(&err_raw));
    }

    #[test]
    fn timed_out_is_transient() {
        let err = Error::from(ErrorKind::TimedOut);
        assert!(is_transient_accept_error(&err));
    }

    #[test]
    fn eproto_is_transient() {
        let err = Error::from_raw_os_error(libc::EPROTO);
        assert!(is_transient_accept_error(&err));
    }

    #[test]
    fn emfile_is_transient_and_exhaustion() {
        let err = Error::from_raw_os_error(libc::EMFILE);
        assert!(is_transient_accept_error(&err));
        assert!(is_resource_exhaustion(&err));
    }

    #[test]
    fn enfile_is_transient_and_exhaustion() {
        let err = Error::from_raw_os_error(libc::ENFILE);
        assert!(is_transient_accept_error(&err));
        assert!(is_resource_exhaustion(&err));
    }

    #[test]
    fn permission_denied_is_fatal() {
        let err = Error::from(ErrorKind::PermissionDenied);
        assert!(!is_transient_accept_error(&err));
    }

    #[test]
    fn bad_fd_is_fatal() {
        // EBADF indicates the listener socket itself is broken.
        let err = Error::from_raw_os_error(libc::EBADF);
        assert!(!is_transient_accept_error(&err));
    }

    #[test]
    fn invalid_input_is_fatal() {
        let err = Error::from(ErrorKind::InvalidInput);
        assert!(!is_transient_accept_error(&err));
    }
}

#[cfg(test)]
mod edns_listener_tests {
    //! Phase C: EDNS(0) buffer-size negotiation, BADVERS, OPT on responses.

    use super::*;
    use crate::protocol::edns::{EdnsOpt, EdnsOption};
    use crate::rpz::RpzEngine;

    fn build_query_with_opt(id: u16, qname: &str, opt: &EdnsOpt) -> Vec<u8> {
        let header = Header {
            id,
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
            ar_count: 1,
        };
        let mut buf = Vec::with_capacity(64);
        header.encode(&mut buf);
        DnsName::from_str(qname).unwrap().encode(&mut buf);
        buf.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        buf.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        opt.encode_rr(&mut buf);
        buf
    }

    fn build_query_without_opt(id: u16, qname: &str) -> Vec<u8> {
        let header = Header {
            id,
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
            ar_count: 0,
        };
        let mut buf = Vec::with_capacity(64);
        header.encode(&mut buf);
        DnsName::from_str(qname).unwrap().encode(&mut buf);
        buf.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        buf.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        buf
    }

    #[test]
    fn parse_edns_extracts_client_opt() {
        let expected = EdnsOpt {
            udp_payload_size: 4096,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: true,
            z: 0,
            options: vec![EdnsOption {
                code: 10,
                data: b"cookie12".to_vec(),
            }],
        };
        let wire = build_query_with_opt(0xAB, "example.com", &expected);
        let got = parse_edns_from_query(&wire)
            .expect("valid message")
            .expect("must find OPT");
        assert_eq!(got, expected);
    }

    #[test]
    fn parse_edns_returns_none_without_opt() {
        let wire = build_query_without_opt(1, "example.com");
        assert_eq!(parse_edns_from_query(&wire), Ok(None));
    }

    #[test]
    fn duplicate_opt_is_malformed_instead_of_being_treated_as_no_edns() {
        let mut wire = build_query_with_opt(2, "example.com", &EdnsOpt::default());
        EdnsOpt::default().encode_rr(&mut wire);
        wire[10..12].copy_from_slice(&2u16.to_be_bytes());

        assert_eq!(
            parse_edns_from_query(&wire),
            Err(EdnsQueryError::MalformedOpt { dnssec_ok: false })
        );
    }

    #[test]
    fn malformed_edns_option_is_not_downgraded_to_a_non_edns_query() {
        let mut wire = build_query_with_opt(3, "example.com", &EdnsOpt::default());
        let opt_offset = wire.len() - 11;
        wire[opt_offset + 9..opt_offset + 11].copy_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&[0, 10, 0, 1]); // option says one data byte, but none follows

        assert_eq!(
            parse_edns_from_query(&wire),
            Err(EdnsQueryError::MalformedOpt { dnssec_ok: false })
        );
    }

    #[test]
    fn opt_in_answer_section_is_malformed() {
        let mut wire = build_query_with_opt(4, "example.com", &EdnsOpt::default());
        let opt = wire.split_off(wire.len() - 11);
        wire[6..8].copy_from_slice(&1u16.to_be_bytes());
        wire[10..12].copy_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(&opt);

        assert_eq!(
            parse_edns_from_query(&wire),
            Err(EdnsQueryError::MalformedOpt { dnssec_ok: false })
        );
    }

    #[test]
    fn truncated_opt_fixed_fields_are_classified_as_malformed_opt() {
        let mut wire = build_query_with_opt(5, "example.com", &EdnsOpt::default());
        wire.truncate(wire.len() - 8); // Keep only root NAME and OPT TYPE.

        assert_eq!(
            parse_edns_from_query(&wire),
            Err(EdnsQueryError::MalformedOpt { dnssec_ok: false })
        );
    }

    #[test]
    fn truncated_duplicate_opt_keeps_do_from_the_complete_query_opt() {
        let first_opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let mut wire = build_query_with_opt(0xBEEF, "example.com", &first_opt);
        wire.extend_from_slice(&[0, 0, u16::from(RecordType::OPT) as u8]);
        wire[10..12].copy_from_slice(&2u16.to_be_bytes());

        assert_eq!(
            parse_edns_from_query(&wire),
            Err(EdnsQueryError::MalformedOpt { dnssec_ok: true })
        );
    }

    #[test]
    fn opt_with_non_root_owner_is_malformed() {
        let mut wire = build_query_with_opt(6, "example.com", &EdnsOpt::default());
        let opt_start = wire.len() - 11;
        let mut owner = Vec::new();
        DnsName::from_str("not-root.example")
            .unwrap()
            .encode(&mut owner);
        wire.splice(opt_start..opt_start + 1, owner);

        assert_eq!(
            parse_edns_from_query(&wire),
            Err(EdnsQueryError::MalformedOpt { dnssec_ok: false })
        );
    }

    #[test]
    fn unknown_edns_option_and_reserved_z_bits_are_accepted() {
        let opt = EdnsOpt {
            z: 0x0021,
            options: vec![crate::protocol::edns::EdnsOption {
                code: 65000,
                data: vec![0xAA, 0x55],
            }],
            ..EdnsOpt::default()
        };
        let wire = build_query_with_opt(7, "example.com", &opt);

        let parsed = parse_edns_from_query(&wire)
            .expect("unknown option and reserved flags are ignored")
            .expect("query contains OPT");
        assert_eq!(parsed.z, opt.z);
        assert_eq!(parsed.options, opt.options);
    }

    #[test]
    fn trailing_octets_after_edns_sections_are_malformed() {
        let mut wire = build_query_with_opt(8, "example.com", &EdnsOpt::default());
        wire.extend_from_slice(&[0xDE, 0xAD]);

        assert_eq!(
            parse_edns_from_query(&wire),
            Err(EdnsQueryError::MessageWithOpt { dnssec_ok: false })
        );
    }

    #[tokio::test]
    async fn trailing_octets_after_opt_return_formerr_with_opt_and_do() {
        let opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let mut wire = build_query_with_opt(0x6891, "example.test", &opt);
        wire.extend_from_slice(&[0xDE, 0xAD]);

        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let response = handle_query(&wire, &cache, &None, &None, &rpz, true).await;
        let response = Message::decode(&response).expect("valid FORMERR response");

        assert_eq!(response.header.rcode, Rcode::FormErr);
        assert_eq!(response.questions.len(), 1);
        let response_opt = response.edns.expect("EDNS request receives OPT response");
        assert!(response_opt.dnssec_ok, "echo the request's DO bit");
    }

    #[tokio::test]
    async fn slow_path_servfail_preserves_edns_do_for_multi_question_query() {
        let query = Message {
            header: Header {
                id: 0x3225,
                qr: false,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 2,
                an_count: 0,
                ns_count: 0,
                ar_count: 1,
            },
            questions: vec![
                Question {
                    name: DnsName::from_str("one.example.test").unwrap(),
                    qtype: RecordType::A,
                    qclass: RecordClass::IN,
                },
                Question {
                    name: DnsName::from_str("two.example.test").unwrap(),
                    qtype: RecordType::AAAA,
                    qclass: RecordClass::IN,
                },
            ],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                dnssec_ok: true,
                ..EdnsOpt::default()
            }),
        }
        .encode();

        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let response = handle_query(&query, &cache, &None, &None, &rpz, true).await;
        let response = Message::decode(&response).expect("valid SERVFAIL response");

        assert_eq!(response.header.rcode, Rcode::ServFail);
        assert_eq!(response.questions.len(), 2);
        let response_opt = response.edns.expect("EDNS query receives OPT response");
        assert!(response_opt.dnssec_ok, "RFC 3225 requires DO echo");
    }

    #[tokio::test]
    async fn multi_question_malformed_opt_formerr_keeps_questions_opt_and_do() {
        let mut query = Message {
            header: Header {
                id: 0x6891,
                qr: false,
                opcode: crate::protocol::opcode::Opcode::Update,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                ad: false,
                cd: true,
                rcode: Rcode::NoError,
                qd_count: 2,
                an_count: 0,
                ns_count: 0,
                ar_count: 1,
            },
            questions: vec![
                Question {
                    name: DnsName::from_str("one.example.test").unwrap(),
                    qtype: RecordType::A,
                    qclass: RecordClass::IN,
                },
                Question {
                    name: DnsName::from_str("two.example.test").unwrap(),
                    qtype: RecordType::AAAA,
                    qclass: RecordClass::IN,
                },
            ],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                dnssec_ok: true,
                ..EdnsOpt::default()
            }),
        }
        .encode();
        EdnsOpt::default().encode_rr(&mut query);
        query[10..12].copy_from_slice(&2u16.to_be_bytes());

        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let response = handle_query(&query, &cache, &None, &None, &rpz, true).await;
        let response = Message::decode(&response).expect("valid FORMERR response");

        assert_eq!(response.header.rcode, Rcode::FormErr);
        assert_eq!(
            response.header.opcode,
            crate::protocol::opcode::Opcode::Update
        );
        assert!(response.header.rd);
        assert!(response.header.cd);
        assert_eq!(response.questions.len(), 2);
        let response_opt = response.edns.expect("EDNS error reply retains OPT");
        assert!(response_opt.dnssec_ok, "DO must be echoed");
    }

    /// The synchronous builder that answers a name outside every served zone
    /// without a resolver (REFUSED since issue #39, SERVFAIL before) echoes
    /// the client's DO bit and never claims recursion.
    #[test]
    fn synchronous_refused_builder_echoes_client_do() {
        let client_opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let query_header = Header {
            id: 0x3225,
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
            ar_count: 1,
        };
        let response = build_refused_fast(
            &query_header,
            &DnsName::from_str("missing.example.test").unwrap(),
            RecordType::A,
            RecordClass::IN,
            Some(&client_opt),
        );
        let response = Message::decode(&response).unwrap();

        assert_eq!(response.header.rcode, Rcode::Refused);
        assert_eq!(response.header.id, 0x3225);
        assert!(response.header.rd);
        assert!(!response.header.ra);
        assert!(!response.header.aa);
        assert!(response.edns.unwrap().dnssec_ok);
    }

    #[test]
    fn effective_size_honors_client_advertisement() {
        let runtime_size = edns::runtime().udp_payload_size;
        let mut opt = EdnsOpt {
            udp_payload_size: 4096,
            ..Default::default()
        };
        // Clamped to the server's configured runtime size.
        assert_eq!(
            effective_udp_response_size(Some(&opt)),
            runtime_size as usize
        );

        opt.udp_payload_size = 768;
        assert_eq!(effective_udp_response_size(Some(&opt)), 768);

        // Buggy client advertises below the 512 floor.
        opt.udp_payload_size = 200;
        assert_eq!(
            effective_udp_response_size(Some(&opt)),
            MIN_UDP_PAYLOAD_SIZE as usize
        );

        opt.udp_payload_size = MIN_UDP_PAYLOAD_SIZE;
        assert_eq!(
            effective_udp_response_size(Some(&opt)),
            MIN_UDP_PAYLOAD_SIZE as usize
        );
    }

    #[test]
    fn effective_size_falls_back_to_legacy_without_edns() {
        assert_eq!(effective_udp_response_size(None), LEGACY_UDP_LIMIT);
    }

    #[tokio::test]
    async fn badvers_returned_for_unsupported_version() {
        // EDNS version 1 — we only implement 0.
        let opt = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 1,
            dnssec_ok: true,
            z: 0,
            options: Vec::new(),
        };
        let mut wire = build_query_with_opt(0x1234, "example.com", &opt);
        // An UPDATE opcode with RD and CD set must retain those request
        // header fields in the BADVERS response.
        let request_flags = (5u16 << 11) | (1 << 8) | (1 << 4);
        wire[2..4].copy_from_slice(&request_flags.to_be_bytes());

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let rpz = RpzEngine::new();
        let resolver = Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            crate::dnssec::validator::DnssecValidator::new(false),
            false,
            30,
        );
        let resp = handle_query(&wire, &cache, &Some(resolver), &None, &rpz, true).await;

        // Header id preserved
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        // QR=1
        assert!(resp[2] & 0x80 != 0);
        // Low 4 bits of rcode = 0 (BADVERS extended-rcode is 16; low nibble is 0)
        assert_eq!(resp[3] & 0x0F, 0);
        // Decode to verify the OPT carries the BADVERS extended-rcode.
        let decoded = Message::decode(&resp).unwrap();
        assert_eq!(decoded.rcode_value(), 16, "BADVERS is extended RCODE 16");
        assert_eq!(decoded.header.opcode, crate::protocol::Opcode::Update);
        assert!(decoded.header.rd);
        assert!(decoded.header.cd);
        assert!(!decoded.header.ad);
        assert!(!decoded.header.aa);
        assert!(decoded.header.ra, "recursion is available to this client");
        let reply_opt = decoded.edns.expect("BADVERS reply must carry OPT");
        assert_eq!(reply_opt.extended_rcode, BADVERS_EXTENDED_RCODE_HI);
        assert_eq!(reply_opt.version, 0, "we advertise our highest supported");
        assert!(reply_opt.dnssec_ok, "RFC 3225 requires copying the DO bit");
    }

    #[tokio::test]
    async fn refused_response_preserves_request_opcode_cd_and_do() {
        let opt = EdnsOpt {
            version: 0,
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let mut wire = build_query_with_opt(0xF00D, "example.test", &opt);
        let request_flags = (1u16 << 8) | (1 << 4);
        wire[2..4].copy_from_slice(&request_flags.to_be_bytes());

        let cache = CacheStore::new(16, 60, 3600, 300);
        let resolver = Resolver::new(
            cache.clone(),
            Vec::new(),
            5,
            crate::dnssec::validator::DnssecValidator::new(false),
            false,
            30,
        );
        let rpz = RpzEngine::new();
        let response = handle_query(&wire, &cache, &Some(resolver), &None, &rpz, false).await;
        let response = Message::decode(&response).expect("valid REFUSED response");

        assert_eq!(response.header.rcode, Rcode::Refused);
        assert_eq!(response.header.opcode, crate::protocol::Opcode::Query);
        assert!(response.header.qr);
        assert!(response.header.rd);
        assert!(response.header.cd);
        assert!(!response.header.ra);
        assert!(response.edns.unwrap().dnssec_ok);
    }

    #[tokio::test]
    async fn malformed_opt_formerr_preserves_available_do_and_header_fields() {
        let opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let mut wire = build_query_with_opt(0xF00E, "example.test", &opt);
        EdnsOpt::default().encode_rr(&mut wire);
        wire[2..4].copy_from_slice(&((5u16 << 11) | (1 << 8) | (1 << 4)).to_be_bytes());
        wire[10..12].copy_from_slice(&2u16.to_be_bytes());

        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let response = handle_query(&wire, &cache, &None, &None, &rpz, true).await;
        let response = Message::decode(&response).expect("valid FORMERR response");

        assert_eq!(response.header.rcode, Rcode::FormErr);
        assert_eq!(response.header.opcode, crate::protocol::Opcode::Update);
        assert!(response.header.rd);
        assert!(response.header.cd);
        let opt = response
            .edns
            .expect("malformed OPT query gets an OPT response");
        assert!(
            opt.dnssec_ok,
            "copy DO from the available malformed OPT fields"
        );
    }

    #[tokio::test]
    async fn wire002_unknown_options_ignored_do_copied_badvers_and_ede27_wire_format() {
        use crate::auth::zone::Zone;
        use crate::auth::{AuthEngine, ZoneCatalog};
        use crate::protocol::edns::opt_code;
        use crate::protocol::rdata::{RData, SoaData};
        use crate::protocol::record::ResourceRecord;

        let origin = DnsName::from_str("edns.test.").unwrap();
        let mut zone = Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns.edns.test.").unwrap(),
                rname: DnsName::from_str("hostmaster.edns.test.").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604_800,
                minimum: 300,
            },
            300,
        );
        zone.add_record(ResourceRecord {
            name: origin.clone(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(DnsName::from_str("ns.edns.test.").unwrap()),
        })
        .unwrap();
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.edns.test.").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 11)),
        })
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let auth = Some(AuthEngine::new(catalog));
        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();

        // 1. Unknown EDNS option codes ignored (RFC 6891 §6.1.2), DO copied (RFC 3225 §3),
        // and payload sizes negotiated across 512 / 1232 / 4096.
        for (payload_size, do_bit) in [(512u16, false), (1232, true), (4096, true)] {
            let opt = EdnsOpt {
                udp_payload_size: payload_size,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: do_bit,
                z: 0x0042, // reserved Z bits must be ignored on receipt and cleared on reply
                options: vec![
                    EdnsOption {
                        code: 65001,
                        data: vec![0xDE, 0xAD, 0xBE, 0xEF],
                    },
                    EdnsOption {
                        code: 65002,
                        data: Vec::new(),
                    },
                ],
            };
            let query = build_query_with_opt(0xE002, "www.edns.test", &opt);
            let resp_wire = handle_query(&query, &cache, &None, &auth, &rpz, false).await;
            let resp = Message::decode(&resp_wire).expect("valid EDNS0 response");
            assert_eq!(resp.header.rcode, Rcode::NoError);
            assert_eq!(resp.answers.len(), 1);
            let resp_opt = resp.edns.expect("response must include OPT");
            assert_eq!(resp_opt.version, 0);
            assert_eq!(resp_opt.dnssec_ok, do_bit);
            assert_eq!(resp_opt.z, 0, "reserved Z bits must be zero in response");
            assert!(
                resp_opt
                    .options
                    .iter()
                    .all(|o| o.code != 65001 && o.code != 65002),
                "unknown EDNS options must be ignored and not echoed"
            );
            assert_eq!(
                effective_udp_response_size(Some(&opt)),
                usize::from(payload_size.clamp(512, server_edns_opt().udp_payload_size))
            );
        }

        // 2. Unsupported EDNS versions (1, 2, 15, 255) return BADVERS (extended RCODE 16) with OPT v0.
        for version in [1u8, 2, 15, 255] {
            let opt = EdnsOpt {
                version,
                dnssec_ok: true,
                ..EdnsOpt::default()
            };
            let query = build_query_with_opt(0xBAD0 + u16::from(version), "www.edns.test", &opt);
            let resp_wire = handle_query(&query, &cache, &None, &auth, &rpz, false).await;
            let resp = Message::decode(&resp_wire).expect("valid BADVERS response");
            assert_eq!(
                resp.rcode_value(),
                16,
                "version={version} must yield BADVERS (16)"
            );
            let resp_opt = resp.edns.expect("BADVERS must include OPT");
            assert_eq!(resp_opt.version, 0);
            assert!(resp_opt.dnssec_ok);
        }

        // 3. RFC 8914 §2 EDE 27 (Unsupported NSEC3 Iterations Value, RFC 9276 §3.2) wire round-trip.
        let mut ede_data = Vec::new();
        ede_data.extend_from_slice(&opt_code::EDE_UNSUPPORTED_NSEC3_ITERATIONS.to_be_bytes());
        ede_data.extend_from_slice(b"NSEC3 iterations exceed limit");
        let ede_opt = EdnsOpt {
            dnssec_ok: true,
            options: vec![EdnsOption {
                code: opt_code::EXTENDED_DNS_ERROR,
                data: ede_data,
            }],
            ..EdnsOpt::default()
        };
        let mut msg = Message {
            header: Header {
                id: 0x8914,
                qr: true,
                opcode: crate::protocol::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: DnsName::from_str("www.edns.test.").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(ede_opt),
        };
        let encoded = msg.encode();
        let decoded = Message::decode(&encoded).expect("EDE 27 message decodes cleanly");
        let opt = decoded.edns.expect("OPT present");
        assert_eq!(opt.options.len(), 1);
        assert_eq!(opt.options[0].code, opt_code::EXTENDED_DNS_ERROR);
        assert_eq!(
            u16::from_be_bytes([opt.options[0].data[0], opt.options[0].data[1]]),
            27
        );
        assert_eq!(&opt.options[0].data[2..], b"NSEC3 iterations exceed limit");
        msg.edns = None;
    }

    #[tokio::test]
    async fn wire002_deterministic_malformed_opt_corpus_never_panics_and_returns_valid_error() {
        let cache = CacheStore::new(16, 60, 3600, 300);
        let rpz = RpzEngine::new();
        let base_query = build_query_without_opt(0xC001, "example.test");

        // Deterministic PRNG (xorshift64) generating 192 malformed OPT mutations across:
        // truncated fixed OPT, length-overflow options, duplicate OPT, non-root OPT owner,
        // OPT in answer section, and trailing garbage bytes.
        let mut state: u64 = 0x5EED_6891_8914_2026;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for case in 0..192usize {
            let mut wire = base_query.clone();
            match case % 6 {
                0 => {
                    // Option length exceeds OPT RDLENGTH.
                    wire[10..12].copy_from_slice(&1u16.to_be_bytes());
                    let rdl = ((next_u64() % 8) + 4) as u16;
                    let opt_len = rdl + 1 + (next_u64() % 32) as u16;
                    wire.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0, 0, 0x80, 0]);
                    wire.extend_from_slice(&rdl.to_be_bytes());
                    wire.extend_from_slice(&((next_u64() % 65535) as u16).to_be_bytes());
                    wire.extend_from_slice(&opt_len.to_be_bytes());
                    for _ in 4..rdl {
                        wire.push(next_u64() as u8);
                    }
                }
                1 => {
                    // Truncated OPT fixed header (1..=9 bytes after root).
                    wire[10..12].copy_from_slice(&1u16.to_be_bytes());
                    let cut = 1 + (next_u64() as usize % 9);
                    let full = [0x00, 0x00, 0x29, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0];
                    wire.extend_from_slice(&full[..cut]);
                }
                2 => {
                    // Duplicate OPT records (RFC 6891 §6.1.1 -> FORMERR).
                    wire[10..12].copy_from_slice(&2u16.to_be_bytes());
                    EdnsOpt::default().encode_rr(&mut wire);
                    EdnsOpt::default().encode_rr(&mut wire);
                }
                3 => {
                    // Non-root owner name on OPT RR.
                    wire[10..12].copy_from_slice(&1u16.to_be_bytes());
                    wire.extend_from_slice(&[3, b'b', b'a', b'd', 0]);
                    wire.extend_from_slice(&[0x00, 0x29, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
                }
                4 => {
                    // OPT placed in Answer section (ANCOUNT=1, ARCOUNT=0).
                    wire[6..8].copy_from_slice(&1u16.to_be_bytes());
                    EdnsOpt::default().encode_rr(&mut wire);
                }
                _ => {
                    // Trailing random bytes after a valid OPT.
                    wire[10..12].copy_from_slice(&1u16.to_be_bytes());
                    EdnsOpt::default().encode_rr(&mut wire);
                    let extra = 1 + (next_u64() as usize % 16);
                    for _ in 0..extra {
                        wire.push(next_u64() as u8);
                    }
                }
            }
            let resp_wire = handle_query(&wire, &cache, &None, &None, &rpz, false).await;
            let resp = Message::decode(&resp_wire).unwrap_or_else(|e| {
                panic!("malformed OPT case {case} produced undecodable response: {e}")
            });
            assert!(resp.header.qr, "case {case} must set QR=1");
            assert!(
                matches!(resp.header.rcode, Rcode::FormErr) || resp.rcode_value() == 16,
                "case {case} expected FORMERR or BADVERS, got {:?} ({})",
                resp.header.rcode,
                resp.rcode_value()
            );
        }
    }

    #[tokio::test]
    async fn rfc9824_nxname_query_returns_formerr_before_resolution() {
        use crate::dnssec::validator::DnssecValidator;
        use tokio::net::UdpSocket;

        let opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let mut wire = build_query_with_opt(0x9824, "example.com", &opt);
        let mut flags = u16::from_be_bytes([wire[2], wire[3]]);
        flags |= 1 << 4; // CD
        wire[2..4].copy_from_slice(&flags.to_be_bytes());
        let qtype_offset = HEADER_SIZE + DnsName::from_str("example.com").unwrap().wire_len();
        wire[qtype_offset..qtype_offset + 2].copy_from_slice(&128u16.to_be_bytes());

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Resolver::new(
            cache.clone(),
            vec![upstream.local_addr().unwrap()],
            5,
            DnssecValidator::new(false),
            false,
            0,
        );
        let rpz = RpzEngine::new();
        let resolver = Some(resolver);
        let auth = None;
        let mut forwarded_packet = [0u8; 512];
        let response = tokio::select! {
            response = handle_query(&wire, &cache, &resolver, &auth, &rpz, true) => response,
            upstream_result = upstream.recv_from(&mut forwarded_packet) => {
                panic!("RFC 9824 QTYPE 128 was forwarded upstream: {upstream_result:?}");
            }
        };
        let decoded = Message::decode(&response).expect("well-formed FORMERR");

        assert_eq!(decoded.header.rcode, Rcode::FormErr);
        assert_eq!(decoded.header.id, 0x9824);
        assert!(decoded.header.rd);
        assert!(decoded.header.cd);
        assert_eq!(decoded.questions[0].qtype, RecordType::Unknown(128));
        assert!(decoded.answers.is_empty());
        let opt = decoded.edns.unwrap();
        assert!(opt.dnssec_ok);
        assert_eq!(opt.ede_codes(), [30], "RFC 9824 section 3.5");

        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                upstream.recv_from(&mut forwarded_packet),
            )
            .await
            .is_err(),
            "RFC 9824 requires a recursive resolver not to forward QTYPE 128 upstream"
        );
    }

    /// RFC 6895 section 3.1: the meta-types are refused before the cache and
    /// the upstream servers; the data types around them are resolved.
    #[tokio::test]
    async fn rfc6895_meta_type_questions_are_not_resolved() {
        use crate::dnssec::validator::DnssecValidator;
        use tokio::net::UdpSocket;

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Some(Resolver::new(
            cache.clone(),
            vec![upstream.local_addr().unwrap()],
            5,
            DnssecValidator::new(false),
            false,
            0,
        ));
        let rpz = RpzEngine::new();
        let qtype_offset = HEADER_SIZE + DnsName::from_str("example.com").unwrap().wire_len();
        let mut packet = [0u8; 512];
        for code in [
            41, 127, 128, 129, 200, 248, 249, 250, 253, 254, 256, 61_440, 65_280,
        ] {
            let mut wire = build_query_with_opt(0x6895, "example.com", &EdnsOpt::default());
            wire[qtype_offset..qtype_offset + 2].copy_from_slice(&u16::to_be_bytes(code));
            let forwarded = tokio::select! {
                response = handle_query(&wire, &cache, &resolver, &None, &rpz, true) => {
                    let response = Message::decode(&response).unwrap();
                    let expected = if code >= 253 { Rcode::NotImp } else { Rcode::FormErr };
                    assert_eq!(response.header.rcode, expected, "type {code}");
                    false
                }
                received = upstream.recv_from(&mut packet) => {
                    received.unwrap();
                    true
                }
            };
            assert_eq!(forwarded, matches!(code, 127 | 256..), "type {code}");
        }
    }

    #[test]
    fn udp_truncation_opt_copies_do_from_valid_and_malformed_edns() {
        let client_opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let valid = server_edns_opt_for_query(Some(&client_opt), None)
            .expect("valid EDNS query gets a response OPT");
        assert!(valid.dnssec_ok);

        let malformed = EdnsQueryError::MalformedOpt { dnssec_ok: true };
        let malformed = server_edns_opt_for_query(None, Some(&malformed))
            .expect("malformed OPT query retains a response OPT");
        assert!(malformed.dnssec_ok);

        assert!(server_edns_opt_for_query(None, Some(&EdnsQueryError::MalformedMessage)).is_none());
    }

    #[tokio::test]
    async fn response_includes_opt_when_client_sent_opt() {
        // The REFUSED path (no resolver / auth / cache entry; SERVFAIL before
        // issue #39) must still carry OPT back because the client asked in
        // EDNS.
        let opt = EdnsOpt {
            udp_payload_size: 2048,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        };
        let wire = build_query_with_opt(0x55AA, "example.com", &opt);

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let rpz = RpzEngine::new();
        let resp = handle_query(&wire, &cache, &None, &None, &rpz, true).await;

        let decoded = Message::decode(&resp).unwrap();
        assert_eq!(decoded.header.rcode, Rcode::Refused);
        assert!(
            decoded.edns.is_some(),
            "OPT-on-query implies OPT-on-response"
        );
        assert_eq!(
            decoded.edns.unwrap().udp_payload_size,
            edns::runtime().udp_payload_size,
            "server advertises its own policy, not the client's"
        );
    }

    #[tokio::test]
    async fn response_omits_opt_when_client_did_not_send_opt() {
        let wire = build_query_without_opt(0x33, "example.com");

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let rpz = RpzEngine::new();
        let resp = handle_query(&wire, &cache, &None, &None, &rpz, true).await;

        let decoded = Message::decode(&resp).unwrap();
        assert!(
            decoded.edns.is_none(),
            "must not introduce OPT the client didn't ask for"
        );
    }

    #[tokio::test]
    async fn resolver_does_not_leak_upstream_opt_to_non_edns_client() {
        use crate::protocol::rdata::RData;
        use crate::protocol::record::ResourceRecord;
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut packet = [0u8; 4096];
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let mut response = Message::decode(&packet[..length]).unwrap();
            response.header.qr = true;
            response.header.aa = false;
            response.header.ra = true;
            let owner = response.questions[0].name.clone();
            response.answers = vec![
                ResourceRecord {
                    name: owner.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, 53)),
                },
                ResourceRecord {
                    name: owner,
                    rtype: RecordType::RRSIG,
                    rclass: RecordClass::IN,
                    ttl: 60,
                    rdata: RData::Raw {
                        type_code: u16::from(RecordType::RRSIG),
                        data: vec![0; 8],
                    },
                },
            ];
            response.edns = Some(EdnsOpt {
                udp_payload_size: 4096,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: response.edns.as_ref().is_some_and(|opt| opt.dnssec_ok),
                z: 0,
                options: vec![EdnsOption {
                    code: crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR,
                    data: vec![0, 27],
                }],
            });
            upstream.send_to(&response.encode(), peer).await.unwrap();
        });

        let resolver = Resolver::new(
            CacheStore::new(16, 60, 3600, 300),
            vec![upstream_address],
            5,
            crate::dnssec::validator::DnssecValidator::new(false),
            false,
            30,
        );
        let query = build_query_without_opt(0x53, "example.com");
        let response = handle_query(
            &query,
            &CacheStore::new(16, 60, 3600, 300),
            &Some(resolver),
            &None,
            &RpzEngine::new(),
            true,
        )
        .await;
        upstream_task.await.unwrap();

        let decoded = Message::decode(&response).unwrap();
        assert!(
            decoded.edns.is_none(),
            "the resolver's upstream OPT must not escape to a client that sent no OPT"
        );
        assert_eq!(decoded.answers.len(), 1);
        assert_eq!(decoded.answers[0].rtype, RecordType::A);
    }

    #[test]
    fn resolver_response_edns_is_scoped_to_client_transaction() {
        let make_response = || {
            let mut response =
                Message::decode(&build_query_without_opt(0x51, "example.com")).unwrap();
            response.edns = Some(EdnsOpt {
                udp_payload_size: 4096,
                extended_rcode: 1,
                version: 0,
                dnssec_ok: true,
                z: 0,
                options: vec![
                    EdnsOption {
                        code: crate::protocol::edns::opt_code::COOKIE,
                        data: b"upstream-cookie".to_vec(),
                    },
                    EdnsOption {
                        code: crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR,
                        data: vec![0, 27],
                    },
                ],
            });
            response
        };

        let mut response = make_response();
        set_client_response_edns(&mut response, None);
        assert!(
            response.edns.is_none(),
            "upstream OPT must not leak to a non-EDNS client"
        );
        assert_eq!(
            response.header.rcode,
            Rcode::ServFail,
            "an extended upstream RCODE must not collapse to its low header nibble"
        );

        let mut no_extended_rcode = make_response();
        no_extended_rcode.edns.as_mut().unwrap().extended_rcode = 0;
        set_client_response_edns(&mut no_extended_rcode, None);
        assert_eq!(no_extended_rcode.header.rcode, Rcode::NoError);

        let mut response = make_response();
        let client_opt = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: true,
            z: 0x0021,
            options: vec![EdnsOption {
                code: 65000,
                data: vec![0xCA, 0xFE],
            }],
        };
        set_client_response_edns(&mut response, Some(&client_opt));
        let response_opt = response.edns.unwrap();
        assert_eq!(
            response_opt.udp_payload_size,
            edns::runtime().udp_payload_size
        );
        assert!(
            response_opt.dnssec_ok,
            "RFC 3225 requires echoing the DO bit"
        );
        assert_eq!(response_opt.z, 0, "reserved flags must be ignored");
        assert_eq!(response_opt.extended_rcode, 1);
        assert_eq!(response_opt.options.len(), 1);
        assert_eq!(
            response_opt.options[0].code,
            edns::opt_code::EXTENDED_DNS_ERROR,
            "forwarding may retain EDE but must discard unrelated upstream options"
        );
        assert_eq!(response_opt.options[0].data, vec![0, 27]);
    }

    #[test]
    fn truncate_preserves_opt_when_client_had_edns() {
        // Build a synthetic large response: question + enough garbage answers
        // to exceed 512 B. Truncation must strip the answers, set TC, and
        // re-append our OPT so the client still learns the server's size.
        let header = Header {
            id: 1,
            qr: true,
            opcode: crate::protocol::opcode::Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        };
        let mut buf = Vec::new();
        header.encode(&mut buf);
        DnsName::from_str("example.com").unwrap().encode(&mut buf);
        buf.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        buf.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        // Pad past the 512 B ceiling.
        buf.extend(std::iter::repeat_n(0u8, 600));

        let client_opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };
        let server_opt = server_edns_opt_for_query(Some(&client_opt), None)
            .expect("an EDNS query requires an OPT after truncation");
        truncate_udp_response(&mut buf, LEGACY_UDP_LIMIT, Some(&server_opt));

        // TC set
        assert!(buf[2] & 0x02 != 0, "TC bit must be set");
        // Fits inside the effective size.
        assert!(buf.len() <= LEGACY_UDP_LIMIT);
        // Reparse — question preserved, OPT re-appended.
        let decoded = Message::decode(&buf).unwrap();
        assert_eq!(decoded.questions.len(), 1);
        assert!(
            decoded.edns.as_ref().unwrap().dnssec_ok,
            "OPT must survive truncation with the client DO bit"
        );
    }

    #[test]
    fn dns_stream_response_over_limit_is_truncated_before_length_prefix_wraps() {
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, ResourceRecord};

        let qname = DnsName::from_str("auth-a.test").unwrap();
        let mut message = Message {
            header: Header {
                id: 0x5a71,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: true,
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
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt::default()),
        };
        for index in 0..245 {
            let text_len = if index == 244 { 120 } else { 255 };
            let mut text = format!("{index:03}").into_bytes();
            text.resize(text_len, b'x');
            let rr_name = DnsName::from_str(&format!("auth-{index}.test")).unwrap();
            message.answers.push(ResourceRecord {
                name: rr_name,
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::TXT(vec![text]),
            });
        }

        let mut wire = message.encode();
        assert!(wire.len() > u16::MAX as usize);
        limit_dns_stream_response(&mut wire).unwrap();
        assert!(wire.len() <= u16::MAX as usize);

        let truncated = Message::decode(&wire).expect("bounded DNS response must decode");
        assert!(truncated.header.tc, "omitted answer data must set TC");
        assert!(truncated.answers.len() < 245);
        assert!(
            !truncated.answers.is_empty(),
            "retain the complete answer prefix that fits"
        );
        assert!(truncated.edns.is_some(), "preserve the response OPT");
        assert!(truncated.header.aa, "preserve authoritative role");
    }

    #[test]
    fn truncate_is_noop_when_response_fits() {
        let mut buf = vec![0u8; 100];
        // Valid-enough header bytes
        buf[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        buf[2] = 0x80; // qr=1
        buf[3] = 0;
        let before = buf.clone();
        truncate_udp_response(&mut buf, 512, None);
        assert_eq!(buf, before, "fit = no-op");
    }

    #[test]
    fn edns_truncation_obeys_exact_and_one_byte_over_boundaries() {
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, ResourceRecord};
        use std::net::Ipv4Addr;

        let qname = DnsName::from_str("boundary.example").unwrap();
        let mut server_opt = server_edns_opt();
        server_opt.options.push(EdnsOption {
            code: crate::protocol::edns::opt_code::EXTENDED_DNS_ERROR,
            data: vec![0, 0],
        });
        let mut msg = Message {
            header: Header {
                id: 0xB0D1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: true,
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
            answers: (0..20)
                .map(|i| ResourceRecord {
                    name: DnsName::from_str(&format!("h{i}.example.com")).unwrap(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, i + 1)),
                })
                .collect(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(server_opt.clone()),
        };
        let mut wire = msg.encode();
        let exact_limit = wire.len();
        let before = wire.clone();
        truncate_udp_response(&mut wire, exact_limit, Some(&server_opt));
        assert_eq!(
            wire, before,
            "a response at the payload limit must be intact"
        );

        msg.header.tc = false;
        let mut wire = msg.encode();
        let limit = wire.len() - 1;
        truncate_udp_response(&mut wire, limit, Some(&server_opt));

        assert!(wire.len() <= limit, "truncated EDNS response must fit");
        let decoded = Message::decode(&wire).expect("truncated EDNS response must decode");
        assert!(decoded.header.tc, "one byte over the limit must set TC");
        assert_eq!(decoded.questions.len(), 1);
        assert!(
            decoded.edns.is_some(),
            "OPT must fit in the reserved budget"
        );
    }

    /// Build a real 20-A-record response for `example.com`, cap it at
    /// 256 B (well below the natural size), and verify the truncator
    /// keeps as many answers as fit instead of emitting an empty
    /// header+question+TC. The LG-TV regression was exactly this case:
    /// legacy stubs that don't cleanly retry over TCP need *some*
    /// answer bytes to make progress.
    #[test]
    fn truncate_keeps_as_many_answers_as_fit() {
        use crate::protocol::header::Header;
        use crate::protocol::name::DnsName;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, ResourceRecord};
        use std::net::Ipv4Addr;

        let qname = DnsName::from_str("example.com").unwrap();
        let mut msg = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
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
            answers: (0..20)
                .map(|i| ResourceRecord {
                    name: DnsName::from_str(&format!("h{i}.example.com")).unwrap(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, i + 1)),
                })
                .collect(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        // Pre-truncation this response is much bigger than 256 bytes.
        let mut wire = msg.encode();
        assert!(
            wire.len() > 256,
            "sanity: untruncated response must exceed cap"
        );
        msg.header.tc = false;

        truncate_udp_response(&mut wire, 256, None);

        // TC bit set, fits inside the cap.
        assert!(wire[2] & 0x02 != 0, "TC must be set");
        assert!(wire.len() <= 256);

        // Reparses cleanly: at least one answer kept, ns/ar zeroed.
        let decoded = Message::decode(&wire).expect("truncated response must parse");
        assert_eq!(decoded.questions.len(), 1);
        assert!(
            !decoded.answers.is_empty(),
            "truncator must keep some answers, not empty the section"
        );
        assert!(decoded.authority.is_empty());
        assert!(decoded.additional.is_empty());
        // Every kept answer still carries its IP rdata.
        assert!(
            decoded
                .answers
                .iter()
                .all(|rr| matches!(rr.rdata, RData::A(_)))
        );
    }

    #[test]
    fn truncated_referral_preserves_delegation_and_available_glue() {
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, ResourceRecord};
        use std::net::{Ipv4Addr, Ipv6Addr};

        let qname = DnsName::from_str("www.child.example.").unwrap();
        let child = DnsName::from_str("child.example.").unwrap();
        let ns1 = DnsName::from_str("ns1.child.example.").unwrap();
        let ns2 = DnsName::from_str("ns2.child.example.").unwrap();
        let message = Message {
            header: Header {
                id: 0x9471,
                qr: true,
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
                ns_count: 2,
                ar_count: 4,
            },
            questions: vec![Question {
                name: qname,
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: vec![
                ResourceRecord {
                    name: child.clone(),
                    rtype: RecordType::NS,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::NS(ns1.clone()),
                },
                ResourceRecord {
                    name: child.clone(),
                    rtype: RecordType::NS,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::NS(ns2.clone()),
                },
            ],
            additional: vec![
                ResourceRecord {
                    name: ns1.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                },
                ResourceRecord {
                    name: ns1,
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::AAAA("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
                },
                ResourceRecord {
                    name: ns2.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, 2)),
                },
                ResourceRecord {
                    name: ns2,
                    rtype: RecordType::AAAA,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::AAAA("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
                },
            ],
            edns: None,
        };

        let original_wire = message.encode();
        let full_len = original_wire.len();
        let mut complete_wire = original_wire.clone();
        truncate_udp_response(&mut complete_wire, full_len, None);
        assert_eq!(complete_wire, original_wire);

        let mut wire = original_wire;
        let effective_size = full_len - 20;
        truncate_udp_response(&mut wire, effective_size, None);

        assert!(wire.len() <= effective_size);
        let decoded = Message::decode(&wire).expect("truncated referral remains valid DNS");
        assert!(decoded.header.tc, "omitted in-domain glue must set TC");
        assert!(!decoded.header.aa, "referral remains non-authoritative");
        assert_eq!(decoded.answers.len(), 0);
        assert_eq!(
            decoded.authority.len(),
            2,
            "retain the complete cut NS RRset"
        );
        assert!(
            decoded
                .authority
                .iter()
                .all(|record| { record.rtype == RecordType::NS && record.name == child })
        );
        assert!(
            !decoded.additional.is_empty() && decoded.additional.len() < message.additional.len(),
            "retain available glue while TC signals that the full RRset did not fit"
        );
    }

    /// Falls back to header+question+TC+OPT when even one answer RR
    /// wouldn't fit. Verifies the legacy safety net still works for
    /// pathological caps.
    #[test]
    fn truncate_falls_back_to_empty_when_no_answer_fits() {
        use crate::protocol::header::Header;
        use crate::protocol::name::DnsName;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, ResourceRecord};
        use std::net::Ipv4Addr;

        let qname = DnsName::from_str("example.com").unwrap();
        let msg = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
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
            answers: vec![ResourceRecord {
                name: qname,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            }],
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let mut wire = msg.encode();

        // Cap so small that even header + question barely fits and no
        // answer can land. Picks 40 which is header(12) + question
        // (\x07example\x03com\x00 + 4 = 17) = 29, leaving no room for a
        // single ~27-byte A RR.
        truncate_udp_response(&mut wire, 40, None);

        let decoded = Message::decode(&wire).expect("must parse");
        assert!(decoded.header.tc, "TC set even when no answer fit");
        assert_eq!(decoded.questions.len(), 1);
        assert!(decoded.answers.is_empty());
    }
}

#[cfg(test)]
mod fuzz_lite_tests {
    //! Phase 6: prove `handle_query` cannot panic on malformed input.

    use super::*;
    use crate::cache::CacheStore;
    use crate::rpz::RpzEngine;
    use std::time::Duration;

    fn empty_components() -> (
        CacheStore,
        Option<crate::resolver::Resolver>,
        Option<crate::auth::engine::AuthEngine>,
        RpzEngine,
    ) {
        let cache = CacheStore::new(1000, 60, 86400, 60);
        (cache, None, None, RpzEngine::new())
    }

    async fn drive(buf: &[u8]) -> Vec<u8> {
        let (cache, resolver, auth, rpz) = empty_components();
        let fut = handle_query(buf, &cache, &resolver, &auth, &rpz, true);
        // 100 ms ceiling: with no resolver/auth this must return synchronously.
        tokio::time::timeout(Duration::from_millis(100), fut)
            .await
            .expect("handle_query must return within 100ms for None resolver/auth")
    }

    #[tokio::test]
    async fn empty_input_does_not_panic() {
        let r = drive(&[]).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn shorter_than_header_does_not_panic() {
        for len in [1usize, 5, 11] {
            let buf = vec![0xABu8; len];
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "len {} produced invalid response",
                len
            );
        }
    }

    #[tokio::test]
    async fn header_only_with_zero_two_max_qdcount() {
        for qd in [0u16, 2, 65535] {
            let mut buf = vec![0u8; HEADER_SIZE];
            buf[0] = 0xAA;
            buf[1] = 0xBB;
            buf[4..6].copy_from_slice(&qd.to_be_bytes());
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "qd_count {} produced invalid response",
                qd
            );
        }
    }

    #[tokio::test]
    async fn dangling_compression_pointer_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[0xC0, 0xC8]); // pointer to offset 200, past end
        buf.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn pointer_to_self_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[0xC0, HEADER_SIZE as u8]);
        buf.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn random_payloads_never_panic() {
        // Deterministic LCG so the test is reproducible without an extra dep.
        let mut state: u64 = 0xDEADBEEFCAFEBABE;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..100 {
            let len = (next() as usize % 4093) + 4;
            let mut buf = vec![0u8; len];
            for chunk in buf.chunks_mut(4) {
                let v = next();
                for (i, b) in chunk.iter_mut().enumerate() {
                    *b = (v >> (i * 8)) as u8;
                }
            }
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "random payload produced invalid response"
            );
        }
    }

    #[tokio::test]
    async fn deterministic_query_truncation_and_bit_flip_corpus_is_safe() {
        // Fixed, bounded seeds: one ordinary A query and one EDNS query with
        // COOKIE. Exercise every wire prefix and single-bit mutation. This is
        // regression fuzz-lite, not coverage-guided fuzzing or a full corpus.
        let mut seed = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        seed.extend_from_slice(&[1, b'a', 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1]);

        // Also exercise EDNS framing and a COOKIE option, including every
        // truncation point and single-bit change to OPT and option bytes.
        let mut edns_seed = seed.clone();
        edns_seed[0..2].copy_from_slice(&0x5678u16.to_be_bytes());
        edns_seed[10..12].copy_from_slice(&1u16.to_be_bytes());
        EdnsOpt {
            options: vec![crate::protocol::edns::EdnsOption {
                code: crate::protocol::edns::opt_code::COOKIE,
                data: vec![1, 2, 3, 4, 5, 6, 7, 8],
            }],
            ..EdnsOpt::default()
        }
        .encode_rr(&mut edns_seed);

        let mut corpus = Vec::with_capacity((seed.len() + edns_seed.len()) * 9);
        for seed in [&seed, &edns_seed] {
            for end in 0..=seed.len() {
                corpus.push(seed[..end].to_vec());
            }
            for index in 0..seed.len() {
                for bit in 0..8 {
                    let mut mutated = seed.to_vec();
                    mutated[index] ^= 1 << bit;
                    corpus.push(mutated);
                }
            }
        }
        assert_eq!(corpus.len(), 641, "both bounded wire seeds are covered");

        for (case, packet) in corpus.iter().enumerate() {
            // Exercise each independent parser before checking the complete
            // request path, so a panic identifies the corpus case directly.
            let _ = parse_edns_from_query(packet);
            let _ = parse_query_fast(packet);
            let _ = Message::decode(packet);
            let response = drive(packet).await;
            assert!(
                is_valid_response(&response),
                "mutation corpus case {case} produced an invalid response"
            );
        }
    }

    #[tokio::test]
    async fn unknown_qtype_does_not_panic() {
        for qtype in [0u16, 65535, 64, 65, 100, 200, 999] {
            let mut buf = vec![0u8; HEADER_SIZE];
            buf[5] = 1;
            buf.extend_from_slice(&[1, b'x', 0]);
            buf.extend_from_slice(&qtype.to_be_bytes());
            buf.extend_from_slice(&1u16.to_be_bytes());
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "qtype {} produced invalid response",
                qtype
            );
        }
    }

    #[tokio::test]
    async fn unknown_qclass_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[1, b'x', 0]);
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&42u16.to_be_bytes());
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn truncated_question_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[1, b'x', 0]);
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }
}

/// Fix D: the precomputed-wire cache-hit path must produce byte-valid,
/// correctly-compressed responses with per-hit TTLs.
#[cfg(test)]
mod cached_wire_tests {
    use super::*;
    use crate::cache::entry::CacheEntry;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    use std::net::Ipv4Addr;

    fn rr(name: &str, rtype: RecordType, rdata: RData) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype,
            rclass: RecordClass::IN,
            ttl: 0,
            rdata,
        }
    }

    #[test]
    fn cached_response_ra_matches_resolver_availability() {
        let qname = DnsName::from_str("cached.example.test.").unwrap();
        let entry = CacheEntry::new(
            vec![rr(
                "cached.example.test.",
                RecordType::A,
                RData::A(Ipv4Addr::new(192, 0, 2, 80)),
            )],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        for recursion_available in [false, true] {
            let wire = build_cached_response_fast(
                &entry,
                CachedResponseContext {
                    id: 0xA104,
                    rd: true,
                    recursion_available,
                    checking_disabled: false,
                },
                &qname,
                RecordType::A,
                RecordClass::IN,
                None,
            );
            let response = Message::decode(&wire).unwrap();
            assert_eq!(response.header.ra, recursion_available);
        }
    }

    /// A CNAME chain exercises compression in both owner names (answer[1]
    /// owner == answer[0] rdata target) and rdata names (the CNAME target
    /// shares the "example.com" suffix with the qname). If the precomputed
    /// compression offsets were wrong, decode would yield wrong names or fail.
    #[test]
    fn cached_response_roundtrips_with_compression_and_ttl() {
        let qname = DnsName::from_str("www.example.com").unwrap();
        let cdn = DnsName::from_str("cdn.example.com").unwrap();
        let answers = vec![
            rr(
                "www.example.com",
                RecordType::CNAME,
                RData::CNAME(cdn.clone()),
            ),
            rr(
                "cdn.example.com",
                RecordType::A,
                RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            ),
        ];
        let entry = CacheEntry::new(answers, vec![], vec![], 300, false, Rcode::NoError);

        let resp = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 0xBEEF,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
        );
        let msg = Message::decode(&resp).expect("cached response must parse");

        assert_eq!(msg.header.id, 0xBEEF);
        assert!(msg.header.qr);
        assert_eq!(msg.questions.len(), 1);
        assert_eq!(msg.questions[0].name, qname);
        assert_eq!(msg.answers.len(), 2);
        assert_eq!(msg.answers[0].name, qname);
        assert_eq!(msg.answers[1].name, cdn);
        match &msg.answers[0].rdata {
            RData::CNAME(n) => assert_eq!(*n, cdn),
            other => panic!("expected CNAME, got {other:?}"),
        }
        match &msg.answers[1].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 2, 3, 4)),
            other => panic!("expected A, got {other:?}"),
        }
        assert!(msg.answers[0].ttl <= 300 && msg.answers[0].ttl > 295);
        assert_eq!(
            msg.answers[0].ttl, msg.answers[1].ttl,
            "RRs share remaining TTL"
        );
    }

    #[test]
    fn cache_hit_echoes_client_do_bit() {
        let qname = DnsName::from_str("www.example.com").unwrap();
        let entry = CacheEntry::new(
            vec![rr(
                "www.example.com",
                RecordType::A,
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            )],
            vec![],
            vec![],
            300,
            false,
            Rcode::NoError,
        );
        let client_opt = EdnsOpt {
            dnssec_ok: true,
            ..EdnsOpt::default()
        };

        let response = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 0x3225,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &qname,
            RecordType::A,
            RecordClass::IN,
            Some(&client_opt),
        );
        let response = Message::decode(&response).unwrap();

        assert!(response.edns.unwrap().dnssec_ok);
    }

    #[test]
    fn cache_hit_echoes_each_clients_qname_case() {
        let first_name = DnsName::from_str("WwW.Example.COM").unwrap();
        let next_name = DnsName::from_str("wWw.eXAMPLE.com").unwrap();
        let answers = vec![rr(
            "www.example.com",
            RecordType::A,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )];
        let entry = CacheEntry::new(answers, vec![], vec![], 300, false, Rcode::NoError);

        let first = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 1,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &first_name,
            RecordType::A,
            RecordClass::IN,
            None,
        );
        let next = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 2,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &next_name,
            RecordType::A,
            RecordClass::IN,
            None,
        );

        // DNS name equality is case-insensitive, so assert the actual QNAME
        // wire octets to catch cross-client case leakage through cached bytes.
        assert_eq!(
            &first[HEADER_LEN..HEADER_LEN + 17],
            b"\x03WwW\x07Example\x03COM\0"
        );
        assert_eq!(
            &next[HEADER_LEN..HEADER_LEN + 17],
            b"\x03wWw\x07eXAMPLE\x03com\0"
        );
        assert_eq!(Message::decode(&next).unwrap().questions[0].name, next_name);
    }

    /// Negative (NXDOMAIN) entries keep the SOA in authority; the precompute
    /// must carry it and patch its TTL too.
    /// RFC 4035 §3.1.3.3: a wildcard answer from the cache has the NSEC that
    /// proves the expansion for a DO=1 client, and only for that client.
    #[test]
    fn positive_entry_keeps_its_denial_proof_for_do_clients() {
        use crate::protocol::rdata::RData;
        use crate::protocol::record::ResourceRecord;
        let name = DnsName::from_str("wildcard.example.test").unwrap();
        let record = |rtype: RecordType, rdata: RData| ResourceRecord {
            name: name.clone(),
            rtype,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata,
        };
        let raw = |rtype: RecordType, data: Vec<u8>| {
            let type_code = u16::from(rtype);
            record(rtype, RData::Raw { type_code, data })
        };
        let mut signature = u16::from(RecordType::NSEC).to_be_bytes().to_vec();
        signature.extend_from_slice(&[0; 17]);
        signature.push(1);
        let entry = crate::cache::entry::CacheEntry::new(
            vec![record(RecordType::A, RData::A([192, 0, 2, 1].into()))],
            vec![
                record(RecordType::NS, RData::NS(name.clone())),
                raw(RecordType::NSEC, vec![0, 0, 1, 0x40]),
                raw(RecordType::RRSIG, signature),
            ],
            vec![],
            300,
            false,
            Rcode::NoError,
        );
        let answer = |dnssec_ok: bool| {
            let opt = crate::protocol::edns::EdnsOpt {
                dnssec_ok,
                ..Default::default()
            };
            let context = CachedResponseContext {
                id: 1,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            };
            let wire = build_cached_response_fast_with_options(
                &entry,
                context,
                &name,
                RecordType::A,
                RecordClass::IN,
                Some(&opt),
                &[],
            );
            Message::decode(&wire).unwrap()
        };
        let types: Vec<_> = answer(true).authority.iter().map(|rr| rr.rtype).collect();
        assert_eq!(types, [RecordType::NSEC, RecordType::RRSIG]);
        assert_eq!(answer(false).answers.len(), 1);
        assert!(answer(false).authority.is_empty());
    }

    #[test]
    fn negative_entry_keeps_authority() {
        use crate::protocol::rdata::SoaData;
        let qname = DnsName::from_str("nope.example.com").unwrap();
        let soa = RData::SOA(SoaData {
            mname: DnsName::from_str("ns.example.com").unwrap(),
            rname: DnsName::from_str("hostmaster.example.com").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
        });
        let authority = vec![rr("example.com", RecordType::SOA, soa)];
        let entry = CacheEntry::new(vec![], authority, vec![], 300, true, Rcode::NxDomain);

        let resp = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 7,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
        );
        let msg = Message::decode(&resp).expect("negative response must parse");
        assert_eq!(msg.header.rcode, Rcode::NxDomain);
        assert!(msg.answers.is_empty());
        assert_eq!(msg.authority.len(), 1, "SOA must be kept in authority");
        assert_eq!(
            msg.authority[0].name,
            DnsName::from_str("example.com").unwrap()
        );
    }

    /// The blob is memoized on first hit; a second hit at the same instant is
    /// byte-identical, and aging the entry patches a smaller TTL.
    #[test]
    fn memoized_then_ttl_patched_per_hit() {
        let qname = DnsName::from_str("example.com").unwrap();
        let answers = vec![rr(
            "example.com",
            RecordType::A,
            RData::A(Ipv4Addr::new(9, 9, 9, 9)),
        )];
        let mut entry = CacheEntry::new(answers, vec![], vec![], 300, false, Rcode::NoError);
        // Back-date to a stable, non-boundary elapsed so both builds see the
        // same remaining-TTL second.
        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(50);

        let first = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 1,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
        );
        assert!(
            entry.wire.get().is_some(),
            "first hit must memoize the blob"
        );
        let second = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 1,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
        );
        assert_eq!(first, second, "memoized rebuild must be byte-identical");
        let m = Message::decode(&first).unwrap();
        assert!(m.answers[0].ttl <= 250 && m.answers[0].ttl > 245);

        entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(200);
        let aged = build_cached_response_fast(
            &entry,
            CachedResponseContext {
                id: 1,
                rd: true,
                recursion_available: true,
                checking_disabled: false,
            },
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
        );
        let aged_msg = Message::decode(&aged).unwrap();
        assert!(
            aged_msg.answers[0].ttl <= 100 && aged_msg.answers[0].ttl > 95,
            "ttl should reflect ~100 remaining, got {}",
            aged_msg.answers[0].ttl
        );
    }

    #[test]
    fn query_log_redaction_masks_ipv4_ipv6_and_subdomain_labels() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        assert_eq!(
            redact_client_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 177))),
            "192.0.2.0/24"
        );
        assert_eq!(
            redact_client_ip(IpAddr::V6(
                "2001:db8:abcd:1234:5678::9".parse::<Ipv6Addr>().unwrap()
            )),
            "2001:db8:abcd::/48"
        );
        assert_eq!(
            redact_qname(&DnsName::from_str("secret-token.tenant.example.com.").unwrap()),
            "*.example.com."
        );
        assert_eq!(
            redact_qname(&DnsName::from_str("Example.COM.").unwrap()),
            "example.com."
        );
        assert_eq!(
            redact_qname(&DnsName::from_str("localhost.").unwrap()),
            "<redacted>"
        );
        assert_eq!(redact_qname(&DnsName::root()), "<redacted>");
    }
}

#[cfg(test)]
mod edns_conformance_pack_tests {
    use super::*;
    use crate::auth::{AuthEngine, ZoneCatalog};
    use crate::cache::CacheStore;
    use crate::protocol::cookie::CookieEngine;
    use crate::protocol::edns::{
        EdeCode, EdnsOpt, EdnsOption, EdnsRuntime, ScopedEdnsRuntime, opt_code,
    };
    use crate::protocol::header::Header;
    use crate::protocol::message::Message;
    use crate::protocol::name::DnsName;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::{Question, RecordClass, RecordType};
    use crate::rpz::RpzEngine;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn make_query_with_options(name: &str, qtype: RecordType, options: Vec<EdnsOption>) -> Vec<u8> {
        Message {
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
                ar_count: 1,
            },
            questions: vec![Question {
                name: DnsName::from_str(name).unwrap(),
                qtype,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                udp_payload_size: 1232,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                z: 0,
                options,
            }),
        }
        .encode()
    }

    fn make_auth() -> AuthEngine {
        let catalog = ZoneCatalog::new();
        let zone = crate::auth::zone_parser::parse_zone_str(
            "$ORIGIN example.com.\n@ 3600 IN SOA ns1.example.com. admin.example.com. 1 3600 900 604800 300\n@ 3600 IN NS ns1.example.com.\nwww 300 IN A 192.0.2.10\n",
            &DnsName::from_str("example.com.").unwrap(),
        )
        .unwrap();
        catalog.insert(zone);
        AuthEngine::new(catalog)
    }

    #[tokio::test]
    async fn rfc7873_rfc9018_dns_cookies_udp_badcookie_tcp_bypass_and_formerr() {
        let secret = CookieEngine::parse_hex_secret("e5e973e5a6b2a43f48e7dc849e37bfcf").unwrap();
        let prev_secret =
            CookieEngine::parse_hex_secret("00112233445566778899aabbccddeeff").unwrap();
        let rt = EdnsRuntime {
            cookies_enabled: true,
            cookies_require_valid: true,
            cookie_engine: CookieEngine::new(secret, Some(prev_secret)),
            ..EdnsRuntime::default()
        };
        let _guard = ScopedEdnsRuntime::install(rt);

        let cache = CacheStore::new(100, 60, 3600, 300);
        let auth = Some(make_auth());
        let rpz = RpzEngine::new();
        let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100));
        let udp_meta = ClientRequestMeta {
            client_ip: Some(client_ip),
            is_udp: true,
            tcp_keepalive_100ms: None,
        };
        let tcp_meta = ClientRequestMeta {
            client_ip: Some(client_ip),
            is_udp: false,
            tcp_keepalive_100ms: Some(100),
        };
        let client_cookie = [0x24, 0x64, 0xc4, 0xab, 0xcf, 0x10, 0xc9, 0x57];

        // 1. Malformed COOKIE lengths MUST return FORMERR (RFC 7873 §5.2.2).
        for bad_len in [0usize, 7, 9, 15, 41] {
            let q = make_query_with_options(
                "www.example.com.",
                RecordType::A,
                vec![EdnsOption {
                    code: opt_code::COOKIE,
                    data: vec![0xAA; bad_len],
                }],
            );
            let raw =
                handle_query_with_meta(&q, &cache, &None, &auth, &rpz, false, None, udp_meta).await;
            let resp = Message::decode(&raw).unwrap();
            assert_eq!(resp.header.rcode, Rcode::FormErr, "bad_len={bad_len}");
        }

        // 2. Client-only cookie over UDP with require_valid=true -> BADCOOKIE (extended RCODE 23).
        let q1 = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![EdnsOption {
                code: opt_code::COOKIE,
                data: client_cookie.to_vec(),
            }],
        );
        let raw1 =
            handle_query_with_meta(&q1, &cache, &None, &auth, &rpz, false, None, udp_meta).await;
        let resp1 = Message::decode(&raw1).unwrap();
        assert_eq!(resp1.rcode_value(), 23, "must return BADCOOKIE (23)");
        assert!(resp1.answers.is_empty());
        let cookie_opt = resp1
            .edns
            .as_ref()
            .unwrap()
            .options
            .iter()
            .find(|o| o.code == opt_code::COOKIE)
            .expect("BADCOOKIE must carry fresh server cookie");
        assert_eq!(cookie_opt.data.len(), 24);
        assert_eq!(&cookie_opt.data[..8], &client_cookie);

        // 3. Retry over UDP with the returned 24-byte cookie -> NOERROR + A record + COOKIE echoed.
        let q2 = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![EdnsOption {
                code: opt_code::COOKIE,
                data: cookie_opt.data.clone(),
            }],
        );
        let raw2 =
            handle_query_with_meta(&q2, &cache, &None, &auth, &rpz, false, None, udp_meta).await;
        let resp2 = Message::decode(&raw2).unwrap();
        assert_eq!(resp2.header.rcode, Rcode::NoError);
        assert_eq!(resp2.answers.len(), 1);
        let echoed = resp2
            .edns
            .as_ref()
            .unwrap()
            .options
            .iter()
            .find(|o| o.code == opt_code::COOKIE)
            .unwrap();
        assert_eq!(echoed.data, cookie_opt.data);

        // 4. Spoofed source IP reusing the same server cookie -> BADCOOKIE (23).
        let spoof_meta = ClientRequestMeta {
            client_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 101))),
            is_udp: true,
            tcp_keepalive_100ms: None,
        };
        let raw_spoof =
            handle_query_with_meta(&q2, &cache, &None, &auth, &rpz, false, None, spoof_meta).await;
        let resp_spoof = Message::decode(&raw_spoof).unwrap();
        assert_eq!(resp_spoof.rcode_value(), 23);

        // 5. Client-only cookie over TCP with require_valid=true MUST NOT return BADCOOKIE (RFC 7873 §5.2.3).
        let raw_tcp =
            handle_query_with_meta(&q1, &cache, &None, &auth, &rpz, false, None, tcp_meta).await;
        let resp_tcp = Message::decode(&raw_tcp).unwrap();
        assert_eq!(resp_tcp.header.rcode, Rcode::NoError);
        assert_eq!(resp_tcp.answers.len(), 1);
        assert!(
            resp_tcp
                .edns
                .as_ref()
                .unwrap()
                .options
                .iter()
                .any(|o| o.code == opt_code::COOKIE && o.data.len() == 24)
        );

        // 6. Query without COOKIE option MUST NOT receive a COOKIE option (RFC 7873 §5.2.1).
        let q_no_cookie = make_query_with_options("www.example.com.", RecordType::A, vec![]);
        let raw_no_cookie = handle_query_with_meta(
            &q_no_cookie,
            &cache,
            &None,
            &auth,
            &rpz,
            false,
            None,
            udp_meta,
        )
        .await;
        let resp_no_cookie = Message::decode(&raw_no_cookie).unwrap();
        assert!(
            !resp_no_cookie
                .edns
                .as_ref()
                .unwrap()
                .options
                .iter()
                .any(|o| o.code == opt_code::COOKIE)
        );

        // 7. Secret rollover: cookie generated by previous_secret is accepted and refreshed.
        let prev_engine = CookieEngine::new(prev_secret, None);
        let old_server = prev_engine.generate(client_cookie, client_ip);
        let old_combined = CookieEngine::encode_option_data(client_cookie, old_server);
        let q_old = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![EdnsOption {
                code: opt_code::COOKIE,
                data: old_combined.clone(),
            }],
        );
        let raw_old =
            handle_query_with_meta(&q_old, &cache, &None, &auth, &rpz, false, None, udp_meta).await;
        let resp_old = Message::decode(&raw_old).unwrap();
        assert_eq!(resp_old.header.rcode, Rcode::NoError);
        let refreshed = resp_old
            .edns
            .as_ref()
            .unwrap()
            .options
            .iter()
            .find(|o| o.code == opt_code::COOKIE)
            .unwrap();
        assert_ne!(
            refreshed.data, old_combined,
            "previous-secret cookie must be refreshed onto current secret"
        );
    }

    fn cookie_with(data: &[u8]) -> EdnsOption {
        EdnsOption {
            code: opt_code::COOKIE,
            data: data.to_vec(),
        }
    }

    /// The option sent back for the COOKIE options of one query, and its RCODE.
    async fn ask_with_cookies(
        query: &[u8],
        telemetry: &MetricsRegistry,
        is_udp: bool,
    ) -> (u16, Option<Vec<u8>>, Message) {
        let meta = ClientRequestMeta {
            client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            is_udp,
            tcp_keepalive_100ms: None,
        };
        let cache = CacheStore::new(100, 60, 3600, 300);
        let (auth, rpz) = (Some(make_auth()), RpzEngine::new());
        let telemetry = Some(telemetry);
        let wire =
            handle_query_with_meta(query, &cache, &None, &auth, &rpz, false, telemetry, meta).await;
        let response = Message::decode(&wire).unwrap();
        let options = &response.edns.as_ref().unwrap().options;
        let cookie = options.iter().find(|o| o.code == opt_code::COOKIE);
        (
            response.rcode_value(),
            cookie.map(|option| option.data.clone()),
            response.clone(),
        )
    }

    fn without_question(query: &[u8]) -> Vec<u8> {
        let mut query = Message::decode(query).unwrap();
        query.questions.clear();
        query.header.qd_count = 0;
        query.encode()
    }

    /// RFC 7873 §5.4, over UDP and TCP and whatever `cookies_require_valid` says.
    #[tokio::test]
    async fn rfc7873_a_query_without_a_question_gets_or_checks_a_server_cookie() {
        for cookies_require_valid in [false, true] {
            let _guard = ScopedEdnsRuntime::install(EdnsRuntime {
                cookies_require_valid,
                ..EdnsRuntime::default()
            });
            let telemetry = MetricsRegistry::new();
            for is_udp in [true, false] {
                let ask = |options| {
                    without_question(&make_query_with_options(
                        "www.example.com.",
                        RecordType::A,
                        options,
                    ))
                };
                let (rcode, learned, response) =
                    ask_with_cookies(&ask(vec![cookie_with(&[1; 8])]), &telemetry, is_udp).await;
                let learned = learned.unwrap();
                assert_eq!((rcode, learned.len()), (0, 24));
                assert_eq!(learned[..8], [1; 8]);
                assert!(response.questions.is_empty() && response.answers.is_empty());

                let (rcode, again, _) =
                    ask_with_cookies(&ask(vec![cookie_with(&learned)]), &telemetry, is_udp).await;
                assert_eq!((rcode, again.unwrap()), (0, learned));

                let (rcode, fresh, _) =
                    ask_with_cookies(&ask(vec![cookie_with(&[1; 24])]), &telemetry, is_udp).await;
                assert_eq!((rcode, fresh.unwrap().len()), (23, 24));

                // Without the option there is nothing to answer.
                let (rcode, none, _) = ask_with_cookies(&ask(vec![]), &telemetry, is_udp).await;
                assert_eq!((rcode, none), (u16::from(u8::from(Rcode::ServFail)), None));
            }
            for (request, count) in [
                (CookieRequest::ClientOnly, 2),
                (CookieRequest::Valid, 2),
                (CookieRequest::Invalid, 2),
                (CookieRequest::Malformed, 0),
            ] {
                assert_eq!(telemetry.cookie_requests_count(request), count);
            }
            assert_eq!(telemetry.badcookie_responses_count(), 2);
        }
    }

    /// RFC 7873 §5.2: the first COOKIE option decides, and none does where
    /// cookies are not enabled.
    #[tokio::test]
    async fn rfc7873_only_the_first_cookie_counts_and_only_when_enabled() {
        let telemetry = MetricsRegistry::new();
        let ask = |options| make_query_with_options("www.example.com.", RecordType::A, options);
        {
            let _guard = ScopedEdnsRuntime::install(EdnsRuntime::default());
            let query = ask(vec![cookie_with(&[1; 8]), cookie_with(&[2; 7])]);
            let (rcode, cookie, _) = ask_with_cookies(&query, &telemetry, true).await;
            assert_eq!((rcode, &cookie.unwrap()[..8]), (0, &[1; 8][..]));
            let query = ask(vec![cookie_with(&[2; 7]), cookie_with(&[1; 8])]);
            assert_eq!(ask_with_cookies(&query, &telemetry, true).await.0, 1);
            // An error reply to a query with a cookie has one too.
            let query =
                make_query_with_options("a.", RecordType::Unknown(128), vec![cookie_with(&[1; 8])]);
            let (rcode, cookie, _) = ask_with_cookies(&query, &telemetry, true).await;
            assert_eq!((rcode, cookie.unwrap().len()), (1, 24));
        }
        let _guard = ScopedEdnsRuntime::install(EdnsRuntime {
            cookies_enabled: false,
            ..EdnsRuntime::default()
        });
        let query = ask(vec![cookie_with(&[2; 7])]);
        let (rcode, cookie, _) = ask_with_cookies(&query, &telemetry, true).await;
        assert_eq!((rcode, cookie), (0, None));
        assert_eq!(telemetry.cookie_requests_count(CookieRequest::Malformed), 1);
    }

    #[test]
    fn rfc7873_an_rrl_slip_keeps_the_cookie() {
        let query = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![cookie_with(&[1; 24]), EdnsOption::nsid(b"big")],
        );
        let mut response = query;
        response[2] |= 0x80;
        truncate_for_rrl_slip(&mut response, Some(&server_edns_opt()));
        let slip = Message::decode(&response).unwrap();
        assert!(slip.header.tc);
        assert_eq!(slip.edns.unwrap().options, vec![cookie_with(&[1; 24])]);
    }

    #[tokio::test]
    async fn rfc5001_nsid_and_rfc7828_tcp_keepalive_conformance() {
        let rt = EdnsRuntime {
            nsid: Some(b"rdns-eu-01".to_vec()),
            tcp_keepalive_enabled: true,
            ..EdnsRuntime::default()
        };
        let _guard = ScopedEdnsRuntime::install(rt);

        let cache = CacheStore::new(100, 60, 3600, 300);
        let auth = Some(make_auth());
        let rpz = RpzEngine::new();
        let udp_meta = ClientRequestMeta {
            client_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            is_udp: true,
            tcp_keepalive_100ms: None,
        };
        let tcp_meta = ClientRequestMeta {
            client_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            is_udp: false,
            tcp_keepalive_100ms: Some(100),
        };

        // 1. TCP query requesting NSID + TCP_KEEPALIVE gets both back.
        let q_both = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![
                EdnsOption {
                    code: opt_code::NSID,
                    data: Vec::new(),
                },
                EdnsOption {
                    code: opt_code::TCP_KEEPALIVE,
                    data: Vec::new(),
                },
            ],
        );
        let resp_tcp = Message::decode(
            &handle_query_with_meta(&q_both, &cache, &None, &auth, &rpz, false, None, tcp_meta)
                .await,
        )
        .unwrap();
        let opts = &resp_tcp.edns.as_ref().unwrap().options;
        assert_eq!(
            opts.iter().find(|o| o.code == opt_code::NSID).unwrap().data,
            b"rdns-eu-01"
        );
        assert_eq!(
            opts.iter()
                .find(|o| o.code == opt_code::TCP_KEEPALIVE)
                .unwrap()
                .data,
            100u16.to_be_bytes()
        );

        // 2. UDP query requesting NSID + TCP_KEEPALIVE gets NSID but NEVER TCP_KEEPALIVE (RFC 7828 §3.3.1).
        let resp_udp = Message::decode(
            &handle_query_with_meta(&q_both, &cache, &None, &auth, &rpz, false, None, udp_meta)
                .await,
        )
        .unwrap();
        let udp_opts = &resp_udp.edns.as_ref().unwrap().options;
        assert_eq!(
            udp_opts
                .iter()
                .find(|o| o.code == opt_code::NSID)
                .unwrap()
                .data,
            b"rdns-eu-01"
        );
        assert!(
            !udp_opts.iter().any(|o| o.code == opt_code::TCP_KEEPALIVE),
            "RFC 7828 §3.3.1 forbids sending edns-tcp-keepalive over UDP"
        );

        // 3. RFC 5001 §2.2: non-empty NSID payload in query MUST be ignored (not FORMERR).
        let q_nsid_payload = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![EdnsOption {
                code: opt_code::NSID,
                data: b"client-junk".to_vec(),
            }],
        );
        let resp_nsid_payload = Message::decode(
            &handle_query_with_meta(
                &q_nsid_payload,
                &cache,
                &None,
                &auth,
                &rpz,
                false,
                None,
                udp_meta,
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp_nsid_payload.header.rcode, Rcode::NoError);
        assert_eq!(
            resp_nsid_payload
                .edns
                .as_ref()
                .unwrap()
                .options
                .iter()
                .find(|o| o.code == opt_code::NSID)
                .unwrap()
                .data,
            b"rdns-eu-01"
        );

        // 4. RFC 7828 §3.2.1: non-empty TCP_KEEPALIVE payload in query -> FORMERR.
        let q_bad_ka = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![EdnsOption {
                code: opt_code::TCP_KEEPALIVE,
                data: vec![0x00, 0x32],
            }],
        );
        let resp_bad_ka = Message::decode(
            &handle_query_with_meta(&q_bad_ka, &cache, &None, &auth, &rpz, false, None, tcp_meta)
                .await,
        )
        .unwrap();
        assert_eq!(resp_bad_ka.header.rcode, Rcode::FormErr);

        // 5. RFC 7828 §3.3.1: over UDP the same option is ignored.
        let resp_udp_ka = Message::decode(
            &handle_query_with_meta(&q_bad_ka, &cache, &None, &auth, &rpz, false, None, udp_meta)
                .await,
        )
        .unwrap();
        assert_eq!(resp_udp_ka.header.rcode, Rcode::NoError);
        assert!(resp_udp_ka.edns.unwrap().options.is_empty());

        // 6. RFC 7828 §3.3.2: a timeout of 0 goes to every client that sent an
        //    OPT, once, and to none that did not or that asked over UDP.
        let closing = ClientRequestMeta {
            tcp_keepalive_100ms: Some(0),
            ..tcp_meta
        };
        let keepalive = EdnsOption {
            code: opt_code::TCP_KEEPALIVE,
            data: Vec::new(),
        };
        for (options, meta, expected) in [
            (vec![], closing, 1),
            (vec![keepalive.clone()], closing, 1),
            (vec![], tcp_meta, 0),
            (vec![keepalive], udp_meta, 0),
        ] {
            let query = make_query_with_options("www.example.com.", RecordType::A, options);
            let response = Message::decode(
                &handle_query_with_meta(&query, &cache, &None, &auth, &rpz, false, None, meta)
                    .await,
            )
            .unwrap();
            let sent = response.edns.unwrap().options;
            assert_eq!(sent, vec![EdnsOption::tcp_keepalive(0); expected]);
        }
    }

    #[test]
    fn rfc7828_timeout_is_zero_without_free_connections_or_while_stopping() {
        use tokio::sync::{Semaphore, watch};
        let idle = Duration::from_secs(10);
        let (free, full) = (Semaphore::new(1), Semaphore::new(0));
        let (stop, running) = watch::channel(false);
        assert_eq!(stream_keepalive_100ms(idle, &free, &free, &running), 100);
        assert_eq!(stream_keepalive_100ms(idle, &full, &free, &running), 0);
        assert_eq!(stream_keepalive_100ms(idle, &free, &full, &running), 0);
        stop.send(true).unwrap();
        assert_eq!(stream_keepalive_100ms(idle, &free, &free, &running), 0);
    }

    #[tokio::test]
    async fn rfc8914_extended_dns_errors_cover_rpz_acl_not_auth_notimp_and_toggle() {
        let rt = EdnsRuntime {
            extended_dns_errors: true,
            ..EdnsRuntime::default()
        };
        let _guard = ScopedEdnsRuntime::install(rt);

        let cache = CacheStore::new(100, 60, 3600, 300);
        let auth = Some(make_auth());
        let rpz = RpzEngine::new();
        rpz.load_zone_str(
            "$ORIGIN rpz.local.\n@ 3600 IN SOA ns1.rpz.local. admin.rpz.local. 1 3600 900 604800 300\n@ 3600 IN NS ns1.rpz.local.\nblocked.example 60 IN CNAME .\nforged.example 60 IN A 192.0.2.99\n",
            &DnsName::from_str("rpz.local.").unwrap(),
        )
        .unwrap();

        // 1. RPZ NXDOMAIN -> EDE 15 (Blocked).
        let q_block = make_query_with_options("blocked.example.", RecordType::A, vec![]);
        let r_block =
            Message::decode(&handle_query(&q_block, &cache, &None, &auth, &rpz, false).await)
                .unwrap();
        assert_eq!(r_block.header.rcode, Rcode::NxDomain);
        assert_eq!(
            r_block.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::Blocked.as_u16()]
        );

        // 2. RPZ RedirectA -> EDE 4 (ForgedAnswer).
        let q_forged = make_query_with_options("forged.example.", RecordType::A, vec![]);
        let r_forged =
            Message::decode(&handle_query(&q_forged, &cache, &None, &auth, &rpz, false).await)
                .unwrap();
        assert_eq!(r_forged.header.rcode, Rcode::NoError);
        assert_eq!(
            r_forged.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::ForgedAnswer.as_u16()]
        );

        // 3. Authoritative-only non-hosted zone -> REFUSED + EDE 20 (NotAuthoritative).
        let q_other = make_query_with_options("other.invalid.", RecordType::A, vec![]);
        let r_other =
            Message::decode(&handle_query(&q_other, &cache, &None, &auth, &rpz, false).await)
                .unwrap();
        assert_eq!(r_other.header.rcode, Rcode::Refused);
        assert_eq!(
            r_other.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::NotAuthoritative.as_u16()]
        );

        // 4. Resolver ACL denied -> REFUSED + EDE 18 (Prohibited).
        let resolver = Some(crate::resolver::Resolver::new(
            cache.clone(),
            vec!["127.0.0.1:1".parse().unwrap()],
            16,
            crate::dnssec::DnssecValidator::new(false),
            false,
            30,
        ));
        let r_acl =
            Message::decode(&handle_query(&q_other, &cache, &resolver, &auth, &rpz, false).await)
                .unwrap();
        assert_eq!(r_acl.header.rcode, Rcode::Refused);
        assert_eq!(
            r_acl.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::Prohibited.as_u16()]
        );

        // 5. Unsupported AXFR -> NOTIMP + EDE 21 (NotSupported).
        let q_axfr = make_query_with_options("example.com.", RecordType::Unknown(252), vec![]);
        let r_axfr =
            Message::decode(&handle_query(&q_axfr, &cache, &None, &auth, &rpz, false).await)
                .unwrap();
        assert_eq!(r_axfr.header.rcode, Rcode::NotImp);
        assert_eq!(
            r_axfr.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::NotSupported.as_u16()]
        );

        // 6. Disabling extended_dns_errors suppresses all EDE options.
        drop(_guard);
        let rt_off = EdnsRuntime {
            extended_dns_errors: false,
            ..EdnsRuntime::default()
        };
        let _guard_off = ScopedEdnsRuntime::install(rt_off);
        let r_off =
            Message::decode(&handle_query(&q_block, &cache, &None, &auth, &rpz, false).await)
                .unwrap();
        assert!(r_off.edns.as_ref().unwrap().ede_codes().is_empty());
    }

    #[tokio::test]
    async fn rfc8914_resolver_stale_failure_cache_and_network_error_edes() {
        let rt = EdnsRuntime {
            extended_dns_errors: true,
            ..EdnsRuntime::default()
        };
        let _guard = ScopedEdnsRuntime::install(rt);

        let cache = CacheStore::new(100, 60, 3600, 300);
        cache.set_stale_window(3600);
        let rpz = RpzEngine::new();

        // Bind an unreachable UDP socket (immediately closed) so forwarding fails fast.
        let dead_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let resolver = crate::resolver::Resolver::new(
            cache.clone(),
            vec![dead_addr],
            16,
            crate::dnssec::DnssecValidator::new(false),
            false,
            30,
        );

        // 1. Seed expired positive entry -> serve-stale must emit EDE 3 (StaleAnswer).
        let stale_name = DnsName::from_str("stale-pos.example.").unwrap();
        let mut pos_entry = crate::cache::entry::CacheEntry::new(
            vec![crate::protocol::record::ResourceRecord {
                name: stale_name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 1,
                rdata: crate::protocol::rdata::RData::A(Ipv4Addr::new(192, 0, 2, 55)),
            }],
            vec![],
            vec![],
            1,
            false,
            Rcode::NoError,
        );
        pos_entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(10);
        cache.insert(
            CacheKey::new(stale_name.clone(), RecordType::A, RecordClass::IN),
            pos_entry,
        );
        // Seed expired NXDOMAIN entry -> serve-stale must emit EDE 19 (StaleNxdomainAnswer).
        let stale_nxd = DnsName::from_str("stale-nxd.example.").unwrap();
        let mut nxd_entry =
            crate::cache::entry::CacheEntry::new(vec![], vec![], vec![], 1, true, Rcode::NxDomain);
        nxd_entry.inserted_at = std::time::Instant::now() - std::time::Duration::from_secs(10);
        cache.insert(
            CacheKey::new(stale_nxd.clone(), RecordType::A, RecordClass::IN),
            nxd_entry,
        );

        let res_opt = Some(resolver);
        let q_pos = make_query_with_options("stale-pos.example.", RecordType::A, vec![]);
        let r_pos =
            Message::decode(&handle_query(&q_pos, &cache, &res_opt, &None, &rpz, true).await)
                .unwrap();
        assert_eq!(r_pos.header.rcode, Rcode::NoError);
        assert_eq!(r_pos.answers.len(), 1);
        assert_eq!(
            r_pos.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::StaleAnswer.as_u16()]
        );

        let q_nxd = make_query_with_options("stale-nxd.example.", RecordType::A, vec![]);
        let r_nxd =
            Message::decode(&handle_query(&q_nxd, &cache, &res_opt, &None, &rpz, true).await)
                .unwrap();
        assert_eq!(r_nxd.header.rcode, Rcode::NxDomain);
        assert_eq!(
            r_nxd.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::StaleNxdomainAnswer.as_u16()]
        );

        // 2. Uncached failing lookup -> SERVFAIL with EDE 22 or 23, then second lookup hits
        //    failure cache and emits EDE 13 (CachedError).
        let q_fail = make_query_with_options("unreachable.example.", RecordType::A, vec![]);
        let r_fail1 =
            Message::decode(&handle_query(&q_fail, &cache, &res_opt, &None, &rpz, true).await)
                .unwrap();
        assert_eq!(r_fail1.header.rcode, Rcode::ServFail);
        let first_codes = r_fail1.edns.as_ref().unwrap().ede_codes();
        assert!(
            first_codes.contains(&EdeCode::NetworkError.as_u16())
                || first_codes.contains(&EdeCode::NoReachableAuthority.as_u16()),
            "expected EDE 22 or 23 on upstream failure, got {first_codes:?}"
        );

        let r_fail2 =
            Message::decode(&handle_query(&q_fail, &cache, &res_opt, &None, &rpz, true).await)
                .unwrap();
        assert_eq!(r_fail2.header.rcode, Rcode::ServFail);
        assert_eq!(
            r_fail2.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::CachedError.as_u16()]
        );
    }

    #[test]
    fn udp_truncation_preserves_cookie_and_nsid_but_not_ede_options() {
        let mut msg = Message::decode(&make_query_with_options(
            "www.example.com.",
            RecordType::TXT,
            vec![],
        ))
        .unwrap();
        msg.header.qr = true;
        msg.header.aa = true;
        for i in 0..30u8 {
            msg.answers.push(crate::protocol::record::ResourceRecord {
                name: DnsName::from_str("www.example.com.").unwrap(),
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: crate::protocol::rdata::RData::TXT(vec![vec![b'a' + (i % 26); 60]]),
            });
        }
        msg.header.an_count = msg.answers.len() as u16;
        let mut opt = server_edns_opt();
        opt.options.push(EdnsOption::cookie([1; 8], [2; 16]));
        opt.options.push(EdnsOption::nsid(b"edge-trunc"));
        opt.push_ede(EdeCode::StaleAnswer, "");
        msg.edns = Some(opt);

        let mut wire = msg.encode();
        assert!(wire.len() > 512);
        let bare_server_opt = server_edns_opt();
        truncate_udp_response(&mut wire, 512, Some(&bare_server_opt));
        assert!(wire.len() <= 512);

        let truncated = Message::decode(&wire).unwrap();
        assert!(truncated.header.tc);
        let opts = &truncated.edns.as_ref().expect("OPT preserved").options;
        assert!(
            opts.iter()
                .any(|o| o.code == opt_code::COOKIE && o.data.len() == 24)
        );
        assert!(
            opts.iter()
                .any(|o| o.code == opt_code::NSID && o.data == b"edge-trunc")
        );
        assert!(truncated.edns.unwrap().ede_codes().is_empty());
    }

    /// RFC 8914 §3: when that is enough, only the EDE options are dropped, with TC.
    #[test]
    fn rfc8914_ede_options_are_dropped_before_any_record() {
        let record = |name: &str| crate::protocol::record::ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: crate::protocol::rdata::RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        };
        let query = make_query_with_options("www.example.com.", RecordType::A, vec![]);
        let mut msg = Message::decode(&query).unwrap();
        msg.header.qr = true;
        msg.answers.push(record("www.example.com."));
        msg.additional.push(record("optional.example.com."));
        let mut opt = server_edns_opt();
        opt.options.push(EdnsOption::nsid(b"kept"));
        let mut without_ede = msg.clone();
        without_ede.edns = Some(opt.clone());
        let limit = without_ede.encode().len();
        opt.push_ede(EdeCode::StaleAnswer, "");
        opt.push_ede(EdeCode::Other, "text");
        msg.edns = Some(opt);

        let mut wire = msg.encode();
        let full = wire.len();
        truncate_udp_response(&mut wire, full, Some(&server_edns_opt()));
        assert_eq!(wire, msg.encode(), "what fits stays as it is");
        truncate_udp_response(&mut wire, limit, Some(&server_edns_opt()));
        let cut = Message::decode(&wire).unwrap();
        assert!(cut.header.tc);
        assert_eq!((cut.answers.len(), cut.additional.len()), (1, 1));
        assert_eq!(cut.edns, without_ede.edns);
    }

    #[tokio::test]
    async fn live_udp_and_tcp_listeners_enforce_cookies_nsid_keepalive_and_ede() {
        use std::net::{SocketAddr, SocketAddrV4};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::watch;

        let secret = CookieEngine::parse_hex_secret("e5e973e5a6b2a43f48e7dc849e37bfcf").unwrap();
        let rt = EdnsRuntime {
            cookies_enabled: true,
            cookies_require_valid: true,
            cookie_engine: CookieEngine::new(secret, None),
            nsid: Some(b"rdns-live-01".to_vec()),
            tcp_keepalive_enabled: true,
            extended_dns_errors: true,
            ..EdnsRuntime::default()
        };
        let _guard = ScopedEdnsRuntime::install(rt);

        let cache = CacheStore::new(100, 60, 3600, 300);
        let auth = Some(make_auth());
        let rpz = RpzEngine::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let udp_bound =
            crate::listener::udp::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        let udp_addr = udp_bound.local_addr().unwrap();
        let udp_telemetry = Arc::new(crate::telemetry::MetricsRegistry::new());
        let udp_ctx = crate::listener::udp::UdpListenerContext {
            cache: cache.clone(),
            resolver: None,
            auth: auth.clone(),
            rpz: rpz.clone(),
            rate_limiter: crate::security::rate_limit::RateLimiter::new(1000),
            acl: crate::security::acl::RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
            inflight: Arc::new(tokio::sync::Semaphore::new(64)),
            telemetry: udp_telemetry.clone(),
            rrl: crate::security::rrl::ResponseRateLimiter::new(0),
        };
        let udp_task = tokio::spawn(crate::listener::udp::serve_sockets(
            udp_bound,
            udp_ctx,
            shutdown_rx.clone(),
        ));

        let tcp_bound =
            crate::listener::tcp::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        let tcp_addr = tcp_bound.local_addr().unwrap();
        let tcp_ctx = crate::listener::StreamContext {
            cache: cache.clone(),
            resolver: None,
            auth: auth.clone(),
            rpz: rpz.clone(),
            rate_limiter: crate::security::rate_limit::RateLimiter::new(1000),
            acl: crate::security::acl::RecursionAcl::from_cidrs(&["127.0.0.0/8".into()]),
            connection_budget: Arc::new(tokio::sync::Semaphore::new(64)),
            per_source_budget: crate::listener::PerSourceStreamLimiter::new(64),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
        };
        let tcp_task = tokio::spawn(crate::listener::tcp::serve_listener(
            tcp_bound,
            tcp_ctx,
            shutdown_rx.clone(),
        ));

        // 0. Live UDP: a cookie query without a question (RFC 7873 §5.4), counted once.
        let udp_client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (options, expected) in [
            (vec![cookie_with(&[1; 8])], 0),
            (vec![cookie_with(&[1; 24])], 23),
        ] {
            let query = make_query_with_options("www.example.com.", RecordType::A, options);
            let mut buf = [0; 512];
            udp_client
                .send_to(&without_question(&query), udp_addr)
                .await
                .unwrap();
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                Message::decode(&buf[..len]).unwrap().rcode_value(),
                expected
            );
        }

        // 1. Live UDP: client-only cookie + NSID + TCP_KEEPALIVE -> BADCOOKIE (23), fresh 24B cookie, NSID, NO keepalive.
        let client_cookie = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let q1 = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![
                EdnsOption {
                    code: opt_code::COOKIE,
                    data: client_cookie.to_vec(),
                },
                EdnsOption {
                    code: opt_code::NSID,
                    data: Vec::new(),
                },
                EdnsOption {
                    code: opt_code::TCP_KEEPALIVE,
                    data: Vec::new(),
                },
            ],
        );
        udp_client.send_to(&q1, udp_addr).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n1, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            udp_client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let r1 = Message::decode(&buf[..n1]).unwrap();
        assert_eq!(
            r1.rcode_value(),
            23,
            "UDP client-only cookie must get BADCOOKIE"
        );
        let r1_opts = &r1.edns.as_ref().unwrap().options;
        let fresh_cookie = r1_opts
            .iter()
            .find(|o| o.code == opt_code::COOKIE)
            .expect("BADCOOKIE carries fresh cookie")
            .data
            .clone();
        assert_eq!(fresh_cookie.len(), 24);
        assert_eq!(
            r1_opts
                .iter()
                .find(|o| o.code == opt_code::NSID)
                .unwrap()
                .data,
            b"rdns-live-01"
        );
        assert!(
            !r1_opts.iter().any(|o| o.code == opt_code::TCP_KEEPALIVE),
            "UDP response must never include edns-tcp-keepalive"
        );

        // 2. Live UDP retry with valid 24B cookie -> NOERROR + A record.
        let q2 = make_query_with_options(
            "www.example.com.",
            RecordType::A,
            vec![EdnsOption {
                code: opt_code::COOKIE,
                data: fresh_cookie.clone(),
            }],
        );
        udp_client.send_to(&q2, udp_addr).await.unwrap();
        let (n2, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            udp_client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let r2 = Message::decode(&buf[..n2]).unwrap();
        assert_eq!(r2.header.rcode, Rcode::NoError);
        assert_eq!(r2.answers.len(), 1);
        assert_eq!(
            r2.edns
                .as_ref()
                .unwrap()
                .options
                .iter()
                .find(|o| o.code == opt_code::COOKIE)
                .unwrap()
                .data,
            fresh_cookie
        );

        // 3. Live UDP non-hosted zone with valid cookie -> REFUSED + EDE 20 (NotAuthoritative).
        let q3 = make_query_with_options(
            "outside.invalid.",
            RecordType::A,
            vec![EdnsOption {
                code: opt_code::COOKIE,
                data: fresh_cookie.clone(),
            }],
        );
        udp_client.send_to(&q3, udp_addr).await.unwrap();
        let (n3, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            udp_client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let r3 = Message::decode(&buf[..n3]).unwrap();
        assert_eq!(r3.header.rcode, Rcode::Refused);
        assert_eq!(
            r3.edns.as_ref().unwrap().ede_codes(),
            vec![EdeCode::NotAuthoritative.as_u16()]
        );

        // The sync and async paths together count each query once.
        for (request, count) in [
            (CookieRequest::ClientOnly, 2),
            (CookieRequest::Invalid, 1),
            (CookieRequest::Valid, 2),
        ] {
            assert_eq!(udp_telemetry.cookie_requests_count(request), count);
        }
        assert_eq!(udp_telemetry.badcookie_responses_count(), 2);

        // 4. Live TCP: client-only cookie + NSID + TCP_KEEPALIVE -> NOERROR (never BADCOOKIE),
        //    fresh 24B cookie, NSID, AND TCP_KEEPALIVE = 100 (10s).
        let mut tcp_client = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        tcp_client
            .write_all(&(q1.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp_client.write_all(&q1).await.unwrap();
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tcp_client.read_exact(&mut len_buf),
        )
        .await
        .unwrap()
        .unwrap();
        let frame_len = u16::from_be_bytes(len_buf) as usize;
        let mut tcp_resp_buf = vec![0u8; frame_len];
        tcp_client.read_exact(&mut tcp_resp_buf).await.unwrap();
        let r_tcp = Message::decode(&tcp_resp_buf).unwrap();
        assert_eq!(r_tcp.header.rcode, Rcode::NoError);
        assert_eq!(r_tcp.answers.len(), 1);
        let tcp_opts = &r_tcp.edns.as_ref().unwrap().options;
        assert!(
            tcp_opts
                .iter()
                .any(|o| o.code == opt_code::COOKIE && o.data.len() == 24)
        );
        assert_eq!(
            tcp_opts
                .iter()
                .find(|o| o.code == opt_code::NSID)
                .unwrap()
                .data,
            b"rdns-live-01"
        );
        assert_eq!(
            tcp_opts
                .iter()
                .find(|o| o.code == opt_code::TCP_KEEPALIVE)
                .unwrap()
                .data,
            100u16.to_be_bytes()
        );

        drop(tcp_client);
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), udp_task).await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), tcp_task).await;
    }

    #[tokio::test]
    async fn sec_audit_f3_write_timeout_io_aborts_stalled_writer() {
        use tokio::io::AsyncWriteExt;

        struct StalledWriter;
        impl tokio::io::AsyncWrite for StalledWriter {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Pending
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }
        }

        let mut io = WriteTimeoutIo::new(StalledWriter, std::time::Duration::from_millis(50));
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            io.write_all(b"HTTP/1.1 200 OK\r\n\r\n"),
        )
        .await
        .expect("WriteTimeoutIo must fire before outer timeout")
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn sec_audit_f4_upstream_ede_plus_server_options_never_overflows_or_panics() {
        use crate::protocol::Opcode;
        use crate::protocol::edns::{EdnsOpt, EdnsOption, opt_code};
        use crate::protocol::header::Header;
        use crate::protocol::record::{Question, RecordClass};

        let mut response = Message {
            header: Header {
                id: 0x4242,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: DnsName::from_str("a.co.").unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                udp_payload_size: 1232,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                z: 0,
                options: vec![EdnsOption {
                    code: opt_code::EXTENDED_DNS_ERROR,
                    data: vec![0x41; 65_498],
                }],
            }),
        };

        let client_edns = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        };
        let server_opts = vec![
            EdnsOption {
                code: opt_code::COOKIE,
                data: vec![0x11; 24],
            },
            EdnsOption {
                code: opt_code::TCP_KEEPALIVE,
                data: 100u16.to_be_bytes().to_vec(),
            },
            EdnsOption {
                code: opt_code::NSID,
                data: vec![0x6e; 255],
            },
        ];

        set_client_response_edns_with_options(
            &mut response,
            Some(&client_edns),
            &server_opts,
            None,
        );
        let wire = encode_response_safe(&mut response);
        let decoded = Message::decode(&wire).expect("encoded response must decode cleanly");
        let opts = &decoded.edns.expect("OPT must be preserved").options;
        assert!(opts.iter().any(|o| o.code == opt_code::COOKIE));
        assert!(opts.iter().any(|o| o.code == opt_code::TCP_KEEPALIVE));
        assert!(opts.iter().any(|o| o.code == opt_code::NSID));
    }

    #[tokio::test]
    async fn sec_audit_f6_udp_notify_enforces_badcookie_before_dispatch() {
        use crate::auth::transfer::{TransferPolicy, ZoneTransferRule};
        use crate::auth::{AuthEngine, ZoneCatalog, zone_parser};
        use crate::protocol::Opcode;
        use crate::protocol::edns::{EdnsOpt, EdnsOption, EdnsRuntime, opt_code};
        use crate::protocol::header::Header;
        use crate::protocol::record::{Question, RecordClass};
        use crate::protocol::tsig::TsigKeyRing;
        use std::collections::HashMap;
        use std::net::{SocketAddr, SocketAddrV4};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::watch;

        let rt = EdnsRuntime {
            cookies_enabled: true,
            cookies_require_valid: true,
            cookie_engine: CookieEngine::new([0x55; 16], None),
            ..EdnsRuntime::default()
        };
        let _guard = ScopedEdnsRuntime::install(rt);

        let catalog = ZoneCatalog::new();
        let origin = DnsName::from_str("notify.test.").unwrap();
        let zone = zone_parser::parse_zone_str(
            "$ORIGIN notify.test.\n$TTL 300\n@ IN SOA ns1.notify.test. hostmaster.notify.test. 1 3600 900 604800 300\n@ IN NS ns1.notify.test.\n",
            &origin,
        )
        .unwrap();
        catalog.insert(zone);

        let notify_hits = Arc::new(AtomicUsize::new(0));
        let notify_hits_cb = notify_hits.clone();
        let policy = Arc::new(
            TransferPolicy::new(
                true,
                TsigKeyRing::new(),
                ZoneTransferRule {
                    allow_transfer: crate::security::acl::RecursionAcl::from_cidrs(&[]),
                    allow_notify: crate::security::acl::RecursionAcl::from_cidrs(&[
                        "127.0.0.0/8".into()
                    ]),
                    allow_update: crate::security::acl::RecursionAcl::from_cidrs(&[]),
                    also_notify: Vec::new(),
                    allowed_tsig_keys: Vec::new(),
                    require_tsig: false,
                    notify_tsig_key: None,
                },
                HashMap::new(),
            )
            .with_on_notify(Arc::new(move |_, _| {
                notify_hits_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );
        let auth = AuthEngine::new(catalog).with_transfer_policy(policy);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let udp_bound =
            crate::listener::udp::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        let udp_addr = udp_bound.local_addr().unwrap();
        let udp_ctx = crate::listener::udp::UdpListenerContext {
            cache: CacheStore::new(64, 60, 3600, 300),
            resolver: None,
            auth: Some(auth),
            rpz: RpzEngine::new(),
            rate_limiter: crate::security::rate_limit::RateLimiter::new(0),
            acl: crate::security::acl::RecursionAcl::from_cidrs(&[]),
            inflight: Arc::new(tokio::sync::Semaphore::new(64)),
            telemetry: Arc::new(crate::telemetry::MetricsRegistry::new()),
            rrl: crate::security::rrl::ResponseRateLimiter::new(0),
        };
        let udp_task = tokio::spawn(crate::listener::udp::serve_sockets(
            udp_bound,
            udp_ctx,
            shutdown_rx,
        ));

        let notify_msg = Message {
            header: Header {
                id: 0x9191,
                qr: false,
                opcode: Opcode::Notify,
                aa: true,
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
                name: origin,
                qtype: RecordType::SOA,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: Some(EdnsOpt {
                udp_payload_size: 1232,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                z: 0,
                options: vec![EdnsOption {
                    code: opt_code::COOKIE,
                    data: vec![0xAA; 8],
                }],
            }),
        };
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&notify_msg.encode(), udp_addr)
            .await
            .unwrap();
        let mut resp_buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut resp_buf),
        )
        .await
        .unwrap()
        .unwrap();

        let decoded = Message::decode(&resp_buf[..n]).unwrap();
        let ext_rcode = (u16::from(decoded.edns.as_ref().unwrap().extended_rcode) << 4)
            | u16::from(u8::from(decoded.header.rcode));
        assert_eq!(ext_rcode, 23, "expected BADCOOKIE (extended RCODE 23)");
        assert_eq!(
            notify_hits.load(Ordering::SeqCst),
            0,
            "BADCOOKIE-rejected UDP NOTIFY must not invoke on_notify"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), udp_task).await;
    }

    #[tokio::test]
    async fn rfc8945_tsig_signed_ordinary_soa_query_returns_tsig_signed_response() {
        use crate::auth::transfer::{TransferPolicy, ZoneTransferRule};
        use crate::auth::{AuthEngine, ZoneCatalog, zone_parser};
        use crate::protocol::header::Header;
        use crate::protocol::record::{Question, RecordClass};
        use crate::protocol::tsig::{
            TsigAlgorithm, TsigKey, TsigKeyRing, TsigResponseVerifier, extract_tsig, sign_request,
        };
        use std::collections::HashMap;
        use std::sync::Arc;

        let catalog = ZoneCatalog::new();
        let origin = DnsName::from_str("tsig-soa.test.").unwrap();
        let zone = zone_parser::parse_zone_str(
            &format!(
                "$ORIGIN tsig-soa.test.\n$TTL 300\n@ IN SOA ns1.tsig-soa.test. hostmaster.tsig-soa.test. 2026121701 3600 900 604800 120\n@ IN NS ns1.tsig-soa.test.\nbig IN TXT \"{}\" \"{}\"\n",
                "a".repeat(200),
                "b".repeat(200)
            ),
            &origin,
        )
        .unwrap();
        catalog.insert(zone);

        let key = TsigKey::new(
            DnsName::from_str("xfr.tsig-soa.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let wrong_key = TsigKey::new(
            DnsName::from_str("xfr.tsig-soa.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"fedcba9876543210fedcba9876543210".to_vec(),
        )
        .unwrap();
        let mut keyring = TsigKeyRing::new();
        keyring.insert(key.clone());

        let policy = Arc::new(TransferPolicy::new(
            true,
            keyring,
            ZoneTransferRule::default(),
            HashMap::new(),
        ));
        let auth = Some(AuthEngine::new(catalog).with_transfer_policy(policy));
        let cache = CacheStore::new(100, 0, 3600, 60);
        let rpz = RpzEngine::new();

        let make_soa_query = |id: u16, name: &DnsName| -> Vec<u8> {
            Message {
                header: Header {
                    id,
                    qr: false,
                    opcode: crate::protocol::Opcode::Query,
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
                    name: name.clone(),
                    qtype: RecordType::SOA,
                    qclass: RecordClass::IN,
                }],
                answers: Vec::new(),
                authority: Vec::new(),
                additional: Vec::new(),
                edns: None,
            }
            .encode()
        };

        // 1. Valid TSIG-signed SOA query (as sent by a BIND 9 secondary during refresh).
        let mut soa_wire = make_soa_query(0x4242, &origin);
        let req_mac = sign_request(&mut soa_wire, &key).unwrap();

        let resp_wire = handle_query_with_meta(
            &soa_wire,
            &cache,
            &None,
            &auth,
            &rpz,
            false,
            None,
            ClientRequestMeta {
                client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                is_udp: true,
                tcp_keepalive_100ms: None,
            },
        )
        .await;

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut verifier = TsigResponseVerifier::new(key.clone(), req_mac);
        let unsigned_resp = verifier
            .verify_next_at(&resp_wire, now_unix)
            .expect("ordinary TSIG-signed SOA query must receive a valid TSIG-signed response");
        let resp_msg = Message::decode(&unsigned_resp).unwrap();
        assert_eq!(resp_msg.header.rcode, Rcode::NoError);
        assert!(resp_msg.header.aa);
        assert_eq!(resp_msg.answers.len(), 1);
        assert_eq!(resp_msg.answers[0].rtype, RecordType::SOA);

        // 2. Bad-secret TSIG-signed SOA query MUST return NOTAUTH with BADSIG (TSIG error 16).
        let mut bad_wire = make_soa_query(0x4243, &origin);
        sign_request(&mut bad_wire, &wrong_key).unwrap();

        let bad_resp = handle_query_with_meta(
            &bad_wire,
            &cache,
            &None,
            &auth,
            &rpz,
            false,
            None,
            ClientRequestMeta {
                client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                is_udp: true,
                tcp_keepalive_100ms: None,
            },
        )
        .await;
        let bad_extracted = extract_tsig(&bad_resp)
            .expect("error response TSIG must parse")
            .expect("BADSIG error response must carry TSIG RR");
        let bad_msg = Message::decode(&bad_extracted.unsigned_message).unwrap();
        assert_eq!(bad_msg.header.rcode, Rcode::NotAuth);
        assert_eq!(bad_extracted.record.error, 16); // BADSIG

        // 3. An answer that fits 512 octets alone but not with its TSIG becomes
        // the question with TC=1, signed (RFC 8945 §5.3). TCP gets it all.
        for (is_udp, edns) in [(true, false), (true, true), (false, false)] {
            let mut query = Message::decode(&make_soa_query(
                7,
                &DnsName::from_str("big.tsig-soa.test.").unwrap(),
            ))
            .unwrap();
            query.questions[0].qtype = RecordType::TXT;
            query.edns = edns.then(|| EdnsOpt {
                udp_payload_size: 512,
                ..EdnsOpt::default()
            });
            let mut wire = query.encode();
            let mac = sign_request(&mut wire, &key).unwrap();
            let meta = ClientRequestMeta {
                client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                is_udp,
                tcp_keepalive_100ms: None,
            };
            let reply =
                handle_query_with_meta(&wire, &cache, &None, &auth, &rpz, false, None, meta).await;
            let unsigned = TsigResponseVerifier::new(key.clone(), mac)
                .verify_next_at(&reply, now_unix)
                .unwrap();
            let message = Message::decode(&unsigned).unwrap();
            assert_eq!(message.header.rcode, Rcode::NoError);
            assert_eq!(message.questions, query.questions);
            assert_eq!(message.header.tc, is_udp);
            assert_eq!(message.answers.len(), usize::from(!is_udp));
            assert_eq!(message.edns.is_some(), edns);
            assert!(!is_udp || reply.len() <= 512);
        }
    }
}
