//! Bounded, reusable TCP and TLS connections for upstream queries.
//!
//! Each upstream has at most one pooled connection. A reader task correlates
//! responses by DNS message ID, so concurrent callers can pipeline requests
//! and receive replies out of order as permitted by RFC 7766.

use crate::protocol::edns::EdnsOption;
use crate::protocol::message::Message;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::Question;
use crate::resolver::iterator::rand_id;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OnceCell, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

const MAX_UPSTREAM_CONNECTIONS: usize = 256;
const MAX_IN_FLIGHT_PER_CONNECTION: usize = 256;
const MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES: usize = 1024;
/// How long a TLS connection without queries stays open, any connection for
/// which the server announces a longer timeout (RFC 7828), and one on which
/// queries wait but nothing arrives.
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// The same for plain TCP, which mostly carries single large answers:
/// RFC 7766 §6.2.3 wants the client to keep the idle time short.
const PLAIN_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a query over plain TCP waits, while nothing at all arrives on its
/// connection, before it is sent again on a new one. A server can stop reading
/// a connection for good: BIND 9.20.30 does so now and then when queries come
/// in while it waits for the client to read the answers.
const STALLED_AFTER: Duration = Duration::from_millis(1500);
/// How often a connection that the server asked to close is checked for
/// queries that ended without an answer.
const DRAIN_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// Over TLS every query of the resolver goes through the pool, so only the
/// process-wide limit applies to a connection.
const MAX_IN_FLIGHT_PER_TLS_CONNECTION: usize = MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES;
/// How long the peer may leave sent data unacknowledged before the kernel
/// reports a TLS connection as broken, so that its queries can be retried.
#[cfg(target_os = "linux")]
const TLS_UNACKNOWLEDGED_TIMEOUT: Duration = Duration::from_secs(2);
/// When a query whose caller has gone, for example because another upstream
/// answered first, is forgotten.
const ABANDONED_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_ID_SPACE: usize = 1 << 16;
static GLOBAL_UPSTREAM_IN_FLIGHT: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES)));

type Pending = HashMap<u16, PendingQuery>;

struct PendingQuery {
    sent: tokio::time::Instant,
    response: oneshot::Sender<Result<Message, String>>,
    opcode: Opcode,
    questions: Vec<Question>,
    _global_slot: OwnedSemaphorePermit,
}

struct RetiredIds {
    bits: Box<[u64]>,
}

impl RetiredIds {
    fn new() -> Self {
        Self {
            bits: vec![0; DNS_ID_SPACE / u64::BITS as usize].into_boxed_slice(),
        }
    }

    fn contains(&self, id: u16) -> bool {
        let id = id as usize;
        self.bits[id / u64::BITS as usize] & (1 << (id % u64::BITS as usize)) != 0
    }

    fn insert(&mut self, id: u16) {
        let id = id as usize;
        self.bits[id / u64::BITS as usize] |= 1 << (id % u64::BITS as usize);
    }
}

#[derive(Debug, thiserror::Error)]
#[error("upstream TCP connection setup failed: {0}")]
struct UpstreamTcpConnectError(#[source] std::io::Error);

#[derive(Clone)]
pub(crate) struct TcpUpstreamPool {
    inner: Arc<PoolInner>,
}

struct PoolInner {
    /// Kept here because the pool is what all queries of a resolver share.
    cookies: super::cookies::CookieJar,
    outstanding: super::outgoing::OutstandingQueries,
    sources: super::outgoing::Sources,
    connections: Mutex<HashMap<SocketAddr, Arc<PoolEntry>>>,
    /// Set for DNS over TLS.
    tls: Option<TlsPeer>,
}

/// How to authenticate the server of a DNS over TLS connection.
pub(crate) struct TlsPeer {
    pub connector: tokio_rustls::TlsConnector,
    pub server_name: rustls::pki_types::ServerName<'static>,
}

/// One pooled connection slot per upstream. If its setup fails, the caller
/// that ran the setup removes the entry from the pool map, and `OnceCell`
/// would let every waiter rerun the setup on this now unmapped entry,
/// opening connections that are neither shared nor counted. Waiters instead
/// see `setup_failed` and return to the map for the current entry.
struct PoolEntry {
    cell: OnceCell<Arc<TcpConnection>>,
    setup_failed: AtomicBool,
}

impl PoolEntry {
    fn new() -> Self {
        Self {
            cell: OnceCell::new(),
            setup_failed: AtomicBool::new(false),
        }
    }

    fn get(&self) -> Option<&Arc<TcpConnection>> {
        self.cell.get()
    }
}

struct TcpConnection {
    outgoing: mpsc::Sender<Vec<u8>>,
    pending: Arc<Mutex<Pending>>,
    retired_ids: Arc<Mutex<RetiredIds>>,
    closed: Arc<AtomicBool>,
    partial_frame: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    last_read: LastRead,
    /// Replace the connection when nothing arrives before a query times out.
    replace_if_silent: bool,
    max_in_flight: usize,
}

/// When the last message arrived on a connection.
type LastRead = Arc<parking_lot::Mutex<tokio::time::Instant>>;

impl TcpUpstreamPool {
    pub(crate) fn new() -> Self {
        Self::with_sources(super::outgoing::Sources::default())
    }

    /// A pool for queries that leave from `sources`, over UDP as well.
    pub(crate) fn with_sources(sources: super::outgoing::Sources) -> Self {
        Self::build(sources, None)
    }

    /// A pool of DNS over TLS connections (RFC 7858).
    pub(crate) fn over_tls(peer: TlsPeer) -> Self {
        Self::build(super::outgoing::Sources::default(), Some(peer))
    }

    fn build(sources: super::outgoing::Sources, tls: Option<TlsPeer>) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                cookies: super::cookies::CookieJar::default(),
                outstanding: super::outgoing::OutstandingQueries::default(),
                sources,
                connections: Mutex::new(HashMap::new()),
                tls,
            }),
        }
    }

    pub(super) fn cookies(&self) -> &super::cookies::CookieJar {
        &self.inner.cookies
    }

    pub(super) fn outstanding(&self) -> &super::outgoing::OutstandingQueries {
        &self.inner.outstanding
    }

    pub(super) fn sources(&self) -> &super::outgoing::Sources {
        &self.inner.sources
    }

    pub(crate) async fn query(
        &self,
        server: SocketAddr,
        message: Message,
        timeout: Duration,
    ) -> anyhow::Result<Message> {
        // RFC 7766 §6.2.4 recommends retrying outstanding queries when a
        // TCP connection closes before their responses arrive. Bound this to
        // two reconnects so simultaneous callers can recover from a stale
        // pool-entry race without allowing a persistently failing peer to loop.
        let deadline = tokio::time::Instant::now() + timeout;
        for attempt in 0..=2 {
            if deadline <= tokio::time::Instant::now() {
                anyhow::bail!("upstream TCP DNS query timed out")
            }
            // Per-peer limits multiply across recursively learned authorities
            // and independently configured pools. Keep a process-wide slot
            // attached to each pending dispatcher entry until its response or
            // connection failure removes that entry, even if the caller drops
            // its future in the meantime.
            let global_slot = reserve_query_slot(&GLOBAL_UPSTREAM_IN_FLIGHT)?;
            let connection = match self.connection(server, deadline).await {
                Ok(connection) => connection,
                Err(error) if attempt < 2 && is_connection_failure(&error) => {
                    tracing::debug!(server = %server, error = %error, "retrying upstream connection setup after a concurrent close");
                    continue;
                }
                Err(error) => return Err(error),
            };
            match connection
                .query(message.clone(), deadline, attempt < 2, global_slot)
                .await
            {
                Ok(response) => return Ok(response),
                Err(error) if attempt < 2 && is_connection_failure(&error) => {
                    tracing::debug!(server = %server, error = %error, "retrying unanswered recursive query after TCP connection failure");
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the bounded TCP retry loop always returns")
    }

    async fn connection(
        &self,
        server: SocketAddr,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<Arc<TcpConnection>> {
        let mut connections = tokio::time::timeout_at(deadline, self.inner.connections.lock())
            .await
            .map_err(|_| anyhow::anyhow!("upstream TCP DNS query timed out"))?;
        let entry = {
            if let Some(entry) = connections.get(&server).cloned() {
                let is_closed = entry
                    .get()
                    .is_some_and(|connection| connection.closed.load(Ordering::Acquire));
                if !is_closed {
                    entry
                } else {
                    connections.remove(&server);
                    insert_entry(&mut connections, server)?
                }
            } else {
                insert_entry(&mut connections, server)?
            }
        };
        drop(connections);

        let initialized = match tokio::time::timeout_at(
            deadline,
            initialize_entry(entry.clone(), server, deadline, &self.inner),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => anyhow::bail!("upstream TCP DNS query timed out"),
        };

        match initialized {
            Ok(connection) => Ok(connection),
            Err(error) => {
                let mut connections = self.inner.connections.lock().await;
                if connections
                    .get(&server)
                    .is_some_and(|current| Arc::ptr_eq(current, &entry))
                {
                    connections.remove(&server);
                }
                Err(error)
            }
        }
    }
}

fn reserve_query_slot(budget: &Arc<Semaphore>) -> anyhow::Result<OwnedSemaphorePermit> {
    budget.clone().try_acquire_owned().map_err(|_| {
        anyhow::anyhow!(
            "upstream TCP process-wide in-flight limit ({MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES}) reached"
        )
    })
}

fn is_connection_failure(error: &anyhow::Error) -> bool {
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<UpstreamTcpConnectError>().is_some())
    {
        return true;
    }
    let message = error.to_string();
    message.contains("upstream TCP")
        && (message.contains("closed")
            || message.contains("stopped")
            || message.contains("unavailable")
            || message.contains("message IDs exhausted"))
}

fn insert_entry(
    connections: &mut HashMap<SocketAddr, Arc<PoolEntry>>,
    server: SocketAddr,
) -> anyhow::Result<Arc<PoolEntry>> {
    connections.retain(|_, entry| {
        entry
            .get()
            .is_none_or(|connection| !connection.closed.load(Ordering::Acquire))
    });
    if connections.len() >= MAX_UPSTREAM_CONNECTIONS {
        anyhow::bail!(
            "recursive upstream TCP connection limit ({MAX_UPSTREAM_CONNECTIONS}) reached"
        );
    }
    let entry = Arc::new(PoolEntry::new());
    connections.insert(server, entry.clone());
    Ok(entry)
}

async fn initialize_entry(
    entry: Arc<PoolEntry>,
    server: SocketAddr,
    deadline: tokio::time::Instant,
    pool: &PoolInner,
) -> anyhow::Result<Arc<TcpConnection>> {
    let failed = &entry.setup_failed;
    let connection = entry
        .cell
        .get_or_try_init(|| async move {
            if failed.load(Ordering::Acquire) {
                anyhow::bail!("upstream TCP connection setup closed by a concurrent failure");
            }
            let connected = tokio::time::timeout_at(deadline, connect(server, pool))
                .await
                .map_err(|_| anyhow::anyhow!("upstream TCP DNS query timed out"))
                .and_then(|result| result);
            match connected {
                Ok(connection) => Ok::<_, anyhow::Error>(connection),
                Err(error) => {
                    failed.store(true, Ordering::Release);
                    Err(error)
                }
            }
        })
        .await?;
    if connection.closed.load(Ordering::Acquire) {
        anyhow::bail!("recursive upstream TCP connection closed")
    }
    Ok(connection.clone())
}

async fn connect(server: SocketAddr, pool: &PoolInner) -> anyhow::Result<Arc<TcpConnection>> {
    let stream = pool
        .sources
        .tcp_stream(server)
        .await
        .map_err(UpstreamTcpConnectError)?;
    let Some(peer) = &pool.tls else {
        return Ok(TcpConnection::start(stream));
    };
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    let _ = socket2::SockRef::from(&stream).set_tcp_user_timeout(Some(TLS_UNACKNOWLEDGED_TIMEOUT));
    let stream = peer
        .connector
        .connect(peer.server_name.clone(), stream)
        .await
        .map_err(|error| anyhow::anyhow!("TLS handshake failed: {error}"))?;
    Ok(TcpConnection::start_with(
        stream,
        MAX_IN_FLIGHT_PER_TLS_CONNECTION,
        Some(ABANDONED_QUERY_TIMEOUT),
        CONNECTION_IDLE_TIMEOUT,
    ))
}

impl TcpConnection {
    fn start(stream: TcpStream) -> Arc<Self> {
        Self::start_with(
            stream,
            MAX_IN_FLIGHT_PER_CONNECTION,
            None,
            PLAIN_TCP_IDLE_TIMEOUT,
        )
    }

    fn start_with<S>(
        stream: S,
        max_in_flight: usize,
        abandoned_after: Option<Duration>,
        idle_timeout: Duration,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let (outgoing, outgoing_rx) = mpsc::channel(max_in_flight);
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let retired_ids = Arc::new(Mutex::new(RetiredIds::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let partial_frame = Arc::new(AtomicBool::new(false));
        let last_read = Arc::new(parking_lot::Mutex::new(tokio::time::Instant::now()));
        let (stop_tx, stop_rx) = watch::channel(false);

        let writer_pending = pending.clone();
        let writer_closed = closed.clone();
        let writer_stop_tx = stop_tx.clone();
        let writer_stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            write_loop(writer, outgoing_rx, writer_stop_rx, writer_stop_tx.clone()).await;
            writer_closed.store(true, Ordering::Release);
            fail_pending(&writer_pending, "upstream TCP writer stopped").await;
            let _ = writer_stop_tx.send(true);
        });

        if let Some(abandoned_after) = abandoned_after {
            tokio::spawn(forget_abandoned_queries(
                pending.clone(),
                retired_ids.clone(),
                last_read.clone(),
                stop_tx.clone(),
                closed.clone(),
                abandoned_after,
            ));
        }

        let reader_last_read = last_read.clone();
        let reader_pending = pending.clone();
        let reader_closed = closed.clone();
        let reader_partial_frame = partial_frame.clone();
        let reader_stop_tx = stop_tx.clone();
        tokio::spawn(async move {
            let reason = read_loop(
                reader,
                reader_pending.clone(),
                stop_rx,
                reader_stop_tx.clone(),
                idle_timeout,
                CONNECTION_IDLE_TIMEOUT,
                reader_closed.clone(),
                reader_partial_frame,
                reader_last_read,
            )
            .await;
            reader_closed.store(true, Ordering::Release);
            fail_pending(&reader_pending, &reason).await;
            let _ = reader_stop_tx.send(true);
        });

        Arc::new(Self {
            outgoing,
            pending,
            retired_ids,
            closed,
            partial_frame,
            stop: stop_tx,
            last_read,
            replace_if_silent: abandoned_after.is_some(),
            max_in_flight,
        })
    }

    async fn query(
        &self,
        mut message: Message,
        deadline: tokio::time::Instant,
        can_retry: bool,
        global_slot: OwnedSemaphorePermit,
    ) -> anyhow::Result<Message> {
        let original_id = message.header.id;
        let expected_opcode = message.header.opcode;
        let expected_questions = message.questions.clone();
        let mut registered_id = None;
        let mut global_slot = Some(global_slot);
        let result = tokio::time::timeout_at(deadline, async {
            let response_rx = {
                let mut pending = self.pending.lock().await;
                // Checked under the lock: the reader sets it under the same
                // lock before it closes a connection without pending queries.
                if self.closed.load(Ordering::Acquire) {
                    anyhow::bail!("upstream TCP connection is closed")
                }
                let retired_ids = self.retired_ids.lock().await;
                if pending.len() >= self.max_in_flight {
                    anyhow::bail!(
                        "recursive upstream TCP in-flight limit ({}) reached",
                        self.max_in_flight
                    );
                }
                let mut id = message.header.id;
                for _ in 0..=self.max_in_flight {
                    if !pending.contains_key(&id) && !retired_ids.contains(id) {
                        break;
                    }
                    id = rand_id();
                }
                if pending.contains_key(&id) || retired_ids.contains(id) {
                    for _ in 0..=u16::MAX {
                        if !pending.contains_key(&id) && !retired_ids.contains(id) {
                            break;
                        }
                        id = id.wrapping_add(1);
                    }
                }
                if pending.contains_key(&id) || retired_ids.contains(id) {
                    self.closed.store(true, Ordering::Release);
                    let _ = self.stop.send(true);
                    anyhow::bail!("upstream TCP connection message IDs exhausted")
                }
                message.header.id = id;
                let (response_tx, response_rx) = oneshot::channel();
                pending.insert(
                    id,
                    PendingQuery {
                        sent: tokio::time::Instant::now(),
                        response: response_tx,
                        opcode: expected_opcode,
                        questions: expected_questions,
                        _global_slot: global_slot
                            .take()
                            .expect("query slot is consumed at most once"),
                    },
                );
                registered_id = Some(id);
                response_rx
            };

            let wire = message.encode();
            let frame_len = u16::try_from(wire.len())
                .map_err(|_| anyhow::anyhow!("upstream DNS query exceeds the TCP frame limit"))?;
            let mut frame = Vec::with_capacity(wire.len() + 2);
            frame.extend_from_slice(&frame_len.to_be_bytes());
            frame.extend_from_slice(&wire);
            self.outgoing
                .send(frame)
                .await
                .map_err(|_| anyhow::anyhow!("upstream TCP writer is unavailable"))?;
            let response = tokio::select! {
                response = response_rx => response,
                () = self.stalled(tokio::time::Instant::now()), if can_retry && !self.replace_if_silent => {
                    // Later queries get another connection. Those that wait
                    // here may still be answered, so it stays open for them.
                    self.closed.store(true, Ordering::Release);
                    anyhow::bail!("upstream TCP connection stalled, closed to further queries")
                }
            };
            response
                .map_err(|_| anyhow::anyhow!("upstream TCP response dispatcher stopped"))?
                .map_err(anyhow::Error::msg)
        })
        .await;

        match result {
            Ok(Ok(mut response)) => {
                // IDs are unique on the shared TCP stream, but callers still
                // expect the response ID from their original UDP query.
                response.header.id = original_id;
                Ok(response)
            }
            Ok(Err(error)) => {
                if let Some(id) = registered_id {
                    let mut pending = self.pending.lock().await;
                    pending.remove(&id);
                    if pending.is_empty() && self.closed.load(Ordering::Acquire) {
                        let _ = self.stop.send(true);
                    }
                }
                Err(error)
            }
            Err(_) => {
                let mut silent = false;
                if let Some(id) = registered_id {
                    let mut pending = self.pending.lock().await;
                    self.retired_ids.lock().await.insert(id);
                    // Nothing at all has arrived since a query was sent: the
                    // next one gets a new connection.
                    let query = pending.remove(&id);
                    silent = self.replace_if_silent
                        && query.is_some_and(|query| *self.last_read.lock() < query.sent);
                }
                if silent || self.partial_frame.load(Ordering::Acquire) {
                    self.closed.store(true, Ordering::Release);
                    let _ = self.stop.send(true);
                }
                anyhow::bail!("upstream TCP DNS query timed out")
            }
        }
    }

    /// Returns when nothing has arrived for [`STALLED_AFTER`] since `sent`. A
    /// message that is still arriving counts as something.
    async fn stalled(&self, sent: tokio::time::Instant) {
        let mut until = sent + STALLED_AFTER;
        loop {
            tokio::time::sleep_until(until).await;
            let silent_until = *self.last_read.lock() + STALLED_AFTER;
            let now = tokio::time::Instant::now();
            if self.partial_frame.load(Ordering::Acquire) {
                until = now + STALLED_AFTER;
            } else if silent_until > now {
                until = silent_until;
            } else {
                return;
            }
        }
    }
}

async fn write_loop<W>(
    mut writer: W,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
    stop_tx: watch::Sender<bool>,
) where
    W: AsyncWrite + Unpin,
{
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { break; }
            }
            frame = outgoing.recv() => match frame {
                Some(frame) => if let Err(error) = writer.write_all(&frame).await {
                    tracing::debug!(error = %error, "recursive upstream TCP write failed");
                    let _ = stop_tx.send(true);
                    return;
                },
                None => break,
            }
        }
    }
    let _ = writer.shutdown().await;
    let _ = stop_tx.send(true);
}

/// Reads responses until the connection ends. `closed` stops new queries.
///
/// RFC 7828 §3.2.2: a timeout that the server announces is honored by closing
/// the idle connection before it expires; after a timeout of 0 no query is
/// sent any more and the connection closes once the pending ones are answered.
#[allow(clippy::too_many_arguments)]
async fn read_loop<R>(
    mut reader: R,
    pending: Arc<Mutex<Pending>>,
    mut stop: watch::Receiver<bool>,
    stop_tx: watch::Sender<bool>,
    mut idle_timeout: Duration,
    max_idle: Duration,
    closed: Arc<AtomicBool>,
    partial_frame: Arc<AtomicBool>,
    last_read: LastRead,
) -> String
where
    R: AsyncRead + Unpin,
{
    loop {
        if *stop.borrow() {
            break;
        }
        // The same read goes on when a wait below ends, so that a frame that
        // is arriving meanwhile is not lost.
        let mut read = std::pin::pin!(read_dns_message_with_partial_state(
            &mut reader,
            Some(&partial_frame)
        ));
        let result = loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() { break None; }
                }
                result = &mut read => break Some(result),
                () = tokio::time::sleep(idle_timeout) => {
                    // Not idle while a query waits, unless nothing has arrived
                    // for the longest time allowed.
                    let requests = pending.lock().await;
                    if requests.is_empty() || last_read.lock().elapsed() >= max_idle {
                        closed.store(true, Ordering::Release);
                        tracing::debug!("closing idle recursive upstream TCP connection");
                        let _ = stop_tx.send(true);
                        return "upstream TCP connection closed".to_string();
                    }
                }
            }
        };

        match result {
            None => break,
            Some(Ok(message)) => {
                *last_read.lock() = tokio::time::Instant::now();
                let id = message.header.id;
                let announced = message.edns.as_ref().and_then(|opt| {
                    opt.options
                        .iter()
                        .find_map(EdnsOption::tcp_keepalive_timeout)
                });
                let mut requests = pending.lock().await;
                if let Some(request) = requests.get(&id) {
                    if message.header.qr
                        && message.header.opcode == request.opcode
                        && message.questions == request.questions
                    {
                        let request = requests.remove(&id).expect("request was just found");
                        let _ = request.response.send(Ok(message));
                    } else if message.header.qr
                        && message.questions.is_empty()
                        && message.header.rcode != Rcode::NoError
                    {
                        // RFC 7858 §3.3: only a Question section that is there
                        // must match. Some servers leave it out of an error.
                        let request = requests.remove(&id).expect("request was just found");
                        let error = format!("the server answered {:?}", message.header.rcode);
                        let _ = request.response.send(Err(error));
                    } else {
                        tracing::debug!(id, "ignoring mismatched recursive upstream TCP response");
                    }
                } else {
                    tracing::debug!(id, "ignoring unmatched recursive upstream TCP response");
                }
                match announced {
                    Some(Duration::ZERO) => {
                        closed.store(true, Ordering::Release);
                        idle_timeout = DRAIN_CHECK_INTERVAL;
                    }
                    Some(timeout) if !closed.load(Ordering::Acquire) => {
                        idle_timeout = max_idle.min(timeout * 9 / 10);
                    }
                    _ => {}
                }
                if closed.load(Ordering::Acquire) && requests.is_empty() {
                    break;
                }
            }
            Some(Err(error)) => {
                tracing::debug!(error = %error, "recursive upstream TCP read failed");
                let reason = if error.downcast_ref::<std::io::Error>().is_some() {
                    "upstream TCP connection closed"
                } else {
                    "upstream TCP received an invalid DNS frame"
                };
                let _ = stop_tx.send(true);
                return reason.to_string();
            }
        }
    }
    let _ = stop_tx.send(true);
    "upstream TCP connection stopped".to_string()
}

/// Forget the queries whose caller has gone: they would keep their
/// process-wide slot until an answer arrives. If nothing at all has arrived
/// since one of them was sent, the connection is replaced.
async fn forget_abandoned_queries(
    pending: Arc<Mutex<Pending>>,
    retired_ids: Arc<Mutex<RetiredIds>>,
    last_read: LastRead,
    stop: watch::Sender<bool>,
    closed: Arc<AtomicBool>,
    abandoned_after: Duration,
) {
    let mut stopped = stop.subscribe();
    loop {
        tokio::select! {
            _ = stopped.wait_for(|stop| *stop) => return,
            () = tokio::time::sleep(abandoned_after / 4) => {}
        }
        let mut requests = pending.lock().await;
        let last_read = *last_read.lock();
        let mut silent = false;
        let mut forgotten = Vec::new();
        requests.retain(|id, query| {
            let forget = query.response.is_closed() && query.sent.elapsed() >= abandoned_after;
            if forget {
                silent |= last_read < query.sent;
                forgotten.push(*id);
            }
            !forget
        });
        if silent {
            tracing::debug!("upstream TLS connection does not answer; closing it");
            closed.store(true, Ordering::Release);
            let _ = stop.send(true);
            return;
        }
        if !forgotten.is_empty() {
            let mut retired = retired_ids.lock().await;
            forgotten.into_iter().for_each(|id| retired.insert(id));
        }
    }
}

#[cfg(test)]
async fn read_dns_message<R>(reader: &mut R) -> anyhow::Result<Message>
where
    R: AsyncRead + Unpin,
{
    read_dns_message_with_partial_state(reader, None).await
}

async fn read_dns_message_with_partial_state<R>(
    reader: &mut R,
    partial_frame: Option<&AtomicBool>,
) -> anyhow::Result<Message>
where
    R: AsyncRead + Unpin,
{
    let mut length = [0; 2];
    reader.read_exact(&mut length[..1]).await?;
    if let Some(partial_frame) = partial_frame {
        partial_frame.store(true, Ordering::Release);
    }
    reader.read_exact(&mut length[1..]).await?;
    let size = u16::from_be_bytes(length) as usize;
    if !(12..=u16::MAX as usize).contains(&size) {
        anyhow::bail!("upstream TCP DNS message length is outside the valid range")
    }
    let mut wire = vec![0; size];
    reader.read_exact(&mut wire).await?;
    let message = Message::decode(&wire)?;
    if let Some(partial_frame) = partial_frame {
        partial_frame.store(false, Ordering::Release);
    }
    Ok(message)
}

async fn fail_pending(pending: &Mutex<Pending>, reason: &str) {
    let requests = std::mem::take(&mut *pending.lock().await);
    for (_, request) in requests {
        let _ = request.response.send(Err(reason.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::name::DnsName;
    use crate::protocol::record::{Question, RecordClass, RecordType};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn query(id: u16, name: &str) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rcode::Rcode;
        Message {
            header: Header {
                id,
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
                name: DnsName::from_str(name).unwrap(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
    }

    #[test]
    fn retired_id_bitmap_tracks_word_and_domain_boundaries() {
        let mut retired = RetiredIds::new();
        for id in [0, 63, 64, u16::MAX] {
            assert!(!retired.contains(id));
            retired.insert(id);
            assert!(retired.contains(id));
        }
        assert!(!retired.contains(62));
        assert!(!retired.contains(65));
        assert!(!retired.contains(u16::MAX - 1));
    }

    #[tokio::test]
    async fn retired_id_space_exhaustion_recycles_the_connection() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let first_connection = TcpConnection::start(TcpStream::connect(server).await.unwrap());
        {
            let mut retired = first_connection.retired_ids.lock().await;
            for id in 0..=u16::MAX {
                retired.insert(id);
            }
        }
        let entry = Arc::new(PoolEntry::new());
        assert!(entry.cell.set(first_connection).is_ok());
        pool.inner.connections.lock().await.insert(server, entry);

        let upstream = tokio::spawn(async move {
            let (mut retired_stream, _) = tcp.accept().await.unwrap();
            let mut byte = [0];
            let closed =
                tokio::time::timeout(Duration::from_secs(1), retired_stream.read(&mut byte))
                    .await
                    .expect("exhausted ID space must close its old stream")
                    .unwrap();
            assert_eq!(closed, 0);

            let (mut replacement, _) = tcp.accept().await.unwrap();
            let request = read_frame(&mut replacement).await;
            let mut response = request.clone();
            response.header.qr = true;
            write_frame(&mut replacement, &response).await;
        });

        let response = pool
            .query(
                server,
                query(85, "retired-id-space-recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .expect("ID-space exhaustion must retry over a replacement connection");
        assert_eq!(response.header.id, 85);
        assert_eq!(
            response.questions[0].name.to_dotted(),
            "retired-id-space-recovered.example."
        );
        upstream.await.unwrap();
    }

    #[test]
    fn classifies_connect_resets_as_retryable_transport_failures() {
        let error = anyhow::Error::new(UpstreamTcpConnectError(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )));
        assert!(is_connection_failure(&error));
        assert!(!is_connection_failure(&anyhow::anyhow!(
            "upstream TCP DNS query timed out"
        )));
        assert!(!is_connection_failure(&anyhow::anyhow!(
            "upstream TCP received an invalid DNS frame"
        )));
    }

    async fn read_frame(stream: &mut TcpStream) -> Message {
        let size = stream.read_u16().await.unwrap() as usize;
        let mut wire = vec![0; size];
        stream.read_exact(&mut wire).await.unwrap();
        Message::decode(&wire).unwrap()
    }

    fn wire_frame(message: &Message) -> Vec<u8> {
        let wire = message.encode();
        let mut frame = Vec::with_capacity(wire.len() + 2);
        frame.extend_from_slice(&(wire.len() as u16).to_be_bytes());
        frame.extend_from_slice(&wire);
        frame
    }

    async fn write_frame(stream: &mut TcpStream, message: &Message) {
        let wire = message.encode();
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
    }

    async fn echo_query_frames(stream: &mut TcpStream, count: usize) {
        for _ in 0..count {
            let mut request = read_frame(stream).await;
            request.header.qr = true;
            write_frame(stream, &request).await;
        }
    }

    async fn bind_upstream() -> (TcpListener, SocketAddr) {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tcp.local_addr().unwrap();
        (tcp, server)
    }

    #[tokio::test]
    async fn a_failed_connection_setup_is_not_retried_on_an_entry_outside_the_pool() {
        // Callers waiting on an entry whose setup failed must not each open a
        // connection on that entry: the failed entry has already been removed
        // from the pool map, so such a connection is unshared and uncounted.
        // Release a port so the first setup is refused, then listen on it.
        // Another parallel test may take the released port; retry if so.
        let (entry, server, deadline, listener) = loop {
            let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let server = reserved.local_addr().unwrap();
            drop(reserved);
            let entry = Arc::new(PoolEntry::new());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            if initialize_entry(
                entry.clone(),
                server,
                deadline,
                &TcpUpstreamPool::new().inner,
            )
            .await
            .is_ok()
            {
                continue;
            }
            if let Ok(listener) = TcpListener::bind(server).await {
                break (entry, server, deadline, listener);
            }
        };
        let second = initialize_entry(entry, server, deadline, &TcpUpstreamPool::new().inner).await;
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "a failed pool entry opened another connection"
        );
        let error = second
            .err()
            .expect("a failed pool entry must not yield a connection");
        assert!(is_connection_failure(&error), "{error}");
    }

    #[test]
    fn global_query_budget_rejects_over_capacity_and_releases_slots() {
        let budget = Arc::new(Semaphore::new(MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES));
        let mut permits = (0..MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES)
            .map(|_| reserve_query_slot(&budget).unwrap())
            .collect::<Vec<_>>();
        assert!(reserve_query_slot(&budget).is_err());
        drop(permits.pop());
        let replacement = reserve_query_slot(&budget).unwrap();
        assert!(reserve_query_slot(&budget).is_err());
        drop((permits, replacement));
        assert_eq!(
            budget.available_permits(),
            MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES
        );
    }

    #[tokio::test]
    async fn cancelled_query_keeps_global_slot_until_pending_response_is_removed() {
        let (tcp, server) = bind_upstream().await;
        let (request_read_tx, request_read_rx) = oneshot::channel();
        let (send_response_tx, send_response_rx) = oneshot::channel();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut request = read_frame(&mut stream).await;
            let _ = request_read_tx.send(());
            send_response_rx.await.unwrap();
            request.header.qr = true;
            write_frame(&mut stream, &request).await;
        });

        let connection = TcpConnection::start(TcpStream::connect(server).await.unwrap());
        let query_connection = connection.clone();
        let pending = connection.pending.clone();
        let budget = Arc::new(Semaphore::new(1));
        let query_budget = budget.clone();
        let query_task = tokio::spawn(async move {
            query_connection
                .query(
                    query(42, "cancelled.example."),
                    tokio::time::Instant::now() + Duration::from_secs(5),
                    false,
                    reserve_query_slot(&query_budget).unwrap(),
                )
                .await
        });
        request_read_rx.await.unwrap();
        assert_eq!(pending.lock().await.len(), 1);
        query_task.abort();
        let _ = query_task.await;
        assert_eq!(pending.lock().await.len(), 1);
        assert_eq!(budget.available_permits(), 0);

        send_response_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while budget.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dispatching the late response releases the abandoned query slot");
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn reuses_one_upstream_tcp_connection_for_multiple_queries() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let first = read_frame(&mut stream).await;
            let mut first_response = first.clone();
            first_response.header.qr = true;
            write_frame(&mut stream, &first_response).await;

            let second = read_frame(&mut stream).await;
            let mut second_response = second.clone();
            second_response.header.qr = true;
            write_frame(&mut stream, &second_response).await;
            assert_ne!(first.questions[0].name, second.questions[0].name);
            1
        });

        for (id, name) in [(1, "first.example."), (2, "second.example.")] {
            let response = pool
                .query(server, query(id, name), Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(response.questions[0].name.to_dotted(), name);
        }
        assert_eq!(
            upstream.await.unwrap(),
            1,
            "only one TCP connection accepted"
        );
    }

    fn answer(request: &Message, keepalive: Option<u16>) -> Message {
        let mut response = request.clone();
        response.header.qr = true;
        response.edns = keepalive.map(|timeout| crate::protocol::edns::EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: vec![EdnsOption::tcp_keepalive(timeout)],
        });
        response
    }

    async fn assert_closed_within(stream: &mut TcpStream, limit: Duration) {
        let read = tokio::time::timeout(limit, stream.read(&mut [0; 1])).await;
        assert_eq!(read.expect("the client must close").unwrap(), 0);
    }

    /// RFC 7828 §3.2.2: after a timeout of 0 the pending queries are answered
    /// on the old connection, which then closes, and new ones use another.
    #[tokio::test]
    async fn a_keepalive_timeout_of_zero_drains_the_connection() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let ask = |id, name: &'static str| {
            let pool = pool.clone();
            tokio::spawn(async move {
                pool.query(server, query(id, name), Duration::from_secs(5))
                    .await
            })
        };
        let slow = ask(1, "slow.example.");
        let (mut old, _) = tcp.accept().await.unwrap();
        let slow_request = read_frame(&mut old).await;
        let fast = ask(2, "fast.example.");
        let fast_request = read_frame(&mut old).await;
        write_frame(&mut old, &answer(&fast_request, Some(0))).await;
        fast.await.unwrap().unwrap();

        let next = ask(3, "next.example.");
        let (mut new, _) = tokio::time::timeout(Duration::from_secs(2), tcp.accept())
            .await
            .expect("a new query must use a new connection")
            .unwrap();
        let next_request = read_frame(&mut new).await;
        write_frame(&mut new, &answer(&next_request, None)).await;
        next.await.unwrap().unwrap();

        write_frame(&mut old, &answer(&slow_request, None)).await;
        slow.await.unwrap().unwrap();
        assert_closed_within(&mut old, Duration::from_secs(1)).await;
    }

    /// RFC 7828 §3.2.2: the idle connection closes before the announced
    /// timeout, but not under a query that still waits for its answer.
    #[tokio::test]
    async fn an_announced_keepalive_timeout_closes_only_an_idle_connection() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let first = read_frame(&mut stream).await;
            write_frame(&mut stream, &answer(&first, Some(5))).await;
            let second = read_frame(&mut stream).await;
            // The answer arrives in two parts, with idle checks before and between.
            let wire = answer(&second, Some(5)).encode();
            let mut frame = (wire.len() as u16).to_be_bytes().to_vec();
            frame.extend(wire);
            for part in frame.chunks(frame.len() / 2 + 1) {
                tokio::time::sleep(Duration::from_millis(1200)).await;
                stream.write_all(part).await.unwrap();
            }
            assert_closed_within(&mut stream, Duration::from_secs(5)).await;
        });
        for (id, name) in [(1, "first.example."), (2, "second.example.")] {
            pool.query(server, query(id, name), Duration::from_secs(5))
                .await
                .unwrap();
        }
        upstream.await.unwrap();
    }

    /// RFC 7766 §6.2.3: the idle time is short, but a query that waits longer
    /// than that for its answer still gets it on the same connection.
    #[tokio::test]
    async fn a_plain_connection_closes_soon_after_its_last_answer() {
        const IDLE: Duration = Duration::from_millis(200);
        const { assert!(PLAIN_TCP_IDLE_TIMEOUT.as_secs() <= 10) };
        let (tcp, server) = bind_upstream().await;
        let stream = super::super::outgoing::Sources::default()
            .tcp_stream(server)
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
        let connection = TcpConnection::start_with(stream, 8, None, IDLE);
        let (mut upstream, _) = tcp.accept().await.unwrap();
        let peer = tokio::spawn(async move {
            let request = read_frame(&mut upstream).await;
            tokio::time::sleep(IDLE * 4).await;
            write_frame(&mut upstream, &answer(&request, None)).await;
            assert_closed_within(&mut upstream, IDLE * 10).await;
        });
        let slot = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        connection
            .query(query(1, "slow.example."), deadline, false, slot)
            .await
            .unwrap();
        peer.await.unwrap();
        assert!(connection.closed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn a_query_on_a_connection_that_went_silent_is_sent_again_on_a_new_one() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stalled, _) = tcp.accept().await.unwrap();
            echo_query_frames(&mut stalled, 1).await;
            // Two queries arrive; only one is ever answered here, and late.
            let mut late = read_frame(&mut stalled).await;
            if late.questions[0].name.to_dotted() != "late.example." {
                late = read_frame(&mut stalled).await;
            } else {
                read_frame(&mut stalled).await;
            }
            let (mut replacement, _) = tcp.accept().await.unwrap();
            let lost = read_frame(&mut replacement).await;
            assert_eq!(lost.questions[0].name.to_dotted(), "lost.example.");
            write_frame(&mut replacement, &answer(&lost, None)).await;
            write_frame(&mut stalled, &answer(&late, None)).await;
            assert_closed_within(&mut stalled, Duration::from_secs(1)).await;
            replacement
        });

        let ask = |id, name| pool.query(server, query(id, name), Duration::from_secs(5));
        ask(1, "first.example.").await.unwrap();
        let started = tokio::time::Instant::now();
        let connection = pool
            .connection(server, started + STALLED_AFTER)
            .await
            .unwrap();
        let slot = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        // The query called late cannot be sent again and waits for its answer.
        let (lost, late) = tokio::join!(
            ask(2, "lost.example."),
            connection.query(
                query(3, "late.example."),
                started + Duration::from_secs(5),
                false,
                slot
            )
        );
        assert_eq!(lost.unwrap().header.id, 2);
        assert_eq!(late.unwrap().header.id, 3);
        assert!(started.elapsed() >= STALLED_AFTER);
        assert!(started.elapsed() < STALLED_AFTER * 2);
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn pipelines_queries_and_matches_out_of_order_upstream_responses() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let first = read_frame(&mut stream).await;
            let second = read_frame(&mut stream).await;
            assert_ne!(first.header.id, second.header.id);
            let mut second_response = second.clone();
            second_response.header.qr = true;
            write_frame(&mut stream, &second_response).await;
            let mut first_response = first.clone();
            first_response.header.qr = true;
            write_frame(&mut stream, &first_response).await;
            (
                first.questions[0].name.clone(),
                second.questions[0].name.clone(),
            )
        });

        let pool_a = pool.clone();
        let pool_b = pool.clone();
        let first = tokio::spawn(async move {
            pool_a
                .query(server, query(11, "one.example."), Duration::from_secs(2))
                .await
                .unwrap()
        });
        let second = tokio::spawn(async move {
            pool_b
                .query(server, query(11, "two.example."), Duration::from_secs(2))
                .await
                .unwrap()
        });
        let responses = tokio::time::timeout(Duration::from_secs(3), async {
            (first.await.unwrap(), second.await.unwrap())
        })
        .await
        .expect("both pipelined upstream queries should be answered");
        let (first_question, second_question) = upstream.await.unwrap();
        assert_eq!(responses.0.questions[0].name, first_question);
        assert_eq!(responses.1.questions[0].name, second_question);
        assert_eq!(responses.0.header.id, 11);
        assert_eq!(responses.1.header.id, 11);
        assert_ne!(responses.0.questions[0].name, responses.1.questions[0].name);
    }

    #[tokio::test]
    async fn retries_pipelined_batch_after_close_and_correlates_reordered_answers() {
        use std::collections::HashSet;

        const QUERY_COUNT: usize = 26;
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let expected_names: HashSet<String> = (0..QUERY_COUNT)
            .map(|index| format!("batch-{index}.example."))
            .collect();
        let upstream_expected_names = expected_names.clone();

        let upstream = tokio::spawn(async move {
            let (mut first_connection, _) = tcp.accept().await.unwrap();
            let mut first_batch = Vec::with_capacity(QUERY_COUNT);
            for _ in 0..QUERY_COUNT {
                first_batch.push(read_frame(&mut first_connection).await);
            }
            let first_names: HashSet<String> = first_batch
                .iter()
                .map(|message| message.questions[0].name.to_dotted())
                .collect();
            let first_ids: HashSet<u16> = first_batch
                .iter()
                .map(|message| message.header.id)
                .collect();
            assert_eq!(first_batch.len(), QUERY_COUNT);
            assert_eq!(
                first_names.len(),
                QUERY_COUNT,
                "first pipeline has unique questions"
            );
            assert_eq!(first_names, upstream_expected_names);
            assert_eq!(
                first_ids.len(),
                QUERY_COUNT,
                "upstream IDs are unique on the stream"
            );

            // No answer is returned for this batch. Closing the stream makes
            // every in-flight query depend on RFC 7766 §6.2.4 retry behavior.
            drop(first_connection);

            let (mut retry_connection, _) = tcp.accept().await.unwrap();
            let mut retry_batch = Vec::with_capacity(QUERY_COUNT);
            for _ in 0..QUERY_COUNT {
                retry_batch.push(read_frame(&mut retry_connection).await);
            }
            let retry_names: HashSet<String> = retry_batch
                .iter()
                .map(|message| message.questions[0].name.to_dotted())
                .collect();
            let retry_ids: HashSet<u16> = retry_batch
                .iter()
                .map(|message| message.header.id)
                .collect();
            assert_eq!(retry_batch.len(), QUERY_COUNT);
            assert_eq!(
                retry_names, upstream_expected_names,
                "every unanswered question is retried"
            );
            assert_eq!(
                retry_ids.len(),
                QUERY_COUNT,
                "retry IDs are unique on the stream"
            );

            // Reverse response order to prove response-ID/question correlation
            // survives retry of a fully pipelined batch.
            for mut response in retry_batch.into_iter().rev() {
                response.header.qr = true;
                write_frame(&mut retry_connection, &response).await;
            }
        });

        let tasks: Vec<_> = (0..QUERY_COUNT)
            .map(|index| {
                let pool = pool.clone();
                let expected_name = format!("batch-{index}.example.");
                let task_name = expected_name.clone();
                (
                    expected_name,
                    tokio::spawn(async move {
                        pool.query(server, query(77, &task_name), Duration::from_secs(5))
                            .await
                            .unwrap()
                    }),
                )
            })
            .collect();

        let responses = tokio::time::timeout(Duration::from_secs(8), async {
            let mut responses = Vec::with_capacity(QUERY_COUNT);
            for (expected_name, task) in tasks {
                let response = task.await.unwrap();
                assert_eq!(
                    response.questions[0].name.to_dotted(),
                    expected_name,
                    "reordered response must return to its matching caller"
                );
                responses.push(response);
            }
            responses
        })
        .await
        .expect("all pipelined queries must recover after the pooled connection closes");
        upstream.await.unwrap();

        let response_names: HashSet<String> = responses
            .iter()
            .map(|message| message.questions[0].name.to_dotted())
            .collect();
        assert_eq!(
            responses.len(),
            QUERY_COUNT,
            "each caller completes exactly once"
        );
        assert_eq!(response_names, expected_names);
        assert!(responses.iter().all(|message| message.header.id == 77));
    }

    #[tokio::test]
    async fn enforces_per_connection_in_flight_limit_and_reuses_released_capacity() {
        use std::collections::HashSet;

        const LIMIT: usize = MAX_IN_FLIGHT_PER_CONNECTION;
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let (batch_received_tx, batch_received_rx) = oneshot::channel();
        let (allow_responses_tx, allow_responses_rx) = oneshot::channel();

        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut batch = Vec::with_capacity(LIMIT);
            for _ in 0..LIMIT {
                batch.push(read_frame(&mut stream).await);
            }
            let names: HashSet<String> = batch
                .iter()
                .map(|message| message.questions[0].name.to_dotted())
                .collect();
            let ids: HashSet<u16> = batch.iter().map(|message| message.header.id).collect();
            assert_eq!(batch.len(), LIMIT);
            assert_eq!(
                names.len(),
                LIMIT,
                "the accepted pipeline has unique questions"
            );
            assert_eq!(
                ids.len(),
                LIMIT,
                "all upstream IDs are unique on the stream"
            );
            batch_received_tx.send(()).unwrap();

            // Keep every slot occupied until the caller probes the 257th query.
            allow_responses_rx.await.unwrap();
            for mut response in batch.into_iter().rev() {
                response.header.qr = true;
                write_frame(&mut stream, &response).await;
            }

            // The same connection must accept another query after one of the
            // 256 completed requests releases its per-connection capacity.
            let mut response = read_frame(&mut stream).await;
            let extra_name = response.questions[0].name.to_dotted();
            response.header.qr = true;
            write_frame(&mut stream, &response).await;
            extra_name
        });

        let tasks: Vec<_> = (0..LIMIT)
            .map(|index| {
                let pool = pool.clone();
                tokio::spawn(async move {
                    pool.query(
                        server,
                        query(88, &format!("limit-{index}.example.")),
                        Duration::from_secs(5),
                    )
                    .await
                })
            })
            .collect();

        tokio::time::timeout(Duration::from_secs(5), batch_received_rx)
            .await
            .expect("the full 256-query pipeline must reach the server")
            .unwrap();
        let overflow = pool
            .query(
                server,
                query(88, "overflow.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(
            overflow
                .to_string()
                .contains("in-flight limit (256) reached")
        );
        allow_responses_tx.send(()).unwrap();

        let responses = tokio::time::timeout(Duration::from_secs(5), async {
            let mut responses = Vec::with_capacity(LIMIT);
            for task in tasks {
                responses.push(task.await.unwrap().unwrap());
            }
            responses
        })
        .await
        .expect("all admitted queries must complete after out-of-order replies");
        let response_names: HashSet<String> = responses
            .iter()
            .map(|message| message.questions[0].name.to_dotted())
            .collect();
        let expected_names: HashSet<String> = (0..LIMIT)
            .map(|index| format!("limit-{index}.example."))
            .collect();
        assert_eq!(responses.len(), LIMIT);
        assert_eq!(response_names, expected_names);
        assert!(responses.iter().all(|message| message.header.id == 88));

        let reused = pool
            .query(
                server,
                query(89, "capacity-reused.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            reused.questions[0].name.to_dotted(),
            "capacity-reused.example."
        );
        assert_eq!(
            upstream.await.unwrap(),
            "capacity-reused.example.",
            "capacity recovery should reuse the existing TCP connection"
        );
    }

    #[tokio::test]
    #[ignore = "1024-query resource stress; run explicitly for the process-wide admission gate"]
    async fn enforces_process_wide_in_flight_limit_across_pools() {
        use std::collections::HashSet;
        use tokio::sync::{mpsc, watch};

        const POOL_COUNT: usize = 4;
        const QUERIES_PER_POOL: usize = MAX_IN_FLIGHT_PER_CONNECTION;
        const GLOBAL_LIMIT: usize = MAX_GLOBAL_UPSTREAM_IN_FLIGHT_QUERIES;
        assert_eq!(POOL_COUNT * QUERIES_PER_POOL, GLOBAL_LIMIT);
        assert_eq!(
            GLOBAL_UPSTREAM_IN_FLIGHT.available_permits(),
            GLOBAL_LIMIT,
            "run this process-wide budget test in isolation"
        );

        let mut listeners = Vec::with_capacity(POOL_COUNT);
        let mut servers = Vec::with_capacity(POOL_COUNT);
        for _ in 0..POOL_COUNT {
            let (listener, server) = bind_upstream().await;
            listeners.push(listener);
            servers.push(server);
        }
        let overflow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let overflow_server = overflow_listener.local_addr().unwrap();
        let overflow_pool = TcpUpstreamPool::new();
        let pools: Vec<_> = (0..POOL_COUNT).map(|_| TcpUpstreamPool::new()).collect();

        let (ready_tx, mut ready_rx) = mpsc::channel(POOL_COUNT);
        let (release_tx, release_rx) = watch::channel(false);
        let upstreams: Vec<_> = listeners
            .into_iter()
            .enumerate()
            .map(|(pool_index, listener)| {
                let ready_tx = ready_tx.clone();
                let mut release_rx = release_rx.clone();
                tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut requests = Vec::with_capacity(QUERIES_PER_POOL);
                    for _ in 0..QUERIES_PER_POOL {
                        requests.push(read_frame(&mut stream).await);
                    }
                    let names: HashSet<String> = requests
                        .iter()
                        .map(|message| message.questions[0].name.to_dotted())
                        .collect();
                    let ids: HashSet<u16> =
                        requests.iter().map(|message| message.header.id).collect();
                    let expected_names: HashSet<String> = (0..QUERIES_PER_POOL)
                        .map(|index| format!("global-{pool_index}-{index}.example."))
                        .collect();
                    assert_eq!(requests.len(), QUERIES_PER_POOL);
                    assert_eq!(names, expected_names);
                    assert_eq!(ids.len(), QUERIES_PER_POOL);
                    ready_tx.send(pool_index).await.unwrap();

                    while !*release_rx.borrow() {
                        release_rx.changed().await.unwrap();
                    }
                    for mut response in requests.into_iter().rev() {
                        response.header.qr = true;
                        write_frame(&mut stream, &response).await;
                    }
                })
            })
            .collect();

        let mut tasks = Vec::with_capacity(GLOBAL_LIMIT);
        for pool_index in 0..POOL_COUNT {
            for query_index in 0..QUERIES_PER_POOL {
                let pool = pools[pool_index].clone();
                let server = servers[pool_index];
                let expected_name = format!("global-{pool_index}-{query_index}.example.");
                let task_name = expected_name.clone();
                tasks.push((
                    expected_name,
                    tokio::spawn(async move {
                        pool.query(server, query(101, &task_name), Duration::from_secs(10))
                            .await
                    }),
                ));
            }
        }

        let mut ready_pools = HashSet::new();
        for _ in 0..POOL_COUNT {
            let pool_index = tokio::time::timeout(Duration::from_secs(15), ready_rx.recv())
                .await
                .expect("all per-pool batches must reach their upstream")
                .expect("upstream readiness channel must remain open");
            ready_pools.insert(pool_index);
        }
        assert_eq!(ready_pools.len(), POOL_COUNT);
        assert_eq!(GLOBAL_UPSTREAM_IN_FLIGHT.available_permits(), 0);

        let overflow = overflow_pool
            .query(
                overflow_server,
                query(102, "global-overflow.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(
            overflow
                .to_string()
                .contains("process-wide in-flight limit (1024) reached")
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), overflow_listener.accept())
                .await
                .is_err(),
            "a query rejected by the process-wide budget must not open a TCP connection"
        );

        release_tx.send(true).unwrap();
        let responses = tokio::time::timeout(Duration::from_secs(15), async {
            let mut responses = Vec::with_capacity(GLOBAL_LIMIT);
            for (expected_name, task) in tasks {
                let response = task.await.unwrap().unwrap();
                assert_eq!(
                    response.questions[0].name.to_dotted(),
                    expected_name,
                    "reordered response must return to its matching caller"
                );
                responses.push(response);
            }
            responses
        })
        .await
        .expect("all 1024 admitted queries must complete");
        assert_eq!(responses.len(), GLOBAL_LIMIT);
        assert!(responses.iter().all(|message| message.header.id == 101));
        for pool_index in 0..POOL_COUNT {
            let actual: HashSet<String> = responses
                .iter()
                .filter(|message| {
                    message.questions[0]
                        .name
                        .to_dotted()
                        .starts_with(&format!("global-{pool_index}-"))
                })
                .map(|message| message.questions[0].name.to_dotted())
                .collect();
            let expected: HashSet<String> = (0..QUERIES_PER_POOL)
                .map(|index| format!("global-{pool_index}-{index}.example."))
                .collect();
            assert_eq!(actual, expected);
        }
        for upstream in upstreams {
            upstream.await.unwrap();
        }
        assert_eq!(
            GLOBAL_UPSTREAM_IN_FLIGHT.available_permits(),
            GLOBAL_LIMIT,
            "all global budget permits must be released after responses"
        );

        let overflow_upstream = tokio::spawn(async move {
            let (mut stream, _) = overflow_listener.accept().await.unwrap();
            let mut response = read_frame(&mut stream).await;
            let name = response.questions[0].name.to_dotted();
            response.header.qr = true;
            write_frame(&mut stream, &response).await;
            name
        });
        let recovered = overflow_pool
            .query(
                overflow_server,
                query(103, "global-recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "global-recovered.example."
        );
        assert_eq!(
            overflow_upstream.await.unwrap(),
            "global-recovered.example."
        );
    }

    #[tokio::test]
    async fn query_deadline_includes_wait_for_pending_registry() {
        let (outgoing, _outgoing_rx) = mpsc::channel(1);
        let connection = TcpConnection {
            outgoing,
            pending: Arc::new(Mutex::new(HashMap::new())),
            retired_ids: Arc::new(Mutex::new(RetiredIds::new())),
            closed: Arc::new(AtomicBool::new(false)),
            partial_frame: Arc::new(AtomicBool::new(false)),
            stop: watch::channel(false).0,
            last_read: Arc::new(parking_lot::Mutex::new(tokio::time::Instant::now())),
            replace_if_silent: false,
            max_in_flight: MAX_IN_FLIGHT_PER_CONNECTION,
        };
        let pending = connection.pending.clone();
        let pending_guard = pending.lock().await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(30);
        let slot = reserve_query_slot(&GLOBAL_UPSTREAM_IN_FLIGHT).unwrap();

        let error = tokio::time::timeout(
            Duration::from_millis(500),
            connection.query(
                query(19, "registry-deadline.example."),
                deadline,
                false,
                slot,
            ),
        )
        .await
        .expect("absolute deadline must bound waiting for pending-query registration")
        .unwrap_err();

        assert!(error.to_string().contains("timed out"));
        assert!(
            pending_guard.is_empty(),
            "timed-out registration must not leak"
        );
    }

    #[tokio::test]
    async fn query_deadline_includes_wait_for_pool_registry() {
        let pool = TcpUpstreamPool::new();
        let server = SocketAddr::from(([127, 0, 0, 1], 5301));
        let registry_guard = pool.inner.connections.lock().await;

        let error = tokio::time::timeout(
            Duration::from_millis(500),
            pool.query(
                server,
                query(17, "pool-registry-deadline.example."),
                Duration::from_millis(30),
            ),
        )
        .await
        .expect("pool registry acquisition must obey the query deadline")
        .unwrap_err();

        assert!(error.to_string().contains("timed out"));
        assert!(registry_guard.is_empty());
    }

    #[tokio::test]
    async fn query_deadline_includes_wait_for_shared_connection_initialization() {
        let pool = TcpUpstreamPool::new();
        let server = SocketAddr::from(([127, 0, 0, 1], 5300));
        let entry = Arc::new(PoolEntry::new());
        pool.inner
            .connections
            .lock()
            .await
            .insert(server, entry.clone());

        let (initializing_tx, initializing_rx) = oneshot::channel();
        let initializing_entry = entry.clone();
        let initializer = tokio::spawn(async move {
            let _: Result<&Arc<TcpConnection>, anyhow::Error> = initializing_entry
                .cell
                .get_or_try_init(|| async move {
                    let _ = initializing_tx.send(());
                    std::future::pending::<anyhow::Result<Arc<TcpConnection>>>().await
                })
                .await;
        });
        initializing_rx.await.unwrap();

        let error = tokio::time::timeout(
            Duration::from_millis(500),
            pool.query(
                server,
                query(18, "shared-initialization-deadline.example."),
                Duration::from_millis(30),
            ),
        )
        .await
        .expect("shared connection initialization wait must obey the caller deadline")
        .unwrap_err();

        assert!(error.to_string().contains("timed out"));
        assert!(
            pool.inner
                .connections
                .lock()
                .await
                .get(&server)
                .is_some_and(|current| Arc::ptr_eq(current, &entry)),
            "a timed-out waiter must leave the shared initializer's pool entry intact"
        );
        initializer.abort();
        let _ = initializer.await;
    }

    #[tokio::test]
    async fn timed_out_query_is_removed_and_connection_remains_reusable() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let _timed_out = read_frame(&mut stream).await;
            let next = read_frame(&mut stream).await;
            let mut response = next.clone();
            response.header.qr = true;
            write_frame(&mut stream, &response).await;
        });

        let error = pool
            .query(
                server,
                query(20, "timeout.example."),
                Duration::from_millis(30),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));

        let response = pool
            .query(
                server,
                query(21, "recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.questions[0].name.to_dotted(), "recovered.example.");
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn late_response_after_timeout_cannot_match_reused_original_id() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let timed_out = read_frame(&mut stream).await;
            let repeated = read_frame(&mut stream).await;
            assert_eq!(timed_out.questions, repeated.questions);
            assert_ne!(
                timed_out.header.id, repeated.header.id,
                "an ID from a timed-out query must stay retired on this connection"
            );

            let mut late_response = timed_out;
            late_response.header.qr = true;
            late_response.header.rcode = crate::protocol::rcode::Rcode::NxDomain;
            write_frame(&mut stream, &late_response).await;

            let mut current_response = repeated;
            current_response.header.qr = true;
            current_response.header.rcode = crate::protocol::rcode::Rcode::NoError;
            write_frame(&mut stream, &current_response).await;
        });

        let error = pool
            .query(
                server,
                query(84, "same-query-after-timeout.example."),
                Duration::from_millis(50),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));

        let response = pool
            .query(
                server,
                query(84, "same-query-after-timeout.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.header.id, 84);
        assert_eq!(
            response.header.rcode,
            crate::protocol::rcode::Rcode::NoError
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn partial_upstream_frame_timeout_closes_stream_and_retries_sibling() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stalled, _) = tcp.accept().await.unwrap();
            let first = read_frame(&mut stalled).await;
            let second = read_frame(&mut stalled).await;
            let (timed_out, sibling) =
                if first.questions[0].name.to_dotted() == "partial-timeout.example." {
                    (first, second)
                } else {
                    (second, first)
                };

            let mut partial_response = timed_out;
            partial_response.header.qr = true;
            let partial_frame = wire_frame(&partial_response);
            stalled.write_all(&partial_frame[..4]).await.unwrap();

            let mut byte = [0];
            let closed = tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut byte))
                .await
                .expect("client must close a stream with a timed-out partial response")
                .unwrap();
            assert_eq!(
                closed, 0,
                "upstream stream must close after the partial frame"
            );

            let (mut retry, _) = tcp.accept().await.unwrap();
            let retried_sibling = read_frame(&mut retry).await;
            assert_eq!(retried_sibling.questions, sibling.questions);
            let mut sibling_response = retried_sibling.clone();
            sibling_response.header.qr = true;
            write_frame(&mut retry, &sibling_response).await;

            let followup = read_frame(&mut retry).await;
            let mut followup_response = followup.clone();
            followup_response.header.qr = true;
            write_frame(&mut retry, &followup_response).await;
        });

        let timeout_pool = pool.clone();
        let timed_out = tokio::spawn(async move {
            timeout_pool
                .query(
                    server,
                    query(82, "partial-timeout.example."),
                    Duration::from_millis(100),
                )
                .await
        });
        let sibling_pool = pool.clone();
        let sibling = tokio::spawn(async move {
            sibling_pool
                .query(
                    server,
                    query(82, "partial-sibling.example."),
                    Duration::from_secs(2),
                )
                .await
        });

        let timeout_error = timed_out.await.unwrap().unwrap_err();
        assert!(timeout_error.to_string().contains("timed out"));
        let sibling_response = tokio::time::timeout(Duration::from_secs(2), sibling)
            .await
            .expect("sibling query must retry on a fresh stream")
            .unwrap()
            .unwrap();
        assert_eq!(
            sibling_response.questions[0].name.to_dotted(),
            "partial-sibling.example."
        );
        assert_eq!(sibling_response.header.id, 82);
        let recovered = pool
            .query(
                server,
                query(83, "partial-frame-recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "partial-frame-recovered.example."
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn partial_response_timeout_at_every_frame_offset_retries_concurrent_siblings() {
        let frame_len = wire_frame(&query(83, "partial-timeout-offset.example.")).len();
        let offsets = 1..frame_len;

        for cut in offsets {
            let (tcp, server) = bind_upstream().await;
            let pool = TcpUpstreamPool::new();
            let upstream = tokio::spawn(async move {
                let (mut stalled, _) = tcp.accept().await.unwrap();
                let mut requests = Vec::with_capacity(4);
                for _ in 0..4 {
                    requests.push(read_frame(&mut stalled).await);
                }
                let timed_out = requests
                    .iter()
                    .find(|message| {
                        message.questions[0].name.to_dotted() == "partial-timeout-offset.example."
                    })
                    .expect("timed query must share the pooled connection")
                    .clone();
                let mut partial_response = timed_out;
                partial_response.header.qr = true;
                let response_frame = wire_frame(&partial_response);
                assert_eq!(response_frame.len(), frame_len);
                stalled.write_all(&response_frame[..cut]).await.unwrap();

                let mut byte = [0];
                let closed = tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut byte))
                    .await
                    .expect("a timed-out partial response must close its shared stream")
                    .unwrap();
                assert_eq!(
                    closed, 0,
                    "partial response at byte {cut} must retire the stream"
                );

                let (mut recovered, _) = tcp.accept().await.unwrap();
                echo_query_frames(&mut recovered, 3).await;
                echo_query_frames(&mut recovered, 1).await;
            });

            let mut callers = Vec::with_capacity(4);
            for index in 0..4 {
                let query_pool = pool.clone();
                callers.push(tokio::spawn(async move {
                    let name = if index == 0 {
                        "partial-timeout-offset.example.".to_string()
                    } else {
                        format!("partial-timeout-sibling-{index}.example.")
                    };
                    let timeout = if index == 0 {
                        Duration::from_millis(300)
                    } else {
                        Duration::from_secs(3)
                    };
                    (
                        name.clone(),
                        query_pool
                            .query(server, query(83 + index, &name), timeout)
                            .await,
                    )
                }));
            }

            let outcomes = tokio::time::timeout(Duration::from_secs(4), async {
                let mut outcomes = Vec::with_capacity(callers.len());
                for caller in callers {
                    outcomes.push(caller.await.unwrap());
                }
                outcomes
            })
            .await
            .expect("timed query and all concurrent siblings must finish");
            for (name, result) in outcomes {
                if name == "partial-timeout-offset.example." {
                    assert!(
                        result.unwrap_err().to_string().contains("timed out"),
                        "the query whose response stalled at byte {cut} must time out"
                    );
                } else {
                    let response = result.unwrap_or_else(|error| {
                        panic!("sibling {name} must retry after timeout at byte {cut}: {error}")
                    });
                    assert_eq!(response.questions[0].name.to_dotted(), name);
                }
            }
            let followup = pool
                .query(
                    server,
                    query(90, "partial-timeout-offset-recovered.example."),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert_eq!(
                followup.questions[0].name.to_dotted(),
                "partial-timeout-offset-recovered.example."
            );
            upstream.await.unwrap();
        }
    }

    #[tokio::test]
    async fn pooled_reader_ignores_responses_with_mismatched_question_or_header() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let request = read_frame(&mut stream).await;

            let mut wrong_question = request.clone();
            wrong_question.header.qr = true;
            wrong_question.questions[0].name = DnsName::from_str("wrong-owner.example.").unwrap();
            write_frame(&mut stream, &wrong_question).await;

            let mut wrong_qtype = request.clone();
            wrong_qtype.header.qr = true;
            wrong_qtype.questions[0].qtype = RecordType::AAAA;
            write_frame(&mut stream, &wrong_qtype).await;

            let mut wrong_qclass = request.clone();
            wrong_qclass.header.qr = true;
            wrong_qclass.questions[0].qclass = RecordClass::CH;
            write_frame(&mut stream, &wrong_qclass).await;

            let mut wrong_opcode = request.clone();
            wrong_opcode.header.qr = true;
            wrong_opcode.header.opcode = Opcode::Status;
            write_frame(&mut stream, &wrong_opcode).await;

            let mut not_a_response = request.clone();
            not_a_response.header.qr = false;
            write_frame(&mut stream, &not_a_response).await;

            let mut valid_response = request;
            valid_response.header.qr = true;
            write_frame(&mut stream, &valid_response).await;
        });

        let response = tokio::time::timeout(
            Duration::from_secs(2),
            pool.query(
                server,
                query(302, "expected-owner.example."),
                Duration::from_secs(1),
            ),
        )
        .await
        .expect("invalid responses must not consume the pending query")
        .unwrap();
        assert_eq!(response.header.id, 302);
        assert_eq!(response.questions[0].qtype, RecordType::A);
        assert_eq!(response.questions[0].qclass, RecordClass::IN);
        assert_eq!(
            response.questions[0].name.to_dotted(),
            "expected-owner.example."
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn late_response_after_timeout_does_not_break_sibling_or_pooled_connection() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let first = read_frame(&mut stream).await;
            let second = read_frame(&mut stream).await;
            let (timed_out, sibling) =
                if first.questions[0].name.to_dotted() == "late-timeout.example." {
                    (first, second)
                } else {
                    (second, first)
                };

            let mut sibling_response = sibling.clone();
            sibling_response.header.qr = true;
            write_frame(&mut stream, &sibling_response).await;

            // Let the first caller time out while its sibling has completed.
            tokio::time::sleep(Duration::from_millis(180)).await;
            let mut late_response = timed_out;
            late_response.header.qr = true;
            write_frame(&mut stream, &late_response).await;

            let third = read_frame(&mut stream).await;
            let mut third_response = third.clone();
            third_response.header.qr = true;
            write_frame(&mut stream, &third_response).await;
        });

        let timeout_pool = pool.clone();
        let timed_out = tokio::spawn(async move {
            timeout_pool
                .query(
                    server,
                    query(71, "late-timeout.example."),
                    Duration::from_millis(120),
                )
                .await
        });
        let sibling_pool = pool.clone();
        let sibling = tokio::spawn(async move {
            sibling_pool
                .query(
                    server,
                    query(71, "sibling.example."),
                    Duration::from_secs(2),
                )
                .await
        });

        let (timeout_result, sibling_response) =
            tokio::time::timeout(Duration::from_secs(3), async {
                (timed_out.await.unwrap(), sibling.await.unwrap())
            })
            .await
            .expect("both concurrent callers should finish");
        assert!(
            timeout_result
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
        assert_eq!(
            sibling_response.unwrap().questions[0].name.to_dotted(),
            "sibling.example."
        );

        let recovered = pool
            .query(
                server,
                query(72, "after-late-response.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "after-late-response.example."
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn retries_query_after_upstream_closes_the_pooled_connection() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut first, _) = tcp.accept().await.unwrap();
            let _ = read_frame(&mut first).await;
            drop(first);

            let (mut second, _) = tcp.accept().await.unwrap();
            let query = read_frame(&mut second).await;
            let mut response = query.clone();
            response.header.qr = true;
            write_frame(&mut second, &response).await;
            let query = read_frame(&mut second).await;
            let mut response = query.clone();
            response.header.qr = true;
            write_frame(&mut second, &response).await;
        });

        let response = pool
            .query(
                server,
                query(30, "disconnect.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            response.questions[0].name.to_dotted(),
            "disconnect.example."
        );

        let response = pool
            .query(
                server,
                query(31, "reconnect.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.questions[0].name.to_dotted(), "reconnect.example.");
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_upstream_dns_frame_fails_query_and_pool_recovers() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut first, _) = tcp.accept().await.unwrap();
            let _ = read_frame(&mut first).await;

            // A complete TCP frame with a DNS header claiming one question,
            // but no question bytes. This must close the pooled stream.
            first.write_u16(12).await.unwrap();
            let mut malformed = [0u8; 12];
            malformed[5] = 1; // QDCOUNT = 1
            first.write_all(&malformed).await.unwrap();
            drop(first);

            let (mut second, _) = tcp.accept().await.unwrap();
            let query = read_frame(&mut second).await;
            let mut response = query.clone();
            response.header.qr = true;
            write_frame(&mut second, &response).await;
        });

        let error = pool
            .query(
                server,
                query(40, "malformed.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("invalid DNS frame"));

        let response = pool
            .query(
                server,
                query(41, "recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.questions[0].name.to_dotted(), "recovered.example.");
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn incomplete_upstream_tcp_frame_retries_query_and_pool_recovers() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut first, _) = tcp.accept().await.unwrap();
            let _ = read_frame(&mut first).await;

            // Announce a 20-byte DNS message, send only seven bytes, then
            // close. The reader must fail the query instead of hanging.
            first.write_u16(20).await.unwrap();
            first.write_all(&[0; 7]).await.unwrap();
            drop(first);

            let (mut second, _) = tcp.accept().await.unwrap();
            let query = read_frame(&mut second).await;
            let mut response = query.clone();
            response.header.qr = true;
            write_frame(&mut second, &response).await;
            let query = read_frame(&mut second).await;
            let mut response = query.clone();
            response.header.qr = true;
            write_frame(&mut second, &response).await;
        });

        let response = pool
            .query(
                server,
                query(42, "incomplete.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            response.questions[0].name.to_dotted(),
            "incomplete.example."
        );

        let response = pool
            .query(
                server,
                query(43, "recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.questions[0].name.to_dotted(), "recovered.example.");
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_out_of_range_upstream_frame_lengths_and_recovers() {
        for invalid_length in [0, 11] {
            let (tcp, server) = bind_upstream().await;
            let pool = TcpUpstreamPool::new();
            let upstream = tokio::spawn(async move {
                let (mut first, _) = tcp.accept().await.unwrap();
                let _ = read_frame(&mut first).await;
                first.write_u16(invalid_length).await.unwrap();
                drop(first);

                let (mut second, _) = tcp.accept().await.unwrap();
                let query = read_frame(&mut second).await;
                let mut response = query.clone();
                response.header.qr = true;
                write_frame(&mut second, &response).await;
            });

            let error = pool
                .query(
                    server,
                    query(44, "invalid-length.example."),
                    Duration::from_secs(2),
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("invalid DNS frame"));

            let response = pool
                .query(
                    server,
                    query(45, "recovered.example."),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert_eq!(response.questions[0].name.to_dotted(), "recovered.example.");
            upstream.await.unwrap();
        }
    }

    #[tokio::test]
    async fn reads_the_maximum_u16_sized_dns_tcp_frame() {
        // A DNS header plus one unknown-type RR with 65,512 RDATA bytes is
        // exactly the largest message representable by the TCP length field.
        let mut wire = vec![0u8; 12];
        wire[0..2].copy_from_slice(&50u16.to_be_bytes());
        wire[2] = 0x80; // QR
        wire[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        wire.push(0); // root owner
        wire.extend_from_slice(&65000u16.to_be_bytes()); // unknown TYPE
        wire.extend_from_slice(&1u16.to_be_bytes()); // IN
        wire.extend_from_slice(&0u32.to_be_bytes()); // TTL
        wire.extend_from_slice(&65512u16.to_be_bytes()); // RDLENGTH
        wire.resize(u16::MAX as usize, 0xa5);
        assert_eq!(wire.len(), u16::MAX as usize);

        let mut frame = Vec::with_capacity(wire.len() + 2);
        frame.extend_from_slice(&u16::MAX.to_be_bytes());
        frame.extend_from_slice(&wire);
        let (mut writer, mut reader) = tokio::io::duplex(frame.len());
        let upstream = tokio::spawn(async move {
            writer.write_all(&frame).await.unwrap();
        });

        let response = read_dns_message(&mut reader).await.unwrap();
        assert_eq!(response.header.id, 50);
        assert_eq!(response.answers.len(), 1);
        assert!(matches!(
            &response.answers[0].rdata,
            crate::protocol::rdata::RData::Raw { data, .. } if data.len() == 65512
        ));
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn pooled_reader_accepts_maximum_frame_and_correlates_concurrent_sibling() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let first_query = read_frame(&mut stream).await;
            let second_query = read_frame(&mut stream).await;
            let (large_query, small_query) = if first_query.questions[0].name
                == DnsName::from_str("maximum-frame.example.").unwrap()
            {
                (first_query, second_query)
            } else {
                (second_query, first_query)
            };

            let mut large_response = large_query.clone();
            large_response.header.qr = true;
            large_response
                .answers
                .push(crate::protocol::record::ResourceRecord {
                    name: DnsName::root(),
                    rtype: RecordType::from(65000),
                    rclass: RecordClass::IN,
                    ttl: 0,
                    rdata: crate::protocol::rdata::RData::Raw {
                        type_code: 65000,
                        data: Vec::new(),
                    },
                });
            let base_len = large_response.encode().len();
            let payload_len = u16::MAX as usize - base_len;
            large_response.answers[0].rdata = crate::protocol::rdata::RData::Raw {
                type_code: 65000,
                data: vec![0xa5; payload_len],
            };
            let large_wire = large_response.encode();
            assert_eq!(large_wire.len(), u16::MAX as usize);

            let mut small_response = small_query.clone();
            small_response.header.qr = true;
            write_frame(&mut stream, &small_response).await;
            write_frame(&mut stream, &large_response).await;
        });

        let max_pool = pool.clone();
        let max_request = tokio::spawn(async move {
            max_pool
                .query(
                    server,
                    query(50, "maximum-frame.example."),
                    Duration::from_secs(2),
                )
                .await
        });
        let sibling_pool = pool.clone();
        let sibling_request = tokio::spawn(async move {
            sibling_pool
                .query(
                    server,
                    query(51, "small-sibling.example."),
                    Duration::from_secs(2),
                )
                .await
        });

        let (large, small) = tokio::time::timeout(Duration::from_secs(3), async {
            (
                max_request.await.unwrap().unwrap(),
                sibling_request.await.unwrap().unwrap(),
            )
        })
        .await
        .expect("both multiplexed callers should complete");
        assert_eq!(
            large.header.id, 50,
            "restore the large response caller's ID"
        );
        assert_eq!(
            large.questions[0].name.to_dotted(),
            "maximum-frame.example."
        );
        assert_eq!(large.answers[0].rtype, RecordType::from(65000));
        assert_eq!(large.encode().len(), u16::MAX as usize);
        assert_eq!(small.header.id, 51, "restore the sibling caller's ID");
        assert_eq!(
            small.questions[0].name.to_dotted(),
            "small-sibling.example."
        );
        assert!(small.answers.is_empty());
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn partial_length_prefix_eof_is_rejected() {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_all(&[0]).await.unwrap();
        writer.shutdown().await.unwrap();

        assert!(read_dns_message(&mut reader).await.is_err());
    }

    #[tokio::test]
    async fn rejects_eof_at_every_tcp_frame_offset() {
        let message = query(62, "every-offset.example.");
        let frame = wire_frame(&message);
        for cut in 0..frame.len() {
            let (mut writer, mut reader) = tokio::io::duplex(frame.len());
            writer.write_all(&frame[..cut]).await.unwrap();
            writer.shutdown().await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_secs(1), read_dns_message(&mut reader))
                    .await
                    .expect("truncated frame should not hang")
                    .is_err(),
                "frame truncated at byte offset {cut}/{} must fail",
                frame.len()
            );
        }
    }

    #[tokio::test]
    async fn idle_tcp_reader_closes_after_its_idle_deadline() {
        let (_writer, reader) = tokio::io::duplex(16);
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut observer = stop_tx.subscribe();
        let read_task = tokio::spawn(read_loop(
            reader,
            pending,
            stop_rx,
            stop_tx.clone(),
            Duration::from_millis(10),
            CONNECTION_IDLE_TIMEOUT,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(parking_lot::Mutex::new(tokio::time::Instant::now())),
        ));

        tokio::time::timeout(Duration::from_secs(1), observer.changed())
            .await
            .expect("idle reader should close at its deadline")
            .unwrap();
        assert!(*observer.borrow());
        read_task.await.unwrap();
    }

    #[tokio::test]
    async fn reads_tcp_frame_when_prefix_and_body_arrive_in_fragments() {
        let message = query(50, "fragmented.example.");
        let frame = wire_frame(&message);
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let upstream = tokio::spawn(async move {
            // TCP may split the length prefix and DNS payload at arbitrary
            // byte boundaries; read_exact must assemble the complete frame.
            writer.write_all(&frame[..1]).await.unwrap();
            tokio::task::yield_now().await;
            writer.write_all(&frame[1..4]).await.unwrap();
            tokio::task::yield_now().await;
            writer.write_all(&frame[4..]).await.unwrap();
        });

        let response = tokio::time::timeout(Duration::from_secs(1), read_dns_message(&mut reader))
            .await
            .expect("fragmented TCP frame should complete")
            .unwrap();
        assert_eq!(response.header.id, message.header.id);
        assert_eq!(response.questions[0].name, message.questions[0].name);
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn reads_concatenated_tcp_frames_without_losing_boundaries() {
        let first = query(51, "first.example.");
        let second = query(52, "second.example.");
        let mut bytes = wire_frame(&first);
        bytes.extend_from_slice(&wire_frame(&second));
        let (mut writer, mut reader) = tokio::io::duplex(bytes.len());
        writer.write_all(&bytes).await.unwrap();

        let first_read = read_dns_message(&mut reader).await.unwrap();
        let second_read = read_dns_message(&mut reader).await.unwrap();
        assert_eq!(first_read.header.id, first.header.id);
        assert_eq!(first_read.questions[0].name, first.questions[0].name);
        assert_eq!(second_read.header.id, second.header.id);
        assert_eq!(second_read.questions[0].name, second.questions[0].name);
    }

    #[tokio::test]
    async fn upstream_reset_retries_all_in_flight_queries_and_pool_recovers() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut first, _) = tcp.accept().await.unwrap();
            let first_query = read_frame(&mut first).await;
            let second_query = read_frame(&mut first).await;
            assert_ne!(first_query.header.id, second_query.header.id);
            assert_ne!(
                first_query.questions[0].name,
                second_query.questions[0].name
            );
            drop(first);

            let (mut second, _) = tcp.accept().await.unwrap();
            for _ in 0..2 {
                let query = read_frame(&mut second).await;
                let mut response = query.clone();
                response.header.qr = true;
                write_frame(&mut second, &response).await;
            }
            let query = read_frame(&mut second).await;
            let mut response = query.clone();
            response.header.qr = true;
            write_frame(&mut second, &response).await;
        });

        let first_pool = pool.clone();
        let second_pool = pool.clone();
        let first = tokio::spawn(async move {
            first_pool
                .query(
                    server,
                    query(46, "one-in-flight.example."),
                    Duration::from_secs(2),
                )
                .await
        });
        let second = tokio::spawn(async move {
            second_pool
                .query(
                    server,
                    query(46, "two-in-flight.example."),
                    Duration::from_secs(2),
                )
                .await
        });

        let (first_response, second_response) =
            tokio::time::timeout(Duration::from_secs(3), async {
                (
                    first.await.unwrap().unwrap(),
                    second.await.unwrap().unwrap(),
                )
            })
            .await
            .expect("both in-flight requests must be retried after shared-stream reset");
        assert_eq!(
            first_response.questions[0].name.to_dotted(),
            "one-in-flight.example."
        );
        assert_eq!(
            second_response.questions[0].name.to_dotted(),
            "two-in-flight.example."
        );

        let response = pool
            .query(
                server,
                query(47, "recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.questions[0].name.to_dotted(), "recovered.example.");
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn consecutive_shared_stream_resets_retry_concurrent_batch_and_recover() {
        use std::collections::HashSet;

        const QUERY_COUNT: usize = 4;
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let expected_names: HashSet<String> = (0..QUERY_COUNT)
            .map(|index| format!("consecutive-reset-{index}.example."))
            .collect();
        let upstream_expected_names = expected_names.clone();
        let upstream = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), tcp.accept())
                    .await
                    .expect("each reset generation must reconnect")
                    .unwrap();
                let mut requests = Vec::with_capacity(QUERY_COUNT);
                for _ in 0..QUERY_COUNT {
                    requests.push(
                        tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream))
                            .await
                            .expect("all concurrent queries must be sent in each generation"),
                    );
                }
                let names: HashSet<String> = requests
                    .iter()
                    .map(|message| message.questions[0].name.to_dotted())
                    .collect();
                let ids: HashSet<u16> = requests.iter().map(|message| message.header.id).collect();
                assert_eq!(names, upstream_expected_names);
                assert_eq!(ids.len(), QUERY_COUNT, "in-flight IDs must be unique");

                // Simulate two independent consecutive upstream faults before
                // returning any answer, like two ordered proxy fault cells.
                socket2::SockRef::from(&stream)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(stream);
            }

            let (mut recovered_stream, _) =
                tokio::time::timeout(Duration::from_secs(2), tcp.accept())
                    .await
                    .expect("the bounded retry budget must permit a third connection")
                    .unwrap();
            let mut requests = Vec::with_capacity(QUERY_COUNT);
            for _ in 0..QUERY_COUNT {
                requests.push(
                    tokio::time::timeout(Duration::from_secs(2), read_frame(&mut recovered_stream))
                        .await
                        .expect("all unanswered queries must reach the recovered stream"),
                );
            }
            let names: HashSet<String> = requests
                .iter()
                .map(|message| message.questions[0].name.to_dotted())
                .collect();
            let ids: HashSet<u16> = requests.iter().map(|message| message.header.id).collect();
            assert_eq!(names, upstream_expected_names);
            assert_eq!(ids.len(), QUERY_COUNT, "retries need unique in-flight IDs");
            for mut response in requests.into_iter().rev() {
                response.header.qr = true;
                write_frame(&mut recovered_stream, &response).await;
            }

            let mut follow_up = read_frame(&mut recovered_stream).await;
            assert_eq!(
                follow_up.questions[0].name.to_dotted(),
                "consecutive-reset-recovered.example."
            );
            follow_up.header.qr = true;
            write_frame(&mut recovered_stream, &follow_up).await;
        });

        let callers: Vec<_> = (0..QUERY_COUNT)
            .map(|index| {
                let query_pool = pool.clone();
                tokio::spawn(async move {
                    let name = format!("consecutive-reset-{index}.example.");
                    query_pool
                        .query(server, query(46, &name), Duration::from_secs(5))
                        .await
                })
            })
            .collect();
        let mut actual_names = HashSet::new();
        for caller in callers {
            let response = tokio::time::timeout(Duration::from_secs(7), caller)
                .await
                .expect("concurrent caller must finish within the query deadline")
                .unwrap()
                .expect("two consecutive upstream resets are retried within budget");
            actual_names.insert(response.questions[0].name.to_dotted());
            assert_eq!(response.header.id, 46, "restore the caller's original ID");
        }
        assert_eq!(actual_names, expected_names);

        let recovered = pool
            .query(
                server,
                query(47, "consecutive-reset-recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .expect("the pool remains reusable after the recovered batch");
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "consecutive-reset-recovered.example."
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn upstream_connection_close_retries_unanswered_query_once() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut first, _) = tcp.accept().await.unwrap();
            let original = read_frame(&mut first).await;
            drop(first);

            let (mut retry_stream, _) = tcp.accept().await.unwrap();
            let retried = read_frame(&mut retry_stream).await;
            assert_eq!(retried.questions, original.questions);
            assert_eq!(retried.header.id, original.header.id);
            let mut response = retried;
            response.header.qr = true;
            write_frame(&mut retry_stream, &response).await;
        });

        let response = pool
            .query(
                server,
                query(46, "retry-after-close.example."),
                Duration::from_secs(2),
            )
            .await
            .expect("unanswered query should be retried after TCP close");
        assert_eq!(response.header.id, 46, "restore the caller's DNS ID");
        assert_eq!(
            response.questions[0].name.to_dotted(),
            "retry-after-close.example."
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn repeated_upstream_closes_are_bounded_to_two_retries() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let _ = read_frame(&mut stream).await;
                drop(stream);
            }
        });

        let error = pool
            .query(
                server,
                query(47, "bounded-retry.example."),
                Duration::from_secs(2),
            )
            .await
            .expect_err("three consecutive peer closes must terminate");
        assert!(error.to_string().contains("connection closed"));
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_reset_at_every_response_offset_only_fails_pending_queries_and_recovers() {
        let frame_len = wire_frame(&query(63, "offset-0.example.")).len();
        for cut in 0..frame_len {
            let (tcp, server) = bind_upstream().await;
            let pool = TcpUpstreamPool::new();
            let (completed_tx, mut completed_rx) = mpsc::unbounded_channel();
            let upstream = tokio::spawn(async move {
                let (mut first, _) = tcp.accept().await.unwrap();
                let mut queries = Vec::new();
                for _ in 0..4 {
                    queries.push(read_frame(&mut first).await);
                }
                let ids = queries
                    .iter()
                    .map(|message| message.header.id)
                    .collect::<std::collections::HashSet<_>>();
                assert_eq!(ids.len(), queries.len(), "connection IDs must be unique");

                let mut delivered = queries.remove(0);
                delivered.header.qr = true;
                write_frame(&mut first, &delivered).await;
                assert_eq!(
                    completed_rx.recv().await.as_deref(),
                    Some(delivered.questions[0].name.to_dotted().as_str()),
                    "the complete response must be consumed before injecting the reset"
                );

                let mut interrupted = queries.remove(0);
                interrupted.header.qr = true;
                let partial = wire_frame(&interrupted);
                assert_eq!(partial.len(), frame_len);
                first.write_all(&partial[..cut]).await.unwrap();
                socket2::SockRef::from(&first)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(first); // linger=0 injects a TCP RST instead of FIN

                let (mut recovered, _) = tcp.accept().await.unwrap();
                echo_query_frames(&mut recovered, 3).await;
                echo_query_frames(&mut recovered, 1).await;
            });

            let mut callers = Vec::new();
            for index in 0..4 {
                let query_pool = pool.clone();
                let completed = completed_tx.clone();
                callers.push(tokio::spawn(async move {
                    let name = format!("offset-{index}.example.");
                    let result = query_pool
                        .query(server, query(63, &name), Duration::from_secs(2))
                        .await;
                    if result.is_ok() {
                        let _ = completed.send(name);
                    }
                    result
                }));
            }

            let outcomes = tokio::time::timeout(Duration::from_secs(3), async {
                let mut results = Vec::with_capacity(callers.len());
                for caller in callers {
                    results.push(caller.await.unwrap());
                }
                results
            })
            .await
            .expect("all callers should be released after the reset");
            assert!(
                outcomes.iter().all(Result::is_ok),
                "all unanswered queries must be retried at offset {cut}"
            );

            let recovered = pool
                .query(
                    server,
                    query(64, "reset-offset-recovered.example."),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert_eq!(
                recovered.questions[0].name.to_dotted(),
                "reset-offset-recovered.example."
            );
            upstream.await.unwrap();
        }
    }

    #[tokio::test]
    async fn tcp_eof_and_reset_response_matrix_preserves_completed_siblings() {
        let frame_len = wire_frame(&query(63, "matrix-0.example.")).len();
        for inject_reset in [false, true] {
            for delivered_count in 0..4 {
                for cut in 0..frame_len {
                    let (tcp, server) = bind_upstream().await;
                    let pool = TcpUpstreamPool::new();
                    let (completed_tx, mut completed_rx) = mpsc::unbounded_channel();
                    let upstream = tokio::spawn(async move {
                        let (mut first, _) = tcp.accept().await.unwrap();
                        let mut queries = Vec::new();
                        for _ in 0..4 {
                            queries.push(read_frame(&mut first).await);
                        }
                        let ids = queries
                            .iter()
                            .map(|message| message.header.id)
                            .collect::<std::collections::HashSet<_>>();
                        assert_eq!(ids.len(), queries.len(), "connection IDs must be unique");

                        for (query_index, query) in queries.iter().take(delivered_count).enumerate()
                        {
                            let mut response = query.clone();
                            response.header.qr = true;
                            write_frame(&mut first, &response).await;
                            assert_eq!(
                                completed_rx.recv().await,
                                Some(query_index),
                                "completed sibling response must be observed before the fault"
                            );
                        }

                        let mut interrupted = queries[delivered_count].clone();
                        interrupted.header.qr = true;
                        let partial = wire_frame(&interrupted);
                        assert_eq!(partial.len(), frame_len);
                        first.write_all(&partial[..cut]).await.unwrap();
                        if inject_reset {
                            socket2::SockRef::from(&first)
                                .set_linger(Some(Duration::ZERO))
                                .unwrap();
                        }
                        drop(first); // EOF or RST in a response frame.

                        let (mut recovered, _) = tcp.accept().await.unwrap();
                        echo_query_frames(&mut recovered, 4 - delivered_count).await;
                        echo_query_frames(&mut recovered, 1).await;
                    });

                    let mut callers = Vec::new();
                    for index in 0..4 {
                        let query_pool = pool.clone();
                        let completed = completed_tx.clone();
                        callers.push(tokio::spawn(async move {
                            let result = query_pool
                                .query(
                                    server,
                                    query(63 + index as u16, &format!("matrix-{index}.example.")),
                                    Duration::from_secs(2),
                                )
                                .await;
                            if result.is_ok() {
                                let _ = completed.send(index);
                            }
                            (index, result)
                        }));
                    }

                    let outcomes = tokio::time::timeout(Duration::from_secs(3), async {
                        let mut results = Vec::with_capacity(callers.len());
                        for caller in callers {
                            results.push(caller.await.unwrap());
                        }
                        results
                    })
                    .await
                    .expect("all callers must finish after response EOF/RST");
                    for (index, result) in &outcomes {
                        assert!(
                            result.is_ok(),
                            "sibling {index} must complete after retry for {:?} at offset {cut}",
                            if inject_reset { "RST" } else { "EOF" }
                        );
                    }

                    let recovered = pool
                        .query(
                            server,
                            query(70, "matrix-recovered.example."),
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap();
                    assert_eq!(
                        recovered.questions[0].name.to_dotted(),
                        "matrix-recovered.example."
                    );
                    upstream.await.unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn tcp_eof_and_reset_large_response_frames_preserve_completed_siblings() {
        fn large_query(id: u16) -> Message {
            let mut message = query(id, "placeholder.example.");
            message.questions = (0..1050)
                .map(|index| Question {
                    name: DnsName::from_str(&format!("q{index:054}.")).unwrap(),
                    qtype: RecordType::A,
                    qclass: RecordClass::IN,
                })
                .collect();
            let wire = message.encode();
            assert!(wire.len() > 64_000 && wire.len() < u16::MAX as usize);
            message
        }

        let frame_len = wire_frame(&large_query(63)).len();
        assert!(frame_len > 64_000);
        let offsets = [0, 1, 2, 3, 12, 64, frame_len / 2, frame_len - 1];
        for inject_reset in [false, true] {
            for cut in offsets {
                let (tcp, server) = bind_upstream().await;
                let pool = TcpUpstreamPool::new();
                let (completed_tx, mut completed_rx) = mpsc::unbounded_channel();
                let upstream = tokio::spawn(async move {
                    let (mut first, _) = tcp.accept().await.unwrap();
                    let mut queries = Vec::new();
                    for _ in 0..4 {
                        queries.push(read_frame(&mut first).await);
                    }
                    let ids = queries
                        .iter()
                        .map(|message| message.header.id)
                        .collect::<std::collections::HashSet<_>>();
                    assert_eq!(ids.len(), queries.len(), "connection IDs must be unique");

                    let mut delivered = queries[0].clone();
                    delivered.header.qr = true;
                    write_frame(&mut first, &delivered).await;
                    assert_eq!(completed_rx.recv().await, Some(0));

                    let mut interrupted = queries[1].clone();
                    interrupted.header.qr = true;
                    let partial = wire_frame(&interrupted);
                    assert_eq!(partial.len(), frame_len);
                    first.write_all(&partial[..cut]).await.unwrap();
                    if inject_reset {
                        socket2::SockRef::from(&first)
                            .set_linger(Some(Duration::ZERO))
                            .unwrap();
                    }
                    drop(first);

                    let (mut recovered, _) = tcp.accept().await.unwrap();
                    echo_query_frames(&mut recovered, 3).await;
                    echo_query_frames(&mut recovered, 1).await;
                });

                let mut callers = Vec::new();
                for index in 0..4 {
                    let query_pool = pool.clone();
                    let completed = completed_tx.clone();
                    callers.push(tokio::spawn(async move {
                        let result = query_pool
                            .query(
                                server,
                                large_query(63 + index as u16),
                                Duration::from_secs(4),
                            )
                            .await;
                        if result.is_ok() {
                            let _ = completed.send(index);
                        }
                        (index, result)
                    }));
                }
                let outcomes = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut results = Vec::with_capacity(callers.len());
                    for caller in callers {
                        results.push(caller.await.unwrap());
                    }
                    results
                })
                .await
                .expect("large-frame callers must finish after EOF/RST");
                for (index, result) in &outcomes {
                    assert!(
                        result.is_ok(),
                        "large-frame sibling {index} must complete after retry at offset {cut}, reset={inject_reset}"
                    );
                }

                let recovered = pool
                    .query(
                        server,
                        query(70, "large-response-recovered.example."),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    recovered.questions[0].name.to_dotted(),
                    "large-response-recovered.example."
                );
                upstream.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn tcp_eof_and_reset_at_every_response_offset_fail_pending_queries_and_recovers() {
        let frame_len = wire_frame(&query(63, "eof-offset-0.example.")).len();
        for inject_reset in [false, true] {
            for cut in 0..frame_len {
                let (tcp, server) = bind_upstream().await;
                let pool = TcpUpstreamPool::new();
                let (completed_tx, mut completed_rx) = mpsc::unbounded_channel();
                let upstream = tokio::spawn(async move {
                    let (mut first, _) = tcp.accept().await.unwrap();
                    let mut queries = Vec::new();
                    for _ in 0..4 {
                        queries.push(read_frame(&mut first).await);
                    }
                    let ids = queries
                        .iter()
                        .map(|message| message.header.id)
                        .collect::<std::collections::HashSet<_>>();
                    assert_eq!(ids.len(), queries.len(), "connection IDs must be unique");

                    let mut delivered = queries.remove(0);
                    delivered.header.qr = true;
                    write_frame(&mut first, &delivered).await;
                    assert_eq!(
                        completed_rx.recv().await.as_deref(),
                        Some(delivered.questions[0].name.to_dotted().as_str()),
                        "the complete response must be consumed before injecting EOF"
                    );

                    let mut interrupted = queries.remove(0);
                    interrupted.header.qr = true;
                    let partial = wire_frame(&interrupted);
                    assert_eq!(partial.len(), frame_len);
                    first.write_all(&partial[..cut]).await.unwrap();
                    if inject_reset {
                        socket2::SockRef::from(&first)
                            .set_linger(Some(Duration::ZERO))
                            .unwrap();
                    }
                    drop(first); // Inject EOF or RST after the partial response frame.

                    let (mut recovered, _) = tcp.accept().await.unwrap();
                    echo_query_frames(&mut recovered, 3).await;
                    echo_query_frames(&mut recovered, 1).await;
                });

                let mut callers = Vec::new();
                for index in 0..4 {
                    let query_pool = pool.clone();
                    let completed = completed_tx.clone();
                    callers.push(tokio::spawn(async move {
                        let name = format!("eof-offset-{index}.example.");
                        let result = query_pool
                            .query(server, query(63, &name), Duration::from_secs(2))
                            .await;
                        if result.is_ok() {
                            let _ = completed.send(name);
                        }
                        result
                    }));
                }

                let outcomes = tokio::time::timeout(Duration::from_secs(3), async {
                    let mut results = Vec::with_capacity(callers.len());
                    for caller in callers {
                        results.push(caller.await.unwrap());
                    }
                    results
                })
                .await
                .expect("all callers should be released after EOF");
                assert!(
                    outcomes.iter().all(Result::is_ok),
                    "unanswered queries must retry after {} at response offset {cut}",
                    if inject_reset { "RST" } else { "EOF" }
                );

                let recovered = pool
                    .query(
                        server,
                        query(64, "eof-offset-recovered.example."),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    recovered.questions[0].name.to_dotted(),
                    "eof-offset-recovered.example."
                );
                upstream.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn upstream_reset_during_large_concurrent_query_writes_fails_pending_and_recovers() {
        fn large_query(id: u16) -> Message {
            let mut message = query(id, "placeholder.example.");
            message.questions = (0..1050)
                .map(|index| Question {
                    name: DnsName::from_str(&format!("q{index:054}.")).unwrap(),
                    qtype: RecordType::A,
                    qclass: RecordClass::IN,
                })
                .collect();
            let wire = message.encode();
            assert!(wire.len() > 64_000 && wire.len() < u16::MAX as usize);
            message
        }

        let frame_len = wire_frame(&large_query(77)).len();
        let offsets = [0, 1, 2, 3, 12, 64, frame_len / 2, frame_len - 1];
        for cut in offsets {
            let (tcp, server) = bind_upstream().await;
            let pool = TcpUpstreamPool::new();
            let upstream = tokio::spawn(async move {
                let (mut first, _) = tcp.accept().await.unwrap();
                if cut > 0 {
                    let mut partial = vec![0; cut];
                    first.read_exact(&mut partial).await.unwrap();
                }
                socket2::SockRef::from(&first)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(first); // Discard the incomplete request frame with a RST.

                let (mut recovered, _) = tcp.accept().await.unwrap();
                echo_query_frames(&mut recovered, 8).await;
                echo_query_frames(&mut recovered, 1).await;
            });

            let mut callers = Vec::new();
            for _ in 0..8 {
                let query_pool = pool.clone();
                callers.push(tokio::spawn(async move {
                    query_pool
                        .query(server, large_query(77), Duration::from_secs(4))
                        .await
                }));
            }
            let outcomes = tokio::time::timeout(Duration::from_secs(5), async {
                let mut results = Vec::with_capacity(callers.len());
                for caller in callers {
                    results.push(caller.await.unwrap());
                }
                results
            })
            .await
            .expect("all pipelined callers must be released after request-write reset");
            assert!(
                outcomes.iter().all(Result::is_ok),
                "all unanswered writes must retry after reset at request offset {cut}: {:?}",
                outcomes
                    .iter()
                    .map(|result| result.as_ref().err().map(ToString::to_string))
                    .collect::<Vec<_>>()
            );

            let recovered = pool
                .query(
                    server,
                    query(78, "write-reset-recovered.example."),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert_eq!(
                recovered.questions[0].name.to_dotted(),
                "write-reset-recovered.example."
            );
            upstream.await.unwrap();
        }
    }

    #[tokio::test]
    async fn tcp_eof_and_reset_at_every_request_frame_offset_fails_concurrent_queries_and_recovers()
    {
        let frame_len = wire_frame(&query(63, "request-offset.example.")).len();
        for inject_reset in [false, true] {
            for cut in 0..=frame_len {
                let (tcp, server) = bind_upstream().await;
                let pool = TcpUpstreamPool::new();
                let (reset_tx, reset_rx) = oneshot::channel();
                let upstream = tokio::spawn(async move {
                    let (mut first, _) = tcp.accept().await.unwrap();
                    let warmup = read_frame(&mut first).await;
                    let mut warmup_response = warmup.clone();
                    warmup_response.header.qr = true;
                    write_frame(&mut first, &warmup_response).await;
                    reset_rx.await.unwrap();
                    if cut > 0 {
                        let mut partial = vec![0; cut];
                        first.read_exact(&mut partial).await.unwrap();
                    }
                    if inject_reset {
                        socket2::SockRef::from(&first)
                            .set_linger(Some(Duration::ZERO))
                            .unwrap();
                    }
                    drop(first); // EOF or RST at the request-frame offset, no reply.

                    let (mut recovered, _) = tcp.accept().await.unwrap();
                    echo_query_frames(&mut recovered, 4).await;
                    echo_query_frames(&mut recovered, 1).await;
                });

                let warmup = pool
                    .query(
                        server,
                        query(62, "request-reset-warmup.example."),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    warmup.questions[0].name.to_dotted(),
                    "request-reset-warmup.example."
                );

                let (ready_tx, mut ready_rx) = mpsc::unbounded_channel();
                let mut callers = Vec::new();
                for index in 0..4 {
                    let query_pool = pool.clone();
                    let ready = ready_tx.clone();
                    callers.push(tokio::spawn(async move {
                        let _ = ready.send(());
                        query_pool
                            .query(
                                server,
                                query(63, &format!("request-{index}.example.")),
                                Duration::from_secs(2),
                            )
                            .await
                    }));
                }
                drop(ready_tx);
                for _ in 0..4 {
                    ready_rx.recv().await.unwrap();
                }
                reset_tx.send(()).unwrap();
                let outcomes = tokio::time::timeout(Duration::from_secs(3), async {
                    let mut results = Vec::with_capacity(callers.len());
                    for caller in callers {
                        results.push(caller.await.unwrap());
                    }
                    results
                })
                .await
                .expect("all concurrent callers must finish after request-frame reset");
                assert!(
                    outcomes.iter().all(Result::is_ok),
                    "unanswered requests must retry after {fault} at offset {cut}",
                    fault = if inject_reset { "reset" } else { "EOF" }
                );

                let recovered = pool
                    .query(
                        server,
                        query(64, "request-reset-recovered.example."),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    recovered.questions[0].name.to_dotted(),
                    "request-reset-recovered.example."
                );
                upstream.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn repeated_response_faults_across_three_generations_do_not_leak_or_cross_complete_queries()
     {
        let frame_len = wire_frame(&query(63, "fault-g0-q0.example.")).len();
        let critical_cuts = [0, 1, 2, 3, frame_len / 2, frame_len - 2, frame_len - 1];
        let mut schedules =
            Vec::with_capacity(critical_cuts.len().pow(3) + frame_len.pow(2) + 7 * 6usize.pow(3));
        for &first_cut in &critical_cuts {
            for &second_cut in &critical_cuts {
                for &third_cut in &critical_cuts {
                    schedules.push(([first_cut, second_cut, third_cut], [true; 3]));
                }
            }
        }
        // Add every EOF/RST action pattern over critical response-frame cuts;
        // the all-RST pattern is already included above.
        let action_cuts = [0, 1, 2, frame_len / 2, frame_len - 2, frame_len - 1];
        for first_cut in action_cuts {
            for second_cut in action_cuts {
                for third_cut in action_cuts {
                    for action_bits in 0..8 {
                        if action_bits == 0b111 {
                            continue;
                        }
                        schedules.push((
                            [first_cut, second_cut, third_cut],
                            [
                                action_bits & 0b001 != 0,
                                action_bits & 0b010 != 0,
                                action_bits & 0b100 != 0,
                            ],
                        ));
                    }
                }
            }
        }
        // Cover every ordered pair of byte offsets across successive resets.
        // The final generation varies deterministically with both offsets.
        for first_cut in 0..frame_len {
            for second_cut in 0..frame_len {
                let third_cut = first_cut.wrapping_add(second_cut) % frame_len;
                schedules.push(([first_cut, second_cut, third_cut], [true; 3]));
            }
        }
        assert_eq!(
            schedules.len(),
            343 + frame_len * frame_len + 7 * 6usize.pow(3)
        );

        for ([first_cut, second_cut, third_cut], reset_actions) in schedules {
            let (tcp, server) = bind_upstream().await;
            let pool = TcpUpstreamPool::new();
            let (completed_tx, mut completed_rx) = mpsc::unbounded_channel::<(usize, String)>();
            let cuts = [first_cut, second_cut, third_cut];
            let upstream = tokio::spawn(async move {
                for (generation, (cut, inject_reset)) in
                    cuts.into_iter().zip(reset_actions).enumerate()
                {
                    let (mut stream, _) = tcp.accept().await.unwrap();
                    let mut queries = Vec::new();
                    for _ in 0..4 {
                        queries.push(read_frame(&mut stream).await);
                    }

                    let mut delivered = queries.remove(0);
                    delivered.header.qr = true;
                    write_frame(&mut stream, &delivered).await;
                    let completed = completed_rx
                        .recv()
                        .await
                        .expect("successful caller confirms full response consumption");
                    assert_eq!(completed.0, generation);
                    assert_eq!(
                        completed.1,
                        delivered.questions[0].name.to_dotted(),
                        "the successful caller must match this connection generation"
                    );

                    let mut interrupted = queries.remove(0);
                    interrupted.header.qr = true;
                    let partial = wire_frame(&interrupted);
                    assert_eq!(partial.len(), frame_len);
                    stream.write_all(&partial[..cut]).await.unwrap();
                    if inject_reset {
                        socket2::SockRef::from(&stream)
                            .set_linger(Some(Duration::ZERO))
                            .unwrap();
                    }
                    drop(stream); // orderly EOF or linger=0 reset for this generation

                    let (mut retried, _) = tcp.accept().await.unwrap();
                    let mut retry_names = std::collections::HashSet::new();
                    for _ in 0..3 {
                        let mut request = read_frame(&mut retried).await;
                        let name = request.questions[0].name.to_dotted();
                        request.header.qr = true;
                        write_frame(&mut retried, &request).await;
                        let completed = completed_rx
                            .recv()
                            .await
                            .expect("retried sibling must complete after reset");
                        assert_eq!(completed.0, generation);
                        assert_eq!(completed.1, name);
                        assert!(
                            retry_names.insert(name),
                            "retry must not duplicate a sibling"
                        );
                    }
                    assert_eq!(retry_names.len(), 3);
                    drop(retried); // Force the following generation onto a new stream.
                }

                let (mut recovered, _) = tcp.accept().await.unwrap();
                let request = read_frame(&mut recovered).await;
                let mut response = request.clone();
                response.header.qr = true;
                write_frame(&mut recovered, &response).await;
            });

            for generation in 0..3 {
                let mut callers = Vec::new();
                for index in 0..4 {
                    let query_pool = pool.clone();
                    let completed = completed_tx.clone();
                    callers.push(tokio::spawn(async move {
                        let name = format!("fault-g{generation}-q{index}.example.");
                        let result = query_pool
                            .query(server, query(63, &name), Duration::from_secs(2))
                            .await;
                        if result.is_ok() {
                            let _ = completed.send((generation, name));
                        }
                        result
                    }));
                }

                let outcomes = tokio::time::timeout(Duration::from_secs(3), async {
                    let mut results = Vec::with_capacity(callers.len());
                    for caller in callers {
                        results.push(caller.await.unwrap());
                    }
                    results
                })
                .await
                .expect("reset must release every caller in the current generation");
                assert!(
                    outcomes.iter().all(Result::is_ok),
                    "all unanswered requests must complete after one retry in generation {generation} with cuts {first_cut}/{second_cut}/{third_cut} and RST/EOF actions {reset_actions:?}"
                );
            }

            let recovered = pool
                .query(
                    server,
                    query(64, "after-repeated-resets.example."),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert_eq!(
                recovered.questions[0].name.to_dotted(),
                "after-repeated-resets.example."
            );
            upstream.await.unwrap();
        }
    }

    #[tokio::test]
    async fn consecutive_resets_exhaust_retry_budget_and_pool_recovers_on_next_query() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            for attempt in 0..3 {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let request = read_frame(&mut stream).await;
                assert_eq!(
                    request.questions[0].name.to_dotted(),
                    "retry-budget.example."
                );

                let mut response = request;
                response.header.qr = true;
                let frame = wire_frame(&response);
                let cut = [0, 1, frame.len() / 2][attempt];
                stream.write_all(&frame[..cut]).await.unwrap();
                socket2::SockRef::from(&stream)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(stream);
            }

            // The failed query must stop after its third connection attempt.
            // This fourth accept is reserved for a distinct recovery query.
            let (mut stream, _) = tcp.accept().await.unwrap();
            let recovery = read_frame(&mut stream).await;
            assert_eq!(
                recovery.questions[0].name.to_dotted(),
                "retry-budget-recovery.example.",
                "a failed query must not exceed its bounded retry budget"
            );
            let mut response = recovery;
            response.header.qr = true;
            write_frame(&mut stream, &response).await;
        });

        let failed = pool
            .query(
                server,
                query(75, "retry-budget.example."),
                Duration::from_secs(2),
            )
            .await;
        assert!(
            failed.is_err(),
            "three consecutive upstream resets must exhaust the two-reconnect budget"
        );

        let recovered = pool
            .query(
                server,
                query(76, "retry-budget-recovery.example."),
                Duration::from_secs(2),
            )
            .await
            .expect("a new query must reconnect after the prior query exhausts retries");
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "retry-budget-recovery.example."
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn upstream_half_close_completes_response_then_pool_reconnects() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut first, _) = tcp.accept().await.unwrap();
            let first_query = read_frame(&mut first).await;
            let mut first_response = first_query.clone();
            first_response.header.qr = true;
            write_frame(&mut first, &first_response).await;
            first.shutdown().await.unwrap(); // upstream half-closes its write side

            let (mut second, _) = tcp.accept().await.unwrap();
            let second_query = read_frame(&mut second).await;
            let mut second_response = second_query.clone();
            second_response.header.qr = true;
            write_frame(&mut second, &second_response).await;
            (first, second)
        });

        let response = pool
            .query(
                server,
                query(60, "half-close-first.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            response.questions[0].name.to_dotted(),
            "half-close-first.example."
        );

        // Wait for EOF on the pooled reader before issuing the next query so
        // this verifies the post-half-close reconnect path without a race.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let is_closed = pool
                    .inner
                    .connections
                    .lock()
                    .await
                    .get(&server)
                    .and_then(|entry| entry.get())
                    .is_some_and(|connection| connection.closed.load(Ordering::Acquire));
                if is_closed {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("pool should observe the upstream half-close");

        let recovered = pool
            .query(
                server,
                query(61, "half-close-recovered.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "half-close-recovered.example."
        );
        let (_first, _second) = upstream.await.unwrap();
    }

    #[test]
    fn pool_rejects_a_new_peer_when_the_connection_cap_is_reached() {
        let mut connections = HashMap::new();
        for port in 0..MAX_UPSTREAM_CONNECTIONS {
            connections.insert(
                SocketAddr::from(([127, 0, 0, 1], port as u16 + 1)),
                Arc::new(PoolEntry::new()),
            );
        }
        let error = insert_entry(
            &mut connections,
            SocketAddr::from(([127, 0, 0, 1], u16::MAX)),
        )
        .err()
        .expect("a full connection pool must reject another peer");
        assert!(error.to_string().contains("connection limit"));
    }

    #[tokio::test]
    async fn pool_reclaims_a_closed_peer_slot_at_the_connection_cap() {
        let pool = TcpUpstreamPool::new();
        let mut peers = Vec::with_capacity(MAX_UPSTREAM_CONNECTIONS + 1);
        let mut close_peers = Vec::with_capacity(MAX_UPSTREAM_CONNECTIONS + 1);
        let mut upstreams = Vec::with_capacity(MAX_UPSTREAM_CONNECTIONS + 1);

        for index in 0..=MAX_UPSTREAM_CONNECTIONS {
            let (listener, server) = bind_upstream().await;
            let (close_tx, close_rx) = oneshot::channel();
            let upstream = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_frame(&mut stream).await;
                let mut response = request.clone();
                response.header.qr = true;
                write_frame(&mut stream, &response).await;
                let _ = close_rx.await;
            });
            peers.push(server);
            close_peers.push(Some(close_tx));
            upstreams.push(upstream);
            if index < MAX_UPSTREAM_CONNECTIONS {
                let response = pool
                    .query(
                        server,
                        query(index as u16, &format!("peer-{index}.example.")),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.questions[0].name.to_dotted(),
                    format!("peer-{index}.example.")
                );
            }
        }

        let error = pool
            .query(
                peers[MAX_UPSTREAM_CONNECTIONS],
                query(300, "over-cap.example."),
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("connection limit"));

        close_peers[0]
            .take()
            .expect("the first upstream remains open until explicitly closed")
            .send(())
            .unwrap();
        let first_server = peers[0];
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let closed = pool
                    .inner
                    .connections
                    .lock()
                    .await
                    .get(&first_server)
                    .and_then(|entry| entry.get())
                    .is_some_and(|connection| connection.closed.load(Ordering::Acquire));
                if closed {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the pool should observe the closed peer");

        let recovered = pool
            .query(
                peers[MAX_UPSTREAM_CONNECTIONS],
                query(301, "reclaimed-slot.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "reclaimed-slot.example."
        );

        for close in close_peers.into_iter().flatten() {
            let _ = close.send(());
        }
        for upstream in upstreams {
            upstream.await.unwrap();
        }
    }

    #[tokio::test]
    async fn connection_rejects_more_than_the_in_flight_limit() {
        let (outgoing, _outgoing_rx) = mpsc::channel(1);
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let pending_budget = Arc::new(Semaphore::new(MAX_IN_FLIGHT_PER_CONNECTION));
        for id in 0..MAX_IN_FLIGHT_PER_CONNECTION as u16 {
            let (response_tx, _response_rx) = oneshot::channel();
            pending.lock().await.insert(
                id,
                PendingQuery {
                    sent: tokio::time::Instant::now(),
                    response: response_tx,
                    opcode: Opcode::Query,
                    questions: query(id, "pending.example.").questions,
                    _global_slot: reserve_query_slot(&pending_budget).unwrap(),
                },
            );
        }
        let connection = TcpConnection {
            outgoing,
            pending,
            retired_ids: Arc::new(Mutex::new(RetiredIds::new())),
            closed: Arc::new(AtomicBool::new(false)),
            partial_frame: Arc::new(AtomicBool::new(false)),
            stop: watch::channel(false).0,
            last_read: Arc::new(parking_lot::Mutex::new(tokio::time::Instant::now())),
            replace_if_silent: false,
            max_in_flight: MAX_IN_FLIGHT_PER_CONNECTION,
        };
        let query_budget = Arc::new(Semaphore::new(1));
        let error = connection
            .query(
                query(42, "limit.example."),
                tokio::time::Instant::now() + Duration::from_millis(10),
                false,
                reserve_query_slot(&query_budget).unwrap(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("in-flight limit"));
    }

    #[tokio::test]
    async fn pooled_connection_admits_exactly_the_in_flight_limit_and_recovers() {
        let (tcp, server) = bind_upstream().await;
        let pool = TcpUpstreamPool::new();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut requests = Vec::with_capacity(MAX_IN_FLIGHT_PER_CONNECTION);
            for _ in 0..MAX_IN_FLIGHT_PER_CONNECTION {
                requests.push(read_frame(&mut stream).await);
            }
            let ids = requests
                .iter()
                .map(|message| message.header.id)
                .collect::<std::collections::HashSet<_>>();
            assert_eq!(ids.len(), MAX_IN_FLIGHT_PER_CONNECTION);
            for mut response in requests.into_iter().rev() {
                response.header.qr = true;
                write_frame(&mut stream, &response).await;
            }
            let recovery_query = read_frame(&mut stream).await;
            let mut response = recovery_query.clone();
            response.header.qr = true;
            write_frame(&mut stream, &response).await;
        });

        let callers = (0..MAX_IN_FLIGHT_PER_CONNECTION)
            .map(|index| {
                let pool = pool.clone();
                tokio::spawn(async move {
                    pool.query(
                        server,
                        query(index as u16, &format!("limit-{index}.example.")),
                        Duration::from_secs(5),
                    )
                    .await
                })
            })
            .collect::<Vec<_>>();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let pending = pool
                    .inner
                    .connections
                    .lock()
                    .await
                    .get(&server)
                    .and_then(|entry| entry.get())
                    .map(|connection| connection.pending.clone());
                if let Some(pending) = pending
                    && pending.lock().await.len() == MAX_IN_FLIGHT_PER_CONNECTION
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all 256 query slots should be occupied");

        let overflow = pool
            .query(
                server,
                query(257, "overflow.example."),
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert!(overflow.to_string().contains("in-flight limit"));

        for caller in callers {
            let response = caller.await.unwrap().unwrap();
            assert!(response.header.qr);
            assert!(response.questions[0].name.to_dotted().starts_with("limit-"));
        }

        let recovered = pool
            .query(
                server,
                query(258, "after-limit.example."),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            recovered.questions[0].name.to_dotted(),
            "after-limit.example."
        );
        upstream.await.unwrap();
    }
}
