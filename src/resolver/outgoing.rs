//! What makes the plain DNS queries of the resolver hard to answer for anyone
//! but the server they go to (RFC 5452).

use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::record::{RecordClass, RecordType};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::Instant;

/// Ports below are for services, and need a privilege.
const FIRST_PORT: u16 = 1024;
/// Random ports to try before giving up, when others are in use.
const MAX_PORT_ATTEMPTS: usize = 64;
/// Fewest ports that the configuration may leave for queries.
const MIN_PORTS: usize = 16 * 1024;
/// RFC 5452 §5: how long an equal query waits for the answer to one already
/// sent before it is sent too, in case the first was lost.
const RESEND_AFTER: Duration = Duration::from_secs(1);

/// The addresses and ports that queries leave from.
pub struct Sources {
    addresses: Vec<IpAddr>,
    avoid: Vec<RangeInclusive<u16>>,
    /// Its random key makes the choice of an address unpredictable.
    choice: RandomState,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            addresses: Vec::new(),
            avoid: Vec::new(),
            choice: RandomState::new(),
        }
    }
}

/// Parse `port` or `first-last`.
fn parse_ports(text: &str) -> Option<RangeInclusive<u16>> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let ports = first.trim().parse().ok()?..=last.trim().parse().ok()?;
    (!ports.is_empty()).then_some(ports)
}

impl Sources {
    /// `addresses` is empty when the operating system chooses the address.
    pub fn new(addresses: &[IpAddr], avoid_ports: &[String]) -> anyhow::Result<Self> {
        for (index, address) in addresses.iter().enumerate() {
            if address.is_unspecified() || address.is_multicast() {
                anyhow::bail!("resolver.outgoing_addresses: {address} is not a host address");
            }
            if addresses[..index].contains(address) {
                anyhow::bail!("resolver.outgoing_addresses: {address} is listed twice");
            }
        }
        let avoid = avoid_ports
            .iter()
            .map(|text| {
                parse_ports(text).ok_or_else(|| {
                    anyhow::anyhow!(
                        "resolver.outgoing_avoid_ports: {text:?} is not a port or a range such as \"4000-4010\""
                    )
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let sources = Self {
            addresses: addresses.to_vec(),
            avoid,
            choice: RandomState::new(),
        };
        let usable = (FIRST_PORT..=u16::MAX)
            .filter(|port| sources.may_use(*port))
            .count();
        if usable < MIN_PORTS {
            anyhow::bail!(
                "resolver.outgoing_avoid_ports leaves {usable} ports, and at least {MIN_PORTS} are needed against forged answers (RFC 5452)"
            );
        }
        Ok(sources)
    }

    /// Also avoid the ports that the administrator of a Linux host reserved,
    /// which the kernel only skips when it chooses the port itself.
    pub fn avoid_reserved_ports(&mut self) {
        let list = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_reserved_ports");
        let reserved = list.unwrap_or_default();
        let before = self.avoid.len();
        self.avoid
            .extend(reserved.trim().split(',').filter_map(parse_ports));
        if (FIRST_PORT..=u16::MAX)
            .filter(|port| self.may_use(*port))
            .count()
            < MIN_PORTS
        {
            tracing::warn!("Ignored ip_local_reserved_ports: it leaves too few ports for queries");
            self.avoid.truncate(before);
        }
    }

    /// Log the configured addresses that this host does not have now.
    pub fn check_addresses(&self) {
        for address in &self.addresses {
            if let Err(error) = std::net::UdpSocket::bind((*address, 0)) {
                tracing::warn!(%address, %error, "Queries cannot leave from this resolver.outgoing_addresses entry");
            }
        }
    }

    fn may_use(&self, port: u16) -> bool {
        port >= FIRST_PORT && !self.avoid.iter().any(|ports| ports.contains(&port))
    }

    /// RFC 5452 §9.2: every available port with the same probability.
    fn random_port(&self) -> u16 {
        loop {
            let port = super::iterator::rand_id();
            if self.may_use(port) {
                return port;
            }
        }
    }

    /// The addresses to use toward `server`, best first. The order is random
    /// but the same for all queries to one server, because a DNS cookie is
    /// valid for one address only and the TCP retry needs it as well.
    fn addresses_for(&self, server: SocketAddr) -> Vec<IpAddr> {
        let mut addresses: Vec<IpAddr> = self
            .addresses
            .iter()
            .copied()
            .filter(|address| address.is_ipv4() == server.is_ipv4())
            .collect();
        if addresses.is_empty() {
            return vec![if server.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            }];
        }
        addresses.sort_by_cached_key(|address| self.choice.hash_one((address, server)));
        addresses
    }

    /// A new socket on a random port that receives only from `server`.
    pub(super) async fn udp_socket(&self, server: SocketAddr) -> std::io::Result<UdpSocket> {
        let mut failure = Error::from(ErrorKind::AddrInUse);
        for address in self.addresses_for(server) {
            for _ in 0..MAX_PORT_ATTEMPTS {
                match UdpSocket::bind((address, self.random_port())).await {
                    Ok(socket) => {
                        socket.connect(server).await?;
                        return Ok(socket);
                    }
                    // A security module may keep a port for another service.
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                        ) =>
                    {
                        failure = error;
                    }
                    Err(error) => {
                        failure = error;
                        break;
                    }
                }
            }
        }
        Err(failure)
    }

    pub(super) async fn tcp_stream(&self, server: SocketAddr) -> std::io::Result<TcpStream> {
        let mut failure = None;
        for address in self.addresses_for(server) {
            let socket = if server.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            match socket.bind(SocketAddr::new(address, 0)) {
                Ok(()) => {
                    let stream = socket.connect(server).await?;
                    // RFC 7766 §6.2.1.1: a query does not wait for the
                    // acknowledgement of the one before it.
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(error) => failure = Some(error),
            }
        }
        Err(failure.unwrap_or_else(|| ErrorKind::AddrNotAvailable.into()))
    }
}

/// Queries with the same key get the same answer.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Question {
    server: SocketAddr,
    /// Compares without case, like the check of a response.
    name: DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    recursion_desired: bool,
    checking_disabled: bool,
    /// The DO bit, or none without EDNS.
    dnssec_ok: Option<bool>,
    /// Optional RFC 7871 ECS `(family, prefix_len, masked_address)` so
    /// concurrent queries for different client subnets do not coalesce.
    ecs: Option<(u16, u8, Vec<u8>)>,
}

struct Waiting {
    users: usize,
    shared: Arc<Shared>,
}

struct Shared {
    answer: watch::Sender<Option<Message>>,
    /// When the query was last sent, or none if that attempt has failed.
    sent: watch::Sender<Option<Instant>>,
}

/// The queries that wait for an answer.
///
/// RFC 5452 §5: many equal queries in progress would give a forged answer as
/// many chances to match one. They are sent once a second at most, and an
/// answer to any of them is the answer to all.
#[derive(Default)]
pub(super) struct OutstandingQueries(Mutex<HashMap<Question, Waiting>>);

struct User<'a> {
    queries: &'a OutstandingQueries,
    key: Question,
    shared: Arc<Shared>,
}

impl Drop for User<'_> {
    fn drop(&mut self) {
        let mut queries = self.queries.0.lock();
        if let Some(waiting) = queries.get_mut(&self.key) {
            waiting.users -= 1;
            if waiting.users == 0 {
                queries.remove(&self.key);
            }
        }
    }
}

/// Lets another query be sent at once when this one fails or is dropped.
struct Attempt<'a> {
    shared: &'a Shared,
    sent: Instant,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.shared.sent.send_if_modified(|sent| {
            let latest = *sent == Some(self.sent);
            if latest {
                *sent = None;
            }
            latest
        });
    }
}

impl OutstandingQueries {
    fn join(&self, key: Question) -> User<'_> {
        let mut queries = self.0.lock();
        let waiting = queries.entry(key.clone()).or_insert_with(|| Waiting {
            users: 0,
            shared: Arc::new(Shared {
                answer: watch::Sender::new(None),
                sent: watch::Sender::new(None),
            }),
        });
        waiting.users += 1;
        User {
            queries: self,
            key,
            shared: waiting.shared.clone(),
        }
    }

    /// Run `exchange` to have `query` answered by `server`, or wait for the
    /// answer of an equal query that was sent within the last second.
    pub(super) async fn ask(
        &self,
        query: Message,
        server: SocketAddr,
        deadline: Instant,
        exchange: impl AsyncFnOnce(Message) -> anyhow::Result<Message>,
    ) -> anyhow::Result<Message> {
        let [question] = query.questions.as_slice() else {
            return exchange(query).await;
        };
        let user = self.join(Question {
            server,
            name: question.name.clone(),
            qtype: question.qtype,
            qclass: question.qclass,
            recursion_desired: query.header.rd,
            checking_disabled: query.header.cd,
            dnssec_ok: query.edns.as_ref().map(|edns| edns.dnssec_ok),
            ecs: crate::resolver::recursive::extract_response_ecs(&query)
                .map(|ecs| ecs.source_prefix_key()),
        });
        let questions = query.questions.clone();
        let shared = &*user.shared;
        let answered = async {
            let mut answer = shared.answer.subscribe();
            // The sender lives as long as `user`.
            let answer = answer.wait_for(Option::is_some).await;
            answer.ok().and_then(|answer| answer.clone())
        };
        let send = async {
            let attempt = tokio::time::timeout_at(deadline, shared.next_attempt()).await?;
            let response = exchange(query).await?;
            shared.answer.send_replace(Some(response.clone()));
            drop(attempt);
            anyhow::Ok(response)
        };
        let mut response = tokio::select! {
            biased;
            Some(response) = answered => response,
            response = send => response?,
        };
        // An equal name can have other capital letters.
        response.questions = questions;
        Ok(response)
    }
}

impl Shared {
    /// Wait until the query may be sent.
    async fn next_attempt(&self) -> Attempt<'_> {
        let mut changes = self.sent.subscribe();
        loop {
            let now = Instant::now();
            let mut wait_until = now;
            let mine = self.sent.send_if_modified(|sent| match *sent {
                Some(at) if now < at + RESEND_AFTER => {
                    wait_until = at + RESEND_AFTER;
                    false
                }
                _ => {
                    *sent = Some(now);
                    true
                }
            });
            if mine {
                return Attempt {
                    shared: self,
                    sent: now,
                };
            }
            let _ = tokio::time::timeout_at(wait_until, changes.changed()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rcode::Rcode;
    use crate::resolver::iterator::query_server_with_dnssec;
    use crate::resolver::tcp_pool::TcpUpstreamPool;
    use std::collections::HashSet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinSet;

    const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

    fn sources(addresses: &[&str], avoid: &[&str]) -> anyhow::Result<Sources> {
        let addresses: Vec<IpAddr> = addresses.iter().map(|a| a.parse().unwrap()).collect();
        let avoid: Vec<String> = avoid.iter().map(|ports| ports.to_string()).collect();
        Sources::new(&addresses, &avoid)
    }

    /// A UDP and a TCP socket on one port.
    async fn server() -> (UdpSocket, TcpListener, SocketAddr) {
        loop {
            let udp = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
            let address = udp.local_addr().unwrap();
            if let Ok(tcp) = TcpListener::bind(address).await {
                return (udp, tcp, address);
            }
        }
    }

    async fn receive(udp: &UdpSocket) -> (Message, SocketAddr) {
        let mut packet = [0; 2048];
        let (len, peer) = udp.recv_from(&mut packet).await.unwrap();
        (Message::decode(&packet[..len]).unwrap(), peer)
    }

    async fn nothing_arrives(udp: &UdpSocket, within: Duration) {
        let received = tokio::time::timeout(within, udp.recv_from(&mut [0; 2048])).await;
        assert!(received.is_err(), "no other query is sent");
    }

    fn answer(query: &Message) -> Vec<u8> {
        let mut response = query.clone();
        response.header.qr = true;
        response.header.rcode = Rcode::NxDomain;
        response.encode()
    }

    fn ask(
        pool: &TcpUpstreamPool,
        server: SocketAddr,
        name: &str,
        qtype: RecordType,
    ) -> impl Future<Output = anyhow::Result<Message>> + Send + 'static {
        let (pool, name) = (pool.clone(), DnsName::from_str(name).unwrap());
        async move {
            let limit = Duration::from_secs(3);
            query_server_with_dnssec(&name, qtype, server, limit, false, &pool).await
        }
    }

    #[test]
    fn wrong_addresses_and_ports_are_refused() {
        for address in ["0.0.0.0", "::", "224.0.0.1"] {
            assert!(sources(&[address], &[]).is_err(), "{address}");
        }
        assert!(sources(&["192.0.2.1", "192.0.2.1"], &[]).is_err());
        assert!(sources(&["192.0.2.1", "2001:db8::1"], &[]).is_ok());
        for ports in ["", "x", "1-", "70000", "20-10", "1-2-3"] {
            assert!(sources(&[], &[ports]).is_err(), "{ports}");
        }
        assert!(sources(&[], &["5000", "1024-32767"]).is_ok());
        // Too few would be left to be a defense.
        assert!(sources(&[], &["1024-60000"]).is_err());
    }

    #[tokio::test]
    async fn queries_leave_from_random_ports_of_the_whole_range() {
        let (_udp, _tcp, server) = server().await;
        let all = sources(&[], &[]).unwrap();
        let mut sockets = Vec::new();
        for _ in 0..200 {
            sockets.push(all.udp_socket(server).await.unwrap());
        }
        let ports: HashSet<u16> = sockets
            .iter()
            .map(|socket| socket.local_addr().unwrap().port())
            .collect();
        assert_eq!(ports.len(), 200, "open sockets have different ports");
        assert!(ports.iter().all(|port| *port >= FIRST_PORT));
        // Each quarter of the range has a share. For 200 ports to miss one
        // has a probability below 1e-24.
        for quarter in 0..4 {
            assert!(ports.iter().any(|port| port / 16384 == quarter));
        }

        let some = sources(&[], &["1024-40000", "50000-50999"]).unwrap();
        for _ in 0..200 {
            let socket = some.udp_socket(server).await.unwrap();
            let port = socket.local_addr().unwrap().port();
            assert!(port > 40000 && !(50000..=50999).contains(&port), "{port}");
        }
    }

    #[tokio::test]
    async fn every_configured_address_is_used() {
        let addresses = ["127.0.0.11", "127.0.0.12", "127.0.0.13", "::1"];
        let sources = sources(&addresses, &[]).unwrap();
        let mut seen = HashSet::new();
        for _ in 0..40 {
            let (_udp, _tcp, server) = server().await;
            let from = sources.udp_socket(server).await.unwrap().local_addr();
            let from = from.unwrap().ip();
            // The TCP retry carries the same cookie.
            let tcp = sources.tcp_stream(server).await.unwrap();
            assert_eq!(tcp.local_addr().unwrap().ip(), from);
            let again = sources.udp_socket(server).await.unwrap().local_addr();
            assert_eq!(again.unwrap().ip(), from);
            seen.insert(from.to_string());
        }
        assert_eq!(seen, addresses[..3].iter().map(|a| a.to_string()).collect());
    }

    #[tokio::test]
    async fn an_address_that_the_host_lost_is_skipped() {
        let (_udp, _tcp, server) = server().await;
        // TEST-NET-1 is on no host.
        let one_left = sources(&["192.0.2.1", "127.0.0.11"], &[]).unwrap();
        for _ in 0..5 {
            let socket = one_left.udp_socket(server).await.unwrap();
            assert_eq!(socket.local_addr().unwrap().ip().to_string(), "127.0.0.11");
            assert!(one_left.tcp_stream(server).await.is_ok());
        }
        // Never from an address that was not configured.
        let none_left = sources(&["192.0.2.1"], &[]).unwrap();
        assert!(none_left.udp_socket(server).await.is_err());
        assert!(none_left.tcp_stream(server).await.is_err());
    }

    #[tokio::test]
    async fn equal_queries_are_sent_once() {
        let (udp, _tcp, server) = server().await;
        let pool = TcpUpstreamPool::new();
        let mut asked = JoinSet::new();
        for name in ["equal.test.", "EQUAL.test.", "equal.TEST."].repeat(20) {
            let query = ask(&pool, server, name, RecordType::A);
            asked.spawn(async move { (name, query.await) });
        }
        let (query, peer) = receive(&udp).await;
        nothing_arrives(&udp, Duration::from_millis(300)).await;

        // Another type is another question.
        let other = tokio::spawn(ask(&pool, server, "equal.test.", RecordType::AAAA));
        let (other_query, other_peer) = receive(&udp).await;
        udp.send_to(&answer(&other_query), other_peer)
            .await
            .unwrap();
        other.await.unwrap().unwrap();

        udp.send_to(&answer(&query), peer).await.unwrap();
        while let Some(joined) = asked.join_next().await {
            let (name, response) = joined.unwrap();
            let response = response.unwrap();
            assert_eq!(response.header.rcode, Rcode::NxDomain);
            assert_eq!(response.questions[0].name.to_presentation(), name);
        }
        assert!(pool.outstanding().0.lock().is_empty());

        // An answer is not a cache.
        let later = tokio::spawn(ask(&pool, server, "equal.test.", RecordType::A));
        let (query, peer) = receive(&udp).await;
        udp.send_to(&answer(&query), peer).await.unwrap();
        later.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_equal_query_is_sent_when_the_first_is_lost_or_abandoned() {
        let (udp, _tcp, server) = server().await;
        let pool = TcpUpstreamPool::new();
        let started = Instant::now();
        let first = tokio::spawn(ask(&pool, server, "lost.test.", RecordType::A));
        let (_lost, _) = receive(&udp).await;
        let second = tokio::spawn(ask(&pool, server, "lost.test.", RecordType::A));
        let (query, peer) = receive(&udp).await;
        assert!(started.elapsed() >= Duration::from_millis(900));
        udp.send_to(&answer(&query), peer).await.unwrap();
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();

        let first = tokio::spawn(ask(&pool, server, "gone.test.", RecordType::A));
        receive(&udp).await;
        let second = tokio::spawn(ask(&pool, server, "gone.test.", RecordType::A));
        nothing_arrives(&udp, Duration::from_millis(100)).await;
        let abandoned = Instant::now();
        first.abort();
        let (query, peer) = receive(&udp).await;
        assert!(abandoned.elapsed() < Duration::from_millis(500));
        udp.send_to(&answer(&query), peer).await.unwrap();
        second.await.unwrap().unwrap();
        assert!(pool.outstanding().0.lock().is_empty());
    }

    #[tokio::test]
    async fn many_wrong_responses_make_the_query_go_over_tcp() {
        let (udp, tcp, server) = server().await;
        let pool = TcpUpstreamPool::new();
        let asked = tokio::spawn(ask(&pool, server, "forged.test.", RecordType::A));
        let (query, peer) = receive(&udp).await;
        for guess in 1..=10 {
            let mut forged = query.clone();
            forged.header.id ^= guess;
            udp.send_to(&answer(&forged), peer).await.unwrap();
        }
        let (mut stream, _) = tcp.accept().await.unwrap();
        let len = stream.read_u16().await.unwrap();
        let mut wire = vec![0; len.into()];
        stream.read_exact(&mut wire).await.unwrap();
        let wire = answer(&Message::decode(&wire).unwrap());
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        let response = asked.await.unwrap().unwrap();
        assert_eq!(response.header.rcode, Rcode::NxDomain);
    }
}
