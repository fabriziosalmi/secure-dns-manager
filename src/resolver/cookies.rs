//! DNS Cookies toward upstream servers (RFC 7873 §§5.1, 5.3, RFC 9018 §3).
//!
//! Used on the plain UDP exchanges of the iterative and forwarding resolvers
//! and their TCP retries. DoT, DoH and DoQ authenticate the server themselves
//! and send no cookie, which would only be one more identifier.

use crate::protocol::edns::{self, EdnsOption, opt_code};
use crate::protocol::message::Message;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;

/// RFC 9018 §3: how long no cookie goes to a server that does not support them.
const UNSUPPORTED_FOR: Duration = Duration::from_secs(300);
/// RFC 7873 §7.1 default lifetime of what a client cookie is made from.
const CLIENT_COOKIE_LIFETIME: Duration = Duration::from_secs(24 * 3600);
const MAX_SERVERS: usize = 8192;
const BADCOOKIE: u16 = 23;
/// RFC 5452 §9.3: after this many datagrams that do not answer the query,
/// somebody is probably guessing, and the query goes over TCP.
const MAX_WRONG_RESPONSES: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Known {
    /// The server gave `server` for `client` to the address `local`.
    Supported {
        client: [u8; 8],
        server: Vec<u8>,
        local: IpAddr,
        since: Instant,
    },
    Unsupported {
        until: Instant,
    },
}

/// What one query carried, needed to judge its response.
#[derive(Debug, Clone, Copy)]
pub(super) struct SentCookie {
    client: [u8; 8],
    /// The query carried a server cookie, so the response must have one too.
    expected: bool,
    local: IpAddr,
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accept,
    /// Not an answer from the server: keep waiting (RFC 7873 §5.3).
    Discard,
    /// The server is known to support cookies and the response has none.
    Missing,
    BadCookie,
}

/// RFC 7873 §5.3: only the first COOKIE option counts.
fn cookie_option(message: &Message) -> Option<&EdnsOption> {
    let options = &message.edns.as_ref()?.options;
    options
        .iter()
        .find(|option| option.code == opt_code::COOKIE)
}

/// The cookies learned from upstream servers, by address.
#[derive(Default)]
pub(super) struct CookieJar {
    servers: Mutex<HashMap<SocketAddr, Known>>,
}

impl CookieJar {
    fn put(&self, server: SocketAddr, known: Known) {
        let mut servers = self.servers.lock();
        if servers.len() >= MAX_SERVERS
            && !servers.contains_key(&server)
            && let Some(evicted) = servers.keys().next().copied()
        {
            servers.remove(&evicted);
        }
        servers.insert(server, known);
    }

    fn knows_support(&self, server: SocketAddr) -> bool {
        matches!(
            self.servers.lock().get(&server),
            Some(Known::Supported { .. })
        )
    }

    /// Give `query` the COOKIE option for `server`, or none. A client cookie
    /// is sent again only with the server cookie it obtained, from the same
    /// local address (RFC 9018 §§3, 8.1).
    fn prepare(
        &self,
        query: &mut Message,
        server: SocketAddr,
        local: IpAddr,
    ) -> Option<SentCookie> {
        let opt = query.edns.as_mut()?;
        opt.options.retain(|option| option.code != opt_code::COOKIE);
        if !edns::runtime().cookies_enabled {
            return None;
        }
        let now = Instant::now();
        let (client, server_cookie) = match self.servers.lock().get(&server) {
            Some(Known::Unsupported { until }) if now < *until => return None,
            Some(Known::Supported {
                client,
                server,
                local: learned_from,
                since,
            }) if *learned_from == local && now.duration_since(*since) < CLIENT_COOKIE_LIFETIME => {
                (*client, server.clone())
            }
            _ => {
                let mut client = [0; 8];
                getrandom::fill(&mut client).ok()?;
                (client, Vec::new())
            }
        };
        let expected = !server_cookie.is_empty();
        let mut data = client.to_vec();
        data.extend(server_cookie);
        opt.options.push(EdnsOption {
            code: opt_code::COOKIE,
            data,
        });
        Some(SentCookie {
            client,
            expected,
            local,
        })
    }

    fn judge(&self, server: SocketAddr, sent: Option<SentCookie>, response: &Message) -> Verdict {
        let Some(sent) = sent else {
            return Verdict::Accept;
        };
        let Some(cookie) = cookie_option(response) else {
            if sent.expected {
                // Learned anew by the next query, so that a server that
                // stopped using cookies and has no TCP stays reachable.
                self.servers.lock().remove(&server);
                return Verdict::Missing;
            }
            self.set_unsupported(server);
            return Verdict::Accept;
        };
        let data = &cookie.data;
        if !matches!(data.len(), 8 | 16..=40) || data[..8] != sent.client {
            return Verdict::Discard;
        }
        if data.len() == 8 {
            self.set_unsupported(server);
        } else {
            let since = match self.servers.lock().get(&server) {
                Some(Known::Supported { client, since, .. }) if *client == sent.client => *since,
                _ => Instant::now(),
            };
            self.put(
                server,
                Known::Supported {
                    client: sent.client,
                    server: data[8..].to_vec(),
                    local: sent.local,
                    since,
                },
            );
        }
        if response.rcode_value() == BADCOOKIE {
            Verdict::BadCookie
        } else {
            Verdict::Accept
        }
    }

    /// Judge a response that came over TCP, where the handshake already
    /// assures the peer's address: a missing cookie means that the server
    /// stopped supporting them, and BADCOOKIE is final.
    pub(super) fn judge_tcp(
        &self,
        server: SocketAddr,
        sent: Option<SentCookie>,
        response: &Message,
    ) -> anyhow::Result<()> {
        match self.judge(server, sent, response) {
            Verdict::Discard => anyhow::bail!("upstream TCP response has a wrong DNS cookie"),
            Verdict::Missing => self.set_unsupported(server),
            Verdict::Accept | Verdict::BadCookie => {}
        }
        Ok(())
    }

    /// Another query may just have learned a cookie: that is not undone.
    fn set_unsupported(&self, server: SocketAddr) {
        if !self.knows_support(server) {
            self.put(
                server,
                Known::Unsupported {
                    until: Instant::now() + UNSUPPORTED_FOR,
                },
            );
        }
    }

    /// No answer: the server, or something before it, may drop queries with a
    /// cookie or with this one. The next query goes without what this one had.
    fn no_answer(&self, server: SocketAddr, sent: Option<SentCookie>) {
        match sent {
            Some(sent) if sent.expected => {
                self.servers.lock().remove(&server);
            }
            Some(_) => self.set_unsupported(server),
            None => {}
        }
    }
}

/// The end of a UDP exchange. Without a `response` the query must go over TCP.
pub(super) struct UdpExchange {
    /// The query as last sent.
    pub(super) query: Message,
    pub(super) cookie: Option<SentCookie>,
    pub(super) response: Option<Message>,
}

/// Send `query` over UDP and wait for its answer until `deadline`.
///
/// RFC 5452 §§9.1, 9.2: each attempt uses a new socket on a random port,
/// connected to the server, and accepts only a response with the ID and
/// question of the query. RFC 7873 §5.3: a response with a wrong
/// cookie is discarded, BADCOOKIE is retried once with the new cookie, and
/// then, or when an expected cookie is missing, the query goes over TCP.
/// `may_retry` is asked before a second query is sent.
pub(super) async fn exchange_udp(
    mut query: Message,
    server: SocketAddr,
    deadline: Instant,
    pool: &super::tcp_pool::TcpUpstreamPool,
    may_retry: impl Fn() -> bool,
) -> anyhow::Result<UdpExchange> {
    let jar = pool.cookies();
    let mut buf = vec![0u8; crate::protocol::edns::runtime().udp_receive_size()];
    let mut retried = false;
    loop {
        let socket = pool.sources().udp_socket(server).await?;
        let cookie = jar.prepare(&mut query, server, socket.local_addr()?.ip());
        socket.send(&query.encode()).await?;

        let received = tokio::time::timeout_at(deadline, async {
            for _ in 0..MAX_WRONG_RESPONSES {
                let len = socket.recv(&mut buf).await?;
                let Ok(response) = Message::decode(&buf[..len]) else {
                    continue;
                };
                if !super::forwarder::response_matches_query(&response, &query) {
                    continue;
                }
                match jar.judge(server, cookie, &response) {
                    Verdict::Discard => {}
                    verdict => return Ok::<_, std::io::Error>(Some((response, verdict))),
                }
            }
            Ok(None)
        })
        .await;
        let (response, verdict) = match received {
            Ok(received) => match received? {
                Some(received) => received,
                None => {
                    tracing::warn!(%server, "Got only wrong responses, possibly forged; asking over TCP");
                    return Ok(UdpExchange {
                        query,
                        cookie,
                        response: None,
                    });
                }
            },
            Err(elapsed) => {
                jar.no_answer(server, cookie);
                return Err(elapsed.into());
            }
        };

        let retry = match verdict {
            Verdict::BadCookie => jar.knows_support(server),
            // The server may refuse the option itself, which it should ignore.
            Verdict::Accept => {
                response.rcode_value() == 1
                    && cookie.is_some()
                    && cookie_option(&response).is_none()
            }
            Verdict::Missing | Verdict::Discard => false,
        };
        if retry && !retried && may_retry() {
            retried = true;
            query.header.id = super::iterator::rand_id();
            continue;
        }
        let answered = verdict == Verdict::Accept && !response.header.tc;
        return Ok(UdpExchange {
            query,
            cookie,
            response: answered.then_some(response),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::name::DnsName;
    use crate::protocol::record::RecordType;
    use crate::resolver::tcp_pool::TcpUpstreamPool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    /// What the fake server does with one query.
    #[derive(Clone, Copy)]
    enum Reply {
        /// Client cookie of the query and this server cookie.
        Cookie(u8),
        /// As above after a forged response with another client cookie.
        ForgedThenCookie(u8),
        BadCookie(u8),
        NoCookie,
        FormErr,
        Silence,
    }

    fn cookie_of(message: &Message) -> Option<Vec<u8>> {
        let options = &message.edns.as_ref()?.options;
        let mut cookies = options.iter().filter(|o| o.code == opt_code::COOKIE);
        let first = cookies.next()?.data.clone();
        assert!(cookies.next().is_none(), "one COOKIE option per query");
        Some(first)
    }

    fn respond(query: &Message, server_cookie: Option<u8>, rcode: u16) -> Message {
        let mut response = query.clone();
        response.header.qr = true;
        response.header.rcode = crate::protocol::rcode::Rcode::from((rcode & 15) as u8);
        let opt = response.edns.as_mut().unwrap();
        opt.extended_rcode = (rcode >> 4) as u8;
        opt.options.clear();
        if let (Some(fill), Some(sent)) = (server_cookie, cookie_of(query)) {
            let mut data = sent[..8].to_vec();
            data.extend([fill; 16]);
            opt.options.push(EdnsOption {
                code: opt_code::COOKIE,
                data,
            });
        }
        response
    }

    /// Runs one resolver query per element of `counts` with one pool against a
    /// server that follows `script`, and returns the cookies the server saw,
    /// over UDP and over TCP. TCP answers carry no cookie.
    async fn run(
        script: Vec<Reply>,
        queries: usize,
    ) -> (
        Vec<Option<Vec<u8>>>,
        Vec<Option<Vec<u8>>>,
        Vec<anyhow::Result<Message>>,
    ) {
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
                break (udp, tcp);
            }
        };
        let server = udp.local_addr().unwrap();
        let expected = script.len();
        let over_udp = tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut buf = [0; 2048];
            for reply in script {
                let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
                let query = Message::decode(&buf[..len]).unwrap();
                seen.push(cookie_of(&query));
                let responses = match reply {
                    Reply::Cookie(fill) => vec![respond(&query, Some(fill), 0)],
                    Reply::ForgedThenCookie(fill) => {
                        let mut forged = respond(&query, Some(fill), 3);
                        forged.edns.as_mut().unwrap().options[0].data[0] ^= 1;
                        vec![forged, respond(&query, Some(fill), 0)]
                    }
                    Reply::BadCookie(fill) => vec![respond(&query, Some(fill), BADCOOKIE)],
                    Reply::NoCookie => vec![respond(&query, None, 0)],
                    Reply::FormErr => vec![respond(&query, None, 1)],
                    Reply::Silence => vec![],
                };
                for response in responses {
                    udp.send_to(&response.encode(), peer).await.unwrap();
                }
            }
            seen
        });
        let seen_tcp = std::sync::Arc::new(Mutex::new(Vec::new()));
        let record = seen_tcp.clone();
        let over_tcp = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            while let Ok(len) = stream.read_u16().await {
                let mut wire = vec![0; len as usize];
                stream.read_exact(&mut wire).await.unwrap();
                let query = Message::decode(&wire).unwrap();
                record.lock().push(cookie_of(&query));
                let wire = respond(&query, None, 0).encode();
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(&wire).await.unwrap();
            }
        });
        let pool = TcpUpstreamPool::new();
        let mut results = Vec::new();
        for _ in 0..queries {
            results.push(
                crate::resolver::iterator::query_server_with_dnssec(
                    &DnsName::from_str("example.").unwrap(),
                    RecordType::A,
                    server,
                    Duration::from_millis(500),
                    false,
                    &pool,
                )
                .await,
            );
        }
        let seen = tokio::time::timeout(Duration::from_secs(2), over_udp)
            .await
            .unwrap_or_else(|_| panic!("fewer than {expected} UDP queries"))
            .unwrap();
        over_tcp.abort();
        let tcp_cookies = seen_tcp.lock().clone();
        (seen, tcp_cookies, results)
    }

    fn with_server(cookie: &Option<Vec<u8>>, fill: u8) -> Option<Vec<u8>> {
        let mut data = cookie.as_ref().unwrap()[..8].to_vec();
        data.extend([fill; 16]);
        Some(data)
    }

    #[tokio::test]
    async fn the_learned_server_cookie_is_sent_and_renewed() {
        let (seen, tcp, results) = run(
            vec![Reply::Cookie(1), Reply::Cookie(2), Reply::Cookie(2)],
            3,
        )
        .await;
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(seen[0].as_ref().unwrap().len(), 8);
        assert_eq!(seen[1], with_server(&seen[0], 1));
        assert_eq!(seen[2], with_server(&seen[0], 2));
        assert!(tcp.is_empty());
    }

    #[tokio::test]
    async fn a_response_with_a_wrong_client_cookie_is_discarded() {
        let (_, _, results) = run(vec![Reply::ForgedThenCookie(1)], 1).await;
        assert_eq!(results[0].as_ref().unwrap().rcode_value(), 0);
    }

    #[tokio::test]
    async fn badcookie_is_retried_with_the_new_cookie_and_then_over_tcp() {
        let (seen, tcp, results) = run(vec![Reply::BadCookie(1), Reply::Cookie(1)], 1).await;
        assert_eq!(results[0].as_ref().unwrap().rcode_value(), 0);
        assert_eq!(seen[1], with_server(&seen[0], 1));
        assert!(tcp.is_empty());

        let (seen, tcp, results) = run(vec![Reply::BadCookie(1), Reply::BadCookie(2)], 1).await;
        assert_eq!(results[0].as_ref().unwrap().rcode_value(), 0);
        assert_eq!(seen[1], with_server(&seen[0], 1));
        assert_eq!(tcp.len(), 1);
    }

    #[tokio::test]
    async fn an_expected_cookie_that_is_missing_moves_the_query_to_tcp() {
        let (seen, tcp, results) =
            run(vec![Reply::Cookie(1), Reply::NoCookie, Reply::NoCookie], 3).await;
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(tcp, vec![with_server(&seen[0], 1)]);
        // Over TCP there was none either: the server stopped using them.
        assert_eq!(seen[2], None);
    }

    #[tokio::test]
    async fn a_client_cookie_is_not_repeated_to_a_server_without_support() {
        for reply in [Reply::NoCookie, Reply::Silence] {
            let (seen, _, _) = run(vec![reply, Reply::NoCookie], 2).await;
            assert_eq!(seen[0].as_ref().unwrap().len(), 8);
            assert_eq!(seen[1], None);
        }
        // Refused for the option: asked again at once, with EDNS but without it.
        let (seen, _, results) = run(vec![Reply::FormErr, Reply::NoCookie], 1).await;
        assert_eq!(seen[1], None);
        assert_eq!(results[0].as_ref().unwrap().rcode_value(), 0);
    }

    #[tokio::test]
    async fn an_unanswered_server_cookie_is_forgotten() {
        let (seen, _, _) = run(vec![Reply::Cookie(1), Reply::Silence, Reply::Cookie(1)], 3).await;
        let last = seen[2].as_ref().unwrap();
        assert_eq!(last.len(), 8);
        assert_ne!(last[..], seen[0].as_ref().unwrap()[..]);
    }

    #[tokio::test(start_paused = true)]
    async fn cookies_differ_by_server_and_change_with_the_local_address_and_age() {
        let jar = CookieJar::default();
        let name = DnsName::from_str("example.").unwrap();
        let mut query = crate::resolver::iterator::build_query(1, &name, RecordType::A, false);
        let server: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let other: SocketAddr = "192.0.2.2:53".parse().unwrap();
        let home: IpAddr = "198.51.100.1".parse().unwrap();
        let away: IpAddr = "198.51.100.2".parse().unwrap();

        let sent = jar.prepare(&mut query, server, home).unwrap();
        assert_ne!(
            sent.client,
            jar.prepare(&mut query, other, home).unwrap().client
        );
        jar.prepare(&mut query, server, home).unwrap();
        let mut answered = query.clone();
        answered.edns.as_mut().unwrap().options[0].data[..8].copy_from_slice(&sent.client);
        answered.edns.as_mut().unwrap().options[0]
            .data
            .extend([7; 8]);
        assert_eq!(jar.judge(server, Some(sent), &answered), Verdict::Accept);

        let again = jar.prepare(&mut query, server, home).unwrap();
        assert!(again.expected && again.client == sent.client);
        let moved = jar.prepare(&mut query, server, away).unwrap();
        assert!(!moved.expected && moved.client != sent.client);
        tokio::time::advance(CLIENT_COOKIE_LIFETIME).await;
        let aged = jar.prepare(&mut query, server, home).unwrap();
        assert!(!aged.expected && aged.client != sent.client);

        // RFC 7873 §5.3: an illegal length is discarded.
        for len in [0, 7, 9, 15, 41] {
            answered.edns.as_mut().unwrap().options[0].data = vec![0; len];
            assert_eq!(jar.judge(server, Some(sent), &answered), Verdict::Discard);
        }
    }

    #[test]
    fn the_jar_is_bounded() {
        let jar = CookieJar::default();
        for n in 0..=MAX_SERVERS as u32 {
            jar.set_unsupported(SocketAddr::new(IpAddr::V4(n.into()), 53));
        }
        assert_eq!(jar.servers.lock().len(), MAX_SERVERS);
    }
}
