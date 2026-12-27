mod cookies;
mod dname;
pub(crate) mod dns64;
pub mod dnssec_probe;
pub mod doh_upstream;
pub mod doq_upstream;
pub mod dot_upstream;
pub mod forwarder;
#[cfg(test)]
mod iterative_tests;
pub mod iterator;
pub mod outgoing;
pub mod recursive;
mod resend;
pub(crate) mod tcp_pool;

pub use recursive::Resolver;

use crate::protocol::edns::{self, EdnsOpt};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::JoinSet;

/// An upstream target of [`hedged_upstream_query`].
pub(crate) trait UpstreamTarget {
    fn address(&self) -> SocketAddr;
}

impl UpstreamTarget for SocketAddr {
    fn address(&self) -> SocketAddr {
        *self
    }
}

/// Longest wait for one upstream server before the next candidate is tried
/// (RFC 1034 §5.3.3 step 4). It is short enough that one dead server and a
/// working one both fit in the 3 s UDP client ceiling. The resolver's
/// `query_timeout` remains the budget for the whole resolution, and an
/// attempt never runs past it.
pub(crate) const UPSTREAM_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1000);

/// Run hedged failover queries against an ordered list of upstream targets
/// inside a single timeout budget.
///
/// The first target is started immediately; subsequent targets start after
/// `timeout.min(UPSTREAM_ATTEMPT_TIMEOUT)` or immediately when an earlier
/// attempt fails or returns a non-NOERROR/NXDOMAIN response. Dropping the
/// `JoinSet` on early success aborts any remaining in-flight tasks.
pub(crate) async fn hedged_upstream_query<T, F, Fut>(
    label: &str,
    question: (&DnsName, RecordType),
    upstreams: &[T],
    timeout: Duration,
    exchange: F,
) -> anyhow::Result<Message>
where
    T: UpstreamTarget + Clone + Send + 'static,
    F: Fn(T, Duration) -> Fut,
    Fut: Future<Output = (SocketAddr, anyhow::Result<Message>)> + Send + 'static,
{
    if upstreams.is_empty() {
        anyhow::bail!("No {label} forwarders configured");
    }
    let mut upstreams = upstreams.to_vec();
    resend::order_servers(&mut upstreams, question.0, question.1, T::address);
    let deadline = tokio::time::Instant::now() + timeout;
    let attempt = timeout.min(UPSTREAM_ATTEMPT_TIMEOUT);
    let mut exchanges = JoinSet::new();
    let mut next = 0usize;
    let mut next_start = tokio::time::Instant::now();
    let mut last_error = None;
    let mut error_response = None;

    loop {
        let now = tokio::time::Instant::now();
        if next < upstreams.len() && (exchanges.is_empty() || now >= next_start) {
            let target = upstreams[next].clone();
            next += 1;
            next_start = now + attempt;
            let remaining = deadline.saturating_duration_since(now);
            exchanges.spawn(resend::inherit(exchange(target, remaining)));
        }
        if exchanges.is_empty() {
            break;
        }
        tokio::select! {
            joined = exchanges.join_next() => {
                let Some(joined) = joined else { break };
                match joined {
                    Ok((server, Ok(response))) if matches!(response.rcode_value(), 0 | 3) => {
                        resend::record_answer(server, question.0, question.1);
                        return Ok(response);
                    }
                    Ok((server, Ok(response))) => {
                        tracing::debug!(%server, rcode = response.rcode_value(), "{label} forwarder answered with an error; trying next");
                        error_response.get_or_insert(response);
                    }
                    Ok((server, Err(error))) => {
                        tracing::debug!(%server, %error, "{label} forwarder query failed");
                        last_error = Some(error);
                    }
                    Err(error) => {
                        last_error = Some(anyhow::anyhow!("{label} forwarder task failed: {error}"));
                    }
                }
                // Ask the next upstream now rather than waiting for the hedge timer.
                next_start = tokio::time::Instant::now();
            }
            () = tokio::time::sleep_until(next_start), if next < upstreams.len() && !exchanges.is_empty() => {}
            () = tokio::time::sleep_until(deadline) => break,
        }
    }

    if let Some(response) = error_response {
        return Ok(response);
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("{label} forwarder query timed out")))
}

/// Build the OPT we attach to outbound queries. Payload size comes from
/// the shared runtime so operators can retune without caring whether the
/// number affects the listener, the resolver, or both. Request DNSSEC data
/// only when validation is enabled. The validator sets AD only for supported,
/// complete positive RRsets or authenticated denial proofs; unsupported proof
/// shapes remain Indeterminate. DNS cookies are added by
/// `cookies::exchange_udp`, where the server is known.
pub(crate) fn outbound_query_edns(dnssec_ok: bool) -> EdnsOpt {
    EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: 0,
        version: 0,
        dnssec_ok,
        z: 0,
        options: Vec::new(),
    }
}

/// RFC 8914 §3: an EDE received from an upstream reaches the client as if this
/// server had sent it, so its EXTRA-TEXT says where it comes from. The text is
/// for people and comes from another server: it is kept short, without control
/// characters (among them the optional final NUL of §2).
fn attribute_upstream_edes(response: &mut Message) {
    const MAX_TEXT_CHARS: usize = 120;
    let Some(opt) = response.edns.as_mut() else {
        return;
    };
    opt.options.retain_mut(|option| {
        if option.code != edns::opt_code::EXTENDED_DNS_ERROR {
            return true;
        }
        let Some((info_code, text)) = option.data.split_at_checked(2) else {
            return false;
        };
        let text: String = String::from_utf8_lossy(text)
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_TEXT_CHARS)
            .collect();
        let mut data = info_code.to_vec();
        data.extend_from_slice(b"from an upstream server");
        if !text.is_empty() {
            data.extend_from_slice(b": ");
            data.extend_from_slice(text.as_bytes());
        }
        option.data = data;
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8914_an_upstream_ede_names_its_origin() {
        let ede = |text: &[u8]| edns::EdnsOption {
            code: edns::opt_code::EXTENDED_DNS_ERROR,
            data: [&[0, 6], text].concat(),
        };
        let nsid = edns::EdnsOption::nsid(b"x");
        let mut response = Message::formerr(1);
        response.edns = Some(EdnsOpt {
            options: vec![
                ede(b""),
                ede(b"bad\x1b[31m\nsignature\0"),
                ede("\u{e8}".repeat(400).as_bytes()),
                ede(&[0xff]),
                edns::EdnsOption {
                    code: edns::opt_code::EXTENDED_DNS_ERROR,
                    data: vec![0],
                },
                nsid.clone(),
            ],
            ..EdnsOpt::default()
        });
        attribute_upstream_edes(&mut response);
        let mut opt = response.edns.unwrap();
        assert_eq!(
            opt.options,
            [
                ede(b"from an upstream server"),
                ede(b"from an upstream server: bad[31msignature"),
                ede(format!("from an upstream server: {}", "\u{e8}".repeat(120)).as_bytes()),
                ede("from an upstream server: \u{fffd}".as_bytes()),
                nsid,
            ]
        );
        // This server's own finding is added beside the upstream's, once.
        opt.push_ede(edns::EdeCode::DnssecBogus, "");
        opt.push_ede(edns::EdeCode::DnssecBogus, "");
        assert_eq!(opt.ede_codes(), [6; 5]);
    }

    #[test]
    fn outbound_edns_matches_runtime() {
        let opt = outbound_query_edns(false);
        assert_eq!(opt.udp_payload_size, edns::runtime().udp_payload_size);
        assert_eq!(opt.version, 0);
        assert!(!opt.dnssec_ok, "DO remains off when validation is disabled");
        assert!(opt.options.is_empty());

        assert!(outbound_query_edns(true).dnssec_ok);
    }

    #[tokio::test]
    async fn hedged_upstream_query_fails_on_empty_list() {
        let err = hedged_upstream_query::<SocketAddr, _, _>(
            "Test",
            (&DnsName::root(), RecordType::NS),
            &[],
            Duration::from_millis(200),
            |addr, _| async move { (addr, Err(anyhow::anyhow!("unreachable"))) },
        )
        .await
        .expect_err("empty upstream list must bail");
        assert!(err.to_string().contains("No Test forwarders configured"));
    }

    #[tokio::test]
    async fn hedged_upstream_query_fails_over_immediately_on_error() {
        let bad: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let good: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        let resp = hedged_upstream_query(
            "Test",
            (&DnsName::root(), RecordType::NS),
            &[bad, good],
            Duration::from_secs(2),
            move |addr, _| async move {
                if addr == bad {
                    (addr, Err(anyhow::anyhow!("connection refused")))
                } else {
                    let mut msg = Message::formerr(42);
                    msg.header.rcode = crate::protocol::Rcode::NoError;
                    (addr, Ok(msg))
                }
            },
        )
        .await
        .expect("should fail over to second upstream");
        assert_eq!(resp.header.id, 42);
    }

    #[tokio::test]
    async fn hedged_upstream_query_returns_error_response_when_no_success() {
        let first: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        let resp = hedged_upstream_query(
            "Test",
            (&DnsName::root(), RecordType::NS),
            &[first, second],
            Duration::from_secs(2),
            move |addr, _| async move {
                if addr == first {
                    let mut msg = Message::formerr(7);
                    msg.header.rcode = crate::protocol::Rcode::ServFail;
                    (addr, Ok(msg))
                } else {
                    (addr, Err(anyhow::anyhow!("timeout")))
                }
            },
        )
        .await
        .expect("should fall back to recorded error response");
        assert_eq!(resp.rcode_value(), 2);
    }
}
