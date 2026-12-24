mod cookies;
pub mod dnssec_probe;
pub mod doh_upstream;
pub mod doq_upstream;
pub mod dot_upstream;
pub mod forwarder;
#[cfg(test)]
mod iterative_tests;
pub mod iterator;
pub mod recursive;
pub(crate) mod tcp_pool;

pub use recursive::Resolver;

use crate::protocol::edns::{self, EdnsOpt};
use crate::protocol::message::Message;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::JoinSet;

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
    upstreams: &[T],
    timeout: Duration,
    exchange: F,
) -> anyhow::Result<Message>
where
    T: Clone + Send + 'static,
    F: Fn(T, Duration) -> Fut,
    Fut: Future<Output = (SocketAddr, anyhow::Result<Message>)> + Send + 'static,
{
    if upstreams.is_empty() {
        anyhow::bail!("No {label} forwarders configured");
    }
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
            exchanges.spawn(exchange(target, remaining));
        }
        if exchanges.is_empty() {
            break;
        }
        tokio::select! {
            joined = exchanges.join_next() => {
                let Some(joined) = joined else { break };
                match joined {
                    Ok((_, Ok(response))) if matches!(response.rcode_value(), 0 | 3) => {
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

#[cfg(test)]
mod tests {
    use super::*;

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
