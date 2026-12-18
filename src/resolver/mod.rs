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
use std::time::Duration;

/// Longest wait for one upstream server before the next candidate is tried
/// (RFC 1034 §5.3.3 step 4). It is short enough that one dead server and a
/// working one both fit in the 3 s UDP client ceiling. The resolver's
/// `query_timeout` remains the budget for the whole resolution, and an
/// attempt never runs past it.
pub(crate) const UPSTREAM_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1000);

/// Build the OPT we attach to outbound queries. Payload size comes from
/// the shared runtime so operators can retune without caring whether the
/// number affects the listener, the resolver, or both. Request DNSSEC data
/// only when validation is enabled. The validator sets AD only for supported,
/// complete positive RRsets or authenticated denial proofs; unsupported proof
/// shapes remain Indeterminate. No options yet; ECS / cookies land in later
/// sub-phases of #75.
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
}
