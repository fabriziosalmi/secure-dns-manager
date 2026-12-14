#!/usr/bin/env bash
# Focused local TCP transport regressions for P0-A/WIRE-001.
# Requires permission to bind loopback sockets; this is not the full WIRE-001 gate.
set -euo pipefail

cargo test --locked --all-features --bin rdns resolver::tcp_pool::tests:: -- --test-threads=1
cargo test --locked --all-features --bin rdns listener::tcp::shutdown_tests:: -- --test-threads=1
cargo test --locked --all-features --bin rdns resolver::iterator::tests::concurrent_tc_fallback_correlates_maximum_and_small_tcp_answers -- --exact --test-threads=1
cargo test --locked --all-features --bin rdns resolver::iterator::tests::truncated_udp_retries_and_decodes_maximum_size_tcp_dns_message -- --exact --test-threads=1
cargo test --locked --all-features --bin rdns resolver::iterator::tests::persistent_tcp_tc_is_bounded_and_iteration_uses_next_authority -- --exact --test-threads=1
cargo test --locked --all-features --bin rdns resolver::forwarder::tests::pooled_forwarder_rejects_persistent_tcp_tc_for_concurrent_queries -- --exact --test-threads=1
