#!/usr/bin/env bash
# Runs the two WIRE-001 tests that a plain `cargo test` skips and prints one
# `PASS cargo-test <name>` line per passing test:
#   - the iterative resolver against a pinned BIND 9 authoritative server in
#     Docker (UDP TC, TCP fallback, one shared TCP pool), through
#     tests/conformance/recursive-tcp-bind-interop.sh;
#   - the process-wide limit of 1024 in-flight upstream TCP queries, which
#     must run alone because the limit is a process-wide semaphore.
# Exits non-zero on any failure or if either test did not run.
set -euo pipefail

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
log_dir=$(mktemp -d "${TMPDIR:-/tmp}/rdns-interop-test.XXXXXX")
trap 'rm -rf "$log_dir"' EXIT INT TERM

# The BIND harness reads these; a value left in the caller's environment
# would change what the test checks, so the suite always runs the defaults.
unset RDNS_INTEROP_QUERY_COUNT RDNS_INTEROP_POOL_COUNT RDNS_INTEROP_RR_COUNT \
  RDNS_INTEROP_EXPECT_PERSISTENT_TC RDNS_INTEROP_RECURSIVE_UPSTREAM \
  RDNS_INTEROP_TCP_FAULT_PLAN RDNS_INTEROP_TCP_SIMULTANEOUS_FAULT_PLAN \
  RDNS_INTEROP_QUERY_TIMEOUT_SECS RDNS_INTEROP_SERVER

interop=resolver::iterator::tests::resolver_upstream_interop_retries_truncated_answers_over_shared_tcp
limit=resolver::tcp_pool::tests::enforces_process_wide_in_flight_limit_across_pools

interop_status=0
bash "$repo_root/tests/conformance/recursive-tcp-bind-interop.sh" \
  >"$log_dir/interop.log" 2>&1 || interop_status=$?
limit_status=0
cargo test --manifest-path "$repo_root/Cargo.toml" --all-features --locked --bin rdns \
  "$limit" -- --ignored --exact --test-threads=1 >"$log_dir/limit.log" 2>&1 || limit_status=$?
cat "$log_dir/interop.log" "$log_dir/limit.log"

# Each part runs one test selected by its exact name. The test passed when
# the part exited 0, its log shows the test starting, and the run reports
# exactly one pass. `--nocapture` output can split `test <name> ... ok`.
status=0
check() {
  local name=$1 part_status=$2 log=$3
  if [[ "$part_status" == 0 ]] &&
    grep -Fq "test $name ... " "$log" &&
    grep -q '^test result: ok\. 1 passed; 0 failed' "$log"; then
    echo "PASS cargo-test $name"
  else
    echo "FAIL $name did not run and pass" >&2
    status=1
  fi
}
check "$interop" "$interop_status" "$log_dir/interop.log"
check "$limit" "$limit_status" "$log_dir/limit.log"
exit "$status"
