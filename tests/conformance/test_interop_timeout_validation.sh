#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HELPER="$ROOT_DIR/tests/conformance/interop-timeout-validation.sh"

for value in 3 03 9 10 29 30; do
  RDNS_INTEROP_QUERY_TIMEOUT_SECS="$value" bash -c '
    source "$1"
    validate_interop_timeout
    [[ "$RDNS_INTEROP_QUERY_TIMEOUT_SECS" =~ ^(3|[4-9]|[12][0-9]|30)$ ]]
  ' _ "$HELPER"
done

env -u RDNS_INTEROP_QUERY_TIMEOUT_SECS bash -c '
  source "$1"
  validate_interop_timeout
  [[ "$RDNS_INTEROP_QUERY_TIMEOUT_SECS" == 3 ]]
' _ "$HELPER"

for value in 0 2 31 99 -1 3.5 abc 99999999999999999999; do
  if RDNS_INTEROP_QUERY_TIMEOUT_SECS="$value" bash -c '
    source "$1"
    validate_interop_timeout
  ' _ "$HELPER" >/dev/null 2>&1; then
    echo "unexpectedly accepted invalid timeout: $value" >&2
    exit 1
  fi
done

for profile in \
  recursive-tcp-bind-interop.sh \
  recursive-tcp-coredns-interop.sh \
  recursive-tcp-coredns-authoritative-interop.sh \
  recursive-tcp-knot-interop.sh \
  recursive-tcp-unbound-interop.sh \
  recursive-tcp-powerdns-interop.sh \
  recursive-tcp-powerdns-stable-interop.sh; do
  if output="$(RDNS_INTEROP_QUERY_TIMEOUT_SECS=2 bash "$ROOT_DIR/tests/conformance/$profile" 2>&1)"; then
    echo "$profile accepted an invalid 2-second timeout" >&2
    exit 1
  else
    result=$?
  fi
  if [[ "$result" != 2 || "$output" != *"must be an integer from 3 to 30 seconds"* ]]; then
    printf '%s failed to reject timeout before setup (exit=%s):\n%s\n' \
      "$profile" "$result" "$output" >&2
    exit 1
  fi
done

echo "PASS interop timeout preflight accepts only integer seconds in [3, 30]"
