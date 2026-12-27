#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Independent RFC 6052 vectors for 192.0.2.34. Each profile starts isolated
# pinned BIND and rDNS containers through dns64-bind-interop.sh.
profiles=(
  '2001:db8::/32|2001:db8:c000:222::'
  '2001:db8:100::/40|2001:db8:1c0:2:22::'
  '2001:db8:1::/48|2001:db8:1:c000:2:2200::'
  '2001:db8:1:100::/56|2001:db8:1:1c0:0:222::'
  '2001:db8:1:2::/64|2001:db8:1:2:c0:2:2200:0'
  '2001:db8:64::/96|2001:db8:64::c000:222'
)

for profile in "${profiles[@]}"; do
  IFS='|' read -r prefix expected <<<"$profile"
  printf '\n=== RFC 6052 prefix %s => %s ===\n' "$prefix" "$expected"
  DNS64_PREFIX="$prefix" DNS64_EXPECTED_AAAA="$expected" \
    bash "$ROOT_DIR/tests/conformance/dns64-bind-interop.sh"
done

echo "All RFC 6052 prefix interoperability profiles passed."
