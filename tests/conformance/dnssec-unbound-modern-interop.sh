#!/usr/bin/env bash
set -Eeuo pipefail

# Independently validate ECDSA signatures in a modern mixed-algorithm zone.
# Legacy RSA/SHA-1 and NSEC3-only signatures are exercised by the main gate;
# EdDSA is currently validated in isolated fixtures because Unbound 1.26.2
# fails when Ed25519 is mixed with signatures from other algorithms.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RDNS_DNSSEC_ALGORITHMS="${RDNS_DNSSEC_ALGORITHMS:-8 10 13 14 15 16}" \
RDNS_UNBOUND_ALGORITHMS="${RDNS_UNBOUND_ALGORITHMS:-13 14}" \
  exec bash "$ROOT_DIR/tests/conformance/dnssec-authoritative-interop.sh"
