#!/usr/bin/env bash
set -Eeuo pipefail

# Run the shared TCP interoperability contract against the pinned official
# CoreDNS 1.15.0 release. The harness forwards only to local BIND.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COREDNS_IMAGE="coredns/coredns:1.15.0" \
COREDNS_IMAGE_DIGEST="sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26" \
EXPECTED_COREDNS_VERSION="CoreDNS-1.15.0" \
COREDNS_RUN_LABEL="coredns-stable" \
  exec "$SCRIPT_DIR/recursive-tcp-coredns-interop.sh" "$@"
