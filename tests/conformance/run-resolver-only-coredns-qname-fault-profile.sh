#!/usr/bin/env bash
set -Eeuo pipefail

# Reproduce the resolver-only CoreDNS peer/version fault matrix on a clean candidate.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A profile requires a clean source tree" >&2
  exit 2
fi
LOG_DIR="${RDNS_LISTENER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-resolver-coredns-qname-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: both pinned CoreDNS releases pass UDP/TCP x 3/6-second deadlines x three repeats; each observes request RST and response EOF, recovers four callers, and passes listener controls"

for version in 1.10.1 1.15.0; do
  case "$version" in
    1.10.1) image_digest="sha256:a11fafae1f8037cbbd66c5afa40ba2423936b72b4fd50a7034a7e8b955163594" ;;
    1.15.0) image_digest="sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26" ;;
    *) echo "unsupported pinned CoreDNS version: $version" >&2; exit 2 ;;
  esac

  for transport in udp tcp; do
    for timeout_ms in 3000 6000; do
      for repeat in 1 2 3; do
        log="$LOG_DIR/coredns-${version}-${transport}-timeout${timeout_ms}-r${repeat}.log"
        echo "RUN peer=coredns-${version} transport=$transport timeout_ms=$timeout_ms repeat=$repeat"
        if ! env \
          RDNS_LISTENER_PEER="coredns-${version}" \
          RDNS_LISTENER_FINAL_TXT_BYTES=54 \
          RDNS_LISTENER_FAULT_PLAN=request:21:rst,response:16384:eof \
          RDNS_LISTENER_FAULT_DELAY_MS=700 \
          RDNS_LISTENER_QUERY_TIMEOUT_MS="$timeout_ms" \
          RDNS_LISTENER_FAULT_CLIENT_TRANSPORT="$transport" \
          bash "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame.sh" >"$log" 2>&1; then
          echo "FAIL log=$log" >&2
          tail -80 "$log" >&2
          exit 1
        fi

        grep -Fq "source_commit=$SOURCE_COMMIT" "$log"
        grep -Fq 'working_tree_dirty=0' "$log"
        grep -Fq "listener_peer=coredns-${version}" "$log"
        grep -Fq "coredns_version=CoreDNS-${version}" "$log"
        grep -Fq "coredns_image_digest=$image_digest" "$log"
        grep -Fq "query_timeout_ms=$timeout_ms" "$log"
        grep -Fq "fault_client_transport=$transport" "$log"
        grep -Fq 'fault_plan=request:21:rst,response:16384:eof' "$log"
        grep -Fq 'INJECTED direction=request cut=21 action=rst ' "$log"
        grep -Fq 'INJECTED direction=response cut=16384 action=eof ' "$log"
        grep -Fq 'RECOVERED after_faults=2 connection=' "$log"
        grep -Fq 'PASS resolver-mode UDP/TCP client recovery after 2 upstream TCP faults' "$log"
        digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
        echo "PASS peer=coredns-${version} transport=$transport timeout_ms=$timeout_ms repeat=$repeat log_sha256=$digest log=$log"
      done
    done
  done
done

[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 24 CoreDNS resolver-only cells; live peer evidence is retained under $LOG_DIR"
