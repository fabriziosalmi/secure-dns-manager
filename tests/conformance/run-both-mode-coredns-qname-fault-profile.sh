#!/usr/bin/env bash
set -Eeuo pipefail

# Reproduce the both-mode CoreDNS release fault matrix on a clean candidate.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A profile requires a clean source tree" >&2
  exit 2
fi
PEER="${RDNS_BOTH_UPSTREAM_PEER:-coredns-1.15.0}"
case "$PEER" in
  coredns-1.10.1)
    EXPECTED_VERSION="CoreDNS-1.10.1"
    IMAGE_DIGEST="sha256:a11fafae1f8037cbbd66c5afa40ba2423936b72b4fd50a7034a7e8b955163594"
    ;;
  coredns-1.15.0)
    EXPECTED_VERSION="CoreDNS-1.15.0"
    IMAGE_DIGEST="sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26"
    ;;
  *) echo "RDNS_BOTH_UPSTREAM_PEER must be coredns-1.10.1 or coredns-1.15.0" >&2; exit 2 ;;
esac
LOG_DIR="${RDNS_BOTH_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-both-${PEER}-qname-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

echo "source_commit=$SOURCE_COMMIT"
echo "peer=$PEER"
echo "log_dir=$LOG_DIR"
echo "prediction: the pinned CoreDNS release passes UDP/TCP x 3/6-second deadlines x three repeats; each named query receives its mapped fault and all four callers recover"

for transport in udp tcp; do
  for timeout_ms in 3000 6000; do
    for repeat in 1 2 3; do
      log="$LOG_DIR/${PEER}-${transport}-timeout${timeout_ms}-r${repeat}.log"
      echo "RUN peer=$PEER transport=$transport timeout_ms=$timeout_ms repeat=$repeat"
      if ! env \
        RDNS_BOTH_UPSTREAM_PEER="$PEER" \
        RDNS_BOTH_RR_COUNT=230 \
        RDNS_BOTH_TXT_BYTES=240 \
        RDNS_BOTH_FAULT_PLAN=request:21:rst,response:16384:eof \
        RDNS_BOTH_FAULT_QNAME_PATTERNS=large-a.forward.test.,large-b.forward.test. \
        RDNS_BOTH_FAULT_DELAY_MS=700 \
        RDNS_BOTH_QUERY_TIMEOUT_MS="$timeout_ms" \
        RDNS_BOTH_FAULT_CLIENT_TRANSPORT="$transport" \
        bash "$ROOT_DIR/tests/conformance/both-mode-bind-interop.sh" >"$log" 2>&1; then
        echo "FAIL log=$log" >&2
        tail -80 "$log" >&2
        exit 1
      fi

      grep -Fq "source_commit=$SOURCE_COMMIT" "$log"
      grep -Fq 'working_tree_dirty=0' "$log"
      grep -Fq "upstream_peer=$PEER" "$log"
      grep -Fq "upstream_version=$EXPECTED_VERSION" "$log"
      grep -Fq "upstream_image_digest=$IMAGE_DIGEST" "$log"
      grep -Fq 'fault_plan=request:21:rst,response:16384:eof' "$log"
      grep -Fq 'fault_qname_patterns=large-a.forward.test.,large-b.forward.test.' "$log"
      grep -Fq "PASS both-mode $transport clients recovered after 2 upstream TCP faults" "$log"
      [[ "$(grep -c 'INJECTED direction=request cut=21 action=rst .*qname=large-a.forward.test\.' "$log")" == 1 ]]
      [[ "$(grep -c 'INJECTED direction=response cut=16384 action=eof .*qname=large-b.forward.test\.' "$log")" == 1 ]]
      digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
      echo "PASS peer=$PEER transport=$transport timeout_ms=$timeout_ms repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 12 $PEER both-mode cells; live peer evidence is retained under $LOG_DIR"
