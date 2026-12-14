#!/usr/bin/env bash
set -Eeuo pipefail

# Reproduce the excluded Knot both-mode TCP fault profile on a clean candidate.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A profile requires a clean source tree" >&2
  exit 2
fi
LOG_DIR="${RDNS_BOTH_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-both-knot-qname-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: each selected QNAME receives exactly its mapped fault; all four callers recover after two upstream faults and the opposite-transport controls pass at 3000 ms and 6000 ms deadlines"

for transport in udp tcp; do
  for timeout_ms in 3000 6000; do
    for repeat in 1 2 3; do
      log="$LOG_DIR/knot-6.5.1-${transport}-timeout${timeout_ms}-r${repeat}.log"
      echo "RUN peer=knot-6.5.1 transport=$transport timeout_ms=$timeout_ms repeat=$repeat"
      if ! env \
        RDNS_BOTH_UPSTREAM_PEER=knot-6.5.1 \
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
      grep -Fq 'upstream_peer=knot-6.5.1' "$log"
      grep -Fq 'upstream_version=6.5.1' "$log"
      grep -Fq 'upstream_image_digest=sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f' "$log"
      grep -Fq "query_timeout_ms=$timeout_ms" "$log"
      grep -Fq 'fault_plan=request:21:rst,response:16384:eof' "$log"
      grep -Fq 'fault_qname_patterns=large-a.forward.test.,large-b.forward.test.' "$log"
      grep -Fq "PASS both-mode $transport clients recovered after 2 upstream TCP faults" "$log"
      [[ "$(grep -c 'INJECTED direction=request cut=21 action=rst .*qname=large-a.forward.test\.' "$log")" == 1 ]]
      [[ "$(grep -c 'INJECTED direction=response cut=16384 action=eof .*qname=large-b.forward.test\.' "$log")" == 1 ]]
      request_event="$(grep -F 'INJECTED direction=request ' "$log")"
      response_event="$(grep -F 'INJECTED direction=response ' "$log")"
      [[ "$request_event" == *'frame_bytes=51'* ]]
      [[ "$response_event" == *'frame_bytes=58241'* ]]
      grep -Fq "PASS large-a.forward.test tcp: bytes=58239 answers=230" "$log"
      grep -Fq "PASS large-b.forward.test tcp: bytes=58239 answers=230" "$log"
      digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
      echo "PASS peer=knot-6.5.1 transport=$transport timeout_ms=$timeout_ms repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 12 Knot combined-mode cells; live peer evidence is retained under $LOG_DIR"
