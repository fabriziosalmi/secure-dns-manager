#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the real resolver-only listener against digest-pinned Knot Resolver.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A Knot resolver-only profile requires a clean source tree" >&2
  exit 2
fi
IMAGE_DIGEST="sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
LOG_DIR="${RDNS_LISTENER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-resolver-knot-qname-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: start-request-RST and mid-response-EOF each pass UDP/TCP at a 10 s deadline in three repeats; each single faulted query retries and returns the complete 230-answer response"

for profile in request-rst-10s response-eof-10s; do
  case "$profile" in
    request-rst-10s)
      timeout_ms=10000
      fault_plan=request:21:rst
      qname_patterns=fault-aaa.test.
      expected_event='INJECTED direction=request cut=21 action=rst .*qname=fault-aaa\.test\.'
      ;;
    response-eof-10s)
      timeout_ms=10000
      fault_plan=response:16384:eof
      qname_patterns=fault-aaa.test.
      expected_event='INJECTED direction=response cut=16384 action=eof .*qname=fault-aaa\.test\.'
      ;;
  esac
  for transport in udp tcp; do
    for repeat in 1 2 3; do
      log="$LOG_DIR/knot-6.5.1-${profile}-${transport}-r${repeat}.log"
      echo "RUN peer=knot-6.5.1 profile=$profile transport=$transport timeout_ms=$timeout_ms repeat=$repeat"
      if ! env \
        RDNS_LISTENER_PEER=knot-6.5.1 \
        RDNS_LISTENER_ANSWER_COUNT=230 \
        RDNS_LISTENER_TXT_BYTES=240 \
        RDNS_LISTENER_FAULT_OWNERS=aaa \
        RDNS_LISTENER_FAULT_PLAN="$fault_plan" \
        RDNS_LISTENER_FAULT_QNAME_PATTERNS="$qname_patterns" \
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
      grep -Fq 'listener_peer=knot-6.5.1' "$log"
      grep -Fq "knot_image_digest=$IMAGE_DIGEST" "$log"
      grep -Fq 'knot_version=6.5.1' "$log"
      grep -Fq "query_timeout_ms=$timeout_ms" "$log"
      grep -Fq 'answer_count=230' "$log"
      grep -Fq 'txt_bytes=240' "$log"
      grep -Fq "fault_client_transport=$transport" "$log"
      grep -Fq "fault_plan=$fault_plan" "$log"
      [[ "$(grep -Ec "$expected_event" "$log")" == 1 ]]
      # Recovery is on the connection after the last fault. The warm-up queries
      # before the faults can use more than one connection: idle upstream TCP
      # connections close after 10 s.
      last_fault_connection="$(grep -oE '^INJECTED .* connection=[0-9]+$' "$log" | tail -n 1 | sed 's/.*connection=//')"
      grep -Fq "RECOVERED after_faults=1 connection=$((last_fault_connection + 1))" "$log"
      grep -Fq 'PASS resolver-mode UDP/TCP client recovery after 1 upstream TCP faults' "$log"
      digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
      echo "PASS peer=knot-6.5.1 profile=$profile transport=$transport timeout_ms=$timeout_ms repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 12 Knot resolver-only single-fault cells; live peer evidence is retained under $LOG_DIR"
