#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise two concurrent resolver queries with QNAME-bound request/response
# faults against Knot using a response size below its observed frame ceiling.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A Knot concurrent-fault profile requires a clean source tree" >&2
  exit 2
fi
IMAGE_DIGEST="sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
FAULT_PLAN='request:21:rst,response:16384:eof'
QNAME_PATTERNS='fault-aaa.test.,fault-bbb.test.'
LOG_DIR="${RDNS_LISTENER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-resolver-knot-concurrent-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: two concurrent queries faulted on distinct QNAMEs recover with the complete 230-answer 58,233-byte DNS response at 3 s, 6 s, and 10 s across UDP/TCP clients and three repeats"

cells=0
for timeout_ms in 3000 6000 10000; do
  for transport in udp tcp; do
    for repeat in 1 2 3; do
      cells=$((cells + 1))
      log="$LOG_DIR/knot-6.5.1-concurrent-${transport}-${timeout_ms}ms-r${repeat}.log"
      echo "RUN peer=knot-6.5.1 plan=$FAULT_PLAN qnames=$QNAME_PATTERNS transport=$transport timeout_ms=$timeout_ms repeat=$repeat"
      if ! env \
        RDNS_LISTENER_PEER=knot-6.5.1 \
        RDNS_LISTENER_ANSWER_COUNT=230 \
        RDNS_LISTENER_TXT_BYTES=240 \
        RDNS_LISTENER_FAULT_OWNERS='aaa bbb' \
        RDNS_LISTENER_FAULT_PLAN="$FAULT_PLAN" \
        RDNS_LISTENER_FAULT_QNAME_PATTERNS="$QNAME_PATTERNS" \
        RDNS_LISTENER_FAULT_DELAY_MS=700 \
        RDNS_LISTENER_QUERY_TIMEOUT_MS="$timeout_ms" \
        RDNS_LISTENER_FAULT_CLIENT_TRANSPORT="$transport" \
        bash "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame.sh" >"$log" 2>&1; then
        echo "FAIL log=$log" >&2
        tail -100 "$log" >&2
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
      grep -Fq 'fault_delay_ms=700' "$log"
      grep -Fq "fault_client_transport=$transport" "$log"
      grep -Fq "fault_plan=$FAULT_PLAN" "$log"
      grep -Fq "fault_qname_patterns=$QNAME_PATTERNS" "$log"
      [[ "$(grep -Fc 'INJECTED direction=request cut=21 action=rst ' "$log")" == 1 ]]
      [[ "$(grep -Fc 'INJECTED direction=response cut=16384 action=eof ' "$log")" == 1 ]]
      request_event="$(grep -F 'INJECTED direction=request ' "$log")"
      response_event="$(grep -F 'INJECTED direction=response ' "$log")"
      [[ "$request_event" == *'qname=fault-aaa.test.'* ]]
      [[ "$response_event" == *'qname=fault-bbb.test.'* ]]
      # Recovery is on the connection after the last fault. The warm-up queries
      # before the faults can use more than one connection: idle upstream TCP
      # connections close after 10 s.
      last_fault_connection="$(grep -oE '^INJECTED .* connection=[0-9]+$' "$log" | tail -n 1 | sed 's/.*connection=//')"
      grep -Fq "RECOVERED after_faults=2 connection=$((last_fault_connection + 1))" "$log"
      if [[ "$transport" == tcp ]]; then
        grep -Fq 'PASS fault-aaa.test tcp: bytes=58233 answers=230' "$log"
        grep -Fq 'PASS fault-bbb.test tcp: bytes=58233 answers=230' "$log"
      else
        grep -Fq 'PASS fault-aaa.test udp: bytes=1055 answers=4' "$log"
        grep -Fq 'PASS fault-bbb.test udp: bytes=1055 answers=4' "$log"
      fi
      if [[ "$transport" == udp ]]; then control_transport=tcp; else control_transport=udp; fi
      grep -Fq "PASS resolver-mode UDP/TCP client recovery after 2 upstream TCP faults; $control_transport controls passed" "$log"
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

[[ "$cells" == 18 ]]
[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 18 Knot resolver-only concurrent-fault cells; logs retained under $LOG_DIR"
