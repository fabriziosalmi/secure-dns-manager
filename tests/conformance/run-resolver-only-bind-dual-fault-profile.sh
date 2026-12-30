#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the resolver-only listener's concurrent request/response fault
# recovery against digest-pinned BIND at three deadlines and both transports.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A BIND resolver-only profile requires a clean source tree" >&2
  exit 2
fi
IMAGE_DIGEST="sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
FAULT_PLAN='request:21:rst,response:16384:eof'
LOG_DIR="${RDNS_LISTENER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-resolver-bind-dual-fault-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: the QNAME-mapped request-RST and response-EOF schedule recovers four concurrent lookups over UDP and TCP at 3 s, 6 s, and 10 s, in three repeats per cell"

cells=0
for timeout_ms in 3000 6000 10000; do
  for transport in udp tcp; do
    for repeat in 1 2 3; do
      cells=$((cells + 1))
      log="$LOG_DIR/bind-9.20.30-dual-fault-${transport}-${timeout_ms}ms-r${repeat}.log"
      echo "RUN peer=bind-9.20.30 plan=$FAULT_PLAN transport=$transport timeout_ms=$timeout_ms repeat=$repeat"
      if ! env \
        RDNS_LISTENER_PEER=bind \
        RDNS_LISTENER_FAULT_PLAN="$FAULT_PLAN" \
        RDNS_LISTENER_FAULT_QNAME_PATTERNS=fault-aaa.test.,fault-bbb.test. \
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
      grep -Fq 'listener_peer=bind' "$log"
      grep -Fq "bind_image=internetsystemsconsortium/bind9@$IMAGE_DIGEST" "$log"
      grep -Fq 'bind_version=BIND 9.20.30' "$log"
      grep -Fq "query_timeout_ms=$timeout_ms" "$log"
      grep -Fq "fault_client_transport=$transport" "$log"
      grep -Fq "fault_plan=$FAULT_PLAN" "$log"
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
      if [[ "$transport" == udp ]]; then control_transport=tcp; else control_transport=udp; fi
      grep -Fq "PASS resolver-mode UDP/TCP client recovery after 2 upstream TCP faults; $control_transport controls passed" "$log"
      digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
      echo "PASS peer=bind-9.20.30 transport=$transport timeout_ms=$timeout_ms repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

[[ "$cells" == 18 ]]
[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 18 BIND resolver-only dual-fault cells; logs retained under $LOG_DIR"
