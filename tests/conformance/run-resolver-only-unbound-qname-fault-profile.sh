#!/usr/bin/env bash
set -Eeuo pipefail

# Reproduce the Unbound resolver-only listener fault matrix on a clean candidate.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A profile requires a clean source tree" >&2
  exit 2
fi
LOG_DIR="${RDNS_LISTENER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-resolver-unbound-qname-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: each client transport and deadline repeats the same request-RST/response-EOF schedule; both faults are observed on 65,504-byte upstream frames and four callers recover"

for transport in udp tcp; do
  for timeout_ms in 3000 6000; do
    for repeat in 1 2 3; do
      log="$LOG_DIR/unbound-1.26.2-${transport}-timeout${timeout_ms}-r${repeat}.log"
      echo "RUN peer=unbound-1.26.2 transport=$transport timeout_ms=$timeout_ms repeat=$repeat"
      if ! env \
        RDNS_LISTENER_PEER=unbound \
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
      grep -Fq 'listener_peer=unbound' "$log"
      grep -Fq 'listener_peer_logical_name=Unbound 1.26.2-0' "$log"
      grep -Fq 'unbound_image=madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb' "$log"
      grep -Fq "query_timeout_ms=$timeout_ms" "$log"
      grep -Fq "fault_client_transport=$transport" "$log"
      grep -Fq 'fault_plan=request:21:rst,response:16384:eof' "$log"
      grep -Fq 'INJECTED direction=request cut=21 action=rst ' "$log"
      grep -Fq 'INJECTED direction=response cut=16384 action=eof ' "$log"
      grep -Fq 'frame_bytes=65504' "$log"
      # Recovery is on the connection after the last fault. The warm-up queries
      # before the faults can use more than one connection: idle upstream TCP
      # connections close after 10 s.
      last_fault_connection="$(grep -oE '^INJECTED .* connection=[0-9]+$' "$log" | tail -n 1 | sed 's/.*connection=//')"
      grep -Fq "RECOVERED after_faults=2 connection=$((last_fault_connection + 1))" "$log"
      grep -Fq 'PASS resolver-mode UDP/TCP client recovery after 2 upstream TCP faults' "$log"
      digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
      echo "PASS peer=unbound-1.26.2 transport=$transport timeout_ms=$timeout_ms repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 12 Unbound resolver-only cells; live peer evidence is retained under $LOG_DIR"
