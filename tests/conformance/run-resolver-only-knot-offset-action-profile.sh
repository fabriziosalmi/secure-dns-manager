#!/usr/bin/env bash
set -Eeuo pipefail

# Cover distinct DNS/TCP cut points and EOF/RST actions as ordered retries of
# one QNAME against the real resolver-only listener and digest-pinned Knot.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A Knot offset/action profile requires a clean source tree" >&2
  exit 2
fi
IMAGE_DIGEST="sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
LOG_DIR="${RDNS_LISTENER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-resolver-knot-offset-action-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

plans=(
  'request:0:eof,response:1:rst'
  'request:2:rst,response:4096:eof'
  'request:21:eof,response:32768:rst'
  'request:44:rst,response:58234:eof'
)
echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: all four exact mixed EOF/RST plans are applied in order to one QNAME and recover on connection 3 across UDP/TCP clients in three repeats at a 6 s deadline against the 58,233-byte DNS answer"

cells=0
for plan in "${plans[@]}"; do
  IFS=, read -r request_fault response_fault <<< "$plan"
  IFS=: read -r _ request_cut request_action <<< "$request_fault"
  IFS=: read -r _ response_cut response_action <<< "$response_fault"
  for transport in udp tcp; do
    for repeat in 1 2 3; do
      cells=$((cells + 1))
      safe_plan="${plan//[:,]/-}"
      log="$LOG_DIR/knot-6.5.1-${safe_plan}-${transport}-r${repeat}.log"
      echo "RUN peer=knot-6.5.1 plan=$plan transport=$transport timeout_ms=6000 repeat=$repeat"
      if ! env \
        RDNS_LISTENER_PEER=knot-6.5.1 \
        RDNS_LISTENER_ANSWER_COUNT=230 \
        RDNS_LISTENER_TXT_BYTES=240 \
        RDNS_LISTENER_FAULT_OWNERS=aaa \
        RDNS_LISTENER_FAULT_PLAN="$plan" \
        RDNS_LISTENER_FAULT_QNAME_PATTERNS=fault-aaa.test.,fault-aaa.test. \
        RDNS_LISTENER_FAULT_DELAY_MS=700 \
        RDNS_LISTENER_QUERY_TIMEOUT_MS=6000 \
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
      grep -Fq 'query_timeout_ms=6000' "$log"
      grep -Fq 'answer_count=230' "$log"
      grep -Fq 'txt_bytes=240' "$log"
      grep -Fq "fault_plan=$plan" "$log"
      grep -Fq 'fault_qname_patterns=fault-aaa.test.,fault-aaa.test.' "$log"
      [[ "$(grep -Fc "INJECTED direction=request cut=$request_cut action=$request_action " "$log")" == 1 ]]
      [[ "$(grep -Fc "INJECTED direction=response cut=$response_cut action=$response_action " "$log")" == 1 ]]
      request_event="$(grep -F 'INJECTED direction=request ' "$log")"
      response_event="$(grep -F 'INJECTED direction=response ' "$log")"
      [[ "$request_event" == *"qname=fault-aaa.test."* ]]
      [[ "$response_event" == *"qname=fault-aaa.test."* ]]
      # Recovery is on the connection after the last fault. The warm-up queries
      # before the faults can use more than one connection: idle upstream TCP
      # connections close after 10 s.
      last_fault_connection="$(grep -oE '^INJECTED .* connection=[0-9]+$' "$log" | tail -n 1 | sed 's/.*connection=//')"
      grep -Fq "RECOVERED after_faults=2 connection=$((last_fault_connection + 1))" "$log"
      grep -Fq "PASS fault-aaa.test $transport:" "$log"
      if [[ "$transport" == udp ]]; then control_transport=tcp; else control_transport=udp; fi
      grep -Fq "PASS resolver-mode UDP/TCP client recovery after 2 upstream TCP faults; $control_transport controls passed" "$log"
      digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
      echo "PASS peer=knot-6.5.1 plan=$plan transport=$transport repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

[[ "$cells" == 24 ]]
[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 24 Knot resolver-only offset/action cells; logs retained under $LOG_DIR"
