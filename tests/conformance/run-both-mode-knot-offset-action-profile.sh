#!/usr/bin/env bash
set -Eeuo pipefail

# Cross exact request/response EOF/RST offsets through the real combined-mode
# listener, both client transports, and repeated isolated Knot Resolver runs.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A combined-mode Knot offset/action profile requires a clean source tree" >&2
  exit 2
fi

LOG_DIR="${RDNS_BOTH_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-both-knot-offset-action-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"
IMAGE_DIGEST="sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
ANSWER_BYTES=58239
RESPONSE_FRAME_BYTES=58241
plans=(
  'request:0:eof,response:1:rst'
  'request:2:rst,response:4096:eof'
  'request:21:eof,response:32768:rst'
  'request:44:rst,response:58240:eof'
)

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: all 24 cells pass at 6000 ms; four mapped mixed EOF/RST plans x UDP/TCP clients x three repeats against pinned Knot Resolver 6.5.1"

cells=0
for plan in "${plans[@]}"; do
  safe_plan="${plan//[:,]/-}"
  IFS=, read -r request_fault response_fault <<< "$plan"
  IFS=: read -r _ request_cut request_action <<< "$request_fault"
  IFS=: read -r _ response_cut response_action <<< "$response_fault"
  for transport in udp tcp; do
    for repeat in 1 2 3; do
      cells=$((cells + 1))
      log="$LOG_DIR/${safe_plan}-${transport}-r${repeat}.log"
      echo "RUN plan=$plan transport=$transport timeout_ms=6000 repeat=$repeat"
      if ! env \
        RDNS_BOTH_UPSTREAM_PEER=knot-6.5.1 \
        RDNS_BOTH_RR_COUNT=230 \
        RDNS_BOTH_TXT_BYTES=240 \
        RDNS_BOTH_FAULT_PLAN="$plan" \
        RDNS_BOTH_FAULT_QNAME_PATTERNS='large-a.forward.test.,large-b.forward.test.' \
        RDNS_BOTH_FAULT_DELAY_MS=700 \
        RDNS_BOTH_QUERY_TIMEOUT_MS=6000 \
        RDNS_BOTH_FAULT_CLIENT_TRANSPORT="$transport" \
        bash "$ROOT_DIR/tests/conformance/both-mode-bind-interop.sh" >"$log" 2>&1; then
        echo "FAIL log=$log" >&2
        tail -100 "$log" >&2
        exit 1
      fi

      grep -Fq "source_commit=$SOURCE_COMMIT" "$log"
      grep -Fq 'working_tree_dirty=0' "$log"
      grep -Fq 'upstream_peer=knot-6.5.1' "$log"
      grep -Fq 'upstream_version=6.5.1' "$log"
      grep -Fq "upstream_image_digest=$IMAGE_DIGEST" "$log"
      grep -Fq 'query_timeout_ms=6000' "$log"
      grep -Fq "fault_client_transport=$transport" "$log"
      grep -Fq "fault_plan=$plan" "$log"
      grep -Fq 'fault_qname_patterns=large-a.forward.test.,large-b.forward.test.' "$log"
      [[ "$(grep -Fc "INJECTED direction=request cut=$request_cut action=$request_action " "$log")" == 1 ]]
      [[ "$(grep -Fc "INJECTED direction=response cut=$response_cut action=$response_action " "$log")" == 1 ]]
      request_event="$(grep -F 'INJECTED direction=request ' "$log")"
      response_event="$(grep -F 'INJECTED direction=response ' "$log")"
      [[ "$request_event" == *'qname=large-a.forward.test.'*"frame_bytes=51"* ]]
      [[ "$response_event" == *"qname=large-b.forward.test."*"frame_bytes=$RESPONSE_FRAME_BYTES"* ]]
      # Recovery is on the connection after the last fault. The warm-up queries
      # before the faults can use more than one connection: idle upstream TCP
      # connections close after 10 s.
      last_fault_connection="$(grep -oE '^INJECTED .* connection=[0-9]+$' "$log" | tail -n 1 | sed 's/.*connection=//')"
      grep -Fq "RECOVERED after_faults=2 connection=$((last_fault_connection + 1))" "$log"
      grep -Fq "PASS both-mode $transport clients recovered after 2 upstream TCP faults" "$log"
      grep -Fq "PASS large-a.forward.test tcp: bytes=$ANSWER_BYTES answers=230" "$log"
      grep -Fq "PASS large-b.forward.test tcp: bytes=$ANSWER_BYTES answers=230" "$log"

      digest="$(shasum -a 256 "$log" | awk '{print $1}')"
      echo "PASS plan=$plan transport=$transport repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

[[ "$cells" == 24 ]]
[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 24 combined-mode Knot offset/action cells; logs retained under $LOG_DIR"
