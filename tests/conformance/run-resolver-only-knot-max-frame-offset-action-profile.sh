#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise request/response EOF/RST offsets on the resolver-only listener with
# the largest legal upstream TCP frame and digest-pinned Knot Resolver.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A resolver-only Knot offset/action profile requires a clean source tree" >&2
  exit 2
fi

PEER_DIGEST="sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
MODE="${RDNS_RESOLVER_PROFILE_MODE:-resolver}"
case "$MODE" in resolver|both) ;; *) echo "RDNS_RESOLVER_PROFILE_MODE must be resolver or both" >&2; exit 2 ;; esac
TIMEOUT_MS="${RDNS_RESOLVER_PROFILE_TIMEOUT_MS:-6000}"
case "$TIMEOUT_MS" in 3000|6000|10000|15000|30000) ;; *) echo "RDNS_RESOLVER_PROFILE_TIMEOUT_MS must be 3000, 6000, 10000, 15000, or 30000" >&2; exit 2 ;; esac
LOG_DIR="${RDNS_RESOLVER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-resolver-knot-offset-action-${TIMEOUT_MS}-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"
REQUEST_FRAME_BYTES=45
RESPONSE_FRAME_BYTES=65504
plans=(
  'request:0:eof,response:1:rst'
  'request:1:rst,response:4096:eof'
  'request:21:eof,response:32752:rst'
  'request:44:rst,response:65503:eof'
)
TRANSPORTS="${RDNS_RESOLVER_PROFILE_TRANSPORTS:-udp tcp}"
transport_count=0
for transport in $TRANSPORTS; do
  case "$transport" in udp|tcp) ;; *) echo "RDNS_RESOLVER_PROFILE_TRANSPORTS accepts udp and/or tcp" >&2; exit 2 ;; esac
  transport_count=$((transport_count + 1))
done

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: all $(( ${#plans[@]} * 3 * transport_count )) selected cells pass at ${TIMEOUT_MS} ms in $MODE mode; four request/response EOF/RST plans x selected clients ($TRANSPORTS) x three repeats against digest-pinned Knot Resolver 6.5.1; response cuts exercise the 65,504-byte maximum TCP frame"

cells=0
failures=0
for plan in "${plans[@]}"; do
  safe_plan="${plan//[:,]/-}"
  IFS=, read -r request_fault response_fault <<< "$plan"
  IFS=: read -r _ request_cut request_action <<< "$request_fault"
  IFS=: read -r _ response_cut response_action <<< "$response_fault"
  for transport in $TRANSPORTS; do
    for repeat in 1 2 3; do
      cells=$((cells + 1))
      log="$LOG_DIR/${safe_plan}-${transport}-timeout${TIMEOUT_MS}-r${repeat}.log"
      echo "RUN plan=$plan transport=$transport timeout_ms=$TIMEOUT_MS repeat=$repeat"
      if ! env \
        RDNS_LISTENER_PEER=knot-6.5.1 \
        RDNS_LISTENER_MODE="$MODE" \
        RDNS_LISTENER_KNOT_IMAGE_DIGEST="$PEER_DIGEST" \
        RDNS_LISTENER_FINAL_TXT_BYTES=54 \
        RDNS_LISTENER_ANSWER_COUNT=245 \
        RDNS_LISTENER_TXT_BYTES=255 \
        RDNS_LISTENER_FAULT_OWNERS='aaa bbb ccc ddd' \
        RDNS_LISTENER_FAULT_PLAN="$plan" \
        RDNS_LISTENER_FAULT_DELAY_MS=700 \
        RDNS_LISTENER_QUERY_TIMEOUT_MS="$TIMEOUT_MS" \
        RDNS_LISTENER_FAULT_CLIENT_TRANSPORT="$transport" \
        bash "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame.sh" >"$log" 2>&1; then
        echo "FAIL log=$log" >&2
        tail -100 "$log" >&2
        digest="$(shasum -a 256 "$log" | awk '{print $1}')"
        echo "FAILURE plan=$plan transport=$transport repeat=$repeat log_sha256=$digest log=$log"
        failures=$((failures + 1))
        continue
      fi

      grep -Fq "source_commit=$SOURCE_COMMIT" "$log"
      grep -Fq 'working_tree_dirty=0' "$log"
      grep -Fq 'listener_peer=knot-6.5.1' "$log"
      grep -Fq "server_mode=$MODE" "$log"
      grep -Fq 'knot_version=6.5.1' "$log"
      grep -Fq "knot_image_digest=$PEER_DIGEST" "$log"
      grep -Fq "query_timeout_ms=$TIMEOUT_MS" "$log"
      grep -Fq "fault_client_transport=$transport" "$log"
      grep -Fq "fault_plan=$plan" "$log"
      [[ "$(grep -Fc "INJECTED direction=request cut=$request_cut action=$request_action " "$log")" == 1 ]]
      [[ "$(grep -Fc "INJECTED direction=response cut=$response_cut action=$response_action " "$log")" == 1 ]]
      grep -Fq "frame_bytes=$REQUEST_FRAME_BYTES" "$log"
      grep -Fq "frame_bytes=$RESPONSE_FRAME_BYTES" "$log"
      grep -Fq 'RECOVERED after_faults=2 ' "$log"
      grep -Fq "PASS $MODE-mode UDP/TCP client recovery after 2 upstream TCP faults" "$log"
      [[ "$(grep -Fc 'PASS fault-' "$log")" == 8 ]]

      digest="$(shasum -a 256 "$log" | awk '{print $1}')"
      echo "PASS plan=$plan transport=$transport repeat=$repeat log_sha256=$digest log=$log"
    done
  done
done

expected_cells=$(( ${#plans[@]} * 3 * transport_count ))
[[ "$cells" == "$expected_cells" ]]
[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
if [[ "$failures" != 0 ]]; then
  echo "FAIL $failures/$cells resolver-only Knot maximum-frame offset/action cells; logs retained under $LOG_DIR" >&2
  exit 1
fi
echo "PASS all $cells Knot maximum-frame offset/action cells in $MODE mode; logs retained under $LOG_DIR"
