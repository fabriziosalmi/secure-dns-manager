#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the combined listener with UDP clients and maximum-frame upstream
# EOF/RST faults against digest-pinned Unbound.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A combined-mode Unbound UDP offset/action profile requires a clean source tree" >&2
  exit 2
fi

PEER_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
TIMEOUT_MS="${RDNS_RESOLVER_PROFILE_TIMEOUT_MS:-3000}"
case "$TIMEOUT_MS" in 3000|6000|10000|15000|30000) ;; *) echo "RDNS_RESOLVER_PROFILE_TIMEOUT_MS must be 3000, 6000, 10000, 15000, or 30000" >&2; exit 2 ;; esac
LOG_DIR="${RDNS_RESOLVER_MATRIX_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-both-unbound-udp-offset-action-${TIMEOUT_MS}-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"
REQUEST_FRAME_BYTES=45
RESPONSE_FRAME_BYTES=65504
plans=(
  'request:0:eof,response:1:rst'
  'request:1:rst,response:4096:eof'
  'request:21:eof,response:32752:rst'
  'request:44:rst,response:65503:eof'
)

echo "source_commit=$SOURCE_COMMIT"
echo "log_dir=$LOG_DIR"
echo "prediction: all 12 cells pass in both mode with UDP clients at ${TIMEOUT_MS} ms; four request/response EOF/RST plans x three repeats against digest-pinned Unbound 1.26.2"

cells=0
failures=0
for plan in "${plans[@]}"; do
  safe_plan="${plan//[:,]/-}"
  IFS=, read -r request_fault response_fault <<< "$plan"
  IFS=: read -r _ request_cut request_action <<< "$request_fault"
  IFS=: read -r _ response_cut response_action <<< "$response_fault"
  for repeat in 1 2 3; do
    cells=$((cells + 1))
    log="$LOG_DIR/${safe_plan}-udp-timeout${TIMEOUT_MS}-r${repeat}.log"
    echo "RUN plan=$plan transport=udp timeout_ms=$TIMEOUT_MS repeat=$repeat"
    if ! env \
      RDNS_LISTENER_PEER=unbound \
      RDNS_LISTENER_MODE=both \
      RDNS_LISTENER_UNBOUND_IMAGE_DIGEST="$PEER_DIGEST" \
      RDNS_LISTENER_FINAL_TXT_BYTES=54 \
      RDNS_LISTENER_ANSWER_COUNT=245 \
      RDNS_LISTENER_TXT_BYTES=255 \
      RDNS_LISTENER_FAULT_OWNERS='aaa bbb ccc ddd' \
      RDNS_LISTENER_FAULT_PLAN="$plan" \
      RDNS_LISTENER_FAULT_DELAY_MS=700 \
      RDNS_LISTENER_QUERY_TIMEOUT_MS="$TIMEOUT_MS" \
      RDNS_LISTENER_FAULT_CLIENT_TRANSPORT=udp \
      bash "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame.sh" >"$log" 2>&1; then
      echo "FAIL log=$log" >&2
      tail -100 "$log" >&2
      digest="$(shasum -a 256 "$log" | awk '{print $1}')"
      echo "FAILURE plan=$plan repeat=$repeat log_sha256=$digest log=$log"
      failures=$((failures + 1))
      continue
    fi

    grep -Fq "source_commit=$SOURCE_COMMIT" "$log"
    grep -Fq 'working_tree_dirty=0' "$log"
    grep -Fq 'listener_peer=unbound' "$log"
    grep -Fq 'server_mode=both' "$log"
    grep -Eq '^unbound_version=.*unbound 1\.26\.2\)\.$' "$log"
    grep -Fq "unbound_image=madnuttah/unbound:1.26.2-0@$PEER_DIGEST" "$log"
    grep -Fq "query_timeout_ms=$TIMEOUT_MS" "$log"
    grep -Fq 'fault_client_transport=udp' "$log"
    grep -Fq "fault_plan=$plan" "$log"
    [[ "$(grep -Fc "INJECTED direction=request cut=$request_cut action=$request_action " "$log")" == 1 ]]
    [[ "$(grep -Fc "INJECTED direction=response cut=$response_cut action=$response_action " "$log")" == 1 ]]
    grep -Fq "frame_bytes=$REQUEST_FRAME_BYTES" "$log"
    grep -Fq "frame_bytes=$RESPONSE_FRAME_BYTES" "$log"
    grep -Fq 'RECOVERED after_faults=2 ' "$log"
    grep -Fq 'PASS both-mode UDP/TCP client recovery after 2 upstream TCP faults' "$log"
    [[ "$(grep -Fc 'PASS fault-' "$log")" == 8 ]]

    digest="$(shasum -a 256 "$log" | awk '{print $1}')"
    echo "PASS plan=$plan transport=udp repeat=$repeat log_sha256=$digest log=$log"
  done
done

[[ "$cells" == 12 ]]
[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
if [[ "$failures" != 0 ]]; then
  echo "FAIL $failures/$cells combined-mode Unbound UDP maximum-frame offset/action cells; logs retained under $LOG_DIR" >&2
  exit 1
fi
echo "PASS all $cells combined-mode Unbound UDP maximum-frame offset/action cells; logs retained under $LOG_DIR"
