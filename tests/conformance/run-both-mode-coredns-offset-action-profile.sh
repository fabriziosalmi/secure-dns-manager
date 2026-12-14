#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise distinct request/response cuts and EOF/RST actions against the real
# combined-mode listener. Run only from a clean committed source revision.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "P0-A offset/action profile requires a clean source tree" >&2
  exit 2
fi
PEER="${RDNS_BOTH_UPSTREAM_PEER:-coredns-1.15.0}"
TIMEOUT_MS="${RDNS_BOTH_OFFSET_TIMEOUT_MS:-6000}"
case "$TIMEOUT_MS" in
  3000|6000|10000) ;;
  *) echo "RDNS_BOTH_OFFSET_TIMEOUT_MS must be 3000, 6000, or 10000" >&2; exit 2 ;;
esac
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
LOG_DIR="${RDNS_BOTH_OFFSET_LOG_DIR:-${TMPDIR:-/tmp}/p0-wire001-both-${PEER}-offset-action-${SOURCE_COMMIT:0:8}}"
mkdir -p "$LOG_DIR"

plans=(
  'request:0:eof,response:1:rst'
  'request:2:rst,response:4096:eof'
  'request:21:eof,response:32768:rst'
  'request:50:rst,response:62880:eof'
)

echo "source_commit=$SOURCE_COMMIT"
echo "peer=$PEER"
echo "log_dir=$LOG_DIR"
echo "timeout_ms=$TIMEOUT_MS"
echo "prediction: every plan passes over both client transports at the selected deadline; request and response faults remain mapped to their distinct QNAMEs and all four clients recover"

index=0
for plan in "${plans[@]}"; do
  IFS=, read -r request_fault response_fault <<< "$plan"
  IFS=: read -r _ request_cut request_action <<< "$request_fault"
  IFS=: read -r _ response_cut response_action <<< "$response_fault"
  for transport in udp tcp; do
    index=$((index + 1))
    safe_plan="${plan//[:,]/-}"
    log="$LOG_DIR/${PEER}-${safe_plan}-timeout${TIMEOUT_MS}-${transport}.log"
    echo "RUN peer=$PEER plan=$plan timeout_ms=$TIMEOUT_MS transport=$transport"
    if ! env \
      RDNS_BOTH_UPSTREAM_PEER="$PEER" \
      RDNS_BOTH_RR_COUNT=230 \
      RDNS_BOTH_TXT_BYTES=240 \
      RDNS_BOTH_FAULT_PLAN="$plan" \
      RDNS_BOTH_FAULT_QNAME_PATTERNS=large-a.forward.test.,large-b.forward.test. \
      RDNS_BOTH_FAULT_DELAY_MS=700 \
      RDNS_BOTH_QUERY_TIMEOUT_MS="$TIMEOUT_MS" \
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
    grep -Fq "fault_plan=$plan" "$log"
    grep -Fq "PASS both-mode $transport clients recovered after 2 upstream TCP faults" "$log"
    [[ "$(grep -Fc "INJECTED direction=request cut=$request_cut action=$request_action " "$log")" == 1 ]]
    [[ "$(grep -Fc "INJECTED direction=response cut=$response_cut action=$response_action " "$log")" == 1 ]]
    request_event="$(grep -F 'INJECTED direction=request ' "$log")"
    response_event="$(grep -F 'INJECTED direction=response ' "$log")"
    [[ "$request_event" == *"cut=$request_cut action=$request_action "* && "$request_event" == *"qname=large-a.forward.test."* ]]
    [[ "$response_event" == *"cut=$response_cut action=$response_action "* && "$response_event" == *"qname=large-b.forward.test."* ]]
    digest="$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
    echo "PASS peer=$PEER plan=$plan timeout_ms=$TIMEOUT_MS transport=$transport log_sha256=$digest log=$log"
  done
done

[[ "$index" == 8 ]]
[[ -z "$(git -C "$ROOT_DIR" status --porcelain)" ]] || {
  echo "source tree changed during the profile" >&2
  exit 1
}
echo "PASS all 8 $PEER both-mode offset/action cells; logs retained under $LOG_DIR"
