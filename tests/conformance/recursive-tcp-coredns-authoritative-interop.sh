#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise rDNS's iterative resolver as a DNS/TCP client against CoreDNS's
# authoritative file plugin. Large TXT RRsets force UDP TC and concurrent
# lookups share resolver-owned TCP pools.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/tests/conformance/interop-timeout-validation.sh"
validate_interop_timeout
case "${RDNS_COREDNS_AUTHORITY_VERSION:-1.15.0}" in
  1.10.1)
    COREDNS_IMAGE="rancher/mirrored-coredns-coredns:1.10.1"
    COREDNS_IMAGE_DIGEST="sha256:a11fafae1f8037cbbd66c5afa40ba2423936b72b4fd50a7034a7e8b955163594"
    EXPECTED_COREDNS_VERSION="CoreDNS-1.10.1"
    ;;
  1.15.0)
    COREDNS_IMAGE="coredns/coredns:1.15.0"
    COREDNS_IMAGE_DIGEST="sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26"
    EXPECTED_COREDNS_VERSION="CoreDNS-1.15.0"
    ;;
  *)
    echo "RDNS_COREDNS_AUTHORITY_VERSION must be 1.10.1 or 1.15.0" >&2
    exit 2
    ;;
esac
NAME="rdns-authoritative-coredns-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-authoritative-coredns.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
QUERY_COUNT="${RDNS_INTEROP_QUERY_COUNT:-2}"
if [[ ! "$QUERY_COUNT" =~ ^[0-9]+$ ]] || (( QUERY_COUNT < 2 || QUERY_COUNT > 26 )); then
  echo "RDNS_INTEROP_QUERY_COUNT must be in [2, 26]" >&2
  exit 2
fi
POOL_COUNT="${RDNS_INTEROP_POOL_COUNT:-1}"
EXPECT_PERSISTENT_TC="${RDNS_INTEROP_EXPECT_PERSISTENT_TC:-false}"
if [[ "$EXPECT_PERSISTENT_TC" != true && "$EXPECT_PERSISTENT_TC" != false ]]; then
  echo "RDNS_INTEROP_EXPECT_PERSISTENT_TC must be true or false" >&2
  exit 2
fi
if [[ ! "$POOL_COUNT" =~ ^[0-9]+$ ]] || (( POOL_COUNT < 1 || POOL_COUNT > QUERY_COUNT )); then
  echo "RDNS_INTEROP_POOL_COUNT must be in [1, RDNS_INTEROP_QUERY_COUNT]" >&2
  exit 2
fi
FAULT_PLAN="${RDNS_INTEROP_TCP_FAULT_PLAN:-}"
SIMULTANEOUS_FAULT_PLAN="${RDNS_INTEROP_TCP_SIMULTANEOUS_FAULT_PLAN:-}"
if [[ -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
  simultaneous_fault_count="$(awk -F, '{print NF}' <<< "$SIMULTANEOUS_FAULT_PLAN")"
  if [[ -n "$FAULT_PLAN" ]] || (( simultaneous_fault_count < 2 || simultaneous_fault_count > POOL_COUNT )); then
    echo "simultaneous fault plans require 2..POOL_COUNT entries and cannot combine with RDNS_INTEROP_TCP_FAULT_PLAN" >&2
    exit 2
  fi
fi
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
INTEROP_PORT="$PORT"
FAULT_PROXY_PID=""

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    if [[ -f "$WORK_DIR/fault-proxy.log" ]]; then
      cat "$WORK_DIR/fault-proxy.log" >&2
    fi
    docker logs "$NAME" 2>/dev/null || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  if [[ -n "$FAULT_PROXY_PID" ]]; then
    kill "$FAULT_PROXY_PID" >/dev/null 2>&1 || true
    wait "$FAULT_PROXY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

COREDNS_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$COREDNS_IMAGE")"
if [[ "$COREDNS_REPO_DIGESTS" != *"$COREDNS_IMAGE_DIGEST"* ]]; then
  echo "Cached CoreDNS image digest does not match the pinned authoritative test image" >&2
  echo "expected=$COREDNS_IMAGE_DIGEST actual=$COREDNS_REPO_DIGESTS" >&2
  exit 1
fi

python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import os
import sys

root = Path(sys.argv[1])
zone = [
    "$ORIGIN test.",
    "$TTL 60",
    "@ IN SOA ns.test. hostmaster.test. 2026102701 3600 900 604800 60",
    "@ IN NS ns.test.",
    "ns IN A 192.0.2.53",
]
rr_count = int(os.environ.get("RDNS_INTEROP_RR_COUNT", "8"))
if not 1 <= rr_count <= 245:
    raise SystemExit("RDNS_INTEROP_RR_COUNT must be in [1, 245]")
query_names = [f"large-{chr(ord('a') + index)}" for index in range(26)]
(root / "query-names.txt").write_text("\n".join(f"{name}.test" for name in query_names) + "\n")
for owner in query_names:
    for index in range(rr_count):
        txt_length = int(os.environ.get("RDNS_INTEROP_FINAL_TXT_BYTES", "54")) if rr_count == 245 and index == 244 else (255 if rr_count == 245 else 240)
        prefix = f"{index:03d}" if rr_count == 245 else str(index)
        value = prefix + "x" * (txt_length - len(prefix))
        zone.append(f'{owner} IN TXT "{value}"')
(root / "db.test").write_text("\n".join(zone) + "\n")
(root / "Corefile").write_text('''
test:53 {
  errors
  file /work/db.test test
}
''')
PY

docker run -d --rm --name "$NAME" \
  -p "127.0.0.1:${PORT}:53/udp" -p "127.0.0.1:${PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$COREDNS_IMAGE" -conf /work/Corefile >/dev/null
if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != true ]]; then
  echo "CoreDNS exited during authoritative startup" >&2
  docker logs "$NAME" >&2 || true
  exit 1
fi

for query_name in $(head -n "$QUERY_COUNT" "$WORK_DIR/query-names.txt"); do
  ready=0
  for _ in $(seq 1 30); do
    output="$(dig @127.0.0.1 -p "$PORT" "$query_name" TXT +bufsize=1232 +ignore +time=1 +tries=1 2>&1 || true)"
    if grep -Eq 'flags:.*\btc\b' <<< "$output"; then
      printf 'PASS CoreDNS authoritative file plugin returns UDP TC for %s at 1232-byte EDNS size\n' "$query_name"
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    printf '%s\n' "$output" >&2
    echo "CoreDNS did not return a truncated UDP response for $query_name" >&2
    exit 1
  fi
done

FAULT_DELAY_MS="${RDNS_INTEROP_TCP_FAULT_DELAY_MS:-0}"
if [[ -n "$FAULT_PLAN" || -n "$SIMULTANEOUS_FAULT_PLAN" || -n "${RDNS_INTEROP_TCP_FAULT_OFFSET:-}" ]]; then
  FAULT_ACTION="${RDNS_INTEROP_TCP_FAULT_ACTION:-rst}"
  if [[ -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
    FAULT_PROXY_ARGS=(--simultaneous-fault-plan "$SIMULTANEOUS_FAULT_PLAN")
  elif [[ -n "$FAULT_PLAN" ]]; then
    FAULT_PROXY_ARGS=(--fault-plan "$FAULT_PLAN")
  else
    FAULT_DIRECTION="${RDNS_INTEROP_TCP_FAULT_DIRECTION:-response}"
    FAULT_PROXY_ARGS=(
      --cut-offset "$RDNS_INTEROP_TCP_FAULT_OFFSET"
      --fault-direction "$FAULT_DIRECTION"
    )
  fi
  PROXY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-fault-proxy.py" \
    --listen-port "$PROXY_PORT" --upstream-port "$PORT" \
    --fault-action "$FAULT_ACTION" \
    --fault-delay-ms "$FAULT_DELAY_MS" \
    "${FAULT_PROXY_ARGS[@]}" \
    >"$WORK_DIR/fault-proxy.log" 2>&1 &
  FAULT_PROXY_PID=$!
  for _ in $(seq 1 50); do
    if grep -q '^READY ' "$WORK_DIR/fault-proxy.log"; then
      break
    fi
    if ! kill -0 "$FAULT_PROXY_PID" 2>/dev/null; then
      cat "$WORK_DIR/fault-proxy.log" >&2
      echo "TCP fault proxy exited before becoming ready" >&2
      exit 1
    fi
    sleep 0.1
  done
  grep -q '^READY ' "$WORK_DIR/fault-proxy.log" || {
    cat "$WORK_DIR/fault-proxy.log" >&2
    echo "TCP fault proxy did not become ready" >&2
    exit 1
  }
  INTEROP_PORT="$PROXY_PORT"
fi

echo "interop_query_count=$QUERY_COUNT"
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "expect_persistent_tc=$EXPECT_PERSISTENT_TC"
echo "fault_delay_ms=$FAULT_DELAY_MS"
echo "query_timeout_secs=$RDNS_INTEROP_QUERY_TIMEOUT_SECS"
echo "simultaneous_fault_plan=${SIMULTANEOUS_FAULT_PLAN:-none}"
echo "coredns_image=$COREDNS_IMAGE"
echo "coredns_image_digest=$COREDNS_IMAGE_DIGEST"
COREDNS_VERSION="$(docker exec "$NAME" /coredns -version 2>&1 | sed -n '1p')"
echo "coredns_version=$COREDNS_VERSION"
if [[ "$COREDNS_VERSION" != "$EXPECTED_COREDNS_VERSION" ]]; then
  echo "CoreDNS version mismatch: expected $EXPECTED_COREDNS_VERSION" >&2
  exit 1
fi
RDNS_INTEROP_QUERY_COUNT="$QUERY_COUNT" \
RDNS_INTEROP_POOL_COUNT="$POOL_COUNT" \
RDNS_INTEROP_SERVER="127.0.0.1:$INTEROP_PORT" \
RDNS_INTEROP_EXPECT_ANSWERS="${RDNS_INTEROP_RR_COUNT:-8}" \
RDNS_INTEROP_EXPECT_PERSISTENT_TC="$EXPECT_PERSISTENT_TC" \
RDNS_INTEROP_QUERY_TIMEOUT_SECS="$RDNS_INTEROP_QUERY_TIMEOUT_SECS" \
  cargo test --locked --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::iterator::tests::resolver_upstream_interop_retries_truncated_answers_over_shared_tcp \
  -- --ignored --exact --nocapture --test-threads=1

if [[ "$EXPECT_PERSISTENT_TC" == true ]]; then
  echo "PASS iterative resolver terminated $QUERY_COUNT CoreDNS-authoritative lookups after persistent UDP/TCP TC"
else
  echo "PASS iterative resolver completed $QUERY_COUNT concurrent CoreDNS-authoritative lookups over UDP-TC/TCP fallback"
fi
if [[ -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
  expected_faults="$(awk -F, '{print NF}' <<< "$SIMULTANEOUS_FAULT_PLAN")"
  actual_faults="$(grep -c '^INJECTED .* simultaneous=1 ' "$WORK_DIR/fault-proxy.log" || true)"
  [[ "$actual_faults" == "$expected_faults" ]]
  actual_connections="$(grep '^INJECTED .* simultaneous=1 ' "$WORK_DIR/fault-proxy.log" | sed -E 's/.* connection=([0-9]+)$/\1/' | sort -u | wc -l | tr -d ' ')"
  [[ "$actual_connections" == "$expected_faults" ]]
  IFS=',' read -r -a expected_plan <<< "$SIMULTANEOUS_FAULT_PLAN"
  expected_response_faults=0
  for item in "${expected_plan[@]}"; do
    direction="${item%%:*}"
    remainder="${item#*:}"
    cut="${remainder%%:*}"
    fault_action="$FAULT_ACTION"
    if [[ "$remainder" == *:* ]]; then
      fault_action="${remainder#*:}"
    fi
    [[ "$direction" != response ]] || expected_response_faults=$((expected_response_faults + 1))
    grep -q "INJECTED direction=${direction} cut=${cut} action=${fault_action} simultaneous=1 " "$WORK_DIR/fault-proxy.log"
  done
  if [[ -n "${RDNS_INTEROP_EXPECT_FRAME_BYTES:-}" ]] && (( expected_response_faults > 0 )); then
    grep '^INJECTED direction=response .* simultaneous=1 ' "$WORK_DIR/fault-proxy.log" \
      | grep -Fq "frame_bytes=${RDNS_INTEROP_EXPECT_FRAME_BYTES} "
  fi
  cat "$WORK_DIR/fault-proxy.log"
  echo "PASS resolver recovered $QUERY_COUNT concurrent CoreDNS-authoritative DNS queries after $expected_faults barrier-synchronized faults"
elif [[ -n "$FAULT_PLAN" ]]; then
  expected_faults="$(awk -F, '{print NF}' <<< "$FAULT_PLAN")"
  actual_faults="$(grep -c '^INJECTED ' "$WORK_DIR/fault-proxy.log")"
  [[ "$actual_faults" == "$expected_faults" ]]
  IFS=',' read -r -a expected_plan <<< "$FAULT_PLAN"
  for item in "${expected_plan[@]}"; do
    direction="${item%%:*}"
    remainder="${item#*:}"
    cut="${remainder%%:*}"
    fault_action="$FAULT_ACTION"
    if [[ "$remainder" == *:* ]]; then
      fault_action="${remainder#*:}"
    fi
    grep -q "INJECTED direction=${direction} cut=${cut} action=${fault_action} " "$WORK_DIR/fault-proxy.log"
  done
  grep -q "RECOVERED after_faults=${expected_faults} " "$WORK_DIR/fault-proxy.log"
  if [[ -n "${RDNS_INTEROP_EXPECT_FRAME_BYTES:-}" ]]; then
    [[ "$RDNS_INTEROP_EXPECT_FRAME_BYTES" =~ ^[0-9]+$ ]]
    (( RDNS_INTEROP_EXPECT_FRAME_BYTES >= 65000 && RDNS_INTEROP_EXPECT_FRAME_BYTES <= 65537 ))
    grep '^INJECTED direction=response ' "$WORK_DIR/fault-proxy.log" \
      | grep -Fq "frame_bytes=${RDNS_INTEROP_EXPECT_FRAME_BYTES} "
  fi
  cat "$WORK_DIR/fault-proxy.log"
  echo "PASS resolver recovered $QUERY_COUNT concurrent DNS queries after ${expected_faults} sequential TCP frame faults"
elif [[ -n "${RDNS_INTEROP_TCP_FAULT_OFFSET:-}" ]]; then
  grep -q "INJECTED direction=${FAULT_DIRECTION} cut=${RDNS_INTEROP_TCP_FAULT_OFFSET} action=${FAULT_ACTION} " \
    "$WORK_DIR/fault-proxy.log"
  grep -q 'RECOVERED after_faults=1' "$WORK_DIR/fault-proxy.log"
  cat "$WORK_DIR/fault-proxy.log"
  echo "PASS iterative resolver recovered $QUERY_COUNT concurrent CoreDNS-authoritative lookups after TCP frame fault"
fi
