#!/usr/bin/env bash
set -Eeuo pipefail

# Verify rDNS as a DNS/TCP client against Unbound's recursive resolver. The
# Unbound forward-zone is restricted to a local BIND authority; no public DNS
# is used. Oversized answers force UDP TC and then TCP on the client leg.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/tests/conformance/interop-timeout-validation.sh"
validate_interop_timeout
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="${RDNS_UNBOUND_IMAGE:-madnuttah/unbound:1.26.2-0}"
UNBOUND_IMAGE_DIGEST="${RDNS_UNBOUND_IMAGE_DIGEST:-sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb}"
NAME="rdns-recursive-unbound-$$"
NETWORK="$NAME-net"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-recursive-unbound.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
QUERY_COUNT="${RDNS_INTEROP_QUERY_COUNT:-2}"
if [[ ! "$QUERY_COUNT" =~ ^[0-9]+$ ]] || (( QUERY_COUNT < 2 || QUERY_COUNT > 26 )); then
  echo "RDNS_INTEROP_QUERY_COUNT must be in [2, 26]" >&2
  exit 2
fi
POOL_COUNT="${RDNS_INTEROP_POOL_COUNT:-1}"
if [[ ! "$POOL_COUNT" =~ ^[0-9]+$ ]] || (( POOL_COUNT < 1 || POOL_COUNT > QUERY_COUNT )); then
  echo "RDNS_INTEROP_POOL_COUNT must be in [1, RDNS_INTEROP_QUERY_COUNT]" >&2
  exit 2
fi
BIND_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
UNBOUND_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
INTEROP_PORT="$UNBOUND_PORT"
FAULT_PROXY_PID=""

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    if [[ -f "$WORK_DIR/fault-proxy.log" ]]; then
      cat "$WORK_DIR/fault-proxy.log" >&2
    fi
    docker logs "$NAME-unbound" 2>/dev/null || true
    docker logs "$NAME-bind" 2>/dev/null || true
  fi
  docker rm -f "$NAME-unbound" "$NAME-bind" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -n "$FAULT_PROXY_PID" ]]; then
    kill "$FAULT_PROXY_PID" >/dev/null 2>&1 || true
    wait "$FAULT_PROXY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

UNBOUND_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
if [[ "$UNBOUND_REPO_DIGESTS" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
  echo "Cached Unbound image digest does not match the pinned test image" >&2
  echo "expected=$UNBOUND_IMAGE_DIGEST actual=$UNBOUND_REPO_DIGESTS" >&2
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
(root / "named.conf").write_text('''
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  max-records-per-type 1000;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "test" { type master; file "/work/db.test"; };
''')
PY

docker network create "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$NAME-bind" \
  --network "$NETWORK" \
  -p "127.0.0.1:${BIND_PORT}:53/udp" -p "127.0.0.1:${BIND_PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME-bind")"
if [[ -n "${RDNS_INTEROP_EXPECT_BIND_FRAME_BYTES:-}" ]]; then
  docker exec "$NAME-bind" named-checkzone test /work/db.test
  direct_output="$(dig @127.0.0.1 -p "$BIND_PORT" large-a.test TXT +tcp +noall +stats +time=5 +tries=1 2>&1 || true)"
  echo "$direct_output"
  direct_frame_bytes="$(awk '/MSG SIZE.*rcvd:/ {print $NF}' <<< "$direct_output")"
  echo "bind_tcp_frame_bytes=$direct_frame_bytes"
  if [[ "$direct_frame_bytes" != "${RDNS_INTEROP_EXPECT_BIND_FRAME_BYTES:-65500}" ]]; then
    docker logs "$NAME-bind" >&2 || true
    exit 1
  fi
fi

cat > "$WORK_DIR/unbound.conf" <<EOF
server:
  directory: "/usr/local/unbound"
  username: ""
  chroot: ""
  interface: 0.0.0.0@5053
  do-ip4: yes
  do-ip6: no
  do-daemonize: no
  access-control: 0.0.0.0/0 allow
  local-zone: "test." nodefault
  hide-identity: yes
  hide-version: yes
  use-syslog: no
  verbosity: 1

forward-zone:
  name: "test."
  forward-addr: ${BIND_IP}@53
  forward-first: no
EOF
chmod 644 "$WORK_DIR/unbound.conf"

docker run -d --name "$NAME-unbound" \
  --network "$NETWORK" \
  -p "127.0.0.1:${UNBOUND_PORT}:5053/udp" -p "127.0.0.1:${UNBOUND_PORT}:5053/tcp" \
  -v "$WORK_DIR/unbound.conf:/usr/local/unbound/unbound.conf:ro" \
  "$UNBOUND_IMAGE" >/dev/null
if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME-unbound")" != true ]]; then
  echo "Unbound exited during startup" >&2
  docker logs "$NAME-unbound" >&2 || true
  exit 1
fi

FAULT_PLAN="${RDNS_INTEROP_TCP_FAULT_PLAN:-}"
SIMULTANEOUS_FAULT_PLAN="${RDNS_INTEROP_TCP_SIMULTANEOUS_FAULT_PLAN:-}"
if [[ -n "$FAULT_PLAN" || -n "$SIMULTANEOUS_FAULT_PLAN" || -n "${RDNS_INTEROP_TCP_FAULT_OFFSET:-}" ]]; then
  FAULT_ACTION="${RDNS_INTEROP_TCP_FAULT_ACTION:-rst}"
  FAULT_DELAY_MS="${RDNS_INTEROP_TCP_FAULT_DELAY_MS:-0}"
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
    --listen-port "$PROXY_PORT" --upstream-port "$UNBOUND_PORT" \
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

for query_name in $(head -n "$QUERY_COUNT" "$WORK_DIR/query-names.txt"); do
  output=""
  ready=0
  for _ in $(seq 1 30); do
    output="$(dig @127.0.0.1 -p "$UNBOUND_PORT" "$query_name" TXT +bufsize=1232 +ignore +time=1 +tries=1 2>&1 || true)"
    if grep -Eq 'flags:.*\btc\b' <<< "$output"; then
      printf 'PASS Unbound returns UDP TC for %s at 1232-byte EDNS size\n' "$query_name"
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    printf '%s\n' "$output" >&2
    echo "Unbound did not return a truncated UDP response for $query_name" >&2
    exit 1
  fi
done

echo "interop_query_count=$QUERY_COUNT"
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "unbound_image=$UNBOUND_IMAGE"
echo "unbound_image_digest=$UNBOUND_IMAGE_DIGEST"
echo "unbound_image_arch=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$UNBOUND_IMAGE")"
docker logs "$NAME-unbound" 2>&1 | grep -m1 -F 'start of service (unbound ' || true
RDNS_INTEROP_QUERY_COUNT="$QUERY_COUNT" \
RDNS_INTEROP_POOL_COUNT="$POOL_COUNT" \
RDNS_INTEROP_SERVER="127.0.0.1:$INTEROP_PORT" \
RDNS_INTEROP_EXPECT_ANSWERS="${RDNS_INTEROP_RR_COUNT:-8}" \
RDNS_INTEROP_EXPECT_AA=false \
RDNS_INTEROP_RECURSIVE_UPSTREAM=true \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::iterator::tests::resolver_upstream_interop_retries_truncated_answers_over_shared_tcp \
  -- --ignored --exact --nocapture --test-threads=1

echo "PASS rDNS forwarder completed $QUERY_COUNT concurrent Unbound lookups over UDP-TC/TCP fallback"
if [[ -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
  expected_faults="$(awk -F, '{print NF}' <<< "$SIMULTANEOUS_FAULT_PLAN")"
  actual_faults="$(grep -c '^INJECTED .* simultaneous=1 ' "$WORK_DIR/fault-proxy.log" || true)"
  if [[ "$actual_faults" != "$expected_faults" ]]; then
    echo "Expected $expected_faults simultaneous TCP faults; observed $actual_faults" >&2
    exit 1
  fi
  actual_connections="$(grep '^INJECTED .* simultaneous=1 ' "$WORK_DIR/fault-proxy.log" | sed -E 's/.* connection=([0-9]+)$/\1/' | sort -u | wc -l | tr -d ' ')"
  if [[ "$actual_connections" != "$expected_faults" ]]; then
    echo "Expected simultaneous faults on $expected_faults distinct TCP connections; observed $actual_connections" >&2
    exit 1
  fi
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
    if [[ "$direction" == response ]]; then
      expected_response_faults=$((expected_response_faults + 1))
    fi
    if ! grep -q "INJECTED direction=${direction} cut=${cut} action=${fault_action} simultaneous=1 " "$WORK_DIR/fault-proxy.log"; then
      echo "Missing simultaneous ${direction} fault at offset ${cut} (${fault_action})" >&2
      exit 1
    fi
  done
  if [[ -n "${RDNS_INTEROP_EXPECT_FRAME_BYTES:-}" ]] && (( expected_response_faults > 0 )); then
    if [[ ! "$RDNS_INTEROP_EXPECT_FRAME_BYTES" =~ ^[0-9]+$ ]] || (( RDNS_INTEROP_EXPECT_FRAME_BYTES < 65000 || RDNS_INTEROP_EXPECT_FRAME_BYTES > 65537 )); then
      echo "RDNS_INTEROP_EXPECT_FRAME_BYTES must be in [65000, 65537]" >&2
      exit 1
    fi
    actual_matching_frames="$(grep '^INJECTED direction=response .* simultaneous=1 ' "$WORK_DIR/fault-proxy.log" | grep -cF "frame_bytes=${RDNS_INTEROP_EXPECT_FRAME_BYTES} " || true)"
    if [[ "$actual_matching_frames" != "$expected_response_faults" ]]; then
      echo "Expected $expected_response_faults response frames of ${RDNS_INTEROP_EXPECT_FRAME_BYTES} bytes; observed $actual_matching_frames" >&2
      exit 1
    fi
  fi
  cat "$WORK_DIR/fault-proxy.log"
  echo "PASS resolver recovered $QUERY_COUNT concurrent DNS queries after $expected_faults barrier-synchronized faults"
elif [[ -n "$FAULT_PLAN" ]]; then
  expected_faults="$(awk -F, '{print NF}' <<< "$FAULT_PLAN")"
  actual_faults="$(grep -c '^INJECTED ' "$WORK_DIR/fault-proxy.log" || true)"
  if [[ "$actual_faults" != "$expected_faults" ]]; then
    echo "Expected $expected_faults sequential TCP faults; observed $actual_faults" >&2
    exit 1
  fi
  IFS=',' read -r -a expected_plan <<< "$FAULT_PLAN"
  expected_response_faults=0
  for item in "${expected_plan[@]}"; do
    direction="${item%%:*}"
    remainder="${item#*:}"
    cut="${remainder%%:*}"
    fault_action="$FAULT_ACTION"
    if [[ "$remainder" == *:* ]]; then
      fault_action="${remainder#*:}"
    fi
    if [[ "$direction" == response ]]; then
      expected_response_faults=$((expected_response_faults + 1))
    fi
    if ! grep -q "INJECTED direction=${direction} cut=${cut} action=${fault_action} " "$WORK_DIR/fault-proxy.log"; then
      echo "Missing ${direction} fault at offset ${cut} (${fault_action})" >&2
      exit 1
    fi
  done
  if ! grep -q "RECOVERED after_faults=${expected_faults} " "$WORK_DIR/fault-proxy.log"; then
    echo "TCP resolver did not recover after $expected_faults sequential faults" >&2
    exit 1
  fi
  if [[ -n "${RDNS_INTEROP_EXPECT_FRAME_BYTES:-}" ]] && (( expected_response_faults > 0 )); then
    if [[ ! "$RDNS_INTEROP_EXPECT_FRAME_BYTES" =~ ^[0-9]+$ ]] || (( RDNS_INTEROP_EXPECT_FRAME_BYTES < 65000 || RDNS_INTEROP_EXPECT_FRAME_BYTES > 65537 )); then
      echo "RDNS_INTEROP_EXPECT_FRAME_BYTES must be in [65000, 65537]" >&2
      exit 1
    fi
    actual_matching_frames="$(grep '^INJECTED direction=response ' "$WORK_DIR/fault-proxy.log" | grep -cF "frame_bytes=${RDNS_INTEROP_EXPECT_FRAME_BYTES} " || true)"
    if [[ "$actual_matching_frames" != "$expected_response_faults" ]]; then
      echo "Expected $expected_response_faults response frames of ${RDNS_INTEROP_EXPECT_FRAME_BYTES} bytes; observed $actual_matching_frames" >&2
      exit 1
    fi
  fi
  cat "$WORK_DIR/fault-proxy.log"
  echo "PASS resolver recovered $QUERY_COUNT concurrent DNS queries after ${expected_faults} sequential TCP frame faults"
elif [[ -n "${RDNS_INTEROP_TCP_FAULT_OFFSET:-}" ]]; then
  grep -q "INJECTED direction=${FAULT_DIRECTION} cut=${RDNS_INTEROP_TCP_FAULT_OFFSET} action=${FAULT_ACTION} " \
    "$WORK_DIR/fault-proxy.log"
  grep -q 'RECOVERED after_faults=1' "$WORK_DIR/fault-proxy.log"
  cat "$WORK_DIR/fault-proxy.log"
  echo "PASS rDNS recovered $QUERY_COUNT concurrent Unbound lookups after TCP frame fault"
fi
