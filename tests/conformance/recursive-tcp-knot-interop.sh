#!/usr/bin/env bash
set -Eeuo pipefail

# Verify rDNS's forwarding resolver against Knot Resolver. Knot forwards only
# test. to a local BIND authority; no public DNS is used.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/tests/conformance/interop-timeout-validation.sh"
validate_interop_timeout
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
KNOT_IMAGE="${RDNS_INTEROP_KNOT_IMAGE:-cznic/knot-resolver@sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f}"
KNOT_IMAGE_DIGEST="${RDNS_INTEROP_KNOT_IMAGE_DIGEST:-${KNOT_IMAGE##*@}}"
if [[ ! "$KNOT_IMAGE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "RDNS_INTEROP_KNOT_IMAGE_DIGEST must be a sha256 digest" >&2
  exit 2
fi
NAME="rdns-recursive-knot-$$"
NETWORK="$NAME-net"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-recursive-knot.XXXXXX")"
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
BIND_MINIMAL_RESPONSES="${RDNS_INTEROP_BIND_MINIMAL_RESPONSES:-false}"
if [[ "$BIND_MINIMAL_RESPONSES" != true && "$BIND_MINIMAL_RESPONSES" != false ]]; then
  echo "RDNS_INTEROP_BIND_MINIMAL_RESPONSES must be true or false" >&2
  exit 2
fi
KNOT_DEBUG="${RDNS_INTEROP_KNOT_DEBUG:-false}"
if [[ "$KNOT_DEBUG" != true && "$KNOT_DEBUG" != false ]]; then
  echo "RDNS_INTEROP_KNOT_DEBUG must be true or false" >&2
  exit 2
fi
DNSTAP_OUTPUT="${RDNS_INTEROP_DNSTAP_OUTPUT:-}"
if [[ -n "$DNSTAP_OUTPUT" && "$DNSTAP_OUTPUT" != /* ]]; then
  echo "RDNS_INTEROP_DNSTAP_OUTPUT must be an absolute path" >&2
  exit 2
fi
BIND_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
KNOT_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
INTEROP_PORT="$KNOT_PORT"
FAULT_PROXY_PID=""

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    if [[ -f "$WORK_DIR/fault-proxy.log" ]]; then
      cat "$WORK_DIR/fault-proxy.log" >&2
    fi
    docker logs "$NAME-knot" 2>/dev/null || true
    docker logs "$NAME-bind" 2>/dev/null || true
  fi
  if [[ -n "$DNSTAP_OUTPUT" ]]; then
    docker stop "$NAME-bind" >/dev/null 2>&1 || true
    if [[ -s "$WORK_DIR/dnstap/bind.fstrm" ]]; then
      cp "$WORK_DIR/dnstap/bind.fstrm" "$DNSTAP_OUTPUT.fstrm"
      docker run --rm --platform linux/amd64 \
        -v "$(dirname "$DNSTAP_OUTPUT"):/capture:ro" \
        --entrypoint /usr/bin/dnstap-read "$BIND_IMAGE" \
        -x "/capture/$(basename "$DNSTAP_OUTPUT").fstrm" >"$DNSTAP_OUTPUT.txt"
      echo "dnstap_text=$DNSTAP_OUTPUT.txt"
      echo "dnstap_stream=$DNSTAP_OUTPUT.fstrm"
      shasum -a 256 "$DNSTAP_OUTPUT.fstrm" "$DNSTAP_OUTPUT.txt"
    else
      echo "BIND dnstap stream missing or empty" >&2
    fi
  fi
  docker rm -f "$NAME-knot" "$NAME-bind" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -n "$FAULT_PROXY_PID" ]]; then
    kill "$FAULT_PROXY_PID" >/dev/null 2>&1 || true
    wait "$FAULT_PROXY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

KNOT_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$KNOT_IMAGE")"
if [[ "$KNOT_REPO_DIGESTS" != *"$KNOT_IMAGE_DIGEST"* ]]; then
  echo "Cached Knot Resolver image digest does not match the pinned test image" >&2
  echo "expected=$KNOT_IMAGE_DIGEST actual=$KNOT_REPO_DIGESTS" >&2
  exit 1
fi

python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import os
import sys

root = Path(sys.argv[1])
minimal_responses = "  minimal-responses yes;\n" if os.environ.get("RDNS_INTEROP_BIND_MINIMAL_RESPONSES") == "true" else ""
dnstap_config = '''
  dnstap-output file "/dnstap/bind.fstrm";
  dnstap { all; };
''' if os.environ.get("RDNS_INTEROP_DNSTAP_OUTPUT") else ""
knot_logging = '''
logging:
  level: debug
  groups: [iterat, resolv, plan, zoncut, primin, rules, policy, net, worker]
''' if os.environ.get("RDNS_INTEROP_KNOT_DEBUG") == "true" else ""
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
  no-case-compress { any; };
__DNSTAP_CONFIG__
__MINIMAL_RESPONSES__
};
zone "test" { type master; file "/work/db.test"; };
'''.replace("__DNSTAP_CONFIG__", dnstap_config).replace("__MINIMAL_RESPONSES__", minimal_responses))
(root / "config.yaml.template").write_text('''
__KNOT_LOGGING__
network:
  listen:
    - interface: 0.0.0.0@5053
forward:
  - subtree: test.
    servers: [BIND_IP]
    options:
      authoritative: true
      dnssec: false
'''.replace("__KNOT_LOGGING__", knot_logging))
PY

docker network create "$NETWORK" >/dev/null
if [[ -n "$DNSTAP_OUTPUT" ]]; then
  mkdir -p "$WORK_DIR/dnstap" "$(dirname "$DNSTAP_OUTPUT")"
  chmod 0777 "$WORK_DIR/dnstap"
fi
bind_volumes=(-v "$WORK_DIR:/work:ro")
if [[ -n "$DNSTAP_OUTPUT" ]]; then
  bind_volumes+=(-v "$WORK_DIR/dnstap:/dnstap:rw")
fi
docker run --platform linux/amd64 -d --rm --name "$NAME-bind" \
  --network "$NETWORK" \
  -p "127.0.0.1:${BIND_PORT}:53/udp" -p "127.0.0.1:${BIND_PORT}:53/tcp" \
  "${bind_volumes[@]}" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME-bind")"

python3 - "$WORK_DIR" "$BIND_IP" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
template = (root / "config.yaml.template").read_text()
(root / "config.yaml").write_text(template.replace("BIND_IP", sys.argv[2]))
PY

docker run -d --name "$NAME-knot" --network "$NETWORK" \
  -p "127.0.0.1:${KNOT_PORT}:5053/udp" -p "127.0.0.1:${KNOT_PORT}:5053/tcp" \
  -v "$WORK_DIR/config.yaml:/etc/knot-resolver/config.yaml:ro" \
  "$KNOT_IMAGE" >/dev/null
if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME-knot")" != true ]]; then
  echo "Knot Resolver exited during startup" >&2
  docker logs "$NAME-knot" >&2 || true
  exit 1
fi
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "knot_image=$KNOT_IMAGE"
echo "knot_image_digest=$KNOT_IMAGE_DIGEST"
echo "bind_minimal_responses=$BIND_MINIMAL_RESPONSES"
echo "knot_debug=$KNOT_DEBUG"
if [[ -n "${RDNS_INTEROP_EXPECT_BIND_DNS_BYTES:-}" ]]; then
  bind_output="$(dig @127.0.0.1 -p "$BIND_PORT" large-a.test TXT +tcp +norecurse +bufsize=1232 +noall +comments +stats +time=5 +tries=1 2>&1 || true)"
  printf '%s\n' "$bind_output"
  bind_dns_bytes="$(awk '/MSG SIZE.*rcvd:/ {print $NF}' <<< "$bind_output")"
  if [[ "$bind_dns_bytes" != "$RDNS_INTEROP_EXPECT_BIND_DNS_BYTES" ]] \
      || ! grep -Eq 'status: NOERROR' <<< "$bind_output" \
      || grep -Eq 'flags:.*\btc\b' <<< "$bind_output"; then
    echo "BIND direct TCP control did not return the expected complete DNS message" >&2
    exit 1
  fi
  echo "PASS BIND direct TCP control returned ${bind_dns_bytes}-octet complete DNS message"
fi
for query_name in $(head -n "$QUERY_COUNT" "$WORK_DIR/query-names.txt"); do
  output=""
  ready=0
  for _ in $(seq 1 30); do
    output="$(dig @127.0.0.1 -p "$KNOT_PORT" "$query_name" TXT +bufsize=1232 +ignore +time=1 +tries=1 2>&1 || true)"
    if grep -Eq 'flags:.*\btc\b' <<< "$output"; then
      printf 'PASS Knot Resolver returns UDP TC for %s at 1232-byte EDNS size\n' "$query_name"
      ready=1
      break
    fi
    if grep -Eq 'status: (NOERROR|SERVFAIL|NXDOMAIN|REFUSED)' <<< "$output"; then
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    printf '%s\n' "$output" >&2
    echo "Knot Resolver did not return a truncated UDP response for $query_name" >&2
    exit 1
  fi
done

FAULT_PLAN="${RDNS_INTEROP_TCP_FAULT_PLAN:-}"
SIMULTANEOUS_FAULT_PLAN="${RDNS_INTEROP_TCP_SIMULTANEOUS_FAULT_PLAN:-}"
FAULT_QNAME_PATTERN="${RDNS_INTEROP_TCP_FAULT_QNAME_PATTERN:-}"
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
  if [[ -n "$FAULT_QNAME_PATTERN" ]]; then
    FAULT_PROXY_ARGS+=(--fault-qname-pattern "$FAULT_QNAME_PATTERN")
  fi
  PROXY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-fault-proxy.py" \
    --listen-port "$PROXY_PORT" --upstream-port "$KNOT_PORT" \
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
echo "fault_qname_pattern=${FAULT_QNAME_PATTERN:-*}"
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "knot_image=$KNOT_IMAGE"
echo "knot_image_digest=$KNOT_IMAGE_DIGEST"
echo "knot_image_arch=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$KNOT_IMAGE")"
docker logs "$NAME-knot" 2>&1 | grep -m1 -E 'Knot Resolver|knot-resolver' || true
RDNS_INTEROP_QUERY_COUNT="$QUERY_COUNT" \
RDNS_INTEROP_POOL_COUNT="$POOL_COUNT" \
RDNS_INTEROP_SERVER="127.0.0.1:$INTEROP_PORT" \
RDNS_INTEROP_EXPECT_ANSWERS="${RDNS_INTEROP_RR_COUNT:-8}" \
RDNS_INTEROP_EXPECT_AA=false \
RDNS_INTEROP_RECURSIVE_UPSTREAM=true \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::iterator::tests::resolver_upstream_interop_retries_truncated_answers_over_shared_tcp \
  -- --ignored --exact --nocapture --test-threads=1

echo "PASS rDNS forwarder completed $QUERY_COUNT concurrent Knot Resolver lookups over UDP-TC/TCP fallback"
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
  echo "PASS rDNS recovered $QUERY_COUNT concurrent Knot Resolver lookups after TCP frame fault"
fi
