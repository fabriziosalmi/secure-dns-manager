#!/usr/bin/env bash
set -Eeuo pipefail

# Verify rDNS forwarding against the upstream-signed stable PowerDNS
# Recursor package, built for the host platform from the pinned multi-arch
# Debian base image. It forwards only test. to local BIND; no public DNS is
# used.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
source "$ROOT_DIR/tests/conformance/interop-timeout-validation.sh"
validate_interop_timeout
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
PDNS_IMAGE="rdns-powerdns-recursor-stable:5.4.9"
PDNS_BASE_DIGEST="sha256:4c25275446ca371766b8b093c696782eabce06263fccacb8d5d813b3dc44b308"
NAME="rdns-recursive-powerdns-$$"
NETWORK="$NAME-net"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-recursive-powerdns.XXXXXX")"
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
EXPECT_UPSTREAM_PERSISTENT_TC="${RDNS_INTEROP_EXPECT_UPSTREAM_PERSISTENT_TC:-false}"
if [[ "$EXPECT_UPSTREAM_PERSISTENT_TC" != true && "$EXPECT_UPSTREAM_PERSISTENT_TC" != false ]]; then
  echo "RDNS_INTEROP_EXPECT_UPSTREAM_PERSISTENT_TC must be true or false" >&2
  exit 2
fi
POWERDNS_TRACE_FAILS="${RDNS_INTEROP_POWERDNS_TRACE_FAILS:-false}"
if [[ "$POWERDNS_TRACE_FAILS" != true && "$POWERDNS_TRACE_FAILS" != false ]]; then
  echo "RDNS_INTEROP_POWERDNS_TRACE_FAILS must be true or false" >&2
  exit 2
fi
DNSTAP_OUTPUT="${RDNS_INTEROP_DNSTAP_OUTPUT:-}"
DNSTAP_SAVED=false
if [[ -n "$DNSTAP_OUTPUT" && "$DNSTAP_OUTPUT" != /* ]]; then
  echo "RDNS_INTEROP_DNSTAP_OUTPUT must be an absolute path" >&2
  exit 2
fi
if [[ -n "$DNSTAP_OUTPUT" ]]; then
  mkdir -p "$(dirname "$DNSTAP_OUTPUT")"
fi
BIND_MINIMAL_RESPONSES="${RDNS_INTEROP_BIND_MINIMAL_RESPONSES:-false}"
if [[ "$BIND_MINIMAL_RESPONSES" != true && "$BIND_MINIMAL_RESPONSES" != false ]]; then
  echo "RDNS_INTEROP_BIND_MINIMAL_RESPONSES must be true or false" >&2
  exit 2
fi
BIND_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
PDNS_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
INTEROP_PORT="$PDNS_PORT"
FAULT_PROXY_PID=""

cleanup() {
  local exit_code=$?
  trap - EXIT
  if [[ -n "$DNSTAP_OUTPUT" ]]; then
    if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME-bind" 2>/dev/null || true)" == true ]]; then
      docker stop "$NAME-bind" >/dev/null 2>&1 || true
    fi
    if [[ "$DNSTAP_SAVED" != true ]]; then
      save_dnstap || true
    fi
  fi
  if (( exit_code != 0 )); then
    if [[ -f "$WORK_DIR/fault-proxy.log" ]]; then
      cat "$WORK_DIR/fault-proxy.log" >&2
    fi
    docker logs "$NAME-pdns" 2>/dev/null || true
    docker logs "$NAME-bind" 2>/dev/null || true
  fi
  docker rm -f "$NAME-pdns" "$NAME-bind" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -n "$FAULT_PROXY_PID" ]]; then
    kill "$FAULT_PROXY_PID" >/dev/null 2>&1 || true
    wait "$FAULT_PROXY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}

save_dnstap() {
  [[ -n "$DNSTAP_OUTPUT" ]] || return 0
  local source_stream="$WORK_DIR/dnstap/pdns-upstream.fstrm"
  [[ -s "$source_stream" ]] || {
    echo "BIND dnstap output is missing or empty" >&2
    return 1
  }
  cp "$source_stream" "$DNSTAP_OUTPUT.fstrm"
  test -s "$DNSTAP_OUTPUT.fstrm" || {
    echo "BIND dnstap output is empty" >&2
    return 1
  }
  docker run --rm --platform linux/amd64 \
    -v "$(dirname "$DNSTAP_OUTPUT"):/capture:ro" \
    --entrypoint /usr/bin/dnstap-read "$BIND_IMAGE" \
    -x "/capture/$(basename "$DNSTAP_OUTPUT").fstrm" >"$DNSTAP_OUTPUT.txt"
  test -s "$DNSTAP_OUTPUT.txt" && test -s "$DNSTAP_OUTPUT.fstrm"
  echo "dnstap_text=$DNSTAP_OUTPUT.txt"
  echo "dnstap_text_sha256=$(shasum -a 256 "$DNSTAP_OUTPUT.txt" | awk '{print $1}')"
  echo "dnstap_stream=$DNSTAP_OUTPUT.fstrm"
  echo "dnstap_stream_sha256=$(shasum -a 256 "$DNSTAP_OUTPUT.fstrm" | awk '{print $1}')"
  DNSTAP_SAVED=true
}
trap cleanup EXIT

docker build --platform "$HOST_PLATFORM" -f "$ROOT_DIR/tests/conformance/powerdns-recursor-stable.Dockerfile" -t "$PDNS_IMAGE" "$ROOT_DIR"

if [[ -n "$DNSTAP_OUTPUT" ]]; then
  mkdir -p "$WORK_DIR/dnstap"
  chmod 0777 "$WORK_DIR/dnstap"
fi

python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import os
import sys

root = Path(sys.argv[1])
forward_zone_mode = os.environ.get("RDNS_INTEROP_FORWARD_ZONE_MODE", "iterative").strip().lower()
if forward_zone_mode not in {"iterative", "recursive"}:
    raise SystemExit("RDNS_INTEROP_FORWARD_ZONE_MODE must be iterative or recursive")
forward_zone_directive = {
    "iterative": "forward_zones",
    "recursive": "forward_zones_recurse",
}[forward_zone_mode]
trace_logging = "logging:\n  loglevel: 7\n  trace: fail\n" if os.environ.get("RDNS_INTEROP_POWERDNS_TRACE_FAILS") == "true" else ""
dnstap_config = '''
  dnstap-output file "/dnstap/pdns-upstream.fstrm";
  dnstap { all; };
''' if os.environ.get("RDNS_INTEROP_DNSTAP_OUTPUT") else ""
minimal_responses = "  minimal-responses yes;\n" if os.environ.get("RDNS_INTEROP_BIND_MINIMAL_RESPONSES") == "true" else ""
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
__DNSTAP_CONFIG__
__MINIMAL_RESPONSES__
};
zone "test" { type master; file "/work/db.test"; };
'''.replace("__DNSTAP_CONFIG__", dnstap_config).replace("__MINIMAL_RESPONSES__", minimal_responses))
(root / "recursor.conf.template").write_text(f'''
{trace_logging}
incoming:
  listen:
    - "0.0.0.0:5053"
  allow_from:
    - 0.0.0.0/0
dnssec:
  validation: off
outgoing:
  dont_query: []
recursor:
  security_poll_suffix: ""
  hint_file: no-refresh
  socket_dir: /tmp
  {forward_zone_directive}:
    - zone: test.
      forwarders:
        - BIND_IP
''')
PY

docker network create "$NETWORK" >/dev/null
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
template = (root / "recursor.conf.template").read_text()
(root / "recursor.conf").write_text(template.replace("BIND_IP", sys.argv[2]))
PY

docker run --platform "$HOST_PLATFORM" -d --name "$NAME-pdns" --network "$NETWORK" \
  -p "127.0.0.1:${PDNS_PORT}:5053/udp" -p "127.0.0.1:${PDNS_PORT}:5053/tcp" \
  -v "$WORK_DIR/recursor.conf:/etc/powerdns/recursor.conf:ro" \
  "$PDNS_IMAGE" >/dev/null
if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME-pdns")" != true ]]; then
  echo "PowerDNS Recursor exited during startup" >&2
  docker logs "$NAME-pdns" >&2 || true
  exit 1
fi

if [[ "$EXPECT_UPSTREAM_PERSISTENT_TC" == true || -n "$DNSTAP_OUTPUT" ]]; then
  if [[ "${RDNS_INTEROP_FORWARD_ZONE_MODE:-iterative}" != iterative \
      || "${RDNS_INTEROP_RR_COUNT:-8}" != 245 \
      ]]; then
    echo "PowerDNS boundary diagnosis requires forward_zones and 245 TXT records" >&2
    exit 2
  fi
  bind_tcp_output="$(dig @127.0.0.1 -p "$BIND_PORT" "large-a.test" TXT +tcp +norecurse +bufsize=1232 +noall +comments +time=2 +tries=1 2>&1 || true)"
  if ! grep -Eq 'status: NOERROR' <<< "$bind_tcp_output"; then
    printf '%s\n' "$bind_tcp_output" >&2
    echo "BIND did not return NOERROR over TCP for the oversized fixture" >&2
    exit 1
  fi
  if [[ "$EXPECT_UPSTREAM_PERSISTENT_TC" == true ]] \
      && ! grep -Eq 'flags:.*\btc\b' <<< "$bind_tcp_output"; then
    printf '%s\n' "$bind_tcp_output" >&2
    echo "BIND did not return the expected persistent TC response over TCP" >&2
    exit 1
  fi
  if [[ "$EXPECT_UPSTREAM_PERSISTENT_TC" == false ]] \
      && grep -Eq 'flags:.*\btc\b' <<< "$bind_tcp_output"; then
    printf '%s\n' "$bind_tcp_output" >&2
    echo "BIND returned TC over TCP for a profile expected to fit" >&2
    exit 1
  fi
  echo "--- Direct BIND TCP control ---"
  printf '%s\n' "$bind_tcp_output"
  if [[ -n "$DNSTAP_OUTPUT" ]]; then
    python3 - "$BIND_PORT" "$DNSTAP_OUTPUT.wire" "$EXPECT_UPSTREAM_PERSISTENT_TC" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
path = sys.argv[2]
expect_tc = sys.argv[3] == "true"
identifier = 0xD157
qname = b"".join(bytes([len(label)]) + label.encode() for label in ("large-a", "test")) + b"\0"
question = qname + struct.pack("!HH", 16, 1)
opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
query = struct.pack("!HHHHHH", identifier, 0, 1, 0, 0, 1) + question + opt
frame = struct.pack("!H", len(query)) + query

def read_exact(sock, size):
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise SystemExit(f"EOF after {len(chunks)} of {size} expected bytes")
        chunks.extend(part)
    return bytes(chunks)

with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
    sock.sendall(frame)
    response_length = struct.unpack("!H", read_exact(sock, 2))[0]
    response = read_exact(sock, response_length)
if len(response) < 12 or struct.unpack("!H", response[:2])[0] != identifier:
    raise SystemExit("invalid or mismatched DNS response")
flags = struct.unpack("!H", response[2:4])[0]
if not flags & 0x8000:
    raise SystemExit("upstream frame is not a DNS response")
if bool(flags & 0x0200) != expect_tc:
    raise SystemExit(f"wire TC flag does not match expected profile: flags=0x{flags:04x}")
open(path, "wb").write(response)
print(f"upstream_wire_dns_bytes={len(response)}")
print(f"upstream_wire_tcp_frame_bytes={len(response) + 2}")
print(f"upstream_wire_flags=0x{flags:04x}")
print(f"upstream_wire_tc={(flags >> 9) & 1}")
print(f"upstream_wire_rcode={flags & 0x000f}")
print(f"upstream_wire_counts={struct.unpack('!HHHH', response[4:12])}")
PY
    echo "upstream_wire_sha256=$(shasum -a 256 "$DNSTAP_OUTPUT.wire" | awk '{print $1}')"
  fi
  pdns_output=""
  ready=0
  for _ in $(seq 1 50); do
    if [[ "$EXPECT_UPSTREAM_PERSISTENT_TC" == true ]]; then
      pdns_output="$(dig @127.0.0.1 -p "$PDNS_PORT" "large-a.test" TXT +bufsize=1232 +ignore +noall +comments +time=1 +tries=1 2>&1 || true)"
      if grep -Eq 'status: SERVFAIL' <<< "$pdns_output" \
          && grep -Fq 'OPT=15:' <<< "$pdns_output" \
          && grep -Fq 'delegation test' <<< "$pdns_output"; then
        ready=1
        break
      fi
    else
      pdns_output="$(dig @127.0.0.1 -p "$PDNS_PORT" "large-a.test" TXT +bufsize=1232 +noall +comments +time=1 +tries=1 2>&1 || true)"
      if grep -Eq 'status: NOERROR' <<< "$pdns_output" \
          && ! grep -Eq 'flags:.*\btc\b' <<< "$pdns_output"; then
        ready=1
        break
      fi
    fi
    sleep 0.2
  done
  if [[ "$ready" != 1 ]]; then
    printf '%s\n' "$pdns_output" >&2
    echo "PowerDNS did not return the expected SERVFAIL/EDE 15 for the persistent-TC upstream response" >&2
    docker logs "$NAME-pdns" >&2 || true
    exit 1
  fi
  if [[ "$EXPECT_UPSTREAM_PERSISTENT_TC" == true ]]; then
    echo "PASS BIND returned NOERROR/TC over TCP and PowerDNS returned SERVFAIL/EDE 15 for persistent TC"
  else
    echo "PASS BIND and PowerDNS completed the forward_zones TCP fallback without TC"
  fi
  echo "powerdns_forward_zone_mode=iterative"
  echo "powerdns_image=$PDNS_IMAGE"
  echo "powerdns_version=$(docker exec "$NAME-pdns" pdns_recursor --version 2>&1 | head -1)"
  echo "bind_version=$(docker exec "$NAME-bind" named -V 2>&1 | head -1)"
  echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
  echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
  if [[ "$POWERDNS_TRACE_FAILS" == true ]]; then
    echo "--- PowerDNS fail trace ---"
    docker logs "$NAME-pdns" 2>&1
    echo "--- BIND authority log ---"
    docker logs "$NAME-bind" 2>&1
  fi
  if [[ -n "$DNSTAP_OUTPUT" ]]; then
    docker stop "$NAME-bind" >/dev/null
    save_dnstap
  fi
  exit 0
fi

for query_name in $(head -n "$QUERY_COUNT" "$WORK_DIR/query-names.txt"); do
  output=""
  ready=0
  for _ in $(seq 1 30); do
    output="$(dig @127.0.0.1 -p "$PDNS_PORT" "$query_name" TXT +bufsize=1232 +ignore +time=1 +tries=1 2>&1 || true)"
    if grep -Eq 'flags:.*\btc\b' <<< "$output"; then
      printf 'PASS PowerDNS Recursor returns UDP TC for %s at 1232-byte EDNS size\n' "$query_name"
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    printf '%s\n' "$output" >&2
    echo "PowerDNS Recursor did not return a truncated UDP response for $query_name" >&2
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
    --listen-port "$PROXY_PORT" --upstream-port "$PDNS_PORT" \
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
echo "fault_qname_pattern=${FAULT_QNAME_PATTERN:-*}"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "powerdns_image=$PDNS_IMAGE"
echo "powerdns_base_image=debian:trixie@$PDNS_BASE_DIGEST"
echo "powerdns_forward_zone_mode=${RDNS_INTEROP_FORWARD_ZONE_MODE:-iterative}"
echo "powerdns_image_id=$(docker image inspect --format '{{.Id}}' "$PDNS_IMAGE")"
echo "powerdns_image_arch=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$PDNS_IMAGE")"
PDNS_VERSION="$(docker exec "$NAME-pdns" pdns_recursor --version 2>&1 | head -1)"
echo "$PDNS_VERSION"
grep -Fq "PowerDNS Recursor 5.4.9" <<< "$PDNS_VERSION"
RDNS_INTEROP_QUERY_COUNT="$QUERY_COUNT" \
RDNS_INTEROP_POOL_COUNT="$POOL_COUNT" \
RDNS_INTEROP_SERVER="127.0.0.1:$INTEROP_PORT" \
RDNS_INTEROP_EXPECT_ANSWERS="${RDNS_INTEROP_RR_COUNT:-8}" \
RDNS_INTEROP_EXPECT_AA=false \
RDNS_INTEROP_RECURSIVE_UPSTREAM=true \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::iterator::tests::resolver_upstream_interop_retries_truncated_answers_over_shared_tcp \
  -- --ignored --exact --nocapture --test-threads=1

echo "PASS rDNS forwarder completed $QUERY_COUNT concurrent PowerDNS Recursor lookups over UDP-TC/TCP fallback"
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
  echo "PASS rDNS recovered $QUERY_COUNT concurrent PowerDNS Recursor lookups after TCP frame fault"
fi
