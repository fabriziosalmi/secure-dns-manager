#!/usr/bin/env bash
set -Eeuo pipefail

# Verify that `both` mode serves its own authoritative zone and resolves a
# separate forwarded zone over both client-facing UDP and TCP.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UPSTREAM_PEER="${RDNS_BOTH_UPSTREAM_PEER:-bind}"
ANSWER_COUNT="${RDNS_BOTH_RR_COUNT:-245}"
TXT_BYTES="${RDNS_BOTH_TXT_BYTES:-255}"
EXPECTED_FRAME_BYTES="${RDNS_BOTH_EXPECTED_FRAME_BYTES:-65535}"
ALLOW_SHORT_TCP_FRAME="false"
case "$UPSTREAM_PEER" in
  bind)
    UPSTREAM_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
    UPSTREAM_IMAGE_DIGEST="sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
    EXPECTED_UPSTREAM_VERSION="BIND 9.20.30"
    ;;
  coredns-1.10.1)
    UPSTREAM_IMAGE="rancher/mirrored-coredns-coredns:1.10.1"
    UPSTREAM_IMAGE_DIGEST="sha256:a11fafae1f8037cbbd66c5afa40ba2423936b72b4fd50a7034a7e8b955163594"
    EXPECTED_UPSTREAM_VERSION="CoreDNS-1.10.1"
    [[ -n "${RDNS_BOTH_RR_COUNT:-}" ]] || ANSWER_COUNT=230
    [[ -n "${RDNS_BOTH_TXT_BYTES:-}" ]] || TXT_BYTES=240
    ALLOW_SHORT_TCP_FRAME="true"
    ;;
  coredns-1.15.0)
    UPSTREAM_IMAGE="coredns/coredns:1.15.0"
    UPSTREAM_IMAGE_DIGEST="sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26"
    EXPECTED_UPSTREAM_VERSION="CoreDNS-1.15.0"
    [[ -n "${RDNS_BOTH_RR_COUNT:-}" ]] || ANSWER_COUNT=230
    [[ -n "${RDNS_BOTH_TXT_BYTES:-}" ]] || TXT_BYTES=240
    ALLOW_SHORT_TCP_FRAME="true"
    ;;
  unbound-1.26.1)
    UPSTREAM_IMAGE="madnuttah/unbound:1.26.1-0"
    UPSTREAM_IMAGE_DIGEST="sha256:112a6cb171515457bd37ad43cd033044401f383d720e9c525d2982c9e16af5f3"
    EXPECTED_UPSTREAM_VERSION="Version 1.26.1"
    UPSTREAM_KIND="unbound"
    ;;
  unbound-1.26.2)
    UPSTREAM_IMAGE="madnuttah/unbound:1.26.2-0"
    UPSTREAM_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
    EXPECTED_UPSTREAM_VERSION="Version 1.26.2"
    UPSTREAM_KIND="unbound"
    ;;
  knot-6.5.1)
    UPSTREAM_IMAGE="cznic/knot-resolver@sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
    UPSTREAM_IMAGE_DIGEST="sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
    EXPECTED_UPSTREAM_VERSION="6.5.1"
    UPSTREAM_KIND="knot"
    [[ -n "${RDNS_BOTH_RR_COUNT:-}" ]] || ANSWER_COUNT=230
    [[ -n "${RDNS_BOTH_TXT_BYTES:-}" ]] || TXT_BYTES=240
    ALLOW_SHORT_TCP_FRAME="true"
    ;;
  powerdns-5.4.9)
    UPSTREAM_IMAGE="rdns-powerdns-recursor-stable:5.4.9"
    UPSTREAM_IMAGE_DIGEST="local-build"
    UPSTREAM_BUILD_BASE_DIGEST="sha256:4c25275446ca371766b8b093c696782eabce06263fccacb8d5d813b3dc44b308"
    EXPECTED_UPSTREAM_VERSION="PowerDNS Recursor 5.4.9"
    UPSTREAM_KIND="powerdns"
    # Recursor may return the complete answer RRset below the fixture's cap.
    ALLOW_SHORT_TCP_FRAME="true"
    ;;
  *)
    echo "RDNS_BOTH_UPSTREAM_PEER must be bind, coredns-1.10.1, coredns-1.15.0, unbound-1.26.1, unbound-1.26.2, knot-6.5.1, or powerdns-5.4.9" >&2
    exit 2
    ;;
esac
[[ "$ANSWER_COUNT" =~ ^[0-9]+$ ]] && (( ANSWER_COUNT >= 1 && ANSWER_COUNT <= 245 )) || {
  echo "RDNS_BOTH_RR_COUNT must be in [1, 245]" >&2
  exit 2
}
[[ "$TXT_BYTES" =~ ^[0-9]+$ ]] && (( TXT_BYTES >= 1 && TXT_BYTES <= 255 )) || {
  echo "RDNS_BOTH_TXT_BYTES must be in [1, 255]" >&2
  exit 2
}
NAME="rdns-both-mode-bind-$$"
NETWORK="$NAME-net"
UPSTREAM_KIND="${UPSTREAM_KIND:-authoritative}"
AUTH_NAME="$NAME"
if [[ "$UPSTREAM_KIND" == unbound ]]; then AUTH_NAME="$NAME-bind"; fi
if [[ "$UPSTREAM_KIND" == knot ]]; then AUTH_NAME="$NAME-bind"; fi
if [[ "$UPSTREAM_KIND" == powerdns ]]; then AUTH_NAME="$NAME-bind"; fi
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-both-mode-bind.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
SERVER_PID=""
FAULT_PROXY_PID=""
FAULT_PLAN="${RDNS_BOTH_FAULT_PLAN:-}"
SIMULTANEOUS_FAULT_PLAN="${RDNS_BOTH_SIMULTANEOUS_FAULT_PLAN:-}"
FAULT_DELAY_MS="${RDNS_BOTH_FAULT_DELAY_MS:-1000}"
FAULT_QNAME_PATTERN="${RDNS_BOTH_FAULT_QNAME_PATTERN:-}"
FAULT_QNAME_PATTERNS="${RDNS_BOTH_FAULT_QNAME_PATTERNS:-}"
FAULT_CLIENT_TRANSPORT="${RDNS_BOTH_FAULT_CLIENT_TRANSPORT:-udp}"
QUERY_TIMEOUT_MS="${RDNS_BOTH_QUERY_TIMEOUT_MS:-0}"
FINAL_TXT_BYTES="${RDNS_BOTH_FINAL_TXT_BYTES:-81}"
PROBE_ARGS=(--expected-frame-bytes "$EXPECTED_FRAME_BYTES" --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
if [[ "$ALLOW_SHORT_TCP_FRAME" == true ]]; then
  PROBE_ARGS+=(--allow-short-tcp-frame)
fi
[[ "$FAULT_CLIENT_TRANSPORT" == udp || "$FAULT_CLIENT_TRANSPORT" == tcp ]] || {
  echo "RDNS_BOTH_FAULT_CLIENT_TRANSPORT must be udp or tcp" >&2
  exit 2
}
[[ -z "$FAULT_PLAN" || -z "$SIMULTANEOUS_FAULT_PLAN" ]] || {
  echo "set only one of RDNS_BOTH_FAULT_PLAN or RDNS_BOTH_SIMULTANEOUS_FAULT_PLAN" >&2
  exit 2
}
[[ -z "$FAULT_QNAME_PATTERN" || -z "$FAULT_QNAME_PATTERNS" ]] || {
  echo "set only one of RDNS_BOTH_FAULT_QNAME_PATTERN or RDNS_BOTH_FAULT_QNAME_PATTERNS" >&2
  exit 2
}
read -r BIND_PORT RDNS_PORT PEER_PORT < <(python3 - <<'PY'
import socket
ports = []
for _ in range(3):
    while True:
        tcp = socket.socket()
        tcp.bind(("127.0.0.1", 0))
        port = tcp.getsockname()[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind(("127.0.0.1", port))
        except OSError:
            tcp.close()
            udp.close()
            continue
        if port in ports:
            tcp.close()
            udp.close()
            continue
        ports.append(port)
        tcp.close()
        break
print(*ports)
PY
)

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    [[ -z "$SERVER_PID" ]] || cat "$WORK_DIR/rdns.log" >&2 2>/dev/null || true
    [[ -z "$FAULT_PROXY_PID" ]] || cat "$WORK_DIR/fault-proxy.log" >&2 2>/dev/null || true
    cp -R "$WORK_DIR" "/private/tmp/p0-wire001-both-mode-failure-$$" 2>/dev/null || true
    docker logs "$NAME" >&2 2>/dev/null || true
    if [[ "$AUTH_NAME" != "$NAME" ]]; then docker logs "$AUTH_NAME" >&2 2>/dev/null || true; fi
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [[ -n "$FAULT_PROXY_PID" ]]; then
    kill "$FAULT_PROXY_PID" >/dev/null 2>&1 || true
    wait "$FAULT_PROXY_PID" 2>/dev/null || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  if [[ "$AUTH_NAME" != "$NAME" ]]; then docker rm -f "$AUTH_NAME" >/dev/null 2>&1 || true; fi
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR/zones"
RDNS_BOTH_RR_COUNT="$ANSWER_COUNT" RDNS_BOTH_TXT_BYTES="$TXT_BYTES" \
RDNS_BOTH_FINAL_TXT_BYTES="$FINAL_TXT_BYTES" \
python3 - "$WORK_DIR/forward.test.zone" <<'PY'
from pathlib import Path
import os
import sys
zone = [
    "$ORIGIN forward.test.", "$TTL 60",
    "@ IN SOA ns.forward.test. hostmaster.forward.test. 2026103001 3600 900 604800 60",
    "@ IN NS ns.forward.test.", "ns IN A 192.0.2.53", "host IN A 192.0.2.80",
]
answer_count = int(os.environ.get("RDNS_BOTH_RR_COUNT", "245"))
for owner in "abcde":
    for index in range(answer_count):
        txt_bytes = int(os.environ.get("RDNS_BOTH_TXT_BYTES", "255"))
        length = int(os.environ.get("RDNS_BOTH_FINAL_TXT_BYTES", "81")) if answer_count == 245 and index == 244 else txt_bytes
        value = f"{index:03d}" + "x" * (length - 3)
        zone.append(f'large-{owner} IN TXT "{value}"')
Path(sys.argv[1]).write_text("\n".join(zone) + "\n")
PY
cat > "$WORK_DIR/named.conf" <<'CONFIG'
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
zone "forward.test" { type master; file "/work/forward.test.zone"; };
CONFIG
cat > "$WORK_DIR/Corefile" <<'COREFILE'
forward.test:53 {
  errors
  file /work/forward.test.zone forward.test
}
COREFILE
cat > "$WORK_DIR/zones/auth.test.zone" <<'ZONE'
$ORIGIN auth.test.
$TTL 60
@ IN SOA ns.auth.test. hostmaster.auth.test. 2026103001 3600 900 604800 60
@ IN NS ns.auth.test.
ns IN A 192.0.2.54
local IN A 192.0.2.81
ZONE
if [[ "$UPSTREAM_KIND" == unbound ]]; then
  docker network create "$NETWORK" >/dev/null
  FORWARDER_PORT="$PEER_PORT"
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
  hide-identity: yes
  hide-version: yes
  use-syslog: no
  verbosity: 1
  local-zone: "test." nodefault

forward-zone:
  name: "."
  forward-addr: __BIND_IP__@53
  forward-first: no
EOF
  chmod 644 "$WORK_DIR/unbound.conf"
elif [[ "$UPSTREAM_KIND" == knot ]]; then
  docker network create "$NETWORK" >/dev/null
  FORWARDER_PORT="$PEER_PORT"
  cat > "$WORK_DIR/config.yaml" <<'EOF'
network:
  listen:
    - interface: 0.0.0.0@5053
forward:
  - subtree: test.
    servers: [__BIND_IP__]
    options:
      authoritative: true
      dnssec: false
EOF
elif [[ "$UPSTREAM_KIND" == powerdns ]]; then
  docker network create "$NETWORK" >/dev/null
  FORWARDER_PORT="$PEER_PORT"
  cat > "$WORK_DIR/recursor.conf.template" <<'EOF'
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
  forward_zones:
    - zone: test.
      forwarders:
        - BIND_IP
EOF
else
  FORWARDER_PORT="$BIND_PORT"
fi
UPSTREAM_PORT="$FORWARDER_PORT"
if [[ -n "$FAULT_PLAN" || -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
  PROXY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  proxy_args=(--listen-port "$PROXY_PORT" --upstream-port "$UPSTREAM_PORT"
    --fault-delay-ms "$FAULT_DELAY_MS")
  if [[ -n "$FAULT_PLAN" ]]; then
    proxy_args+=(--fault-plan "$FAULT_PLAN")
  else
    proxy_args+=(--simultaneous-fault-plan "$SIMULTANEOUS_FAULT_PLAN")
  fi
  if [[ -n "$FAULT_QNAME_PATTERN" ]]; then
    proxy_args+=(--fault-qname-pattern "$FAULT_QNAME_PATTERN")
  fi
  if [[ -n "$FAULT_QNAME_PATTERNS" ]]; then
    proxy_args+=(--fault-qname-patterns "$FAULT_QNAME_PATTERNS")
  fi
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-fault-proxy.py" \
    "${proxy_args[@]}" \
    > "$WORK_DIR/fault-proxy.log" 2>&1 &
  FAULT_PROXY_PID=$!
  proxy_ready=0
  for _ in $(seq 1 50); do
    if grep -q '^READY ' "$WORK_DIR/fault-proxy.log"; then proxy_ready=1; break; fi
    if ! kill -0 "$FAULT_PROXY_PID" 2>/dev/null; then cat "$WORK_DIR/fault-proxy.log" >&2; exit 1; fi
    sleep 0.1
  done
  [[ "$proxy_ready" == 1 ]] || { cat "$WORK_DIR/fault-proxy.log" >&2; echo "TCP fault proxy did not become ready" >&2; exit 1; }
  FORWARDER_PORT="$PROXY_PORT"
fi
cat > "$WORK_DIR/rdns.toml" <<EOF
[server]
mode = "both"
pidfile = "$WORK_DIR/rdns.pid"
[listeners]
udp = ["127.0.0.1:$RDNS_PORT"]
tcp = ["127.0.0.1:$RDNS_PORT"]
[resolver]
forwarders = ["127.0.0.1:$FORWARDER_PORT"]
dnssec = false
qname_minimization = false
query_timeout_ms = $QUERY_TIMEOUT_MS
[authoritative]
source = "zone-files"
directory = "$WORK_DIR/zones"
[control]
socket = "$WORK_DIR/control.sock"
[logging]
level = "info"
format = "text"
[security]
sandbox = false
[edns]
# The upstream answer is sized to the 65,535-byte TCP limit for a query
# without cookies; a client cookie makes the peer add a server cookie and
# truncate. This harness tests framing, not cookies.
cookies_enabled = false
EOF

if [[ "$UPSTREAM_KIND" == powerdns ]]; then
  docker build --platform "$HOST_PLATFORM" \
    -f "$ROOT_DIR/tests/conformance/powerdns-recursor-stable.Dockerfile" \
    -t "$UPSTREAM_IMAGE" "$ROOT_DIR"
else
  UPSTREAM_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UPSTREAM_IMAGE")"
  [[ "$UPSTREAM_REPO_DIGESTS" == *"$UPSTREAM_IMAGE_DIGEST"* ]] || {
    echo "Cached upstream image digest does not match the pinned test peer" >&2
    echo "expected=$UPSTREAM_IMAGE_DIGEST actual=$UPSTREAM_REPO_DIGESTS" >&2
    exit 1
  }
fi
if [[ "$UPSTREAM_KIND" == unbound ]]; then
  docker run --platform linux/amd64 -d --rm --name "$AUTH_NAME" \
    --network "$NETWORK" \
    -p "127.0.0.1:$BIND_PORT:53/udp" -p "127.0.0.1:$BIND_PORT:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
  BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$AUTH_NAME")"
  [[ -n "$BIND_IP" ]] || { echo "could not determine BIND container address" >&2; exit 1; }
  sed "s/__BIND_IP__/$BIND_IP/" "$WORK_DIR/unbound.conf" > "$WORK_DIR/unbound.conf.tmp"
  mv "$WORK_DIR/unbound.conf.tmp" "$WORK_DIR/unbound.conf"
  bind_ready=0
  for _ in $(seq 1 50); do
    response="$(dig @127.0.0.1 -p "$BIND_PORT" host.forward.test A +norecurse +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
    if grep -q '192.0.2.80' <<< "$response"; then bind_ready=1; break; fi
    sleep 0.2
  done
  [[ "$bind_ready" == 1 ]] || { docker logs "$AUTH_NAME" >&2; printf '%s\n' "$response" >&2; echo "BIND authority did not load the local forward zone" >&2; exit 1; }
  docker run -d --rm --name "$NAME" \
    --network "$NETWORK" \
    -p "127.0.0.1:$PEER_PORT:5053/udp" -p "127.0.0.1:$PEER_PORT:5053/tcp" \
    -v "$WORK_DIR/unbound.conf:/usr/local/unbound/unbound.conf:ro" \
    "$UPSTREAM_IMAGE" >/dev/null
  UPSTREAM_VERSION="$(docker exec "$NAME" unbound -V 2>&1 | sed -n '1p')"
  unbound_ready=0
  for _ in $(seq 1 50); do
    response="$(dig @127.0.0.1 -p "$PEER_PORT" host.forward.test A +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
    if grep -q '192.0.2.80' <<< "$response"; then unbound_ready=1; break; fi
    sleep 0.2
  done
  [[ "$unbound_ready" == 1 ]] || {
    docker logs "$NAME" >&2 || true
    printf '%s\n' "$response" >&2
    echo "Unbound did not resolve the local forward zone" >&2
    exit 1
  }
elif [[ "$UPSTREAM_KIND" == knot ]]; then
  docker run --platform linux/amd64 -d --rm --name "$AUTH_NAME" \
    --network "$NETWORK" \
    -p "127.0.0.1:$BIND_PORT:53/udp" -p "127.0.0.1:$BIND_PORT:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
  BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$AUTH_NAME")"
  [[ -n "$BIND_IP" ]] || { echo "could not determine BIND container address" >&2; exit 1; }
  sed "s/__BIND_IP__/$BIND_IP/" "$WORK_DIR/config.yaml" > "$WORK_DIR/config.yaml.tmp"
  mv "$WORK_DIR/config.yaml.tmp" "$WORK_DIR/config.yaml"
  bind_ready=0
  for _ in $(seq 1 50); do
    response="$(dig @127.0.0.1 -p "$BIND_PORT" host.forward.test A +norecurse +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
    if grep -q '192.0.2.80' <<< "$response"; then bind_ready=1; break; fi
    sleep 0.2
  done
  [[ "$bind_ready" == 1 ]] || { docker logs "$AUTH_NAME" >&2; printf '%s\n' "$response" >&2; echo "BIND authority did not load the local forward zone" >&2; exit 1; }
  docker run -d --rm --name "$NAME" --network "$NETWORK" \
    -p "127.0.0.1:$PEER_PORT:5053/udp" -p "127.0.0.1:$PEER_PORT:5053/tcp" \
    -v "$WORK_DIR/config.yaml:/etc/knot-resolver/config.yaml:ro" \
    "$UPSTREAM_IMAGE" >/dev/null
  UPSTREAM_VERSION="$(docker exec "$NAME" /usr/bin/knot-resolver --version 2>&1 | sed -n '1p')"
  knot_ready=0
  for _ in $(seq 1 50); do
    response="$(dig @127.0.0.1 -p "$PEER_PORT" host.forward.test A +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
    if grep -q '192.0.2.80' <<< "$response"; then knot_ready=1; break; fi
    sleep 0.2
  done
  [[ "$knot_ready" == 1 ]] || { docker logs "$NAME" >&2; printf '%s\n' "$response" >&2; echo "Knot Resolver did not resolve the local forward zone" >&2; exit 1; }
elif [[ "$UPSTREAM_KIND" == powerdns ]]; then
  docker run --platform linux/amd64 -d --rm --name "$AUTH_NAME" \
    --network "$NETWORK" \
    -p "127.0.0.1:$BIND_PORT:53/udp" -p "127.0.0.1:$BIND_PORT:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
  BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$AUTH_NAME")"
  [[ -n "$BIND_IP" ]] || { echo "could not determine BIND container address" >&2; exit 1; }
  sed "s/BIND_IP/$BIND_IP/g" "$WORK_DIR/recursor.conf.template" > "$WORK_DIR/recursor.conf"
  bind_ready=0
  for _ in $(seq 1 50); do
    response="$(dig @127.0.0.1 -p "$BIND_PORT" host.forward.test A +norecurse +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
    if grep -q '192.0.2.80' <<< "$response"; then bind_ready=1; break; fi
    sleep 0.2
  done
  [[ "$bind_ready" == 1 ]] || { docker logs "$AUTH_NAME" >&2; printf '%s\n' "$response" >&2; echo "BIND authority did not load the local forward zone" >&2; exit 1; }
  docker run --platform "$HOST_PLATFORM" -d --rm --name "$NAME" --network "$NETWORK" \
    -p "127.0.0.1:$PEER_PORT:5053/udp" -p "127.0.0.1:$PEER_PORT:5053/tcp" \
    -v "$WORK_DIR/recursor.conf:/etc/powerdns/recursor.conf:ro" \
    "$UPSTREAM_IMAGE" >/dev/null
  UPSTREAM_VERSION="$(docker exec "$NAME" pdns_recursor --version 2>&1 | sed -n '1p')"
  powerdns_ready=0
  for _ in $(seq 1 50); do
    response="$(dig @127.0.0.1 -p "$PEER_PORT" host.forward.test A +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
    if grep -q '192.0.2.80' <<< "$response"; then powerdns_ready=1; break; fi
    sleep 0.2
  done
  [[ "$powerdns_ready" == 1 ]] || { docker logs "$NAME" >&2; printf '%s\n' "$response" >&2; echo "PowerDNS Recursor did not resolve the local forward zone" >&2; exit 1; }
elif [[ "$UPSTREAM_PEER" == bind ]]; then
  docker run --platform linux/amd64 -d --rm --name "$NAME" \
    -p "127.0.0.1:$BIND_PORT:53/udp" -p "127.0.0.1:$BIND_PORT:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$UPSTREAM_IMAGE" -g -c /work/named.conf >/dev/null
  UPSTREAM_VERSION="$(docker exec "$NAME" named -V 2>&1 | sed -n '1p')"
else
  docker run --platform linux/amd64 -d --rm --name "$NAME" \
    -p "127.0.0.1:$BIND_PORT:53/udp" -p "127.0.0.1:$BIND_PORT:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$UPSTREAM_IMAGE" -conf /work/Corefile >/dev/null
  UPSTREAM_VERSION="$(docker exec "$NAME" /coredns -version 2>&1 | sed -n '1p')"
fi
[[ "$UPSTREAM_VERSION" == "$EXPECTED_UPSTREAM_VERSION"* ]] || {
  echo "Upstream version mismatch: expected $EXPECTED_UPSTREAM_VERSION actual $UPSTREAM_VERSION" >&2
  docker logs "$NAME" >&2 || true
  exit 1
}

bind_ready=0
for _ in $(seq 1 50); do
  response="$(dig @127.0.0.1 -p "$BIND_PORT" host.forward.test A +norecurse +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
  if grep -q '192.0.2.80' <<< "$response"; then bind_ready=1; break; fi
  sleep 0.2
done
[[ "$bind_ready" == 1 ]] || { docker logs "$AUTH_NAME" >&2; printf '%s\n' "$response" >&2; exit 1; }
python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
  --server 127.0.0.1 --port "$BIND_PORT" --name large-a.forward.test --transport udp \
  "${PROBE_ARGS[@]}" --expect-aa set
python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
  --server 127.0.0.1 --port "$BIND_PORT" --name large-a.forward.test --transport tcp \
  "${PROBE_ARGS[@]}" --expect-aa set

cargo build --locked --release --bin rdns
RDNS_LOCK_PATH="$WORK_DIR/rdns.lock" "$ROOT_DIR/target/release/rdns" \
  -c "$WORK_DIR/rdns.toml" > "$WORK_DIR/rdns.log" 2>&1 &
SERVER_PID=$!
ready=0
for _ in $(seq 1 50); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then cat "$WORK_DIR/rdns.log" >&2; exit 1; fi
  response="$(dig @127.0.0.1 -p "$RDNS_PORT" local.auth.test A +noall +comments +answer +time=1 +tries=1 2>&1 || true)"
  if grep -q '192.0.2.81' <<< "$response"; then ready=1; break; fi
  sleep 0.2
done
[[ "$ready" == 1 ]] || { cat "$WORK_DIR/rdns.log" >&2; printf '%s\n' "$response" >&2; echo "rDNS both-mode listeners did not become ready" >&2; exit 1; }

assert_answer() {
  local name="$1" transport="$2" address="$3" required_flag="$4"
  local tcp_arg="+notcp"
  [[ "$transport" != tcp ]] || tcp_arg="+tcp"
  local response
  response="$(dig @127.0.0.1 -p "$RDNS_PORT" "$name" A +noall +comments +answer +time=3 +tries=1 "$tcp_arg" 2>&1 || true)"
  if ! grep -q "status: NOERROR" <<< "$response" \
    || ! grep -Eiq "flags:.*\\b${required_flag}\\b" <<< "$response" \
    || ! grep -q "$address" <<< "$response"; then
    printf '%s\n' "$response" >&2
    echo "Unexpected $transport answer/flags for $name in both mode" >&2
    return 1
  fi
  echo "PASS both-mode $transport $required_flag $name A $address"
}

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "upstream_peer=$UPSTREAM_PEER"
echo "upstream_image=$UPSTREAM_IMAGE"
echo "upstream_image_digest=$UPSTREAM_IMAGE_DIGEST"
if [[ -n "${UPSTREAM_BUILD_BASE_DIGEST:-}" ]]; then
  echo "upstream_build_base_digest=$UPSTREAM_BUILD_BASE_DIGEST"
  echo "upstream_image_id=$(docker image inspect --format '{{.Id}}' "$UPSTREAM_IMAGE")"
fi
echo "upstream_version=$UPSTREAM_VERSION"
echo "answer_count=$ANSWER_COUNT"
echo "txt_character_string_bytes=$TXT_BYTES"
echo "expected_tcp_frame_max_bytes=$EXPECTED_FRAME_BYTES"
echo "allow_short_tcp_frame=$ALLOW_SHORT_TCP_FRAME"
echo "rdns_binary_sha256=$(shasum -a 256 "$ROOT_DIR/target/release/rdns" | awk '{print $1}')"
echo "query_timeout_ms=$QUERY_TIMEOUT_MS"
for transport in udp tcp; do
  assert_answer local.auth.test "$transport" 192.0.2.81 aa
  assert_answer host.forward.test "$transport" 192.0.2.80 ra
done

python3 - "$RDNS_PORT" "$ANSWER_COUNT" "$EXPECTED_FRAME_BYTES" "$ALLOW_SHORT_TCP_FRAME" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
answer_count = int(sys.argv[2])
expected_frame_bytes = int(sys.argv[3])
allow_short_tcp_frame = sys.argv[4] == "true"
expected = {
    0x6101: ("local.auth.test.", 1, True, False, 1),
    0x6102: ("host.forward.test.", 1, False, True, 1),
    0x6103: ("ns.auth.test.", 1, True, False, 1),
    0x6104: ("large-e.forward.test.", 16, False, True, answer_count),
}

def encode_name(name):
    return b"".join(bytes((len(label),)) + label.encode("ascii") for label in name.rstrip(".").split(".")) + b"\0"

def decode_name(wire, offset):
    labels = []
    cursor = offset
    resume = None
    while True:
        length = wire[cursor]
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | wire[cursor + 1]
            if resume is None:
                resume = cursor + 2
            cursor = pointer
            continue
        cursor += 1
        if length == 0:
            return ".".join(labels).lower() + ".", resume or cursor
        labels.append(wire[cursor:cursor + length].decode("ascii"))
        cursor += length

def query_frame(ident, name, qtype):
    question = encode_name(name) + struct.pack("!HH", qtype, 1)
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1) + question + opt

def read_exact(sock, count):
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            raise AssertionError("TCP stream closed before the complete DNS frame")
        chunks.extend(chunk)
    return bytes(chunks)

def read_response(sock):
    size = struct.unpack("!H", read_exact(sock, 2))[0]
    return read_exact(sock, size)

with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
    sock.settimeout(10)
    for ident, (name, qtype, *_rest) in expected.items():
        frame = query_frame(ident, name, qtype)
        sock.sendall(struct.pack("!H", len(frame)) + frame)
    observed = set()
    for _ in expected:
        wire = read_response(sock)
        ident, flags, qdcount, ancount, _nscount, _arcount = struct.unpack_from("!6H", wire)
        if ident not in expected or ident in observed:
            raise AssertionError(f"unexpected or duplicate response ID {ident}")
        name, qtype, want_aa, want_ra, want_answers = expected[ident]
        actual_name, offset = decode_name(wire, 12)
        actual_type, actual_class = struct.unpack_from("!HH", wire, offset)
        if not flags & 0x8000 or flags & 0x000F or qdcount != 1:
            raise AssertionError(f"invalid DNS response header for ID {ident}: flags={flags:#06x}")
        if (actual_name, actual_type, actual_class) != (name, qtype, 1):
            raise AssertionError(f"response ID {ident} does not match its original question")
        if bool(flags & 0x0400) != want_aa or (want_ra and not flags & 0x0080):
            raise AssertionError(f"wrong AA/RA role flags for ID {ident}: flags={flags:#06x}")
        if ancount != want_answers:
            raise AssertionError(f"response ID {ident} has {ancount} answers, expected {want_answers}")
        if ident == 0x6104 and (len(wire) > expected_frame_bytes or (not allow_short_tcp_frame and len(wire) != expected_frame_bytes)):
            raise AssertionError(f"large response was {len(wire)} bytes, expected {'at most ' if allow_short_tcp_frame else ''}{expected_frame_bytes}")
        observed.add(ident)
    if observed != set(expected):
        raise AssertionError(f"missing pipelined responses: {set(expected) - observed}")
    followup = query_frame(0x6201, "host.forward.test.", 1)
    sock.sendall(struct.pack("!H", len(followup)) + followup)
    final = read_response(sock)
    if struct.unpack_from("!H", final)[0] != 0x6201:
        raise AssertionError("same-connection follow-up response ID mismatch")
print(f"PASS both-mode TCP pipeline preserved four mixed-role IDs, including the {answer_count}-answer response; same connection then served a follow-up query")
PY

python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" "$RDNS_PORT"
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" both local.auth.test 1 tcp-corpus
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" both local.auth.test 1 tcp-fragmented
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" both local.auth.test 1 udp
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" both local.auth.test 1 udp-corpus
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" both local.auth.test 1 tcp-reset-matrix "$RDNS_PORT"

if [[ -n "$FAULT_PLAN" || -n "$SIMULTANEOUS_FAULT_PLAN" || "${RDNS_BOTH_EXERCISE_MAXFRAME:-false}" == true ]]; then
  fault_schedule="${FAULT_PLAN:-$SIMULTANEOUS_FAULT_PLAN}"
  echo "fault_plan=$fault_schedule"
  echo "fault_delay_ms=$FAULT_DELAY_MS"
  echo "fault_qname_pattern=${FAULT_QNAME_PATTERN:-*}"
  echo "fault_qname_patterns=${FAULT_QNAME_PATTERNS:-*}"
  echo "fault_client_transport=$FAULT_CLIENT_TRANSPORT"
  owners=(a b c d)
  probe_pids=()
  for owner in "${owners[@]}"; do
    python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
      --server 127.0.0.1 --port "$RDNS_PORT" --name "large-$owner.forward.test" \
      --transport "$FAULT_CLIENT_TRANSPORT" "${PROBE_ARGS[@]}" --expect-aa clear > "$WORK_DIR/fault-$owner.log" 2>&1 &
    probe_pids+=("$!")
  done
  for index in "${!probe_pids[@]}"; do
    if ! wait "${probe_pids[$index]}"; then
      cat "$WORK_DIR"/fault-*.log >&2 || true
      cat "$WORK_DIR/rdns.log" >&2 || true
      cat "$WORK_DIR/fault-proxy.log" >&2 || true
      exit 1
    fi
    cat "$WORK_DIR/fault-${owners[$index]}.log"
  done
  recovery_transport=tcp
  [[ "$FAULT_CLIENT_TRANSPORT" != tcp ]] || recovery_transport=udp
  for owner in "${owners[@]}"; do
    python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
      --server 127.0.0.1 --port "$RDNS_PORT" --name "large-$owner.forward.test" \
      --transport "$recovery_transport" "${PROBE_ARGS[@]}" --expect-aa clear
  done
  if [[ -n "$FAULT_PLAN" || -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
    expected_faults="$(awk -F, '{print NF}' <<< "$fault_schedule")"
    actual_faults="$(grep -c '^INJECTED ' "$WORK_DIR/fault-proxy.log")"
    [[ "$actual_faults" == "$expected_faults" ]]
    grep -q "RECOVERED after_faults=${expected_faults} " "$WORK_DIR/fault-proxy.log"
    cat "$WORK_DIR/fault-proxy.log"
    echo "PASS both-mode $FAULT_CLIENT_TRANSPORT clients recovered after $actual_faults upstream TCP faults; $recovery_transport controls passed"
  fi
fi
