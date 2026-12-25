#!/usr/bin/env bash
# RFC 5452 §9.2: BIND, as the upstream of the resolver, logs where each query
# comes from. The source ports must be spread over the whole range, change with
# every query and stay out of resolver.outgoing_avoid_ports.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
IMAGE="${RDNS_PREBUILT_IMAGE:-rdns-rfc5452-interop:$$}"
NETWORK="rdns-rfc5452-$$"
BIND_NAME="rdns-rfc5452-bind-$$"
RDNS_NAME="rdns-rfc5452-rdns-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc5452.XXXXXX")"
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  if (( exit_code != 0 )); then
    docker logs "$RDNS_NAME" 2>&1 | tail -20 || true
    docker logs "$BIND_NAME" 2>&1 | tail -20 || true
  fi
  docker rm -f "$RDNS_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

[[ -n "${RDNS_PREBUILT_IMAGE:-}" ]] || docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null

cat > "$WORK_DIR/ports.test.zone" <<'ZONE'
$ORIGIN ports.test.
$TTL 60
@ IN SOA ns hostmaster 1 3600 900 604800 60
@ IN NS ns
* IN A 192.0.2.53
ZONE
cat > "$WORK_DIR/named.conf" <<'CONFIG'
options {
  directory "/tmp";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  pid-file "/tmp/named.pid";
  querylog yes;
};
zone "ports.test" { type primary; file "/work/ports.test.zone"; };
CONFIG

docker network create "$NETWORK" >/dev/null
docker run -d --name "$BIND_NAME" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_NAME")"

cat > "$WORK_DIR/rdns.toml" <<CONFIG
[server]
mode = "resolver"
user = "rdns"
group = "rdns"
pidfile = "/tmp/rdns-rfc5452.pid"
[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]
[control]
socket = "/tmp/rdns-rfc5452.sock"
[resolver]
forwarders = ["$BIND_IP"]
dnssec = false
outgoing_avoid_ports = ["1812", "20000-29999"]
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONFIG
docker run -d --name "$RDNS_NAME" --network "$NETWORK" \
  -v "$WORK_DIR/rdns.toml:/run/rdns.toml:ro" "$IMAGE" --config /run/rdns.toml >/dev/null
RDNS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_NAME")"

bind_dig() {
  docker run --rm --network "$NETWORK" --entrypoint dig \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" @"$RDNS_IP" -p 1053 "$@"
}

ready=0
for _ in $(seq 1 40); do
  if bind_dig +short +time=1 +tries=1 ready.ports.test A 2>/dev/null | grep -q 192.0.2.53; then
    ready=1
    break
  fi
  sleep 0.25
done
(( ready == 1 )) || { echo "rDNS did not answer through BIND" >&2; exit 1; }

for i in $(seq 1 200); do echo "q$i.ports.test A"; done > "$WORK_DIR/queries"
answers="$(bind_dig +short +time=2 +tries=2 -f /work/queries | grep -c '^192.0.2.53$')"
[[ "$answers" == 200 ]] || { echo "expected 200 answers, got $answers" >&2; exit 1; }

docker logs "$BIND_NAME" 2>&1 | grep -oE "[0-9.]+#[0-9]+ \(q[0-9]+\.ports\.test\): query:" > "$WORK_DIR/log"
python3 - "$WORK_DIR/log" "$RDNS_IP" <<'PY'
import re
import sys

ports = []
for line in open(sys.argv[1]):
    address, port = re.match(r"([\d.]+)#(\d+)", line).groups()
    assert address == sys.argv[2], f"query from {address}"
    ports.append(int(port))
assert len(ports) >= 200, f"BIND logged {len(ports)} queries"
assert all(port >= 1024 for port in ports), "privileged source port"
assert not [p for p in ports if p == 1812 or 20000 <= p <= 29999], "avoided source port"
# By chance 200 random ports have about 0.4 pairs in common.
assert len(set(ports)) >= len(ports) - 8, f"only {len(set(ports))} different ports"
# The default range of Linux is 32768 to 60999.
assert min(ports) < 20000 and max(ports) > 61000, f"ports from {min(ports)} to {max(ports)}"
steps = {b - a for a, b in zip(ports, ports[1:])}
assert len(steps) > 150, "the ports follow a pattern"
print(f"PASS source_ports queries={len(ports)} different={len(set(ports))} range={min(ports)}-{max(ports)}")
PY
echo "PASS rfc5452-bind-interop (source port randomization verified with BIND 9.20.30)"
