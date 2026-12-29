#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the real rDNS UDP/TCP listeners when an upstream returns TC over
# both UDP and TCP. BIND is pinned; the TXT fixture exceeds DNS's 16-bit
# message limit with RD=1, causing the persistent-TC condition on both legs.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
NAME="rdns-listener-persistent-tc-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-listener-persistent-tc.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
SERVER_PID=""
read -r BIND_PORT RDNS_PORT < <(python3 - <<'PORTS'
import socket
ports=[]
for _ in range(2):
    while True:
        tcp=socket.socket(); tcp.bind(('127.0.0.1', 0)); port=tcp.getsockname()[1]
        udp=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: udp.bind(('127.0.0.1', port))
        except OSError: tcp.close(); udp.close(); continue
        if port in ports: tcp.close(); udp.close(); continue
        ports.append(port); tcp.close(); break
print(*ports)
PORTS
)

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )) && [[ -n "$SERVER_PID" ]]; then
    cat "$WORK_DIR/rdns.log" >&2 2>/dev/null || true
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

cargo build --locked --release --bin rdns
python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
zone = [
    "$ORIGIN test.",
    "$TTL 60",
    "@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 60",
    "@ IN NS ns.test.",
    "ns IN A 192.0.2.53",
]
for owner in ("large-a", "large-b"):
    for index in range(245):
        length = 90 if index == 244 else 255
        prefix = f"{index:03d}"
        value = prefix + "x" * (length - len(prefix))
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

docker run --platform linux/amd64 -d --rm --name "$NAME" \
  -p "127.0.0.1:${BIND_PORT}:53/udp" -p "127.0.0.1:${BIND_PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

bind_ready=0
for _ in $(seq 1 50); do
  bind_output="$(dig @127.0.0.1 -p "$BIND_PORT" large-a.test TXT +bufsize=1232 +ignore +noall +comments +time=1 +tries=1 2>&1 || true)"
  if grep -Eq 'status: NOERROR' <<< "$bind_output" && grep -Eq 'flags:.*\btc\b' <<< "$bind_output"; then
    bind_ready=1
    break
  fi
  sleep 0.2
done
[[ "$bind_ready" == 1 ]] || { printf '%s\n' "$bind_output" >&2; echo "BIND did not produce UDP TC" >&2; exit 1; }
bind_tcp="$(dig @127.0.0.1 -p "$BIND_PORT" large-a.test TXT +tcp +bufsize=1232 +noall +comments +time=2 +tries=1 2>&1 || true)"
if ! grep -Eq 'status: NOERROR' <<< "$bind_tcp" || ! grep -Eq 'flags:.*\btc\b' <<< "$bind_tcp"; then
  printf '%s\n' "$bind_tcp" >&2
  echo "BIND did not keep TC set on the TCP response" >&2
  exit 1
fi

cat > "$WORK_DIR/rdns.toml" <<EOF
[server]
mode = "resolver"
pidfile = "$WORK_DIR/rdns.pid"
[listeners]
udp = ["127.0.0.1:$RDNS_PORT"]
tcp = ["127.0.0.1:$RDNS_PORT"]
[resolver]
forwarders = ["127.0.0.1:$BIND_PORT"]
dnssec = false
qname_minimization = false
[authoritative]
source = "none"
[control]
socket = "$WORK_DIR/control.sock"
[logging]
level = "debug"
format = "text"
[security]
sandbox = false
EOF

RDNS_LOCK_PATH="$WORK_DIR/rdns.lock" "$ROOT_DIR/target/release/rdns" \
  -c "$WORK_DIR/rdns.toml" > "$WORK_DIR/rdns.log" 2>&1 &
SERVER_PID=$!

ready=0
for _ in $(seq 1 50); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$WORK_DIR/rdns.log" >&2
    echo "rDNS exited before opening its listeners" >&2
    exit 1
  fi
  response="$(dig @127.0.0.1 -p "$RDNS_PORT" large-a.test A +noall +comments +time=1 +tries=1 2>&1 || true)"
  if grep -Eq 'status: NXDOMAIN|status: NOERROR|status: SERVFAIL' <<< "$response"; then
    ready=1
    break
  fi
  sleep 0.2
done
[[ "$ready" == 1 ]] || { cat "$WORK_DIR/rdns.log" >&2; echo "rDNS listener did not become ready" >&2; exit 1; }

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker exec "$NAME" named -V 2>&1 | head -1)"
echo "rdns_binary_sha256=$(shasum -a 256 "$ROOT_DIR/target/release/rdns" | awk '{print $1}')"
echo "upstream_fixture=245 TXT records, final character-string 90 bytes"
echo "--- BIND direct TCP control ---"
printf '%s\n' "$bind_tcp"

for transport in udp tcp; do
  owner=large-a
  if [[ "$transport" == tcp ]]; then
    owner=large-b
    response="$(dig @127.0.0.1 -p "$RDNS_PORT" "$owner.test" TXT +bufsize=1232 +noall +comments +tcp +time=5 +tries=1 2>&1 || true)"
  else
    response="$(dig @127.0.0.1 -p "$RDNS_PORT" "$owner.test" TXT +bufsize=1232 +noall +comments +time=5 +tries=1 2>&1 || true)"
  fi
  printf '%s\n' "--- rDNS client-facing $transport response ---" "$response"
  if ! grep -Eq 'status: SERVFAIL' <<< "$response" \
      || ! grep -Eq 'flags:.*\bra\b' <<< "$response" \
      || grep -Eq 'flags:.*\btc\b' <<< "$response"; then
    cat "$WORK_DIR/rdns.log" >&2
    echo "Expected a non-truncated SERVFAIL with RA from the real rDNS $transport listener" >&2
    exit 1
  fi
done

grep -Eq 'Forwarder TCP DNS response is also truncated|response is also truncated' "$WORK_DIR/rdns.log"
echo "PASS real rDNS UDP and TCP listeners return SERVFAIL with RA and TC clear when the upstream remains truncated over TCP"
echo "PASS rDNS logs the bounded persistent-TC upstream error"
