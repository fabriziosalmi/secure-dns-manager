#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the authoritative-only listener with the maximum legal DNS answer.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-authoritative-max-frame.XXXXXX")"
SERVER_PID=""
read -r UDP_PORT TCP_PORT < <(python3 - <<'PORTS'
import socket
ports = []
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    while True:
        sock = socket.socket(socket.AF_INET, kind)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        if port not in ports:
            ports.append(port)
            break
print(*ports)
PORTS
)

cleanup() {
  local exit_code=$?
  trap - EXIT
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if (( exit_code != 0 )); then
    cat "$WORK_DIR/rdns.log" >&2 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR/zones"
python3 - "$WORK_DIR/zones/test.zone" <<'PY'
from pathlib import Path
import sys

zone = [
    "$ORIGIN test.", "$TTL 60",
    "@ IN SOA ns.test. hostmaster.test. 2026103001 3600 900 604800 60",
    "@ IN NS ns.test.", "ns IN A 192.0.2.53",
]
for owner in ("auth-a", "auth-b"):
    for index in range(245):
        length = 87 if index == 244 else 255
        value = f"{index:03d}" + "x" * (length - 3)
        zone.append(f'{owner} IN TXT "{value}"')
Path(sys.argv[1]).write_text("\n".join(zone) + "\n")
PY

cat > "$WORK_DIR/rdns.toml" <<EOF
[server]
mode = "authoritative"
pidfile = "$WORK_DIR/rdns.pid"
[listeners]
udp = ["127.0.0.1:$UDP_PORT"]
tcp = ["127.0.0.1:$TCP_PORT"]
[authoritative]
source = "zone-files"
directory = "$WORK_DIR/zones"
[control]
socket = "$WORK_DIR/control.sock"
[logging]
level = "${RDNS_LISTENER_LOG_LEVEL:-info}"
format = "text"
[security]
sandbox = false
EOF

cargo build --locked --release --bin rdns
RDNS_LOCK_PATH="$WORK_DIR/rdns.lock" "$ROOT_DIR/target/release/rdns" \
  -c "$WORK_DIR/rdns.toml" > "$WORK_DIR/rdns.log" 2>&1 &
SERVER_PID=$!

ready=0
last_probe=""
for _ in $(seq 1 50); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$WORK_DIR/rdns.log" >&2
    exit 1
  fi
  if last_probe="$(python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$UDP_PORT" --name auth-a.test --transport udp \
    --expect-aa set 2>&1)"; then
    ready=1
    break
  fi
  sleep 0.2
done
[[ "$ready" == 1 ]] || { printf '%s\n' "$last_probe" >&2; exit 1; }

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
if command -v sha256sum >/dev/null 2>&1; then
  echo "rdns_binary_sha256=$(sha256sum "$ROOT_DIR/target/release/rdns" | awk '{print $1}')"
else
  echo "rdns_binary_sha256=$(shasum -a 256 "$ROOT_DIR/target/release/rdns" | awk '{print $1}')"
fi
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$TCP_PORT" authoritative auth-a.test 16
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$TCP_PORT" authoritative auth-a.test 16 tcp-corpus
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$TCP_PORT" authoritative auth-a.test 16 tcp-fragmented
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$UDP_PORT" authoritative auth-a.test 16 udp
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$UDP_PORT" authoritative auth-a.test 16 udp-corpus
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$TCP_PORT" authoritative auth-a.test 16 tcp-reset-matrix "$UDP_PORT"
for name in auth-a.test auth-b.test; do
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$UDP_PORT" --name "$name" --transport udp --expect-aa set
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$TCP_PORT" --name "$name" --transport tcp \
    --expect-aa set --expect-tc clear --allow-short-tcp-frame
done
echo "PASS authoritative-only listeners return AA, UDP TC within EDNS 1232, and bounded TCP messages with the complete answer RRset"
if [[ "${RDNS_LISTENER_LOG_LEVEL:-info}" == debug ]]; then
  rg 'bounded oversized DNS stream response' "$WORK_DIR/rdns.log"
fi
