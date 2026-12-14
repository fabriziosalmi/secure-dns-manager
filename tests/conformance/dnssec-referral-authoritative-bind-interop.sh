#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"
BIND_IMAGE=internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pdns-auth-referral.XXXXXX")"
SERVER_PIDS=()
read -r PORT_NSEC PORT_NSEC3 < <(python3 - <<'PORTS'
import socket
ports=[]
for _ in range(2):
    while True:
        tcp=socket.socket(); tcp.bind(('127.0.0.1', 0)); port=tcp.getsockname()[1]
        udp=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: udp.bind(('127.0.0.1', port))
        except OSError: tcp.close(); udp.close(); continue
        if port in ports: tcp.close(); udp.close(); continue
        ports.append(port); tcp.close(); udp.close(); break
print(*ports)
PORTS
)
assert_ns_is_first_authority_rr() {
  local response="$1"
  local first_authority_rr
  first_authority_rr="$(awk '/AUTHORITY SECTION:/ { if (getline) print; exit }' <<< "$response")"
  grep -Eq '^child\.test\..*[[:space:]]IN[[:space:]]+NS[[:space:]]' <<< "$first_authority_rr"
}

cleanup() {
  for pid in "${SERVER_PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
  if [[ ${1:-0} != 0 ]]; then
    for logfile in "$WORK_DIR"/*-config/server.log; do [[ -f "$logfile" ]] && { echo "=== $logfile" >&2; cat "$logfile" >&2; }; done
  fi
  rm -rf "$WORK_DIR"
}
trap 'result=$?; cleanup "$result"' EXIT
cargo build --locked --release --features postgres --bin rdns
mkdir -p "$WORK_DIR/keys" "$WORK_DIR/zones/nsec" "$WORK_DIR/zones/nsec3"
cat > "$WORK_DIR/db.test" <<'ZONE'
$ORIGIN test.
$TTL 300
@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 300
@ IN NS ns.test.
ns IN A 192.0.2.53
www IN A 192.0.2.80
child IN NS ns.child.test.
ns.child IN A 192.0.2.60
ZONE
docker run --platform linux/amd64 --rm -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
  dnssec-keygen -q -a ED25519 -n ZONE -f KSK -K /work/keys test.
  dnssec-keygen -q -a ED25519 -n ZONE -K /work/keys test.
  dnssec-signzone -S -K /work/keys -o test. -f /work/zones/nsec/test.zone /work/db.test
  dnssec-signzone -S -3 DEADBEEF -A -K /work/keys -o test. -f /work/zones/nsec3/test.zone /work/db.test
  dnssec-verify -o test. /work/zones/nsec/test.zone
  dnssec-verify -o test. /work/zones/nsec3/test.zone
'
python3 - "$WORK_DIR" <<'PYFIXTURE'
from pathlib import Path
import hashlib, sys
root = Path(sys.argv[1])
digest = hashlib.sha256()
for path in sorted((root / "zones").rglob("*.zone")):
    digest.update(path.relative_to(root).as_posix().encode())
    digest.update(b"\0")
    digest.update(path.read_bytes())
print(f"fixture_sha256={digest.hexdigest()}")
PYFIXTURE
for mode in nsec nsec3; do
  port="$PORT_NSEC"; [[ "$mode" == nsec3 ]] && port="$PORT_NSEC3"
  mkdir -p "$WORK_DIR/$mode-config"
  cat > "$WORK_DIR/$mode-config/rdns.toml" <<EOF
[server]
mode = "authoritative"
pidfile = "$WORK_DIR/$mode-config/rdns.pid"
[listeners]
udp = ["127.0.0.1:$port"]
tcp = ["127.0.0.1:$port"]
[authoritative]
source = "zone-files"
directory = "$WORK_DIR/zones/$mode"
[control]
socket = "$WORK_DIR/$mode-config/control.sock"
[logging]
level = "info"
format = "text"
[security]
sandbox = false
EOF
  RDNS_LOCK_PATH="$WORK_DIR/$mode-config/rdns.lock" "$ROOT_DIR/target/release/rdns" -c "$WORK_DIR/$mode-config/rdns.toml" > "$WORK_DIR/$mode-config/server.log" 2>&1 &
  pid=$!; SERVER_PIDS+=("$pid")
done
# Wait for both listeners.
for port in "$PORT_NSEC" "$PORT_NSEC3"; do
  ready=0
  for _ in $(seq 1 50); do
    if dig @127.0.0.1 -p "$port" www.test A +time=1 +tries=1 +short 2>/dev/null | grep -q '192.0.2.80'; then ready=1; break; fi
    sleep 0.2
  done
  [[ $ready == 1 ]] || { cat "$WORK_DIR"/*-config/server.log; exit 1; }
done

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "fixture_algorithms=Ed25519(15)"
echo "rdns_binary_sha256=$(shasum -a 256 "$ROOT_DIR/target/release/rdns" | awk '{print $1}')"
echo "bind_version=$(docker run --platform linux/amd64 --rm "$BIND_IMAGE" -V 2>&1 | head -1)"
for mode in nsec nsec3; do
  [[ "$mode" == nsec ]] && port="$PORT_NSEC" || port="$PORT_NSEC3"
  echo "=== $mode referral, UDP ==="
  response=$(dig @127.0.0.1 -p "$port" www.child.test A +dnssec +norecurse +time=2 +tries=1 +noall +comments +authority +additional)
  printf '%s\n' "$response"
  grep -Eq 'status: NOERROR' <<< "$response"
  grep -Eq 'flags: qr([;[:space:]])' <<< "$response"
  grep -Eq 'AUTHORITY: 3' <<< "$response"
  grep -Eq 'ADDITIONAL: 2' <<< "$response"
  assert_ns_is_first_authority_rr "$response"
  ! grep -Eq 'flags:.*[[:space:]]aa([;[:space:]])' <<< "$response"
  grep -Eq 'child\.test\..*[[:space:]]IN[[:space:]]+NS[[:space:]]' <<< "$response"
  if [[ "$mode" == nsec ]]; then
    grep -Eq 'child\.test\..*[[:space:]]IN[[:space:]]+NSEC[[:space:]]' <<< "$response"
    grep -Eq 'RRSIG[[:space:]]+NSEC[[:space:]]' <<< "$response"
  else
    grep -Eq '[[:space:]]IN[[:space:]]+NSEC3[[:space:]]+1[[:space:]]+1[[:space:]]' <<< "$response"
    grep -Eq 'RRSIG[[:space:]]+NSEC3[[:space:]]' <<< "$response"
  fi
  echo "=== $mode DO=0 referral excludes DNSSEC proof records ==="
  no_do=$(dig @127.0.0.1 -p "$port" www.child.test A +norecurse +time=2 +tries=1 +noall +comments +authority)
  printf '%s\n' "$no_do"
  grep -Eq 'status: NOERROR' <<< "$no_do"
  grep -Eq 'AUTHORITY: 1' <<< "$no_do"
  assert_ns_is_first_authority_rr "$no_do"
  grep -Eq 'child\.test\..*[[:space:]]IN[[:space:]]+NS[[:space:]]' <<< "$no_do"
  ! grep -Eq '[[:space:]](NSEC3?|RRSIG)[[:space:]]' <<< "$no_do"
  echo "=== $mode referral, TCP ==="
  tcp_response=$(dig @127.0.0.1 -p "$port" www.child.test A +dnssec +norecurse +tcp +time=2 +tries=1 +noall +comments +authority +additional)
  printf '%s\n' "$tcp_response"
  grep -Eq 'status: NOERROR' <<< "$tcp_response"
  grep -Eq 'AUTHORITY: 3' <<< "$tcp_response"
  grep -Eq 'ADDITIONAL: 2' <<< "$tcp_response"
  assert_ns_is_first_authority_rr "$tcp_response"
  if [[ "$mode" == nsec ]]; then
    grep -Eq 'child\.test\..*[[:space:]]IN[[:space:]]+NSEC[[:space:]]' <<< "$tcp_response"
    grep -Eq 'RRSIG[[:space:]]+NSEC[[:space:]]' <<< "$tcp_response"
  else
    grep -Eq '[[:space:]]IN[[:space:]]+NSEC3[[:space:]]+1[[:space:]]+1[[:space:]]' <<< "$tcp_response"
    grep -Eq 'RRSIG[[:space:]]+NSEC3[[:space:]]' <<< "$tcp_response"
  fi
  grep -Eq 'child\.test\..*[[:space:]]IN[[:space:]]+NS[[:space:]]' <<< "$tcp_response"
done
echo 'PASS: BIND dnssec-verify validates both real signed zones; referrals include cut NS and signed NSEC/NSEC3 Opt-Out proofs with DO, omit DNSSEC proof data without DO, and are served over UDP/TCP'
