#!/usr/bin/env bash
set -Eeuo pipefail

# Run the real recursive listener against an internal-only root -> test.
# hierarchy. The child authority persistently truncates an oversized TXT set.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-iterative-persistent-tc-$$"
NETWORK="$RUN_ID-net"
TEST_IMAGE="$RUN_ID-rdns:local"
ROOT_CONTAINER="$RUN_ID-root"
CHILD_CONTAINER="$RUN_ID-child"
SERVER_CONTAINER="$RUN_ID-server"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-iterative-persistent-tc.XXXXXX")"
cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    for container in "$SERVER_CONTAINER" "$ROOT_CONTAINER" "$CHILD_CONTAINER"; do docker logs "$container" 2>/dev/null || true; done
  fi
  docker rm -f "$SERVER_CONTAINER" "$ROOT_CONTAINER" "$CHILD_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker image rm "$TEST_IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR/root" "$WORK_DIR/child"
cat > "$WORK_DIR/root/db.root" <<'ZONE'
$ORIGIN .
$TTL 60
@ IN SOA a.root-servers.net. hostmaster.root. 2026102901 3600 900 604800 60
@ IN NS a.root-servers.net.
a.root-servers.net. IN A 198.41.0.4
test. IN NS ns.test.
ns.test. IN A 198.41.0.5
ZONE
python3 - "$WORK_DIR/child/db.test" <<'PY'
from pathlib import Path
import sys
zone = ["$ORIGIN test.", "$TTL 60", "@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 60", "@ IN NS ns.test.", "ns IN A 198.41.0.5"]
owners = [f"{transport}-large-{letter}" for transport in ("udp", "tcp") for letter in "abcdefghijklmnopqrstuvwxyz"]
for owner in owners:
    for index in range(245):
        length = 73 if index == 244 else 255
        prefix = f"{index:03d}"
        value = prefix + "x" * (length - len(prefix))
        zone.append(f'{owner} IN TXT "{value}"')
Path(sys.argv[1]).write_text("\n".join(zone) + "\n")
PY

for spec in 'root|.|db.root' 'child|test.|db.test'; do
  role="${spec%%|*}"; rest="${spec#*|}"; origin="${rest%%|*}"; zonefile="${rest#*|}"
  mkdir -p "$WORK_DIR/$role/config"
  cat > "$WORK_DIR/$role/config/named.conf" <<EOF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; max-records-per-type 1000; querylog yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
logging { channel query_channel { stderr; severity info; print-time yes; }; category queries { query_channel; }; };
zone "$origin" { type master; file "/work/$zonefile"; };
EOF
done

docker network create --internal --subnet 198.41.0.0/24 "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --name "$ROOT_CONTAINER" --network "$NETWORK" --ip 198.41.0.4 \
  -v "$WORK_DIR/root/config/named.conf:/work/named.conf:ro" -v "$WORK_DIR/root/db.root:/work/db.root:ro" \
  "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --name "$CHILD_CONTAINER" --network "$NETWORK" --ip 198.41.0.5 \
  -v "$WORK_DIR/child/config/named.conf:/work/named.conf:ro" -v "$WORK_DIR/child/db.test:/work/db.test:ro" \
  "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

control_udp=""
ready=0
for _ in $(seq 1 50); do
  control_udp="$(docker exec "$CHILD_CONTAINER" dig @127.0.0.1 udp-large-a.test TXT +norecurse +bufsize=1232 +ignore +noall +comments +time=1 +tries=1 2>&1 || true)"
  if grep -Eq 'status: NOERROR' <<< "$control_udp" && grep -Eq 'flags:.*\btc\b' <<< "$control_udp"; then ready=1; break; fi
  sleep 0.2
done
if [[ "$ready" != 1 ]]; then
  docker logs "$CHILD_CONTAINER" >&2 || true
  printf '%s\n' "$control_udp" >&2
  echo "Child BIND did not become authoritative with the expected UDP TC response" >&2
  exit 1
fi
control_tcp="$(docker exec "$CHILD_CONTAINER" dig @127.0.0.1 udp-large-a.test TXT +norecurse +tcp +bufsize=1232 +noall +comments +time=2 +tries=1 2>&1 || true)"
for control in "$control_udp" "$control_tcp"; do
  if ! grep -Eq 'status: NOERROR' <<< "$control" || ! grep -Eq 'flags:.*\btc\b' <<< "$control"; then
    printf '%s\n' "$control" >&2; echo "Child BIND must return NOERROR/TC over UDP and TCP" >&2; exit 1
  fi
done

docker build --platform "$HOST_PLATFORM" -f "$ROOT_DIR/Dockerfile" -t "$TEST_IMAGE" "$ROOT_DIR"
cat > "$WORK_DIR/rdns.toml" <<'EOF'
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[resolver]
dnssec = false
qname_minimization = true
max_recursion_depth = 30
[authoritative]
source = "none"
[control]
socket = "/tmp/control.sock"
[logging]
level = "debug"
format = "text"
[security]
sandbox = false
allow_recursion = ["198.41.0.0/24"]
EOF
docker run --platform "$HOST_PLATFORM" -d --rm --name "$SERVER_CONTAINER" --network "$NETWORK" --ip 198.41.0.6 \
  -v "$WORK_DIR/rdns.toml:/work/rdns.toml:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock \
  "$TEST_IMAGE" -c /work/rdns.toml >/dev/null

ready=0
for _ in $(seq 1 50); do
  if [[ "$(docker inspect -f '{{.State.Running}}' "$SERVER_CONTAINER" 2>/dev/null || true)" != true ]]; then docker logs "$SERVER_CONTAINER" >&2 || true; exit 1; fi
  if docker logs "$SERVER_CONTAINER" 2>&1 | grep -q 'TCP listener bound'; then ready=1; break; fi
  sleep 0.2
done
[[ "$ready" == 1 ]] || { docker logs "$SERVER_CONTAINER" >&2; echo "rDNS listeners did not become ready" >&2; exit 1; }

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "rdns_image=$(docker image inspect --format '{{.Id}}' "$TEST_IMAGE")"
echo "root_hint=198.41.0.4; test delegation to 198.41.0.5"
echo "upstream_fixture=52 unique RRsets x 245 TXT records, final TXT character-string 73 bytes"
printf '%s\n' '--- Direct child BIND UDP/TCP RD=0 controls ---' "$control_udp" "$control_tcp"

owners=()
for prefix in udp-large tcp-large; do for letter in {a..z}; do owners+=("$prefix-$letter"); done; done
for transport in udp tcp; do
  if [[ "$transport" == udp ]]; then prefix=udp-large; query_args=(+bufsize=1232 +noall +comments +time=10 +tries=1)
  else prefix=tcp-large; query_args=(+bufsize=1232 +noall +comments +time=10 +tries=1 +tcp); fi
  pids=()
  for letter in {a..z}; do
    (
      docker exec "$ROOT_CONTAINER" dig @198.41.0.6 "$prefix-$letter.test" TXT "${query_args[@]}" \
        >"$WORK_DIR/client-$transport-$letter.log" 2>&1
    ) &
    pids+=("$!")
  done
  wait_failed=0
  for pid in "${pids[@]}"; do wait "$pid" || wait_failed=1; done
  for letter in {a..z}; do
    response="$(cat "$WORK_DIR/client-$transport-$letter.log")"
    if (( wait_failed )) || ! grep -Eq 'status: SERVFAIL' <<< "$response" \
        || ! grep -Eq 'flags:.*\bra\b' <<< "$response" \
        || grep -Eq 'flags:.*\btc\b' <<< "$response"; then
      printf '%s\n' "--- $transport client $prefix-$letter.test ---" "$response"
      docker logs "$SERVER_CONTAINER" >&2 || true
      echo "Expected non-truncated SERVFAIL with RA for all 26 concurrent $transport clients" >&2
      exit 1
    fi
  done
  echo "PASS 26 concurrent iterative listener clients over $transport received SERVFAIL with RA and TC clear"
done

server_log="$(docker logs "$SERVER_CONTAINER" 2>&1)"
if ! grep -Eq '198\.41\.0\.5:53.*upstream TCP DNS response is also truncated|upstream TCP DNS response is also truncated.*198\.41\.0\.5:53' <<< "$server_log"; then
  printf '%s\n' "$server_log" >&2; echo "No evidence of persistent TC from delegated child" >&2; exit 1
fi
child_log="$(docker logs "$CHILD_CONTAINER" 2>&1)"
child_queries="$(grep -E '198\.41\.0\.6#.*query: (udp|tcp)-large-[a-z]+\.test\.? IN TXT' <<< "$child_log" | wc -l | tr -d ' ')"
if [[ "$child_queries" != 104 ]]; then printf '%s\n' "$child_log" >&2; echo "Expected UDP and TCP iterative upstream exchanges for 52 names (104 total), observed $child_queries" >&2; exit 1; fi
for owner in "${owners[@]}"; do
  owner_queries="$(grep -E "198\.41\.0\.6#.*query: ${owner}\.test\.? IN TXT" <<< "$child_log" | wc -l | tr -d ' ')"
  if [[ "$owner_queries" != 2 ]]; then printf '%s\n' "$child_log" >&2; echo "Expected UDP and TCP queries for ${owner}.test, observed $owner_queries" >&2; exit 1; fi
done
echo "PASS real rDNS UDP/TCP listeners follow root-to-test delegation and return SERVFAIL with RA, TC clear after persistent upstream TC for 52 concurrent unique names"
