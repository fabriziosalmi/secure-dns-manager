#!/usr/bin/env bash
set -Eeuo pipefail

# Independent Unbound iteration through an oversized RFC 9471 referral.
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-rfc9471-unbound-$$"
NETWORK="$RUN_ID-net"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID-rdns:local}"
ROOT_CONTAINER="$RUN_ID-root"
TEST_CONTAINER="$RUN_ID-test"
RDNS_CONTAINER="$RUN_ID-rdns"
UNBOUND_CONTAINER="$RUN_ID-unbound"
CHILD_CONTAINERS=()
WORK_DIR="$(mktemp -d /tmp/rdns-rfc9471-unbound.XXXXXX)"
chmod 0755 "$WORK_DIR"
cleanup() {
  rc=$?
  trap - EXIT
  if (( rc != 0 )); then
    for container in "$UNBOUND_CONTAINER" "${CHILD_CONTAINERS[@]}" "$RDNS_CONTAINER" "$TEST_CONTAINER" "$ROOT_CONTAINER"; do echo "===== $container =====" >&2; docker logs "$container" 2>/dev/null || true; done
  fi
  docker rm -f "$UNBOUND_CONTAINER" "${CHILD_CONTAINERS[@]}" "$RDNS_CONTAINER" "$TEST_CONTAINER" "$ROOT_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
    docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

docker pull "$BIND_IMAGE" >/dev/null
docker pull "$UNBOUND_IMAGE" >/dev/null
unbound_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
[[ "$unbound_digests" == *"${UNBOUND_IMAGE##*@}"* ]] || { echo "Unbound image digest mismatch: $unbound_digests" >&2; exit 1; }
mkdir -p "$WORK_DIR/root" "$WORK_DIR/test" "$WORK_DIR/example" "$WORK_DIR/child" "$WORK_DIR/zones" "$WORK_DIR/unbound"
cat > "$WORK_DIR/root/db.root" <<'ZONE'
$ORIGIN .
$TTL 60
@ IN SOA a.root. hostmaster.root. 2026103001 3600 900 604800 60
@ IN NS a.root.
a.root. IN A 198.41.0.4
corp. IN NS ns.corp.
ns.corp. IN A 198.41.0.5
ZONE
cat > "$WORK_DIR/test/db.test" <<'ZONE'
$ORIGIN corp.
$TTL 60
@ IN SOA ns.corp. hostmaster.corp. 2026103001 3600 900 604800 60
@ IN NS ns.corp.
ns IN A 198.41.0.5
example IN NS ns.example.corp.
ns.example IN A 198.41.0.6
ZONE
python3 - "$WORK_DIR/example/db.example" "$WORK_DIR/child/db.child" <<'PYZONES'
from pathlib import Path
import sys
parent=["$ORIGIN example.corp.","$TTL 300","@ IN SOA ns.example.corp. hostmaster.example.corp. 2026103001 3600 900 604800 300","@ IN NS ns.example.corp.","ns IN A 198.41.0.6"]
child=["$ORIGIN child.example.corp.","$TTL 300","@ IN SOA ns01.child.example.corp. hostmaster.child.example.corp. 2026103001 3600 900 604800 300","www IN A 192.0.2.90"]
child_ips=[f"198.41.0.{address}" for address in range(7,23)]
for index in range(1,9):
    parent.append(f"child IN NS ns{index:02}.child.example.corp.")
    child.append(f"@ IN NS ns{index:02}.child.example.corp.")
    for address in child_ips:
        parent.append(f"ns{index:02}.child IN A {address}")
        child.append(f"ns{index:02} IN A {address}")
# RFC 9471 §2.3: two zones whose only name server is in the other one.
for zone, other in (("cyclea","cycleb"),("cycleb","cyclea")):
    parent += [f"{zone} IN NS ns.{other}.example.corp.", f"ns.{zone} IN A 198.41.0.7"]
    Path(sys.argv[2]).with_name(f"db.{zone}").write_text("\n".join([
        f"$ORIGIN {zone}.example.corp.", "$TTL 300",
        f"@ IN SOA ns.{other}.example.corp. hostmaster 1 3600 900 604800 300",
        f"@ IN NS ns.{other}.example.corp.", "ns IN A 198.41.0.7", "www IN A 192.0.2.91"])+"\n")
Path(sys.argv[1]).write_text("\n".join(parent)+"\n")
Path(sys.argv[2]).write_text("\n".join(child)+"\n")
PYZONES
cp "$WORK_DIR/example/db.example" "$WORK_DIR/zones/example.corp.zone"
write_named() {
  role=$1; origin=$2; zonefile=$3
  cat > "$WORK_DIR/$role/named.conf" <<CONF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; querylog yes; dnssec-validation no; max-records-per-type 1000; pid-file "/tmp/named.pid"; };
zone "$origin" { type master; file "/work/$zonefile"; };
CONF
}
write_named root . db.root
write_named test corp. db.test
write_named child child.example.corp. db.child
for zone in cyclea cycleb; do
  echo "zone \"$zone.example.corp.\" { type master; file \"/work/db.$zone\"; };" >> "$WORK_DIR/child/named.conf"
done
cat > "$WORK_DIR/unbound/root.hints" <<'HINTS'
. 3600000 IN NS a.root.
a.root. 3600000 IN A 198.41.0.4
HINTS
cat > "$WORK_DIR/unbound/unbound.conf" <<'CONF'
server:
  directory: "/usr/local/unbound"
  username: ""
  chroot: ""
  interface: 0.0.0.0@53
  do-ip4: yes
  do-ip6: no
  do-daemonize: no
  access-control: 198.41.0.0/24 allow
  root-hints: "/work/root.hints"
  module-config: "iterator"
  qname-minimisation: no
  edns-buffer-size: 1232
  max-udp-size: 1232
  hide-identity: yes
  hide-version: yes
  use-syslog: no
  verbosity: 4
  log-queries: yes
CONF
docker run --rm --platform "$HOST_PLATFORM" -v "$WORK_DIR/unbound:/work:ro" --entrypoint unbound-checkconf "$UNBOUND_IMAGE" /work/unbound.conf
cat > "$WORK_DIR/rdns.toml" <<'CONF'
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[authoritative]
source = "zone-files"
directory = "/work/zones"
[control]
socket = "/tmp/control.sock"
[logging]
level = "info"
format = "text"
query_log = true
query_log_redact = false
[security]
sandbox = false
[edns]
udp_payload_size = 1232
CONF

docker network create --internal --subnet 198.41.0.0/24 "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$ROOT_CONTAINER" --network "$NETWORK" --ip 198.41.0.4 -v "$WORK_DIR/root:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --rm --name "$TEST_CONTAINER" --network "$NETWORK" --ip 198.41.0.5 -v "$WORK_DIR/test:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
for address in $(seq 7 22); do
  container="$RUN_ID-child-$address"
  CHILD_CONTAINERS+=("$container")
  docker run --platform linux/amd64 -d --rm --name "$container" --network "$NETWORK" --ip "198.41.0.$address" -v "$WORK_DIR/child:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
done
if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  docker build --platform "$HOST_PLATFORM" -f "$ROOT_DIR/Dockerfile" -t "$RDNS_IMAGE" "$ROOT_DIR"
fi
docker run --platform "$HOST_PLATFORM" -d --rm --name "$RDNS_CONTAINER" --network "$NETWORK" --ip 198.41.0.6 -v "$WORK_DIR/rdns.toml:/work/rdns.toml:ro" -v "$WORK_DIR/zones:/work/zones:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c /work/rdns.toml >/dev/null
docker run --platform "$HOST_PLATFORM" -d --rm --name "$UNBOUND_CONTAINER" --network "$NETWORK" --ip 198.41.0.23 -v "$WORK_DIR/unbound:/work:ro" --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null

ready=0
for _ in $(seq 1 60); do
  if [[ "$(docker inspect -f '{{.State.Running}}' "$RDNS_CONTAINER" 2>/dev/null || true)" != true || "$(docker inspect -f '{{.State.Running}}' "$UNBOUND_CONTAINER" 2>/dev/null || true)" != true ]]; then echo "rDNS or Unbound exited" >&2; exit 1; fi
  if docker exec "$TEST_CONTAINER" dig @198.41.0.6 www.child.example.corp A +norecurse +time=1 +tries=1 +noall +comments 2>/dev/null | grep -q 'status: NOERROR'; then ready=1; break; fi
  sleep 0.2
done
[[ "$ready" == 1 ]] || { echo "rDNS listener did not become ready" >&2; exit 1; }

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "unbound_image=$UNBOUND_IMAGE"
echo "rdns_image=$(docker image inspect --format '{{.Id}}' "$RDNS_IMAGE")"
echo "rdns_binary_sha256=$(docker exec "$RDNS_CONTAINER" sha256sum /usr/local/bin/rdns | awk '{print $1}')"
echo "unbound_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_CONTAINER")"

udp_referral="$(docker exec "$TEST_CONTAINER" dig @198.41.0.6 www.child.example.corp A +bufsize=1232 +norecurse +ignore +time=2 +tries=1 +noall +comments +authority +additional +stats)"
grep -E 'HEADER|flags:|AUTHORITY:|ADDITIONAL:|MSG SIZE' <<< "$udp_referral"
grep -Eq 'status: NOERROR' <<< "$udp_referral"
grep -Eq 'flags:.*\btc\b' <<< "$udp_referral"
grep -Eq 'AUTHORITY: 8' <<< "$udp_referral"
! grep -Eq 'ADDITIONAL: 129' <<< "$udp_referral"
grep -Eq '198\.41\.0\.(7|8|9|1[0-9]|2[0-2])' <<< "$udp_referral"
udp_size="$(sed -nE 's/.*MSG SIZE[[:space:]]+rcvd: ([0-9]+).*/\1/p' <<< "$udp_referral" | tail -n1)"
[[ -n "$udp_size" ]]
(( udp_size <= 1232 ))
echo "udp_response_bytes=$udp_size"
tcp_referral="$(docker exec "$TEST_CONTAINER" dig @198.41.0.6 www.child.example.corp A +bufsize=1232 +norecurse +tcp +time=2 +tries=1 +noall +comments +authority +additional)"
grep -E 'HEADER|flags:|AUTHORITY:|ADDITIONAL:' <<< "$tcp_referral"
grep -Eq 'status: NOERROR' <<< "$tcp_referral"
! grep -Eq 'flags:.*\btc\b' <<< "$tcp_referral"
grep -Eq 'AUTHORITY: 8' <<< "$tcp_referral"
grep -Eq 'ADDITIONAL: 129' <<< "$tcp_referral"
glue_count="$(grep -Ec '^ns[0-9]{2}\.child\.example\.corp\..*IN[[:space:]]+A[[:space:]]+198\.41\.0\.' <<< "$tcp_referral")"
[[ "$glue_count" == 128 ]]
echo "tcp_glue_records=$glue_count"

for server in 198.41.0.4 198.41.0.5 198.41.0.6 198.41.0.7; do
  echo "ITERATION_PROBE server=$server"
  docker exec "$TEST_CONTAINER" dig "@$server" www.child.example.corp A +norecurse +ignore +time=2 +tries=1 +noall +comments +answer +authority
done

resolution="$(docker exec "$TEST_CONTAINER" dig @198.41.0.23 www.child.example.corp A +time=10 +tries=1 +noall +comments +answer +authority)"
grep -E 'HEADER|flags:|ANSWER:' <<< "$resolution"
grep -E 'www\.child\.example\.corp\..*A[[:space:]]+192\.0\.2\.90' <<< "$resolution"
grep -Eq 'status: NOERROR' <<< "$resolution"
grep -Eq 'www\.child\.example\.corp\..*A[[:space:]]+192\.0\.2\.90' <<< "$resolution"
cyclic_referral="$(docker exec "$TEST_CONTAINER" dig @198.41.0.6 www.cyclea.example.corp A +norecurse +ignore +time=2 +tries=1 +noall +comments +additional)"
grep -Eq '^ns\.cycleb\.example\.corp\..*IN[[:space:]]+A[[:space:]]+198\.41\.0\.7' <<< "$cyclic_referral" || { echo "referral without sibling glue: $cyclic_referral" >&2; exit 1; }
cyclic_answer="$(docker exec "$TEST_CONTAINER" dig @198.41.0.23 www.cyclea.example.corp A +time=10 +tries=1 +short)"
[[ "$cyclic_answer" == 192.0.2.91 ]] || { echo "Unbound did not resolve the cyclic delegation: $cyclic_answer" >&2; exit 1; }
echo "PASS Unbound 1.26.2 resolved a zone whose name server is in a sibling zone that depends on it, through sibling glue"
rdns_log="$(docker logs "$RDNS_CONTAINER" 2>&1 | python3 -c 'import re,sys; print(re.sub(r"\x1b\[[0-9;]*m", "", sys.stdin.read()))')"
printf '%s\n' "$rdns_log" > "$WORK_DIR/rdns-query-log.txt"
grep -Eq 'client=198\.41\.0\.23 .*qname=www\.child\.example\.corp\.? .*transport="udp"' <<< "$rdns_log"
grep -Eq 'client=198\.41\.0\.23 .*qname=www\.child\.example\.corp\.? .*transport="tcp"' <<< "$rdns_log"
echo "unbound_upstream_transports=udp,tcp"
echo "PASS Unbound 1.26.2 independently resolved the child A record after rDNS returned TC over UDP and the full 8-NS/128-glue referral over TCP"
