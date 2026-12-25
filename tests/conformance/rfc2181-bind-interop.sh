#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 2181 against BIND.
# Section 11: a zone whose name and records have unusual labels (RFC 2317 `/`,
# leading hyphen, escaped dot and space, binary octets) is served by rDNS, also
# to BIND as a secondary and through an rDNS resolver, with the answers BIND
# gives as primary.
# Section 4.1: rDNS listens on the wildcard address of a host with two
# addresses, and answers from the one that was asked. dig discards other replies.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-rfc2181-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc2181.XXXXXX")"
chmod 755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in bind auth resolver; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" >&2 2>&1 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

ZONE='0/25.2.0.192.in-addr.arpa'
mkdir -p "$WORK_DIR/zones"
# A file name cannot have the `/` of the zone name.
ZONE_FILE="$WORK_DIR/zones/0\\04725.2.0.192.in-addr.arpa.zone"
cat > "$ZONE_FILE" <<'ZONE'
$TTL 300
@            IN SOA ns1.example. first\.last.example. 1 3600 900 604800 300
@            IN NS  ns1.example.
1            IN PTR host1.example.
-a-          IN PTR host2.example.
b\.c         IN PTR host3.example.
d\032e       IN PTR host4.example.
\000\200\255 IN PTR host5.example.
f\@g         IN PTR h\/i.example.
j/k          IN A   192.0.2.1
j/k          IN A   192.0.2.2
ZONE
chmod 644 "$ZONE_FILE"
cp "$ZONE_FILE" "$WORK_DIR/primary.zone"

docker network create --internal "$RUN_ID" >/dev/null
SUBNET="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$RUN_ID")"
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }

common="[listeners]
udp = [\"0.0.0.0:53\"]
tcp = [\"0.0.0.0:53\"]
[control]
socket = \"/tmp/control.sock\"
[security]
sandbox = false
allow_recursion = [\"0.0.0.0/0\"]"
cat > "$WORK_DIR/auth.toml" <<CONF
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[authoritative]
source = "zone-files"
directory = "/work/zones"
[authoritative.transfer]
enabled = true
allow_transfer = ["$SUBNET"]
require_tsig = false
$common
CONF
if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
start_rdns() {
  docker run -d --name "$RUN_ID-$1" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$1.toml" >/dev/null
}
start_rdns auth
AUTH_IP="$(address auth)"
# BIND transfers the zone when it starts, so rDNS has to answer before that.
docker run --platform linux/amd64 --rm --network "$RUN_ID" --entrypoint dig "$BIND_IMAGE" \
  "@$AUTH_IP" +time=1 +tries=20 "$ZONE" SOA | grep -q 'status: NOERROR' \
  || { echo "rDNS did not become ready" >&2; exit 1; }

# BIND serves the zone as primary, and to its own host as secondary of rDNS.
cat > "$WORK_DIR/named.conf" <<CONF
options {
  directory "/tmp";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
view "secondary" {
  match-clients { 127.0.0.1; };
  zone "$ZONE" { type secondary; primaries { $AUTH_IP; }; masterfile-format text; file "/tmp/secondary.zone"; check-names ignore; };
};
view "primary" {
  match-clients { any; };
  zone "$ZONE" { type primary; file "/work/primary.zone"; check-names ignore; };
};
CONF
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
BIND_IP="$(address bind)"
cat > "$WORK_DIR/resolver.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$BIND_IP:53"]
dnssec = false
$common
CONF
start_rdns resolver
RESOLVER_IP="$(address resolver)"

# A second address for each rDNS host, set from a helper in its network.
second_address() {
  local extra="${1%.*}.$2"
  docker run --platform linux/amd64 --rm --user 0 --cap-add NET_ADMIN --network "container:$RUN_ID-$3" --entrypoint ip "$BIND_IMAGE" \
    addr add "$extra/${SUBNET#*/}" dev eth0
  echo "$extra"
}
AUTH_SECOND="$(second_address "$AUTH_IP" 201 auth)"
RESOLVER_SECOND="$(second_address "$RESOLVER_IP" 202 resolver)"

ask() { docker exec "$RUN_ID-bind" dig "@$1" +time=1 +tries=1 "${@:2}"; }
for ip in "$BIND_IP" 127.0.0.1 "$AUTH_IP" "$RESOLVER_IP"; do
  ready=0
  for _ in $(seq 1 40); do
    if ask "$ip" "$ZONE" SOA 2>/dev/null | grep -q 'status: NOERROR'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || { echo "$ip did not become ready" >&2; exit 1; }
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

cat > "$WORK_DIR/questions" <<QUESTIONS
$ZONE SOA
$ZONE NS
1.$ZONE PTR
-a-.$ZONE PTR
b\\.c.$ZONE PTR
d\\032e.$ZONE PTR
\\000\\200\\255.$ZONE PTR
f\\@g.$ZONE PTR
j/k.$ZONE A
QUESTIONS
chmod 644 "$WORK_DIR/questions"
# `-q` in the file, because a name can begin with a hyphen.
sed -i 's/^\(.*\) \([A-Z]*\)$/-q \1 -t \2/' "$WORK_DIR/questions"
answers() { docker exec "$RUN_ID-bind" dig "@$1" +time=2 +tries=1 +noall +answer +nottlid "$2" -f /work/questions 2>&1 | sort || true; }

expected="$(answers "$BIND_IP" +norecurse)"
count="$(grep -c . <<< "$expected")"
(( count == 10 )) || { echo "BIND returned $count records: $expected" >&2; exit 1; }
compare() {
  local actual
  actual="$(answers "$2" "$3")"
  if [[ "$actual" != "$expected" ]]; then
    echo "$1 differs from BIND" >&2
    diff <(echo "$expected") <(echo "$actual") >&2 || true
    exit 1
  fi
  echo "PASS $1: $count records equal to BIND"
}
compare "authoritative" "$AUTH_IP" +norecurse
compare "BIND as secondary of rDNS" 127.0.0.1 +norecurse
compare "authoritative, second address" "$AUTH_SECOND" +norecurse
compare "resolver, second address" "$RESOLVER_SECOND" +recurse
compare "resolver from the cache, second address" "$RESOLVER_SECOND" +recurse
compare "resolver, first address" "$RESOLVER_IP" +recurse
