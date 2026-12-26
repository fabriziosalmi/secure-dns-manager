#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 6891: EDNS(0). `rfc6891_edns_wire.py` sends the same requests to rDNS and
# to BIND: versions, flags, unknown options, malformed and misplaced OPTs and
# UDP payload sizes, for queries, zone transfers, NOTIFY and UPDATE. Then an
# rDNS resolver asks BIND servers that do not know EDNS and answer an OPT with
# FORMERR or NOTIMP, or ignore it: it must ask again without it where needed,
# and still use EDNS with its own client.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-edns-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-edns.XXXXXX")"
chmod 755 "$WORK_DIR"
OLD_SERVERS=(ednsformerr ednsnotimp noedns)

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in bind auth "${OLD_SERVERS[@]}" "${OLD_SERVERS[@]/%/-resolver}"; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" >&2 2>&1 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR/zones"
python3 - > "$WORK_DIR/zones/edns.test.zone" <<'PY'
print("""$TTL 300
@   IN SOA ns1 hostmaster 1 3600 900 604800 300
@   IN NS  ns1
ns1 IN A   192.0.2.1
www IN A   192.0.2.2""")
# TXT RRsets of about 0.5, 0.9 and 3 KB, around the UDP limits.
for owner, count in (("small", 6), ("medium", 11), ("big", 40)):
    for index in range(count):
        print(f'{owner} IN TXT "{index:02}-{"x" * 60}"')
PY
cat > "$WORK_DIR/named.conf" <<'CONF'
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  allow-transfer { any; };
  allow-notify { any; };
  minimal-responses yes;
  edns-udp-size 1232;
  max-udp-size 1232;
  querylog yes;
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "edns.test" { type primary; file "/work/zones/edns.test.zone"; };
CONF
common='[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
rate_limit = 100000
rrl_responses_per_second = 0
allow_recursion = ["0.0.0.0/0"]'
cat > "$WORK_DIR/auth.toml" <<CONF
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[authoritative]
source = "zone-files"
directory = "/work/zones"
[authoritative.transfer]
enabled = true
allow_transfer = ["0.0.0.0/0"]
allow_notify = ["0.0.0.0/0"]
$common
CONF

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create "$RUN_ID" >/dev/null
start_bind() {
  docker run --platform linux/amd64 -d --name "$RUN_ID-$1" --network "$RUN_ID" -p 127.0.0.1::53/udp -p 127.0.0.1::53/tcp \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf "${@:2}" >/dev/null
}
start_rdns() {
  docker run -d --name "$RUN_ID-$1" --network "$RUN_ID" -p 127.0.0.1::53/udp -p 127.0.0.1::53/tcp \
    -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$1.toml" >/dev/null
}
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
query() { docker exec "$RUN_ID-bind" dig +time=2 +tries=1 "$@" 2>&1 || true; }
wait_for() {
  for _ in $(seq 1 40); do
    if query "@$(address "$1")" +noedns ns1.edns.test A | grep -q 'status: NOERROR'; then return; fi
    sleep 0.25
  done
  echo "$1 did not become ready" >&2; exit 1
}

start_bind bind
start_rdns auth
for server in "${OLD_SERVERS[@]}"; do
  start_bind "$server" -T "$server"
  cat > "$WORK_DIR/$server-resolver.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$(address "$server"):53"]
dnssec = false
$common
CONF
  start_rdns "$server-resolver"
done
for name in bind auth "${OLD_SERVERS[@]}" "${OLD_SERVERS[@]/%/-resolver}"; do wait_for "$name"; done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

# The same number for UDP and TCP is not certain, so each has its own.
port() { docker port "$RUN_ID-$1" "53/$2" | head -1 | sed 's/.*://'; }
python3 "$ROOT_DIR/tests/conformance/rfc6891_edns_wire.py" \
  "$(port auth udp)" "$(port auth tcp)" "$(port bind udp)" "$(port bind tcp)"

for server in "${OLD_SERVERS[@]}"; do
  output="$(query "@$(address "$server")" +edns=0 +noednsnegotiation www.edns.test A)"
  status="$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<< "$output" | head -1)"
  case "$server:$status" in
    ednsformerr:FORMERR | ednsnotimp:NOTIMP) ;;
    noedns:NOERROR) if grep -q 'EDNS: version' <<< "$output"; then echo "BIND -T noedns sent an OPT" >&2; exit 1; fi ;;
    *) echo "BIND -T $server answered $status to an OPT" >&2; exit 1 ;;
  esac
  resolver="$(address "$server-resolver")"
  for owner in www.edns.test:A:192.0.2.2 big.edns.test:TXT:39-x; do
    IFS=: read -r qname qtype data <<< "$owner"
    output="$(query "@$resolver" +edns=0 "$qname" "$qtype")"
    if ! grep -q 'status: NOERROR' <<< "$output" || ! grep -q "$data" <<< "$output" || ! grep -q 'EDNS: version: 0' <<< "$output"; then
      echo "the resolver failed with BIND -T $server for $qname: $output" >&2; exit 1
    fi
  done
  echo "PASS resolver: works with a server without EDNS that answers $status to an OPT"
done
