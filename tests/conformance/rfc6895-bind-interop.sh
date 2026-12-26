#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 6895, code points of the DNS. One question for each range of opcodes,
# types and classes, and for the unused header bit, goes to rDNS and BIND as
# authoritative servers, and to rDNS, BIND and Unbound as resolvers. Meta-types
# must not reach the server behind a resolver.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-codes-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-codes.XXXXXX")"
mkdir "$WORK_DIR/zones"
chmod 755 "$WORK_DIR" "$WORK_DIR/zones"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in rdns-auth bind-auth rdns bind unbound; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -20 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

cat > "$WORK_DIR/zones/example.test.zone" <<'ZONE'
$TTL 300
$ORIGIN example.test.
@ SOA ns hostmaster 1 3600 900 604800 60
@ NS ns
ns A 192.0.2.1
www A 192.0.2.2
www TYPE127 \# 2 0127
www TYPE256 \# 5 000a000161
www TYPE300 \# 2 0300
www TYPE32770 \# 2 3277
www TYPE61439 \# 2 6143
www TYPE61440 \# 2 6144
www TYPE65279 \# 2 6527
www TYPE65280 \# 2 6528
www TYPE65534 \# 2 6553
afs AFSDB 65280 www
ZONE
cat > "$WORK_DIR/rdns-auth.toml" <<'CONF'
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[authoritative]
source = "zone-files"
directory = "/work/zones"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
CONF
cat > "$WORK_DIR/bind-auth.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; querylog yes; pid-file "/tmp/named.pid"; };
zone "example.test" { type primary; file "/work/zones/example.test.zone"; check-spf ignore; };
CONF
chmod 644 "$WORK_DIR"/*.* "$WORK_DIR/zones"/*

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
run_rdns() { docker run -d --name "$RUN_ID-$1" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$1.toml" >/dev/null; }
run_bind() { docker run --platform linux/amd64 -d --name "$RUN_ID-$1" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/$1.conf" >/dev/null; }
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
run_rdns rdns-auth
run_bind bind-auth
server="$(address bind-auth)"
cat > "$WORK_DIR/rdns.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$server:53"]
dnssec = false
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONF
cat > "$WORK_DIR/bind.conf" <<CONF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion yes; allow-query { any; }; allow-recursion { any; }; dnssec-validation no; empty-zones-enable no; forward only; forwarders { $server; }; pid-file "/tmp/named.pid"; };
CONF
printf 'server:\n  username: ""\n  chroot: ""\n  directory: "/"\n  pidfile: ""\n  interface: 0.0.0.0@53\n  do-ip6: no\n  do-daemonize: no\n  use-syslog: no\n  access-control: 0.0.0.0/0 allow\n  module-config: "iterator"\n  local-zone: "test." nodefault\nforward-zone:\n  name: "."\n  forward-addr: %s\n' "$server" > "$WORK_DIR/unbound.conf"
chmod 644 "$WORK_DIR"/*.*
run_rdns rdns
run_bind bind
docker run -d --name "$RUN_ID-unbound" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" --user root --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null

fail() { echo "$1" >&2; exit 1; }
query() { local name="$1"; shift; docker exec "$RUN_ID-bind-auth" dig "@$(address "$name")" +tries=1 +time=5 "$@" 2>&1 || true; }
for name in rdns-auth bind-auth rdns bind unbound; do
  ready=0
  for _ in $(seq 1 40); do
    if query "$name" +time=1 www.example.test A | grep -q '192\.0\.2\.2'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || fail "$name did not become ready"
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"
echo "unbound_version=$(docker exec "$RUN_ID-unbound" unbound -V 2>&1 | head -1)"

# One line for each question: the status, and the data of the answer.
outline() {
  query "$@" | awk '
    /status:/ { if (line) print line; sub(/.*status: /, ""); sub(/,.*/, ""); line = $0; next }
    /^;/ { answer = /ANSWER SECTION/; next }
    answer && NF { sub(/^[^\t ]+[\t ]+[0-9]+[\t ]+/, ""); gsub(/[\t ]+/, " "); line = line " " $0 }
    END { print line }'
}
# compare LABEL SERVER REFERENCE DIG-ARGUMENTS
compare() {
  local label="$1" server="$2" reference="$3"; shift 3
  outline "$server" "$@" > "$WORK_DIR/$server.out"
  outline "$reference" "$@" > "$WORK_DIR/$reference.out"
  [[ "$(wc -l < "$WORK_DIR/$server.out")" == "$COUNT" ]] || fail "$label: missing replies: $(cat "$WORK_DIR/$server.out")"
  diff -u "$WORK_DIR/$reference.out" "$WORK_DIR/$server.out" >&2 || fail "$label: $server differs from $reference"
}

data_types=(0 1 99 103 104 127 256 300 32768 32770 61439 61440 65279 65280 65534 65535)
meta_types=(128 129 200 247 249 250)
questions() { local code; arguments=(); for code in "$@"; do arguments+=(www.example.test "TYPE$code"); done; COUNT=$#; }

for transport in +notcp +tcp; do
  questions "${data_types[@]}" "${meta_types[@]}" 41 253 254
  compare "types, $transport" rdns-auth bind-auth "$transport" "${arguments[@]}"
  arguments=(); COUNT=0
  # Opcodes 4 and 5 (NOTIFY, UPDATE) belong to RFC 1996 and RFC 2136.
  for opcode in 0 1 2 3 6 7 8 9 10 11 12 13 14 15; do
    arguments+=(www.example.test A "+opcode=$opcode"); COUNT=$((COUNT + 1))
  done
  compare "opcodes, $transport" rdns-auth bind-auth "$transport" "${arguments[@]}"
done
COUNT=1
compare "AFSDB subtype" rdns-auth bind-auth afs.example.test AFSDB
compare "Z bit" rdns-auth bind-auth www.example.test A +zflag
query rdns-auth www.example.test A +zflag +norec | grep -Eq '^;; flags: qr aa;.*' || fail "the Z bit is in the reply"
echo "PASS authoritative: types, opcodes and the Z bit as in BIND"

for reference in bind unbound; do
  # Unbound gives FORMERR for MAILB and MAILA, BIND gives NOTIMP.
  if [[ "$reference" == bind ]]; then questions "${data_types[@]}" "${meta_types[@]}" 253 254
  else questions "${data_types[@]}" "${meta_types[@]}"; fi
  compare "types behind a resolver" rdns "$reference" "${arguments[@]}"
done
seen="$(docker logs "$RUN_ID-bind-auth" 2>&1 | grep "client.*$(address rdns)#.*query: " | sed -E 's/.* query: [^ ]+ IN ([^ ]+) .*/\1/')"
grep -qx TYPE61440 <<< "$seen" || fail "the query log does not show the questions of rDNS: $seen"
if grep -Ex 'TYPE(129|200|247)|NXNAME|TKEY|TSIG|MAILA|MAILB|OPT' <<< "$seen" >&2; then fail "rDNS sent a meta-type upstream"; fi
echo "PASS resolver: types as in BIND and Unbound, no meta-type sent upstream"

# rDNS serves class IN only. BIND gives NOTIMP or FORMERR here.
for class in 0 2 4 5 128 254 255 256 57344 65280 65535; do
  query rdns-auth www.example.test A -c "CLASS$class" | grep -q 'status: REFUSED' || fail "class $class is not refused"
done
echo "PASS other classes are refused"
