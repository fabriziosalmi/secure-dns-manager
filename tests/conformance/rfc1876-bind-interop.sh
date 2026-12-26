#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 1876: one zone file in rDNS and in BIND, with the LOC examples of the RFC,
# the limits of each field and the short forms that a zone file allows. A second
# rDNS serves the file that BIND writes from it. Answers must be equal over UDP
# and TCP, and also through an rDNS resolver that forwards to BIND, and from its
# cache. The resolver must pass on a LOC version that it does not know (section
# 2: no assumptions about its format).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-rfc1876-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc1876.XXXXXX")"
mkdir "$WORK_DIR/zones" "$WORK_DIR/rewritten"
chmod 755 "$WORK_DIR" "$WORK_DIR/zones" "$WORK_DIR/rewritten"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in bind auth rewritten resolver; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -30 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

cat > "$WORK_DIR/zones/rr.test.zone" <<'ZONE'
$ORIGIN rr.test.
$TTL 300
@                SOA   ns hostmaster 1 3600 900 604800 300
@                NS    ns
ns               A     192.0.2.1
; Section 4
cambridge-net.kei.com        LOC   42 21 54 N 71 06 18 W -24m 30m
loiosh.kei.com               LOC   ( 42 21 43.952 N 71 5 6.344 W
                                    -24m 1m 200m )
pipex.net                    LOC   52 14 05 N 00 08 50 E 10m
curtin.edu.au                LOC   32 7 19 S 116 2 25 E 10m
rwy04L.logan-airport.boston  LOC   ( 42 21 28.764 N 71 00 51.617 W
                                    -44m 2000m )
; Section 3: optional fields and limits
degrees          LOC   42 N 71 W 0
minutes          LOC   42 21 N 71 5 W 0
lowest           LOC   90 S 180 W -100000.00 0 0 0
highest          LOC   90 0 0 N 180 0 0.000 E 42849672.95m 90000000.00m 90000000m 90000000m
almost           LOC   89 59 59.999 N 179 59 59.999 W 0.01
measures         LOC   0 N 0 E 0 0.09m 0.10m 0.99m
                 LOC   0 N 0 E 1 15m 1999m 25000m
                 LOC   0 N 0 E 2 12.34 99.99 9.99
fractions        LOC   0 0 .5 N 0 0 1. E .5 .5 .01m
                 LOC   0 0 1.1 S 0 0 1.12 W -.5m 5.
plus             LOC   0 N 0 E +5
*.wild           LOC   1 N 1 E 1
generic          TYPE29 \# 16 0012161380000000800000000098967f
ZONE
cat > "$WORK_DIR/named.conf" <<'CONF'
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  minimal-responses no-auth;
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "rr.test" { type primary; file "/work/zones/rr.test.zone"; };
zone "future.test" { type primary; file "/work/future.zone"; };
CONF
cat > "$WORK_DIR/future.zone" <<'ZONE'
$TTL 300
@  SOA  ns.rr.test. hostmaster.rr.test. 1 3600 900 604800 300
@  NS   ns.rr.test.
@  LOC  \# 5 0100aabbcc
ZONE
common='[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]'
for role in auth rewritten; do
  directory=zones
  [[ "$role" == auth ]] || directory=rewritten
  cat > "$WORK_DIR/$role.toml" <<CONF
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[authoritative]
source = "zone-files"
directory = "/work/$directory"
$common
CONF
done

fail() { echo "$1" >&2; exit 1; }
docker network create --internal "$RUN_ID" >/dev/null
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
docker exec "$RUN_ID-bind" named-compilezone -q -o - rr.test /work/zones/rr.test.zone > "$WORK_DIR/rewritten/rr.test.zone"
grep -Eq 'LOC[[:space:]]+42 21 54.000 N 71 6 18.000 W -24.00m 30m 10000m 10m' "$WORK_DIR/rewritten/rr.test.zone" || fail "BIND did not write the zone as expected"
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

names=(cambridge-net.kei.com loiosh.kei.com pipex.net curtin.edu.au rwy04l.logan-airport.boston degrees minutes
  lowest highest almost measures fractions plus a.wild generic ns absent)
printf '%s.rr.test LOC\n' "${names[@]}" > "$WORK_DIR/questions"
find "$WORK_DIR" -type f -exec chmod 644 {} +

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
for role in auth rewritten resolver; do
  docker run -d --name "$RUN_ID-$role" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$role.toml" >/dev/null
done
for name in bind auth rewritten resolver; do
  ready=0
  for _ in $(seq 1 40); do
    if docker exec "$RUN_ID-bind" dig "@$(address "$name")" +time=1 +tries=1 ns.rr.test A 2>/dev/null | grep -q '192\.0\.2\.1'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || fail "$name did not become ready"
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

# One line for each record, with its section. RDATA is shown as octets, so that
# neither server's text form counts.
ask() {
  docker exec "$RUN_ID-bind" dig "@$(address "$1")" +time=2 +tries=1 +noall +comments +answer "${@:2}" +unknownformat -f /work/questions 2>&1 \
    | awk '/status:/ { split($0, a, "status: "); split(a[2], b, ","); n++; print n, b[1]; next }
           /^;; [A-Z]+ SECTION/ { section = $2; next }
           /^;;.*(error|timed out|unexpected)/ { print; next }
           /^[^;]/ { $1 = tolower($1); print n, section, $0 }' \
    | sort || true
}
compare() {
  local label="$1" expected="$2" actual="$3"
  if [[ "$actual" != "$expected" ]]; then
    echo "$label differs from BIND" >&2
    diff <(echo "$expected") <(echo "$actual") >&2 || true
    exit 1
  fi
  echo "PASS $label: ${#names[@]} questions, $(grep -c ' CLASS1 ' <<< "$expected") records equal to BIND"
}
for transport in +notcp +tcp; do
  expected="$(ask bind +norecurse "$transport")"
  grep -q ' ANSWER degrees\.rr\.test\. .* TYPE29 .*001216138903210070C3DA8000989680' <<< "$expected" || fail "BIND sent no LOC data: $expected"
  for role in auth rewritten; do
    compare "$role, $transport" "$expected" "$(ask "$role" +norecurse "$transport")"
  done
done
expected="$(ask bind +norecurse +nottlid)"
for source in upstream cache; do
  compare "resolver, $source" "$expected" "$(ask resolver +recurse +nottlid)"
done
for server in bind resolver; do
  answer="$(docker exec "$RUN_ID-bind" dig "@$(address "$server")" +time=2 +tries=1 +short +unknownformat future.test LOC | tr -d ' ')"
  [[ "$answer" == '\#50100AABBCC' ]] || fail "$server: unexpected answer for LOC version 1: $answer"
done
echo "PASS an unknown LOC version goes through the resolver unchanged"
