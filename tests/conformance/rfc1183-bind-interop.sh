#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 1183: one zone file in rDNS and in BIND, with the examples of the RFC for
# AFSDB, RP, X25, ISDN and RT, and the other forms that a zone file allows. A
# second rDNS serves the file that BIND writes from it. Answers and additional
# data must be equal over UDP and TCP; the answers also through an rDNS
# resolver that forwards to BIND, and from its cache.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-rfc1183-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc1183.XXXXXX")"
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
; Section 1
toaster.com      AFSDB 1 bigbird.toaster.com.rr.test.
toaster.com      AFSDB 1 ernie.toaster.com
                 AFSDB 1 henson.toaster.com
bigbird.toaster.com A  192.0.2.11
ernie.toaster.com   A  192.0.2.12
femto.edu        AFSDB 2 green.femto.edu
                 AFSDB 2 turquoise.femto.edu
                 AFSDB 1 turquoise.femto.edu
                 AFSDB 1 orange.femto.edu
turquoise.femto.edu A  192.0.2.13
limits           AFSDB 65535 host.elsewhere.invalid.
                 AFSDB 0 ns
; Section 2
sayshell.umd.edu RP    louie.trantor.umd.edu. LAM1.people.umd.edu
lam1.people.umd.edu TXT (
      "Louis A. Mamakos, (301) 454-2946, don't call me at home!" )
trantor.umd.edu  RP    louie.trantor.umd.edu. LAM1.people.umd.edu
                 RP    root.trantor.umd.edu. ops.cs.umd.edu
                 RP    gregh.sunset.umd.edu.  .
nobody           RP    . .
dotted           RP    first\.last.rr.test. @
; Section 3
relay.prime.com  X25   311061700956
                 ISDN  150862028003217
                 A     192.0.2.20
sh.prime.com     ISDN  150862028003217 004
                 RT    2    relay.prime.com
                 RT    10   net.prime.com
*.prime.com      RT    90   relay.prime.com
net.prime.com    X25   "31106170095600"
quoted           ISDN  "150862028003217" "0aF"
mixed            ISDN  "+1 (508) \"62\"" 004
generic          TYPE19 \# 5 0431323334
                 TYPE20 \# 4 01310130
                 TYPE21 \# 5 ffff 016100
root             RT    65535 .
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
CONF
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
grep -Eq 'X25[[:space:]]+"311061700956"' "$WORK_DIR/rewritten/rr.test.zone" || fail "BIND did not write the zone as expected"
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

names=(toaster.com:AFSDB femto.edu:AFSDB limits:AFSDB sayshell.umd.edu:RP lam1.people.umd.edu:TXT
  trantor.umd.edu:RP nobody:RP dotted:RP relay.prime.com:X25 relay.prime.com:ISDN relay.prime.com:A
  sh.prime.com:ISDN sh.prime.com:RT other.prime.com:RT a.b.prime.com:RT net.prime.com:X25 quoted:ISDN mixed:ISDN
  generic:X25 generic:ISDN generic:RT root:RT ns:X25 absent.toaster.com:AFSDB)
printf '%s\n' "${names[@]}" | sed 's/:/.rr.test /' > "$WORK_DIR/questions"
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
  expected="$(ask bind +norecurse +additional "$transport")"
  grep -q ' ADDITIONAL relay\.prime\.com\.rr\.test\. .* TYPE20 ' <<< "$expected" || fail "BIND sent no additional data: $expected"
  for role in auth rewritten; do
    compare "$role, $transport" "$expected" "$(ask "$role" +norecurse +additional "$transport")"
  done
done
expected="$(ask bind +norecurse +nottlid)"
for source in upstream cache; do
  compare "resolver, $source" "$expected" "$(ask resolver +recurse +nottlid)"
done
