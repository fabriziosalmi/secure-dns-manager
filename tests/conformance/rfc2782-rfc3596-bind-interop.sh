#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 2782 and RFC 3596: one zone file in rDNS and in BIND, with SRV and AAAA
# records in the forms that a zone file allows, the IPv6 reverse zone, and
# NS, MX and SRV records whose targets have A and AAAA records, also from a
# wildcard. Answers and additional data must be equal over UDP and TCP; the
# answers also through an rDNS resolver that forwards to BIND, and from its
# cache.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-srv-aaaa-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-srv-aaaa.XXXXXX")"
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

REVERSE=8.b.d.0.1.0.0.2.ip6.arpa
mkdir -p "$WORK_DIR/zones"
cat > "$WORK_DIR/zones/srv.test.zone" <<'ZONE'
$ORIGIN srv.test.
$TTL 5m
@            IN SOA   ns1 hostmaster 1 3600 900 604800 300
             IN NS    ns1
             IN NS    ns2.srv.test.
             IN NS    ns.elsewhere.invalid.
             IN MX    10 mail
             IN MX    20 v4only
ns1          IN A     192.0.2.1
ns1          IN AAAA  2001:db8::1
ns2          IN AAAA  2001:db8::2
mail         IN A     192.0.2.3
             IN A     192.0.2.33
             IN AAAA  2001:db8::3
             IN AAAA  2001:db8::33
v4only       IN A     192.0.2.4
; SRV: relative and absolute targets, other field order, limits, parentheses,
; a repeated owner, the generic form, another port for one target.
_ldap._tcp   IN SRV   0 1 389 ns1
             IN SRV   0 3 389 mail.srv.test.
_LDAP._UDP   3600 IN SRV 65535 65535 65535 v4only
_multi._tcp  SRV (    1     ; priority
                      2     ; weight
                      3     ; port
                      ns2 ) ; target
_ports._tcp  IN 60 SRV 1 1 80 mail
             IN 60 SRV 1 1 81 mail
_generic._tcp IN TYPE33 \# 11 0001 0002 0050 036e7331 00
_none._tcp   IN SRV   0 0 0 .
_away._tcp   IN SRV   1 1 1 host.elsewhere.invalid.
_wild._tcp   IN SRV   1 1 1 any.hosts
_hidden._tcp IN SRV   1 1 1 known.hosts
*._any._tcp  IN SRV   1 1 1 ns1
*.hosts      IN A     192.0.2.80
*.hosts      IN AAAA  2001:db8::80
known.hosts  IN AAAA  2001:db8::81
$ORIGIN sub.srv.test.
_sub._tcp    IN SRV   5 5 5 @
@            IN AAAA  2001:db8::5
; AAAA: the text forms of RFC 3513 section 2.2.
$ORIGIN v6.srv.test.
full         IN AAAA  4321:0:1:2:3:4:567:89ab
zeros        IN AAAA  2001:0db8:0000:0000:0000:0000:0000:0001
upper        IN AAAA  2001:DB8::ABCD
any          IN AAAA  ::
loopback     IN AAAA  ::1
tail         IN AAAA  2001:db8::
mapped       IN AAAA  ::ffff:192.0.2.128
compatible   IN AAAA  ::192.0.2.129
translated   IN AAAA  64:ff9b::192.0.2.130
seven        IN AAAA  1:2:3:4:5:6:7::
middle       IN AAAA  1:2:3::5:6:7:8
generic      IN AAAA  \# 16 20010db8000000000000000000000099
set          IN AAAA  2001:db8::a
             IN AAAA  2001:db8::b
             IN AAAA  2001:db8::c
ZONE
cat > "$WORK_DIR/zones/$REVERSE.zone" <<'ZONE'
$TTL 300
@ IN SOA ns1.srv.test. hostmaster.srv.test. 1 3600 900 604800 300
@ IN NS  ns1.srv.test.
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0 IN PTR ns1.srv.test.
D.C.B.A.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0 IN PTR upper.v6.srv.test.
ZONE
cat > "$WORK_DIR/named.conf" <<CONF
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
zone "srv.test" { type primary; file "/work/zones/srv.test.zone"; };
zone "$REVERSE" { type primary; file "/work/zones/$REVERSE.zone"; };
CONF
common='[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]'
cat > "$WORK_DIR/auth.toml" <<CONF
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[authoritative]
source = "zone-files"
directory = "/work/zones"
$common
CONF

docker network create --internal "$RUN_ID" >/dev/null
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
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
if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
for role in auth resolver; do
  docker run -d --name "$RUN_ID-$role" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$role.toml" >/dev/null
done
AUTH_IP="$(address auth)"
RESOLVER_IP="$(address resolver)"

for ip in "$BIND_IP" "$AUTH_IP" "$RESOLVER_IP"; do
  ready=0
  for _ in $(seq 1 40); do
    if docker exec "$RUN_ID-bind" dig "@$ip" +time=1 +tries=1 ns1.srv.test A 2>/dev/null | grep -q 'status: NOERROR'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || { echo "$ip did not become ready" >&2; exit 1; }
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

{
  for owner in _ldap._tcp _ldap._udp _multi._tcp _ports._tcp _generic._tcp _none._tcp _away._tcp _wild._tcp _hidden._tcp x._any._tcp _sub._tcp.sub; do
    echo "$owner.srv.test SRV"
  done
  echo "srv.test NS"
  echo "srv.test MX"
  for owner in ns1 ns2 any.hosts sub full.v6 zeros.v6 upper.v6 any.v6 loopback.v6 tail.v6 mapped.v6 compatible.v6 translated.v6 seven.v6 middle.v6 generic.v6 set.v6; do
    echo "$owner.srv.test AAAA"
  done
  # A name with only an A record, and one that does not exist.
  echo "v4only.srv.test AAAA"
  echo "absent.v6.srv.test AAAA"
  echo "-x 2001:db8::1"
  echo "-x 2001:db8::abcd"
} > "$WORK_DIR/questions"
chmod 644 "$WORK_DIR/questions"
questions="$(grep -c . "$WORK_DIR/questions")"

# One line for each record, with its section. RDATA is shown as octets, so that
# neither server's text form counts.
ask() {
  docker exec "$RUN_ID-bind" dig "@$1" +time=2 +tries=1 +noall +comments +answer "${@:2}" +unknownformat -f /work/questions 2>&1 \
    | awk '/status:/ { split($0, a, "status: "); split(a[2], b, ","); n++; print n, b[1]; next }
           /^;; [A-Z]+ SECTION/ { section = $2; next }
           /^;;.*(error|timed out|unexpected)/ { print; next }
           /^[^;]/ { $1 = tolower($1); if (section != "AUTHORITY") print n, section, $0 }' \
    | sort || true
}
compare() {
  local label="$1" expected="$2" actual="$3"
  if [[ "$actual" != "$expected" ]]; then
    echo "$label differs from BIND" >&2
    diff <(echo "$expected") <(echo "$actual") >&2 || true
    exit 1
  fi
  echo "PASS $label: $questions questions, $(grep -c ' CLASS1 ' <<< "$expected") records equal to BIND"
}
for transport in +notcp +tcp; do
  expected="$(ask "$BIND_IP" +norecurse +additional "$transport")"
  answers="$(grep -c ' ANSWER ' <<< "$expected")"
  additional="$(grep -c ' ADDITIONAL ' <<< "$expected")"
  (( answers == 39 && additional == 26 )) \
    || { echo "BIND returned $answers answers and $additional additional records: $expected" >&2; exit 1; }
  compare "authoritative $transport" "$expected" "$(ask "$AUTH_IP" +norecurse +additional "$transport")"
done
expected="$(ask "$BIND_IP" +norecurse +nottlid)"
for source in upstream cache; do
  compare "resolver, $source" "$expected" "$(ask "$RESOLVER_IP" +recurse +nottlid)"
done
