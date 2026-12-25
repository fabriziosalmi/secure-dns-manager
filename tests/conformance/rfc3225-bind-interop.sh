#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 3225: the DO bit. One signed zone in rDNS and in BIND, asked with and
# without DO: the records must be equal, with no DNSSEC record for DO=0 unless
# the question names its type. Every kind of response must repeat the bit. An
# rDNS resolver that does not validate must still set DO on its own queries
# (BIND logs them), and serve both kinds of client from one cache entry.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-do-bit-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-do-bit.XXXXXX")"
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

mkdir -p "$WORK_DIR/zones" "$WORK_DIR/sign"
chmod 777 "$WORK_DIR/sign"
cat > "$WORK_DIR/sign/do.test" <<'ZONE'
$ORIGIN do.test.
$TTL 300
@         IN SOA   ns1 hostmaster 1 3600 900 604800 300
          IN NS    ns1
          IN MX    10 mail
ns1       IN A     192.0.2.1
mail      IN A     192.0.2.2
          IN AAAA  2001:db8::2
www       IN A     192.0.2.3
alias     IN CNAME www
*.wild    IN A     192.0.2.4
plain     IN NS    ns.plain
ns.plain  IN A     192.0.2.5
secure    IN NS    ns.secure
          IN DS    12345 13 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
ns.secure IN A     192.0.2.6
ZONE
docker run --rm --platform linux/amd64 --user root -v "$WORK_DIR/sign:/sign" -w /sign --entrypoint sh "$BIND_IMAGE" -c \
  'dnssec-keygen -q -a ECDSAP256SHA256 -f KSK do.test >/dev/null && dnssec-keygen -q -a ECDSAP256SHA256 do.test >/dev/null && dnssec-signzone -q -S -o do.test -f do.test.zone do.test >/dev/null && chmod 644 do.test.zone'
cp "$WORK_DIR/sign/do.test.zone" "$WORK_DIR/zones/do.test.zone"
cat > "$WORK_DIR/named.conf" <<'CONF'
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  allow-transfer { any; };
  minimal-responses no-auth;
  querylog yes;
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "do.test" { type primary; file "/work/zones/do.test.zone"; };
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
[authoritative.transfer]
enabled = true
allow_transfer = ["0.0.0.0/0"]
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
query() { docker exec "$RUN_ID-bind" dig +time=2 +tries=1 "$@" 2>&1 || true; }

for ip in "$BIND_IP" "$AUTH_IP" "$RESOLVER_IP"; do
  ready=0
  for _ in $(seq 1 40); do
    if query "@$ip" ns1.do.test TXT | grep -q 'status: NOERROR'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || { echo "$ip did not become ready" >&2; exit 1; }
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

cat > "$WORK_DIR/questions" <<'QUESTIONS'
www.do.test A
www.do.test AAAA
alias.do.test A
x.wild.do.test A
absent.do.test A
do.test SOA
do.test MX
do.test DNSKEY
secure.do.test DS
plain.do.test DS
www.do.test NSEC
www.do.test RRSIG
QUESTIONS
cat > "$WORK_DIR/referrals" <<'QUESTIONS'
a.plain.do.test A
a.secure.do.test A
QUESTIONS
# Only for the resolver: an authoritative rDNS answers ANY with one RRset
# (RFC 8482).
{ cat "$WORK_DIR/questions"; echo "www.do.test ANY"; } > "$WORK_DIR/recursive"
chmod 644 "$WORK_DIR/questions" "$WORK_DIR/recursive" "$WORK_DIR/referrals"

# One line for each record, with its section, and one for the DO bit.
ask() {
  query "@$1" "${@:3}" +noall +comments +answer +authority +additional -f "/work/$2" \
    | awk '/status:/ { split($0, a, "status: "); split(a[2], b, ","); n++; print n, b[1]; next }
           /EDNS: version/ { print n, "DO", ($0 ~ /flags: do/); next }
           /^;; [A-Z]+ SECTION/ { section = $2; next }
           /^;;.*(error|timed out|unexpected)/ { print; next }
           /^[^;]/ { print n, section, $0 }' | tr -s ' \t' ' ' | sort
}
compare() {
  if [[ "$3" != "$2" ]]; then
    echo "$1 differs from BIND" >&2
    diff <(echo "$2") <(echo "$3") >&2 || true
    exit 1
  fi
  echo "PASS $1: $(grep -c ' IN ' <<< "$2") records and $(grep -c ' DO ' <<< "$2" || true) DO bits equal to BIND"
}
signatures() { grep -c ' IN RRSIG ' <<< "$1" || true; }

for transport in +notcp +tcp; do
  for bit in +nodnssec +dnssec; do
    for file in questions referrals; do
      expected="$(ask "$BIND_IP" "$file" +norecurse +edns=0 "$bit" "$transport")"
      # Without DO, only the question for RRSIG has signatures.
      if [[ "$bit" == +nodnssec && "$file" == referrals ]]; then (( $(signatures "$expected") == 0 )); fi
      if [[ "$bit" == +dnssec ]]; then (( $(signatures "$expected") >= 2 )); fi
      compare "authoritative $file $bit $transport" "$expected" "$(ask "$AUTH_IP" "$file" +norecurse +edns=0 "$bit" "$transport")"
    done
  done
done

# A zone transfer has the DNSSEC records whether or not DO is set.
transfer() { query "@$1" +tcp "$2" +noall +answer do.test AXFR | grep -v '^;' | tr -s ' \t' ' ' | sort; }
expected="$(transfer "$BIND_IP" +nodnssec)"
(( $(signatures "$expected") >= 10 ))
for bit in +nodnssec +dnssec; do
  compare "transfer $bit" "$expected" "$(transfer "$AUTH_IP" "$bit")"
done

# The resolver, whose cache keeps no additional data. DO=0 goes first, so that
# DO=1 finds what the first question cached.
for bit in +nodnssec +dnssec; do
  expected="$(ask "$BIND_IP" recursive +norecurse +edns=0 "$bit" +nottlid | grep -v ' ADDITIONAL ')"
  compare "resolver $bit" "$expected" "$(ask "$RESOLVER_IP" recursive +recurse +edns=0 "$bit" +nottlid | grep -v ' ADDITIONAL ')"
done
sent="$(docker logs "$RUN_ID-bind" 2>&1 | grep "client .* $RESOLVER_IP#.* query: " || true)"
total="$(grep -c 'query: ' <<< "$sent" || true)"
with_do="$(grep -cE ' [+-]E\(0\)[A-Z]*D' <<< "$sent" || true)"
# Thirteen questions, ANY once more because it is not cached, and the one that
# waited for the start.
(( total == 15 && with_do == 15 )) \
  || { echo "the resolver sent $total queries, $with_do with DO: $sent" >&2; exit 1; }
echo "PASS resolver queries: $total sent for 27 questions, all with DO"

# Each kind of response repeats the bit, and has no OPT when the query has none.
kinds=0
expect_do() {
  local ip="$1" status="$2"; shift 2
  local bit output
  for bit in +nodnssec +dnssec; do
    output="$(query "@$ip" +edns=0 "$bit" "$@")"
    grep -q "status: $status," <<< "$output" && grep -q 'EDNS: version' <<< "$output" \
      || { echo "$* $bit: no $status with an OPT: $output" >&2; exit 1; }
    if [[ "$bit" == +dnssec ]]; then grep -qE 'EDNS:.*flags: do' <<< "$output"; else ! grep -qE 'EDNS:.*flags: do' <<< "$output"; fi \
      || { echo "$* $bit: the DO bit was not copied: $output" >&2; exit 1; }
  done
  kinds=$((kinds + 1))
}
expect_do "$AUTH_IP" REFUSED other.test A
expect_do "$AUTH_IP" FORMERR www.do.test TYPE128
expect_do "$AUTH_IP" NOTIMP +opcode=STATUS www.do.test A
expect_do "$AUTH_IP" BADVERS +edns=1 +noednsnegotiation www.do.test A
expect_do "$AUTH_IP" NOERROR +ignore +bufsize=512 do.test DNSKEY
expect_do "$AUTH_IP" NOTAUTH +noall +comments +tcp other.test AXFR
expect_do "$RESOLVER_IP" REFUSED other.test A
for ip in "$AUTH_IP" "$RESOLVER_IP"; do
  output="$(query "@$ip" +noedns www.do.test A)"
  if ! grep -q 'status: NOERROR' <<< "$output" || grep -qE 'EDNS:|RRSIG' <<< "$output"; then
    echo "a query without EDNS got an OPT or a signature: $output" >&2; exit 1
  fi
done
echo "PASS $kinds kinds of response repeat the DO bit; no OPT without EDNS"
