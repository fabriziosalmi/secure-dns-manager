#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 6698 and RFC 8162: one zone file in rDNS and in BIND, with the TLSA
# examples of RFC 6698, records of certificates made for this run (whole
# certificates too, which need TCP), the SMIMEA name of RFC 8162 section 3 and
# the other forms that a zone file allows. BIND and a second rDNS serve the zone
# signed by dnssec-signzone, which also rewrites the records in BIND's text
# form. Answers must be equal over UDP and TCP, with and without DNSSEC data,
# and also through an rDNS resolver that forwards to BIND, and from its cache.
# The records are then used as their clients do: delv must validate them, OpenSSL
# must accept a TLS server with each TLSA record that rDNS sends, and a signed
# message must verify with the certificate of the SMIMEA record.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-dane-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dane.XXXXXX")"
mkdir "$WORK_DIR/zones" "$WORK_DIR/signed"
chmod 755 "$WORK_DIR" "$WORK_DIR/zones" "$WORK_DIR/signed"

TLS_PID=""
cleanup() {
  local exit_code=$?
  trap - EXIT
  [[ -z "$TLS_PID" ]] || kill "$TLS_PID" 2>/dev/null || true
  for name in bind auth signed resolver; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -30 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

# A CA, a TLS server certificate and an S/MIME certificate.
(
  umask 077
  mkdir "$WORK_DIR/tls"
  cd "$WORK_DIR/tls"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj '/CN=rDNS test CA' 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout www.key -out www.csr -subj '/CN=www.rr.test' 2>/dev/null
  printf 'subjectAltName=DNS:www.rr.test\n' > www.ext
  openssl x509 -req -in www.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile www.ext -out www.pem 2>/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -keyout hugh.key -out hugh.pem -days 2 -subj '/CN=hugh' -addext 'subjectAltName=email:hugh@rr.test' 2>/dev/null
)
hex() { od -An -v -tx1 | tr -d ' \n'; }
certificate() { openssl x509 -in "$WORK_DIR/tls/$1.pem" -outform DER; }
public_key() { openssl x509 -in "$WORK_DIR/tls/$1.pem" -noout -pubkey | openssl pkey -pubin -outform DER; }
HUGH="$(printf hugh | sha256sum | cut -c1-56)._smimecert"
[[ "$HUGH" == c93f1e400f26708f98cb19d936620da35eec8f72e57f9eec01c1afd6._smimecert ]] || { echo "wrong SMIMEA name: $HUGH" >&2; exit 1; }

cat > "$WORK_DIR/zones/rr.test.zone" <<ZONE
\$ORIGIN rr.test.
\$TTL 300
@                SOA   ns hostmaster 1 3600 900 604800 300
@                NS    ns
ns               A     192.0.2.1
; RFC 6698 section 2.3
_443._tcp.rfc    TLSA (
      0 0 1 d2abde240d7cd3ee6b4b28c54df034b9
            7983a1d16e8a410e4561cb106618e971 )
                 TLSA (
      1 1 2 92003ba34942dc74152e2f2c408d29ec
            a5a520e7f2e06bb944f4dca346baf63c
            1b177615d466f6c4b71c216a50292bd5
            8c9ebdd2f74e38fe51ffd48c43326cbc )
; One record for each way to name the certificate, whole ones included
_443._tcp.www    TLSA 3 0 0 $(certificate www | hex)
                 TLSA 3 1 0 $(public_key www | hex)
                 TLSA 3 0 1 $(certificate www | sha256sum | cut -d' ' -f1)
                 TLSA 3 1 1 $(public_key www | sha256sum | cut -d' ' -f1)
                 TLSA 3 1 2 $(public_key www | sha512sum | cut -d' ' -f1)
                 TLSA 2 0 1 $(certificate ca | sha256sum | cut -d' ' -f1)
                 TLSA 2 1 2 $(public_key ca | sha512sum | cut -d' ' -f1)
_25._tcp.www     CNAME _443._tcp.www
; RFC 8162 section 3: the name for hugh@
$HUGH            SMIMEA 3 0 0 $(certificate hugh | hex)
; Numbers without a meaning today, letter case, odd words, generic form
future           TLSA  255 255 255 ab
                 TLSA  4 2 3 ABcd
                 SMIMEA 4 2 3 a bc d
generic          TYPE52 \\# 35 030101d2abde240d7cd3ee6b4b28c54df034b97983a1d16e8a410e4561cb106618e971
                 SMIMEA \\# 5 030100abcd
*.lab            TLSA 3 1 0 0123456789
                 SMIMEA 3 1 0 0123456789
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
zone "rr.test" { type primary; file "/work/signed/rr.test.zone"; };
CONF
common='[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]'
for role in auth signed; do
  directory=zones
  [[ "$role" == auth ]] || directory=signed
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
docker run --platform linux/amd64 --rm --user 0 --entrypoint sh -v "$WORK_DIR:/work" "$BIND_IMAGE" -ec '
  mkdir /tmp/keys && cd /tmp/keys
  dnssec-keygen -q -a ECDSAP256SHA256 -f KSK rr.test >/dev/null
  dnssec-keygen -q -a ECDSAP256SHA256 rr.test >/dev/null
  dnssec-signzone -q -S -K . -o rr.test -f /work/signed/rr.test.zone /work/zones/rr.test.zone >/dev/null 2>&1
  key="$(grep -h "DNSKEY 257" ./*.key | sed "s/.*DNSKEY 257 3 13 //")"
  echo "trust-anchors { rr.test. static-key 257 3 13 \"$key\"; };" > /work/anchor.conf
  chmod 644 /work/signed/rr.test.zone /work/anchor.conf'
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

names=(_443._tcp.rfc _443._tcp.www _25._tcp.www "$HUGH" future generic host.lab ns HoSt.LaB _443._TCP.RFC absent)
for type in TLSA SMIMEA; do printf "%s.rr.test $type\n" "${names[@]}"; done > "$WORK_DIR/questions"

# The files that the signing container wrote belong to root in CI.
find "$WORK_DIR" -path "$WORK_DIR/tls" -prune -o -type f -user "$(id -u)" -exec chmod 644 {} +

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
for role in auth signed resolver; do
  docker run -d --name "$RUN_ID-$role" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$role.toml" >/dev/null
done
for name in bind auth signed resolver; do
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
  echo "PASS $label: $(wc -l < "$WORK_DIR/questions") questions, $(grep -c ' CLASS1 ' <<< "$expected") records equal to BIND"
}
for transport in +notcp +tcp; do
  expected="$(ask bind +norecurse "$transport")"
  grep -q ' ANSWER _443\._tcp\.www\.rr\.test\. .* TYPE52 .* 030000' <<< "$expected" || fail "BIND sent no TLSA data: $expected"
  compare "auth, $transport" "$expected" "$(ask auth +norecurse "$transport")"
  expected="$(ask bind +norecurse +dnssec +authority "$transport")"
  grep -q ' AUTHORITY .* TYPE46 ' <<< "$expected" || fail "BIND sent no signatures: $expected"
  compare "signed, $transport" "$expected" "$(ask signed +norecurse +dnssec +authority "$transport")"
done
expected="$(ask bind +norecurse +nottlid)"
for source in upstream cache; do
  compare "resolver, $source" "$expected" "$(ask resolver +recurse +nottlid)"
done
# The whole certificates do not fit in a UDP answer.
for name in bind auth; do
  docker exec "$RUN_ID-bind" dig "@$(address "$name")" +norecurse +ignore +notcp _443._tcp.www.rr.test TLSA | grep -q '^;; flags:.* tc' || fail "$name does not truncate a large answer"
done
echo "PASS a large answer is truncated over UDP, as in BIND"

validate() {
  local answer
  answer="$(docker exec "$RUN_ID-bind" delv "@$(address signed)" -a /work/anchor.conf +root=rr.test "$1.rr.test" "$2" 2>&1 || true)"
  grep -qF "$3" <<< "$answer" || fail "delv does not validate $1 $2: $answer"
}
validate _443._tcp.www TLSA "; fully validated"
validate _25._tcp.www TLSA "; fully validated"
validate "$HUGH" SMIMEA "; fully validated"
validate Host.Lab SMIMEA "; fully validated"
validate ns TLSA "; negative response, fully validated"
echo "PASS delv validates the TLSA and SMIMEA answers of rDNS, empty ones included"

records() { docker exec "$RUN_ID-bind" dig "@$(address signed)" +short +nosplit "$1.rr.test" "$2"; }
cat "$WORK_DIR/tls/www.pem" "$WORK_DIR/tls/ca.pem" > "$WORK_DIR/tls/chain.pem"
openssl s_server -accept 127.0.0.1:0 -key "$WORK_DIR/tls/www.key" -cert "$WORK_DIR/tls/www.pem" -cert_chain "$WORK_DIR/tls/chain.pem" -www > "$WORK_DIR/tls/server.log" 2>&1 &
TLS_PID=$!
for _ in $(seq 1 40); do
  TLS_PORT="$(sed -n 's/^ACCEPT .*:\([0-9]*\)$/\1/p' "$WORK_DIR/tls/server.log")"
  [[ -z "$TLS_PORT" ]] || break
  sleep 0.25
done
[[ -n "$TLS_PORT" ]] || fail "openssl s_server did not start: $(cat "$WORK_DIR/tls/server.log")"
dane() {
  timeout 10 openssl s_client -connect "127.0.0.1:$TLS_PORT" -brief -verify_return_error \
    -dane_tlsa_domain www.rr.test -dane_tlsa_rrdata "$1" < /dev/null 2>&1
}
count=0
while read -r record; do
  output="$(dane "$record")" || fail "OpenSSL refuses TLSA ${record:0:60}: $output"
  grep -q '^Verification: OK' <<< "$output" || fail "TLSA ${record:0:60} is not verified: $output"
  count=$((count + 1))
done < <(records _443._tcp.www TLSA)
(( count == 7 )) || fail "$count TLSA records instead of 7"
if dane "3 1 1 $(public_key hugh | sha256sum | cut -d' ' -f1)" >/dev/null; then fail "OpenSSL accepts the TLSA record of another key"; fi
echo "PASS OpenSSL accepts the TLS server with each of the $count TLSA records that rDNS sends"

# printf turns the hexadecimal text into octets.
printf "$(records "$HUGH" SMIMEA | sed 's/^3 0 0 //; s/../\\x&/g')" | openssl x509 -inform DER -out "$WORK_DIR/tls/dns.pem"
echo "signed message" > "$WORK_DIR/tls/message"
openssl cms -sign -nocerts -in "$WORK_DIR/tls/message" -signer "$WORK_DIR/tls/hugh.pem" -inkey "$WORK_DIR/tls/hugh.key" -out "$WORK_DIR/tls/signed.eml"
verify() { openssl cms -verify -noverify -certfile "$WORK_DIR/tls/$1.pem" -in "$WORK_DIR/tls/signed.eml" 2>&1; }
output="$(verify dns)" || fail "the message does not verify with the SMIMEA certificate: $output"
if verify www >/dev/null; then fail "the message verifies with another certificate"; fi
echo "PASS a signed message verifies with the certificate of the SMIMEA record"

for rdata in 'TLSA 3 1 0' 'TLSA \# 3 030100' 'SMIMEA \# 2 0301' 'TLSA 3 0 0 abc' 'TLSA PKIX-TA 1 0 abcd'; do
  printf '$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\nns A 192.0.2.1\nhost %s\n' "$rdata" > "$WORK_DIR/zones/rr.test.zone"
  if docker exec "$RUN_ID-bind" named-checkzone -q rr.test /work/zones/rr.test.zone; then fail "BIND accepts $rdata"; fi
  docker restart -t 1 "$RUN_ID-auth" >/dev/null
  refused=0
  for _ in $(seq 1 40); do
    if docker logs --since "$(docker inspect -f '{{.State.StartedAt}}' "$RUN_ID-auth")" "$RUN_ID-auth" 2>&1 | grep -q 'line 5: invalid rdata'; then refused=1; break; fi
    sleep 0.25
  done
  (( refused == 1 )) || fail "rDNS accepts $rdata"
done
echo "PASS rDNS refuses the zones that BIND refuses"
