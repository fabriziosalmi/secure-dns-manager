#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 8659: one zone file in rDNS and in BIND, with the CAA examples of the RFC
# and the other forms that a zone file allows. BIND and a second rDNS serve the
# zone signed by dnssec-signzone, which also rewrites the records in BIND's text
# form. Answers must be equal over UDP and TCP, with and without DNSSEC data,
# also when a certification authority climbs to a name without CAA (section 3)
# or follows an alias; and also through an rDNS resolver that forwards to BIND,
# and from its cache. delv must validate the answers of rDNS, empty ones and
# questions in mixed case included (section 6.4).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-rfc8659-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc8659.XXXXXX")"
mkdir "$WORK_DIR/zones" "$WORK_DIR/signed"
chmod 755 "$WORK_DIR" "$WORK_DIR/zones" "$WORK_DIR/signed"

cleanup() {
  local exit_code=$?
  trap - EXIT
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

cat > "$WORK_DIR/zones/rr.test.zone" <<'ZONE'
$ORIGIN rr.test.
$TTL 300
@                SOA   ns hostmaster 1 3600 900 604800 300
@                NS    ns
ns               A     192.0.2.1
@                CAA   0 issue "ca.example.net"
; Section 4.2
certs            CAA   0 issue "ca1.example.net"
                 CAA   0 issue "ca2.example.org"
nocerts          CAA   0 issue ";"
account          CAA   0 issue "ca1.example.net; account=230123"
; Section 4.3
wild             CAA   0 issue "ca1.example.net"
                 CAA   0 issuewild "ca2.example.org"
wild3            CAA   0 issuewild "ca2.example.org"
                 CAA   0 issue ";"
; Sections 4.4 and 4.5
report           CAA   0 issue "ca1.example.net"
                 CAA   0 iodef "mailto:security@example.com"
                 CAA   0 iodef "https://iodef.example.com/"
new              CAA   0 issue "ca1.example.net"
                 CAA   128 tbs "Unknown"
; The grammar of the issue value, and the forms of section 4.1.1
grammar          CAA   0 issue ""
                 CAA   0 issue "ca1.example.net; account-id=230123"
                 CAA   0 issue " ca1.example.net ;a--b=;c = d=e "
unquoted         CAA   0 issue ca1.example.net
                 CAA   0 issue ca1.example.net\;account=1
                 CAA   ( 0 ISSUE
                         \; )
extension        CAA   0 issuemail "ca1.example.net"
                 CAA   128 tbs "a b \"q\" \\ \001"
                 CAA   0 long "LONG"
generic          TYPE257 \# 22 000569737375656361312e6578616d706c652e6e6574
; Section 3
host.certs       A     192.0.2.2
alias            CNAME certs
aliasnone        CNAME ns
tree             DNAME new
host.new         CAA   0 issue "ca4.example.net"
*.any            CAA   0 issue "ca3.example.net"
ZONE
# A value longer than one character-string.
sed -i "s/\"LONG\"/\"$(printf 'x%.0s' $(seq 1 600))\"/" "$WORK_DIR/zones/rr.test.zone"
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

names=(certs nocerts account wild wild3 report new grammar unquoted extension generic
  host.certs a.host.certs alias aliasnone host.tree absent.tree a.any ns HoSt.CeRtS NoNe.CeRtS absent)
printf '%s.rr.test CAA\n' "${names[@]}" > "$WORK_DIR/questions"
# The files that the signing container wrote belong to root in CI.
find "$WORK_DIR" -type f -user "$(id -u)" -exec chmod 644 {} +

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
  echo "PASS $label: ${#names[@]} questions, $(grep -c ' CLASS1 ' <<< "$expected") records equal to BIND"
}
for transport in +notcp +tcp; do
  expected="$(ask bind +norecurse "$transport")"
  grep -q ' ANSWER generic\.rr\.test\. .* TYPE257 .*000569737375656361312E' <<< "$expected" || fail "BIND sent no CAA data: $expected"
  compare "auth, $transport" "$expected" "$(ask auth +norecurse "$transport")"
  expected="$(ask bind +norecurse +dnssec +authority "$transport")"
  grep -q ' AUTHORITY .* TYPE46 ' <<< "$expected" || fail "BIND sent no signatures: $expected"
  compare "signed, $transport" "$expected" "$(ask signed +norecurse +dnssec +authority "$transport")"
done
expected="$(ask bind +norecurse +nottlid)"
for source in upstream cache; do
  compare "resolver, $source" "$expected" "$(ask resolver +recurse +nottlid)"
done
for question in "certs:; fully validated" "a.any:; fully validated" "ns:; negative response, fully validated" \
  "Ns:; negative response, fully validated" "HoSt.CeRtS:; negative response, fully validated"; do
  answer="$(docker exec "$RUN_ID-bind" delv "@$(address signed)" -a /work/anchor.conf +root=rr.test "${question%%:*}.Rr.TeSt" CAA 2>&1 || true)"
  grep -qF "${question#*:}" <<< "$answer" || fail "delv does not validate ${question%%:*}: $answer"
done
echo "PASS delv validates the CAA answers of rDNS, empty ones included"
