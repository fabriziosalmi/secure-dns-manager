#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 8482: small answers to QTYPE=ANY. The same zones, unsigned, signed and
# with a DNSKEY but no signatures yet, in rDNS and in BIND with `minimal-any`.
# rDNS may answer a name that has records with a synthesized HINFO; every other
# answer must have the same status and records as BIND's. Then a validating BIND
# resolver asks rDNS, and an rDNS resolver asks BIND and rDNS: an ANY answer in
# its cache must not change the answer for a type.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-any-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-any.XXXXXX")"
chmod 755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in bind auth validator from-bind from-auth; do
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
long="$(printf 'x%.0s' $(seq 200))"
cat > "$WORK_DIR/zones/plain.test.zone" <<ZONE
\$TTL 300
@        IN SOA   ns1 hostmaster 1 3600 900 604800 300
         IN NS    ns1
         IN MX    10 mail
ns1      IN A     192.0.2.1
mail     IN A     192.0.2.2
         IN AAAA  2001:db8::2
         IN TXT   "$long"
host     IN A     192.0.2.3
         IN HINFO "REAL" "HOST"
alias    IN CNAME host
b.ent    IN A     192.0.2.4
*.wild   IN TXT   "$long"
*.walias IN CNAME host
sub      IN NS    ns.sub
ns.sub   IN A     192.0.2.5
tree     IN DNAME other.example.
ZONE
cp "$WORK_DIR/zones/plain.test.zone" "$WORK_DIR/sign/signed.test"
docker run --rm --platform linux/amd64 --user root -v "$WORK_DIR/sign:/sign" -w /sign --entrypoint sh "$BIND_IMAGE" -c \
  'dnssec-keygen -q -a ECDSAP256SHA256 -f KSK signed.test >/dev/null && dnssec-keygen -q -a ECDSAP256SHA256 signed.test >/dev/null && dnssec-signzone -q -S -o signed.test -f signed.test.zone signed.test >/dev/null && chmod 644 signed.test.zone K*.key'
cp "$WORK_DIR/sign/signed.test.zone" "$WORK_DIR/zones/"
key="$(grep -h 'DNSKEY 257' "$WORK_DIR"/sign/K*.key | sed 's/.*DNSKEY //')"
{ cat "$WORK_DIR/zones/plain.test.zone"; echo "@ IN DNSKEY $key"; } > "$WORK_DIR/zones/unready.test.zone"

options='directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; allow-query { any; }; pid-file "/tmp/named.pid"; minimal-responses yes;'
{
  echo "options { $options recursion no; minimal-any yes; dnssec-validation no; };"
  for zone in plain signed unready; do echo "zone \"$zone.test\" { type primary; file \"/work/zones/$zone.test.zone\"; };"; done
} > "$WORK_DIR/bind.conf"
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
any_hinfo_ttl = 1234
$common
CONF

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
start_bind() {
  docker run --platform linux/amd64 -d --name "$RUN_ID-$1" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/$1.conf" >/dev/null
}
start_rdns() {
  docker run -d --name "$RUN_ID-$1" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$1.toml" >/dev/null
}
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
start_bind bind
start_rdns auth
read -r flags protocol algorithm data <<< "$key"
{
  echo "options { $options recursion yes; allow-recursion { any; }; dnssec-validation yes; };"
  echo "trust-anchors { \"signed.test\" static-key $flags $protocol $algorithm \"$data\"; };"
  for zone in plain signed unready; do echo "zone \"$zone.test\" { type static-stub; server-addresses { $(address auth); }; };"; done
} > "$WORK_DIR/validator.conf"
start_bind validator
for upstream in bind auth; do
  cat > "$WORK_DIR/from-$upstream.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$(address "$upstream"):53"]
dnssec = false
$common
CONF
  start_rdns "from-$upstream"
done

query() { docker exec "$RUN_ID-bind" dig +time=2 +tries=1 "$@" 2>&1 || true; }
for name in bind auth validator from-bind from-auth; do
  ready=0
  for _ in $(seq 1 40); do
    if query "@$(address "$name")" ns1.plain.test A | grep -q 'status: NOERROR'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || { echo "$name did not become ready" >&2; exit 1; }
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

# Status, flags and the sorted records of the answer and authority sections.
outline() {
  local server="$1"; shift
  query "@$(address "$server")" +noall +comments +answer +authority "$@" | awk '
    /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); print "status " $0; next }
    /^;; flags:/ { sub(/;; flags: /, ""); sub(/;.*/, ""); print "flags " $0; next }
    /SECTION:/ { section = $2 }
    !/^;/ && NF { $1 = $1; print section " " $0 }' | LC_ALL=C sort
}
fail() { echo "$1" >&2; exit 1; }

compared=0 synthesized=0
for zone in plain signed unready; do
  for owner in "" ns1. mail. host. alias. ent. x.wild. x.walias. sub. a.sub. a.tree. absent.; do
    for flag in +nodnssec +dnssec; do
      qname="$owner$zone.test"
      ours="$(outline auth +norecurse +notcp "$flag" "$qname" ANY)"
      theirs="$(outline bind +norecurse +notcp "$flag" "$qname" ANY)"
      if [[ "$owner" == host. && "$zone$flag" != signed+dnssec ]]; then
        # RFC 8482 section 6: the HINFO record of the zone.
        expected="ANSWER $qname. 300 IN HINFO \"REAL\" \"HOST\""
      elif [[ "$owner" =~ ^(|ns1\.|mail\.)$ && "$zone$flag" != signed+dnssec ]]; then
        expected="ANSWER $qname. 1234 IN HINFO \"RFC8482\" \"\""
      elif [[ -z "$owner" ]]; then
        # BIND answers with the SOA record, rDNS with the smallest RRset.
        [[ "$(grep -c '^ANSWER' <<< "$ours")" == 2 ]] && grep -q 'IN RRSIG NS ' <<< "$ours" || fail "$qname $flag: $ours"
        continue
      else
        [[ "$ours" == "$theirs" ]] || fail "$qname $flag:
$(diff <(echo "$ours") <(echo "$theirs"))"
        compared=$((compared + 1))
        continue
      fi
      [[ "$(grep -v '^flags\|^status NOERROR' <<< "$ours")" == "$expected" ]] || fail "$qname $flag: $ours"
      synthesized=$((synthesized + 1))
    done
  done
done
echo "PASS authority: $compared ANY answers equal to BIND, $synthesized HINFO answers"

for owner in "" ns1. mail. host. alias. ent. x.wild. absent.; do
  for zone in plain signed unready; do
    answer="$(outline validator +dnssec "$owner$zone.test" ANY)"
    case "$owner" in absent.) status=NXDOMAIN ;; *) status=NOERROR ;; esac
    grep -q "^status $status$" <<< "$answer" || fail "validating BIND, $owner$zone.test: $answer"
    if [[ "$zone" == signed ]]; then
      grep -q '^flags .*\bad\b' <<< "$answer" || fail "validating BIND, $owner$zone.test is not secure: $answer"
    fi
  done
done
echo "PASS validating BIND resolver accepts the ANY answers of rDNS"

for resolver in from-bind from-auth; do
  for owner in mail host; do
    for zone in plain signed; do
      # ANY asks for every type, so the resolver leaves the RRSIG (RFC 3225).
      answer="$(outline "$resolver" "$owner.$zone.test" ANY | grep -v 'IN RRSIG')"
      [[ "$(grep -c '^ANSWER' <<< "$answer")" == 1 ]] || fail "$resolver, $owner.$zone.test ANY: $answer"
    done
  done
  for question in "mail A 192.0.2.2" "mail AAAA 2001:db8::2" "host HINFO REAL" "host A 192.0.2.3"; do
    read -r owner qtype data <<< "$question"
    for zone in plain signed; do
      grep -q "^ANSWER .*$data" <<< "$(outline "$resolver" "$owner.$zone.test" "$qtype")" || fail "$resolver: $owner.$zone.test $qtype is wrong after ANY"
    done
  done
  [[ "$(outline "$resolver" mail.plain.test HINFO | grep -c '^ANSWER')" == 0 ]] || fail "$resolver: the synthesized HINFO answers QTYPE=HINFO"
done
echo "PASS rDNS resolver: an ANY answer does not change the answer for a type"
