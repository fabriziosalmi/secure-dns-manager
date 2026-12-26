#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 7477: one zone file in rDNS and in BIND, with the CSYNC example of the RFC
# and the other forms that a zone file allows. BIND and a second rDNS serve the
# zone signed by dnssec-signzone, which also rewrites the records in BIND's text
# form. Answers must be equal over UDP and TCP, with and without DNSSEC data,
# and also through an rDNS resolver that forwards to BIND, and from its cache.
# Then delv makes the queries of a parental agent (section 3.1) over TCP to the
# signed rDNS and to a third rDNS that signs the zone itself: every answer must
# validate, and it must describe the delegation of the zone.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-csync-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-csync.XXXXXX")"
mkdir "$WORK_DIR/zones" "$WORK_DIR/signed"
chmod 755 "$WORK_DIR" "$WORK_DIR/zones" "$WORK_DIR/signed"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in bind auth signed online resolver; do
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
; RFC 7477 section 2.1.3
@                CSYNC 66 3 A NS AAAA
@                NS    ns2
ns               A     192.0.2.1
                 AAAA  2001:db8::1
ns2              A     192.0.2.2
; Order, letter case, repeated types and types without a name
order            CSYNC ( 4294967295 1
                         aaaa ns NS TYPE1 TYPE65534 CAA )
zero             CSYNC 0 0 NS
none             CSYNC 66 3
generic          TYPE62 \# 12 000000420003000460000008
                 CSYNC \# 6 000000430002
alias            CNAME order
*.lab            CSYNC 1 2 A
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
for role in auth signed online; do
  directory=zones
  [[ "$role" != signed ]] || directory=signed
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
cat >> "$WORK_DIR/online.toml" <<'CONF'
[authoritative.dnssec]
enabled = true
key_directory = "/tmp/keys"
algorithm = "ecdsa-p256-sha256"
denial = "nsec"
CONF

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

names=(rr.test order.rr.test zero.rr.test none.rr.test generic.rr.test alias.rr.test host.lab.rr.test ns.rr.test HoSt.LaB.rr.test OrDeR.rr.test absent.rr.test)
printf '%s CSYNC\n' "${names[@]}" > "$WORK_DIR/questions"

# The files that the signing container wrote belong to root in CI.
find "$WORK_DIR" -type f -user "$(id -u)" -exec chmod 644 {} +

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
for role in auth signed online resolver; do
  docker run -d --name "$RUN_ID-$role" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$role.toml" >/dev/null
done
for name in bind auth signed online resolver; do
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
  grep -q ' ANSWER rr\.test\. .* TYPE62 .*000000420003000460000008' <<< "$expected" || fail "BIND sent no CSYNC data: $expected"
  compare "auth, $transport" "$expected" "$(ask auth +norecurse "$transport")"
  expected="$(ask bind +norecurse +dnssec +authority "$transport")"
  grep -q ' AUTHORITY .* TYPE46 ' <<< "$expected" || fail "BIND sent no signatures: $expected"
  compare "signed, $transport" "$expected" "$(ask signed +norecurse +dnssec +authority "$transport")"
done
expected="$(ask bind +norecurse +nottlid)"
for source in upstream cache; do
  compare "resolver, $source" "$expected" "$(ask resolver +recurse +nottlid)"
done
docker exec "$RUN_ID-bind" dig "@$(address online)" +short +nosplit rr.test DNSKEY \
  | awk '$1 == 257 { printf "trust-anchors { rr.test. static-key %s %s %s \"%s\"; };\n", $1, $2, $3, $4 }' > "$WORK_DIR/online-anchor.conf"
grep -q static-key "$WORK_DIR/online-anchor.conf" || fail "the online signer published no KSK"
chmod 644 "$WORK_DIR/online-anchor.conf"

for role in signed online; do
  anchor=/work/anchor.conf
  [[ "$role" == signed ]] || anchor=/work/online-anchor.conf
  secure() {
    local answer
    answer="$(docker exec "$RUN_ID-bind" delv "@$(address "$role")" +tcp -a "$anchor" +root=rr.test "$1" "$2" 2>&1 || true)"
    grep -q '^; \(negative response, \)\?fully validated' <<< "$answer" || fail "$role: $1 $2 is not secure: $answer"
    awk -v type="$2" '!/^;/ && $4 == type { $1 = $2 = $3 = $4 = ""; sub(/^ +/, ""); print }' <<< "$answer" | sort
  }
  first="$(secure rr.test SOA)"
  [[ "$(secure rr.test CSYNC)" == '66 3 A NS AAAA' ]] || fail "$role: wrong CSYNC"
  [[ "$(secure rr.test NS)" == $'ns.rr.test.\nns2.rr.test.' ]] || fail "$role: wrong NS set"
  [[ "$(secure ns.rr.test A) $(secure ns.rr.test AAAA)" == '192.0.2.1 2001:db8::1' ]] || fail "$role: wrong addresses of ns"
  [[ "$(secure ns2.rr.test A) $(secure ns2.rr.test AAAA)" == '192.0.2.2 ' ]] || fail "$role: wrong addresses of ns2"
  [[ -n "$first" && "$(secure rr.test SOA)" == "$first" ]] || fail "$role: the SOA record changed"
  secure host.lab.rr.test CSYNC >/dev/null
  secure absent.rr.test CSYNC >/dev/null
  echo "PASS $role: a parental agent gets secure and complete answers"
done

for rdata in 'CSYNC 4294967296 3 NS' 'CSYNC 66 65536 NS' 'CSYNC 66 3 NOTATYPE' 'CSYNC \# 5 0000004200' 'CSYNC \# 13 00000042000300056000000800' 'CSYNC 66 4 NS'; do
  printf '$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\nns A 192.0.2.1\nhost %s\n' "$rdata" > "$WORK_DIR/zones/rr.test.zone"
  # A publisher must not set a reserved flag (section 2.1.1.2); BIND lets it.
  if [[ "$rdata" != 'CSYNC 66 4 NS' ]] && docker exec "$RUN_ID-bind" named-checkzone -q rr.test /work/zones/rr.test.zone; then fail "BIND accepts $rdata"; fi
  docker restart -t 1 "$RUN_ID-auth" >/dev/null
  refused=0
  for _ in $(seq 1 40); do
    if docker logs --since "$(docker inspect -f '{{.State.StartedAt}}' "$RUN_ID-auth")" "$RUN_ID-auth" 2>&1 | grep -q 'line 5: invalid rdata'; then refused=1; break; fi
    sleep 0.25
  done
  (( refused == 1 )) || fail "rDNS accepts $rdata"
done
echo "PASS rDNS refuses the zones that BIND refuses, and reserved flags"
