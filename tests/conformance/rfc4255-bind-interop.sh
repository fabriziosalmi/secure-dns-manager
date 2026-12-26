#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 4255, RFC 6594 and RFC 8709: one zone file in rDNS and in BIND, with the
# SSHFP examples of the RFCs and the other forms that a zone file allows. BIND
# and a second rDNS serve the zone signed by dnssec-signzone, which also
# rewrites the records in BIND's text form. Answers must be equal over UDP and
# TCP, with and without DNSSEC data, and also through an rDNS resolver that
# forwards to BIND, and from its cache. An SSH client must not trust a record
# that is not signed (RFC 4255 section 2.4): delv must validate the answers of
# rDNS. Fingerprints of the wrong length must be refused, as BIND does.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-sshfp-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-sshfp.XXXXXX")"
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
; RFC 4255 section 3.2
example          SSHFP 2 1 123456789abcdef67890123456789abcdef67890
; RFC 6594 section 5
server           SSHFP 1 1 ( dd465c09cfa51fb45020cc83316fff
                             21b9ec74ac )
                 SSHFP 1 2 ( b049f950d1397b8fee6a61e4d14a9a
                             cdc4721e084eff5460bbed80cfaa2c
                             e2cb )
                 SSHFP 2 1 ( 3b6ba6110f5ffcd29469fc1ec2ee25
                             d61718badd )
                 SSHFP 2 2 ( f9b8a6a460639306f1b38910456a6a
                             e1018a253c47ecec12db77d7a0878b
                             4d83 )
                 SSHFP 3 1 ( c64607a28c5300fec1180b6e417b92
                             2943cffcdd )
                 SSHFP 3 2 ( 821eb6c1c98d9cc827ab7f456304c0
                             f14785b7008d9e8646a8519de80849
                             afc7 )
; RFC 8709 section 8, with words of an odd number of digits
ed448            SSHFP 6 2 ( a87f1b687ac0e57d2a081a2f2826723
                             34d90ed316d2b818ca9580ea384d924
                             01 )
; Numbers without a meaning today, letter case, generic form
future           SSHFP 0 1 123456789ABCDEF67890123456789abcdef67890
                 SSHFP 255 3 abcd
                 SSHFP 4 0 ab
generic          TYPE44 \# 22 0201123456789abcdef67890123456789abcdef67890
                 SSHFP \# 4 0403abcd
alias            CNAME server
*.lab            SSHFP 4 3 0123456789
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

names=(example server ed448 future generic alias host.lab ns HoSt.LaB SeRvEr absent)
printf '%s.rr.test SSHFP\n' "${names[@]}" > "$WORK_DIR/questions"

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
  grep -q ' ANSWER example\.rr\.test\. .* TYPE44 .*0201123456789ABCDEF678' <<< "$expected" || fail "BIND sent no SSHFP data: $expected"
  compare "auth, $transport" "$expected" "$(ask auth +norecurse "$transport")"
  expected="$(ask bind +norecurse +dnssec +authority "$transport")"
  grep -q ' AUTHORITY .* TYPE46 ' <<< "$expected" || fail "BIND sent no signatures: $expected"
  compare "signed, $transport" "$expected" "$(ask signed +norecurse +dnssec +authority "$transport")"
done
expected="$(ask bind +norecurse +nottlid)"
for source in upstream cache; do
  compare "resolver, $source" "$expected" "$(ask resolver +recurse +nottlid)"
done
for question in "server:; fully validated" "Host.Lab:; fully validated" "ns:; negative response, fully validated"; do
  answer="$(docker exec "$RUN_ID-bind" delv "@$(address signed)" -a /work/anchor.conf +root=rr.test "${question%%:*}.rr.test" SSHFP 2>&1 || true)"
  grep -qF "${question#*:}" <<< "$answer" || fail "delv does not validate ${question%%:*}: $answer"
done
echo "PASS delv validates the SSHFP answers of rDNS, empty ones included"

for rdata in 'SSHFP 4 2 abcd' 'SSHFP \# 4 0402abcd' 'SSHFP 1 1 123456789abcdef67890123456789abcdef6789012' 'SSHFP RSA 1 123456789abcdef67890123456789abcdef67890'; do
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
