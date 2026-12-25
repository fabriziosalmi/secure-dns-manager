#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 4343: the same mixed-case zone in rDNS and in BIND, asked in three letter
# cases. rDNS must find each name, and return the names in the RDATA with the
# letter case of the zone file: as an authoritative server, and as a resolver
# that forwards to BIND (first answer and answer from the cache).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-case-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-case.XXXXXX")"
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

mkdir -p "$WORK_DIR/zones"
# Each name in the RDATA ends in a suffix that nothing else in its answer has,
# so name compression (RFC 4343 section 4.1) cannot change its letter case.
cat > "$WORK_DIR/zones/case.test.zone" <<'ZONE'
$ORIGIN Case.Test.
$TTL 300
@        IN SOA   Ns1.Primary.Invalid. HostMaster.Contact.Example. 1 3600 900 604800 300
@        IN NS    Ns1.Primary.Invalid.
HostA    IN A     192.0.2.1
hOSTa    IN A     192.0.2.2
HostA    IN AAAA  2001:db8::1
AliasC   IN CNAME WwW.Target.Invalid.
PtrC     IN PTR   PtR.Target.Invalid.
MailC    IN MX    10 MaiL.Target.Invalid.
SrvC     IN SRV   1 2 3 SrV.Target.Invalid.
AfsC     IN AFSDB 1 AfS.Target.Invalid.
RtC      IN RT    1 RouTe.Target.Invalid.
RpC      IN RP    BoX.Person.Invalid. TxT.Info.Example.
NaptrC   IN NAPTR 1 2 "S" "SIP+D2U" "" NapTr.Target.Invalid.
SvcC     IN SVCB  1 SvC.Target.Invalid.
HttpsC   IN HTTPS 1 HttpS.Target.Invalid.
TextC    IN TXT   "MiXed TexT"
DnameC   IN DNAME NeW.Target.Invalid.
\221x    IN A     192.0.2.3
\253x    IN A     192.0.2.4
*.WildC  IN CNAME WiLd.Target.Invalid.
ZONE
cat > "$WORK_DIR/named.conf" <<'CONF'
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "case.test." { type primary; check-names ignore; file "/work/zones/case.test.zone"; };
CONF
common='[control]
socket = "/tmp/control.sock"
[security]
sandbox = false'
cat > "$WORK_DIR/auth.toml" <<CONF
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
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
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[resolver]
forwarders = ["$BIND_IP:53"]
dnssec = false
$common
allow_recursion = ["0.0.0.0/0"]
CONF
if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
for role in auth resolver; do
  docker run -d --name "$RUN_ID-$role" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c "/work/$role.toml" >/dev/null
done
AUTH_IP="$(address auth)"
RESOLVER_IP="$(address resolver)"

# dig_batch SERVER FILE FLAG: the answers to all the questions of FILE, one process.
dig_batch() { docker exec "$RUN_ID-bind" dig "@$1" +time=2 +tries=2 +noall +answer +nottlid "$3" -f "/work/$2"; }
ask() { docker exec "$RUN_ID-bind" dig "@$1" +time=1 +tries=1 "${@:2}"; }
for ip in "$BIND_IP" "$AUTH_IP" "$RESOLVER_IP"; do
  ready=0
  for _ in $(seq 1 40); do
    if ask "$ip" hosta.case.test A 2>/dev/null | grep -q 'status: NOERROR'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || { echo "$ip did not become ready" >&2; exit 1; }
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

python3 - "$WORK_DIR" <<'PY'
import pathlib, sys
questions = """case.test SOA|case.test NS|hosta.case.test A|hosta.case.test AAAA|aliasc.case.test CNAME
ptrc.case.test PTR|mailc.case.test MX|srvc.case.test SRV|afsc.case.test AFSDB|rtc.case.test RT
rpc.case.test RP|naptrc.case.test NAPTR|svcc.case.test SVCB|httpsc.case.test HTTPS|textc.case.test TXT
dnamec.case.test DNAME|LoW.Er.dnamec.case.test A|any.wildc.case.test CNAME|\\221x.case.test A|\\253x.case.test A""".replace("\n", "|").split("|")
def swap(name): return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(name))
for label, change in (("lower", str.lower), ("upper", str.upper), ("mixed", swap)):
    lines = [f"{change(name)} {rtype}" for name, rtype in (q.split() for q in questions)]
    pathlib.Path(sys.argv[1], f"q.{label}").write_text("\n".join(lines) + "\n")
PY
chmod 644 "$WORK_DIR"/q.*

# The owner may have the case of the question or of the zone, so it is compared
# without case. The RDATA is compared octet for octet.
normalize() { awk '{ $1 = tolower($1); print }' | sort; }
for label in lower upper mixed; do
  expected="$(dig_batch "$BIND_IP" "q.$label" +norecurse | normalize)"
  count="$(grep -c . <<< "$expected")"
  (( count == 22 )) || { echo "BIND returned $count records for $label: $expected" >&2; exit 1; }
  for source in auth:authoritative resolver:upstream resolver:cache; do
    ip="$AUTH_IP"; flag=+norecurse
    if [[ "$source" == resolver:* ]]; then ip="$RESOLVER_IP"; flag=+recurse; fi
    actual="$(dig_batch "$ip" "q.$label" "$flag" | normalize)"
    if [[ "$actual" != "$expected" ]]; then
      echo "$source differs from BIND for the $label questions" >&2
      diff <(echo "$expected") <(echo "$actual") >&2 || true
      exit 1
    fi
  done
  echo "PASS $label: 20 questions, $count records equal to BIND (authoritative, forwarded, cached)"
done
