#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 6672: the same dynamic updates put a DNAME above existing names in rDNS
# and in BIND, and both must then answer alike (§5.2). BIND's dnssec-verify
# judges the zone that rDNS signs with the hidden names in it. Last, rDNS as a
# validating resolver redirects from a cached DNAME (§3.4.1).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
PG_IMAGE="postgres:17-alpine@sha256:562a6e0a66b5136bc28bef5944bbc2ddddf8ea0058d4016b96cee63f2edaf143"
RUN_ID="rdns-dname-update-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dname-update.XXXXXX")"
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for role in rdns resolver bind pg; do
    if (( exit_code != 0 )); then docker logs --tail 40 "$RUN_ID-$role" >&2 2>/dev/null || true; fi
    docker rm -f -v "$RUN_ID-$role" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "$1" >&2; exit 1; }

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
SUBNET="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$RUN_ID")"
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }

# Credentials of this run only; containers get them by variable name.
POSTGRES_PASSWORD="$(openssl rand -hex 16)"
RDNS_APP_PASSWORD="$(openssl rand -hex 16)"
RDNS_MIGRATE_PASSWORD="$(openssl rand -hex 16)"
RDNS_DATABASE_URL="postgres://rdns_app:${RDNS_APP_PASSWORD}@${RUN_ID}-pg:5432/rdns"
RDNS_MIGRATE_DATABASE_URL="postgres://rdns_migrate:${RDNS_MIGRATE_PASSWORD}@${RUN_ID}-pg:5432/rdns"
export POSTGRES_PASSWORD RDNS_APP_PASSWORD RDNS_MIGRATE_PASSWORD RDNS_DATABASE_URL RDNS_MIGRATE_DATABASE_URL

docker run -d --name "$RUN_ID-pg" --network "$RUN_ID" -e POSTGRES_DB=rdns -e POSTGRES_USER=rdns -e POSTGRES_PASSWORD "$PG_IMAGE" >/dev/null

# One zone for both servers: "owner type rdata" lines.
LONG="$(printf 't%.0s' {1..63}).$(printf 'u%.0s' {1..63}).$(printf 'v%.0s' {1..63})."
cat > "$WORK_DIR/records" <<RECORDS
@ NS ns1.dname.test.
ns1 A 192.0.2.1
www A 192.0.2.2
old TXT "beside"
one.old A 192.0.2.11
two.old A 192.0.2.12
a.b.old A 192.0.2.13
sub.old NS ns.sub.old.dname.test.
ns.sub.old A 192.0.2.14
@ MX 10 one.old.dname.test.
one.new A 192.0.2.21
two.new A 192.0.2.22
four.new A 192.0.2.24
five.new A 192.0.2.25
long DNAME $LONG
RECORDS
python3 - "$WORK_DIR" <<'PY'
import pathlib, sys
work = pathlib.Path(sys.argv[1])
rows, lines = [], ["$TTL 300", "@ IN SOA ns1 hostmaster 1 3600 600 86400 120"]
for line in (work / "records").read_text().splitlines():
    owner, rtype, rdata = line.split(" ", 2)
    lines.append(f"{owner} IN {rtype} {rdata}")
    name = "dname.test." if owner == "@" else f"{owner}.dname.test."
    rows.append(f"('{name}', '{rtype}', '{rdata}')")
(work / "dname.zone").write_text("\n".join(lines) + "\n")
(work / "zone.sql").write_text(
    "INSERT INTO zones (name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active)"
    " VALUES ('dname.test.', 'ns1.dname.test.', 'hostmaster.dname.test.', 1, 3600, 600, 86400, 120, 300, TRUE);\n"
    "INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata) SELECT id, v.name, v.rtype, 'IN', 300, v.rdata FROM zones, (VALUES "
    + ", ".join(rows) + ") AS v(name, rtype, rdata) WHERE zones.name = 'dname.test.';\n")
PY

cat > "$WORK_DIR/named.conf" <<CONF
options { directory "/tmp"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; querylog yes; minimal-responses no-auth; pid-file "/tmp/named.pid"; };
zone "dname.test" { type primary; file "/tmp/dname.zone"; key-directory "/tmp"; dnssec-policy default; inline-signing yes; allow-update { ${SUBNET}; }; };
CONF
# Both rDNS roles share the settings that are not about DNS.
common='[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
rate_limit = 100000
allow_recursion = ["0.0.0.0/0"]
rrl_responses_per_second = 0'
cat > "$WORK_DIR/rdns.toml" <<CONF
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[authoritative]
source = "database"
[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
[authoritative.dnssec]
enabled = true
key_directory = "/tmp/keys"
[authoritative.transfer]
enabled = true
allow_transfer = ["${SUBNET}"]
allow_update = ["${SUBNET}"]
$common
CONF
chmod 644 "$WORK_DIR"/*

docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" --user root -v "$WORK_DIR:/work:ro" \
  --entrypoint sh "$BIND_IMAGE" -c 'cp /work/dname.zone /tmp/dname.zone && exec named -g -c /work/named.conf' >/dev/null
for _ in $(seq 1 60); do
  docker exec "$RUN_ID-pg" pg_isready -h 127.0.0.1 -U rdns -d rdns >/dev/null 2>&1 && break
  sleep 1
done
sql() { docker exec -i -e RDNS_APP_PASSWORD -e RDNS_MIGRATE_PASSWORD "$RUN_ID-pg" psql -U rdns -d rdns -v ON_ERROR_STOP=1 -qAt; }
sql < "$ROOT_DIR/deploy/db-init.sql" >/dev/null
docker run --rm --network "$RUN_ID" -e RDNS_MIGRATE_DATABASE_URL "$RDNS_IMAGE" --migrate-only >/dev/null
sql < "$WORK_DIR/zone.sql"
start_rdns() {
  docker run -d --name "$RUN_ID-$1" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" \
    -e RDNS_DATABASE_URL -e RDNS_LOCK_PATH=/tmp/rdns.lock --entrypoint rdns "$RDNS_IMAGE" -c "/work/$1.toml" >/dev/null
}
start_rdns rdns

query() { local role="$1"; shift; docker exec "$RUN_ID-bind" dig "@$(address "$role")" +tries=2 +time=3 "$@" 2>&1 || true; }
wait_for() {
  local role="$1" text="$2"; shift 2
  for _ in $(seq 1 80); do
    if query "$role" "$@" | grep -q -- "$text"; then return; fi
    sleep 0.25
  done
  fail "$role does not answer $*: $(query "$role" "$@")"
}
wait_for rdns 'RRSIG' +norecurse +dnssec dname.test SOA
wait_for bind 'RRSIG' +norecurse +dnssec dname.test SOA

# For each question: RCODE, AA, the answer and additional sections, and the
# owners in the authority section. For CNAME below a DNAME, rDNS goes on at the
# target as §3.2 step C says, and BIND stops, so only the answer is compared.
for name in old alias one.old two.old three.old a.b.old b.old sub.old x.sub.old ns.sub.old one.new www none "$(printf 'h%.0s' {1..63}).long"; do
  for rtype in A TXT NS CNAME DNAME; do echo "$name.dname.test $rtype"; done
done > "$WORK_DIR/questions"
cat > "$WORK_DIR/view.py" <<'PY'
import re, sys
views = []
for text in re.split(r"(?=^;; ->>HEADER)", sys.stdin.read(), flags=re.M)[1:]:
    question = re.search(r"QUESTION SECTION:\n;(\S+)\s+IN\s+(\S+)", text)
    cname = question[2] == "CNAME"
    lines = set()
    if not cname:
        lines.add(re.search(r"status: \w+", text)[0])
    lines.add(f"aa {bool(re.search(r'^;; flags:.* aa[ ;]', text, re.M))}")
    for section, body in re.findall(r"^;; (\w+) SECTION:\n((?:[^;\n].*\n)+)", text, re.M):
        for record in body.splitlines():
            fields = record.split()
            if section == "AUTHORITY":
                if cname:
                    continue
                fields = [fields[0], fields[3]]
            lines.add(" ".join([section, *fields]))
    views += [f"{question[1]} {question[2]}: {line}" for line in sorted(lines)]
print("\n".join(views))
PY
chmod 644 "$WORK_DIR/questions"
compare() {
  local when="$1" role
  for role in rdns bind; do
    query "$role" -f /work/questions +norecurse +noedns | python3 "$WORK_DIR/view.py" > "$WORK_DIR/$role.view"
  done
  [[ "$(grep -c ': aa ' "$WORK_DIR/rdns.view")" == "$(wc -l < "$WORK_DIR/questions")" ]] || fail "$when: questions without an answer"
  diff "$WORK_DIR/rdns.view" "$WORK_DIR/bind.view" >&2 || fail "$when: rDNS (<) and BIND (>) differ"
  echo "PASS $when: rDNS and BIND give the same $(wc -l < "$WORK_DIR/questions") answers"
}
update() {
  local role
  for role in rdns bind; do
    { echo "server $(address "$role")"; echo "zone dname.test"; printf '%s\n' "$@"; echo send; } |
      docker exec -i "$RUN_ID-bind" nsupdate || fail "$role refused: $*"
  done
}
# The records of the rDNS zone that no signer made, and the judgement of BIND.
verify_transfer() {
  query rdns +noall +answer +onesoa dname.test AXFR > "$WORK_DIR/axfr"
  chmod 644 "$WORK_DIR/axfr"
  docker exec "$RUN_ID-bind" sh -c 'cp /work/axfr /tmp/axfr && dnssec-verify -q -o dname.test /tmp/axfr' ||
    fail "$1: dnssec-verify refuses the zone of rDNS"
  ! awk '$4 == "RRSIG" || $4 == "NSEC" { print $1 }' "$WORK_DIR/axfr" | grep -q "$2" || fail "$1: a hidden name is signed"
}

compare "without a DNAME"
verify_transfer "without a DNAME" 'no such name'

# §5.2: "Adding a DNAME RR to a zone occludes any domain names that may exist
# under the added DNAME."
update "update add old.dname.test 300 DNAME new.dname.test"
compare "with a DNAME above existing names"
verify_transfer "with a DNAME" '\.old\.dname\.test'
for hidden in one.old a.b.old sub.old ns.sub.old; do
  grep -q "^$hidden.dname.test" "$WORK_DIR/axfr" || fail "$hidden is not in the zone transfer"
done
query rdns +norecurse +noedns dname.test MX | grep -q '192.0.2.11' && fail "the address of a hidden name is in an additional section"
echo "PASS BIND dnssec-verify accepts the zone of rDNS: the hidden names are in the transfer, unsigned and outside the NSEC chain"

# A restart reads the hidden rows from PostgreSQL.
docker restart "$RUN_ID-rdns" >/dev/null
wait_for rdns 'DNAME' +norecurse one.old.dname.test A
update "update delete two.old.dname.test A" "update add old.dname.test 300 DNAME www.dname.test"
compare "with another DNAME after a restart"

# A CNAME at the owner of a DNAME, and a DNAME at that of a CNAME, are ignored.
update "update add alias.dname.test 300 CNAME www.dname.test"
update "update add old.dname.test 300 CNAME www.dname.test" "update add alias.dname.test 300 DNAME new.dname.test"
grep -q 'IN.CNAME.www.dname.test' <<< "$(query rdns +norecurse +noall +answer alias.dname.test DNAME)" || fail "the CNAME was replaced"
compare "with ignored aliases"

update "update delete old.dname.test DNAME"
compare "after the DNAME was removed"
verify_transfer "without the DNAME" 'no such name'

# §3.4.1: a resolver that validated a DNAME redirects the other names below it.
# Nothing has asked BIND for these names before.
update "update add old.dname.test 300 DNAME new.dname.test"
anchor="$(docker exec "$RUN_ID-bind" sh -c 'dig @127.0.0.1 dname.test DNSKEY +noall +answer | dnssec-dsfromkey -2 -f - dname.test' | head -1)"
grep -q ' DS ' <<< "$anchor" || fail "no trust anchor: $anchor"
cat > "$WORK_DIR/resolver.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$(address bind):53"]
dnssec_trust_anchors = ["$anchor"]
$common
CONF
chmod 644 "$WORK_DIR/resolver.toml"
start_rdns resolver
wait_for resolver 'flags:.* ad[ ;]' +dnssec four.old.dname.test A
reply="$(query resolver +dnssec five.old.dname.test A)"
grep -q 'flags:.* ad[ ;]' <<< "$reply" && grep -q '192.0.2.25' <<< "$reply" || fail "five.old: $reply"
grep -Eq '^five.old.dname.test.*CNAME.*five.new.dname.test' <<< "$reply" || fail "no synthesized CNAME: $reply"
asked() { docker logs "$RUN_ID-bind" 2>&1 | grep -c "query: $1.dname.test IN A " || true; }
[[ "$(asked four.old)" != 0 ]] || fail "the query log of BIND does not show the queries"
[[ "$(asked five.old)" == 0 ]] || fail "rDNS asked BIND for a name below a cached DNAME"
[[ "$(asked five.new)" != 0 ]] || fail "rDNS did not ask for the target of the DNAME"
reply="$(query resolver +dnssec "$(printf 'h%.0s' {1..63}).long.dname.test" A)"
grep -q 'status: YXDOMAIN' <<< "$reply" && grep -q 'DNAME' <<< "$reply" || fail "a name that is too long: $reply"
echo "PASS rDNS redirects from the validated DNAME in its cache and returns YXDOMAIN for a name that is too long"
