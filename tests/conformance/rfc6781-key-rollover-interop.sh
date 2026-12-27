#!/usr/bin/env bash
set -Eeuo pipefail

# Offline interoperability suite for the key rollovers of RFC 6781 section 4.1.
#
# rDNS signs three zones and rolls the ZSK of one, the KSK of the second and
# the algorithm of the third (Ed25519 to ECDSA P-256), each step as soon as
# the server allows it. The parent zone runs on BIND 9.20.30, which takes the
# DS records from the CDS records of rDNS with dnssec-cds (RFC 7344). All the
# time BIND 9.20.30 and Unbound 1.26.2, with caches that hold older data and
# with Unbound asking for every algorithm (harden-algo-downgrade), have to
# validate every answer. A fourth zone skips a wait and has to fail.
#
# The TTLs are real, so the suite takes about four minutes.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
PG_IMAGE="postgres:17-alpine@sha256:562a6e0a66b5136bc28bef5944bbc2ddddf8ea0058d4016b96cee63f2edaf143"
RUN_ID="rdns-rollover-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-rdns-rollover:$$}"
ZONES="zsk ksk algorithm hasty"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rollover.XXXXXX")"
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$? name
  trap - EXIT
  if [[ -n "${WATCH_PID:-}" ]]; then kill "$WATCH_PID" 2>/dev/null || true; fi
  for name in rdns parent bind unbound pg; do
    if (( exit_code != 0 )) && [[ "$name" != pg ]]; then
      echo "=== logs: $name ===" >&2
      docker logs "$RUN_ID-$name" 2>&1 | tail -40 >&2 || true
    fi
    docker rm -f -v "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "FAIL $*" >&2; exit 1; }

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }

# Ephemeral credentials. They reach the containers by variable name only.
POSTGRES_PASSWORD="$(openssl rand -hex 16)"
RDNS_APP_PASSWORD="$(openssl rand -hex 16)"
RDNS_MIGRATE_PASSWORD="$(openssl rand -hex 16)"
RDNS_API_TOKEN="$(openssl rand -hex 32)"
RDNS_DATABASE_URL="postgres://rdns_app:${RDNS_APP_PASSWORD}@${RUN_ID}-pg:5432/rdns"
RDNS_MIGRATE_DATABASE_URL="postgres://rdns_migrate:${RDNS_MIGRATE_PASSWORD}@${RUN_ID}-pg:5432/rdns"
export POSTGRES_PASSWORD RDNS_APP_PASSWORD RDNS_MIGRATE_PASSWORD RDNS_API_TOKEN RDNS_DATABASE_URL RDNS_MIGRATE_DATABASE_URL
docker run -d --name "$RUN_ID-pg" --network "$RUN_ID" -e POSTGRES_DB=rdns -e POSTGRES_USER=rdns -e POSTGRES_PASSWORD "$PG_IMAGE" >/dev/null
for _ in $(seq 1 60); do
  # TCP readiness means that the final server is up, not the one of the init phase.
  if docker exec "$RUN_ID-pg" pg_isready -h 127.0.0.1 -U rdns -d rdns >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec -i -e RDNS_APP_PASSWORD -e RDNS_MIGRATE_PASSWORD "$RUN_ID-pg" \
  psql -U rdns -d rdns -v ON_ERROR_STOP=1 < "$ROOT_DIR/deploy/db-init.sql" >/dev/null
docker run --rm --network "$RUN_ID" -e RDNS_MIGRATE_DATABASE_URL "$RDNS_IMAGE" --migrate-only >/dev/null
for zone in $ZONES; do
  cat <<SQL
INSERT INTO zones (name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry, soa_expire, soa_minimum, soa_ttl, active)
VALUES ('$zone.test.', 'ns1.$zone.test.', 'hostmaster.$zone.test.', 1, 3600, 600, 86400, 60, 60, TRUE);
INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata)
SELECT id, v.name, v.rtype, 'IN', 60, v.rdata
FROM zones, (VALUES ('$zone.test.', 'NS', 'ns1.$zone.test.'),
                    ('ns1.$zone.test.', 'A', '192.0.2.53'),
                    ('www.$zone.test.', 'A', '192.0.2.80'),
                    ('*.wild.$zone.test.', 'A', '192.0.2.81')) AS v(name, rtype, rdata)
WHERE zones.name = '$zone.test.';
SQL
done | docker exec -i "$RUN_ID-pg" psql -U rdns -d rdns -v ON_ERROR_STOP=1 >/dev/null

cat > "$WORK_DIR/rdns.toml" <<'CONF'
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[authoritative]
source = "database"
[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
[authoritative.dnssec]
enabled = true
key_directory = "/tmp/keys"
signature_validity_secs = 86400
resign_before_expiry_secs = 3600
dnskey_ttl = 60
propagation_delay_secs = 1
parent_ds_ttl = 5
parent_propagation_delay_secs = 1
[api]
enabled = true
address = "127.0.0.1:8080"
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
rate_limit = 100000
rrl_responses_per_second = 0
CONF
chmod 644 "$WORK_DIR/rdns.toml"
docker run -d --name "$RUN_ID-rdns" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" \
  -e RDNS_DATABASE_URL -e RDNS_API_TOKEN -e RDNS_LOCK_PATH=/tmp/rdns.lock \
  --entrypoint rdns "$RDNS_IMAGE" -c /work/rdns.toml >/dev/null

# The parent zone, signed by BIND and changed with nsupdate.
{
  cat <<ZONE
\$TTL 60
@ IN SOA ns1 hostmaster 1 3600 900 604800 60
@ IN NS ns1
ns1 IN A 192.0.2.1
ZONE
  for zone in $ZONES; do
    printf '%s IN NS ns1.%s\nns1.%s IN A %s\n' "$zone" "$zone" "$zone" "$(address rdns)"
  done
} > "$WORK_DIR/test.zone"
cat > "$WORK_DIR/parent.conf" <<'CONF'
options { directory "/tmp"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "test" { type primary; file "/tmp/test.zone"; key-directory "/tmp"; dnssec-policy default; inline-signing yes; allow-update { 127.0.0.1; }; };
CONF
chmod 644 "$WORK_DIR"/*
docker run --platform linux/amd64 -d --name "$RUN_ID-parent" --network "$RUN_ID" --user root -v "$WORK_DIR:/work:ro" \
  --entrypoint sh "$BIND_IMAGE" -c 'cp /work/test.zone /tmp/test.zone && exec named -g -c /work/parent.conf' >/dev/null

query() { local name="$1"; shift; docker exec "$RUN_ID-parent" dig "@$(address "$name")" +tries=1 +time=3 "$@" 2>&1 || true; }
anchor=""
for _ in $(seq 1 60); do
  anchor="$(query parent +short test DNSKEY | awk '$1 == 257 { key = $4; for (i = 5; i <= NF; i++) key = key $i; print $1, $2, $3, key; exit }')"
  [[ -z "$anchor" ]] || break
  sleep 0.5
done
[[ -n "$anchor" ]] || fail "the parent zone has no KSK"
for zone in $ZONES; do
  for _ in $(seq 1 60); do
    if query rdns +short "$zone.test" CDS | grep -q ' 15 2 '; then break; fi
    sleep 0.5
  done
done

cat > "$WORK_DIR/bind.conf" <<CONF
options { directory "/tmp"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion yes; allow-query { any; }; allow-recursion { any; }; dnssec-validation yes; empty-zones-enable no; servfail-ttl 0; pid-file "/tmp/named.pid"; };
trust-anchors { test. static-key ${anchor% *} "${anchor##* }"; };
zone "test" { type static-stub; server-addresses { $(address parent); }; };
CONF
cat > "$WORK_DIR/unbound.conf" <<CONF
server:
  username: ""
  chroot: ""
  directory: "/"
  pidfile: ""
  interface: 0.0.0.0@53
  do-ip6: no
  do-daemonize: no
  use-syslog: no
  access-control: 0.0.0.0/0 allow
  module-config: "validator iterator"
  local-zone: "test." nodefault
  do-not-query-localhost: no
  harden-algo-downgrade: yes
  aggressive-nsec: no
  val-bogus-ttl: 1
  trust-anchor: "test. DNSKEY $anchor"
stub-zone:
  name: "test."
  stub-addr: $(address parent)
CONF
chmod 644 "$WORK_DIR"/*.conf
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" --user root -v "$WORK_DIR:/work:ro" --entrypoint named "$BIND_IMAGE" -g -c /work/bind.conf >/dev/null
docker run -d --name "$RUN_ID-unbound" --network "$RUN_ID" --user root -v "$WORK_DIR:/work:ro" --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null

admin() { docker exec "$RUN_ID-rdns" rdns-admin zones "$@"; }
take() { local zone="$1" action="$2"; shift 2; admin dnssec-action "$zone.test" --action "$action" "$@"; }
# The parent takes over the CDS records, if a DS record that it has vouches
# for them (RFC 7344 section 4.1).
update_parent() {
  local zone="$1"
  docker exec -i "$RUN_ID-parent" sh -euc '
    zone="$1.test"; mkdir -p "/tmp/$1"; cd "/tmp/$1"
    dig "@$2" +dnssec +noall +answer "$zone" DNSKEY > child
    dig "@$2" +dnssec +noall +answer "$zone" CDNSKEY >> child
    dig "@$2" +dnssec +noall +answer "$zone" CDS >> child
    dig @127.0.0.1 +noall +answer "$zone" DS > "dsset-$zone."
    # The first DS records are entered by hand.
    if [ ! -s "dsset-$zone." ]; then
      awk "\$4 == \"CDS\" { \$2 = 5; \$4 = \"DS\"; print \"update add\", \$0 } END { print \"send\" }" child > script
    else
      dnssec-cds -u -T 5 -s now-7200 -f child -d "dsset-$zone." "$zone" > script
    fi
    cat script
    (echo "server 127.0.0.1"; cat script) | nsupdate' sh "$zone" "$(address rdns)" > "$WORK_DIR/update.$zone"
  grep -q "update add" "$WORK_DIR/update.$zone" || fail "$zone: the parent has nothing to change"
}
# Wait for the time that the server gives for the next step, then take it. A
# step that is taken before has to be refused.
follow() {
  local zone="$1" action="$2" wait_until tag now
  shift 2
  if take "$zone" "$action" "$@" > "$WORK_DIR/early.$zone" 2>&1; then fail "$zone: $action was not refused"; fi
  grep -q "caches may still hold" "$WORK_DIR/early.$zone" || fail "$zone: $action: $(cat "$WORK_DIR/early.$zone")"
  read -r wait_until tag < <(admin dnssec "$zone.test" | python3 -c '
import json, sys
steps = [s for s in json.load(sys.stdin)["next_steps"] if s["action"] == sys.argv[1]]
print(steps[0]["not_before_unix"], steps[0]["key_tag"])' "$action")
  now="$(date +%s)"
  sleep "$(( wait_until > now ? wait_until - now : 0 ))"
  if [[ "$action" == ds_published ]]; then
    take "$zone" resign >/dev/null
    update_parent "$zone"
    query parent +short "$zone.test" DS | awk -v tag="$tag" '$1 != tag { exit 1 }' || fail "$zone: the parent has other DS records"
  fi
  if [[ "$action" == finish_ksk_rollover ]]; then set -- --keep-key-tag "$tag"; fi
  take "$zone" "$action" "$@" >/dev/null || fail "$zone: $action was refused"
  echo "PASS $zone: $action after its wait"
}

for zone in $ZONES; do update_parent "$zone"; done
# Outcome of one query: status and AD bit.
outcome() {
  query "$@" +dnssec | awk '
    /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); status = $0 }
    /^;; flags:/ { ad = ($0 ~ / ad[ ;]/) ? "ad" : "no-ad" }
    END { print status, ad }'
}
for name in bind unbound; do
  for zone in $ZONES; do
    result=""
    for _ in $(seq 1 60); do
      result="$(outcome "$name" "www.$zone.test" A)"
      [[ "$result" != "NOERROR ad" ]] || break
      sleep 1
    done
    [[ "$result" == "NOERROR ad" ]] || fail "$zone does not validate in $name at the start: $result"
  done
done
echo "PASS every zone validates in BIND and Unbound"

# Ask both for cached data, new data, the apex records and names that do not
# exist, for as long as the rollovers take.
watch_zones() {
  local count=0 name zone result question expected
  while [[ ! -e "$WORK_DIR/stop" ]]; do
    count=$((count + 1))
    for zone in zsk ksk algorithm; do
      for name in bind unbound; do
        for question in "www.$zone.test A" "n$count.wild.$zone.test A" "n$count.$zone.test A" "$zone.test CDS" "$zone.test SOA"; do
          expected="NOERROR ad"
          if [[ "$question" == "n$count.$zone.test A" ]]; then expected="NXDOMAIN ad"; fi
          # shellcheck disable=SC2086
          result="$(outcome "$name" $question)"
          echo "$(date +%s) $name $question: $result" >> "$WORK_DIR/watched"
          if [[ "$result" != "$expected" ]]; then echo "$(date +%s) $name $question: $result, not $expected" >> "$WORK_DIR/failed"; fi
        done
      done
    done
  done
}
watch_zones & WATCH_PID=$!

(
  take zsk prepublish_zsk >/dev/null
  follow zsk activate_zsk
  follow zsk purge_retired
) & ZSK_PID=$!
(
  take ksk start_ksk_rollover >/dev/null
  follow ksk ds_published
  key_to_keep="$(admin dnssec ksk.test | python3 -c 'import json, sys; print(json.load(sys.stdin)["next_steps"][0]["key_tag"])')"
  follow ksk finish_ksk_rollover --keep-key-tag "$key_to_keep"
) & KSK_PID=$!
(
  take algorithm start_algorithm_rollover --algorithm ecdsa-p256-sha256 >/dev/null
  follow algorithm advance_algorithm_rollover
  follow algorithm ds_published
  follow algorithm advance_algorithm_rollover
  follow algorithm advance_algorithm_rollover
) & ALGORITHM_PID=$!

# Without the waits a cache still has the DNSKEY RRset without the new key.
query unbound hasty.test DNSKEY >/dev/null
take hasty prepublish_zsk --force >/dev/null
take hasty activate_zsk --force >/dev/null
result="$(outcome unbound fresh.wild.hasty.test A)"
[[ "$result" == SERVFAIL* ]] || fail "a rollover without its waits still validates in Unbound: $result"
echo "PASS a rollover without its waits fails in Unbound"

wait "$ZSK_PID" || fail "the ZSK rollover"
wait "$KSK_PID" || fail "the KSK rollover"
wait "$ALGORITHM_PID" || fail "the algorithm rollover"
# What was cached before the last step still has to fit what comes now.
sleep 62
touch "$WORK_DIR/stop"
wait "$WATCH_PID" || true
WATCH_PID=""
if [[ -s "$WORK_DIR/failed" ]]; then head -20 "$WORK_DIR/failed" >&2; fail "$(wc -l < "$WORK_DIR/failed") answers did not validate"; fi
echo "PASS $(wc -l < "$WORK_DIR/watched") answers of BIND and Unbound validated during the rollovers"

algorithms() { query rdns +short "$1.test" "$2" | awk -v field="$3" '{ print $field }' | sort -u | tr '\n' ' '; }
[[ "$(algorithms algorithm DNSKEY 3)" == "13 " ]] || fail "the zone kept its old algorithm"
signatures="$(query rdns +dnssec +noall +answer www.algorithm.test A | awk '$4 == "RRSIG" { print $6 }')"
[[ "$signatures" == 13 ]] || fail "the zone kept its old signatures: $signatures"
[[ "$(query parent +short algorithm.test DS | awk '{ print $2 }' | sort -u)" == 13 ]] || fail "the parent kept the old DS record"
echo "PASS the zone, its signatures and its parent have only the new algorithm"
echo "RFC 6781 key rollover interop suite: all checks passed"
