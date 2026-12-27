#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 6B RFC 2136 Dynamic DNS
# Updates (DDNS) authenticated with RFC 8945 TSIG HMAC-SHA256 against pinned
# ISC BIND 9.20.30 `nsupdate` (UDP and TCP `-v`) and `dig`. Updates are stored
# in PostgreSQL before they are answered (RFC 2136 §3.5), so the suite runs
# rdns with `source = "database"` and checks that an update survives a restart.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
PG_IMAGE="postgres:17-alpine@sha256:562a6e0a66b5136bc28bef5944bbc2ddddf8ea0058d4016b96cee63f2edaf143"

IMAGE="rdns-ddns-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-ddns-conformance-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-ddns-conformance.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

RDNS_CONTAINER="rdns-ddns-$$"
PG_CONTAINER="rdns-ddns-pg-$$"
BIND_CONTAINER="rdns-ddns-bind-$$"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    echo "=== logs: $RDNS_CONTAINER ===" >&2
    docker logs "$RDNS_CONTAINER" 2>&1 || true
  fi
  docker rm -f -v "$RDNS_CONTAINER" "$BIND_CONTAINER" >/dev/null 2>&1 || true
  docker rm -f -v "$PG_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if (( OWN_IMAGE == 1 )); then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

if (( OWN_IMAGE == 1 )); then
  docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null
fi

docker network create --internal "$NETWORK" >/dev/null
SUBNET="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$NETWORK")"

# Ephemeral TSIG test keys generated at runtime (zero static secrets in repo).
TSIG_SECRET_GOOD="$(openssl rand -base64 32)"
TSIG_SECRET_WRONG="$(openssl rand -base64 32)"

# Ephemeral database credentials. They reach containers by variable name
# only (`-e NAME`), so no command line shows them.
POSTGRES_PASSWORD="$(openssl rand -hex 16)"
RDNS_APP_PASSWORD="$(openssl rand -hex 16)"
RDNS_MIGRATE_PASSWORD="$(openssl rand -hex 16)"
RDNS_DATABASE_URL="postgres://rdns_app:${RDNS_APP_PASSWORD}@${PG_CONTAINER}:5432/rdns"
RDNS_MIGRATE_DATABASE_URL="postgres://rdns_migrate:${RDNS_MIGRATE_PASSWORD}@${PG_CONTAINER}:5432/rdns"
RDNS_DDNS_TSIG_SECRET="$TSIG_SECRET_GOOD"
export POSTGRES_PASSWORD RDNS_APP_PASSWORD RDNS_MIGRATE_PASSWORD RDNS_DATABASE_URL \
  RDNS_MIGRATE_DATABASE_URL RDNS_DDNS_TSIG_SECRET

docker run -d --name "$PG_CONTAINER" --network "$NETWORK" \
  -e POSTGRES_DB=rdns -e POSTGRES_USER=rdns -e POSTGRES_PASSWORD \
  "$PG_IMAGE" >/dev/null
pg_ready=0
for _ in $(seq 1 60); do
  # The image's init phase listens only on a Unix socket; TCP readiness
  # means the final server is up.
  if docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U rdns -d rdns >/dev/null 2>&1; then
    pg_ready=1
    break
  fi
  sleep 1
done
if (( pg_ready == 0 )); then
  echo "Timed out waiting for PostgreSQL" >&2
  exit 1
fi
docker exec -i -e RDNS_APP_PASSWORD -e RDNS_MIGRATE_PASSWORD "$PG_CONTAINER" \
  psql -U rdns -d rdns -v ON_ERROR_STOP=1 < "$ROOT_DIR/deploy/db-init.sql" >/dev/null
docker run --rm --network "$NETWORK" -e RDNS_MIGRATE_DATABASE_URL "$IMAGE" --migrate-only >/dev/null

# The zone the updates change, as the management API would store it.
docker exec -i "$PG_CONTAINER" psql -U rdns -d rdns -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
INSERT INTO zones (name, soa_mname, soa_rname, soa_serial, soa_refresh, soa_retry,
                   soa_expire, soa_minimum, soa_ttl, active)
VALUES ('ddns-interop.test.', 'ns1.ddns-interop.test.', 'hostmaster.ddns-interop.test.',
        2026121801, 3600, 600, 86400, 120, 300, TRUE);
INSERT INTO records (zone_id, name, rtype, rclass, ttl, rdata)
SELECT id, v.name, v.rtype, 'IN', 300, v.rdata
FROM zones, (VALUES ('ddns-interop.test.', 'NS', 'ns1.ddns-interop.test.'),
                    ('ns1.ddns-interop.test.', 'A', '192.0.2.10'),
                    ('alias.ddns-interop.test.', 'CNAME', 'ns1.ddns-interop.test.')) AS v(name, rtype, rdata)
WHERE zones.name = 'ddns-interop.test.';
SQL

cat > "$WORK_DIR/rdns.toml" <<CONFIG
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[authoritative.transfer]
enabled = true
allow_update = ["${SUBNET}"]
require_tsig = true

[[authoritative.transfer.tsig_keys]]
name = "ddns-key.test."
algorithm = "hmac-sha256"
secret = "env:RDNS_DDNS_TSIG_SECRET"

[[authoritative.transfer.zones]]
zone = "ddns-interop.test."
allow_update = ["${SUBNET}"]
allow_transfer = ["${SUBNET}"]
tsig_keys = ["ddns-key.test."]
require_tsig = true

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0

[logging]
level = "info"
format = "json"
CONFIG

docker run -d --name "$RDNS_CONTAINER" --network "$NETWORK" \
  -e RDNS_DDNS_TSIG_SECRET -e RDNS_DATABASE_URL \
  -v "$WORK_DIR/rdns.toml:/etc/rdns/rdns.toml:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

RDNS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_CONTAINER")"

bind_dig() {
  docker run --rm --network "$NETWORK" --entrypoint dig "$BIND_IMAGE" "$@"
}

bind_nsupdate() {
  docker run --rm -i --network "$NETWORK" --entrypoint nsupdate "$BIND_IMAGE" "$@"
}

# Wait until rdns serves the zone with SOA serial $1.
wait_for_serial() {
  local ready=0
  for _ in $(seq 1 40); do
    if bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 ddns-interop.test. SOA 2>/dev/null | grep -q "$1"; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if (( ready == 0 )); then
    echo "Timed out waiting for rDNS to serve serial $1" >&2
    exit 1
  fi
}
wait_for_serial 2026121801

# 1. Negative break-test: unsigned nsupdate MUST be refused.
set +e
unsigned_out="$(bind_nsupdate <<EOF 2>&1
server ${RDNS_IP} 1053
zone ddns-interop.test.
update add blocked.ddns-interop.test. 60 A 192.0.2.99
send
EOF
)"
unsigned_rc=$?
set -e
if (( unsigned_rc == 0 )) || ! grep -qi "REFUSED" <<< "$unsigned_out"; then
  echo "BREAK-TEST FAILED: unsigned nsupdate was not REFUSED (rc=$unsigned_rc): $unsigned_out" >&2
  exit 1
fi
echo "PASS nsupdate_unsigned_refused"

# 2. Negative break-test: wrong TSIG secret MUST fail with BADSIG/NOTAUTH.
set +e
bad_tsig_out="$(bind_nsupdate -y "hmac-sha256:ddns-key.test.:${TSIG_SECRET_WRONG}" <<EOF 2>&1
server ${RDNS_IP} 1053
zone ddns-interop.test.
update add blocked.ddns-interop.test. 60 A 192.0.2.99
send
EOF
)"
bad_tsig_rc=$?
set -e
if (( bad_tsig_rc == 0 )) || ! grep -qiE "BADSIG|NOTAUTH|tsig verify failure" <<< "$bad_tsig_out"; then
  echo "BREAK-TEST FAILED: wrong TSIG nsupdate was not rejected (rc=$bad_tsig_rc): $bad_tsig_out" >&2
  exit 1
fi
echo "PASS nsupdate_wrong_tsig_rejected"

# 3. UDP TSIG nsupdate with prereq nxdomain + update add A & TXT.
bind_nsupdate -y "hmac-sha256:ddns-key.test.:${TSIG_SECRET_GOOD}" <<EOF
server ${RDNS_IP} 1053
zone ddns-interop.test.
prereq nxdomain dyn.ddns-interop.test.
update add dyn.ddns-interop.test. 60 A 192.0.2.55
update add dyn.ddns-interop.test. 60 TXT "rfc2136-udp-ok"
send
EOF

a_out="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 dyn.ddns-interop.test. A)"
[[ "$a_out" == "192.0.2.55" ]] || { echo "Expected 192.0.2.55 after UDP nsupdate, got: $a_out" >&2; exit 1; }
txt_out="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 dyn.ddns-interop.test. TXT)"
grep -q "rfc2136-udp-ok" <<< "$txt_out" || { echo "Expected TXT rfc2136-udp-ok, got: $txt_out" >&2; exit 1; }
soa2="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 ddns-interop.test. SOA)"
grep -q "2026121802" <<< "$soa2" || { echo "Expected SOA serial bumped to 2026121802, got: $soa2" >&2; exit 1; }
echo "PASS nsupdate_udp_tsig_add_and_serial_bump"

# 3b. RFC 2136 §3.5: the update is on stable storage. A restarted rdns,
#     which reads its zones from PostgreSQL, still serves it.
docker restart "$RDNS_CONTAINER" >/dev/null
RDNS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_CONTAINER")"
wait_for_serial 2026121802
a_restart="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 dyn.ddns-interop.test. A)"
[[ "$a_restart" == "192.0.2.55" ]] || { echo "Expected 192.0.2.55 after restart, got: $a_restart" >&2; exit 1; }
txt_restart="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 dyn.ddns-interop.test. TXT)"
grep -q "rfc2136-udp-ok" <<< "$txt_restart" || { echo "Expected TXT after restart, got: $txt_restart" >&2; exit 1; }
echo "PASS nsupdate_update_survives_restart"

# 4. Prerequisite failure: prereq nxdomain on existing owner MUST fail with YXDOMAIN.
set +e
yx_out="$(bind_nsupdate -y "hmac-sha256:ddns-key.test.:${TSIG_SECRET_GOOD}" <<EOF 2>&1
server ${RDNS_IP} 1053
zone ddns-interop.test.
prereq nxdomain dyn.ddns-interop.test.
update add dyn.ddns-interop.test. 60 A 192.0.2.77
send
EOF
)"
yx_rc=$?
set -e
if (( yx_rc == 0 )) || ! grep -qi "YXDOMAIN" <<< "$yx_out"; then
  echo "Expected YXDOMAIN on duplicate prereq nxdomain (rc=$yx_rc): $yx_out" >&2
  exit 1
fi
echo "PASS nsupdate_prereq_yxdomain_enforced"

# 5. TCP (`-v`) TSIG nsupdate with prereq yxrrset + delete specific RR + add replacement.
bind_nsupdate -v -y "hmac-sha256:ddns-key.test.:${TSIG_SECRET_GOOD}" <<EOF
server ${RDNS_IP} 1053
zone ddns-interop.test.
prereq yxrrset dyn.ddns-interop.test. A 192.0.2.55
update delete dyn.ddns-interop.test. A 192.0.2.55
update add dyn.ddns-interop.test. 60 A 192.0.2.66
send
EOF

a2_out="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 dyn.ddns-interop.test. A)"
[[ "$a2_out" == "192.0.2.66" ]] || { echo "Expected 192.0.2.66 after TCP nsupdate replace, got: $a2_out" >&2; exit 1; }
soa3="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 ddns-interop.test. SOA)"
grep -q "2026121803" <<< "$soa3" || { echo "Expected SOA serial 2026121803, got: $soa3" >&2; exit 1; }
echo "PASS nsupdate_tcp_tsig_replace_verified"

# 6. Delete all RRsets at owner (`update delete dyn.ddns-interop.test.`).
bind_nsupdate -v -y "hmac-sha256:ddns-key.test.:${TSIG_SECRET_GOOD}" <<EOF
server ${RDNS_IP} 1053
zone ddns-interop.test.
update delete dyn.ddns-interop.test.
send
EOF

del_out="$(bind_dig @"$RDNS_IP" -p 1053 +time=2 +tries=1 dyn.ddns-interop.test. A)"
grep -q "status: NXDOMAIN" <<< "$del_out" || { echo "Expected NXDOMAIN after delete all, got: $del_out" >&2; exit 1; }
soa4="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 ddns-interop.test. SOA)"
grep -q "2026121804" <<< "$soa4" || { echo "Expected SOA serial 2026121804, got: $soa4" >&2; exit 1; }
echo "PASS nsupdate_delete_all_nxdomain_verified"

# 7. RFC 2136 §3.4.2.2: an A record at a CNAME owner is ignored; the update
#    still succeeds and the serial does not move, since nothing changed.
bind_nsupdate -y "hmac-sha256:ddns-key.test.:${TSIG_SECRET_GOOD}" <<EOF
server ${RDNS_IP} 1053
zone ddns-interop.test.
update add alias.ddns-interop.test. 60 A 192.0.2.88
send
EOF
alias_out="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 alias.ddns-interop.test. A)"
if grep -q "192.0.2.88" <<< "$alias_out"; then
  echo "Expected the A record at the CNAME owner to be ignored, got: $alias_out" >&2
  exit 1
fi
grep -q "ns1.ddns-interop.test." <<< "$alias_out" || { echo "Expected the CNAME to stay, got: $alias_out" >&2; exit 1; }
soa5="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 ddns-interop.test. SOA)"
grep -q "2026121804" <<< "$soa5" || { echo "Expected SOA serial to stay 2026121804, got: $soa5" >&2; exit 1; }
echo "PASS nsupdate_a_record_at_a_cname_owner_ignored"

# 8. RFC 2136 §6: a BIND secondary forwards an update to rDNS. The TSIG of the
#    client covers another message ID than the one that BIND chose.
cat > "$WORK_DIR/named.conf" <<NAMED
options { directory "/tmp"; listen-on port 5353 { any; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; };
key "ddns-key.test." { algorithm hmac-sha256; secret "${TSIG_SECRET_GOOD}"; };
zone "ddns-interop.test." {
  type secondary; file "/tmp/zone.db";
  primaries { ${RDNS_IP} port 1053 key "ddns-key.test."; };
  allow-update-forwarding { any; };
};
NAMED
docker run -d --name "$BIND_CONTAINER" --network "$NETWORK" \
  -v "$WORK_DIR/named.conf:/etc/bind/named.conf:ro" "$BIND_IMAGE" -g -c /etc/bind/named.conf >/dev/null
BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_CONTAINER")"
bind_ready=0
for _ in $(seq 1 40); do
  if bind_dig @"$BIND_IP" -p 5353 +short +time=2 +tries=1 ddns-interop.test. SOA 2>/dev/null | grep -q 2026121804; then
    bind_ready=1
    break
  fi
  sleep 0.25
done
(( bind_ready == 1 )) || { docker logs "$BIND_CONTAINER" >&2; echo "BIND did not transfer the zone" >&2; exit 1; }
bind_nsupdate -v -y "hmac-sha256:ddns-key.test.:${TSIG_SECRET_GOOD}" <<EOF
server ${BIND_IP} 5353
zone ddns-interop.test.
update add forwarded.ddns-interop.test. 60 A 192.0.2.77
send
EOF
fwd_out="$(bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 forwarded.ddns-interop.test. A)"
[[ "$fwd_out" == "192.0.2.77" ]] || { echo "Expected the forwarded update at rDNS, got: $fwd_out" >&2; exit 1; }
echo "PASS nsupdate_forwarded_by_a_bind_secondary"

echo "PASS rfc2136-nsupdate-bind-interop (RFC 2136 DDNS + RFC 8945 TSIG verified with BIND 9.20.30 nsupdate, stored in PostgreSQL)"
