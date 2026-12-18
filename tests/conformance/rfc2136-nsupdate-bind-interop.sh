#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 6B RFC 2136 Dynamic DNS
# Updates (DDNS) authenticated with RFC 8945 TSIG HMAC-SHA256 against pinned
# ISC BIND 9.20.30 `nsupdate` (UDP and TCP `-v`) and `dig`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"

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

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    echo "=== logs: $RDNS_CONTAINER ===" >&2
    docker logs "$RDNS_CONTAINER" 2>&1 || true
  fi
  docker rm -f "$RDNS_CONTAINER" >/dev/null 2>&1 || true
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

mkdir -p "$WORK_DIR/zones"
chmod 0755 "$WORK_DIR/zones"

cat > "$WORK_DIR/zones/ddns-interop.test.zone" <<'ZONE'
$ORIGIN ddns-interop.test.
$TTL 300
@    IN SOA ns1.ddns-interop.test. hostmaster.ddns-interop.test. 2026121801 3600 600 86400 120
@    IN NS  ns1.ddns-interop.test.
ns1  IN A   192.0.2.10
ZONE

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
source = "zone-files"
directory = "/etc/rdns/zones"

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
  -e "RDNS_DDNS_TSIG_SECRET=${TSIG_SECRET_GOOD}" \
  -v "$WORK_DIR/rdns.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

RDNS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_CONTAINER")"

bind_dig() {
  docker run --rm --network "$NETWORK" --entrypoint dig "$BIND_IMAGE" "$@"
}

bind_nsupdate() {
  docker run --rm -i --network "$NETWORK" --entrypoint nsupdate "$BIND_IMAGE" "$@"
}

ready=0
for _ in $(seq 1 40); do
  if bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 ddns-interop.test. SOA 2>/dev/null | grep -q "2026121801"; then
    ready=1
    break
  fi
  sleep 0.25
done
if (( ready == 0 )); then
  echo "Timed out waiting for rDNS DDNS listener" >&2
  exit 1
fi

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

echo "PASS rfc2136-nsupdate-bind-interop (RFC 2136 DDNS + RFC 8945 TSIG verified with BIND 9.20.30 nsupdate)"
