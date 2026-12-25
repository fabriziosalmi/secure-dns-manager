#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 6A Secondary/Slave zones:
#   - Pinned ISC BIND 9.20.30 runs as `type primary` serving `secondary-interop.test.`
#     with TSIG HMAC-SHA256 `allow-transfer` and `also-notify`.
#   - rDNS runs as a secondary pulling the zone via inbound AXFR (cold start),
#     receiving authenticated RFC 1996 NOTIFY from BIND 9 on `rndc reload`,
#     and synchronizing the update via inbound IXFR/AXFR.
#   - Negative break-test: a second rDNS secondary with a wrong TSIG secret
#     must fail closed and never serve the zone.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"

IMAGE="rdns-secondary-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-secondary-conformance-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-secondary-conformance.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

BIND_PRIMARY="bind-sec-primary-$$"
RDNS_GOOD="rdns-sec-good-$$"
RDNS_BAD="rdns-sec-bad-$$"
CONTAINERS=("$BIND_PRIMARY" "$RDNS_GOOD" "$RDNS_BAD")

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    for c in "${CONTAINERS[@]}"; do
      echo "=== logs: $c ===" >&2
      docker logs "$c" 2>&1 || true
    done
  fi
  for c in "${CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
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

SUBNET=""
BIND_IP=""
RDNS_GOOD_IP=""
RDNS_BAD_IP=""
for attempt in $(seq 1 20); do
  octet=$(( ( ($$ + attempt * 19) % 200 ) + 20 ))
  candidate="10.215.${octet}.0/24"
  if docker network create --internal --subnet "$candidate" "$NETWORK" >/dev/null 2>&1; then
    SUBNET="$candidate"
    BIND_IP="10.215.${octet}.10"
    RDNS_GOOD_IP="10.215.${octet}.20"
    RDNS_BAD_IP="10.215.${octet}.21"
    break
  fi
done
if [[ -z "$SUBNET" ]]; then
  echo "Failed to allocate isolated Docker subnet" >&2
  exit 1
fi

# Ephemeral TSIG test keys generated at runtime (zero static secrets in repo).
TSIG_SECRET_GOOD="$(openssl rand -base64 32)"
TSIG_SECRET_WRONG="$(openssl rand -base64 32)"

mkdir -p "$WORK_DIR/bind/zones"
chmod 0755 "$WORK_DIR/bind" "$WORK_DIR/bind/zones"

cat > "$WORK_DIR/bind/zones/secondary-interop.test.db" <<'ZONE'
$ORIGIN secondary-interop.test.
$TTL 300
@    IN SOA ns1.secondary-interop.test. hostmaster.secondary-interop.test. 2026121801 3600 600 86400 120
@    IN NS  ns1.secondary-interop.test.
ns1  IN A   192.0.2.10
www  IN A   192.0.2.80
old  IN A   192.0.2.99
; RFC 3597: unknown types, and names whose case must survive the transfer.
opaque IN TYPE731 \# 6 abcd ( ef 01 23 45 )
opaque IN TYPE62347 \# 0
svc  IN SVCB 1 Host.Example.
svc  IN SVCB 1 host.example.
srv  IN SRV 1 2 3 Host.Example.
; Longer than the changes, so that BIND sends an incremental transfer.
$GENERATE 1-40 bulk$ A 192.0.2.$
ZONE

cat > "$WORK_DIR/bind/named.conf" <<NAMED
options {
    directory "/var/cache/bind";
    listen-on port 5353 { any; };
    listen-on-v6 { none; };
    recursion no;
    dnssec-validation no;
    allow-query { any; };
    notify explicit;
    # One record in each message: the last new SOA of an IXFR ends a message.
    transfer-format one-answer;
};

key "xfr-sec.test." {
    algorithm hmac-sha256;
    secret "${TSIG_SECRET_GOOD}";
};

zone "secondary-interop.test." {
    type primary;
    file "/etc/bind/zones/secondary-interop.test.db";
    journal "/var/cache/bind/secondary-interop.test.jnl";
    allow-transfer { key "xfr-sec.test."; };
    also-notify { ${RDNS_GOOD_IP} port 1053 key "xfr-sec.test."; };
    ixfr-from-differences yes;
};
NAMED

write_rdns_cfg() {
  local path="$1"
  cat > "$path" <<CONFIG
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[authoritative]
source = "none"

[authoritative.transfer]
enabled = true
allow_notify = ["${SUBNET}"]
require_tsig = true

[[authoritative.transfer.tsig_keys]]
name = "xfr-sec.test."
algorithm = "hmac-sha256"
secret = "env:RDNS_TSIG_SECRET"

[[authoritative.transfer.zones]]
zone = "secondary-interop.test."
allow_notify = ["${SUBNET}"]
tsig_keys = ["xfr-sec.test."]
require_tsig = true

[[authoritative.secondary_zones]]
zone = "secondary-interop.test."
primaries = ["${BIND_IP}:5353"]
tsig_key = "xfr-sec.test."
min_refresh_secs = 60
max_refresh_secs = 3600

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0

[logging]
level = "info"
format = "json"
CONFIG
}

write_rdns_cfg "$WORK_DIR/rdns-good.toml"
write_rdns_cfg "$WORK_DIR/rdns-bad.toml"

# 1. Start BIND 9.20.30 primary.
docker run -d --name "$BIND_PRIMARY" --network "$NETWORK" --ip "$BIND_IP" \
  -v "$WORK_DIR/bind/named.conf:/etc/bind/named.conf:ro" \
  -v "$WORK_DIR/bind/zones:/etc/bind/zones:ro" \
  "$BIND_IMAGE" -g -c /etc/bind/named.conf >/dev/null

bind_dig() {
  docker run --rm --network "$NETWORK" --entrypoint dig "$BIND_IMAGE" "$@"
}

ready=0
for _ in $(seq 1 40); do
  if bind_dig @"$BIND_IP" -p 5353 +short +time=2 +tries=1 secondary-interop.test. SOA 2>/dev/null | grep -q "2026121801"; then
    ready=1
    break
  fi
  sleep 0.25
done
if (( ready == 0 )); then
  echo "Timed out waiting for BIND 9 primary" >&2
  exit 1
fi
echo "PASS bind9_primary_ready"

# 2. Start rDNS secondary (good TSIG) and rDNS secondary (wrong TSIG break-test).
docker run -d --name "$RDNS_GOOD" --network "$NETWORK" --ip "$RDNS_GOOD_IP" \
  -e "RDNS_TSIG_SECRET=${TSIG_SECRET_GOOD}" \
  -v "$WORK_DIR/rdns-good.toml:/etc/rdns/rdns.toml:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

docker run -d --name "$RDNS_BAD" --network "$NETWORK" --ip "$RDNS_BAD_IP" \
  -e "RDNS_TSIG_SECRET=${TSIG_SECRET_WRONG}" \
  -v "$WORK_DIR/rdns-bad.toml:/etc/rdns/rdns.toml:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

# 3. Verify cold-start AXFR pull on rDNS good secondary.
synced_v1=0
for _ in $(seq 1 40); do
  out="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +time=2 +tries=1 www.secondary-interop.test. A 2>/dev/null || true)"
  if grep -q "192.0.2.80" <<< "$out" && grep -qE "flags:.* aa[; ]" <<< "$out"; then
    synced_v1=1
    break
  fi
  sleep 0.25
done
if (( synced_v1 == 0 )); then
  echo "rDNS secondary did not complete initial AXFR from BIND 9 primary" >&2
  exit 1
fi
soa1="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +short +time=2 +tries=1 secondary-interop.test. SOA)"
grep -q "2026121801" <<< "$soa1" || { echo "Expected serial 2026121801 on rDNS secondary, got: $soa1" >&2; exit 1; }
echo "PASS rdns_secondary_initial_axfr_from_bind9"

# RFC 3597: both servers give the same RDATA octets, and SVCB records that
# differ only in the case of their target are two records.
compare_opaque_rdata() {
  local owner="$1" rtype="$2" count="$3" primary secondary
  primary="$(bind_dig @"$BIND_IP" -p 5353 +short +unknownformat +time=2 +tries=1 "${owner}.secondary-interop.test." "$rtype" | sort)"
  secondary="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +short +unknownformat +time=2 +tries=1 "${owner}.secondary-interop.test." "$rtype" | sort)"
  [[ "$(grep -c '^\\#' <<< "$secondary")" == "$count" && "$primary" == "$secondary" ]] || {
    echo "RDATA of $owner $rtype differs: primary=[$primary] secondary=[$secondary] expected=$count" >&2
    exit 1
  }
}
compare_opaque_rdata opaque TYPE731 1
compare_opaque_rdata opaque TYPE62347 1
compare_opaque_rdata svc SVCB 2
compare_opaque_rdata srv SRV 1
echo "PASS rdns_secondary_rfc3597_transparency"

# 4. Negative break-test: rDNS secondary with wrong TSIG secret MUST fail closed (REFUSED).
bad_out="$(bind_dig @"$RDNS_BAD_IP" -p 1053 +time=2 +tries=1 www.secondary-interop.test. A 2>&1)"
grep -q "status: REFUSED" <<< "$bad_out" || { echo "BREAK-TEST FAILED: wrong-TSIG secondary served zone: $bad_out" >&2; exit 1; }
echo "PASS rdns_secondary_wrong_tsig_fail_closed"

# 5. Update BIND 9 primary zone to serial 2026121802 (add v2, delete old) and reload.
#    BIND 9 sends TSIG-signed NOTIFY to rDNS -> rDNS pulls update immediately!
cat > "$WORK_DIR/bind/zones/secondary-interop.test.db.tmp" <<'ZONE'
$ORIGIN secondary-interop.test.
$TTL 300
@    IN SOA ns1.secondary-interop.test. hostmaster.secondary-interop.test. 2026121802 3600 600 86400 120
@    IN NS  ns1.secondary-interop.test.
ns1  IN A   192.0.2.10
www  IN A   192.0.2.80
v2   IN A   192.0.2.202
opaque IN TYPE731 \# 6 abcd ( ef 01 23 45 )
opaque IN TYPE62347 \# 0
svc  IN SVCB 1 Host.Example.
srv  IN SRV 1 2 3 Host.Example.
; Longer than the changes, so that BIND sends an incremental transfer.
$GENERATE 1-40 bulk$ A 192.0.2.$
ZONE
mv "$WORK_DIR/bind/zones/secondary-interop.test.db.tmp" "$WORK_DIR/bind/zones/secondary-interop.test.db"

docker kill -s HUP "$BIND_PRIMARY" >/dev/null

# Wait for rDNS secondary to reflect serial 2026121802 via NOTIFY + IXFR/AXFR.
synced_v2=0
for _ in $(seq 1 40); do
  soa2="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +short +time=2 +tries=1 secondary-interop.test. SOA 2>/dev/null || true)"
  if grep -q "2026121802" <<< "$soa2"; then
    synced_v2=1
    break
  fi
  sleep 0.25
done
if (( synced_v2 == 0 )); then
  echo "rDNS secondary did not sync serial 2026121802 after BIND 9 NOTIFY" >&2
  exit 1
fi

v2_ans="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +short +time=2 +tries=1 v2.secondary-interop.test. A)"
[[ "$v2_ans" == "192.0.2.202" ]] || { echo "rDNS secondary missing v2 A record: $v2_ans" >&2; exit 1; }

compare_opaque_rdata opaque TYPE731 1
compare_opaque_rdata svc SVCB 1
echo "PASS rdns_secondary_rfc3597_case_sensitive_delta"

old_ans="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +time=2 +tries=1 old.secondary-interop.test. A)"
grep -q "status: NXDOMAIN" <<< "$old_ans" || { echo "rDNS secondary still serves deleted record: $old_ans" >&2; exit 1; }

rdns_logs="$(docker logs "$RDNS_GOOD" 2>&1)"
grep -q "Inbound NOTIFY received for secondary zone" <<< "$rdns_logs" || { echo "rDNS logs missing inbound NOTIFY wakeup: $rdns_logs" >&2; exit 1; }
grep -q "TransferredIxfr" <<< "$rdns_logs" || { echo "rDNS did not apply an incremental transfer: $rdns_logs" >&2; exit 1; }
echo "PASS rdns_secondary_notify_triggered_sync_v2"

echo "PASS secondary-zone-bind-interop (BIND 9.20.30 primary -> rDNS secondary AXFR/IXFR/NOTIFY/TSIG verified)"
