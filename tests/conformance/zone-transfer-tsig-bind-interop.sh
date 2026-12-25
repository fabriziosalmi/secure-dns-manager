#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 4A:
#   - RFC 5936 AXFR (multi-message TCP framing)
#   - RFC 1995 IXFR (delta journal + UDP single-SOA hint)
#   - RFC 1996 NOTIFY (outbound also_notify to BIND 9 secondary + inbound NOTIFY)
#   - RFC 8945 TSIG (HMAC-SHA1 / SHA256 / SHA384 / SHA512 and truncated MACs,
#     chained multi-message signing, env:VAR secret loading, fail-closed
#     BADKEY/BADSIG/REFUSED, signed truncation over UDP)
#
# Uses pinned ISC BIND 9.20.30 both as a real secondary nameserver (`named`)
# and as an independent wire client (`dig -y`).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"

IMAGE="rdns-xfr-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-xfr-conformance-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-xfr-conformance.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

RDNS_CONTAINER="rdns-xfr-primary-$$"
BIND_CONTAINER="bind-xfr-secondary-$$"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    echo "=== logs: $RDNS_CONTAINER ===" >&2
    docker logs "$RDNS_CONTAINER" 2>&1 || true
    echo "=== logs: $BIND_CONTAINER ===" >&2
    docker logs "$BIND_CONTAINER" 2>&1 || true
  fi
  docker rm -f "$BIND_CONTAINER" "$RDNS_CONTAINER" >/dev/null 2>&1 || true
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

# Create an isolated internal network with a free /24 so primary and secondary
# can mutually reference each other's static IPs (also_notify <-> primaries).
SUBNET=""
RDNS_IP=""
BIND_IP=""
for attempt in $(seq 1 20); do
  octet=$(( ( ($$ + attempt * 17) % 200 ) + 20 ))
  candidate="10.214.${octet}.0/24"
  if docker network create --internal --subnet "$candidate" "$NETWORK" >/dev/null 2>&1; then
    SUBNET="$candidate"
    RDNS_IP="10.214.${octet}.10"
    BIND_IP="10.214.${octet}.20"
    break
  fi
done
if [[ -z "$SUBNET" ]]; then
  echo "Failed to allocate isolated Docker subnet" >&2
  exit 1
fi

# Ephemeral base64 TSIG test keys (32 bytes each), generated at runtime and passed via env:VAR.
TSIG_SECRET_1="$(openssl rand -base64 32)"
TSIG_SECRET_256="$(openssl rand -base64 32)"
TSIG_SECRET_384="$(openssl rand -base64 32)"
TSIG_SECRET_512="$(openssl rand -base64 32)"
TSIG_SECRET_WRONG="$(openssl rand -base64 32)"

mkdir -p "$WORK_DIR/zones" "$WORK_DIR/bind"
chmod 0755 "$WORK_DIR/zones" "$WORK_DIR/bind"

# Build initial zone (serial 2026121701) with 220 TXT records (~50 KiB) plus
# sentinel records so AXFR spans multiple TCP messages (testing RFC 8945 §5.3.1
# chained TSIG signatures).
write_zone_v1() {
  python3 - "$WORK_DIR/zones/xfr-interop.test.zone.tmp" <<'PY'
from pathlib import Path
import sys

lines = [
    "$ORIGIN xfr-interop.test.",
    "$TTL 300",
    "@ IN SOA ns1.xfr-interop.test. hostmaster.xfr-interop.test. 2026121701 3600 900 604800 120",
    "@ IN NS ns1.xfr-interop.test.",
    "ns1 IN A 192.0.2.10",
    "www IN A 192.0.2.80",
    "AaCase IN A 192.0.2.81",
    "aacase IN TXT lower",
    "wide IN TXT " + '"' + "w" * 200 + '" "' + "w" * 190 + '"',
    "removed IN A 192.0.2.99",
]
for i in range(220):
    payload = f"chunk-{i:03d}-" + ("a" * 200)
    lines.append(f'bulk-{i:03d} IN TXT "{payload}"')
Path(sys.argv[1]).write_text("\n".join(lines) + "\n")
PY
  mv "$WORK_DIR/zones/xfr-interop.test.zone.tmp" "$WORK_DIR/zones/xfr-interop.test.zone"
}

write_zone_v2() {
  python3 - "$WORK_DIR/zones/xfr-interop.test.zone.tmp" <<'PY'
from pathlib import Path
import sys

lines = [
    "$ORIGIN xfr-interop.test.",
    "$TTL 300",
    "@ IN SOA ns1.xfr-interop.test. hostmaster.xfr-interop.test. 2026121702 3600 900 604800 120",
    "@ IN NS ns1.xfr-interop.test.",
    "ns1 IN A 192.0.2.10",
    "www IN A 192.0.2.80",
    "AaCase IN A 192.0.2.81",
    "aacase IN TXT lower",
    "wide IN TXT " + '"' + "w" * 200 + '" "' + "w" * 190 + '"',
    "v2 IN A 192.0.2.202",
]
for i in range(220):
    payload = f"chunk-{i:03d}-" + ("a" * 200)
    lines.append(f'bulk-{i:03d} IN TXT "{payload}"')
Path(sys.argv[1]).write_text("\n".join(lines) + "\n")
PY
  mv "$WORK_DIR/zones/xfr-interop.test.zone.tmp" "$WORK_DIR/zones/xfr-interop.test.zone"
}

write_zone_v1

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
allow_transfer = ["${SUBNET}"]
allow_notify = ["${SUBNET}"]
also_notify = ["${BIND_IP}:5353"]
require_tsig = true
allow_hmac_sha1 = true
notify_tsig_key = "xfr-sha256.test."

[[authoritative.transfer.tsig_keys]]
name = "xfr-sha1.test."
algorithm = "hmac-sha1"
secret = "env:RDNS_TSIG_1"

[[authoritative.transfer.tsig_keys]]
name = "xfr-sha256.test."
algorithm = "hmac-sha256"
secret = "env:RDNS_TSIG_256"

[[authoritative.transfer.tsig_keys]]
name = "xfr-sha384.test."
algorithm = "hmac-sha384"
secret = "env:RDNS_TSIG_384"

[[authoritative.transfer.tsig_keys]]
name = "xfr-sha512.test."
algorithm = "hmac-sha512"
secret = "env:RDNS_TSIG_512"

[[authoritative.transfer.zones]]
zone = "xfr-interop.test."
allow_transfer = ["${SUBNET}"]
allow_notify = ["${SUBNET}"]
also_notify = ["${BIND_IP}:5353"]
tsig_keys = ["xfr-sha1.test.", "xfr-sha256.test.", "xfr-sha384.test.", "xfr-sha512.test."]
require_tsig = true
notify_tsig_key = "xfr-sha256.test."

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0

[logging]
level = "info"
format = "json"
CONFIG

cat > "$WORK_DIR/bind/named.conf" <<NAMED
options {
    directory "/var/cache/bind";
    listen-on port 5353 { any; };
    listen-on-v6 { none; };
    recursion no;
    dnssec-validation no;
    allow-query { any; };
    notify no;
    request-ixfr yes;
};

key "xfr-sha256.test." {
    algorithm hmac-sha256;
    secret "${TSIG_SECRET_256}";
};

zone "xfr-interop.test." {
    type secondary;
    file "/var/cache/bind/xfr-interop.test.db";
    primaries { ${RDNS_IP} port 1053 key "xfr-sha256.test."; };
    allow-notify { ${RDNS_IP}; };
};
NAMED

docker run -d --name "$RDNS_CONTAINER" --network "$NETWORK" --ip "$RDNS_IP" \
  -e "RDNS_TSIG_1=${TSIG_SECRET_1}" \
  -e "RDNS_TSIG_256=${TSIG_SECRET_256}" \
  -e "RDNS_TSIG_384=${TSIG_SECRET_384}" \
  -e "RDNS_TSIG_512=${TSIG_SECRET_512}" \
  -v "$WORK_DIR/rdns.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

bind_dig() {
  docker run --rm --network "$NETWORK" --entrypoint dig "$BIND_IMAGE" "$@"
}

# Wait for rDNS primary to serve SOA 2026121701.
ready=0
for _ in $(seq 1 40); do
  if bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 xfr-interop.test. SOA 2>/dev/null | grep -q "2026121701"; then
    ready=1
    break
  fi
  sleep 0.25
done
if (( ready == 0 )); then
  echo "Timed out waiting for rDNS primary" >&2
  exit 1
fi

# 1. Fail-closed TSIG negative checks on AXFR.
no_tsig="$(bind_dig @"$RDNS_IP" -p 1053 +time=3 +tries=1 xfr-interop.test. AXFR 2>&1 || true)"
echo "$no_tsig" | grep -qiE "Transfer failed|REFUSED|NOTAUTH" || { echo "AXFR without TSIG was not rejected: $no_tsig" >&2; exit 1; }
echo "PASS axfr_without_tsig_rejected"

bad_sig="$(bind_dig @"$RDNS_IP" -p 1053 -y "hmac-sha256:xfr-sha256.test.:${TSIG_SECRET_WRONG}" +time=3 +tries=1 xfr-interop.test. AXFR 2>&1 || true)"
echo "$bad_sig" | grep -qiE "BADSIG|Transfer failed|NOTAUTH|Couldn't verify" || { echo "AXFR with wrong TSIG secret was not rejected: $bad_sig" >&2; exit 1; }
echo "PASS axfr_wrong_tsig_secret_rejected"

bad_key="$(bind_dig @"$RDNS_IP" -p 1053 -y "hmac-sha256:unknown-key.test.:${TSIG_SECRET_256}" +time=3 +tries=1 xfr-interop.test. AXFR 2>&1 || true)"
echo "$bad_key" | grep -qiE "BADKEY|Transfer failed|NOTAUTH" || { echo "AXFR with unknown TSIG key was not rejected: $bad_key" >&2; exit 1; }
echo "PASS axfr_unknown_tsig_key_rejected"

# 2. Multi-message AXFR with every algorithm, and with truncated request MACs.
for spec in \
  "hmac-sha1:xfr-sha1.test.:${TSIG_SECRET_1}" \
  "hmac-sha1-96:xfr-sha1.test.:${TSIG_SECRET_1}" \
  "hmac-sha256-128:xfr-sha256.test.:${TSIG_SECRET_256}" \
  "hmac-sha256:xfr-sha256.test.:${TSIG_SECRET_256}" \
  "hmac-sha384:xfr-sha384.test.:${TSIG_SECRET_384}" \
  "hmac-sha512:xfr-sha512.test.:${TSIG_SECRET_512}"
do
  axfr_out="$(bind_dig @"$RDNS_IP" -p 1053 -y "$spec" +time=5 +tries=1 xfr-interop.test. AXFR 2>&1)"
  grep -qiE "Transfer failed|Couldn't verify|tsig verify failure" <<< "$axfr_out" && { echo "AXFR failed for $spec: $axfr_out" >&2; exit 1; }
  grep -q "www.xfr-interop.test." <<< "$axfr_out" || { echo "AXFR missing www for $spec" >&2; exit 1; }
  grep -q "bulk-219.xfr-interop.test." <<< "$axfr_out" || { echo "AXFR missing bulk-219 for $spec" >&2; exit 1; }
  soa_count="$(grep -cE '^xfr-interop\.test\..*\bSOA\b' <<< "$axfr_out")"
  if (( soa_count != 2 )); then
    echo "AXFR expected opening+closing SOA (2), got $soa_count for $spec" >&2
    exit 1
  fi
  # RFC 5936 §3.4: name compression keeps the letter case of each owner.
  if ! grep -qE '^AaCase\.xfr-interop\.test\..*\bA\b' <<< "$axfr_out" \
    || ! grep -qE '^aacase\.xfr-interop\.test\..*\bTXT\b' <<< "$axfr_out"; then
    echo "AXFR changed the letter case of an owner for $spec" >&2
    exit 1
  fi
  echo "PASS multi_message_axfr_tsig alg=${spec%%:*}"
done

# RFC 8945 §5.2.4: a MAC the RFC allows but the server does not: signed BADTRUNC.
short_mac="$(bind_dig @"$RDNS_IP" -p 1053 -y "hmac-sha1-80:xfr-sha1.test.:${TSIG_SECRET_1}" +time=3 +tries=1 xfr-interop.test. SOA 2>&1 || true)"
grep -q "BADTRUNC" <<< "$short_mac" || { echo "80-bit HMAC-SHA1 was not refused with BADTRUNC: $short_mac" >&2; exit 1; }
echo "PASS short_mac_badtrunc"

# RFC 8945 §5.3: an answer that does not fit with its TSIG is cut to the
# question, signed, with TC=1; over TCP it is whole.
wide_query() {
  bind_dig @"$RDNS_IP" -p 1053 -y "hmac-sha256:xfr-sha256.test.:${TSIG_SECRET_256}" \
    +bufsize=512 +time=3 +tries=1 "$@" wide.xfr-interop.test. TXT 2>&1
}
wide_udp="$(wide_query +ignore)"
if ! grep -qE "flags:.* tc[; ]" <<< "$wide_udp" || ! grep -q "ANSWER: 0" <<< "$wide_udp" \
  || ! grep -q "status: NOERROR" <<< "$wide_udp" || ! grep -qE "TSIG.*NOERROR" <<< "$wide_udp" \
  || grep -qiE "Couldn't verify|tsig verify failure" <<< "$wide_udp"; then
  echo "Truncated UDP answer is not a signed question with TC=1: $wide_udp" >&2
  exit 1
fi
wide_tcp="$(wide_query)"
if ! grep -q "ANSWER: 1" <<< "$wide_tcp" || grep -qiE "Couldn't verify|tsig verify failure" <<< "$wide_tcp"; then
  echo "TCP retry of the truncated answer failed: $wide_tcp" >&2
  exit 1
fi
echo "PASS signed_truncation_over_udp"

# 3. Start real BIND 9.20.30 secondary and verify automatic initial AXFR from rDNS.
docker run -d --name "$BIND_CONTAINER" --network "$NETWORK" --ip "$BIND_IP" \
  -v "$WORK_DIR/bind/named.conf:/etc/bind/named.conf:ro" \
  "$BIND_IMAGE" -g -c /etc/bind/named.conf >/dev/null

bind_synced_v1=0
for _ in $(seq 1 40); do
  out="$(bind_dig @"$BIND_IP" -p 5353 +time=2 +tries=1 www.xfr-interop.test. A 2>/dev/null || true)"
  if echo "$out" | grep -q "192.0.2.80" && echo "$out" | grep -qE "flags:.* aa[; ]"; then
    bind_synced_v1=1
    break
  fi
  sleep 0.25
done
if (( bind_synced_v1 == 0 )); then
  echo "BIND 9 secondary did not complete initial AXFR from rDNS" >&2
  exit 1
fi
echo "PASS bind9_secondary_initial_axfr_synced"

# 4. Update zone on rDNS (serial 2026121701 -> 2026121702), trigger SIGHUP reload,
#    verify outbound NOTIFY triggers BIND 9 secondary IXFR!
write_zone_v2
docker kill -s HUP "$RDNS_CONTAINER" >/dev/null

# Wait for rDNS primary to serve serial 2026121702.
primary_v2=0
for _ in $(seq 1 40); do
  if bind_dig @"$RDNS_IP" -p 1053 +short +time=2 +tries=1 xfr-interop.test. SOA 2>/dev/null | grep -q "2026121702"; then
    primary_v2=1
    break
  fi
  sleep 0.25
done
if (( primary_v2 == 0 )); then
  echo "rDNS primary did not reload zone to serial 2026121702 after SIGHUP" >&2
  exit 1
fi
echo "PASS rdns_primary_sighup_reloaded_v2"

# Wait for BIND 9 secondary to receive NOTIFY and pull v2 via IXFR.
bind_synced_v2=0
for _ in $(seq 1 40); do
  soa_v2="$(bind_dig @"$BIND_IP" -p 5353 +short +time=2 +tries=1 xfr-interop.test. SOA 2>/dev/null || true)"
  if echo "$soa_v2" | grep -q "2026121702"; then
    bind_synced_v2=1
    break
  fi
  sleep 0.25
done
if (( bind_synced_v2 == 0 )); then
  echo "BIND 9 secondary did not sync serial 2026121702 after outbound NOTIFY" >&2
  exit 1
fi

v2_ans="$(bind_dig @"$BIND_IP" -p 5353 +short +time=2 +tries=1 v2.xfr-interop.test. A)"
[[ "$v2_ans" == "192.0.2.202" ]] || { echo "BIND 9 secondary missing v2 A record: $v2_ans" >&2; exit 1; }

rem_ans="$(bind_dig @"$BIND_IP" -p 5353 +time=2 +tries=1 removed.xfr-interop.test. A)"
echo "$rem_ans" | grep -q "status: NXDOMAIN" || { echo "BIND 9 secondary still serves deleted record: $rem_ans" >&2; exit 1; }

# Confirm in BIND 9 logs that it actually received the TSIG NOTIFY and transferred serial 2026121702!
bind_logs="$(docker logs "$BIND_CONTAINER" 2>&1)"
grep -qi "received notify for zone 'xfr-interop.test': TSIG 'xfr-sha256.test'" <<< "$bind_logs" || { echo "BIND 9 logs show no received TSIG NOTIFY: $bind_logs" >&2; exit 1; }
grep -qi "transferred serial 2026121702: TSIG 'xfr-sha256.test'" <<< "$bind_logs" || { echo "BIND 9 logs show no TSIG transfer of serial 2026121702: $bind_logs" >&2; exit 1; }
echo "PASS bind9_secondary_notify_triggered_ixfr"

# 5. Explicit dig IXFR=2026121701 check: must return compact delta (not full 220-record AXFR).
ixfr_out="$(bind_dig @"$RDNS_IP" -p 1053 -y "hmac-sha256:xfr-sha256.test.:${TSIG_SECRET_256}" +time=5 +tries=1 xfr-interop.test. IXFR=2026121701 2>&1)"
echo "$ixfr_out" | grep -q "Transfer failed" && { echo "dig IXFR failed: $ixfr_out" >&2; exit 1; }
echo "$ixfr_out" | grep -q "removed.xfr-interop.test." || { echo "IXFR delta missing deleted record: $ixfr_out" >&2; exit 1; }
echo "$ixfr_out" | grep -q "v2.xfr-interop.test." || { echo "IXFR delta missing added record: $ixfr_out" >&2; exit 1; }
if echo "$ixfr_out" | grep -q "bulk-000.xfr-interop.test."; then
  echo "IXFR returned full zone instead of incremental delta" >&2
  exit 1
fi
echo "PASS dig_ixfr_delta_verified"

# 6. Inbound RFC 1996 NOTIFY (authenticated vs unauthenticated).
notify_ok="$(bind_dig @"$RDNS_IP" -p 1053 +opcode=NOTIFY -y "hmac-sha256:xfr-sha256.test.:${TSIG_SECRET_256}" +time=3 +tries=1 xfr-interop.test. SOA 2>&1)"
echo "$notify_ok" | grep -q "status: NOERROR" || { echo "Authenticated inbound NOTIFY failed: $notify_ok" >&2; exit 1; }
echo "$notify_ok" | grep -qE "flags:.* aa[; ]" || { echo "Authenticated inbound NOTIFY missing AA=1: $notify_ok" >&2; exit 1; }
echo "PASS inbound_notify_tsig_accepted"

notify_noauth="$(bind_dig @"$RDNS_IP" -p 1053 +opcode=NOTIFY +time=3 +tries=1 xfr-interop.test. SOA 2>&1)"
echo "$notify_noauth" | grep -qE "status: (REFUSED|NOTAUTH)" || { echo "Unauthenticated inbound NOTIFY was not rejected: $notify_noauth" >&2; exit 1; }
echo "PASS inbound_notify_unauthenticated_rejected"

echo "PASS zone-transfer-tsig-bind-interop (AXFR, IXFR, NOTIFY, TSIG HMAC-SHA1/256/384/512 verified with BIND 9.20.30)"
