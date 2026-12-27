#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 2136 §6: an rDNS secondary passes the updates of BIND 9.20.30 `nsupdate`
# on to a BIND primary and gives its answer back. TSIG as RFC 8945 §5.5 says:
# a key that rDNS shares with the client is replaced by the one it shares with
# the primary; any other TSIG, and SIG(0), reaches the primary unchanged. A BIND
# secondary of rDNS, which forwards to rDNS, makes a chain of two forwarders
# (§6.3).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"

IMAGE="rdns-update-forwarding:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

ZONE="fwd-interop.test."
NETWORK="rdns-update-forwarding-$$"
PRIMARY="rdns-fwd-primary-$$"
SECOND="rdns-fwd-second-$$"
RDNS="rdns-fwd-rdns-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-update-forwarding.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$? name
  trap - EXIT
  for name in "$PRIMARY" "$RDNS" "$SECOND"; do
    if (( exit_code != 0 )); then
      echo "=== logs: $name ===" >&2
      docker logs "$name" 2>&1 | tail -40 >&2 || true
    fi
    docker rm -f -v "$name" >/dev/null 2>&1 || true
  done
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if (( OWN_IMAGE == 1 )); then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

fail() {
  echo "FAIL $*" >&2
  exit 1
}

if (( OWN_IMAGE == 1 )); then
  docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null
fi

SUBNET=""
for attempt in $(seq 1 20); do
  octet=$(( ( ($$ + attempt * 19) % 200 ) + 20 ))
  if docker network create --internal --subnet "10.216.${octet}.0/24" "$NETWORK" >/dev/null 2>&1; then
    SUBNET="10.216.${octet}"
    break
  fi
done
[[ -n "$SUBNET" ]] || fail "no free Docker subnet"
PRIMARY_IP="${SUBNET}.10"
RDNS_IP="${SUBNET}.20"
SECOND_IP="${SUBNET}.30"
NOBODY_IP="${SUBNET}.99"

# Test keys, made for this run. `shared` is the one of clients of rDNS, `own`
# the one between rDNS and the primary, `direct` is known to the primary only.
SHARED="$(openssl rand -base64 32)"
OWN="$(openssl rand -base64 32)"
DIRECT="$(openssl rand -base64 32)"
export RDNS_SHARED="$SHARED" RDNS_OWN="$OWN"

# A SIG(0) key whose public part is in the zone.
mkdir "$WORK_DIR/sig0"
chmod 0777 "$WORK_DIR/sig0"
SIG0_KEY="$(docker run --rm -v "$WORK_DIR/sig0:/keys" --entrypoint sh "$BIND_IMAGE" -c \
  "cd /keys && dnssec-keygen -q -T KEY -n HOST -a ED25519 host.${ZONE} && chmod 0644 K*")"
cat > "$WORK_DIR/primary.db" <<EOF_ZONE
\$ORIGIN ${ZONE}
\$TTL 60
@    IN SOA ns1 hostmaster 1 3600 600 86400 60
@    IN NS  ns1
ns1  IN A   ${PRIMARY_IP}
$(cat "$WORK_DIR/sig0/${SIG0_KEY}.key")
EOF_ZONE

cat > "$WORK_DIR/primary.conf" <<EOF_CONF
options {
  directory "/tmp"; listen-on port 5353 { any; }; listen-on-v6 { none; };
  recursion no; dnssec-validation no; notify explicit;
};
key "own.key." { algorithm hmac-sha256; secret "${OWN}"; };
key "direct.key." { algorithm hmac-sha256; secret "${DIRECT}"; };
zone "${ZONE}" {
  type primary; file "/tmp/zone.db";
  allow-transfer { key "own.key."; };
  allow-update { key "own.key."; key "direct.key."; key "host.${ZONE}"; };
  also-notify { ${RDNS_IP} port 1053 key "own.key."; };
  notify-delay 0;
};
EOF_CONF

cat > "$WORK_DIR/second.conf" <<EOF_CONF
options {
  directory "/tmp"; listen-on port 5353 { any; }; listen-on-v6 { none; };
  recursion no; dnssec-validation no;
};
zone "${ZONE}" {
  type secondary; file "/tmp/zone.db"; primaries port 1053 { ${RDNS_IP}; };
  allow-update-forwarding { any; };
};
EOF_CONF

cat > "$WORK_DIR/rdns.toml" <<EOF_CONF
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
allow_transfer = ["${SUBNET}.0/24"]
allow_notify = ["${PRIMARY_IP}/32"]

[[authoritative.transfer.tsig_keys]]
name = "shared.key."
algorithm = "hmac-sha256"
secret = "env:RDNS_SHARED"

[[authoritative.transfer.tsig_keys]]
name = "own.key."
algorithm = "hmac-sha256"
secret = "env:RDNS_OWN"

[[authoritative.secondary_zones]]
zone = "${ZONE}"
primaries = ["${NOBODY_IP}:5353", "${PRIMARY_IP}:5353"]
tsig_key = "own.key."
allow_update_forwarding = ["${SUBNET}.0/24"]

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0

[logging]
level = "info"
format = "json"
EOF_CONF

start_bind() {
  docker run -d --name "$1" --network "$NETWORK" --ip "$2" \
    -v "$WORK_DIR/$3.conf:/etc/bind/named.conf:ro" -v "$WORK_DIR/primary.db:/etc/bind/primary.db:ro" \
    --entrypoint sh "$BIND_IMAGE" -c "$4 exec named -g -c /etc/bind/named.conf" >/dev/null
}
start_bind "$PRIMARY" "$PRIMARY_IP" primary "cp /etc/bind/primary.db /tmp/zone.db;"
docker run -d --name "$RDNS" --network "$NETWORK" --ip "$RDNS_IP" \
  -e RDNS_SHARED -e RDNS_OWN -v "$WORK_DIR/rdns.toml:/etc/rdns/rdns.toml:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

# Wait until the server $1, port $2, answers the TXT question $3 with $4.
wait_for() {
  local out=""
  for _ in $(seq 1 80); do
    out="$(docker exec "$PRIMARY" dig @"$1" -p "$2" +short +time=2 +tries=1 "$3.${ZONE}" "${5:-TXT}" 2>/dev/null || true)"
    if grep -qF -- "$4" <<< "$out"; then
      return 0
    fi
    sleep 0.25
  done
  fail "$1 does not have $3 $4, but: $out"
}
wait_for "$RDNS_IP" 1053 ns1 "$PRIMARY_IP" A
start_bind "$SECOND" "$SECOND_IP" second ""
wait_for "$SECOND_IP" 5353 ns1 "$PRIMARY_IP" A

# nsupdate from its own container: send the commands of stdin to server $1.
nsupdate_to() {
  local server="$1"
  shift
  { echo "server $server"; echo "zone ${ZONE}"; cat; echo send; } |
    docker run --rm -i --network "$NETWORK" -v "$WORK_DIR/sig0:/keys:ro" --entrypoint nsupdate "$BIND_IMAGE" "$@" 2>&1
}
expect_error() {
  local want="$1" out
  shift
  if out="$(nsupdate_to "$@")"; then
    fail "nsupdate did not fail with $want"
  fi
  grep -q "$want" <<< "$out" || fail "expected $want, got: $out"
}

nsupdate_to "$RDNS_IP 1053" -y "hmac-sha256:shared.key.:${SHARED}" <<< 'update add shared.fwd-interop.test. 60 TXT "one"'
wait_for "$PRIMARY_IP" 5353 shared one
docker logs "$PRIMARY" 2>&1 | grep "updating zone" | grep -q "/key own.key" || fail "the primary did not see the key of rDNS"
echo "PASS an update signed with a shared key reaches the primary with the key of rDNS (UDP)"
wait_for "$RDNS_IP" 1053 shared one
echo "PASS rDNS serves the change after the NOTIFY of the primary"

nsupdate_to "$RDNS_IP 1053" -v -y "hmac-sha256:direct.key.:${DIRECT}" <<< 'update add direct.fwd-interop.test. 60 TXT "two"'
wait_for "$PRIMARY_IP" 5353 direct two
docker logs "$PRIMARY" 2>&1 | grep "updating zone" | grep -q "/key direct.key" || fail "the primary did not see the key of the client"
echo "PASS a TSIG that rDNS does not know reaches the primary unchanged (TCP)"

nsupdate_to "$RDNS_IP 1053" -k "/keys/${SIG0_KEY}.private" <<< 'update add sig0.fwd-interop.test. 60 TXT "three"'
wait_for "$PRIMARY_IP" 5353 sig0 three
echo "PASS an update signed with SIG(0) reaches the primary unchanged"

expect_error YXDOMAIN "$RDNS_IP 1053" -v -y "hmac-sha256:shared.key.:${SHARED}" <<< 'prereq nxdomain shared.fwd-interop.test.'
expect_error REFUSED "$RDNS_IP 1053" <<< 'update add unsigned.fwd-interop.test. 60 TXT "no"'
docker logs "$PRIMARY" 2>&1 | grep "$RDNS_IP" | grep -q "update .*denied" || fail "the primary did not refuse the unsigned update itself"
expect_error "BADSIG\|NOTAUTH" "$RDNS_IP 1053" -y "hmac-sha256:shared.key.:${DIRECT}" <<< 'update add forged.fwd-interop.test. 60 TXT "no"'
echo "PASS the client gets the decision of the primary; a false signature stays at rDNS"

nsupdate_to "$SECOND_IP 5353" -v -y "hmac-sha256:direct.key.:${DIRECT}" <<< 'update add chain.fwd-interop.test. 60 TXT "four"'
wait_for "$PRIMARY_IP" 5353 chain four
echo "PASS an update passes a BIND forwarder and rDNS to the primary"

docker stop -t 1 "$PRIMARY" >/dev/null
expect_error SERVFAIL "$RDNS_IP 1053" -v -y "hmac-sha256:shared.key.:${SHARED}" <<< 'update add down.fwd-interop.test. 60 TXT "no"'
echo "PASS SERVFAIL when no primary answers"

echo "PASS rfc2136-update-forwarding-interop (BIND 9.20.30 as client, primary and forwarder)"
