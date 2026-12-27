#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 5011: the trust anchor of a zone below the root follows the zone. BIND
# serves a signed private root and corp., a signed zone that the root delegates
# without a DS record. rDNS, Unbound and BIND start with the root key and the
# first key of corp., and get everything through the same server: rDNS cannot
# reach a root server. The zone then adds a key, uses it alone, too early and
# after the hold-down, revokes the first key, and at the end the second one.
# After each step all three must give the same status and AD bit. The last step
# is for rDNS and Unbound: without a trust anchor corp. is insecure (section 5),
# and BIND fails it instead, by choice (dns_view_untrust in lib/dns/view.c).
# Unbound and BIND run with short timers. For rDNS the 30 days pass by setting
# back the times in its state file while it is stopped.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-zone5011-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-zone5011.XXXXXX")"
HOLD_DOWN=10
mkdir "$WORK_DIR/zones" "$WORK_DIR/state"
chmod 755 "$WORK_DIR"
chmod 777 "$WORK_DIR/zones" "$WORK_DIR/state"

in_work() { docker run --rm --platform linux/amd64 -v "$WORK_DIR:/work" -w /work/zones --user "$1" --entrypoint sh "$BIND_IMAGE" -ec "$2"; }
cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in auth rdns bind unbound; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -30 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  in_work root 'rm -rf /work/zones/* /work/state/*' >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "$1" >&2; exit 1; }

cat > "$WORK_DIR/zones/root.zone" <<'ZONE'
$TTL 300
. SOA ns.test. hostmaster.test. 1 3600 900 604800 60
. NS ns.test.
corp. NS ns.test.
ns.test. A 192.0.2.1
ZONE
cat > "$WORK_DIR/zones/corp.zone" <<'ZONE'
$TTL 1
corp. SOA ns.test. hostmaster.test. 1 3600 900 604800 1
corp. NS ns.test.
www.corp. A 192.0.2.4
ZONE
chmod 644 "$WORK_DIR"/zones/*
# Each step has its own signed copy of corp.: `step NAME "PUBLISHED" "SIGNING"`.
in_work root '
  dnssec-keygen -q -a ECDSAP256SHA256 -f KSK . >/dev/null
  dnssec-keygen -q -a ECDSAP256SHA256 . >/dev/null
  dnssec-signzone -q -S -o . root.zone >/dev/null
  grep -hv "^;" K.+*.key | grep "DNSKEY 257" > root.anchor
  first=$(dnssec-keygen -q -L 1 -a ECDSAP256SHA256 -f KSK corp)
  second=$(dnssec-keygen -q -L 1 -a ECDSAP256SHA256 -f KSK corp)
  zone_key=$(dnssec-keygen -q -L 1 -a ECDSAP256SHA256 corp)
  grep -hv "^;" "$first.key" > corp.anchor
  mkdir revoked
  first_revoked=$(basename "$(dnssec-revoke -K . "$first" | head -1)")
  second_revoked=$(basename "$(dnssec-revoke -K . "$second" | head -1)")
  first_revoked=${first_revoked%.key}; second_revoked=${second_revoked%.key}
  serial=1
  step() {
    serial=$((serial + 1))
    sed "s/hostmaster.test. 1 /hostmaster.test. $serial /" corp.zone > "corp.$1"
    echo "$serial" > "$1.serial"
    for key in $2 $zone_key; do cat "$key.key" >> "corp.$1"; done
    signing=""; for key in $3; do signing="$signing -k $key"; done
    dnssec-signzone -q -P -o corp $signing -f "$1.signed" "corp.$1" "$zone_key" >/dev/null
  }
  step start "$first" "$first"
  step add "$first $second" "$first"
  step second "$second" "$second"
  step revoke "$first_revoked $second" "$first_revoked $second"
  step replay "$first" "$first"
  step delete "$first_revoked $second_revoked" "$first_revoked $second_revoked"
  cp start.signed live.signed
  chmod 644 ./*.signed ./*.anchor ./*.serial
  tsig-keygen -a hmac-sha256 control > control.key
  chmod 644 control.key
  mkdir /work/state/rdns /work/state/unbound /work/state/bind
  cp corp.anchor /work/state/unbound/corp.key
  chown 65534:65534 /work/state/rdns
  chmod 700 /work/state/rdns
  chmod -R 777 /work/state/unbound /work/state/bind'
anchor() { tr -s ' \t' ' ' < "$WORK_DIR/zones/$1.anchor"; }

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
cat > "$WORK_DIR/auth.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; minimal-responses yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "." { type primary; file "/work/zones/root.zone.signed"; };
zone "corp" { type primary; file "/work/zones/live.signed"; };
CONF
chmod 644 "$WORK_DIR/auth.conf"
docker run --platform linux/amd64 -d --name "$RUN_ID-auth" --network "$RUN_ID" --user root -v "$WORK_DIR:/work" --entrypoint named "$BIND_IMAGE" -g -c /work/auth.conf >/dev/null
server="$(address auth)"
cat > "$WORK_DIR/rdns.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$server:53"]
dnssec_trust_anchors = ["$(anchor root)", "$(anchor corp)"]
dnssec_trust_anchor_state_file = "/work/state/rdns/anchors.json"
# Without this a new answer that fails validation gives the expired one.
[cache]
stale_max_ttl = 0
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONF
bind_key() { anchor "$1" | sed -E 's/.*DNSKEY ([0-9]+ [0-9]+ [0-9]+) (.*)$/\1 "\2"/'; }
cat > "$WORK_DIR/bind.conf" <<CONF
options { directory "/work/state/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion yes; allow-query { any; }; allow-recursion { any; }; dnssec-validation auto; bindkeys-file "/work/bind.keys"; empty-zones-enable no; servfail-ttl 0; forward only; forwarders { $server; }; pid-file "/tmp/named.pid"; };
trust-anchors { corp. initial-key $(bind_key corp); };
include "/work/zones/control.key";
controls { inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { control; }; };
CONF
# BIND maintains keys only with "auto", which takes the root key from this file.
echo "trust-anchors { . initial-key $(bind_key root); };" > "$WORK_DIR/bind.keys"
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
  val-bogus-ttl: 1
  trust-anchor: "$(anchor root)"
  auto-trust-anchor-file: "/work/state/unbound/corp.key"
  add-holddown: $HOLD_DOWN
  permit-small-holddown: yes
forward-zone:
  name: "."
  forward-addr: $server
CONF
chmod 644 "$WORK_DIR"/*.toml "$WORK_DIR"/*.conf "$WORK_DIR"/bind.keys
docker run -d --name "$RUN_ID-rdns" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work" -e RDNS_LOCK_PATH=/tmp/rdns.lock \
  --entrypoint rdns "$RDNS_IMAGE" -c /work/rdns.toml >/dev/null
# mkeytimers: the length of an hour, a day and a month.
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" --user root -v "$WORK_DIR:/work" --entrypoint named "$BIND_IMAGE" \
  -g -c /work/bind.conf -T "mkeytimers=1/2/$HOLD_DOWN" >/dev/null
docker run -d --name "$RUN_ID-unbound" --network "$RUN_ID" --user root -v "$WORK_DIR:/work" --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null

query() { local name="$1"; shift; docker exec "$RUN_ID-auth" dig "@$(address "$name")" +tries=1 +time=5 "$@" 2>&1 || true; }
outcome() {
  query "$1" +dnssec www.corp A | awk '
    /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); status = $0 }
    /^;; flags:/ { ad = ($0 ~ / ad[ ;]/) ? "ad" : "no-ad" }
    END { print status, ad }'
}
expect() {
  local step="$1" expected="$2" servers="${3:-rdns unbound bind}" name result
  for name in $servers; do
    for _ in $(seq 1 60); do
      result="$(outcome "$name")"
      [[ "$result" != "$expected" ]] || break
      sleep 0.5
    done
    [[ "$result" == "$expected" ]] || fail "$step: $name gives $result, not $expected"
  done
  echo "PASS $step: $expected from $servers"
}
publish() {
  docker exec "$RUN_ID-auth" sh -ec "cp /work/zones/$1.signed /work/zones/live.signed; kill -HUP 1"
  for _ in $(seq 1 40); do
    if [[ "$(query auth +short corp SOA | cut -d' ' -f3)" == "$(cat "$WORK_DIR/zones/$1.serial")" ]]; then return; fi
    sleep 0.25
  done
  fail "BIND does not serve step $1"
}
# At its start rDNS asks for the keys of every trust point. BIND does it on
# command: after a set that it cannot verify it would wait for a long time.
refresh() {
  docker restart -t 5 "$RUN_ID-rdns" >/dev/null
  refresh_bind
}
refresh_bind() { docker exec --user root "$RUN_ID-bind" rndc -s 127.0.0.1 -k /work/zones/control.key managed-keys refresh >/dev/null; }
# The status of the keys of corp. in the state file of rDNS.
states() { in_work 65534 'cat /work/state/rdns/anchors.json.zone-corp.json 2>/dev/null || true' | grep -o '"status":"[a-z_]*"' | cut -d'"' -f4 | LC_ALL=C sort | xargs; }
expect_states() {
  local result
  for _ in $(seq 1 20); do
    result="$(states)"
    [[ "$result" != "$1" ]] || return 0
    sleep 0.5
  done
  fail "the state file of rDNS has \"$result\", not \"$1\""
}

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"
echo "unbound_version=$(docker exec "$RUN_ID-unbound" unbound -V 2>&1 | head -1)"
expect "configured key" "NOERROR ad"

publish add
refresh
expect_states "add_pending valid"
sleep 3
publish second
expect "new key alone, before the hold-down" "SERVFAIL no-ad"

publish add
expect "both keys again" "NOERROR ad"
docker stop -t 5 "$RUN_ID-rdns" >/dev/null
in_work 65534 'sed -E "s/\"first_seen\":[0-9]+/\"first_seen\":1/g" /work/state/rdns/anchors.json.zone-corp.json > /tmp/aged; cat /tmp/aged > /work/state/rdns/anchors.json.zone-corp.json'
docker start "$RUN_ID-rdns" >/dev/null
refresh_bind
expect_states "valid valid"
sleep $((HOLD_DOWN + 2))
refresh_bind
sleep 4
publish second
expect "new key alone, after the hold-down" "NOERROR ad"

publish revoke
refresh
expect_states "revoked valid"
sleep 4
expect "first key revoked" "NOERROR ad"
publish replay
expect "first key again, without REVOKE" "SERVFAIL no-ad"

publish delete
refresh
expect_states "revoked revoked"
expect "every key revoked" "NOERROR no-ad" "rdns unbound"
echo "PASS the trust anchor of a zone follows its key changes"
