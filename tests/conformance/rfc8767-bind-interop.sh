#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 8767: expired data when it cannot be refreshed. An rDNS and a BIND
# resolver use one BIND server for a zone with a TTL of 2 seconds. The server
# changes the zone, stops answering, answers REFUSED and comes back. Except where
# noted, both resolvers must give the same status and records after each step.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-stale-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-stale.XXXXXX")"
chmod 755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  docker unpause "$RUN_ID-origin" >/dev/null 2>&1 || true
  for name in origin bind rdns; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" >&2 2>&1 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

options='directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; pid-file "/tmp/named.pid"; dnssec-validation no; minimal-responses yes;'
write_zone() {
  cat > "$WORK_DIR/stale.test.zone" <<ZONE
\$TTL 2
@       IN SOA ns1 hostmaster $1 3600 900 604800 2
        IN NS  ns1
ns1     IN A   192.0.2.1
silent  IN A   192.0.2.2
        IN AAAA 2001:db8::2
refused IN A   192.0.2.3
alias   IN CNAME silent
$2
ZONE
}
write_origin() {
  echo "options { $options recursion no; allow-query { $1; }; }; zone \"stale.test\" { type primary; file \"/work/stale.test.zone\"; };" > "$WORK_DIR/origin.conf"
}
write_zone 1 'gone IN A 192.0.2.4
empty IN A 192.0.2.5
changed IN A 192.0.2.6
moved IN A 192.0.2.7'
write_origin any

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
start_bind() {
  docker run --platform linux/amd64 -d --name "$RUN_ID-$1" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/$1.conf" >/dev/null
}
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
start_bind origin
cat > "$WORK_DIR/bind.conf" <<CONF
options {
  $options
  recursion yes; allow-query { any; }; allow-recursion { any; };
  stale-answer-enable yes; stale-cache-enable yes; max-stale-ttl 86400;
  stale-answer-ttl 30; stale-refresh-time 10; resolver-query-timeout 1800;
};
zone "stale.test" { type forward; forward only; forwarders { $(address origin); }; };
CONF
start_bind bind
cat > "$WORK_DIR/rdns.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$(address origin):53"]
dnssec = false
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONF
docker run -d --name "$RUN_ID-rdns" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c /work/rdns.toml >/dev/null

query() { docker exec "$RUN_ID-bind" dig +tries=1 +time=15 "$@" 2>&1 || true; }
fail() { echo "$1" >&2; exit 1; }
for name in origin bind rdns; do
  ready=0
  for _ in $(seq 1 40); do
    if query +time=1 "@$(address "$name")" ns1.stale.test A | grep -q 'status: NOERROR'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || fail "$name did not become ready"
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

# Status and records. A TTL is "fresh" up to the zone's 2 seconds.
outline() {
  local server="$1"; shift
  query "@$(address "$server")" +noall +comments +answer "$@" | awk '
    /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); print; next }
    !/^;/ && NF { $2 = $2 <= 2 ? "fresh" : $2; $1 = $1; print }' | LC_ALL=C sort
}
# expect STEP "NAME TYPE" EXPECTED: both resolvers, asked at the same time.
expect() {
  local step="$1" question="$2" expected="$3" name
  for name in bind rdns; do
    # shellcheck disable=SC2086
    outline "$name" $question > "$WORK_DIR/$name.out" &
  done
  wait
  for name in bind rdns; do
    [[ "$(cat "$WORK_DIR/$name.out")" == "$expected" ]] || fail "$step, $name, $question: $(cat "$WORK_DIR/$name.out")"
  done
}
reload_origin() {
  docker kill --signal HUP "$RUN_ID-origin" >/dev/null
  for _ in $(seq 1 40); do
    if query +time=1 "@$(address origin)" "$1" "$2" | grep -q "$3"; then return; fi
    sleep 0.25
  done
  fail "the origin did not reload"
}
record() { printf '%s.stale.test. %s IN %s %s' "$@"; }

for owner in silent refused gone empty changed alias moved; do
  for name in bind rdns; do query "@$(address "$name")" "$owner.stale.test" A >/dev/null & done
done
for name in bind rdns; do query "@$(address "$name")" silent.stale.test AAAA >/dev/null & done
wait

# NOERROR and NXDOMAIN refresh the data (section 4), also when they remove it.
write_zone 2 'empty IN TXT "no address"
changed IN A 192.0.2.66
moved IN CNAME silent'
reload_origin changed.stale.test A 192.0.2.66
sleep 3
expect "zone changed" "gone.stale.test A" "NXDOMAIN"
expect "zone changed" "empty.stale.test A" "NOERROR"
expect "zone changed" "changed.stale.test A" "NOERROR
$(record changed fresh A 192.0.2.66)"
expect "zone changed" "moved.stale.test AAAA" "NOERROR
$(record moved fresh CNAME silent.stale.test.)
$(record silent fresh AAAA 2001:db8::2)"
echo "PASS new data, NODATA and NXDOMAIN replace expired data"

sleep 3
docker pause "$RUN_ID-origin" >/dev/null
silent_since=$SECONDS
stale="NOERROR
$(record silent 30 A 192.0.2.2)"
started="$(date +%s%N)"
expect "origin silent" "silent.stale.test A" "$stale"
(( ($(date +%s%N) - started) / 1000000 < 4000 )) || fail "the expired answer came too late"
started="$(date +%s%N)"
[[ "$(outline rdns silent.stale.test A)" == "$stale" ]] || fail "origin silent, second question"
(( ($(date +%s%N) - started) / 1000000 < 1000 )) || fail "rDNS asked again within the recheck interval"
expect "origin silent" "changed.stale.test A" "NOERROR
$(record changed 30 A 192.0.2.66)"
# Section 7: the address from before the alias must not come back. BIND still
# gives it.
if outline rdns moved.stale.test A | grep -q '192.0.2.7$'; then fail "origin silent, rdns: the older address of an alias"; fi
# BIND keeps no expired NXDOMAIN and answers SERVFAIL; rDNS does (EDE 19, RFC 8914).
[[ "$(outline rdns gone.stale.test A)" == NXDOMAIN ]] || fail "origin silent, rdns: no expired NXDOMAIN"
[[ "$(outline rdns empty.stale.test A)" == NOERROR ]] || fail "origin silent, rdns: no expired NODATA"
expect "origin silent" "alias.stale.test A" "NOERROR
$(record alias 30 CNAME silent.stale.test.)
$(record silent 30 A 192.0.2.2)"
[[ "$(outline rdns +norecurse silent.stale.test AAAA)" == REFUSED ]] || fail "rDNS gave expired data to a question without RD"
query "@$(address rdns)" silent.stale.test AAAA | grep -q 'EDE: 3 (Stale Answer)' || fail "rDNS did not mark the expired answer"
echo "PASS silent server: expired answers with TTL 30, equal to BIND"

write_origin none
docker unpause "$RUN_ID-origin" >/dev/null
reload_origin refused.stale.test A 'status: REFUSED'
expect "origin refuses" "refused.stale.test A" "NOERROR
$(record refused 30 A 192.0.2.3)"
echo "PASS server that refuses: expired answers, equal to BIND"

write_origin any
reload_origin silent.stale.test A 192.0.2.2
# 30 seconds count from the end of the failed attempt, which takes some seconds.
sleep "$(( silent_since + 42 > SECONDS ? silent_since + 42 - SECONDS : 0 ))"
expect "origin back" "silent.stale.test A" "NOERROR
$(record silent fresh A 192.0.2.2)"
echo "PASS server back: fresh data after the recheck interval"
