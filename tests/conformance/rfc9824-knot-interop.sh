#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 9824, compact denial of existence. Knot DNS signs answers when they are
# asked for, with an NSEC that starts at the queried name. Its configuration
# adds the NXNAME type to the bitmaps of one zone. rDNS, BIND and Unbound
# validate its answers from a private signed root: with DO they must agree,
# and without DO rDNS restores NXDOMAIN.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
KNOT_IMAGE="cznic/knot@sha256:6cba878086fbf555ab19cfd3eed4991caf2521373c23fee495e33550e7ffb775"
RUN_ID="rdns-compact-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-compact.XXXXXX")"
chmod 755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in knot rdns bind unbound; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -40 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

cat > "$WORK_DIR/knot.conf" <<'CONF'
server:
  listen: 0.0.0.0@53
  rundir: /tmp
database:
  storage: /tmp/knot-db
log:
  - target: stderr
    any: info
mod-onlinesign:
  - id: plain
  - id: nxname
    nsec-bitmap: [NXNAME]
zone:
  - domain: .
    file: /work/root.zone
    module: mod-onlinesign/plain
  - domain: test
    file: /work/test.zone
    module: mod-onlinesign/nxname
  - domain: existing
    file: /work/existing.zone
    module: mod-onlinesign/plain
CONF
write_zone() {
  printf '$TTL 300\n%s. SOA ns.test. hostmaster.test. 1 3600 900 604800 60\n%s. NS ns.test.\n' "${1#.}" "${1#.}" > "$WORK_DIR/$2.zone"
  cat >> "$WORK_DIR/$2.zone"
}
write_zone . root <<'ZONE'
test. NS ns.test.
existing. NS ns.test.
ns.test. A 192.0.2.1
ZONE
write_zone test test <<'ZONE'
ns.test. A 192.0.2.1
www.test. A 192.0.2.2
alias.test. CNAME gone.test.
ZONE
write_zone existing existing <<'ZONE'
www.existing. A 192.0.2.3
below.empty.existing. A 192.0.2.4
ZONE
chmod 644 "$WORK_DIR"/*

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
docker run -d --name "$RUN_ID-knot" --network "$RUN_ID" --user root -v "$WORK_DIR:/work" --entrypoint sh "$KNOT_IMAGE" \
  -c 'mkdir -p /tmp/knot-db && exec knotd -c /work/knot.conf' >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
fail() { echo "$1" >&2; exit 1; }
knot() { docker exec "$RUN_ID-knot" kdig @127.0.0.1 +time=2 +retry=0 "$@" 2>/dev/null || true; }
ready=0
for _ in $(seq 1 40); do
  if [[ -n "$(knot existing DNSKEY +short)" ]]; then ready=1; break; fi
  sleep 0.25
done
(( ready == 1 )) || fail "Knot did not become ready"

# The DS records of both zones go into the root zone; the key of the root is
# the trust anchor of all three resolvers.
knot test DNSKEY +short > "$WORK_DIR/test.key"
knot existing DNSKEY +short > "$WORK_DIR/existing.key"
knot . DNSKEY +short > "$WORK_DIR/root.key"
python3 -I - "$WORK_DIR" <<'PY'
import base64, hashlib, json, struct, sys, time
from pathlib import Path
work = Path(sys.argv[1])
def rdata(zone):
    flags, protocol, algorithm, *key = (work / f"{zone}.key").read_text().splitlines()[0].split()
    return struct.pack("!HBB", int(flags), int(protocol), int(algorithm)) + base64.b64decode("".join(key))
with (work / "root.zone").open("a") as root:
    for zone in ("test", "existing"):
        data = rdata(zone)
        total = sum(byte << 8 if index % 2 == 0 else byte for index, byte in enumerate(data))
        tag = (total + (total >> 16)) & 0xFFFF
        digest = hashlib.sha256(bytes([len(zone)]) + zone.encode() + b"\0" + data).hexdigest()
        root.write(f"{zone}. DS {tag} {data[3]} 2 {digest}\n")
anchor = rdata("root")
key = base64.b64encode(anchor[4:]).decode()
(work / "bind-anchor.conf").write_text(f'trust-anchors {{ . static-key {anchor[0] << 8 | anchor[1]} 3 {anchor[3]} "{key}"; }};\n')
now = int(time.time())
(work / "anchors.json").write_text(json.dumps({"version": 1, "keys": {anchor.hex(): {
    "identity_rdata": list(anchor), "status": "valid", "first_seen": now, "last_seen": now, "observations": 1,
    "add_hold_down_secs": 0, "authorizers": [], "revoked_missing_since": None}}}))
(work / "unbound-anchor").write_text(f'  trust-anchor: ". DNSKEY {anchor[0] << 8 | anchor[1]} 3 {anchor[3]} {key}"\n')
PY
docker exec "$RUN_ID-knot" knotc -c /work/knot.conf -s /tmp/knot.sock zone-reload . >/dev/null 2>&1 || docker kill --signal HUP "$RUN_ID-knot" >/dev/null
ready=0
for _ in $(seq 1 40); do
  if [[ -n "$(knot test DS +short)" ]]; then ready=1; break; fi
  sleep 0.25
done
(( ready == 1 )) || fail "Knot did not load the DS records"
[[ "$(knot gone.test A +dnssec | grep -c 'NSEC.*RRSIG NSEC NXNAME')" == 1 ]] || fail "Knot gave no NXNAME"

server="$(address knot)"
cat > "$WORK_DIR/rdns.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$server:53"]
dnssec = true
dnssec_trust_anchor_state_file = "/tmp/state/anchors.json"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONF
cat > "$WORK_DIR/bind.conf" <<CONF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion yes; allow-query { any; }; allow-recursion { any; }; dnssec-validation yes; empty-zones-enable no; forward only; forwarders { $server; }; pid-file "/tmp/named.pid"; };
CONF
cat "$WORK_DIR/bind-anchor.conf" >> "$WORK_DIR/bind.conf"
{
  printf 'server:\n  username: ""\n  chroot: ""\n  directory: "/"\n  pidfile: ""\n  interface: 0.0.0.0@53\n  do-ip6: no\n  do-daemonize: no\n  use-syslog: no\n  access-control: 0.0.0.0/0 allow\n  module-config: "validator iterator"\n  local-zone: "test." nodefault\n'
  cat "$WORK_DIR/unbound-anchor"
  printf 'forward-zone:\n  name: "."\n  forward-addr: %s\n' "$server"
} > "$WORK_DIR/unbound.conf"
chmod 644 "$WORK_DIR"/*
# rDNS writes its trust anchor state, in a directory of its own user.
docker run -d --name "$RUN_ID-rdns" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock --entrypoint sh "$RDNS_IMAGE" \
  -c 'mkdir -m 700 /tmp/state && cp /work/anchors.json /tmp/state/ && exec rdns -c /work/rdns.toml' >/dev/null
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/bind.conf >/dev/null
docker run -d --name "$RUN_ID-unbound" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" --user root --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null

query() { local name="$1"; shift; docker exec "$RUN_ID-bind" dig "@$(address "$name")" +tries=1 +time=8 "$@" 2>&1 || true; }
for name in rdns bind unbound; do
  ready=0
  for _ in $(seq 1 40); do
    if query "$name" +time=1 www.test A | grep -q '192\.0\.2\.2'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || fail "$name did not become ready"
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"
echo "unbound_version=$(docker exec "$RUN_ID-unbound" unbound -V 2>&1 | head -1)"
echo "knot_version=$(docker exec "$RUN_ID-knot" knotd --version)"

# Status, AD, and the records without TTL and signatures.
outline() {
  query "$@" +noall +comments +answer +authority | awk '
    /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); print; next }
    /^;; flags:/ { print ($0 ~ / ad[ ;]/) ? "ad" : "no ad"; next }
    !/^;/ && NF && $4 != "RRSIG" { $2 = "TTL"; $1 = $1; print }' | LC_ALL=C sort
}
count=0
for question in "gone.test A" "gone.test MX" "a.b.gone.test TXT" "alias.test A" "www.test A" \
  "www.existing AAAA" "empty.existing A" "below.empty.existing A" "gone.existing A"; do
  for name in rdns bind unbound; do
    # shellcheck disable=SC2086
    outline "$name" $question +dnssec > "$WORK_DIR/$name.out"
  done
  head -20 "$WORK_DIR/bind.out" | grep -qx ad || fail "BIND did not validate $question: $(cat "$WORK_DIR/bind.out")"
  for name in rdns unbound; do
    diff -u "$WORK_DIR/bind.out" "$WORK_DIR/$name.out" >&2 || fail "$name, $question: differs from BIND"
  done
  count=$((count + 1))
done
echo "PASS $count signed answers equal to BIND and Unbound"

status() { query rdns "$@" | sed -nE 's/.*status: ([A-Z]+),.*/\1/p'; }
expect() {
  local expected="$1"; shift
  local got; got="$(status "$@")"
  [[ "$got" == "$expected" ]] || fail "$*: ${got:-no answer}, expected $expected"
}
for name in gone.test a.b.gone.test alias.test; do
  expect NXDOMAIN "$name" A
  expect NOERROR "$name" A +dnssec
  expect NXDOMAIN "$name" A +dnssec +coflag
done
query rdns gone.test A +dnssec +coflag | grep -Eq 'flags: do co' || fail "the CO flag is not in the reply"
expect NOERROR www.existing AAAA
expect NOERROR empty.existing A +dnssec +coflag
echo "PASS NXDOMAIN is restored without DO, and with DO and CO"

for transport in +notcp +tcp; do
  reply="$(query rdns gone.test TYPE128 +dnssec "$transport")"
  grep -q 'status: FORMERR' <<< "$reply" || fail "NXNAME question $transport: $reply"
  grep -q 'EDE: 30' <<< "$reply" || fail "NXNAME question $transport: no EDE 30"
done
echo "PASS a question for NXNAME gets FORMERR with EDE 30"
