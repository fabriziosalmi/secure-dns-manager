#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 4035 section 5.4: a resolver that gets a response without the complete
# denial proof must ask again. BIND serves a signed root and zones with NSEC
# and NSEC3. Two proxies in front of it remove the denial records: one from UDP
# responses only, one from every response. rDNS must give the answers of BIND
# through the first proxy (it asks again over TCP), and through the second one
# when BIND itself is another forwarder, as a resolving BIND does. With the
# second proxy alone it must give SERVFAIL after two questions.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-resend-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-resend.XXXXXX")"
mkdir "$WORK_DIR/zones"
chmod 755 "$WORK_DIR"
chmod 777 "$WORK_DIR/zones"
PROXY_PID=""

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then cat "$WORK_DIR/proxy.log" >&2 || true; fi
  for name in auth direct udp second always bind; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -30 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  [[ -z "$PROXY_PID" ]] || kill "$PROXY_PID" 2>/dev/null || true
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "$1" >&2; exit 1; }

write_zone() {
  { printf '$TTL 300\n%s SOA ns.test. hostmaster.test. 1 3600 900 604800 60\n%s NS ns.test.\n' "$1" "$1"; cat; } > "$WORK_DIR/zones/$2.zone"
}
write_zone . root <<'ZONE'
test. NS ns.test.
three. NS ns.test.
unsigned. NS ns.test.
ns.test. A 192.0.2.1
ZONE
write_zone test. test <<'ZONE'
ns.test. A 192.0.2.1
www.test. A 192.0.2.2
alias.test. CNAME gone.test.
*.wild.test. A 192.0.2.3
ZONE
write_zone three. three <<'ZONE'
www.three. A 192.0.2.4
*.wild.three. A 192.0.2.5
ZONE
write_zone unsigned. unsigned <<'ZONE'
www.unsigned. A 192.0.2.6
ZONE
cat > "$WORK_DIR/auth.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; minimal-responses yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "." { type primary; file "/work/zones/root.zone.signed"; };
zone "test" { type primary; file "/work/zones/test.zone.signed"; };
zone "three" { type primary; file "/work/zones/three.zone.signed"; };
zone "unsigned" { type primary; file "/work/zones/unsigned.zone"; };
CONF
chmod 644 "$WORK_DIR"/*.conf "$WORK_DIR"/zones/*
docker run --rm --platform linux/amd64 -v "$WORK_DIR/zones:/zones" -w /zones --user root --entrypoint sh "$BIND_IMAGE" -ec '
  for zone in test three; do
    dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$zone" >/dev/null
    dnssec-keygen -q -a ECDSAP256SHA256 "$zone" >/dev/null
  done
  dnssec-signzone -q -S -o test test.zone >/dev/null
  dnssec-signzone -q -S -3 - -H 0 -o three three.zone >/dev/null
  cat dsset-test. dsset-three. >> root.zone
  dnssec-keygen -q -a ECDSAP256SHA256 -f KSK . >/dev/null
  dnssec-keygen -q -a ECDSAP256SHA256 . >/dev/null
  dnssec-signzone -q -S -o . root.zone >/dev/null
  grep -h "DNSKEY 257" K.+*.key > root.key
  chmod 644 ./*.signed root.key' 2>/dev/null

python3 -I - "$WORK_DIR" <<'PY'
import base64, json, struct, sys, time
from pathlib import Path
work = Path(sys.argv[1])
fields = (work / "zones/root.key").read_text().split()
flags, protocol, algorithm, *key = fields[fields.index("DNSKEY") + 1:]
key = "".join(key)
anchor = struct.pack("!HBB", int(flags), int(protocol), int(algorithm)) + base64.b64decode(key)
now = int(time.time())
(work / "anchors.json").write_text(json.dumps({"version": 1, "keys": {anchor.hex(): {
    "identity_rdata": list(anchor), "status": "valid", "first_seen": now, "last_seen": now, "observations": 1,
    "add_hold_down_secs": 0, "authorizers": [], "revoked_missing_since": None}}}))
(work / "bind-anchor.conf").write_text(f'trust-anchors {{ . static-key {flags} {protocol} {algorithm} "{key}"; }};\n')
PY

cat > "$WORK_DIR/proxy.py" <<'PY'
import socket, socketserver, struct, sys, threading
listen, server, log_path = sys.argv[1:]
log, lock = open(log_path, "a", buffering=1), threading.Lock()

def end_of_name(wire, at):
    while wire[at]:
        if wire[at] >= 0xC0:
            return at + 2
        at += wire[at] + 1
    return at + 1

def question(wire):
    at, labels = 12, []
    while wire[at]:
        labels.append(wire[at + 1:at + 1 + wire[at]].decode())
        at += wire[at] + 1
    return ".".join(labels).lower() + ".", struct.unpack_from("!H", wire, at + 1)[0], at + 5

def strip(wire):
    """Remove NSEC and NSEC3 records and their signatures. They must be the
    last ones of the authority section, so that no kept record moves."""
    counts = list(struct.unpack_from("!4H", wire, 4))
    at, kept_end, removed, tail = question(wire)[2], None, 0, b""
    for section in (1, 2, 3):
        for _ in range(counts[section]):
            start = at
            at = end_of_name(wire, at)
            rtype, _, _, length = struct.unpack_from("!HHIH", wire, at)
            covered = struct.unpack_from("!H", wire, at + 10)[0] if rtype == 46 else rtype
            at += 10 + length
            if section == 2 and covered in (47, 50):
                kept_end = start if kept_end is None else kept_end
                removed += 1
            elif kept_end is not None:
                assert section == 3 and rtype == 41, "a kept record follows a removed one"
                tail += wire[start:at]
    if not removed:
        return wire
    counts[2] -= removed
    return wire[:4] + struct.pack("!4H", *counts) + wire[12:kept_end] + tail

def exact(stream, size):
    data = b""
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise EOFError
        data += part
    return data

def ask_bind(query):
    with socket.create_connection((server, 53), 3) as stream:
        stream.sendall(struct.pack("!H", len(query)) + query)
        return exact(stream, struct.unpack("!H", exact(stream, 2))[0])

def answer(query, mode, transport):
    name, rtype, _ = question(query)
    response = ask_bind(query)
    result = strip(response) if mode == "always" or transport == "udp" else response
    with lock:
        log.write(f"{mode} {transport} {name} {rtype} {'stripped' if result != response else 'whole'}\n")
    return result

def start(port, mode):
    class Udp(socketserver.BaseRequestHandler):
        def handle(self):
            self.request[1].sendto(answer(self.request[0], mode, "udp"), self.client_address)
    class Tcp(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                while True:
                    query = exact(self.request, struct.unpack("!H", exact(self.request, 2))[0])
                    result = answer(query, mode, "tcp")
                    self.request.sendall(struct.pack("!H", len(result)) + result)
            except (EOFError, ConnectionError):
                pass
    for base, handler in ((socketserver.ThreadingUDPServer, Udp), (socketserver.ThreadingTCPServer, Tcp)):
        base.allow_reuse_address = True
        base.daemon_threads = True
        threading.Thread(target=base((listen, port), handler).serve_forever, daemon=True).start()

start(5301, "udp")
start(5302, "always")
print("ready", flush=True)
threading.Event().wait()
PY

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
# Without the internet: rDNS asks the root servers directly to refresh its
# trust anchors, and the real root key would replace the private one.
docker network create --internal "$RUN_ID" >/dev/null
gateway="$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$RUN_ID")"
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
docker run --platform linux/amd64 -d --name "$RUN_ID-auth" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/auth.conf >/dev/null
auth="$(address auth)"
: > "$WORK_DIR/questions"
python3 -I "$WORK_DIR/proxy.py" "$gateway" "$auth" "$WORK_DIR/questions" > "$WORK_DIR/proxy.log" 2>&1 &
PROXY_PID=$!

declare -A forwarders=([direct]="\"$auth:53\"" [udp]="\"$gateway:5301\"" [second]="\"$gateway:5302\", \"$auth:53\"" [always]="\"$gateway:5302\"")
for role in "${!forwarders[@]}"; do
  cat > "$WORK_DIR/$role.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = [${forwarders[$role]}]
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
done
cat - "$WORK_DIR/bind-anchor.conf" > "$WORK_DIR/bind.conf" <<CONF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion yes; allow-query { any; }; allow-recursion { any; }; dnssec-validation yes; empty-zones-enable no; forward only; forwarders { $gateway port 5302; $auth; }; pid-file "/tmp/named.pid"; };
CONF
chmod 644 "$WORK_DIR"/*.toml "$WORK_DIR"/*.conf "$WORK_DIR/anchors.json"
for role in "${!forwarders[@]}"; do
  # rDNS writes its trust anchor state, in a directory of its own user.
  docker run -d --name "$RUN_ID-$role" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock --entrypoint sh "$RDNS_IMAGE" \
    -c "mkdir -m 700 /tmp/state && cp /work/anchors.json /tmp/state/ && exec rdns -c /work/$role.toml" >/dev/null
done
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/bind.conf >/dev/null

query() { local name="$1"; shift; docker exec "$RUN_ID-auth" dig "@$(address "$name")" +tries=1 +time=8 "$@" 2>&1 || true; }
for name in direct udp second always bind; do
  ready=0
  for _ in $(seq 1 40); do
    if query "$name" +time=1 www.test A | grep -q '192\.0\.2\.2'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || fail "$name did not become ready: $(query "$name" www.test A)"
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"

# Status, AD, and the records without TTL and signatures.
outline() {
  query "$@" +dnssec +noall +comments +answer +authority | awk '
    /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); print; next }
    /^;; flags:/ { print ($0 ~ / ad[ ;]/) ? "ad" : "no ad"; next }
    !/^;/ && NF && $4 != "RRSIG" { $2 = "TTL"; $1 = $1; print }' | LC_ALL=C sort
}
count=0
while read -r owner type status ad asked asked_type; do
  outline direct "$owner" "$type" > "$WORK_DIR/direct.out"
  grep -qx "$status" "$WORK_DIR/direct.out" || fail "$owner $type without a proxy: $(cat "$WORK_DIR/direct.out")"
  grep -qx "${ad/-/ }" "$WORK_DIR/direct.out" || fail "$owner $type without a proxy: $(cat "$WORK_DIR/direct.out")"
  for name in udp second bind; do
    outline "$name" "$owner" "$type" > "$WORK_DIR/$name.out"
    diff -u "$WORK_DIR/direct.out" "$WORK_DIR/$name.out" >&2 || fail "$name, $owner $type: not the answer without a proxy"
  done
  [[ "$(grep "^udp .* $asked $asked_type " "$WORK_DIR/questions" | cut -d' ' -f2,5 | paste -sd,)" == "udp stripped,tcp whole" ]] \
    || fail "$owner $type: expected one question over UDP and one over TCP: $(grep "^udp" "$WORK_DIR/questions")"
  : > "$WORK_DIR/questions"
  outline always "$owner" "$type" > "$WORK_DIR/always.out"
  grep -qx SERVFAIL "$WORK_DIR/always.out" || fail "$owner $type without a proof: $(cat "$WORK_DIR/always.out")"
  (( $(grep -c "^always .* $asked $asked_type stripped" "$WORK_DIR/questions") == 2 )) \
    || fail "$owner $type: expected two questions: $(cat "$WORK_DIR/questions")"
  : > "$WORK_DIR/questions"
  count=$((count + 1))
done <<'CASES'
gone.test A NXDOMAIN ad gone.test. 1
www.test MX NOERROR ad www.test. 15
a.wild.test A NOERROR ad a.wild.test. 1
b.wild.test MX NOERROR ad b.wild.test. 15
alias.test A NXDOMAIN ad alias.test. 1
gone.three A NXDOMAIN ad gone.three. 1
www.three MX NOERROR ad www.three. 15
a.wild.three A NOERROR ad a.wild.three. 1
www.unsigned A NOERROR no-ad unsigned. 43
CASES
echo "PASS $count answers: complete over TCP or from another server, SERVFAIL after two questions otherwise"
