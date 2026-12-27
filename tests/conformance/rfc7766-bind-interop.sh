#!/usr/bin/env bash
# RFC 7766, DNS over TCP. A client that sends many queries at once, or a query
# in pieces, gets the same answers from rDNS as from BIND on one connection.
# BIND asks rDNS over TCP only, and rDNS sends the queries that BIND truncates
# over one connection, which it closes when idle.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
IMAGE="${RDNS_PREBUILT_IMAGE:-rdns-rfc7766-interop:$$}"
NETWORK="rdns-rfc7766-$$"
BIND_NAME="rdns-rfc7766-bind-$$"
CACHE_NAME="rdns-rfc7766-bind-cache-$$"
AUTH_NAME="rdns-rfc7766-auth-$$"
RESOLVER_NAME="rdns-rfc7766-resolver-$$"
CONTAINERS=("$BIND_NAME" "$CACHE_NAME" "$AUTH_NAME" "$RESOLVER_NAME")
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc7766.XXXXXX")"
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  if (( exit_code != 0 )); then
    for name in "${CONTAINERS[@]}"; do
      echo "--- $name" >&2
      docker logs "$name" 2>&1 | tail -15 >&2 || true
    done
  fi
  docker rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

[[ -n "${RDNS_PREBUILT_IMAGE:-}" ]] || docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null

mkdir "$WORK_DIR/zones"
{
  cat <<'ZONE'
$ORIGIN tcp.test.
$TTL 60
@ IN SOA ns hostmaster 1 3600 900 604800 60
@ IN NS ns
ns IN A 192.0.2.53
* IN A 192.0.2.1
ZONE
  # About 4000 octets: over UDP always truncated.
  for i in $(seq 1 20); do
    printf '*.big IN TXT "%03d%s"\n' "$i" "$(printf 'x%.0s' $(seq 1 190))"
  done
} > "$WORK_DIR/zones/tcp.test.zone"

cat > "$WORK_DIR/named.conf" <<'CONFIG'
options {
  directory "/tmp";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  pid-file "/tmp/named.pid";
  querylog yes;
};
zone "tcp.test" { type primary; file "/work/zones/tcp.test.zone"; };
CONFIG

docker network create --internal "$NETWORK" >/dev/null
address_of() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}
start_bind() {
  docker run -d --name "$1" --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/$2" >/dev/null
}
start_rdns() {
  docker run -d --name "$1" --network "$NETWORK" -v "$WORK_DIR/zones:/zones:ro" \
    -v "$WORK_DIR/$2:/run/rdns.toml:ro" "$IMAGE" --config /run/rdns.toml >/dev/null
}

start_bind "$BIND_NAME" named.conf
BIND_IP="$(address_of "$BIND_NAME")"

common='user = "rdns"
group = "rdns"
pidfile = "/tmp/rdns-rfc7766.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/rdns-rfc7766.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]'
cat > "$WORK_DIR/auth.toml" <<CONFIG
[server]
mode = "authoritative"
$common
[authoritative]
source = "zone-files"
directory = "/zones"
CONFIG
# No host has this address, so slow.test keeps a query waiting.
SILENT_IP="${BIND_IP%.*}.250"
cat > "$WORK_DIR/resolver.toml" <<CONFIG
[server]
mode = "resolver"
$common
[resolver]
forwarders = ["$BIND_IP"]
dnssec = false
[[resolver.forward_zones]]
name = "slow.test"
forwarders = ["$SILENT_IP"]
CONFIG
start_rdns "$AUTH_NAME" auth.toml
start_rdns "$RESOLVER_NAME" resolver.toml
AUTH_IP="$(address_of "$AUTH_NAME")"
RESOLVER_IP="$(address_of "$RESOLVER_NAME")"

cat > "$WORK_DIR/cache.conf" <<CONFIG
options {
  directory "/tmp";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion yes;
  allow-query { any; };
  allow-recursion { any; };
  dnssec-validation no;
  empty-zones-enable no;
  pid-file "/tmp/named.pid";
  forward only;
  forwarders { $AUTH_IP; };
};
server $AUTH_IP { tcp-only yes; };
CONFIG
start_bind "$CACHE_NAME" cache.conf
CACHE_IP="$(address_of "$CACHE_NAME")"

cat > "$WORK_DIR/client.py" <<'PY'
import collections
import socket
import struct
import sys
import time

bind, auth, resolver, cache = sys.argv[1:]
A, TXT = 1, 16


def query(ident, name, qtype):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    # RD, one question and an OPT record.
    header = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1)
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return header + labels + b"\0" + struct.pack("!2H", qtype, 1) + opt


def frame(message):
    return struct.pack("!H", len(message)) + message


def connect(server):
    stream = socket.create_connection((server, 53), timeout=20)
    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return stream


def exactly(stream, size):
    data = b""
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise EOFError(len(data))
        data += part
    return data


def response(stream):
    message = exactly(stream, struct.unpack("!H", exactly(stream, 2))[0])
    ident, flags, _, answers = struct.unpack("!4H", message[:8])
    assert flags & 0x8000 and not flags & 0x0200, f"flags {flags:04x}"
    return ident, flags & 15, answers


def wait_for(server, name):
    for _ in range(80):
        try:
            with connect(server) as stream:
                stream.settimeout(2)
                stream.sendall(frame(query(1, name, A)))
                if response(stream)[1:] == (0, 1):
                    return
        except (OSError, EOFError):
            pass
        time.sleep(0.25)
    raise SystemExit(f"{server} did not answer")


for server in (bind, auth, resolver, cache):
    wait_for(server, "ready.tcp.test")

# Every fourth name has a large answer, every fifth does not exist.
asked = {}
for i in range(1, 401):
    if i % 5 == 0:
        asked[i] = (f"q{i}.ns.tcp.test", A)
    elif i % 4 == 0:
        asked[i] = (f"q{i}.big.tcp.test", TXT)
    else:
        asked[i] = (f"q{i}.tcp.test", A)
frames = [frame(query(i, *asked[i])) for i in asked]
seen = {}
for label, server in (("bind", bind), ("auth", auth), ("resolver", resolver)):
    with connect(server) as stream:
        if label == "bind":
            # BIND can stop reading a connection when queries arrive while it
            # waits for the client to read, so it gets them in small groups.
            answers = []
            for start in range(0, len(frames), 20):
                stream.sendall(b"".join(frames[start : start + 20]))
                answers += [response(stream) for _ in range(20)]
        else:
            stream.sendall(b"".join(frames))
            # The answers still come when the client has closed its side.
            stream.shutdown(socket.SHUT_WR)
            answers = [response(stream) for _ in asked]
            assert stream.recv(1) == b"", f"{label}: data after the last answer"
    seen[label] = sorted(answers)
    assert [x[0] for x in seen[label]] == list(asked), f"{label}: missing answers"
assert seen["auth"] == seen["bind"] == seen["resolver"]
kinds = collections.Counter(x[1:] for x in seen["auth"])
assert kinds == {(0, 1): 240, (0, 20): 80, (3, 0): 80}, kinds
print(f"PASS pipelined queries={len(asked)} servers=3 answers equal to BIND")

for label, server in (("bind", bind), ("auth", auth), ("resolver", resolver)):
    with connect(server) as stream:
        # Each octet in a segment of its own.
        for octet in frame(query(7, "split.tcp.test", A)):
            stream.sendall(bytes([octet]))
            time.sleep(0.005)
        assert response(stream) == (7, 0, 1), label
print("PASS fragmented queries with one octet for each segment")

with connect(resolver) as stream:
    names = {1: "a.slow.test", 2: "fast2.tcp.test", 3: "fast3.tcp.test"}
    stream.sendall(b"".join(frame(query(i, n, A)) for i, n in names.items()))
    first = sorted(response(stream)[0] for _ in range(2))
    assert first == [2, 3], f"answers {first} came first"
    assert response(stream)[:2] == (1, 2)
print("PASS reordered: a slow query did not delay the next ones")

with connect(auth) as stream:
    stream.sendall(frame(query(1, "idle.tcp.test", A)))
    response(stream)
    started = time.monotonic()
    try:
        exactly(stream, 1)
        raise SystemExit("data without a query")
    except EOFError:
        idle = time.monotonic() - started
    assert 9 <= idle <= 13, f"closed after {idle:.1f} s"
print(f"PASS idle connection closed after {idle:.0f} s")
PY
python3 -I "$WORK_DIR/client.py" "$BIND_IP" "$AUTH_IP" "$RESOLVER_IP" "$CACHE_IP"

read_large() {
  docker run --rm --network "$NETWORK" --entrypoint mdig -v "$WORK_DIR:/work:ro" \
    "$BIND_IMAGE" @"$1" +tcp +short -t TXT -f /work/queries
}
# mdig opens a connection for each query; rDNS accepts 64 from one address.
for i in $(seq 1 50); do echo "m$i.big.tcp.test"; done > "$WORK_DIR/queries"

# BIND as the client of rDNS, with TCP only.
count="$(read_large "$CACHE_IP" | grep -c '^"0')"
[[ "$count" == 1000 ]] || { echo "BIND got $count of 1000 records from rDNS" >&2; exit 1; }
echo "PASS bind-client: 50 large answers read from rDNS over TCP only"

# rDNS as the client of BIND. The T flag in the log of BIND means TCP.
count="$(read_large "$RESOLVER_IP" | grep -c '^"0')"
[[ "$count" == 1000 ]] || { echo "rDNS got $count of 1000 records from BIND" >&2; exit 1; }
established() {
  docker exec "$BIND_NAME" cat /proc/net/tcp | awk '$2 ~ /:0035$/ && $4 == "01"' | wc -l
}
open="$(established)"
docker logs "$BIND_NAME" 2>&1 |
  grep -E "$RESOLVER_IP#[0-9]+ \(m[0-9]+\.big\.tcp\.test\): query: .* [-+][A-Z0-9()]*T" > "$WORK_DIR/log"
queries="$(wc -l < "$WORK_DIR/log")"
connections="$(grep -oE "$RESOLVER_IP#[0-9]+" "$WORK_DIR/log" | sort -u | wc -l)"
# When BIND stops reading a connection (see above), rDNS sends the queries that
# are left again on a new one, at most twice.
[[ "$queries" -ge 50 && "$connections" -ge 1 && "$connections" -le 3 && "$open" -le "$connections" ]] || {
  echo "$queries TCP queries on $connections connections, $open open" >&2
  exit 1
}
sleep 12
[[ "$(established)" == 0 ]] || { echo "rDNS keeps an idle connection open" >&2; exit 1; }
echo "PASS rdns-client: $queries truncated answers read on $connections connection(s), closed when idle"
echo "PASS rfc7766-bind-interop (DNS over TCP compared with BIND 9.20.30)"
