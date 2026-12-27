#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 6147 §5.1.7 and RFC 6052: rDNS gives IPv4 ranges their own prefixes, one
# of every length, and must agree with BIND. The addresses then have to work:
# TAYGA, a NAT64 translator, must turn a packet to each of them into one to the
# IPv4 address it stands for, and the reply back. This part needs root (sudo)
# for a network namespace; no packet leaves it.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
TAYGA="${TAYGA:-$(command -v tayga || echo /usr/sbin/tayga)}"
RUN_ID="rdns-nat64-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-nat64.XXXXXX")"
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for role in rdns bind authority; do
    if (( exit_code != 0 )); then docker logs --tail 20 "$RUN_ID-$role" >&2 || true; fi
    docker rm -f "$RUN_ID-$role" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "$1" >&2; exit 1; }
[[ -x "$TAYGA" ]] || fail "TAYGA is missing: set TAYGA to its path"

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }

# name|IPv4 range|address|prefix
cases=(
  'p32|10.32.0.0/16|10.32.1.2|fd32:100::/32'
  'p40|10.40.0.0/16|10.40.1.2|fd40:0:100::/40'
  'p48|10.48.0.0/16|10.48.1.2|fd48:0:1::/48'
  'p56|10.56.0.0/16|10.56.1.2|fd56:0:1:100::/56'
  'p64|10.64.0.0/16|10.64.1.2|fd64:0:1:2::/64'
  'p96|10.96.0.0/16|10.96.1.2|fd96:0:1:2::/96'
  'global||198.41.0.4|64:ff9b::/96'
)
{
  printf '%s\n' '$TTL 300' '@ SOA ns hostmaster 1 3600 600 86400 120' '@ NS ns' 'ns A 198.41.0.4'
  # No prefix can carry the address of "private"; "both" has one of each kind.
  printf '%s\n' 'private A 10.99.0.1' 'both A 10.99.0.1' 'both A 198.41.0.4' 'alias CNAME p40' 'real AAAA 2001:db8::1' 'real A 198.41.0.4'
  for case in "${cases[@]}"; do IFS='|' read -r name _ ipv4 _ <<<"$case"; echo "$name A $ipv4"; done
} > "$WORK_DIR/db.test"
{
  printf '%s\n' '$TTL 300' '@ SOA ns.test. hostmaster.test. 1 3600 600 86400 120' '@ NS ns.test.'
  for case in "${cases[@]}"; do
    IFS='|' read -r name _ ipv4 _ <<<"$case"
    awk -F. -v name="$name" '{ print $4 "." $3 "." $2 "." $1 " PTR " name ".test." }' <<<"$ipv4"
  done
} > "$WORK_DIR/db.in-addr"
options='directory "/tmp"; listen-on port 53 { any; }; listen-on-v6 { none; }; allow-query { any; }; dnssec-validation no; empty-zones-enable no; minimal-responses yes; pid-file "/tmp/named.pid"; recursion yes; allow-recursion { any; };'
zones='zone "test" { type primary; file "/work/db.test"; }; zone "in-addr.arpa" { type primary; file "/work/db.in-addr"; };'
echo "options { $options }; $zones" > "$WORK_DIR/authority.conf"
{
  echo "options { $options"
  for case in "${cases[@]}"; do
    IFS='|' read -r _ range _ prefix <<<"$case"
    echo "dns64 $prefix { clients { any; }; mapped { ${range:-!10.0.0.0/8; any}; }; };"
  done
  echo "}; $zones"
} > "$WORK_DIR/bind.conf"
chmod -R a+rX "$WORK_DIR"
for role in authority bind; do
  docker run --platform linux/amd64 -d --name "$RUN_ID-$role" --network "$RUN_ID" --user root -v "$WORK_DIR:/work:ro" \
    --entrypoint named "$BIND_IMAGE" -g -c "/work/$role.conf" >/dev/null
done
{
  cat <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
[resolver]
dnssec = false
forwarders = ["$(address authority):53"]
dns64 = true
CONF
  for case in "${cases[@]}"; do
    IFS='|' read -r _ range _ prefix <<<"$case"
    if [[ -n "$range" ]]; then printf '[[resolver.dns64_ranges]]\nipv4 = "%s"\nprefix = "%s"\n' "$range" "$prefix"; fi
  done
} > "$WORK_DIR/rdns.toml"
chmod a+r "$WORK_DIR/rdns.toml"
docker run -d --name "$RUN_ID-rdns" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" \
  -e RDNS_LOCK_PATH=/tmp/rdns.lock --entrypoint rdns "$RDNS_IMAGE" -c /work/rdns.toml >/dev/null

query() { local role="$1"; shift; docker exec "$RUN_ID-bind" dig "@$(address "$role")" +tries=2 +time=3 "$@" 2>&1 || true; }
for role in bind rdns; do
  for attempt in $(seq 1 60); do
    if query "$role" ns.test A | grep -q 'status: NOERROR'; then break; fi
    if (( attempt == 60 )); then fail "$role does not answer"; fi
    sleep 0.25
  done
done

answer() { # role name type: the status and the answer section
  query "$@" +noall +comments +answer | awk '/status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); print } /^[^;]/ { print $1, $2, $4, $5 }' | sort
}
compared=0
compare() {
  local rdns bind
  rdns="$(answer rdns "$@")"; bind="$(answer bind "$@")"
  [[ "$rdns" == "$bind" ]] || fail "$* differs. rDNS: $rdns BIND: $bind"
  compared=$((compared + 1))
}
: > "$WORK_DIR/addresses"
for case in "${cases[@]}"; do
  IFS='|' read -r name _ ipv4 prefix <<<"$case"
  compare "$name.test" AAAA
  ipv6="$(query rdns "$name.test" AAAA +short)"
  [[ "$ipv6" == *:* ]] || fail "$name has no AAAA record: $ipv6"
  reverse="$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]).reverse_pointer)' "$ipv6")"
  [[ "$(query rdns "$reverse" PTR +short | tail -1)" == "$name.test." ]] || fail "$reverse has no PTR record of $name"
  echo "$prefix $ipv6 $ipv4" >> "$WORK_DIR/addresses"
done
for name in private both alias real missing; do compare "$name.test" AAAA; done
[[ -z "$(query rdns private.test AAAA +short)" ]] || fail "64:ff9b::/96 carries a private address"
echo "PASS rDNS and BIND give the same $compared answers with a prefix per IPv4 range"

cat > "$WORK_DIR/translate.py" <<'PY'
import ipaddress, os, socket, struct, subprocess, sys, time

os.chdir(sys.argv[1])
tayga = sys.argv[2]
CLIENT = "2001:db8:1::2"
PROTOCOLS = {4: 0x0800, 6: 0x86DD}


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(source, destination, ports, payload):
    """A UDP packet; `payload` has an even length."""
    source, destination = (ipaddress.ip_address(address) for address in (source, destination))
    length = 8 + len(payload)
    udp = struct.pack("!4H", *ports, length, 0) + payload
    pseudo = source.packed + destination.packed + struct.pack("!IHH", length, 0, 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp)) + payload
    if source.version == 6:
        return struct.pack("!IHBB", 6 << 28, length, 17, 64) + source.packed + destination.packed + udp
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + length, 1, 0, 64, 17, 0) + source.packed + destination.packed
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + udp


def translate(interface, data, version):
    """Send `data` to the translator; the source, destination and payload of its answer."""
    device = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
    device.bind((interface, 3))
    device.settimeout(0.5)
    for _ in range(10):
        device.sendto(data, (interface, PROTOCOLS[10 - version]))
        try:
            while True:
                answer, address = device.recvfrom(2048)
                if address[2] == socket.PACKET_OUTGOING or answer[0] >> 4 != version:
                    continue
                header, start, size = (20, 12, 4) if version == 4 else (40, 8, 16)
                source, destination = (
                    str(ipaddress.ip_address(answer[at : at + size])) for at in (start, start + size)
                )
                if answer[header + 8 :] == b"rdns":
                    return source, destination
        except socket.timeout:
            pass
    sys.exit(f"{interface}: the translator drops the packet")


count = 0
for line in open("addresses"):
    prefix, ipv6, ipv4 = line.split()
    count += 1
    interface, state = f"nat{count}", f"{os.getcwd()}/state{count}"
    os.mkdir(state)
    with open(f"tayga{count}.conf", "w") as config:
        config.write(
            f"tun-device {interface}\nipv4-addr 172.20.{count}.1\nipv6-addr 2001:db8:2::{count}\n"
            f"prefix {prefix}\ndynamic-pool 172.20.{count}.0/24\ndata-dir {state}\n"
        )
    command = [tayga, "-c", f"tayga{count}.conf"]
    subprocess.run([*command, "--mktun"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["ip", "link", "set", interface, "up"], check=True)
    with open(f"tayga{count}.log", "w") as log:
        translator = subprocess.Popen([*command, "-d"], stdout=log, stderr=log)
    try:
        time.sleep(0.2)
        client4, reached = translate(interface, packet(CLIENT, ipv6, (4000, 53), b"rdns"), 4)
        if reached != ipv4:
            sys.exit(f"{ipv6} leads to {reached}, not to {ipv4}")
        answered = translate(interface, packet(ipv4, client4, (53, 4000), b"rdns"), 6)
        if answered != (str(ipaddress.ip_address(ipv6)), CLIENT):
            sys.exit(f"the reply of {ipv4} arrives as {answered}")
    finally:
        translator.kill()
        translator.wait()
print(f"PASS a NAT64 translator maps all {count} addresses to their IPv4 hosts and back")
PY
as_root=()
if (( EUID != 0 )); then as_root=(sudo -n); fi
"${as_root[@]}" unshare --net python3 "$WORK_DIR/translate.py" "$WORK_DIR" "$TAYGA" || {
  "${as_root[@]}" bash -c "tail -n 5 '$WORK_DIR'/tayga*.log" >&2; fail "the translation failed"; }
"${as_root[@]}" bash -c "rm -rf '$WORK_DIR'/state* '$WORK_DIR'/tayga*"
