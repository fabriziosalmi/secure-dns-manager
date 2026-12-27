#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 1035: rDNS and BIND load the same master file, which uses the whole
# syntax of §5.1, and must then hold the same records and give the same
# answers. After that, messages above 4096 octets go over UDP between two
# rDNS servers that advertise the size, with TCP turned off.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-master-file-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-master-file.XXXXXX")"
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for role in auth large resolver bind; do
    if (( exit_code != 0 )); then docker logs --tail 30 "$RUN_ID-$role" >&2 || true; fi
    docker rm -f "$RUN_ID-$role" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "$1" >&2; exit 1; }

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
SUBNET="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$RUN_ID")"
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }

mkdir "$WORK_DIR/zones" "$WORK_DIR/large"
cat > "$WORK_DIR/zones/master.test.zone" <<'ZONE'
; The TTL of a record without one is the last stated one: 700, then 90.
@ 700 IN SOA ns host\.master (
        7       ; serial
        1h 600  ( 1d ) ; nested, with units
        120 )
  NS ns

ns 90 IN A 192.0.2.1
   IN AAAA 2001:db8::1	; the owner stays
order1 IN 60 A 192.0.2.2
order2 61 IN A 192.0.2.3
order3 62 A 192.0.2.4
lower in a 192.0.2.5
$TTL 300
A A 192.0.2.6
IN IN A 192.0.2.7
300 300 A 192.0.2.8
\@ A 192.0.2.9
a\.b A 192.0.2.10
c\032d A 192.0.2.11
e\ f A 192.0.2.12
"quoted" A 192.0.2.13
\000\255 A 192.0.2.14
absolute.master.test. CNAME @
text TXT "semi;colon ( paren" plain "\"\\" "" a\;b \065\010 ; comment
text TXT ( "over"
           "lines" ; comment )
         )
mail MX 10 ns
mail MX 0 .
host HINFO "" "Some OS"
host2 HINFO VAX-11/780 UNIX
box MB ns
box MG mail
box MR mail
box MINFO mail ns.example.net.
wks WKS 192.0.2.1 TCP ( smtp
  telnet ) 
ptr PTR ns
types NSEC types A NS APL DSYNC KEY SPF TYPE65400
addresses APL \# 7 0001 1503 c0a820
mac EUI48 \# 6 00005e00532a
private TYPE65400 \# 3 010203
null NULL \# 1 00
child NS ns.child
ns.child A 192.0.2.20
$ORIGIN sub
one A 192.0.2.21
$ORIGIN a\ b
two A 192.0.2.22
$ORIGIN master.test.
before TXT "owner before the include"
$INCLUDE "included hosts.db" inc ; its own origin
  A 192.0.2.23
after A 192.0.2.24
ZONE
printf '%s\n' 'first A 192.0.2.30' '$ORIGIN deeper' 'second A 192.0.2.31' > "$WORK_DIR/zones/included hosts.db"
printf '\ttabs\tA\t192.0.2.25\r\n; no line end after this' > "$WORK_DIR/zones/crlf.db"
echo '$INCLUDE crlf.db' >> "$WORK_DIR/zones/master.test.zone"
sed -i 's/^\ttabs/tabs/' "$WORK_DIR/zones/crlf.db"

# An answer of about 9000 octets.
python3 - "$WORK_DIR/large/large.test.zone" <<'PY'
import pathlib, sys
lines = ["$TTL 300", "@ SOA ns hostmaster 1 3600 600 86400 120", "@ NS ns", "ns A 192.0.2.1"]
lines += [f'big TXT "{index:03d}{"x" * 220}"' for index in range(38)]
pathlib.Path(sys.argv[1]).write_text("\n".join(lines) + "\n")
PY

cat > "$WORK_DIR/named.conf" <<CONF
options { directory "/tmp"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; allow-transfer { any; }; dnssec-validation no; minimal-responses no-auth; pid-file "/tmp/named.pid"; };
zone "master.test" { type primary; file "master.test.zone"; check-names ignore; };
CONF
config() { # role mode tcp
  cat > "$WORK_DIR/$1.toml" <<CONF
[server]
mode = "$2"
pidfile = "/tmp/rdns.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = [$3]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
rate_limit = 100000
rrl_responses_per_second = 0
CONF
}
config auth authoritative '"0.0.0.0:53"'
cat >> "$WORK_DIR/auth.toml" <<CONF
[authoritative]
source = "zone-files"
directory = "/work/zones"
[authoritative.transfer]
enabled = true
allow_transfer = ["$SUBNET"]
CONF
config large authoritative ''
cat >> "$WORK_DIR/large.toml" <<'CONF'
[edns]
udp_payload_size = 16384
[authoritative]
source = "zone-files"
directory = "/work/large"
CONF
start() {
  docker run -d --name "$RUN_ID-$1" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" \
    -e RDNS_LOCK_PATH=/tmp/rdns.lock --entrypoint rdns "$RDNS_IMAGE" -c "/work/$1.toml" >/dev/null
}
chmod -R a+rX "$WORK_DIR"
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" --user root -v "$WORK_DIR:/work:ro" \
  --entrypoint sh "$BIND_IMAGE" -c 'cp /work/zones/* /tmp/ && exec named -g -c /work/named.conf' >/dev/null
start auth
start large
config resolver resolver ''
cat >> "$WORK_DIR/resolver.toml" <<CONF
[edns]
udp_payload_size = 16384
[resolver]
dnssec = false
forwarders = ["$(address large):53"]
CONF
chmod a+r "$WORK_DIR/resolver.toml"
start resolver

query() { local role="$1"; shift; docker exec "$RUN_ID-bind" dig "@$(address "$role")" +tries=2 +time=3 "$@" 2>&1 || true; }
wait_for() {
  local role="$1" text="$2"; shift 2
  for _ in $(seq 1 60); do
    if query "$role" "$@" | grep -q -- "$text"; then return; fi
    sleep 0.25
  done
  fail "$role does not answer $*: $(query "$role" "$@")"
}
wait_for bind 'NOERROR' +norecurse master.test SOA
wait_for auth 'NOERROR' +norecurse master.test SOA
wait_for large 'NOERROR' +norecurse large.test SOA

# The records of the zone. One dig writes both, so spelling cannot differ.
for role in auth bind; do
  query "$role" +noall +answer +onesoa master.test AXFR | tr -s '\t ' ' ' | sort > "$WORK_DIR/$role.records"
done
count="$(wc -l < "$WORK_DIR/bind.records")"
(( count >= 45 )) || fail "BIND has only $count records: $(cat "$WORK_DIR/bind.records")"
diff "$WORK_DIR/auth.records" "$WORK_DIR/bind.records" >&2 || fail "the zones of rDNS (<) and BIND (>) differ"
echo "PASS rDNS and BIND read the same $count records from one master file"

# The answers, for every owner and type of the zone.
awk '{ print $1, $4 }' "$WORK_DIR/bind.records" | sort -u | grep -v 'NSEC$' > "$WORK_DIR/questions"
chmod a+r "$WORK_DIR/questions"
for role in auth bind; do
  query "$role" -f /work/questions +norecurse +noedns | grep -v '^; \|^$\|^;; \(Query\|SERVER\|WHEN\|MSG\|global\|Got\)' |
    sed 's/, id: .*//' | tr -s '\t ' ' ' > "$WORK_DIR/$role.lines"
  # One line per answer, with its records in one order.
  awk '/^;; ->>HEADER/ { if (text) print text; text = "" } { text = text "|" $0 } END { print text }' "$WORK_DIR/$role.lines" |
    while IFS= read -r line; do tr '|' '\n' <<< "$line" | sort | tr '\n' '|'; echo; done > "$WORK_DIR/$role.answers"
done
asked="$(wc -l < "$WORK_DIR/questions")"
[[ "$(grep -c HEADER "$WORK_DIR/auth.answers")" == "$asked" ]] || fail "rDNS did not answer all $asked questions"
diff "$WORK_DIR/auth.answers" "$WORK_DIR/bind.answers" >&2 || fail "the answers of rDNS (<) and BIND (>) differ"
echo "PASS rDNS and BIND give the same $asked answers"

# RFC 6891 §6.2.3: a server receives what it advertises.
reply="$(query resolver +bufsize=16384 +ignore +notcp big.large.test TXT)"
size="$(sed -n 's/.*MSG SIZE  rcvd: //p' <<< "$reply")"
(( ${size:-0} > 8192 )) && ! grep -Eq '^;; flags:.* tc[ ;]' <<< "$reply" || fail "a large answer over UDP: $reply"
# dig turns to TCP for such a query.
python3 - "$(address large)" <<'PY' || fail "no answer to a large query over UDP"
import socket, struct, sys
option = struct.pack("!HH", 65001, 6000) + bytes(6000)
query = (struct.pack("!6H", 0x1035, 0, 1, 0, 0, 1) + b"\x02ns\x05large\x04test\x00" + struct.pack("!HH", 1, 1)
         + b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(option)) + option)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5)
sock.sendto(query, (sys.argv[1], 53))
reply = sock.recv(65535)
ident, flags, _, answers, _, _ = struct.unpack("!6H", reply[:12])
assert ident == 0x1035 and flags & 15 == 0 and answers == 1, reply
assert socket.inet_aton("192.0.2.1") in reply, reply
PY
echo "PASS rDNS sends and receives UDP messages above 4096 octets when it advertises the size"
