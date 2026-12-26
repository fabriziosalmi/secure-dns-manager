#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 9156: which names and types each level of the DNS tree sees. Three
# resolvers (rDNS, BIND and Unbound) start from an empty cache at a private
# root server that has the address of a.root-servers.net. The answers must be
# equal, and no parent zone may see the client's type or more labels than it
# needs. The network has no route to the Internet.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-qmin-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-qmin.XXXXXX")"
chmod 755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in root com example rdns bind unbound; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -60 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

PTR="$(printf '1.%.0s' $(seq 1 24))8.b.d.0.1.0.0.2.ip6.arpa"
cat > "$WORK_DIR/root.zone" <<'ZONE'
$TTL 3600
.        IN SOA a.root-servers.net. hostmaster. 1 3600 900 604800 3600
.        IN NS  a.root-servers.net.
a.root-servers.net. IN A 198.41.0.4
com.     IN NS  ns.com.
ns.com.  IN A   198.41.0.5
ip6.arpa. IN NS ns.com.
ZONE
cat > "$WORK_DIR/com.zone" <<'ZONE'
$TTL 3600
@          IN SOA ns hostmaster 1 3600 900 604800 3600
@          IN NS  ns
ns         IN A   198.41.0.5
example    IN NS  ns.example
ns.example IN A   198.41.0.6
second     IN NS  ns.example
third      IN NS  ns.example
ZONE
cat > "$WORK_DIR/arpa.zone" <<'ZONE'
$TTL 3600
@               IN SOA ns.com. hostmaster.com. 1 3600 900 604800 3600
@               IN NS  ns.com.
8.b.d.0.1.0.0.2 IN NS  ns.example.com.
ZONE
cat > "$WORK_DIR/reverse.zone" <<ZONE
\$TTL 3600
@     IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 3600
@     IN NS  ns.example.com.
$PTR. IN PTR www.example.com.
ZONE
cat > "$WORK_DIR/example.zone" <<'ZONE'
$TTL 3600
@           IN SOA ns.example.com. hostmaster.example.com. 1 3600 900 604800 3600
@           IN NS  ns.example.com.
@           IN MX  10 mail
ns          IN A   198.41.0.6
www         IN A   192.0.2.80
www         IN AAAA 2001:db8::80
mail        IN A   192.0.2.81
_dmarc      IN TXT "v=DMARC1"
host.a.b    IN TXT "below two empty names"
*.wild      IN TXT "wildcard"
alias.deep  IN CNAME www
old         IN DNAME b
ZONE
sed '/^ns /d' "$WORK_DIR/example.zone" > "$WORK_DIR/other.zone"
write_conf() {
  local role="$1"; shift
  {
    echo 'options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; querylog yes; dnssec-validation no; pid-file "/tmp/named.pid"; };'
    while (( $# > 0 )); do echo "zone \"$1\" { type primary; file \"/work/$2\"; };"; shift 2; done
  } > "$WORK_DIR/$role.conf"
}
write_conf root . root.zone
write_conf com com com.zone ip6.arpa arpa.zone
write_conf example example.com example.zone second.com other.zone third.com other.zone 8.b.d.0.1.0.0.2.ip6.arpa reverse.zone

cat > "$WORK_DIR/hints" <<'HINTS'
. 3600000 IN NS a.root-servers.net.
a.root-servers.net. 3600000 IN A 198.41.0.4
HINTS
cat > "$WORK_DIR/bind.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion yes; allow-query { any; }; allow-recursion { any; }; empty-zones-enable no; qname-minimization strict; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "." { type hint; file "/work/hints"; };
CONF
cat > "$WORK_DIR/unbound.conf" <<'CONF'
server:
  username: ""
  chroot: ""
  directory: "/tmp"
  pidfile: ""
  interface: 0.0.0.0@53
  do-ip6: no
  do-daemonize: no
  use-syslog: no
  access-control: 0.0.0.0/0 allow
  root-hints: "/work/hints"
  module-config: "iterator"
  qname-minimisation: yes
  local-zone: "8.b.d.0.1.0.0.2.ip6.arpa." nodefault
CONF
cat > "$WORK_DIR/rdns.toml" <<'CONF'
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = []
dnssec = false
max_recursion_depth = 10
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONF
chmod 644 "$WORK_DIR"/*

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal --subnet 198.41.0.0/24 "$RUN_ID" >/dev/null
last=4
for role in root com example bind; do
  address="198.41.0.$last"; [[ "$role" == bind ]] && address=198.41.0.11
  docker run --platform linux/amd64 -d --name "$RUN_ID-$role" --network "$RUN_ID" --ip "$address" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/$role.conf" >/dev/null
  last=$((last + 1))
done
query() { docker exec "$RUN_ID-root" dig +tries=1 +time=10 "$@" 2>&1 || true; }
fail() { echo "$1" >&2; exit 1; }
wait_for() {
  for _ in $(seq 1 40); do
    if query +time=1 "@$1" "$2" SOA +norecurse | grep -q "$3"; then return; fi
    sleep 0.25
  done
  fail "$1 did not become ready"
}
wait_for 198.41.0.4 . 'status: NOERROR'
wait_for 198.41.0.5 com 'status: NOERROR'
wait_for 198.41.0.6 example.com 'status: NOERROR'
docker run -d --name "$RUN_ID-rdns" --network "$RUN_ID" --ip 198.41.0.10 -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock "$RDNS_IMAGE" -c /work/rdns.toml >/dev/null
docker run -d --name "$RUN_ID-unbound" --network "$RUN_ID" --ip 198.41.0.12 -v "$WORK_DIR:/work:ro" --user root --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null
for address in 198.41.0.10 198.41.0.11 198.41.0.12; do wait_for "$address" ready.invalid 'status:'; done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"
echo "unbound_version=$(docker exec "$RUN_ID-unbound" unbound -V 2>&1 | head -1)"

# The answers, without the TTLs.
questions=(
  "example.com MX" "www.example.com AAAA" "www.example.com A" "www.example.com MX"
  "_dmarc.second.com TXT" "host.a.b.third.com TXT" "x.y.wild.third.com TXT"
  "alias.deep.third.com AAAA" "host.a.old.third.com TXT" "none.at.all.third.com MX"
  "a.b.missing SRV" "example.com DS" "example.com NS" "$PTR PTR"
)
for question in "${questions[@]}"; do
  for resolver in 10 11 12; do
    # shellcheck disable=SC2086
    query "@198.41.0.$resolver" $question +noall +comments +answer | awk '
      /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); print; next }
      !/^;/ && NF { $2 = "TTL"; $1 = $1; print tolower($0) }' | LC_ALL=C sort > "$WORK_DIR/$resolver.answer"
  done
  [[ -s "$WORK_DIR/11.answer" ]] || fail "BIND gave no answer to $question"
  for resolver in 10 12; do
    diff -u "$WORK_DIR/11.answer" "$WORK_DIR/$resolver.answer" >&2 || fail "198.41.0.$resolver: $question differs from BIND"
  done
done
echo "PASS ${#questions[@]} answers equal to BIND and Unbound"

# seen ROLE RESOLVER: the questions a server got, one "name type" per line.
seen() {
  docker logs "$RUN_ID-$1" 2>&1 | sed -nE "s/.*client @[^ ]+ $2#[0-9]+ .*query: ([^ ]+) IN ([A-Z0-9]+) .*/\1 \2/p" |
    grep -viE '^(\.|ready\.invalid|invalid|[a-m]\.root-servers\.net|root-servers\.net|net|_\.?) ' | tr 'A-Z' 'a-z' | LC_ALL=C sort -u
}
# Exact lists: a parent zone sees one label more than its own name, and type A
# (section 2). DS is a question for the parent (section 3 step 1a).
for role in root com; do seen "$role" 198.41.0.10 > "$WORK_DIR/$role.seen"; done
diff -u - "$WORK_DIR/root.seen" >&2 <<'EXPECTED' || fail "the root server saw other questions"
arpa a
com a
ip6.arpa a
missing a
EXPECTED
diff -u - "$WORK_DIR/com.seen" >&2 <<'EXPECTED' || fail "the com and ip6.arpa server saw other questions"
0.0.2.ip6.arpa a
0.2.ip6.arpa a
1.0.0.2.ip6.arpa a
2.ip6.arpa a
8.b.d.0.1.0.0.2.ip6.arpa a
example.com a
example.com ds
second.com a
third.com a
EXPECTED
echo "PASS the parent zones saw no client type and no extra label"
for resolver in 11 12; do
  echo "INFO client types and names seen by the parent zones from 198.41.0.$resolver:" \
    "$({ seen root "198.41.0.$resolver"; seen com "198.41.0.$resolver"; } | grep -vE ' (a|ns|ds)$' | paste -sd, || true)"
done

# Section 2.3: ten minimised questions at most, then the client's own.
seen example 198.41.0.10 > "$WORK_DIR/example.seen"
reverse="$(grep -c 'ip6\.arpa' "$WORK_DIR/example.seen")"
(( reverse == 11 )) || fail "$reverse questions for a name with 24 labels below its zone"
# The address found on the way is not asked again, and no zone cut is expected
# at an underscored name.
www="$(docker logs "$RUN_ID-example" 2>&1 | grep '198\.41\.0\.10#' | grep -c 'query: www\.example\.com IN ' || true)"
[[ "$www" == 3 ]] || fail "$www questions for www.example.com AAAA, A and MX"
if grep -q '^_dmarc.* a$' "$WORK_DIR/example.seen"; then fail "an extra question for an underscored name"; fi
echo "PASS bounded questions for a long name, and no repeated ones"
