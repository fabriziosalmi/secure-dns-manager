#!/usr/bin/env bash
set -Eeuo pipefail

# Compare rDNS DNS64 with BIND's independent DNS64 implementation. All test
# names and upstream traffic stay on a disposable Docker-internal network.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Pinned ISC BIND 9.20.30 test authority and independent DNS64 peer (linux/amd64).
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
DNS64_PREFIX="${DNS64_PREFIX:-2001:db8:64::/96}"
DNS64_EXPECTED_AAAA="${DNS64_EXPECTED_AAAA:-2001:db8:64::c000:222}"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-rdns-dns64-interop:$$}"
NETWORK="rdns-dns64-interop-$$"
AUTH_NAME="rdns-dns64-authority-$$"
BIND64_NAME="rdns-dns64-bind64-$$"
RDNS_NAME="rdns-dns64-rdns-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dns64-interop.XXXXXX")"
chmod 755 "$WORK_DIR"
AUTH_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
BIND64_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
RDNS_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$RDNS_NAME" 2>/dev/null || true
    docker logs "$BIND64_NAME" 2>/dev/null || true
    docker logs "$AUTH_NAME" 2>/dev/null || true
  fi
  docker rm -f "$RDNS_NAME" "$BIND64_NAME" "$AUTH_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
    docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

actual_digest="$(docker image inspect --format '{{json .RepoDigests}}' "$BIND_IMAGE")"
[[ "$actual_digest" == *"sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"* ]] || {
  echo "Pinned BIND 9.20.30 image is unavailable or has a different digest: $actual_digest" >&2
  exit 1
}

cat >"$WORK_DIR/db.test" <<'ZONE'
$ORIGIN test.
$TTL 600
@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 120
@ IN NS ns.test.
ns IN A 192.0.2.53
only-a IN A 192.0.2.34
real-v6 IN AAAA 2001:db8::1234
mixed IN A 192.0.2.55
mixed IN AAAA 2001:db8::55
alias IN CNAME only-a.test.
txt-only IN TXT "present without A or AAAA"
mapped-only IN A 192.0.2.34
mapped-only IN AAAA ::ffff:192.0.2.34
mapped-mixed IN A 192.0.2.34
mapped-mixed IN AAAA ::ffff:192.0.2.34
mapped-mixed IN AAAA 2001:db8::55
custom-excluded IN A 192.0.2.34
custom-excluded IN AAAA 2001:db8:ffff::99
custom-excluded-mixed IN A 192.0.2.34
custom-excluded-mixed IN AAAA 2001:db8:ffff::99
custom-excluded-mixed IN AAAA 2001:db8::55
ZONE

cat >"$WORK_DIR/db.reverse" <<'ZONE'
$ORIGIN 2.0.192.in-addr.arpa.
$TTL 600
@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 120
@ IN NS ns.test.
35 IN CNAME alias.test.
34 IN PTR mapped.test.
ZONE

cat >"$WORK_DIR/db.dname" <<'ZONE'
$ORIGIN 0.192.in-addr.arpa.
$TTL 600
@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 120
@ IN NS ns.test.
3 IN DNAME mapped.test.
ZONE

cat >"$WORK_DIR/db.ip6" <<'ZONE'
$ORIGIN ip6.arpa.
$TTL 600
@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 120
@ IN NS ns.test.
* IN PTR fallback.test.
ZONE

cat >"$WORK_DIR/authority.conf" <<'CONF'
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "test" { type master; file "/work/db.test"; };
zone "2.0.192.in-addr.arpa" { type master; file "/work/db.reverse"; };
zone "0.192.in-addr.arpa" { type master; file "/work/db.dname"; };
zone "ip6.arpa" { type master; file "/work/db.ip6"; };
CONF


cat >"$WORK_DIR/rdns.toml" <<CONF
[server]
mode = "resolver"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[cache]
max_entries = 10000
max_ttl = 86400
negative_ttl = 300
serve_stale = false
stale_max_ttl = 86400
stale_answer_ttl = 30

[resolver]
forwarders = ["AUTH_IP_PLACEHOLDER:53"]
dnssec = false
qname_minimization = false
max_recursion_depth = 30
dns64 = true
  dns64_prefix = "${DNS64_PREFIX}"
dns64_excluded_ipv6_prefixes = ["2001:db8:ffff::/48"]

[authoritative]
source = "none"
directory = "/etc/rdns/zones"

[control]
socket = "/var/run/rdns/control.sock"

[metrics]
enabled = false
address = "127.0.0.1:9153"

[logging]
level = "warn"
format = "text"

[security]
sandbox = false
rate_limit = 0
allow_recursion = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

[edns]
udp_payload_size = 1232
CONF

chmod -R a+rX "$WORK_DIR"
docker network create "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --name "$AUTH_NAME" \
  --network "$NETWORK" --network-alias authority \
  -p "127.0.0.1:${AUTH_PORT}:53/udp" -p "127.0.0.1:${AUTH_PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/authority.conf >/dev/null

AUTH_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$AUTH_NAME")"
python3 - "$WORK_DIR/rdns.toml" "$AUTH_IP" <<'PYCONFIG'
from pathlib import Path
import sys
path = Path(sys.argv[1])
path.write_text(path.read_text().replace("AUTH_IP_PLACEHOLDER", sys.argv[2]))
PYCONFIG
cat >"$WORK_DIR/bind64.conf" <<CONF
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion yes;
  allow-query { any; };
  allow-recursion { any; };
  allow-query-cache { any; };
  dnssec-validation no;
  dns64 ${DNS64_PREFIX} {
    clients { any; };
    exclude { ::ffff:0:0/96; 2001:db8:ffff::/48; };
  };
  pid-file "/tmp/named.pid";
};
zone "test" {
  type forward;
  forward only;
  forwarders { ${AUTH_IP}; };
};
zone "2.0.192.in-addr.arpa" {
  type forward;
  forward only;
  forwarders { ${AUTH_IP}; };
};
zone "0.192.in-addr.arpa" {
  type forward;
  forward only;
  forwarders { ${AUTH_IP}; };
};
CONF

chmod -R a+rX "$WORK_DIR"
docker run --platform linux/amd64 -d --name "$BIND64_NAME" \
  --network "$NETWORK" \
  -p "127.0.0.1:${BIND64_PORT}:53/udp" -p "127.0.0.1:${BIND64_PORT}:53/tcp" \
  -v "$WORK_DIR/bind64.conf:/work/bind64.conf:ro" \
  "$BIND_IMAGE" -g -c /work/bind64.conf >/dev/null

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  docker build -f "$ROOT_DIR/Dockerfile" -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null
fi
docker run -d --name "$RDNS_NAME" \
  --network "$NETWORK" \
  -p "127.0.0.1:${RDNS_PORT}:1053/udp" -p "127.0.0.1:${RDNS_PORT}:1053/tcp" \
  -v "$WORK_DIR/rdns.toml:/etc/rdns/rdns.toml:ro" "$RDNS_IMAGE" >/dev/null

wait_dns() {
  local port="$1" name="$2"
  for _ in $(seq 1 40); do
    if dig @127.0.0.1 -p "$port" "$name" SOA +time=1 +tries=1 +short >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "DNS service on port $port did not become ready" >&2
  return 1
}

wait_dns "$AUTH_PORT" test.
wait_dns "$BIND64_PORT" test.
wait_dns "$RDNS_PORT" test.

assert_answer() {
  local server="$1" port="$2" name="$3" expected_type="$4" expected_rdata="$5" transport="${6:-udp}" ttl_ceiling="${7:-120}"
  local flags=(+time=2 +tries=1 +noall +answer)
  [[ "$transport" == tcp ]] && flags+=(+tcp)
  local output
  output="$(dig @127.0.0.1 -p "$port" "$name" AAAA "${flags[@]}" 2>&1)"
  local answers
  answers="$(awk -v type="$expected_type" '$4 == type { print tolower($5) }' <<<"$output")"
  if [[ "$answers" != "$expected_rdata" ]]; then
    printf 'FAIL %s %s AAAA expected %s, got:\n%s\n' "$server" "$name" "$expected_rdata" "$output" >&2
    return 1
  fi
  printf 'PASS %s %s AAAA -> %s (%s)\n' "$server" "$name" "$expected_rdata" "$transport"
  if [[ "$expected_rdata" == "$DNS64_EXPECTED_AAAA" ]]; then
    local ttl
    ttl="$(awk -v type="$expected_type" '$4 == type { print $2 }' <<<"$output")"
    [[ "$ttl" =~ ^[0-9]+$ && "$ttl" -gt 0 && "$ttl" -le "$ttl_ceiling" ]] || {
      printf 'FAIL %s %s synthetic TTL must be in 1..%s seconds, got %s\n' "$server" "$name" "$ttl_ceiling" "${ttl:-<missing>}" >&2
      return 1
    }
    printf 'PASS %s %s synthetic TTL %ss is bounded by the %ss RFC ceiling\n' "$server" "$name" "$ttl" "$ttl_ceiling"
  fi
}

assert_only_real_v6() {
  local server="$1" port="$2" name="$3" expected="$4"
  local output answers
  output="$(dig @127.0.0.1 -p "$port" "$name" AAAA +time=2 +tries=1 +noall +answer 2>&1)"
  answers="$(awk '$4 == "AAAA" { print tolower($5) }' <<<"$output")"
  [[ "$answers" == "$expected" ]] || {
    printf 'FAIL %s %s must return only real AAAA %s, got:\n%s\n' "$server" "$name" "$expected" "$output" >&2
    return 1
  }
  printf 'PASS %s %s returns real AAAA without synthetic data\n' "$server" "$name"
}

assert_cname_chain() {
  local server="$1" port="$2"
  local output
  output="$(dig @127.0.0.1 -p "$port" alias.test AAAA +time=2 +tries=1 +noall +answer 2>&1)"
  grep -Eiq '^alias\.test\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+CNAME[[:space:]]+only-a\.test\.$' <<<"$output" || {
    printf 'FAIL %s CNAME chain lacks alias target:\n%s\n' "$server" "$output" >&2
    return 1
  }
  awk -v expected="$DNS64_EXPECTED_AAAA" '$1 == "only-a.test." && $4 == "AAAA" && tolower($5) == tolower(expected) { found=1 } END { exit !found }' <<<"$output" || {
    printf 'FAIL %s CNAME chain lacks synthesized target AAAA:\n%s\n' "$server" "$output" >&2
    return 1
  }
  printf 'PASS %s alias.test preserves CNAME and synthesizes terminal AAAA\n' "$server"
}

assert_negative() {
  local server="$1" port="$2" name="$3" expected_status="$4"
  local output status
  output="$(dig @127.0.0.1 -p "$port" "$name" AAAA +time=2 +tries=1 +noall +comments +answer 2>&1)"
  status="$(sed -n 's/.*status: \([A-Z]*\),.*/\1/p' <<<"$output" | head -n 1)"
  [[ "$status" == "$expected_status" ]] || {
    printf 'FAIL %s %s expected %s, got:\n%s\n' "$server" "$name" "$expected_status" "$output" >&2
    return 1
  }
  if awk '$4 == "AAAA" { found=1 } END { exit !found }' <<<"$output"; then
    printf 'FAIL %s %s returned AAAA data for a negative result:\n%s\n' "$server" "$name" "$output" >&2
    return 1
  fi
  printf 'PASS %s %s returns %s without AAAA data\n' "$server" "$name" "$expected_status"
}

assert_reverse_ptr() {
  local server="$1" port="$2" transport="$3"
  local reverse_name output
  reverse_name="$(python3 - "$DNS64_EXPECTED_AAAA" <<'PYREVERSE'
import ipaddress
import sys

address = ipaddress.IPv6Address(sys.argv[1])
nibbles = address.exploded.replace(":", "")
print(".".join(reversed(nibbles)) + ".ip6.arpa.")
PYREVERSE
)"
  local flags=(+time=2 +tries=1 +noall +answer)
  [[ "$transport" == tcp ]] && flags+=(+tcp)
  output="$(dig @127.0.0.1 -p "$port" "$reverse_name" PTR "${flags[@]}" 2>&1)"
  grep -Eiq '^([[:alnum:]-]+\.){32}ip6\.arpa\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+CNAME[[:space:]]+34\.2\.0\.192\.in-addr\.arpa\.$' <<<"$output" || {
    printf 'FAIL %s %s reverse DNS64 CNAME missing (%s):\n%s\n' "$server" "$reverse_name" "$transport" "$output" >&2
    return 1
  }
  grep -Eiq '^34\.2\.0\.192\.in-addr\.arpa\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+PTR[[:space:]]+mapped\.test\.$' <<<"$output" || {
    printf 'FAIL %s %s mapped PTR missing (%s):\n%s\n' "$server" "$reverse_name" "$transport" "$output" >&2
    return 1
  }
  printf 'PASS %s %s reverse DNS64 CNAME and PTR (%s)\n' "$server" "$reverse_name" "$transport"
}

mapped_ipv6() {
  python3 - "$DNS64_PREFIX" "$1" <<'PYMAP'
import ipaddress
import sys

prefix = ipaddress.IPv6Network(sys.argv[1], strict=True)
address = int(ipaddress.IPv4Address(sys.argv[2]))
mapped = int(prefix.network_address)
for index in range(32):
    destination = prefix.prefixlen + index
    if prefix.prefixlen <= 64 and destination >= 64:
        destination += 8  # RFC 6052 reserved u octet
    if (address >> (31 - index)) & 1:
        mapped |= 1 << (127 - destination)
print(ipaddress.IPv6Address(mapped))
PYMAP
}

reverse_ipv6_name() {
  python3 - "$1" <<'PYREVERSE'
import ipaddress
import sys

address = ipaddress.IPv6Address(sys.argv[1])
nibbles = address.exploded.replace(":", "")
print(".".join(reversed(nibbles)) + ".ip6.arpa.")
PYREVERSE
}

assert_reverse_fallback() {
  local server="$1" port="$2" ipv4="$3" transport="$4"
  local v6 reverse_name reverse_target output
  v6="$(mapped_ipv6 "$ipv4")"
  reverse_name="$(reverse_ipv6_name "$v6")"
  reverse_target="$(python3 - "$ipv4" <<'PYREVERSE4'
import ipaddress
import sys

print(ipaddress.IPv4Address(sys.argv[1]).reverse_pointer + ".")
PYREVERSE4
)"
  local flags=(+time=2 +tries=1 +noall +answer)
  [[ "$transport" == tcp ]] && flags+=(+tcp)
  output="$(dig @127.0.0.1 -p "$port" "$reverse_name" PTR "${flags[@]}" 2>&1)"
  if [[ "$server" == rDNS ]]; then
    if awk -v owner="$reverse_name" -v target="$reverse_target" 'tolower($1) == tolower(owner) && $4 == "CNAME" && tolower($5) == tolower(target) { found=1 } END { exit !found }' <<<"$output"; then
      printf 'FAIL rDNS synthesized reverse CNAME without a usable target PTR for %s (%s):\n%s\n' "$ipv4" "$transport" "$output" >&2
      return 1
    fi
    awk -v owner="$reverse_name" 'tolower($1) == tolower(owner) && $4 == "PTR" && tolower($5) == "fallback.test." { found=1 } END { exit !found }' <<<"$output" || {
      printf 'FAIL rDNS did not return the authoritative original-IP6 fallback PTR for %s (%s):\n%s\n' "$ipv4" "$transport" "$output" >&2
      return 1
    }
    printf 'PASS rDNS falls back to original IP6.ARPA PTR for %s (%s)\n' "$ipv4" "$transport"
  else
    printf 'OBSERVE BIND reverse fallback profile %s (%s):\n%s\n' "$ipv4" "$transport" "$output"
  fi
}

[[ "$(mapped_ipv6 192.0.2.34)" == "$DNS64_EXPECTED_AAAA" ]] || {
  printf 'RFC 6052 test address mismatch for prefix %s: expected %s, got %s\n' \
    "$DNS64_PREFIX" "$DNS64_EXPECTED_AAAA" "$(mapped_ipv6 192.0.2.34)" >&2
  exit 1
}

assert_answer BIND "$BIND64_PORT" only-a.test AAAA "$DNS64_EXPECTED_AAAA" udp
assert_answer rDNS "$RDNS_PORT" only-a.test AAAA "$DNS64_EXPECTED_AAAA" udp
assert_answer BIND "$BIND64_PORT" only-a.test AAAA "$DNS64_EXPECTED_AAAA" tcp
assert_answer rDNS "$RDNS_PORT" only-a.test AAAA "$DNS64_EXPECTED_AAAA" tcp
assert_only_real_v6 BIND "$BIND64_PORT" real-v6.test 2001:db8::1234
assert_only_real_v6 rDNS "$RDNS_PORT" real-v6.test 2001:db8::1234
assert_only_real_v6 BIND "$BIND64_PORT" mixed.test 2001:db8::55
assert_only_real_v6 rDNS "$RDNS_PORT" mixed.test 2001:db8::55
assert_answer BIND "$BIND64_PORT" mapped-only.test AAAA "$DNS64_EXPECTED_AAAA" udp 600
assert_answer rDNS "$RDNS_PORT" mapped-only.test AAAA "$DNS64_EXPECTED_AAAA" udp 600
assert_only_real_v6 BIND "$BIND64_PORT" mapped-mixed.test 2001:db8::55
assert_only_real_v6 rDNS "$RDNS_PORT" mapped-mixed.test 2001:db8::55
assert_answer BIND "$BIND64_PORT" custom-excluded.test AAAA "$DNS64_EXPECTED_AAAA" udp 600
assert_answer rDNS "$RDNS_PORT" custom-excluded.test AAAA "$DNS64_EXPECTED_AAAA" udp 600
assert_only_real_v6 BIND "$BIND64_PORT" custom-excluded-mixed.test 2001:db8::55
assert_only_real_v6 rDNS "$RDNS_PORT" custom-excluded-mixed.test 2001:db8::55
assert_cname_chain BIND "$BIND64_PORT"
assert_cname_chain rDNS "$RDNS_PORT"
assert_negative BIND "$BIND64_PORT" missing.test NXDOMAIN
assert_negative rDNS "$RDNS_PORT" missing.test NXDOMAIN
assert_negative BIND "$BIND64_PORT" txt-only.test NOERROR
assert_negative rDNS "$RDNS_PORT" txt-only.test NOERROR
assert_reverse_ptr BIND "$BIND64_PORT" udp
assert_reverse_ptr rDNS "$RDNS_PORT" udp
assert_reverse_ptr BIND "$BIND64_PORT" tcp
assert_reverse_ptr rDNS "$RDNS_PORT" tcp
for transport in udp tcp; do
  assert_reverse_fallback BIND "$BIND64_PORT" 192.0.2.33 "$transport"
  assert_reverse_fallback rDNS "$RDNS_PORT" 192.0.2.33 "$transport"
  assert_reverse_fallback BIND "$BIND64_PORT" 192.0.2.35 "$transport"
  assert_reverse_fallback rDNS "$RDNS_PORT" 192.0.2.35 "$transport"
  assert_reverse_fallback BIND "$BIND64_PORT" 192.0.3.36 "$transport"
  assert_reverse_fallback rDNS "$RDNS_PORT" 192.0.3.36 "$transport"
done

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "dns64_prefix=$DNS64_PREFIX"
echo "dns64_expected_aaaa=$DNS64_EXPECTED_AAAA"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker exec "$AUTH_NAME" named -V | head -n 1)"
echo "rdns_image_id=$(docker image inspect --format '{{.Id}}' "$RDNS_IMAGE")"
echo "DNS64 BIND interoperability checks passed."
