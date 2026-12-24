#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 1 EDNS & Security Pack:
#   - RFC 7873 / RFC 9018 DNS Cookies (BADCOOKIE enforcement on UDP, automatic
#     retry with dig +cookie, TCP exemption, env:VAR secret loading, queries
#     without a question, and a resolver whose upstream BIND requires cookies)
#   - RFC 5001 NSID (opt-in echo on +nsid, omitted when not requested)
#   - RFC 7828 edns-tcp-keepalive (emitted on TCP, never emitted on UDP)
#   - RFC 8914 Extended DNS Errors (EDE 15 Blocked, EDE 18 Prohibited,
#     EDE 20 Not Authoritative, EDE 21 Not Supported, EDE from an upstream)
#
# Verified independently with pinned ISC BIND 9.20.30 `dig`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"

IMAGE="rdns-edns-wave1-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-edns-wave1-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-edns-wave1.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

RDNS_STRICT="rdns-edns-strict-$$"
RDNS_AUTH="rdns-edns-auth-$$"
RDNS_RPZ="rdns-edns-rpz-$$"
RDNS_FORWARD="rdns-edns-forward-$$"
BIND_UPSTREAM="rdns-edns-bind-$$"
CONTAINERS=("$RDNS_STRICT" "$RDNS_AUTH" "$RDNS_RPZ" "$RDNS_FORWARD" "$BIND_UPSTREAM")

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    for c in "${CONTAINERS[@]}"; do
      echo "=== logs: $c ===" >&2
      docker logs "$c" 2>&1 || true
    done
  fi
  for c in "${CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if (( OWN_IMAGE == 1 )); then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

if (( OWN_IMAGE == 1 )); then
  docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null
fi

docker network create --internal "$NETWORK" >/dev/null

mkdir -p "$WORK_DIR/zones" "$WORK_DIR/rpz"
chmod 0755 "$WORK_DIR/zones" "$WORK_DIR/rpz"

cat > "$WORK_DIR/zones/edns-interop.test.zone" <<'ZONE'
$ORIGIN edns-interop.test.
$TTL 300
@    IN SOA ns1.edns-interop.test. hostmaster.edns-interop.test. 2026121701 3600 900 604800 120
@    IN NS  ns1.edns-interop.test.
ns1  IN A   192.0.2.53
www  IN A   192.0.2.77
ZONE

cat > "$WORK_DIR/rpz/blocklist.rpz" <<'RPZ'
$ORIGIN rpz.local.
$TTL 60
@ IN SOA ns1.rpz.local. hostmaster.rpz.local. 2026121701 3600 900 604800 60
@ IN NS  ns1.rpz.local.
blocked.rpz.test IN CNAME .
RPZ

cat > "$WORK_DIR/rdns-strict.toml" <<'CONFIG'
[server]
mode = "both"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"

[resolver]
dnssec = false

[edns]
udp_payload_size = 1232
cookies_enabled = true
cookies_require_valid = true
cookie_secret = "env:RDNS_COOKIE_SECRET"
cookie_previous_secret = "env:RDNS_COOKIE_PREV_SECRET"
nsid = "rdns-wave5a-nsid"
tcp_keepalive_enabled = true
extended_dns_errors = true
ecs_enabled = true
ecs_ipv4_prefix_len = 24
ecs_ipv6_prefix_len = 56

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0
allow_recursion = ["127.0.0.1/32"]

[logging]
level = "info"
format = "json"
CONFIG

cat > "$WORK_DIR/rdns-auth.toml" <<'CONFIG'
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"

[edns]
udp_payload_size = 1232
cookies_enabled = true
cookies_require_valid = false
extended_dns_errors = true

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0

[logging]
level = "info"
format = "json"
CONFIG

cat > "$WORK_DIR/rdns-rpz.toml" <<'CONFIG'
[server]
mode = "both"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"

[resolver]
dnssec = false

[rpz]
fail_closed = true

[[rpz.zones]]
name = "rpz.local"
file = "/etc/rdns/rpz/blocklist.rpz"

[edns]
udp_payload_size = 1232
cookies_enabled = true
cookies_require_valid = false
extended_dns_errors = true

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0
allow_recursion = ["0.0.0.0/0", "::/0"]

[logging]
level = "info"
format = "json"
CONFIG

cat > "$WORK_DIR/named.conf" <<'CONFIG'
options {
  directory "/tmp";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  dnssec-validation no;
  answer-cookie yes;
  require-server-cookie yes;
  querylog yes;
  pid-file "/tmp/named.pid";
};
zone "edns-interop.test" { type primary; file "/work/zones/edns-interop.test.zone"; };
zone "denied.test" { type primary; file "/work/denied.test.zone"; allow-query { none; }; };
CONFIG

cat > "$WORK_DIR/denied.test.zone" <<'ZONE'
$TTL 300
@ IN SOA ns1.edns-interop.test. hostmaster.edns-interop.test. 1 3600 900 604800 120
@ IN NS  ns1.edns-interop.test.
ZONE

COOKIE_SECRET="$(openssl rand -hex 16)"
COOKIE_PREV_SECRET="$(openssl rand -hex 16)"

docker run -d --name "$RDNS_STRICT" --network "$NETWORK" \
  -e "RDNS_COOKIE_SECRET=${COOKIE_SECRET}" \
  -e "RDNS_COOKIE_PREV_SECRET=${COOKIE_PREV_SECRET}" \
  -v "$WORK_DIR/rdns-strict.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

docker run -d --name "$RDNS_AUTH" --network "$NETWORK" \
  -v "$WORK_DIR/rdns-auth.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

docker run -d --name "$RDNS_RPZ" --network "$NETWORK" \
  -v "$WORK_DIR/rdns-rpz.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  -v "$WORK_DIR/rpz:/etc/rdns/rpz:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

docker run -d --name "$BIND_UPSTREAM" --network "$NETWORK" --entrypoint named \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
IP_BIND="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_UPSTREAM")"

bind_dig() {
  docker run --rm --network "$NETWORK" --entrypoint dig "$BIND_IMAGE" "$@"
}

wait_for_answer() {
  for _ in $(seq 1 40); do
    if bind_dig @"$1" -p "$2" +tcp +short +time=2 +tries=1 www.edns-interop.test. A 2>/dev/null | grep -q "192.0.2.77"; then
      return 0
    fi
    sleep 0.25
  done
  echo "Timed out waiting for the server at $1" >&2
  exit 1
}
wait_for_answer "$IP_BIND" 53
# The address of an ended dig container may go to the resolver below.
BIND_LOG_START="$(docker logs "$BIND_UPSTREAM" 2>&1 | wc -l)"

cat > "$WORK_DIR/rdns-forward.toml" <<CONFIG
[server]
mode = "resolver"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[resolver]
dnssec = false
forwarders = ["${IP_BIND}:53"]

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0
allow_recursion = ["0.0.0.0/0", "::/0"]

[logging]
level = "info"
format = "json"
CONFIG

docker run -d --name "$RDNS_FORWARD" --network "$NETWORK" \
  -v "$WORK_DIR/rdns-forward.toml:/etc/rdns/rdns.toml:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

IP_FORWARD="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_FORWARD")"
IP_STRICT="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_STRICT")"
IP_AUTH="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_AUTH")"
IP_RPZ="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_RPZ")"

for ip in "$IP_STRICT" "$IP_AUTH" "$IP_RPZ" "$IP_FORWARD"; do
  wait_for_answer "$ip" 1053
done

# 1. RFC 7873 / 9018 DNS Cookies:
# 1a. Single-shot UDP with client-only cookie (+nobadcookie) MUST return BADCOOKIE + server cookie.
badcookie_out="$(bind_dig @"$IP_STRICT" -p 1053 +notcp +cookie +nobadcookie +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$badcookie_out" | grep -q "status: BADCOOKIE" || { echo "Expected BADCOOKIE on UDP client-only cookie: $badcookie_out" >&2; exit 1; }
echo "$badcookie_out" | grep -q "; COOKIE: " || { echo "BADCOOKIE response missing COOKIE option: $badcookie_out" >&2; exit 1; }
echo "PASS rfc7873_udp_badcookie_enforced"

# 1b. Automatic dig +cookie retry over UDP MUST succeed with COOKIE (good).
cookie_retry_out="$(bind_dig @"$IP_STRICT" -p 1053 +notcp +cookie +badcookie +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$cookie_retry_out" | grep -q "status: NOERROR" || { echo "dig +cookie auto-retry failed: $cookie_retry_out" >&2; exit 1; }
echo "$cookie_retry_out" | grep -q "192.0.2.77" || { echo "dig +cookie auto-retry wrong answer: $cookie_retry_out" >&2; exit 1; }
echo "$cookie_retry_out" | grep -qE "; COOKIE: [0-9a-f]+ \(good\)" || { echo "dig +cookie did not validate server cookie as (good): $cookie_retry_out" >&2; exit 1; }
echo "PASS rfc9018_udp_cookie_retry_good"

# 1c. TCP exemption: client-only cookie over TCP MUST NOT return BADCOOKIE.
tcp_cookie_out="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +cookie +nobadcookie +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$tcp_cookie_out" | grep -q "status: NOERROR" || { echo "TCP query with client-only cookie should be exempt from BADCOOKIE: $tcp_cookie_out" >&2; exit 1; }
echo "$tcp_cookie_out" | grep -q "192.0.2.77" || { echo "TCP cookie answer mismatch: $tcp_cookie_out" >&2; exit 1; }
echo "PASS rfc7873_tcp_exempt_from_badcookie"

# 1d. A COOKIE option of a wrong length (RFC 7873 §5.2.2) is FORMERR.
cookie_len_out="$(bind_dig @"$IP_AUTH" -p 1053 +notcp +nocookie +ednsopt=10:00112233445566 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$cookie_len_out" | grep -q "status: FORMERR" || { echo "COOKIE of 7 octets was not refused: $cookie_len_out" >&2; exit 1; }
echo "PASS rfc7873_malformed_cookie_formerr"

# 1e. A query without a question (RFC 7873 §5.4) gets a server cookie, and
#     BADCOOKIE when it holds an invalid one.
cookie_query_out="$(bind_dig @"$IP_STRICT" -p 1053 +notcp +header-only +cookie +nobadcookie +time=3 +tries=1 2>&1)"
echo "$cookie_query_out" | grep -q "status: NOERROR" || { echo "Query without a question failed: $cookie_query_out" >&2; exit 1; }
echo "$cookie_query_out" | grep -q "QUERY: 0, ANSWER: 0" || { echo "Query without a question got a question or an answer: $cookie_query_out" >&2; exit 1; }
echo "$cookie_query_out" | grep -qE "; COOKIE: [0-9a-f]{48} \(good\)" || { echo "Query without a question got no server cookie: $cookie_query_out" >&2; exit 1; }
cookie_query_bad="$(bind_dig @"$IP_STRICT" -p 1053 +notcp +header-only +cookie=00112233445566770100000000000000aabbccddeeff0011 +nobadcookie +time=3 +tries=1 2>&1)"
echo "$cookie_query_bad" | grep -q "status: BADCOOKIE" || { echo "Invalid cookie without a question was not refused: $cookie_query_bad" >&2; exit 1; }
echo "PASS rfc7873_query_without_question"

# 1f. The resolver as a client of a BIND that requires server cookies. BIND logs
#     K for a query with a cookie option and V when its server cookie is valid.
for label in ns1 www; do
  forward_out="$(bind_dig @"$IP_FORWARD" -p 1053 +notcp +time=3 +tries=1 "$label.edns-interop.test." A 2>&1)"
  echo "$forward_out" | grep -q "status: NOERROR" || { echo "Resolution through BIND failed: $forward_out" >&2; exit 1; }
done
bind_log="$(docker logs "$BIND_UPSTREAM" 2>&1 | tail -n "+$((BIND_LOG_START + 1))" | grep -F " ${IP_FORWARD}#")"
echo "$bind_log" | grep -qE "query: www\.edns-interop\.test IN A [^ ]*E\(0\)[^ ]*K" || { echo "The resolver sent BIND no client cookie: $bind_log" >&2; exit 1; }
echo "$bind_log" | grep -qE "query: ns1\.edns-interop\.test IN A [^ ]*E\(0\)[^ ]*V" || { echo "The resolver sent BIND no valid server cookie: $bind_log" >&2; exit 1; }
if echo "$bind_log" | grep -qE "query: (www|ns1)\.edns-interop\.test IN A [^ ]*T"; then
  echo "The resolver fell back to TCP instead of using its cookie: $bind_log" >&2
  exit 1
fi
echo "PASS rfc7873_resolver_uses_cookies_with_bind"

# 2. RFC 5001 NSID:
nsid_out="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +nsid +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$nsid_out" | grep -q 'rdns-wave5a-nsid' || { echo "NSID missing or mismatched: $nsid_out" >&2; exit 1; }
echo "PASS rfc5001_nsid_emitted"

no_nsid_out="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +nonsid +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
if echo "$no_nsid_out" | grep -q "; NSID:"; then
  echo "NSID was emitted even though client did not request it: $no_nsid_out" >&2
  exit 1
fi
echo "PASS rfc5001_nsid_omitted_when_unrequested"

# 3. RFC 7828 edns-tcp-keepalive:
keepalive_tcp="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +keepalive +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$keepalive_tcp" | grep -q "; TCP-KEEPALIVE:" || { echo "TCP-KEEPALIVE missing on TCP query: $keepalive_tcp" >&2; exit 1; }
echo "PASS rfc7828_tcp_keepalive_emitted_on_tcp"

keepalive_udp="$(bind_dig @"$IP_STRICT" -p 1053 +notcp +cookie +badcookie +keepalive +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
if echo "$keepalive_udp" | grep -q "; TCP-KEEPALIVE:"; then
  echo "RFC 7828 violation: TCP-KEEPALIVE emitted over UDP: $keepalive_udp" >&2
  exit 1
fi
echo "PASS rfc7828_tcp_keepalive_never_emitted_on_udp"

# A query must send the option empty: with data it is FORMERR over TCP and ignored over UDP.
keepalive_data_udp="$(bind_dig @"$IP_STRICT" -p 1053 +notcp +cookie +badcookie +ednsopt=11:0032 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$keepalive_data_udp" | grep -q "status: NOERROR" || { echo "TCP-KEEPALIVE with data over UDP was not ignored: $keepalive_data_udp" >&2; exit 1; }
keepalive_data_tcp="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +ednsopt=11:0032 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$keepalive_data_tcp" | grep -q "status: FORMERR" || { echo "TCP-KEEPALIVE with data over TCP was not refused: $keepalive_data_tcp" >&2; exit 1; }
echo "PASS rfc7828_tcp_keepalive_with_data_ignored_on_udp_refused_on_tcp"

# 4. RFC 8914 Extended DNS Errors (EDE):
# 4a. EDE 20 (Not Authoritative) on unserved zone against authoritative-only server.
ede20_out="$(bind_dig @"$IP_AUTH" -p 1053 +tcp +norecurse +time=3 +tries=1 unserved.example. A 2>&1)"
echo "$ede20_out" | grep -q "status: REFUSED" || { echo "Expected REFUSED for unserved zone: $ede20_out" >&2; exit 1; }
echo "$ede20_out" | grep -q "; EDE: 20 (Not Authoritative)" || { echo "Expected EDE 20 (Not Authoritative): $ede20_out" >&2; exit 1; }
echo "PASS rfc8914_ede_20_not_authoritative"

# 4b. EDE 18 (Prohibited) on recursive query from disallowed IP.
ede18_out="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +recurse +time=3 +tries=1 unserved.example. A 2>&1)"
echo "$ede18_out" | grep -q "status: REFUSED" || { echo "Expected REFUSED for disallowed recursion: $ede18_out" >&2; exit 1; }
echo "$ede18_out" | grep -q "; EDE: 18 (Prohibited)" || { echo "Expected EDE 18 (Prohibited): $ede18_out" >&2; exit 1; }
echo "PASS rfc8914_ede_18_prohibited"

# 4c. EDE 21 (Not Supported) on unsupported opcode (IQUERY).
ede21_out="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +opcode=IQUERY +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$ede21_out" | grep -q "status: NOTIMP" || { echo "Expected NOTIMP for IQUERY: $ede21_out" >&2; exit 1; }
echo "$ede21_out" | grep -q "; EDE: 21 (Not Supported)" || { echo "Expected EDE 21 (Not Supported): $ede21_out" >&2; exit 1; }
echo "PASS rfc8914_ede_21_not_supported"

# 4d. EDE 15 (Blocked) on RPZ NXDOMAIN block.
ede15_out="$(bind_dig @"$IP_RPZ" -p 1053 +tcp +time=3 +tries=1 blocked.rpz.test. A 2>&1)"
echo "$ede15_out" | grep -q "status: NXDOMAIN" || { echo "Expected NXDOMAIN for RPZ blocked domain: $ede15_out" >&2; exit 1; }
echo "$ede15_out" | grep -q "; EDE: 15 (Blocked)" || { echo "Expected EDE 15 (Blocked): $ede15_out" >&2; exit 1; }
echo "PASS rfc8914_ede_15_blocked"

# 4e. An EDE from an upstream (BIND refuses the query by its access rules) names its origin (§3).
ede_up_out="$(bind_dig @"$IP_FORWARD" -p 1053 +tcp +time=3 +tries=1 denied.test. A 2>&1)"
echo "$ede_up_out" | grep -q "status: REFUSED" || { echo "Expected the upstream's REFUSED: $ede_up_out" >&2; exit 1; }
echo "$ede_up_out" | grep -qE "; EDE: 18 \(Prohibited\): \(from an upstream server\)" || { echo "Upstream EDE missing or without its origin: $ede_up_out" >&2; exit 1; }
echo "PASS rfc8914_upstream_ede_names_its_origin"

# 5. RFC 7871 EDNS Client Subnet (ECS):
# 5a. IPv4 /24 query -> echoed with SCOPE=0 (globally valid).
ecs_v4="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +subnet=198.51.100.42/24 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$ecs_v4" | grep -q "status: NOERROR" || { echo "ECS IPv4 failed: $ecs_v4" >&2; exit 1; }
echo "$ecs_v4" | grep -q "; CLIENT-SUBNET: 198.51.100.0/24/0" || { echo "ECS IPv4 option mismatch: $ecs_v4" >&2; exit 1; }
echo "PASS rfc7871_ecs_ipv4_global_scope"

# 5b. IPv6 /56 query -> echoed with SCOPE=0 (masked host bits).
ecs_v6="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +subnet=2001:db8:abcd:1234::1/56 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$ecs_v6" | grep -q "status: NOERROR" || { echo "ECS IPv6 failed: $ecs_v6" >&2; exit 1; }
echo "$ecs_v6" | grep -q "; CLIENT-SUBNET: 2001:db8:abcd:1200::/56/0" || { echo "ECS IPv6 option mismatch: $ecs_v6" >&2; exit 1; }
echo "PASS rfc7871_ecs_ipv6_global_scope"

# 5c. Privacy opt-out (0.0.0.0/0) -> echoed as 0.0.0.0/0/0.
ecs_zero="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +subnet=0.0.0.0/0 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$ecs_zero" | grep -q "status: NOERROR" || { echo "ECS 0/0 failed: $ecs_zero" >&2; exit 1; }
echo "$ecs_zero" | grep -q "; CLIENT-SUBNET: 0.0.0.0/0/0" || { echo "ECS 0/0 option mismatch: $ecs_zero" >&2; exit 1; }
echo "PASS rfc7871_ecs_privacy_opt_out"

# 5d. Disabled by default (RDNS_AUTH has ecs_enabled=false) -> CLIENT-SUBNET MUST NOT be echoed.
ecs_off="$(bind_dig @"$IP_AUTH" -p 1053 +tcp +subnet=198.51.100.0/24 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$ecs_off" | grep -q "status: NOERROR" || { echo "ECS disabled query failed: $ecs_off" >&2; exit 1; }
if echo "$ecs_off" | grep -q "; CLIENT-SUBNET:"; then
  echo "ECS was echoed even though ecs_enabled=false: $ecs_off" >&2
  exit 1
fi
echo "PASS rfc7871_ecs_omitted_when_disabled"

# 5e. Negative break-test: RFC 7871 §6 non-zero SCOPE PREFIX-LENGTH in query MUST return FORMERR.
bad_ecs_out="$(bind_dig @"$IP_STRICT" -p 1053 +tcp +ednsopt=8:00011818c63364 +time=3 +tries=1 www.edns-interop.test. A 2>&1)"
echo "$bad_ecs_out" | grep -q "status: FORMERR" || { echo "BREAK-TEST FAILED: non-zero query ECS scope did not return FORMERR: $bad_ecs_out" >&2; exit 1; }
echo "PASS rfc7871_ecs_nonzero_query_scope_formerr"

echo "PASS edns-wave1-bind-interop (RFC 7873/9018 Cookies, RFC 5001 NSID, RFC 7828 TCP-Keepalive, RFC 8914 EDE, RFC 7871 ECS verified with BIND 9.20.30)"
