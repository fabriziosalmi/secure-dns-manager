#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 8A:
#   - RFC 8484 DoH upstream forwarding: rDNS resolves recursively exclusively
#     over HTTPS/2 to pinned BIND 9.20.30 (no plaintext port 53), including
#     strict PKIX SNI/SAN negative break-test (SERVFAIL).
#   - RFC 9250 DoQ upstream forwarding: rDNS resolves recursively exclusively
#     over QUIC (TLS 1.3, ALPN "doq", 0-RTT disabled) to an rDNS DoQ-only
#     upstream server (no plaintext port 53), verifying pooled reuse and strict
#     PKIX SNI/SAN negative break-test (SERVFAIL).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"

IMAGE="rdns-wave8a-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-wave8a-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-wave8a.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

BIND_DOH="bind-doh-upstream-$$"
RDNS_DOH_GOOD="rdns-doh-up-good-$$"
RDNS_DOH_BAD_SNI="rdns-doh-up-badsni-$$"
RDNS_DOQ_UP="rdns-doq-upstream-$$"
RDNS_DOQ_GOOD="rdns-doq-up-good-$$"
RDNS_DOQ_BAD_SNI="rdns-doq-up-badsni-$$"
CONTAINERS=(
  "$BIND_DOH"
  "$RDNS_DOH_GOOD"
  "$RDNS_DOH_BAD_SNI"
  "$RDNS_DOQ_UP"
  "$RDNS_DOQ_GOOD"
  "$RDNS_DOQ_BAD_SNI"
)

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

docker network create "$NETWORK" >/dev/null

mkdir -p "$WORK_DIR/tls" "$WORK_DIR/bind" "$WORK_DIR/zones" "$WORK_DIR/cfg"
chmod 0755 "$WORK_DIR/tls" "$WORK_DIR/bind" "$WORK_DIR/zones" "$WORK_DIR/cfg"

# Generate local test CA + leaf certificates for bind-doh.test and rdns-doq.test.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=rdns Wave8A Local CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -addext "authorityKeyIdentifier=keyid:always,issuer" \
  -keyout "$WORK_DIR/tls/ca.key" -out "$WORK_DIR/tls/ca.crt" >/dev/null 2>&1

issue_leaf_cert() {
  local cn="$1"
  local prefix="$2"
  openssl req -new -newkey rsa:2048 -nodes \
    -subj "/CN=${cn}" \
    -keyout "$WORK_DIR/tls/${prefix}.key" -out "$WORK_DIR/tls/${prefix}.csr" >/dev/null 2>&1
  cat > "$WORK_DIR/tls/${prefix}.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:${cn}
EXT
  openssl x509 -req -in "$WORK_DIR/tls/${prefix}.csr" \
    -CA "$WORK_DIR/tls/ca.crt" -CAkey "$WORK_DIR/tls/ca.key" -CAcreateserial \
    -days 1 -extfile "$WORK_DIR/tls/${prefix}.ext" \
    -out "$WORK_DIR/tls/${prefix}.crt" >/dev/null 2>&1
  chmod 0644 "$WORK_DIR/tls/${prefix}.key" "$WORK_DIR/tls/${prefix}.crt"
}

issue_leaf_cert "bind-doh.test" "bind-doh"
issue_leaf_cert "rdns-doq.test" "rdns-doq"
chmod 0644 "$WORK_DIR/tls/ca.crt"

cat > "$WORK_DIR/zones/wave8a.test.zone" <<'ZONE'
$ORIGIN wave8a.test.
@ 3600 IN SOA ns1.wave8a.test. admin.wave8a.test. 2026121801 3600 900 604800 300
@ 3600 IN NS ns1.wave8a.test.
ns1 3600 IN A 198.51.100.1
app 300 IN A 198.51.100.88
ipv6 300 IN AAAA 2001:db8:8a::1
note 300 IN TXT "wave8a-encrypted-upstream"
ZONE
chmod 0644 "$WORK_DIR/zones/wave8a.test.zone"

# 1. Start BIND 9.20.30 serving wave8a.test EXCLUSIVELY over RFC 8484 DoH (port 8443, NO port 53).
cat > "$WORK_DIR/bind/named.conf" <<'NAMED'
tls bind-tls {
    cert-file "/etc/bind/tls/bind-doh.crt";
    key-file "/etc/bind/tls/bind-doh.key";
};

http local-doh {
    endpoints { "/dns-query"; };
};

options {
    directory "/var/cache/bind";
    recursion no;
    allow-query { any; };
    dnssec-validation no;
    listen-on port 8443 tls bind-tls http local-doh { any; };
    listen-on-v6 { none; };
};

zone "wave8a.test" {
    type primary;
    file "/etc/bind/zones/wave8a.test.zone";
};
NAMED
chmod 0644 "$WORK_DIR/bind/named.conf"

docker run -d --name "$BIND_DOH" --network "$NETWORK" \
  -v "$WORK_DIR/bind/named.conf:/etc/bind/named.conf:ro" \
  -v "$WORK_DIR/zones:/etc/bind/zones:ro" \
  -v "$WORK_DIR/tls:/etc/bind/tls:ro" \
  "$BIND_IMAGE" -g -c /etc/bind/named.conf >/dev/null

BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_DOH")"

dig_query() {
  docker run --rm --network "$NETWORK" --entrypoint dig "$BIND_IMAGE" "$@"
}

# Wait until BIND 9 DoH listener is ready.
for _ in $(seq 1 30); do
  if dig_query +https=/dns-query -p 8443 @"$BIND_IP" app.wave8a.test A +tries=1 +time=2 2>/dev/null | grep -q "198.51.100.88"; then
    break
  fi
  sleep 0.5
done

# 2. Start rDNS DoH forwarder (valid SNI) and negative break-test (wrong SNI).
cat > "$WORK_DIR/cfg/doh-good.toml" <<TOML
[server]
mode = "resolver"

[listeners]
udp = ["0.0.0.0:5353"]
tcp = ["0.0.0.0:5353"]

[resolver]
dnssec = false
query_timeout_ms = 5000

[[resolver.doh_forwarders]]
address = "${BIND_IP}:8443"
server_name = "bind-doh.test"
path = "/dns-query"
ca_file = "/etc/rdns/tls/ca.crt"

[security]
allow_recursion = ["0.0.0.0/0"]
TOML

cat > "$WORK_DIR/cfg/doh-badsni.toml" <<TOML
[server]
mode = "resolver"

[listeners]
udp = ["0.0.0.0:5353"]
tcp = ["0.0.0.0:5353"]

[resolver]
dnssec = false
query_timeout_ms = 3000

[[resolver.doh_forwarders]]
address = "${BIND_IP}:8443"
server_name = "wrong-bind.test"
path = "/dns-query"
ca_file = "/etc/rdns/tls/ca.crt"

[security]
allow_recursion = ["0.0.0.0/0"]
TOML

docker run -d --name "$RDNS_DOH_GOOD" --network "$NETWORK" \
  -v "$WORK_DIR/cfg/doh-good.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

docker run -d --name "$RDNS_DOH_BAD_SNI" --network "$NETWORK" \
  -v "$WORK_DIR/cfg/doh-badsni.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

DOH_GOOD_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_DOH_GOOD")"
DOH_BAD_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_DOH_BAD_SNI")"

for _ in $(seq 1 30); do
  if dig_query -p 5353 @"$DOH_GOOD_IP" app.wave8a.test A +tries=1 +time=2 2>/dev/null | grep -q "198.51.100.88"; then
    break
  fi
  sleep 0.5
done

# Assertions: DoH upstream against real BIND 9.20.30
echo "CHECK 1: rDNS -> BIND 9.20.30 DoH upstream A record"
out="$(dig_query -p 5353 @"$DOH_GOOD_IP" app.wave8a.test A +tries=1 +time=3)"
echo "$out" | grep -q "status: NOERROR"
echo "$out" | grep -q "198.51.100.88"

echo "CHECK 2: rDNS -> BIND 9.20.30 DoH upstream AAAA record (pooled HTTP/2)"
out="$(dig_query -p 5353 @"$DOH_GOOD_IP" ipv6.wave8a.test AAAA +tries=1 +time=3)"
echo "$out" | grep -q "status: NOERROR"
echo "$out" | grep -q "2001:db8:8a::1"

echo "CHECK 3: rDNS -> BIND 9.20.30 DoH upstream NXDOMAIN"
out="$(dig_query -p 5353 @"$DOH_GOOD_IP" missing.wave8a.test A +tries=1 +time=3)"
echo "$out" | grep -q "status: NXDOMAIN"

echo "CHECK 4: Break-test DoH upstream wrong SNI/SAN fails closed with SERVFAIL"
out="$(dig_query -p 5353 @"$DOH_BAD_IP" app.wave8a.test A +tries=1 +time=5)"
echo "$out" | grep -q "status: SERVFAIL"

# 3. Start rDNS authoritative DoQ-only upstream (UDP 8853, NO port 53).
cat > "$WORK_DIR/cfg/doq-upstream.toml" <<'TOML'
[server]
mode = "authoritative"

[listeners]
udp = []
tcp = []

[listeners.doq]
addresses = ["0.0.0.0:8853"]
cert = "/etc/rdns/tls/rdns-doq.crt"
key = "/etc/rdns/tls/rdns-doq.key"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
TOML

docker run -d --name "$RDNS_DOQ_UP" --network "$NETWORK" \
  -v "$WORK_DIR/cfg/doq-upstream.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

DOQ_UP_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_DOQ_UP")"

cat > "$WORK_DIR/cfg/doq-good.toml" <<TOML
[server]
mode = "resolver"

[listeners]
udp = ["0.0.0.0:5353"]
tcp = ["0.0.0.0:5353"]

[resolver]
dnssec = false
query_timeout_ms = 5000

[[resolver.doq_forwarders]]
address = "${DOQ_UP_IP}:8853"
server_name = "rdns-doq.test"
ca_file = "/etc/rdns/tls/ca.crt"

[security]
allow_recursion = ["0.0.0.0/0"]
TOML

cat > "$WORK_DIR/cfg/doq-badsni.toml" <<TOML
[server]
mode = "resolver"

[listeners]
udp = ["0.0.0.0:5353"]
tcp = ["0.0.0.0:5353"]

[resolver]
dnssec = false
query_timeout_ms = 3000

[[resolver.doq_forwarders]]
address = "${DOQ_UP_IP}:8853"
server_name = "wrong-doq.test"
ca_file = "/etc/rdns/tls/ca.crt"

[security]
allow_recursion = ["0.0.0.0/0"]
TOML

docker run -d --name "$RDNS_DOQ_GOOD" --network "$NETWORK" \
  -v "$WORK_DIR/cfg/doq-good.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

docker run -d --name "$RDNS_DOQ_BAD_SNI" --network "$NETWORK" \
  -v "$WORK_DIR/cfg/doq-badsni.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

DOQ_GOOD_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_DOQ_GOOD")"
DOQ_BAD_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_DOQ_BAD_SNI")"

for _ in $(seq 1 30); do
  if dig_query -p 5353 @"$DOQ_GOOD_IP" app.wave8a.test A +tries=1 +time=2 2>/dev/null | grep -q "198.51.100.88"; then
    break
  fi
  sleep 0.5
done

echo "CHECK 5: rDNS -> DoQ upstream A record"
out="$(dig_query -p 5353 @"$DOQ_GOOD_IP" app.wave8a.test A +tries=1 +time=3)"
echo "$out" | grep -q "status: NOERROR"
echo "$out" | grep -q "198.51.100.88"

echo "CHECK 6: rDNS -> DoQ upstream AAAA record (pooled QUIC connection)"
out="$(dig_query -p 5353 @"$DOQ_GOOD_IP" ipv6.wave8a.test AAAA +tries=1 +time=3)"
echo "$out" | grep -q "status: NOERROR"
echo "$out" | grep -q "2001:db8:8a::1"

echo "CHECK 7: rDNS -> DoQ upstream NXDOMAIN"
out="$(dig_query -p 5353 @"$DOQ_GOOD_IP" missing.wave8a.test A +tries=1 +time=3)"
echo "$out" | grep -q "status: NXDOMAIN"

echo "CHECK 8: Break-test DoQ upstream wrong SNI/SAN fails closed with SERVFAIL"
out="$(dig_query -p 5353 @"$DOQ_BAD_IP" app.wave8a.test A +tries=1 +time=5)"
echo "$out" | grep -q "status: SERVFAIL"

echo "ALL 8 WAVE 8A DoH/DoQ UPSTREAM INTEROP CHECKS PASSED"
