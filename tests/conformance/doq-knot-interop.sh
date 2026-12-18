#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 7A:
#   - RFC 9250 DNS-over-QUIC (DoQ) listener (ALPN "doq", TLS 1.3, 2-octet
#     length-prefixed bidirectional streams, zero-RTT disabled, hot cert reload)
#     verified with pinned CZ.NIC Knot DNS 3.6.3 `kdig +quic` against:
#       1. Authoritative A / TXT / NXDOMAIN queries (AA=1)
#       2. End-to-end DoQ -> rDNS -> RFC 7858 DoT -> pinned Unbound 1.26.2
#       3. Negative break-test: wrong TLS hostname MUST fail closed
#       4. Live SIGHUP certificate rotation without restarting rDNS

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KNOT_IMAGE="cznic/knot@sha256:6cba878086fbf555ab19cfd3eed4991caf2521373c23fee495e33550e7ffb775"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0"
UNBOUND_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"

IMAGE="rdns-doq-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-doq-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-doq.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

UNBOUND_DOT="unbound-doq-upstream-$$"
RDNS_DOQ="rdns-doq-server-$$"
CONTAINERS=("$UNBOUND_DOT" "$RDNS_DOQ")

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

UNBOUND_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
if [[ "$UNBOUND_REPO_DIGESTS" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
  echo "Cached Unbound image digest does not match pinned digest" >&2
  echo "expected=$UNBOUND_IMAGE_DIGEST actual=$UNBOUND_REPO_DIGESTS" >&2
  exit 1
fi

if (( OWN_IMAGE == 1 )); then
  docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null
fi

docker network create --internal "$NETWORK" >/dev/null

mkdir -p "$WORK_DIR/tls" "$WORK_DIR/zones" "$WORK_DIR/unbound"
chmod 0755 "$WORK_DIR/tls" "$WORK_DIR/zones" "$WORK_DIR/unbound"

# Generate local test CA + leaf certificates for doq.test and unbound-dot.test.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=rdns Wave7A DoQ Local CA" \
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

issue_leaf_cert "doq.test" "doq"
issue_leaf_cert "unbound-dot.test" "unbound-dot"
chmod 0644 "$WORK_DIR/tls/ca.crt"

# 1. Start Unbound 1.26.2 with DoT-only listener on port 853.
cat > "$WORK_DIR/unbound/unbound.conf" <<'CONF'
server:
    interface: 0.0.0.0@853
    tls-port: 853
    tls-service-key: "/etc/unbound/tls/unbound-dot.key"
    tls-service-pem: "/etc/unbound/tls/unbound-dot.crt"
    access-control: 0.0.0.0/0 allow
    do-ip4: yes
    do-ip6: no
    do-udp: no
    do-tcp: yes
    use-syslog: no
    logfile: ""
    verbosity: 1
    chroot: ""
    username: ""
    local-zone: "upstream-dot.test." static
    local-data: "upstream-dot.test. 300 IN SOA ns1.upstream-dot.test. hostmaster.upstream-dot.test. 2026121801 3600 900 604800 120"
    local-data: "upstream-dot.test. 300 IN NS ns1.upstream-dot.test."
    local-data: "secret.upstream-dot.test. 180 IN A 198.51.100.42"
    local-data: 'secret.upstream-dot.test. 180 IN TXT "dot-upstream-verified"'
CONF

docker run -d --name "$UNBOUND_DOT" --network "$NETWORK" \
  -v "$WORK_DIR/unbound/unbound.conf:/etc/unbound/unbound.conf:ro" \
  -v "$WORK_DIR/tls:/etc/unbound/tls:ro" \
  --entrypoint unbound "$UNBOUND_IMAGE" -d -c /etc/unbound/unbound.conf >/dev/null

UNBOUND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_DOT")"

knot_kdig() {
  docker run --rm --network "$NETWORK" --entrypoint kdig \
    -v "$WORK_DIR/tls:/tls:ro" "$KNOT_IMAGE" "$@"
}

ready=0
for _ in $(seq 1 40); do
  if knot_kdig @"$UNBOUND_IP" -p 853 +tls +tls-ca=/tls/ca.crt +tls-hostname=unbound-dot.test +short +time=2 +retry=0 secret.upstream-dot.test. A 2>/dev/null | grep -q "198.51.100.42"; then
    ready=1
    break
  fi
  sleep 0.25
done
if (( ready == 0 )); then
  echo "Timed out waiting for Unbound DoT listener" >&2
  exit 1
fi
echo "PASS unbound_dot_upstream_ready"

# 2. Local authoritative zone + rDNS config with [listeners.doq] on UDP 853.
cat > "$WORK_DIR/zones/doq-local.test.zone" <<'ZONE'
$ORIGIN doq-local.test.
$TTL 240
@    IN SOA ns1.doq-local.test. hostmaster.doq-local.test. 2026121801 3600 900 604800 120
@    IN NS  ns1.doq-local.test.
ns1  IN A   192.0.2.53
www  IN A   192.0.2.92
www  IN TXT "doq-rfc9250-verified"
ZONE

cat > "$WORK_DIR/rdns.toml" <<CONFIG
[server]
mode = "both"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[listeners.doq]
addresses = ["0.0.0.0:853"]
cert = "/etc/rdns/tls/doq.crt"
key = "/etc/rdns/tls/doq.key"
max_concurrent_streams = 64
idle_timeout_secs = 30

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"

[resolver]
dnssec = false
qname_minimization = false

[[resolver.dot_forwarders]]
address = "${UNBOUND_IP}:853"
server_name = "unbound-dot.test"
ca_file = "/etc/rdns/tls/ca.crt"

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0
allow_recursion = ["0.0.0.0/0", "::/0"]

[logging]
level = "info"
format = "json"
CONFIG

docker run -d --name "$RDNS_DOQ" --network "$NETWORK" \
  -v "$WORK_DIR/rdns.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

RDNS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_DOQ")"

ready=0
for _ in $(seq 1 40); do
  if knot_kdig @"$RDNS_IP" -p 853 +quic +tls-ca=/tls/ca.crt +tls-hostname=doq.test +short +time=2 +retry=0 www.doq-local.test. A 2>/dev/null | grep -q "192.0.2.92"; then
    ready=1
    break
  fi
  sleep 0.25
done
if (( ready == 0 )); then
  echo "Timed out waiting for rDNS DoQ listener at $RDNS_IP:853" >&2
  exit 1
fi
echo "PASS rdns_doq_listener_ready"

# 3. Authoritative A, TXT, and NXDOMAIN over DoQ (RFC 9250).
doq_a="$(knot_kdig @"$RDNS_IP" -p 853 +quic +tls-ca=/tls/ca.crt +tls-hostname=doq.test +time=5 +retry=0 www.doq-local.test. A 2>&1)"
echo "$doq_a" | grep -q "status: NOERROR" || { echo "DoQ auth A failed: $doq_a" >&2; exit 1; }
echo "$doq_a" | grep -qiE "flags:.* aa[; ]" || { echo "DoQ auth A missing AA flag: $doq_a" >&2; exit 1; }
echo "$doq_a" | grep -q "192.0.2.92" || { echo "DoQ auth A wrong answer: $doq_a" >&2; exit 1; }
echo "PASS doq_authoritative_a_verified"

doq_txt="$(knot_kdig @"$RDNS_IP" -p 853 +quic +tls-ca=/tls/ca.crt +tls-hostname=doq.test +time=5 +retry=0 www.doq-local.test. TXT 2>&1)"
echo "$doq_txt" | grep -q "doq-rfc9250-verified" || { echo "DoQ auth TXT failed: $doq_txt" >&2; exit 1; }
echo "PASS doq_authoritative_txt_verified"

doq_nxd="$(knot_kdig @"$RDNS_IP" -p 853 +quic +tls-ca=/tls/ca.crt +tls-hostname=doq.test +time=5 +retry=0 missing.doq-local.test. A 2>&1)"
echo "$doq_nxd" | grep -q "status: NXDOMAIN" || { echo "DoQ auth NXDOMAIN failed: $doq_nxd" >&2; exit 1; }
echo "PASS doq_authoritative_nxdomain_verified"

# 4. End-to-end DoQ -> rDNS -> DoT (port 853) -> Unbound 1.26.2.
doq_dot_a="$(knot_kdig @"$RDNS_IP" -p 853 +quic +tls-ca=/tls/ca.crt +tls-hostname=doq.test +time=5 +retry=0 secret.upstream-dot.test. A 2>&1)"
echo "$doq_dot_a" | grep -q "status: NOERROR" || { echo "DoQ->DoT A failed: $doq_dot_a" >&2; exit 1; }
echo "$doq_dot_a" | grep -q "198.51.100.42" || { echo "DoQ->DoT A wrong answer: $doq_dot_a" >&2; exit 1; }
echo "PASS doq_end_to_end_to_dot_upstream_verified"

# 5. Negative break-test: wrong TLS hostname MUST fail closed.
set +e
bad_host="$(knot_kdig @"$RDNS_IP" -p 853 +quic +tls-ca=/tls/ca.crt +tls-hostname=wrong-host.test +time=3 +retry=0 www.doq-local.test. A 2>&1)"
bad_rc=$?
set -e
if (( bad_rc == 0 )) && echo "$bad_host" | grep -q "192.0.2.92"; then
  echo "BREAK-TEST FAILED: kdig +quic accepted wrong hostname: $bad_host" >&2
  exit 1
fi
echo "PASS doq_wrong_hostname_rejected"

# 6. Hot certificate reload via SIGHUP: issue new cert with SAN doq-reloaded.test,
#    overwrite cert/key, send SIGHUP, and verify kdig +quic authenticates the new SAN.
issue_leaf_cert "doq-reloaded.test" "doq-next"
mv "$WORK_DIR/tls/doq-next.crt" "$WORK_DIR/tls/doq.crt"
mv "$WORK_DIR/tls/doq-next.key" "$WORK_DIR/tls/doq.key"
docker kill --signal=HUP "$RDNS_DOQ" >/dev/null

reloaded=0
for _ in $(seq 1 20); do
  if knot_kdig @"$RDNS_IP" -p 853 +quic +tls-ca=/tls/ca.crt +tls-hostname=doq-reloaded.test +short +time=2 +retry=0 www.doq-local.test. A 2>/dev/null | grep -q "192.0.2.92"; then
    reloaded=1
    break
  fi
  sleep 0.25
done
if (( reloaded == 0 )); then
  echo "DoQ hot TLS certificate reload via SIGHUP did not take effect" >&2
  exit 1
fi
echo "PASS doq_hot_cert_reload_sighup_verified"

echo "PASS doq-knot-interop (RFC 9250 DoQ listener + hot cert reload + DoT upstream verified with Knot DNS 3.6.3 kdig + Unbound 1.26.2)"
