#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 3:
#   - RFC 8484 DNS-over-HTTPS (DoH) listener: POST + GET application/dns-message,
#     Cache-Control max-age, strict HTTP status handling (400/404/405/413/415),
#     verified with BIND 9.20.30 `dig +https` / `+https-get` AND Python HTTPS client.
#   - RFC 7858 DNS-over-TLS (DoT) upstream forwarding: rDNS resolves recursively
#     exclusively over TLS to pinned Unbound 1.26.2 (no plaintext port 53),
#     including strict PKIX hostname verification negative break-test (SERVFAIL).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0"
UNBOUND_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"

IMAGE="rdns-doh-dot-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-doh-dot-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-doh-dot.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

UNBOUND_DOT="unbound-dot-upstream-$$"
RDNS_GOOD="rdns-doh-dot-good-$$"
RDNS_BAD_SNI="rdns-doh-dot-badsni-$$"
CONTAINERS=("$UNBOUND_DOT" "$RDNS_GOOD" "$RDNS_BAD_SNI")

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

docker network create "$NETWORK" >/dev/null

mkdir -p "$WORK_DIR/tls" "$WORK_DIR/zones" "$WORK_DIR/unbound"
chmod 0755 "$WORK_DIR/tls" "$WORK_DIR/zones" "$WORK_DIR/unbound"

# Generate local test CA + leaf certificates for doh.test and unbound-dot.test.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=rdns Wave3 Local CA" \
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

issue_leaf_cert "doh.test" "doh"
issue_leaf_cert "unbound-dot.test" "unbound-dot"
chmod 0644 "$WORK_DIR/tls/ca.crt"

# 1. Start Unbound 1.26.2 with DoT-only listener on port 853 (no plaintext port 53).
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
    local-data: "upstream-dot.test. 300 IN SOA ns1.upstream-dot.test. hostmaster.upstream-dot.test. 2026121701 3600 900 604800 120"
    local-data: "upstream-dot.test. 300 IN NS ns1.upstream-dot.test."
    local-data: "secret.upstream-dot.test. 180 IN A 198.51.100.42"
    local-data: 'secret.upstream-dot.test. 180 IN TXT "dot-upstream-verified"'
CONF

docker run -d --name "$UNBOUND_DOT" --network "$NETWORK" \
  -v "$WORK_DIR/unbound/unbound.conf:/etc/unbound/unbound.conf:ro" \
  -v "$WORK_DIR/tls:/etc/unbound/tls:ro" \
  --entrypoint unbound "$UNBOUND_IMAGE" -d -c /etc/unbound/unbound.conf >/dev/null

UNBOUND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_DOT")"

# Wait for Unbound DoT port 853.
bind_dig() {
  docker run --rm --network "$NETWORK" --entrypoint dig \
    -v "$WORK_DIR/tls:/tls:ro" "$BIND_IMAGE" "$@"
}

ready=0
for _ in $(seq 1 40); do
  if bind_dig @"$UNBOUND_IP" -p 853 +tls +tls-ca=/tls/ca.crt +tls-hostname=unbound-dot.test +short +time=2 +tries=1 secret.upstream-dot.test. A 2>/dev/null | grep -q "198.51.100.42"; then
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

# 2. Local authoritative zone for rDNS.
cat > "$WORK_DIR/zones/doh-local.test.zone" <<ZONE
\$ORIGIN doh-local.test.
\$TTL 240
@    IN SOA ns1.doh-local.test. hostmaster.doh-local.test. 2026121701 3600 900 604800 120
@    IN NS  ns1.doh-local.test.
ns1  IN A   192.0.2.53
www  IN A   192.0.2.84
wide IN TXT "$(printf 'w%.0s' {1..200})" "$(printf 'x%.0s' {1..200})" "$(printf 'w%.0s' {1..200})" "$(printf 'x%.0s' {1..200})" "$(printf 'w%.0s' {1..200})" "$(printf 'x%.0s' {1..200})" "$(printf 'w%.0s' {1..200})" "$(printf 'x%.0s' {1..200})"
ZONE

write_rdns_cfg() {
  local path="$1"
  local sni="$2"
  cat > "$path" <<CONFIG
[server]
mode = "both"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[listeners.doh]
addresses = ["0.0.0.0:8443"]
cert = "/etc/rdns/tls/doh.crt"
key = "/etc/rdns/tls/doh.key"
path = "/dns-query"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"

[resolver]
dnssec = false
qname_minimization = false

[[resolver.dot_forwarders]]
address = "${UNBOUND_IP}:853"
server_name = "${sni}"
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
}

write_rdns_cfg "$WORK_DIR/rdns-good.toml" "unbound-dot.test"
write_rdns_cfg "$WORK_DIR/rdns-badsni.toml" "wrong-hostname.test"

docker run -d --name "$RDNS_GOOD" --network "$NETWORK" \
  -p 127.0.0.1::8443 \
  -v "$WORK_DIR/rdns-good.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

docker run -d --name "$RDNS_BAD_SNI" --network "$NETWORK" \
  -v "$WORK_DIR/rdns-badsni.toml:/etc/rdns/rdns.toml:ro" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" \
  -v "$WORK_DIR/tls:/etc/rdns/tls:ro" \
  "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null

RDNS_GOOD_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_GOOD")"
RDNS_BAD_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_BAD_SNI")"
DOH_HOST_PORT="$(docker port "$RDNS_GOOD" 8443/tcp | awk -F: 'NR==1 {print $NF}')"

# Wait for both rDNS instances.
for ip in "$RDNS_GOOD_IP" "$RDNS_BAD_IP"; do
  ready=0
  for _ in $(seq 1 40); do
    if bind_dig @"$ip" -p 1053 +short +time=2 +tries=1 www.doh-local.test. A 2>/dev/null | grep -q "192.0.2.84"; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if (( ready == 0 )); then
    echo "Timed out waiting for rDNS at $ip" >&2
    exit 1
  fi
done

# 3. End-to-end DoT upstream forwarding via UDP/TCP -> rDNS -> DoT (port 853) -> Unbound 1.26.2.
dot_a="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +time=5 +tries=1 secret.upstream-dot.test. A 2>&1)"
echo "$dot_a" | grep -q "status: NOERROR" || { echo "DoT upstream A failed: $dot_a" >&2; exit 1; }
echo "$dot_a" | grep -q "198.51.100.42" || { echo "DoT upstream A wrong answer: $dot_a" >&2; exit 1; }
echo "PASS dot_upstream_a_verified"

dot_txt="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +time=5 +tries=1 secret.upstream-dot.test. TXT 2>&1)"
echo "$dot_txt" | grep -q "dot-upstream-verified" || { echo "DoT upstream TXT failed: $dot_txt" >&2; exit 1; }
echo "PASS dot_upstream_txt_verified"

# Queries share one connection (RFC 7858 §3.4), and the resolver opens a new
# one when the upstream has been restarted.
dot_connections() {
  # 0355 is port 853, 01 is ESTABLISHED.
  docker exec "$RDNS_GOOD" cat /proc/net/tcp | awk '$3 ~ /:0355$/ && $4 == "01"' | wc -l
}
pids=()
for i in $(seq 1 8); do
  bind_dig @"$RDNS_GOOD_IP" -p 1053 +time=5 +tries=1 "q$i.upstream-dot.test." A \
    > "$WORK_DIR/pipelined-$i.out" 2>&1 &
  pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done
for i in $(seq 1 8); do
  grep -Eq "status: (NOERROR|NXDOMAIN)" "$WORK_DIR/pipelined-$i.out" || { cat "$WORK_DIR/pipelined-$i.out" >&2; exit 1; }
done
connections="$(dot_connections)"
[[ "$connections" == 1 ]] || { echo "expected one DoT connection to Unbound, found $connections" >&2; exit 1; }
echo "PASS dot_upstream_queries_share_one_connection"

docker restart -t 1 "$UNBOUND_DOT" >/dev/null
for _ in $(seq 1 40); do
  bind_dig @"$UNBOUND_IP" -p 853 +tls +tls-ca=/tls/ca.crt +tls-hostname=unbound-dot.test +short +time=2 +tries=1 secret.upstream-dot.test. A 2>/dev/null | grep -q "198.51.100.42" && break
  sleep 0.25
done
after_restart="$(bind_dig @"$RDNS_GOOD_IP" -p 1053 +time=5 +tries=1 after-restart.upstream-dot.test. A 2>&1)"
echo "$after_restart" | grep -Eq "status: (NOERROR|NXDOMAIN)" || { echo "query after an upstream restart failed: $after_restart" >&2; exit 1; }
echo "PASS dot_upstream_reconnects_after_restart"

# 4. Negative break-test: wrong SNI/hostname on DoT upstream MUST fail closed (SERVFAIL).
bad_sni_out="$(bind_dig @"$RDNS_BAD_IP" -p 1053 +time=5 +tries=1 secret.upstream-dot.test. A 2>&1)"
echo "$bad_sni_out" | grep -q "status: SERVFAIL" || { echo "BREAK-TEST FAILED: wrong DoT upstream SNI did not fail closed with SERVFAIL: $bad_sni_out" >&2; exit 1; }
echo "PASS dot_upstream_wrong_sni_fail_closed_servfail"

# 5. RFC 8484 DoH listener (HTTP/1.1 over TLS, ALPN http/1.1):
#    - Authoritative POST + GET (AA=1, exact A RDATA, Content-Type, Cache-Control max-age)
#    - End-to-end DoH -> rDNS -> DoT upstream -> Unbound 1.26.2 (198.51.100.42)
#    - Keep-alive connection reuse across multiple queries
#    - Negative HTTP status codes (400/404/405/413/415)
python3 - "$DOH_HOST_PORT" "$WORK_DIR/tls/ca.crt" <<'PY'
import base64
import http.client
import socket
import ssl
import struct
import sys

port = int(sys.argv[1])
ca_file = sys.argv[2]

def build_query(name: str, qtype: int = 1, qid: int = 0x1234, opt: bytes = b"") -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1 if opt else 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1) + opt

def make_conn() -> http.client.HTTPSConnection:
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.set_alpn_protocols(["http/1.1"])
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname="doh.test")
    assert tls_sock.selected_alpn_protocol() == "http/1.1", f"unexpected ALPN: {tls_sock.selected_alpn_protocol()!r}"
    conn.sock = tls_sock
    return conn

wire_auth = build_query("www.doh-local.test.", 1, 0x1234)
wire_dot = build_query("secret.upstream-dot.test.", 1, 0x5678)

# POST 200 authoritative + Content-Type + Cache-Control max-age + AA=1 + exact IPv4 bytes (192.0.2.84)
conn = make_conn()
conn.request("POST", "/dns-query", body=wire_auth, headers={
    "Host": "doh.test",
    "Content-Type": "application/dns-message",
    "Accept": "application/dns-message",
})
resp = conn.getresponse()
body = resp.read()
assert resp.status == 200, f"POST expected 200, got {resp.status}"
assert resp.getheader("Content-Type", "").startswith("application/dns-message"), f"bad Content-Type: {resp.getheader('Content-Type')}"
cc = resp.getheader("Cache-Control", "")
assert "max-age=" in cc, f"RFC 8484 §5.1 Cache-Control max-age missing: {cc!r}"
assert len(body) >= 12 and (body[3] & 0x0F) == 0, f"unexpected DNS RCODE in DoH POST body: {body[:12]!r}"
assert (body[2] & 0x04) != 0, "expected AA=1 on authoritative DoH POST response"
assert socket.inet_aton("192.0.2.84") in body, "expected 192.0.2.84 RDATA in DoH POST response"
print(f"PASS doh_http_post_authoritative Cache-Control={cc}")

# Reuse the SAME TLS/HTTP/1.1 connection (keep-alive) for end-to-end DoH -> DoT -> Unbound!
conn.request("POST", "/dns-query", body=wire_dot, headers={
    "Host": "doh.test",
    "Content-Type": "application/dns-message",
    "Accept": "application/dns-message",
})
resp2 = conn.getresponse()
body2 = resp2.read()
conn.close()
assert resp2.status == 200, f"keep-alive DoH->DoT POST expected 200, got {resp2.status}"
assert len(body2) >= 12 and (body2[3] & 0x0F) == 0, f"unexpected DNS RCODE in DoH->DoT response: {body2[:12]!r}"
assert socket.inet_aton("198.51.100.42") in body2, "expected 198.51.100.42 RDATA from Unbound DoT upstream"
print("PASS doh_keepalive_end_to_end_to_dot_upstream")

# GET 200 with base64url-no-pad
b64 = base64.urlsafe_b64encode(wire_auth).decode().rstrip("=")
conn = make_conn()
conn.request("GET", f"/dns-query?dns={b64}", headers={"Host": "doh.test", "Accept": "application/dns-message"})
resp = conn.getresponse()
body = resp.read()
conn.close()
assert resp.status == 200, f"GET expected 200, got {resp.status}"
assert resp.getheader("Content-Type", "").startswith("application/dns-message")
assert "max-age=" in resp.getheader("Cache-Control", "")
assert socket.inet_aton("192.0.2.84") in body, "expected 192.0.2.84 RDATA in DoH GET response"
print("PASS doh_http_get_authoritative")

# RFC 8484 §5.1: a negative answer is fresh for the SOA MINIMUM (120) at most,
# also when it comes from the upstream.
def post(wire: bytes):
    conn = make_conn()
    conn.request("POST", "/dns-query", body=wire, headers={"Host": "doh.test", "Content-Type": "application/dns-message"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    assert resp.status == 200, f"POST expected 200, got {resp.status}"
    return body, resp.getheader("Cache-Control", "")

body, cc = post(build_query("missing.upstream-dot.test."))
assert body[3] & 0x0F == 3, f"expected NXDOMAIN, got {body[:12]!r}"
max_age = int(cc.removeprefix("max-age="))
assert 0 < max_age <= 120, f"negative answer is fresh for longer than MINIMUM: {cc!r}"
print(f"PASS doh_negative_freshness_bounded_by_soa_minimum Cache-Control={cc}")

# RFC 8484 §6 and §10: the EDNS payload size (512) and edns-tcp-keepalive (with
# data, which RFC 7828 forbids) do not matter; a cookie answer is private.
options = struct.pack("!HHH", 11, 2, 100) + struct.pack("!HH", 10, 8) + b"\x01" * 8
opt = b"\x00" + struct.pack("!HHIH", 41, 512, 0, len(options)) + options
body, cc = post(build_query("wide.doh-local.test.", 16, 0, opt))
assert body[3] & 0x0F == 0 and not body[2] & 0x02 and len(body) > 1600, f"unexpected answer of {len(body)} bytes: {body[:12]!r}"
assert cc == "private, max-age=240", f"unexpected Cache-Control: {cc!r}"
print("PASS doh_ignores_edns_payload_size_and_keepalive")

# 404 wrong path
conn = make_conn()
conn.request("GET", "/not-dns-query", headers={"Host": "doh.test"})
resp = conn.getresponse(); resp.read(); conn.close()
assert resp.status == 404, f"wrong path expected 404, got {resp.status}"

# 405 wrong method
conn = make_conn()
conn.request("PUT", "/dns-query", body=wire_auth, headers={"Host": "doh.test", "Content-Type": "application/dns-message"})
resp = conn.getresponse(); resp.read(); conn.close()
assert resp.status == 405, f"PUT expected 405, got {resp.status}"

# 415 wrong Content-Type
conn = make_conn()
conn.request("POST", "/dns-query", body=wire_auth, headers={"Host": "doh.test", "Content-Type": "text/plain"})
resp = conn.getresponse(); resp.read(); conn.close()
assert resp.status == 415, f"wrong Content-Type expected 415, got {resp.status}"

# 400 invalid base64url on GET
conn = make_conn()
conn.request("GET", "/dns-query?dns=!!!not-base64!!!", headers={"Host": "doh.test"})
resp = conn.getresponse(); resp.read(); conn.close()
assert resp.status == 400, f"invalid base64 expected 400, got {resp.status}"

# 413 oversized POST (> 65535 bytes)
conn = make_conn()
conn.request("POST", "/dns-query", body=b"\x00" * 65536, headers={"Host": "doh.test", "Content-Type": "application/dns-message"})
resp = conn.getresponse(); resp.read(); conn.close()
assert resp.status == 413, f"oversized POST expected 413, got {resp.status}"

print("PASS doh_http_negative_status_codes (400/404/405/413/415)")
PY

# 6. RFC 8484 DoH over HTTP/2 (ALPN h2) verified with pinned BIND 9.20.30 dig:
#    - +https=/dns-query (HTTP/2 POST) authoritative + end-to-end DoH -> DoT -> Unbound 1.26.2
#    - +https-get=/dns-query (HTTP/2 GET) authoritative + end-to-end DoH -> DoT -> Unbound 1.26.2
for mode in "+https=/dns-query" "+https-get=/dns-query"; do
  h2_auth="$(bind_dig @"$RDNS_GOOD_IP" -p 8443 "$mode" +tls-ca=/tls/ca.crt +tls-hostname=doh.test +time=5 +tries=1 www.doh-local.test. A 2>&1)"
  echo "$h2_auth" | grep -q "status: NOERROR" || { echo "BIND dig $mode auth failed: $h2_auth" >&2; exit 1; }
  echo "$h2_auth" | grep -qE "flags:.* aa[; ]" || { echo "BIND dig $mode auth missing AA flag: $h2_auth" >&2; exit 1; }
  echo "$h2_auth" | grep -q "192.0.2.84" || { echo "BIND dig $mode auth wrong answer: $h2_auth" >&2; exit 1; }

  h2_dot="$(bind_dig @"$RDNS_GOOD_IP" -p 8443 "$mode" +tls-ca=/tls/ca.crt +tls-hostname=doh.test +time=5 +tries=1 secret.upstream-dot.test. A 2>&1)"
  echo "$h2_dot" | grep -q "status: NOERROR" || { echo "BIND dig $mode DoH->DoT failed: $h2_dot" >&2; exit 1; }
  echo "$h2_dot" | grep -q "198.51.100.42" || { echo "BIND dig $mode DoH->DoT wrong answer: $h2_dot" >&2; exit 1; }

  echo "PASS doh_http2_bind_dig mode=$mode"
done

echo "PASS doh-and-dot-upstream-interop (RFC 8484 DoH HTTP/2 h2 + HTTP/1.1 + RFC 7858 DoT upstream verified with Unbound 1.26.2 + BIND 9.20.30)"
