#!/usr/bin/env bash
set -Eeuo pipefail

# Offline DNS-over-TLS interoperability check. Build a short-lived local CA,
# run the real server on a dedicated local bridge, and validate TLS peer
# identity plus DNS-over-TCP framing and response semantics with Python stdlib.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="${RDNS_PREBUILT_IMAGE:-rdns-dot-conformance:$$}"
UNBOUND_VERSION="${RDNS_UNBOUND_VERSION:-1.26.2}"
case "$UNBOUND_VERSION" in
  1.26.1)
    UNBOUND_IMAGE="madnuttah/unbound:1.26.1-0"
    UNBOUND_IMAGE_DIGEST="sha256:112a6cb171515457bd37ad43cd033044401f383d720e9c525d2982c9e16af5f3"
    ;;
  1.26.2)
    UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0"
    UNBOUND_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
    ;;
  *) echo "RDNS_UNBOUND_VERSION must be 1.26.1 or 1.26.2" >&2; exit 2 ;;
esac
NETWORK="rdns-dot-conformance-$$"
CONTAINER="rdns-dot-conformance-$$"
UNBOUND_CONTAINER="${CONTAINER}-unbound"
UNBOUND_BAD_CA_CONTAINER="${CONTAINER}-unbound-bad-ca"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dot-conformance.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
DOT_TLS_VERSION="${RDNS_DOT_TLS_VERSION:-auto}"
case "$DOT_TLS_VERSION" in
  auto|1.2|1.3) ;;
  *) echo "RDNS_DOT_TLS_VERSION must be auto, 1.2, or 1.3" >&2; exit 2 ;;
esac

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker inspect --format 'container_state={{.State.Status}} exit_code={{.State.ExitCode}}' "$CONTAINER" 2>/dev/null || true
    docker inspect --format 'unbound_state={{.State.Status}} exit_code={{.State.ExitCode}}' "$UNBOUND_CONTAINER" 2>/dev/null || true
    docker inspect --format 'unbound_bad_ca_state={{.State.Status}} exit_code={{.State.ExitCode}}' "$UNBOUND_BAD_CA_CONTAINER" 2>/dev/null || true
    docker logs "$CONTAINER" 2>/dev/null || true
    docker logs "$UNBOUND_CONTAINER" 2>/dev/null || true
    docker logs "$UNBOUND_BAD_CA_CONTAINER" 2>/dev/null || true
  fi
  docker rm -f "$UNBOUND_BAD_CA_CONTAINER" "$UNBOUND_CONTAINER" "$CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

UNBOUND_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
if [[ "$UNBOUND_REPO_DIGESTS" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
  echo "Cached Unbound image digest does not match the pinned test image" >&2
  echo "expected=$UNBOUND_IMAGE_DIGEST actual=$UNBOUND_REPO_DIGESTS" >&2
  exit 1
fi

mkdir -p "$WORK_DIR/zones"
chmod 755 "$WORK_DIR"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=rdns local DoT conformance CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -addext "authorityKeyIdentifier=keyid:always,issuer" \
  -keyout "$WORK_DIR/ca.key" -out "$WORK_DIR/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes \
  -subj "/CN=dot.test" \
  -keyout "$WORK_DIR/server.key" -out "$WORK_DIR/server.csr" >/dev/null 2>&1
cat > "$WORK_DIR/server.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:dot.test
EXT
openssl x509 -req -in "$WORK_DIR/server.csr" \
  -CA "$WORK_DIR/ca.crt" -CAkey "$WORK_DIR/ca.key" -CAcreateserial \
  -days 1 -extfile "$WORK_DIR/server.ext" \
  -out "$WORK_DIR/server.crt" >/dev/null 2>&1

cat > "$WORK_DIR/zones/dot-interop.zone" <<'ZONE'
$ORIGIN dot-interop.
$TTL 300
@ IN SOA ns.dot-interop. hostmaster.dot-interop. 2026102701 3600 900 604800 300
@ IN NS ns.dot-interop.
ns IN A 192.0.2.53
www IN A 192.0.2.80
ZONE

python3 - "$WORK_DIR/zones/test.zone" <<'PY'
from pathlib import Path
import sys

zone = [
    "$ORIGIN test.", "$TTL 60",
    "@ IN SOA ns.test. hostmaster.test. 2026103001 3600 900 604800 60",
    "@ IN NS ns.test.", "ns IN A 192.0.2.53",
]
for index in range(245):
    length = 87 if index == 244 else 255
    value = f"{index:03d}" + "x" * (length - 3)
    zone.append(f'auth-a IN TXT "{value}"')
Path(sys.argv[1]).write_text("\n".join(zone) + "\n")
PY

cat > "$WORK_DIR/rdns.toml" <<'CONFIG'
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/tmp/rdns-dot-conformance.pid"
[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]
[listeners.tls]
addresses = ["0.0.0.0:1853"]
cert = "/work/server.crt"
key = "/work/server.key"
[authoritative]
source = "zone-files"
directory = "/work/zones"
[control]
socket = "/tmp/rdns-dot-conformance.sock"
[security]
sandbox = false
CONFIG

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "openssl_version=$(openssl version | head -1)"
echo "python_version=$(python3 --version 2>&1)"
echo "unbound_version=$UNBOUND_VERSION"
echo "unbound_image=$UNBOUND_IMAGE@$UNBOUND_IMAGE_DIGEST"
echo "dot_tls_profile=$DOT_TLS_VERSION"

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  docker build -t "$IMAGE" "$ROOT_DIR"
fi
docker network create "$NETWORK" >/dev/null
HOST_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
docker run -d --name "$CONTAINER" --network "$NETWORK" \
  -p "127.0.0.1:${HOST_PORT}:1853" -v "$WORK_DIR:/work:ro" --user 0 \
  "$IMAGE" --config /work/rdns.toml >/dev/null
python3 - "$WORK_DIR/ca.crt" "$HOST_PORT" <<'PY'
import os
import socket
import ssl
import struct
import sys
import time

CA_FILE = sys.argv[1]
PORT = int(sys.argv[2])
TLS_PROFILE = os.environ.get("RDNS_DOT_TLS_VERSION", "auto")

def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii")
                    for label in name.rstrip(".").split(".")) + b"\0"

def query(name, qtype=1, *, opt_version=0, malformed_opt=False, with_opt=False):
    ident = 0xD07A
    flags = 0x0100
    question = encode_name(name) + struct.pack("!HH", qtype, 1)
    additional = b""
    arcount = 0
    if opt_version or malformed_opt or with_opt:
        rdata = b"\x00\x0a\x00" if malformed_opt else b""
        ttl = (opt_version & 0xff) << 16
        additional = b"\0" + struct.pack("!HHIH", 41, 1232, ttl, len(rdata)) + rdata
        arcount = 1
    header = struct.pack("!HHHHHH", ident, flags, 1, 0, 0, arcount)
    return ident, header + question + additional

def recv_exact(stream, length):
    chunks = bytearray()
    while len(chunks) < length:
        block = stream.recv(length - len(chunks))
        if not block:
            raise AssertionError(f"TLS stream ended after {len(chunks)} of {length} bytes")
        chunks.extend(block)
    return bytes(chunks)

def connect_tls():
    raw = socket.create_connection(("127.0.0.1", PORT), timeout=2)
    return context.wrap_socket(raw, server_hostname="dot.test")

def exchange(stream, name, qtype=1, **kwargs):
    ident, wire = query(name, qtype, **kwargs)
    return exchange_wire(stream, ident, wire)

def exchange_wire(stream, ident, wire):
    stream.sendall(struct.pack("!H", len(wire)) + wire)
    response_length = struct.unpack("!H", recv_exact(stream, 2))[0]
    response = recv_exact(stream, response_length)
    rid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", response[:12])
    assert rid == ident, f"transaction ID mismatch: {rid:#x} != {ident:#x}"
    assert flags & 0x8000, "response QR bit is not set"
    assert qd == 1, f"expected echoed question, got QDCOUNT={qd}"
    return response, (flags, qd, an, ns, ar)

def decode_name(wire, offset):
    labels = []
    cursor = offset
    resume = None
    seen = set()
    while True:
        if cursor >= len(wire):
            raise AssertionError("truncated DNS name")
        length = wire[cursor]
        if length & 0xc0 == 0xc0:
            if cursor + 1 >= len(wire):
                raise AssertionError("truncated DNS compression pointer")
            target = ((length & 0x3f) << 8) | wire[cursor + 1]
            if target in seen or target >= len(wire):
                raise AssertionError("invalid or cyclic DNS compression pointer")
            seen.add(target)
            if resume is None:
                resume = cursor + 2
            cursor = target
            continue
        if length & 0xc0 or cursor + 1 + length > len(wire):
            raise AssertionError("invalid or truncated DNS label")
        cursor += 1
        if length == 0:
            return ".".join(labels).lower() + ".", resume or cursor
        labels.append(wire[cursor:cursor + length].decode("ascii"))
        cursor += length

def answer_txt_records(wire):
    _, _, qdcount, ancount, nscount, arcount = struct.unpack_from("!6H", wire)
    offset = 12
    qname, offset = decode_name(wire, offset)
    offset += 4
    answer_texts = []
    for section, count in enumerate((ancount, nscount, arcount)):
        for _ in range(count):
            owner, offset = decode_name(wire, offset)
            rtype, rclass, _, rdlength = struct.unpack_from("!HHIH", wire, offset)
            offset += 10
            rdata = wire[offset:offset + rdlength]
            if len(rdata) != rdlength:
                raise AssertionError("truncated DNS RDATA")
            if section == 0:
                if owner != qname or rtype != 16 or rclass != 1:
                    raise AssertionError("unexpected TXT answer owner/type/class")
                cursor = 0
                strings = []
                while cursor < len(rdata):
                    length = rdata[cursor]
                    cursor += 1
                    strings.append(rdata[cursor:cursor + length])
                    cursor += length
                if cursor != len(rdata) or len(strings) != 1:
                    raise AssertionError("malformed TXT RDATA")
                answer_texts.append(strings[0])
            offset += rdlength
    if qdcount != 1 or offset != len(wire):
        raise AssertionError("unexpected question count or trailing DNS bytes")
    return answer_texts

context = ssl.create_default_context(cafile=CA_FILE)
if TLS_PROFILE == "1.2":
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
elif TLS_PROFILE == "1.3":
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
else:
    context.minimum_version = ssl.TLSVersion.TLSv1_2

last_error = None
for _ in range(40):
    try:
        raw = socket.create_connection(("127.0.0.1", PORT), timeout=1)
        stream = context.wrap_socket(raw, server_hostname="dot.test")
        break
    except (OSError, ssl.SSLError) as exc:
        last_error = exc
        time.sleep(0.25)
else:
    raise SystemExit(f"DoT listener did not become ready: {last_error}")

# Break test: a trusted CA must still reject a name not present in the SAN.
try:
    with socket.create_connection(("127.0.0.1", PORT), timeout=2) as raw:
        with context.wrap_socket(raw, server_hostname="wrong.test"):
            raise AssertionError("TLS accepted a server name absent from the certificate SAN")
except ssl.SSLCertVerificationError:
    pass

with stream:
    negotiated_tls_version = stream.version()
    assert negotiated_tls_version in ("TLSv1.2", "TLSv1.3"), negotiated_tls_version
    if TLS_PROFILE != "auto":
        assert negotiated_tls_version == f"TLSv{TLS_PROFILE}", (
            f"requested TLS {TLS_PROFILE}, negotiated {negotiated_tls_version}"
        )

    response, (flags, _, answers, _, _) = exchange(stream, "www.dot-interop")
    assert flags & 0x000f == 0, f"A query failed: rcode={flags & 0xf}"
    assert flags & 0x0400, "authoritative answer lacks AA"
    assert answers == 1, f"expected one A answer, got {answers}"

    response, (flags, _, answers, authority, _) = exchange(stream, "missing.dot-interop")
    assert flags & 0x000f == 3, f"expected NXDOMAIN, got rcode={flags & 0xf}"
    assert answers == 0 and authority >= 1, "NXDOMAIN must include the zone SOA"

    response, (flags, _, answers, _, additional) = exchange(
        stream, "www.dot-interop", malformed_opt=True
    )
    assert flags & 0x000f == 1, f"malformed OPT must get FORMERR, got {flags & 0xf}"
    assert answers == 0 and additional == 1, "FORMERR must carry OPT and no answer"

    # RFC 7858 uses RFC 1035's full two-octet DNS message length field.
    ident = 0xD07B
    question = encode_name("www.dot-interop") + struct.pack("!HH", 1, 1)
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    opt_prefix = b"\0" + struct.pack("!HHIH", 41, 4096, 0, 0)
    option_length = 0xffff - len(header) - len(question) - len(opt_prefix)
    option_payload_length = option_length - 4
    option = struct.pack("!HH", 65000, option_payload_length) + bytes(option_payload_length)
    opt = b"\0" + struct.pack("!HHIH", 41, 4096, 0, len(option)) + option
    maximum_wire = header + question + opt
    assert len(maximum_wire) == 0xffff, len(maximum_wire)
    response, (flags, _, answers, _, _) = exchange_wire(stream, ident, maximum_wire)
    assert flags & 0x000f == 0 and flags & 0x0400, "maximum-frame DoT query must answer authoritatively"
    assert answers == 1, f"maximum-frame DoT query should return one answer, got {answers}"

    response, (flags, _, answers, _, additional) = exchange(
        stream, "auth-a.test", 16, with_opt=True
    )
    assert len(response) <= 0xffff, f"oversized DoT answer exceeded 65535 bytes: {len(response)}"
    # RFC 2181 §9: dropping only optional authority/additional while retaining
    # all 245 required Answer TXT records leaves TC=0.
    assert flags & 0x000f == 0 and flags & 0x0400 and (flags & 0x0200) == 0, (
        "oversized DoT answer with complete 245-TXT RRset must be authoritative with TC=0"
    )
    assert answers == 245, f"expected all 245 complete TXT answers, got {answers}"
    assert additional >= 1, "EDNS response OPT must survive DoT answer truncation"
    expected_txt = {
        (f"{index:03d}" + "x" * ((87 if index == 244 else 255) - 3)).encode("ascii")
        for index in range(245)
    }
    assert set(answer_txt_records(response)) == expected_txt, (
        "oversized DoT answer did not preserve every TXT RDATA value"
    )
    print(f"dot_oversized_authoritative_response={len(response)} bytes/{answers} TXT/TC=0")

    # Send every incomplete DNS header size through a real TLS handshake.
    # The listener must return FORMERR and preserve the next DNS/TCP frame
    # boundary on the same decrypted TLS stream.
    for short_length in range(1, 12):
        short_message = bytearray(short_length)
        expected_id = 0
        if short_length >= 2:
            short_message[:2] = bytes((0x71, short_length))
            expected_id = (0x71 << 8) | short_length
        stream.sendall(struct.pack("!H", short_length) + bytes(short_message))
        response_length = struct.unpack("!H", recv_exact(stream, 2))[0]
        malformed_response = recv_exact(stream, response_length)
        assert response_length == 12, f"short frame {short_length} should return header-only FORMERR"
        response_id, response_flags, qd, _, _, _ = struct.unpack("!HHHHHH", malformed_response)
        assert response_id == expected_id, f"short frame {short_length} lost its available ID"
        assert response_flags & 0x8000 and response_flags & 0x000f == 1, (
            f"short frame {short_length} should return FORMERR"
        )
        assert qd == 0, f"short frame {short_length} must not invent a question"
        response, (flags, _, answers, _, _) = exchange(stream, "www.dot-interop")
        assert flags & 0x000f == 0 and answers == 1, (
            f"valid DoT query after short frame {short_length} did not recover"
        )

print("dot_tls_peer_identity=verified")
print("dot_tls_version=" + negotiated_tls_version)
print("dot_persistent_connection_queries=26")
print("dot_authoritative_a=passed")
print("dot_authoritative_nxdomain_soa=passed")
print("dot_malformed_edns_formerr_opt=passed")
print("dot_maximum_65535_octet_frame=passed")
print("dot_short_header_frames=11")
print("dot_short_header_persistent_recovery=passed")
print("dot_wrong_hostname_rejected=passed")
PY

# A zero-length DNS-over-TCP message is invalid and should close only the TLS
# connection that carried it. A separate connection verifies the server's
# read timeout when the advertised DNS payload never completes.
python3 - "$WORK_DIR/ca.crt" "$HOST_PORT" <<'PY'
import socket
import ssl
import struct
import sys

context = ssl.create_default_context(cafile=sys.argv[1])
port = int(sys.argv[2])

with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
    with context.wrap_socket(raw, server_hostname="dot.test") as stream:
        stream.sendall(b"\x00\x00")
        try:
            result = stream.recv(1)
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError):
            result = b""
        assert result == b"", f"zero-length DoT frame returned unexpected bytes: {result!r}"
print("dot_zero_length_frame_closes=passed")

with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
    with context.wrap_socket(raw, server_hostname="dot.test") as stream:
        stream.settimeout(7)
        stream.sendall(struct.pack("!H", 12) + bytes(11))
        try:
            result = stream.recv(1)
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError):
            result = b""
        assert result == b"", f"incomplete DoT payload returned unexpected bytes: {result!r}"
print("dot_partial_payload_timeout_closes=passed")
PY

# Reset concurrent TLS sessions at distinct DNS/TCP framing offsets. Each
# client completes TLS, sends only the stated prefix/body bytes, then sends a
# TCP RST. The listener must isolate each peer failure and continue serving.
python3 - "$WORK_DIR/ca.crt" "$HOST_PORT" <<'PY'
import socket
import ssl
import struct
import sys
import time

context = ssl.create_default_context(cafile=sys.argv[1])
port = int(sys.argv[2])
profiles = [("idle", b""), ("prefix-1", b"\x00")]
profiles.extend((f"payload-{offset}", b"\x00\x0c" + bytes(offset)) for offset in range(12))
streams = []
for label, partial_frame in profiles:
    raw = socket.create_connection(("127.0.0.1", port), timeout=2)
    stream = context.wrap_socket(raw, server_hostname="dot.test")
    if partial_frame:
        stream.sendall(partial_frame)
    streams.append((label, stream))

# Trigger all peer resets only after every TLS connection has reached its
# selected partial-frame boundary.
for _, stream in streams:
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
for _, stream in streams:
    try:
        stream.close()
    except (OSError, ssl.SSLError):
        pass

time.sleep(0.25)
with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
    with context.wrap_socket(raw, server_hostname="dot.test") as stream:
        ident = 0xD07C
        question = b"\x03www\x0bdot-interop\x00" + struct.pack("!HH", 1, 1)
        wire = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question
        stream.sendall(struct.pack("!H", len(wire)) + wire)
        length = struct.unpack("!H", stream.recv(2))[0]
        response = bytearray()
        while len(response) < length:
            chunk = stream.recv(length - len(response))
            assert chunk, "DoT listener closed the recovery connection"
            response.extend(chunk)
        response_id, flags = struct.unpack("!HH", response[:4])
        answers = struct.unpack("!H", response[6:8])[0]
        assert response_id == ident and flags & 0x8000 and flags & 0x000f == 0 and answers == 1, (
            f"listener did not recover after concurrent resets: id={response_id:#x} flags={flags:#x} answers={answers}"
        )
print("dot_concurrent_partial_frame_rst_profiles=" + str(len(profiles)))
print("dot_concurrent_partial_frame_rst_recovery=passed")
PY

# RFC 7858 §3.4: the listener ends an idle connection with close_notify, and a
# client that returns resumes its session.
python3 - "$WORK_DIR/ca.crt" "$HOST_PORT" <<'PY'
import socket
import ssl
import struct
import sys

context = ssl.create_default_context(cafile=sys.argv[1])
port = int(sys.argv[2])
question = b"\x03www\x0bdot-interop\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x7858, 0x0100, 1, 0, 0, 0) + question
session = None
for expected in (False, True):
    raw = socket.create_connection(("127.0.0.1", port), timeout=15)
    # Without close_notify the last read raises SSLEOFError.
    with context.wrap_socket(
        raw, server_hostname="dot.test", session=session, suppress_ragged_eofs=False
    ) as stream:
        stream.sendall(struct.pack("!H", len(query)) + query)
        assert len(stream.recv(4096)) >= 2, "no answer"
        assert stream.session_reused is expected, "unexpected session reuse"
        session = stream.session
        while stream.recv(4096):
            pass
print("dot_idle_close_notify=passed")
print("dot_session_resumption=passed")
PY

# A separate resolver validates the server certificate and sends a real DNS
# query over DoT. Its only stub authority is the local rDNS container on this
# isolated Docker network; no recursive internet lookups are possible.
SERVER_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CONTAINER")"
cat > "$WORK_DIR/unbound.conf" <<CONFIG
server:
  interface: 0.0.0.0
  port: 15353
  do-ip4: yes
  do-ip6: no
  do-udp: yes
  do-tcp: yes
  access-control: 0.0.0.0/0 allow
  module-config: "iterator"
  tls-cert-bundle: "/work/ca.crt"
  log-queries: yes
  use-syslog: no
  verbosity: 3
stub-zone:
  name: "dot-interop."
  stub-tls-upstream: yes
  stub-addr: ${SERVER_IP}@1853#dot.test
CONFIG
docker run -d --name "$UNBOUND_CONTAINER" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" --entrypoint /usr/local/unbound/unbound.d/sbin/unbound \
  "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null

UNBOUND_READY=0
for _ in $(seq 1 40); do
  if docker exec "$UNBOUND_CONTAINER" /usr/bin/drill \
    -t -p 15353 @127.0.0.1 www.dot-interop A >"$WORK_DIR/unbound-query.out" 2>&1; then
    if grep -Eq '192\.0\.2\.80' "$WORK_DIR/unbound-query.out"; then
      UNBOUND_READY=1
      break
    fi
  fi
  sleep 0.25
done
if (( UNBOUND_READY != 1 )); then
  cat "$WORK_DIR/unbound-query.out" >&2
  echo "Unbound did not resolve the test A record over authenticated DoT" >&2
  exit 1
fi
echo "dot_unbound_version=$UNBOUND_VERSION"
echo "dot_unbound_authenticated_forward=passed"

# Break the trust path at the client: Unbound must reject the private test CA
# when it is absent from the configured trust bundle.
cat > "$WORK_DIR/unbound-bad-ca.conf" <<CONFIG
server:
  interface: 0.0.0.0
  port: 15354
  do-ip4: yes
  do-ip6: no
  do-udp: yes
  do-tcp: yes
  access-control: 0.0.0.0/0 allow
  module-config: "iterator"
  tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"
  use-syslog: no
  verbosity: 3
stub-zone:
  name: "dot-interop."
  stub-tls-upstream: yes
  stub-addr: ${SERVER_IP}@1853#dot.test
CONFIG
docker run -d --name "$UNBOUND_BAD_CA_CONTAINER" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" --entrypoint /usr/local/unbound/unbound.d/sbin/unbound \
  "$UNBOUND_IMAGE" -d -c /work/unbound-bad-ca.conf >/dev/null

BAD_CA_REJECTED=0
for _ in $(seq 1 40); do
  if docker exec "$UNBOUND_BAD_CA_CONTAINER" /usr/bin/drill \
    -t -p 15354 @127.0.0.1 www.dot-interop A >"$WORK_DIR/unbound-bad-ca-query.out" 2>&1; then
    if grep -Eq 'rcode: SERVFAIL' "$WORK_DIR/unbound-bad-ca-query.out"; then
      BAD_CA_REJECTED=1
      break
    fi
    if grep -Eq '192\.0\.2\.80' "$WORK_DIR/unbound-bad-ca-query.out"; then
      echo "Unbound accepted the DoT server without trusting its issuing CA" >&2
      exit 1
    fi
  fi
  sleep 0.25
done
if (( BAD_CA_REJECTED != 1 )); then
  cat "$WORK_DIR/unbound-bad-ca-query.out" >&2
  echo "Unbound did not return SERVFAIL when the DoT CA was untrusted" >&2
  exit 1
fi
echo "dot_unbound_untrusted_ca_rejected=passed"

echo "DNS-over-TLS interoperability checks passed."
