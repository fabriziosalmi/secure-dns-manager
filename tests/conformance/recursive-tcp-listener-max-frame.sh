#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the recursive resolver and both client-facing listeners with the
# largest legal DNS message returned over upstream TCP.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
NAME="rdns-listener-max-frame-$$"
NETWORK="$NAME-net"
UNBOUND_NAME="$NAME-unbound"
COREDNS_NAME="$NAME-coredns"
POWERDNS_NAME="$NAME-powerdns"
KNOT_NAME="$NAME-knot"
UNBOUND_IMAGE="${RDNS_LISTENER_UNBOUND_IMAGE:-madnuttah/unbound:1.26.2-0}"
UNBOUND_IMAGE_DIGEST="${RDNS_LISTENER_UNBOUND_IMAGE_DIGEST:-sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb}"
KNOT_IMAGE="${RDNS_LISTENER_KNOT_IMAGE:-cznic/knot-resolver}"
KNOT_IMAGE_DIGEST="${RDNS_LISTENER_KNOT_IMAGE_DIGEST:-sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f}"
COREDNS_IMAGE=""
COREDNS_IMAGE_DIGEST=""
EXPECTED_COREDNS_VERSION=""
FINAL_TXT_BYTES="${RDNS_LISTENER_FINAL_TXT_BYTES:-87}"
ANSWER_COUNT="${RDNS_LISTENER_ANSWER_COUNT:-245}"
TXT_BYTES="${RDNS_LISTENER_TXT_BYTES:-255}"
LISTENER_PEER="${RDNS_LISTENER_PEER:-bind}"
LISTENER_MODE="${RDNS_LISTENER_MODE:-resolver}"
POWERDNS_IMAGE="${RDNS_LISTENER_POWERDNS_IMAGE:-rdns-powerdns-recursor-stable:5.4.9}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-listener-max-frame.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
SERVER_PID=""
FAULT_PROXY_PID=""
FAULT_PLAN="${RDNS_LISTENER_FAULT_PLAN:-}"
SIMULTANEOUS_FAULT_PLAN="${RDNS_LISTENER_SIMULTANEOUS_FAULT_PLAN:-}"
FAULT_QNAME_PATTERNS="${RDNS_LISTENER_FAULT_QNAME_PATTERNS:-}"
FAULT_OWNERS="${RDNS_LISTENER_FAULT_OWNERS:-aaa bbb ccc ddd}"
FAULT_CLIENT_TRANSPORT="${RDNS_LISTENER_FAULT_CLIENT_TRANSPORT:-udp}"
FAULT_DELAY_MS="${RDNS_LISTENER_FAULT_DELAY_MS:-500}"
FAULT_QUERY_TIMEOUT_MS="${RDNS_LISTENER_QUERY_TIMEOUT_MS:-0}"
fault_udp_timeout_seconds=10
if (( FAULT_QUERY_TIMEOUT_MS > 0 )); then
  fault_udp_timeout_seconds=$(((FAULT_QUERY_TIMEOUT_MS + 999) / 1000 + 5))
fi
LOG_LEVEL="${RDNS_LISTENER_LOG_LEVEL:-info}"
RDNS_LOG_COPY="${RDNS_LISTENER_RDNS_LOG_COPY:-}"
DIRECT_UPSTREAM_UDP_BATCH_PROBE="${RDNS_LISTENER_DIRECT_UPSTREAM_UDP_BATCH_PROBE:-0}"
DIRECT_UPSTREAM_UDP_BATCH_REPEATS="${RDNS_LISTENER_DIRECT_UPSTREAM_UDP_BATCH_REPEATS:-3}"
PROXY_UDP_BATCH_PROBE="${RDNS_LISTENER_PROXY_UDP_BATCH_PROBE:-0}"
TRANSPARENT_PROXY="${RDNS_LISTENER_TRANSPARENT_PROXY:-0}"
LISTENER_UDP_BATCH_PROBE="${RDNS_LISTENER_UDP_BATCH_PROBE:-0}"
LISTENER_BATCH_CLIENT_TRANSPORT="${RDNS_LISTENER_BATCH_CLIENT_TRANSPORT:-udp}"
KNOT_DEBUG="${RDNS_LISTENER_KNOT_DEBUG:-0}"
KNOT_LOG_COPY="${RDNS_LISTENER_KNOT_LOG_COPY:-}"
BIND_QUERYLOG="${RDNS_LISTENER_BIND_QUERYLOG:-0}"
BIND_LOG_COPY="${RDNS_LISTENER_BIND_LOG_COPY:-}"
BIND_DNSTAP_COPY="${RDNS_LISTENER_BIND_DNSTAP_COPY:-}"
BIND_PCAP_COPY="${RDNS_LISTENER_BIND_PCAP_COPY:-}"
AUTHORITY_PIPELINE_CONTROL="${RDNS_LISTENER_AUTHORITY_PIPELINE_CONTROL:-${RDNS_LISTENER_BIND_PIPELINE_CONTROL:-0}}"
AUTHORITY_PIPELINE_REPEATS="${RDNS_LISTENER_AUTHORITY_PIPELINE_REPEATS:-${RDNS_LISTENER_BIND_PIPELINE_REPEATS:-1}}"
AUTHORITY_PIPELINE_NAMES="${RDNS_LISTENER_AUTHORITY_PIPELINE_NAMES:-${RDNS_LISTENER_BIND_PIPELINE_NAMES:-pipeline-control-a.test pipeline-control-b.test pipeline-control-c.test pipeline-control-d.test}}"
AUTHORITY_PIPELINE_DELAYS_MS="${RDNS_LISTENER_AUTHORITY_PIPELINE_DELAYS_MS:-${RDNS_LISTENER_BIND_PIPELINE_DELAYS_MS:-}}"
AUTHORITY_PIPELINE_READ_WHILE_SEND="${RDNS_LISTENER_AUTHORITY_PIPELINE_READ_WHILE_SEND:-${RDNS_LISTENER_BIND_PIPELINE_READ_WHILE_SEND:-0}}"
PCAP_CONTAINER="${NAME}-pcap"
PEER_PCAP_CONTAINER="${NAME}-peer-pcap"
PCAP_IMAGE="alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
PROXY_TRACE_FRAMES="${RDNS_LISTENER_PROXY_TRACE_FRAMES:-0}"
DIRECT_UPSTREAM_MIXED_BATCH_PROBE="${RDNS_LISTENER_DIRECT_UPSTREAM_MIXED_BATCH_PROBE:-0}"
[[ "$FAULT_CLIENT_TRANSPORT" == udp || "$FAULT_CLIENT_TRANSPORT" == tcp ]] || {
  echo "RDNS_LISTENER_FAULT_CLIENT_TRANSPORT must be udp or tcp" >&2
  exit 2
}
[[ "$LISTENER_MODE" == resolver || "$LISTENER_MODE" == both ]] || {
  echo "RDNS_LISTENER_MODE must be resolver or both" >&2
  exit 2
}
[[ "$LOG_LEVEL" == trace || "$LOG_LEVEL" == debug || "$LOG_LEVEL" == info || "$LOG_LEVEL" == warn || "$LOG_LEVEL" == error ]] || {
  echo "RDNS_LISTENER_LOG_LEVEL must be trace, debug, info, warn, or error" >&2
  exit 2
}
[[ "$DIRECT_UPSTREAM_UDP_BATCH_PROBE" == 0 || "$DIRECT_UPSTREAM_UDP_BATCH_PROBE" == 1 ]] || {
  echo "RDNS_LISTENER_DIRECT_UPSTREAM_UDP_BATCH_PROBE must be 0 or 1" >&2
  exit 2
}
[[ "$DIRECT_UPSTREAM_UDP_BATCH_REPEATS" =~ ^[1-3]$ ]] || {
  echo "RDNS_LISTENER_DIRECT_UPSTREAM_UDP_BATCH_REPEATS must be between 1 and 3" >&2
  exit 2
}
[[ "$PROXY_UDP_BATCH_PROBE" == 0 || "$PROXY_UDP_BATCH_PROBE" == 1 ]] || {
  echo "RDNS_LISTENER_PROXY_UDP_BATCH_PROBE must be 0 or 1" >&2
  exit 2
}
[[ "$TRANSPARENT_PROXY" == 0 || "$TRANSPARENT_PROXY" == 1 ]] || {
  echo "RDNS_LISTENER_TRANSPARENT_PROXY must be 0 or 1" >&2
  exit 2
}
[[ "$LISTENER_UDP_BATCH_PROBE" == 0 || "$LISTENER_UDP_BATCH_PROBE" == 1 ]] || {
  echo "RDNS_LISTENER_UDP_BATCH_PROBE must be 0 or 1" >&2
  exit 2
}
[[ "$LISTENER_BATCH_CLIENT_TRANSPORT" == udp || "$LISTENER_BATCH_CLIENT_TRANSPORT" == tcp ]] || {
  echo "RDNS_LISTENER_BATCH_CLIENT_TRANSPORT must be udp or tcp" >&2
  exit 2
}
[[ "$KNOT_DEBUG" == 0 || "$KNOT_DEBUG" == 1 ]] || {
  echo "RDNS_LISTENER_KNOT_DEBUG must be 0 or 1" >&2
  exit 2
}
[[ "$BIND_QUERYLOG" == 0 || "$BIND_QUERYLOG" == 1 ]] || {
  echo "RDNS_LISTENER_BIND_QUERYLOG must be 0 or 1" >&2
  exit 2
}
[[ "$AUTHORITY_PIPELINE_CONTROL" == 0 || "$AUTHORITY_PIPELINE_CONTROL" == 1 ]] || {
  echo "RDNS_LISTENER_AUTHORITY_PIPELINE_CONTROL must be 0 or 1" >&2
  exit 2
}
[[ "$AUTHORITY_PIPELINE_READ_WHILE_SEND" == 0 || "$AUTHORITY_PIPELINE_READ_WHILE_SEND" == 1 ]] || {
  echo "RDNS_LISTENER_AUTHORITY_PIPELINE_READ_WHILE_SEND must be 0 or 1" >&2
  exit 2
}
[[ "$AUTHORITY_PIPELINE_REPEATS" =~ ^[1-3]$ ]] || {
  echo "RDNS_LISTENER_AUTHORITY_PIPELINE_REPEATS must be between 1 and 3" >&2
  exit 2
}
if [[ -n "$BIND_DNSTAP_COPY" && "$BIND_DNSTAP_COPY" != /* ]]; then
  echo "RDNS_LISTENER_BIND_DNSTAP_COPY must be an absolute path" >&2
  exit 2
fi
if [[ -n "$BIND_PCAP_COPY" && "$BIND_PCAP_COPY" != /* ]]; then
  echo "RDNS_LISTENER_BIND_PCAP_COPY must be an absolute path" >&2
  exit 2
fi
if [[ -n "$BIND_PCAP_COPY" && "$LISTENER_PEER" != knot-6.5.1 ]]; then
  echo "RDNS_LISTENER_BIND_PCAP_COPY currently requires RDNS_LISTENER_PEER=knot-6.5.1" >&2
  exit 2
fi
[[ "$PROXY_TRACE_FRAMES" == 0 || "$PROXY_TRACE_FRAMES" == 1 ]] || {
  echo "RDNS_LISTENER_PROXY_TRACE_FRAMES must be 0 or 1" >&2
  exit 2
}
[[ "$DIRECT_UPSTREAM_MIXED_BATCH_PROBE" == 0 || "$DIRECT_UPSTREAM_MIXED_BATCH_PROBE" == 1 ]] || {
  echo "RDNS_LISTENER_DIRECT_UPSTREAM_MIXED_BATCH_PROBE must be 0 or 1" >&2
  exit 2
}
[[ "$LISTENER_PEER" == bind || "$LISTENER_PEER" == unbound || "$LISTENER_PEER" == powerdns-5.4.9 || "$LISTENER_PEER" == coredns-1.10.1 || "$LISTENER_PEER" == coredns-1.15.0 || "$LISTENER_PEER" == knot-6.5.1 ]] || {
  echo "RDNS_LISTENER_PEER must be bind, unbound, powerdns-5.4.9, coredns-1.10.1, coredns-1.15.0, or knot-6.5.1" >&2
  exit 2
}
if [[ "$LISTENER_PEER" == unbound ]]; then
  [[ "$UNBOUND_IMAGE_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] || {
    echo "RDNS_LISTENER_UNBOUND_IMAGE_DIGEST must be a pinned sha256 digest" >&2
    exit 2
  }
fi
if [[ "$LISTENER_PEER" == knot-6.5.1 ]]; then
  [[ "$KNOT_IMAGE_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] || {
    echo "RDNS_LISTENER_KNOT_IMAGE_DIGEST must be a pinned sha256 digest" >&2
    exit 2
  }
  KNOT_IMAGE="$KNOT_IMAGE@$KNOT_IMAGE_DIGEST"
fi
case "$LISTENER_PEER" in
  coredns-1.10.1)
    COREDNS_IMAGE="rancher/mirrored-coredns-coredns:1.10.1"
    COREDNS_IMAGE_DIGEST="sha256:a11fafae1f8037cbbd66c5afa40ba2423936b72b4fd50a7034a7e8b955163594"
    EXPECTED_COREDNS_VERSION="CoreDNS-1.10.1"
    ;;
  coredns-1.15.0)
    COREDNS_IMAGE="coredns/coredns:1.15.0"
    COREDNS_IMAGE_DIGEST="sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26"
    EXPECTED_COREDNS_VERSION="CoreDNS-1.15.0"
    ;;
esac
if [[ "$LISTENER_PEER" == coredns-* && -z "${RDNS_LISTENER_FINAL_TXT_BYTES:-}" ]]; then
  FINAL_TXT_BYTES=54
fi
if [[ "$LISTENER_PEER" == knot-6.5.1 && -z "${RDNS_LISTENER_FINAL_TXT_BYTES:-}" ]]; then
  FINAL_TXT_BYTES=30
fi
if [[ "$LISTENER_PEER" == knot-6.5.1 ]]; then
  [[ -n "${RDNS_LISTENER_ANSWER_COUNT:-}" ]] || ANSWER_COUNT=230
  [[ -n "${RDNS_LISTENER_TXT_BYTES:-}" ]] || TXT_BYTES=240
fi
[[ "$FINAL_TXT_BYTES" =~ ^[0-9]+$ ]] && (( FINAL_TXT_BYTES >= 1 && FINAL_TXT_BYTES <= 255 )) || {
  echo "RDNS_LISTENER_FINAL_TXT_BYTES must be in [1, 255]" >&2
  exit 2
}
[[ "$ANSWER_COUNT" =~ ^[0-9]+$ ]] && (( ANSWER_COUNT >= 1 && ANSWER_COUNT <= 245 )) || {
  echo "RDNS_LISTENER_ANSWER_COUNT must be in [1, 245]" >&2
  exit 2
}
[[ "$TXT_BYTES" =~ ^[0-9]+$ ]] && (( TXT_BYTES >= 3 && TXT_BYTES <= 255 )) || {
  echo "RDNS_LISTENER_TXT_BYTES must be in [3, 255]" >&2
  exit 2
}
[[ -z "$FAULT_PLAN" || -z "$SIMULTANEOUS_FAULT_PLAN" ]] || {
  echo "set only one of RDNS_LISTENER_FAULT_PLAN or RDNS_LISTENER_SIMULTANEOUS_FAULT_PLAN" >&2
  exit 2
}
read -r BIND_PORT RDNS_PORT UNBOUND_PORT < <(python3 - <<'PORTS'
import socket
ports=[]
for _ in range(3):
    while True:
        tcp=socket.socket(); tcp.bind(('127.0.0.1', 0)); port=tcp.getsockname()[1]
        udp=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: udp.bind(('127.0.0.1', port))
        except OSError: tcp.close(); udp.close(); continue
        if port in ports: tcp.close(); udp.close(); continue
        ports.append(port); tcp.close(); break
print(*ports)
PORTS
)

cleanup() {
  local exit_code=$?
  trap - EXIT
  if [[ -n "$RDNS_LOG_COPY" && -f "$WORK_DIR/rdns.log" ]]; then
    if [[ -e "$RDNS_LOG_COPY" ]]; then
      echo "Refusing to overwrite preserved rDNS log: $RDNS_LOG_COPY" >&2
    else
      mkdir -p "$(dirname "$RDNS_LOG_COPY")"
      cp "$WORK_DIR/rdns.log" "$RDNS_LOG_COPY"
      echo "rdns_log_copy=$RDNS_LOG_COPY"
    fi
  fi
  if [[ -n "$KNOT_LOG_COPY" ]] && docker inspect "$KNOT_NAME" >/dev/null 2>&1; then
    if [[ -e "$KNOT_LOG_COPY" ]]; then
      echo "Refusing to overwrite preserved Knot log: $KNOT_LOG_COPY" >&2
    else
      mkdir -p "$(dirname "$KNOT_LOG_COPY")"
      docker logs "$KNOT_NAME" > "$KNOT_LOG_COPY" 2>&1
      echo "knot_log_copy=$KNOT_LOG_COPY"
    fi
  fi
  if [[ -n "$BIND_LOG_COPY" ]] && docker inspect "$NAME" >/dev/null 2>&1; then
    if [[ -e "$BIND_LOG_COPY" ]]; then
      echo "Refusing to overwrite preserved BIND log: $BIND_LOG_COPY" >&2
    else
      mkdir -p "$(dirname "$BIND_LOG_COPY")"
      docker logs "$NAME" > "$BIND_LOG_COPY" 2>&1
      echo "bind_log_copy=$BIND_LOG_COPY"
    fi
  fi
  if [[ -n "$BIND_DNSTAP_COPY" ]] && docker inspect "$NAME" >/dev/null 2>&1; then
    docker stop "$NAME" >/dev/null 2>&1 || true
    if [[ -s "$WORK_DIR/dnstap/bind.fstrm" ]]; then
      if [[ -e "$BIND_DNSTAP_COPY.fstrm" || -e "$BIND_DNSTAP_COPY.txt" ]]; then
        echo "Refusing to overwrite preserved BIND dnstap output: $BIND_DNSTAP_COPY" >&2
      else
        mkdir -p "$(dirname "$BIND_DNSTAP_COPY")"
        cp "$WORK_DIR/dnstap/bind.fstrm" "$BIND_DNSTAP_COPY.fstrm"
        docker run --rm --platform linux/amd64 \
          -v "$(dirname "$BIND_DNSTAP_COPY"):/capture:ro" \
          --entrypoint /usr/bin/dnstap-read "$BIND_IMAGE" \
          -pt "/capture/$(basename "$BIND_DNSTAP_COPY").fstrm" \
          > "$BIND_DNSTAP_COPY.txt"
        echo "bind_dnstap_stream=$BIND_DNSTAP_COPY.fstrm"
        echo "bind_dnstap_text=$BIND_DNSTAP_COPY.txt"
        shasum -a 256 "$BIND_DNSTAP_COPY.fstrm" "$BIND_DNSTAP_COPY.txt"
      fi
    else
      echo "BIND dnstap stream missing or empty" >&2
    fi
  fi
  if [[ -n "$BIND_PCAP_COPY" ]] && docker inspect "$PCAP_CONTAINER" >/dev/null 2>&1; then
    docker stop "$PCAP_CONTAINER" >/dev/null 2>&1 || true
    if [[ -s "$WORK_DIR/pcap/knot-bind.pcap" ]]; then
      if [[ -e "$BIND_PCAP_COPY.pcap" || -e "$BIND_PCAP_COPY.txt" ]]; then
        echo "Refusing to overwrite preserved BIND packet capture: $BIND_PCAP_COPY" >&2
      else
        mkdir -p "$(dirname "$BIND_PCAP_COPY")"
        cp "$WORK_DIR/pcap/knot-bind.pcap" "$BIND_PCAP_COPY.pcap"
        if command -v tcpdump >/dev/null 2>&1; then
          tcpdump -nn -tttt -vvv -r "$BIND_PCAP_COPY.pcap" > "$BIND_PCAP_COPY.txt" 2>&1
          echo "bind_pcap_text=$BIND_PCAP_COPY.txt"
        else
          echo "Host tcpdump is unavailable; preserved the PCAP without decoded text"
        fi
        echo "bind_pcap=$BIND_PCAP_COPY.pcap"
        shasum -a 256 "$BIND_PCAP_COPY.pcap"
        [[ ! -e "$BIND_PCAP_COPY.txt" ]] || shasum -a 256 "$BIND_PCAP_COPY.txt"
      fi
    else
      echo "BIND packet capture missing or empty" >&2
    fi
  fi
  if [[ -n "$BIND_PCAP_COPY" ]] && docker inspect "$PEER_PCAP_CONTAINER" >/dev/null 2>&1; then
    docker stop "$PEER_PCAP_CONTAINER" >/dev/null 2>&1 || true
    if [[ -s "$WORK_DIR/pcap/bind-side.pcap" ]]; then
      if [[ -e "$BIND_PCAP_COPY.peer.pcap" || -e "$BIND_PCAP_COPY.peer.txt" ]]; then
        echo "Refusing to overwrite preserved BIND-side packet capture: $BIND_PCAP_COPY.peer" >&2
      else
        cp "$WORK_DIR/pcap/bind-side.pcap" "$BIND_PCAP_COPY.peer.pcap"
        if command -v tcpdump >/dev/null 2>&1; then
          tcpdump -nn -tttt -vvv -r "$BIND_PCAP_COPY.peer.pcap" > "$BIND_PCAP_COPY.peer.txt" 2>&1
          echo "peer_pcap_text=$BIND_PCAP_COPY.peer.txt"
        else
          echo "Host tcpdump is unavailable; preserved the BIND-side PCAP without decoded text"
        fi
        echo "peer_pcap=$BIND_PCAP_COPY.peer.pcap"
        shasum -a 256 "$BIND_PCAP_COPY.peer.pcap"
        [[ ! -e "$BIND_PCAP_COPY.peer.txt" ]] || shasum -a 256 "$BIND_PCAP_COPY.peer.txt"
      fi
    else
      echo "BIND-side packet capture missing or empty" >&2
    fi
  fi
  if (( exit_code != 0 )); then
    cat "$WORK_DIR/rdns.log" >&2 2>/dev/null || true
    cat "$WORK_DIR/fault-proxy.log" >&2 2>/dev/null || true
    cat "$WORK_DIR"/fault-*.log >&2 2>/dev/null || true
    docker logs "$NAME" >&2 2>/dev/null || true
    docker logs "$UNBOUND_NAME" >&2 2>/dev/null || true
    docker logs "$COREDNS_NAME" >&2 2>/dev/null || true
    docker logs "$POWERDNS_NAME" >&2 2>/dev/null || true
    docker logs "$KNOT_NAME" >&2 2>/dev/null || true
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [[ -n "$FAULT_PROXY_PID" ]]; then
    kill "$FAULT_PROXY_PID" >/dev/null 2>&1 || true
    wait "$FAULT_PROXY_PID" 2>/dev/null || true
  fi
  docker rm -f "$UNBOUND_NAME" "$COREDNS_NAME" "$POWERDNS_NAME" "$KNOT_NAME" "$NAME" "$PCAP_CONTAINER" "$PEER_PCAP_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

cargo build --locked --release --bin rdns
python3 - "$WORK_DIR" "$FINAL_TXT_BYTES" "$ANSWER_COUNT" "$TXT_BYTES" "$BIND_QUERYLOG" "$BIND_DNSTAP_COPY" "$LISTENER_MODE" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
final_txt_bytes = int(sys.argv[2])
answer_count = int(sys.argv[3])
txt_bytes = int(sys.argv[4])
zone = [
    "$ORIGIN test.", "$TTL 60",
    "@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 60",
    "@ IN NS ns.test.", "ns IN A 192.0.2.53",
]
for owner in ("udp-large", "tcp-large", "fault-aaa", "fault-bbb", "fault-ccc", "fault-ddd", "pipeline-control-a", "pipeline-control-b", "pipeline-control-c", "pipeline-control-d"):
    for index in range(answer_count):
        length = final_txt_bytes if answer_count == 245 and index == 244 else txt_bytes
        prefix = f"{index:03d}"
        text = prefix + "x" * (length - len(prefix))
        zone.append(f'{owner} IN TXT "{text}"')
(root / "db.test").write_text("\n".join(zone) + "\n")
zones = root / "zones"
zones.mkdir(exist_ok=True)
if sys.argv[7] == "both":
    (zones / "auth.test.zone").write_text("\n".join([
        "$ORIGIN auth.test.", "$TTL 60",
        "@ IN SOA ns.auth.test. hostmaster.auth.test. 2026110401 3600 900 604800 60",
        "@ IN NS ns.auth.test.", "ns IN A 192.0.2.54", "local IN A 192.0.2.81",
        'local IN TXT "authoritative-mode-proof"',
    ]) + "\n")
config = '''
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  max-records-per-type 1000;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
  no-case-compress { any; };
};
zone "test" { type master; file "/work/db.test"; };
'''
if sys.argv[5] == "1":
    config = config.replace(
        "  no-case-compress { any; };",
        "  no-case-compress { any; };\n  querylog yes;",
    )
if sys.argv[6]:
    config = config.replace(
        '  pid-file "/tmp/named.pid";',
        '  pid-file "/tmp/named.pid";\n'
        '  dnstap-output file "/dnstap/bind.fstrm";\n'
        '  dnstap { all; };',
    )
(root / "named.conf").write_text(config)
PY

docker network create "$NETWORK" >/dev/null
UPSTREAM_PORT="$BIND_PORT"
PEER_LOGICAL_NAME="BIND 9.20.30"
if [[ "$LISTENER_PEER" == coredns-* ]]; then
  coredns_repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$COREDNS_IMAGE")"
  if [[ "$coredns_repo_digests" != *"$COREDNS_IMAGE_DIGEST"* ]]; then
    echo "Cached CoreDNS image digest does not match the pinned test image" >&2
    echo "expected=$COREDNS_IMAGE_DIGEST actual=$coredns_repo_digests" >&2
    exit 1
  fi
  cat > "$WORK_DIR/Corefile" <<'EOF'
test.:53 {
  errors
  file /work/db.test test.
}
EOF
  docker run --platform linux/amd64 -d --name "$COREDNS_NAME" --network "$NETWORK" \
    --network-alias listener-authority \
    -p "127.0.0.1:${BIND_PORT}:53/udp" -p "127.0.0.1:${BIND_PORT}:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$COREDNS_IMAGE" -conf /work/Corefile >/dev/null
  coredns_version="$(docker exec "$COREDNS_NAME" /coredns -version 2>&1 | sed -n '1p')"
  [[ "$coredns_version" == "$EXPECTED_COREDNS_VERSION" ]] || {
    echo "CoreDNS version mismatch: expected=$EXPECTED_COREDNS_VERSION actual=$coredns_version" >&2
    exit 1
  }
  PEER_LOGICAL_NAME="$EXPECTED_COREDNS_VERSION"
else
  bind_mounts=(-v "$WORK_DIR:/work:ro")
  if [[ -n "$BIND_DNSTAP_COPY" ]]; then
    mkdir -p "$WORK_DIR/dnstap"
    chmod 0777 "$WORK_DIR/dnstap"
    bind_mounts+=(-v "$WORK_DIR/dnstap:/dnstap:rw")
  fi
  docker run --platform linux/amd64 -d --name "$NAME" --network "$NETWORK" \
    --network-alias listener-authority \
    -p "127.0.0.1:${BIND_PORT}:53/udp" -p "127.0.0.1:${BIND_PORT}:53/tcp" \
    "${bind_mounts[@]}" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
fi
if [[ "$LISTENER_PEER" == powerdns-5.4.9 ]]; then
  docker build --platform "$HOST_PLATFORM" \
    -f "$ROOT_DIR/tests/conformance/powerdns-recursor-stable.Dockerfile" \
    -t "$POWERDNS_IMAGE" "$ROOT_DIR"
  POWERDNS_AUTHORITY_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")"
  cat > "$WORK_DIR/recursor.conf" <<EOF
incoming:
  listen:
    - "0.0.0.0:5053"
  allow_from:
    - 0.0.0.0/0
dnssec:
  validation: off
outgoing:
  dont_query: []
recursor:
  security_poll_suffix: ""
  hint_file: no-refresh
  socket_dir: /tmp
  forward_zones:
    - zone: test.
      forwarders:
        - ${POWERDNS_AUTHORITY_IP}
EOF
  docker run --platform "$HOST_PLATFORM" -d --name "$POWERDNS_NAME" --network "$NETWORK" \
    -p "127.0.0.1:${UNBOUND_PORT}:5053/udp" -p "127.0.0.1:${UNBOUND_PORT}:5053/tcp" \
    -v "$WORK_DIR/recursor.conf:/etc/powerdns/recursor.conf:ro" "$POWERDNS_IMAGE" >/dev/null
  UPSTREAM_PORT="$UNBOUND_PORT"
  PEER_LOGICAL_NAME="PowerDNS Recursor 5.4.9"
elif [[ "$LISTENER_PEER" == unbound ]]; then
  unbound_repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
  if [[ "$unbound_repo_digests" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
    echo "Cached Unbound image digest does not match the pinned test image" >&2
    echo "expected=$UNBOUND_IMAGE_DIGEST actual=$unbound_repo_digests" >&2
    exit 1
  fi
  AUTHORITY_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")"
  cat > "$WORK_DIR/unbound.conf" <<EOF
server:
  directory: "/usr/local/unbound"
  username: ""
  chroot: ""
  interface: 0.0.0.0@5053
  do-ip4: yes
  do-ip6: no
  do-daemonize: no
  access-control: 0.0.0.0/0 allow
  local-zone: "test." nodefault
  hide-identity: yes
  hide-version: yes
  use-syslog: no
  verbosity: 1

forward-zone:
  name: "test."
  forward-addr: ${AUTHORITY_IP}@53
  forward-first: no
EOF
  chmod 644 "$WORK_DIR/unbound.conf"
  docker run -d --name "$UNBOUND_NAME" --network "$NETWORK" \
  -p "127.0.0.1:${UNBOUND_PORT}:5053/udp" -p "127.0.0.1:${UNBOUND_PORT}:5053/tcp" \
    -v "$WORK_DIR/unbound.conf:/usr/local/unbound/unbound.conf:ro" \
    "$UNBOUND_IMAGE" >/dev/null
  UPSTREAM_PORT="$UNBOUND_PORT"
  PEER_LOGICAL_NAME="Unbound ${UNBOUND_IMAGE##*:}"
elif [[ "$LISTENER_PEER" == knot-6.5.1 ]]; then
  knot_repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$KNOT_IMAGE")"
  [[ "$knot_repo_digests" == *"$KNOT_IMAGE_DIGEST"* ]] || {
    echo "Cached Knot Resolver image digest does not match the pinned test image" >&2
    echo "expected=$KNOT_IMAGE_DIGEST actual=$knot_repo_digests" >&2
    exit 1
  }
  AUTHORITY_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")"
  cat > "$WORK_DIR/knot-config.yaml" <<EOF
network:
  listen:
    - interface: 0.0.0.0@5053
forward:
  - subtree: test.
    servers: [$AUTHORITY_IP]
    options:
      authoritative: true
      dnssec: false
EOF
  if [[ "$KNOT_DEBUG" == 1 ]]; then
    cat >> "$WORK_DIR/knot-config.yaml" <<'EOF'
logging:
  groups: [kresd]
EOF
  fi
  docker run -d --name "$KNOT_NAME" --network "$NETWORK" \
    -p "127.0.0.1:${UNBOUND_PORT}:5053/udp" -p "127.0.0.1:${UNBOUND_PORT}:5053/tcp" \
    -v "$WORK_DIR/knot-config.yaml:/etc/knot-resolver/config.yaml:ro" \
    "$KNOT_IMAGE" >/dev/null
  UPSTREAM_PORT="$UNBOUND_PORT"
  PEER_LOGICAL_NAME="Knot Resolver 6.5.1"
  if [[ -n "$BIND_PCAP_COPY" ]]; then
    mkdir -p "$WORK_DIR/pcap"
    chmod 0777 "$WORK_DIR/pcap"
    pcap_filter="host $AUTHORITY_IP and port 53"
    docker run -d --name "$PCAP_CONTAINER" --network "container:$KNOT_NAME" \
      --cap-add NET_RAW --cap-add NET_ADMIN \
      -v "$WORK_DIR/pcap:/capture:rw" \
      "$PCAP_IMAGE" sh -c \
      'apk add --no-cache tcpdump=4.99.4-r1 >/capture/apk-install.log 2>&1 && exec tcpdump -i any -nn -s 0 -U -w /capture/knot-bind.pcap "$1"' \
      sh "$pcap_filter" >/dev/null
    pcap_ready=0
    for _ in $(seq 1 100); do
      if docker logs "$PCAP_CONTAINER" 2>&1 | grep -q 'listening on'; then
        pcap_ready=1
        break
      fi
      if [[ "$(docker inspect -f '{{.State.Running}}' "$PCAP_CONTAINER" 2>/dev/null || true)" != true ]]; then
        docker logs "$PCAP_CONTAINER" >&2 || true
        echo "Knot/BIND packet capture sidecar exited before listening" >&2
        exit 1
      fi
      sleep 0.1
    done
    [[ "$pcap_ready" == 1 ]] || {
      docker logs "$PCAP_CONTAINER" >&2 || true
      echo "Knot/BIND packet capture did not become ready" >&2
      exit 1
    }
    echo "packet_capture=Knot network namespace -> authority $AUTHORITY_IP:53"
    echo "packet_capture_image=$PCAP_IMAGE tcpdump=4.99.4-r1"
    KNOT_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$KNOT_NAME")"
    peer_pcap_filter="host $KNOT_IP and port 53"
    if [[ "$AUTHORITY_PIPELINE_CONTROL" == 1 ]]; then
      peer_pcap_filter="port 53"
    fi
    docker run -d --name "$PEER_PCAP_CONTAINER" --network "container:$NAME" \
      --cap-add NET_RAW --cap-add NET_ADMIN \
      -v "$WORK_DIR/pcap:/capture:rw" \
      "$PCAP_IMAGE" sh -c \
      'apk add --no-cache tcpdump=4.99.4-r1 >/capture/peer-apk-install.log 2>&1 && exec tcpdump -i any -nn -s 0 -U -w /capture/bind-side.pcap "$1"' \
      sh "$peer_pcap_filter" >/dev/null
    peer_pcap_ready=0
    for _ in $(seq 1 100); do
      if docker logs "$PEER_PCAP_CONTAINER" 2>&1 | grep -q 'listening on'; then
        peer_pcap_ready=1
        break
      fi
      if [[ "$(docker inspect -f '{{.State.Running}}' "$PEER_PCAP_CONTAINER" 2>/dev/null || true)" != true ]]; then
        docker logs "$PEER_PCAP_CONTAINER" >&2 || true
        echo "BIND-side packet capture exited before listening" >&2
        exit 1
      fi
      sleep 0.1
    done
    [[ "$peer_pcap_ready" == 1 ]] || {
      docker logs "$PEER_PCAP_CONTAINER" >&2 || true
      echo "BIND-side packet capture did not become ready" >&2
      exit 1
    }
    echo "packet_capture_peer=BIND network namespace <- Knot $KNOT_IP:53"
  fi
fi

if [[ "$AUTHORITY_PIPELINE_CONTROL" == 1 ]]; then
  AUTHORITY_PIPELINE_PEER="BIND 9.20.30"
  if [[ "$LISTENER_PEER" == coredns-* ]]; then
    AUTHORITY_PIPELINE_PEER="$EXPECTED_COREDNS_VERSION"
  fi
  authority_ready=0
  for _ in $(seq 1 50); do
    if dig @127.0.0.1 -p "$BIND_PORT" ns.test A +tcp +noall +answer +time=1 +tries=1 2>/dev/null | grep -q '192.0.2.53'; then
      authority_ready=1
      break
    fi
    sleep 0.1
  done
  [[ "$authority_ready" == 1 ]] || { echo "Direct authority pipeline control could not reach the selected authority" >&2; exit 1; }
  read -r -a authority_pipeline_names <<< "$AUTHORITY_PIPELINE_NAMES"
  (( ${#authority_pipeline_names[@]} >= 2 && ${#authority_pipeline_names[@]} <= 16 )) || {
    echo "RDNS_LISTENER_AUTHORITY_PIPELINE_NAMES must contain 2 to 16 names" >&2
    exit 2
  }
  printf 'authority_pipeline_peer=%s\n' "$AUTHORITY_PIPELINE_PEER"
  printf 'authority_pipeline_names=%s\n' "${authority_pipeline_names[*]}"
  authority_pipeline_args=()
  if [[ -n "$AUTHORITY_PIPELINE_DELAYS_MS" ]]; then
    authority_pipeline_args+=(--send-delays-ms "$AUTHORITY_PIPELINE_DELAYS_MS")
    printf 'authority_pipeline_send_delays_ms=%s\n' "$AUTHORITY_PIPELINE_DELAYS_MS"
  fi
  if [[ "$AUTHORITY_PIPELINE_READ_WHILE_SEND" == 1 ]]; then
    authority_pipeline_args+=(--read-while-sending)
    printf 'authority_pipeline_read_while_sending=1\n'
  fi
  authority_pipeline_failures=0
  for repeat in $(seq 1 "$AUTHORITY_PIPELINE_REPEATS"); do
    if python3 "$ROOT_DIR/tests/conformance/recursive-tcp-pipeline-probe.py" \
      --server 127.0.0.1 --port "$BIND_PORT" --timeout 5 \
      "${authority_pipeline_args[@]}" \
      "${authority_pipeline_names[@]}"; then
      echo "PASS direct $AUTHORITY_PIPELINE_PEER pipelined maximum-response control repeat=$repeat"
    else
      status=$?
      authority_pipeline_failures=$((authority_pipeline_failures + 1))
      echo "FAIL direct $AUTHORITY_PIPELINE_PEER pipelined maximum-response control repeat=$repeat status=$status"
    fi
  done
  if (( authority_pipeline_failures > 0 )); then
    echo "direct authority pipeline control failed $authority_pipeline_failures/$AUTHORITY_PIPELINE_REPEATS repeats"
    exit 1
  fi
fi

if [[ "$LISTENER_PEER" == knot-6.5.1 ]]; then
  knot_ready=0
  for _ in $(seq 1 50); do
    if dig @127.0.0.1 -p "$UPSTREAM_PORT" ns.test A +tcp +noall +answer +time=1 +tries=1 2>/dev/null | grep -q '192.0.2.53'; then
      knot_ready=1
      break
    fi
    sleep 0.2
  done
  [[ "$knot_ready" == 1 ]] || {
    docker logs "$KNOT_NAME" >&2 || true
    echo "Knot Resolver did not resolve the large test zone" >&2
    exit 1
  }
fi

if [[ "$LISTENER_PEER" == powerdns-5.4.9 ]]; then
  powerdns_ready=0
  for _ in $(seq 1 50); do
    if python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
      --server 127.0.0.1 --port "$UPSTREAM_PORT" --name udp-large.test --transport udp \
      --final-txt-bytes "$FINAL_TXT_BYTES" >/dev/null 2>&1; then powerdns_ready=1; break; fi
    sleep 0.2
  done
  [[ "$powerdns_ready" == 1 ]] || { docker logs "$POWERDNS_NAME" >&2 || true; echo "PowerDNS Recursor did not return the generated fixture" >&2; exit 1; }
  PEER_LOGICAL_NAME="$(docker exec "$POWERDNS_NAME" pdns_recursor --version 2>&1 | sed -n '1p')"
fi

for name in udp-large.test tcp-large.test; do
  ready=0
  last_probe=""
  for _ in $(seq 1 50); do
    if last_probe="$(python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
      --server 127.0.0.1 --port "$UPSTREAM_PORT" --name "$name" --transport udp 2>&1)"; then
      ready=1; break
    fi
    sleep 0.2
  done
  if [[ "$ready" != 1 ]]; then
    if [[ "$LISTENER_PEER" == unbound ]]; then docker logs "$UNBOUND_NAME" >&2 || true
    elif [[ "$LISTENER_PEER" == coredns-* ]]; then docker logs "$COREDNS_NAME" >&2 || true
    else docker logs "$NAME" >&2 || true; fi
    printf '%s\n' "$last_probe" >&2
    echo "$PEER_LOGICAL_NAME did not provide a 1232-byte UDP TC answer for $name" >&2
    exit 1
  fi
  direct_probe_args=(--expect-aa set --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
  [[ "$LISTENER_PEER" != unbound && "$LISTENER_PEER" != powerdns-5.4.9 && "$LISTENER_PEER" != knot-6.5.1 ]] || direct_probe_args=(--expect-aa clear --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
  [[ "$LISTENER_PEER" != bind && "$LISTENER_PEER" != unbound && "$LISTENER_PEER" != coredns-1.10.1 && "$LISTENER_PEER" != coredns-1.15.0 && "$LISTENER_PEER" != powerdns-5.4.9 && "$LISTENER_PEER" != knot-6.5.1 ]] || direct_probe_args+=(--allow-short-tcp-frame)
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$UPSTREAM_PORT" --name "$name" --transport udp "${direct_probe_args[@]}"
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$UPSTREAM_PORT" --name "$name" --transport tcp "${direct_probe_args[@]}"
 done

if [[ "$DIRECT_UPSTREAM_UDP_BATCH_PROBE" == 1 ]]; then
  direct_probe_args=(--expect-aa clear --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
  [[ "$LISTENER_PEER" != bind && "$LISTENER_PEER" != unbound && "$LISTENER_PEER" != coredns-1.10.1 && "$LISTENER_PEER" != coredns-1.15.0 && "$LISTENER_PEER" != powerdns-5.4.9 && "$LISTENER_PEER" != knot-6.5.1 ]] || direct_probe_args+=(--allow-short-tcp-frame)
  direct_probe_owners=(aaa bbb ccc ddd)
  for repeat in $(seq 1 "$DIRECT_UPSTREAM_UDP_BATCH_REPEATS"); do
    direct_probe_pids=()
    for owner in "${direct_probe_owners[@]}"; do
      python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
        --server 127.0.0.1 --port "$UPSTREAM_PORT" --name "fault-$owner.test" \
        --transport udp --timeout 10 "${direct_probe_args[@]}" \
        > "$WORK_DIR/direct-upstream-$owner-r$repeat.log" 2>&1 &
      direct_probe_pids+=("$!")
    done
    for index in "${!direct_probe_pids[@]}"; do
      owner="${direct_probe_owners[$index]}"
      if ! wait "${direct_probe_pids[$index]}"; then
        cat "$WORK_DIR"/direct-upstream-"$owner"-r"$repeat".log >&2 || true
        echo "direct upstream UDP batch failed repeat=$repeat owner=$owner" >&2
        exit 1
      fi
      cat "$WORK_DIR/direct-upstream-$owner-r$repeat.log"
    done
    echo "PASS direct upstream UDP batch repeat=$repeat to $PEER_LOGICAL_NAME"
  done
fi

if [[ "$DIRECT_UPSTREAM_MIXED_BATCH_PROBE" == 1 ]]; then
  mixed_probe_args=(--expect-aa clear --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
  [[ "$LISTENER_PEER" != bind && "$LISTENER_PEER" != unbound && "$LISTENER_PEER" != coredns-1.10.1 && "$LISTENER_PEER" != coredns-1.15.0 && "$LISTENER_PEER" != powerdns-5.4.9 && "$LISTENER_PEER" != knot-6.5.1 ]] || mixed_probe_args+=(--allow-short-tcp-frame)
  mixed_probe_owners=(aaa bbb ccc ddd)
  for repeat in $(seq 1 "$DIRECT_UPSTREAM_UDP_BATCH_REPEATS"); do
    mixed_probe_pids=()
    mixed_probe_files=()
    for owner in "${mixed_probe_owners[@]}"; do
      for transport in udp tcp; do
        probe_file="$WORK_DIR/direct-mixed-$owner-$transport-r$repeat.log"
        python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
          --server 127.0.0.1 --port "$UPSTREAM_PORT" --name "fault-$owner.test" \
          --transport "$transport" --timeout 10 "${mixed_probe_args[@]}" \
          > "$probe_file" 2>&1 &
        mixed_probe_pids+=("$!")
        mixed_probe_files+=("$probe_file")
      done
    done
    for index in "${!mixed_probe_pids[@]}"; do
      if ! wait "${mixed_probe_pids[$index]}"; then
        cat "${mixed_probe_files[$index]}" >&2 || true
        echo "direct upstream mixed batch failed repeat=$repeat probe=$index" >&2
        exit 1
      fi
      cat "${mixed_probe_files[$index]}"
    done
    echo "PASS direct upstream UDP/TCP mixed batch repeat=$repeat to $PEER_LOGICAL_NAME"
  done
fi

FORWARDER_PORT="$UPSTREAM_PORT"
if [[ -n "$FAULT_PLAN" || -n "$SIMULTANEOUS_FAULT_PLAN" || "$TRANSPARENT_PROXY" == 1 ]]; then
  PROXY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  proxy_args=(--listen-port "$PROXY_PORT" --upstream-port "$UPSTREAM_PORT"
    --fault-delay-ms "$FAULT_DELAY_MS"
    --udp-timeout-seconds "$fault_udp_timeout_seconds")
  [[ "$TRANSPARENT_PROXY" != 1 ]] || proxy_args+=(--transparent)
  [[ "$PROXY_TRACE_FRAMES" != 1 ]] || proxy_args+=(--trace-frames)
  if [[ -n "$FAULT_QNAME_PATTERNS" ]]; then
    proxy_args+=(--fault-qname-patterns "$FAULT_QNAME_PATTERNS")
  else
    proxy_args+=(--fault-qname-pattern 'fault-*.test.')
  fi
  if [[ -n "$FAULT_PLAN" ]]; then
    proxy_args+=(--fault-plan "$FAULT_PLAN")
  elif [[ -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
    proxy_args+=(--simultaneous-fault-plan "$SIMULTANEOUS_FAULT_PLAN")
  fi
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-fault-proxy.py" \
    "${proxy_args[@]}" > "$WORK_DIR/fault-proxy.log" 2>&1 &
  FAULT_PROXY_PID=$!
  proxy_ready=0
  for _ in $(seq 1 50); do
    if grep -q '^READY ' "$WORK_DIR/fault-proxy.log"; then proxy_ready=1; break; fi
    if ! kill -0 "$FAULT_PROXY_PID" 2>/dev/null; then cat "$WORK_DIR/fault-proxy.log" >&2; exit 1; fi
    sleep 0.1
  done
  [[ "$proxy_ready" == 1 ]] || { cat "$WORK_DIR/fault-proxy.log" >&2; echo "TCP fault proxy did not become ready" >&2; exit 1; }
  if [[ "$PROXY_UDP_BATCH_PROBE" == 1 ]]; then
    proxy_probe_args=(--expect-aa clear --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
    [[ "$LISTENER_PEER" != bind && "$LISTENER_PEER" != unbound && "$LISTENER_PEER" != coredns-1.10.1 && "$LISTENER_PEER" != coredns-1.15.0 && "$LISTENER_PEER" != powerdns-5.4.9 && "$LISTENER_PEER" != knot-6.5.1 ]] || proxy_probe_args+=(--allow-short-tcp-frame)
    proxy_probe_owners=(aaa bbb ccc ddd)
    for repeat in $(seq 1 "$DIRECT_UPSTREAM_UDP_BATCH_REPEATS"); do
      proxy_probe_pids=()
      for owner in "${proxy_probe_owners[@]}"; do
        python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
          --server 127.0.0.1 --port "$PROXY_PORT" --name "fault-$owner.test" \
          --transport udp --timeout 10 "${proxy_probe_args[@]}" \
          > "$WORK_DIR/proxy-upstream-$owner-r$repeat.log" 2>&1 &
        proxy_probe_pids+=("$!")
      done
      for index in "${!proxy_probe_pids[@]}"; do
        owner="${proxy_probe_owners[$index]}"
        if ! wait "${proxy_probe_pids[$index]}"; then
          cat "$WORK_DIR/proxy-upstream-$owner-r$repeat.log" >&2 || true
          cat "$WORK_DIR/fault-proxy.log" >&2 || true
          echo "proxy UDP batch failed repeat=$repeat owner=$owner" >&2
          exit 1
        fi
        cat "$WORK_DIR/proxy-upstream-$owner-r$repeat.log"
      done
      echo "PASS proxy UDP batch repeat=$repeat to $PEER_LOGICAL_NAME"
    done
  fi
  FORWARDER_PORT="$PROXY_PORT"
fi

cat > "$WORK_DIR/rdns.toml" <<EOF
[server]
mode = "$LISTENER_MODE"
pidfile = "$WORK_DIR/rdns.pid"
[listeners]
udp = ["127.0.0.1:$RDNS_PORT"]
tcp = ["127.0.0.1:$RDNS_PORT"]
[resolver]
forwarders = ["127.0.0.1:$FORWARDER_PORT"]
dnssec = false
qname_minimization = false
query_timeout_ms = $FAULT_QUERY_TIMEOUT_MS
[authoritative]
source = "$([[ "$LISTENER_MODE" == both ]] && echo zone-files || echo none)"
directory = "$WORK_DIR/zones"
[control]
socket = "$WORK_DIR/control.sock"
[logging]
level = "$LOG_LEVEL"
format = "text"
[security]
sandbox = false
[edns]
# The upstream answer is sized to the 65,535-byte TCP limit for a query
# without cookies; a client cookie makes the peer add a server cookie and
# truncate. This harness tests framing, not cookies.
cookies_enabled = false
EOF

RDNS_LOCK_PATH="$WORK_DIR/rdns.lock" "$ROOT_DIR/target/release/rdns" \
  -c "$WORK_DIR/rdns.toml" > "$WORK_DIR/rdns.log" 2>&1 &
SERVER_PID=$!
ready=0
last_probe=""
for _ in $(seq 1 50); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then cat "$WORK_DIR/rdns.log" >&2; exit 1; fi
  if last_probe="$(python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$RDNS_PORT" --name udp-large.test --transport udp --timeout 0.5 2>&1)"; then
    ready=1; break
  fi
  sleep 0.2
done
[[ "$ready" == 1 ]] || { cat "$WORK_DIR/rdns.log" >&2; printf '%s\n' "$last_probe" >&2; echo "rDNS UDP listener did not recover a complete upstream TCP response" >&2; exit 1; }

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "listener_peer=$LISTENER_PEER"
echo "server_mode=$LISTENER_MODE"
echo "listener_peer_logical_name=$PEER_LOGICAL_NAME"
if [[ "$LISTENER_PEER" == unbound ]]; then
  echo "bind_image=$BIND_IMAGE"
  echo "bind_version=$(docker exec "$NAME" named -V 2>&1 | head -1)"
  echo "unbound_image=$UNBOUND_IMAGE@$UNBOUND_IMAGE_DIGEST"
  echo "unbound_version=$(docker logs "$UNBOUND_NAME" 2>&1 | grep -m1 -F 'start of service (unbound ' || true)"
elif [[ "$LISTENER_PEER" == coredns-* ]]; then
  echo "coredns_image=$COREDNS_IMAGE"
  echo "coredns_image_digest=$COREDNS_IMAGE_DIGEST"
  echo "coredns_version=$EXPECTED_COREDNS_VERSION"
elif [[ "$LISTENER_PEER" == powerdns-5.4.9 ]]; then
  echo "powerdns_image=$POWERDNS_IMAGE"
  echo "powerdns_version=$PEER_LOGICAL_NAME"
elif [[ "$LISTENER_PEER" == knot-6.5.1 ]]; then
  echo "knot_image=$KNOT_IMAGE"
  echo "knot_image_digest=$KNOT_IMAGE_DIGEST"
  echo "knot_version=$(docker exec "$KNOT_NAME" /usr/bin/knot-resolver --version 2>&1 | sed -n '1p')"
else
  echo "bind_image=$BIND_IMAGE"
  echo "bind_version=$(docker exec "$NAME" named -V 2>&1 | head -1)"
fi
echo "rdns_binary_sha256=$(shasum -a 256 "$ROOT_DIR/target/release/rdns" | awk '{print $1}')"
echo "query_timeout_ms=$FAULT_QUERY_TIMEOUT_MS"
echo "answer_count=$ANSWER_COUNT"
echo "txt_bytes=$TXT_BYTES"
echo "final_txt_bytes=$FINAL_TXT_BYTES"
if [[ "$LISTENER_MODE" == both ]]; then
  contract_name=local.auth.test
  contract_role=both
else
  contract_name=udp-large.test
  contract_role=resolver
fi
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" "$contract_role" "$contract_name" 16
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" "$contract_role" "$contract_name" 16 tcp-corpus
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" "$contract_role" "$contract_name" 16 tcp-fragmented
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" "$contract_role" "$contract_name" 16 udp
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" "$contract_role" "$contract_name" 16 udp-corpus
python3 "$ROOT_DIR/tests/conformance/both-mode-tcp-frame-contract.py" \
  "$RDNS_PORT" "$contract_role" "$contract_name" 16 tcp-reset-matrix "$RDNS_PORT"
if [[ "$LISTENER_MODE" == both ]]; then
  recursive_flags="$(dig @127.0.0.1 -p "$RDNS_PORT" udp-large.test TXT +noall +comments +answer +time=2 +tries=1 2>&1)"
  grep -q 'status: NOERROR' <<< "$recursive_flags"
  grep -Eiq 'flags:.*\bra\b' <<< "$recursive_flags"
  ! grep -Eiq 'flags:.*\baa\b' <<< "$recursive_flags"
  echo "PASS both-mode recursive answer carries RA without AA"
fi
for name in udp-large.test tcp-large.test; do
  listener_probe_args=(--expect-aa clear --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
  # A complete upstream RRset may use a shorter frame when the peer chooses
  # different legal name compression; the probe still checks every answer/RDATA.
  [[ "$LISTENER_PEER" != bind && "$LISTENER_PEER" != unbound && "$LISTENER_PEER" != coredns-1.10.1 && "$LISTENER_PEER" != coredns-1.15.0 && "$LISTENER_PEER" != powerdns-5.4.9 && "$LISTENER_PEER" != knot-6.5.1 ]] || listener_probe_args+=(--allow-short-tcp-frame)
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$RDNS_PORT" --name "$name" --transport udp "${listener_probe_args[@]}"
  python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
    --server 127.0.0.1 --port "$RDNS_PORT" --name "$name" --transport tcp "${listener_probe_args[@]}"
done
echo "PASS real recursive rDNS UDP listener returns TC within EDNS 1232; TCP listener returns the complete RRset after upstream TCP fallback (wire cap 65,535 octets)"

if [[ "$LISTENER_UDP_BATCH_PROBE" == 1 ]]; then
  read -r -a owners <<< "$FAULT_OWNERS"
  (( ${#owners[@]} == 4 )) || {
    echo "RDNS_LISTENER_FAULT_OWNERS must contain exactly four owners for RDNS_LISTENER_UDP_BATCH_PROBE" >&2
    exit 2
  }
  batch_pids=()
  batch_logs=()
  if [[ "$LISTENER_BATCH_CLIENT_TRANSPORT" == udp ]]; then
    batch_tc_args=(--expect-tc set)
  else
    batch_tc_args=(--expect-tc clear)
  fi
  for owner in "${owners[@]}"; do
    batch_log="$WORK_DIR/listener-${LISTENER_BATCH_CLIENT_TRANSPORT}-batch-$owner.log"
    python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
      --server 127.0.0.1 --port "$RDNS_PORT" --name "fault-$owner.test" \
      --transport "$LISTENER_BATCH_CLIENT_TRANSPORT" --expect-aa clear "${batch_tc_args[@]}" \
      --timeout "$fault_udp_timeout_seconds" \
      --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" \
      --expected-answer-count "$ANSWER_COUNT" --allow-short-tcp-frame \
      > "$batch_log" 2>&1 &
    batch_pids+=("$!")
    batch_logs+=("$batch_log")
  done
  for index in "${!batch_pids[@]}"; do
    if ! wait "${batch_pids[$index]}"; then
      cat "${batch_logs[$index]}" >&2
      echo "listener $LISTENER_BATCH_CLIENT_TRANSPORT batch failed owner=${owners[$index]}" >&2
      exit 1
    fi
    cat "${batch_logs[$index]}"
  done
  echo "PASS four concurrent $LISTENER_BATCH_CLIENT_TRANSPORT listener queries without injected TCP faults"
fi

if [[ -n "$FAULT_PLAN" || -n "$SIMULTANEOUS_FAULT_PLAN" ]]; then
  fault_schedule="${FAULT_PLAN:-$SIMULTANEOUS_FAULT_PLAN}"
  echo "fault_plan=$fault_schedule"
  echo "fault_delay_ms=$FAULT_DELAY_MS"
  echo "fault_client_transport=$FAULT_CLIENT_TRANSPORT"
  read -r -a owners <<< "$FAULT_OWNERS"
  (( ${#owners[@]} >= 1 && ${#owners[@]} <= 4 )) || {
    echo "RDNS_LISTENER_FAULT_OWNERS must contain one to four owners" >&2
    exit 2
  }
  for owner in "${owners[@]}"; do
    [[ "$owner" == aaa || "$owner" == bbb || "$owner" == ccc || "$owner" == ddd ]] || {
      echo "RDNS_LISTENER_FAULT_OWNERS entries must be aaa, bbb, ccc, or ddd" >&2
      exit 2
    }
  done
  probe_pids=()
  fault_probe_args=(--expect-aa clear --final-txt-bytes "$FINAL_TXT_BYTES" --txt-bytes "$TXT_BYTES" --expected-answer-count "$ANSWER_COUNT")
  fault_probe_timeout_seconds=10
  if (( FAULT_QUERY_TIMEOUT_MS > 0 )); then
    fault_probe_timeout_seconds=$(((FAULT_QUERY_TIMEOUT_MS + 999) / 1000 + 5))
  fi
  fault_probe_args+=(--timeout "$fault_probe_timeout_seconds")
  [[ "$LISTENER_PEER" != bind && "$LISTENER_PEER" != unbound && "$LISTENER_PEER" != coredns-1.10.1 && "$LISTENER_PEER" != coredns-1.15.0 && "$LISTENER_PEER" != powerdns-5.4.9 && "$LISTENER_PEER" != knot-6.5.1 ]] || fault_probe_args+=(--allow-short-tcp-frame)
  for owner in "${owners[@]}"; do
    python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
      --server 127.0.0.1 --port "$RDNS_PORT" --name "fault-$owner.test" \
      --transport "$FAULT_CLIENT_TRANSPORT" "${fault_probe_args[@]}" \
      > "$WORK_DIR/fault-$owner.log" 2>&1 &
    probe_pids+=("$!")
  done
  for index in "${!probe_pids[@]}"; do
    if ! wait "${probe_pids[$index]}"; then
      cat "$WORK_DIR"/fault-*.log >&2 || true
      cat "$WORK_DIR/fault-proxy.log" >&2 || true
      cat "$WORK_DIR/rdns.log" >&2 || true
      exit 1
    fi
    cat "$WORK_DIR/fault-${owners[$index]}.log"
  done
  recovery_transport=tcp
  [[ "$FAULT_CLIENT_TRANSPORT" != tcp ]] || recovery_transport=udp
  for owner in "${owners[@]}"; do
    python3 "$ROOT_DIR/tests/conformance/recursive-tcp-listener-max-frame-probe.py" \
      --server 127.0.0.1 --port "$RDNS_PORT" --name "fault-$owner.test" \
      --transport "$recovery_transport" "${fault_probe_args[@]}"
  done
  expected_faults="$(awk -F, '{print NF}' <<< "$fault_schedule")"
  actual_faults="$(grep -c '^INJECTED ' "$WORK_DIR/fault-proxy.log")"
  [[ "$actual_faults" == "$expected_faults" ]]
  grep -q "RECOVERED after_faults=${expected_faults} " "$WORK_DIR/fault-proxy.log"
  cat "$WORK_DIR/fault-proxy.log"
  echo "PASS $LISTENER_MODE-mode UDP/TCP client recovery after $actual_faults upstream TCP faults; $recovery_transport controls passed"
fi
