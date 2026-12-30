#!/usr/bin/env bash
set -Eeuo pipefail

# Verify rDNS's forwarding resolver against the official PowerDNS Recursor
# master-branch test image. It forwards only test. to local BIND; no public
# DNS is used. This mutable upstream channel is for interoperability testing,
# not a stable-release compatibility claim.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/tests/conformance/interop-timeout-validation.sh"
validate_interop_timeout
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
PDNS_IMAGE_DIGEST="sha256:c44e263d8d1969b563a01f7843d41f3efd337434f1452a0b8e7fd8d69ade52ee"
PDNS_IMAGE="powerdns/pdns-recursor-master@${PDNS_IMAGE_DIGEST}"
NAME="rdns-recursive-powerdns-$$"
NETWORK="$NAME-net"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-recursive-powerdns.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
BIND_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
PDNS_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$NAME-pdns" 2>/dev/null || true
    docker logs "$NAME-bind" 2>/dev/null || true
  fi
  docker rm -f "$NAME-pdns" "$NAME-bind" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

PDNS_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$PDNS_IMAGE")"
if [[ "$PDNS_REPO_DIGESTS" != *"$PDNS_IMAGE_DIGEST"* ]]; then
  echo "Cached PowerDNS Recursor image digest does not match the pinned test image" >&2
  echo "expected=$PDNS_IMAGE_DIGEST actual=$PDNS_REPO_DIGESTS" >&2
  exit 1
fi

python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import os
import sys

root = Path(sys.argv[1])
zone = [
    "$ORIGIN test.",
    "$TTL 60",
    "@ IN SOA ns.test. hostmaster.test. 2026102701 3600 900 604800 60",
    "@ IN NS ns.test.",
    "ns IN A 192.0.2.53",
]
rr_count = int(os.environ.get("RDNS_INTEROP_RR_COUNT", "8"))
if not 1 <= rr_count <= 245:
    raise SystemExit("RDNS_INTEROP_RR_COUNT must be in [1, 245]")
for owner in ("large-a", "large-b"):
    for index in range(rr_count):
        txt_length = int(os.environ.get("RDNS_INTEROP_FINAL_TXT_BYTES", "54")) if rr_count == 245 and index == 244 else (255 if rr_count == 245 else 240)
        prefix = f"{index:03d}" if rr_count == 245 else str(index)
        value = prefix + "x" * (txt_length - len(prefix))
        zone.append(f'{owner} IN TXT "{value}"')
(root / "db.test").write_text("\n".join(zone) + "\n")
(root / "named.conf").write_text('''
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  max-records-per-type 1000;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "test" { type master; file "/work/db.test"; };
''')
(root / "recursor.conf.template").write_text('''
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
  serve_rfc6761: false
  hint_file: no-refresh
  forward_zones:
    - zone: test.
      forwarders:
        - BIND_IP
''')
PY

docker network create "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$NAME-bind" \
  --network "$NETWORK" \
  -p "127.0.0.1:${BIND_PORT}:53/udp" -p "127.0.0.1:${BIND_PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME-bind")"

python3 - "$WORK_DIR" "$BIND_IP" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
template = (root / "recursor.conf.template").read_text()
(root / "recursor.conf").write_text(template.replace("BIND_IP", sys.argv[2]))
PY

docker run -d --name "$NAME-pdns" --network "$NETWORK" \
  -p "127.0.0.1:${PDNS_PORT}:5053/udp" -p "127.0.0.1:${PDNS_PORT}:5053/tcp" \
  -v "$WORK_DIR/recursor.conf:/etc/powerdns/recursor.conf:ro" \
  "$PDNS_IMAGE" >/dev/null
if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME-pdns")" != true ]]; then
  echo "PowerDNS Recursor exited during startup" >&2
  docker logs "$NAME-pdns" >&2 || true
  exit 1
fi

for query_name in large-a.test large-b.test; do
  output=""
  ready=0
  for _ in $(seq 1 30); do
    output="$(dig @127.0.0.1 -p "$PDNS_PORT" "$query_name" TXT +bufsize=1232 +ignore +time=1 +tries=1 2>&1 || true)"
    if grep -Eq 'flags:.*\btc\b' <<< "$output"; then
      printf 'PASS PowerDNS Recursor returns UDP TC for %s at 1232-byte EDNS size\n' "$query_name"
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    printf '%s\n' "$output" >&2
    echo "PowerDNS Recursor did not return a truncated UDP response for $query_name" >&2
    exit 1
  fi
done

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "powerdns_image=$PDNS_IMAGE"
echo "powerdns_image_digest=$PDNS_IMAGE_DIGEST"
echo "powerdns_image_arch=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$PDNS_IMAGE")"
docker exec "$NAME-pdns" pdns_recursor --version 2>&1 | head -1
RDNS_INTEROP_SERVER="127.0.0.1:$PDNS_PORT" \
RDNS_INTEROP_EXPECT_ANSWERS="${RDNS_INTEROP_RR_COUNT:-8}" \
RDNS_INTEROP_EXPECT_AA=false \
RDNS_INTEROP_RECURSIVE_UPSTREAM=true \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::iterator::tests::resolver_upstream_interop_retries_truncated_answers_over_shared_tcp \
  -- --ignored --exact --nocapture --test-threads=1

echo "PASS rDNS forwarder completed two concurrent PowerDNS Recursor lookups over UDP-TC/TCP fallback"
