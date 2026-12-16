#!/usr/bin/env bash
set -Eeuo pipefail

# Verify RFC 9156/RFC 8020 NXDOMAIN-cut behavior against an independent BIND
# root authority. The fixture is local-only and requires no public DNS access.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
NAME="rdns-qname-bind-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-qname-bind.XXXXXX")"
chmod 0755 "$WORK_DIR"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$NAME" 2>/dev/null || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
(root / "db.root").write_text("""$ORIGIN .
$TTL 60
@ IN SOA a.root. hostmaster.root. 2026102701 3600 900 604800 60
@ IN NS a.root.
a.root. IN A 192.0.2.53
com. IN NS a.com.
a.com. IN A 192.0.2.53
""")
(root / "db.com").write_text("""$ORIGIN com.
$TTL 60
@ IN SOA a.com. hostmaster.com. 2026102701 3600 900 604800 60
@ IN NS a.com.
a IN A 192.0.2.53
example IN DNAME example.net.
""")
(root / "named.conf").write_text('''
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  querylog yes;
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "." { type master; file "/work/db.root"; };
zone "com." { type master; file "/work/db.com"; };
''')
PY

docker run --platform linux/amd64 -d --rm --name "$NAME" \
  -p "127.0.0.1:${PORT}:53/udp" -p "127.0.0.1:${PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

ready=0
for _ in $(seq 1 30); do
  if dig @127.0.0.1 -p "$PORT" . SOA +norecurse +time=1 +tries=1 2>&1 | grep -q 'status: NOERROR'; then
    ready=1
    break
  fi
  sleep 1
done
if (( ready == 0 )); then
  echo "BIND root authority did not become ready" >&2
  exit 1
fi

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker exec "$NAME" named -V 2>&1 | head -1)"
RDNS_QNAME_INTEROP_SERVER="127.0.0.1:$PORT" \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::iterator::tests::qname_minimization_interop_cuts_authoritative_root_nxdomain \
  -- --ignored --exact --nocapture --test-threads=1

query_count="$(docker logs "$NAME" 2>&1 | grep -F 'no-such-tld-qname-test' | wc -l | tr -d ' ')"
if [[ "$query_count" != 1 ]]; then
  docker logs "$NAME" 2>&1 | grep -F 'no-such-tld-qname-test' >&2 || true
  echo "expected one minimized root query before NXDOMAIN cut; observed $query_count" >&2
  exit 1
fi
docker logs "$NAME" 2>&1 | grep -F 'no-such-tld-qname-test'
echo "PASS BIND authoritative NXDOMAIN was cut after one minimized QNAME; original client question was restored"

RDNS_QNAME_INTEROP_SERVER="127.0.0.1:$PORT" \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::iterator::tests::qname_minimization_interop_restores_dname_to_original_name \
  -- --ignored --exact --nocapture --test-threads=1
echo "PASS BIND .com DNAME response was restored as a CNAME for the original minimized query"
