#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise RFC 2308 negative-answer wire handling against a pinned independent
# BIND authority. Query logging verifies NXDOMAIN's name-wide cache scope and
# NODATA's query-type-specific scope at the upstream boundary.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0"
UNBOUND_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
NAME="rdns-rfc2308-bind-$$"
NETWORK="$NAME-net"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc2308-bind.XXXXXX")"
chmod 0755 "$WORK_DIR"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
UNBOUND_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$NAME-unbound" 2>/dev/null || true
    docker logs "$NAME" 2>/dev/null || true
  fi
  docker rm -f "$NAME-unbound" "$NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
(root / "db.test").write_text("""$ORIGIN test.
$TTL 60
@ IN SOA ns.test. hostmaster.test. 2026102701 3600 900 604800 60
@ IN NS ns.test.
ns IN A 192.0.2.53
owner-with-a IN A 192.0.2.10
alias-nxdomain IN CNAME missing-cname-target.test.
alias-nodata IN CNAME owner-with-a.test.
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
zone "test." { type master; file "/work/db.test"; };
''')
PY

UNBOUND_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
if [[ "$UNBOUND_REPO_DIGESTS" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
  echo "Cached Unbound image digest does not match the pinned test image" >&2
  echo "expected=$UNBOUND_IMAGE_DIGEST actual=$UNBOUND_REPO_DIGESTS" >&2
  exit 1
fi

docker network create "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$NAME" --network "$NETWORK" \
  -p "127.0.0.1:${PORT}:53/udp" -p "127.0.0.1:${PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

ready=0
for _ in $(seq 1 30); do
  if dig @127.0.0.1 -p "$PORT" owner-with-a.test A +norecurse +time=1 +tries=1 2>&1 | grep -q 'status: NOERROR'; then
    ready=1
    break
  fi
  sleep 1
done
if (( ready == 0 )); then
  echo "BIND RFC 2308 authority did not become ready" >&2
  exit 1
fi

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker exec "$NAME" named -V 2>&1 | head -1)"
echo "unbound_image=$UNBOUND_IMAGE@$UNBOUND_IMAGE_DIGEST"
RDNS_RFC2308_BIND_AUTHORITY="127.0.0.1:$PORT" \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::recursive::tests::rfc2308_bind_authority_interop_preserves_nxdomain_and_nodata_scope \
  -- --ignored --exact --nocapture --test-threads=1

BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")"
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
  log-queries: yes

forward-zone:
  name: "test."
  forward-addr: ${BIND_IP}@53
  forward-first: no
EOF
chmod 644 "$WORK_DIR/unbound.conf"
docker run -d --name "$NAME-unbound" --network "$NETWORK" \
  -p "127.0.0.1:${UNBOUND_PORT}:5053/udp" -p "127.0.0.1:${UNBOUND_PORT}:5053/tcp" \
  -v "$WORK_DIR/unbound.conf:/usr/local/unbound/unbound.conf:ro" \
  "$UNBOUND_IMAGE" >/dev/null
ready=0
for _ in $(seq 1 30); do
  output="$(dig @127.0.0.1 -p "$UNBOUND_PORT" alias-nxdomain.test A +time=1 +tries=1 2>&1 || true)"
  if grep -q 'status: NXDOMAIN' <<< "$output" && grep -q 'alias-nxdomain.test.*CNAME' <<< "$output"; then
    ready=1
    break
  fi
  sleep 1
done
if (( ready == 0 )); then
  printf '%s\n' "$output" >&2
  echo "Unbound did not return the expected CNAME-to-NXDOMAIN chain" >&2
  exit 1
fi
RDNS_RFC2308_UNBOUND_RECURSOR="127.0.0.1:$UNBOUND_PORT" \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::recursive::tests::rfc2308_unbound_cname_negative_interop_preserves_terminal_cache_scope \
  -- --ignored --exact --nocapture --test-threads=1

refused_control="$(dig @127.0.0.1 -p "$PORT" refused.other A +norecurse +time=1 +tries=1 2>&1 || true)"
if ! grep -q 'status: REFUSED' <<< "$refused_control"; then
  printf '%s\n' "$refused_control" >&2
  echo "expected the independent BIND authority to return REFUSED outside its zone" >&2
  exit 1
fi
RDNS_RFC2308_BIND_AUTHORITY="127.0.0.1:$PORT" \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::recursive::tests::rfc8767_bind_refused_answer_serves_stale \
  -- --ignored --exact --nocapture --test-threads=1
RDNS_RFC2308_BIND_AUTHORITY="127.0.0.1:$PORT" \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::recursive::tests::rfc8767_bind_nxdomain_replaces_prior_stale_answer \
  -- --ignored --exact --nocapture --test-threads=1
RDNS_RFC2308_BIND_AUTHORITY="127.0.0.1:$PORT" \
  cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::recursive::tests::rfc8767_bind_nodata_replaces_prior_stale_answer \
  -- --ignored --exact --nocapture --test-threads=1

logs="$(docker logs "$NAME" 2>&1)"
count_queries() {
  { grep -F "$1" <<< "$logs" || true; } | wc -l | tr -d ' '
}
nxdomain_a="$(count_queries 'query: missing-negative-cache.test IN A')"
nxdomain_aaaa="$(count_queries 'query: missing-negative-cache.test IN AAAA')"
nodata_aaaa="$(count_queries 'query: owner-with-a.test IN AAAA')"
nodata_txt="$(count_queries 'query: owner-with-a.test IN TXT')"
refused_queries="$(count_queries 'query: refused.other IN A')"
if [[ "$nxdomain_a" != 2 || "$nxdomain_aaaa" != 0 || "$nodata_aaaa" != 3 || "$nodata_txt" != 3 || "$refused_queries" != 2 ]]; then
  printf '%s\n' "$logs" >&2
  echo "unexpected BIND upstream query counts: NXDOMAIN A=$nxdomain_a AAAA=$nxdomain_aaaa NODATA AAAA=$nodata_aaaa TXT=$nodata_txt REFUSED=$refused_queries" >&2
  exit 1
fi

echo "bind_nxdomain_query_count=$nxdomain_a across normal and stale cases; cross-QTYPE requery=$nxdomain_aaaa"
echo "bind_nodata_queries=AAAA:$nodata_aaaa,TXT:$nodata_txt"
echo "bind_refused_control=REFUSED; rDNS stale fallback queried BIND once (plus control query)"
echo "bind_unbound_cname=recursive NXDOMAIN/NODATA chains preserved with terminal cache scope"
echo "PASS BIND/Unbound RFC 2308 CNAME negative-cache and RFC 8767 stale interoperability"
