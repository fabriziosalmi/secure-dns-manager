#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise RFC 9156 minimization through separate root, .com, and example.com
# BIND authorities. All addresses live on a disposable Docker-only network.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-qname-referral-$$"
NETWORK="$RUN_ID-net"
TEST_IMAGE="$RUN_ID-test:local"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-qname-referral.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
ROOT_CONTAINER="$RUN_ID-root"
COM_CONTAINER="$RUN_ID-com"
EXAMPLE_CONTAINER="$RUN_ID-example"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$ROOT_CONTAINER" 2>/dev/null || true
    docker logs "$COM_CONTAINER" 2>/dev/null || true
    docker logs "$EXAMPLE_CONTAINER" 2>/dev/null || true
  fi
  docker rm -f "$ROOT_CONTAINER" "$COM_CONTAINER" "$EXAMPLE_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker image rm "$TEST_IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR/root" "$WORK_DIR/com" "$WORK_DIR/example"
cat > "$WORK_DIR/root/db.root" <<'ZONE'
$ORIGIN .
$TTL 60
@ IN SOA a.root. hostmaster.root. 2026102801 3600 900 604800 60
@ IN NS a.root.
a.root. IN A 198.18.0.53
com. IN NS a.com.
a.com. IN A 198.18.0.54
ZONE
cat > "$WORK_DIR/com/db.com" <<'ZONE'
$ORIGIN com.
$TTL 60
@ IN SOA a.com. hostmaster.com. 2026102801 3600 900 604800 60
@ IN NS a.com.
a IN A 198.18.0.54
example IN NS ns.example.com.
ns.example IN A 198.18.0.55
ZONE
cat > "$WORK_DIR/example/db.example" <<'ZONE'
$ORIGIN example.com.
$TTL 60
@ IN SOA ns.example.com. hostmaster.example.com. 2026102801 3600 900 604800 60
@ IN NS ns.example.com.
ns IN A 198.18.0.55
www IN A 192.0.2.80
www IN MX 10 mail.example.com.
mail IN A 192.0.2.81
host.www.foo IN A 192.0.2.82
ZONE

for zone in root com example; do
  case "$zone" in
    root) origin="."; file="db.root" ;;
    com) origin="com."; file="db.com" ;;
    example) origin="example.com."; file="db.example" ;;
  esac
  cat > "$WORK_DIR/$zone/named.conf" <<CONF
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
logging {
  channel query_channel { stderr; severity info; print-time yes; };
  category queries { query_channel; };
};
zone "$origin" { type master; file "/work/$file"; };
CONF
done

docker network create --subnet 198.18.0.0/24 "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$ROOT_CONTAINER" --network "$NETWORK" --ip 198.18.0.53 \
  -v "$WORK_DIR/root:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --rm --name "$COM_CONTAINER" --network "$NETWORK" --ip 198.18.0.54 \
  -v "$WORK_DIR/com:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --rm --name "$EXAMPLE_CONTAINER" --network "$NETWORK" --ip 198.18.0.55 \
  -v "$WORK_DIR/example:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

docker build --platform "$HOST_PLATFORM" -f "$ROOT_DIR/tests/conformance/qname-minimization-test.Dockerfile" \
  -t "$TEST_IMAGE" "$ROOT_DIR"

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "test_runner_image=$(docker image inspect --format '{{.Id}}' "$TEST_IMAGE")"
echo "root_authority=198.18.0.53"
echo "com_authority=198.18.0.54"
echo "example_authority=198.18.0.55"

docker run --rm --network "$NETWORK" --memory=4g --cpus=4 \
  -e RDNS_QNAME_INTEROP_SERVER=198.18.0.53:53 "$TEST_IMAGE"

for check in \
  "$ROOT_CONTAINER|query: com\\.? IN A|3" \
  "$COM_CONTAINER|query: example\\.com\\.? IN A|2" \
  "$COM_CONTAINER|query: example\\.com\\.? IN DS|1"; do
  container="${check%%|*}"
  remainder="${check#*|}"
  query="${remainder%%|*}"
  expected="${remainder##*|}"
  count="$(docker logs "$container" 2>&1 | { grep -E "$query" || true; } | wc -l | tr -d ' ')"
  if [[ "$count" != "$expected" ]]; then
    docker logs "$container" >&2 || true
    echo "expected $expected matching query(ies) '$query' at $container, observed $count" >&2
    exit 1
  fi
  docker logs "$container" 2>&1 | grep -E "$query"
done

for container in "$ROOT_CONTAINER" "$COM_CONTAINER"; do
  if docker logs "$container" 2>&1 | grep -E 'query: .* IN MX' >/dev/null; then
    echo "client MX QTYPE leaked to an authority before the final name server: $container" >&2
    exit 1
  fi
done
if docker logs "$EXAMPLE_CONTAINER" 2>&1 | grep -E 'query: example\.com\.? IN DS' >/dev/null; then
  echo "parent-side DS query incorrectly reached the child authority" >&2
  exit 1
fi
if docker logs "$ROOT_CONTAINER" 2>&1 | grep -E 'query: (example\.com|www\.example\.com)' >/dev/null; then
  echo "QNAME suffix beyond the root's one-label minimization leaked to root" >&2
  exit 1
fi
if docker logs "$COM_CONTAINER" 2>&1 | grep -E 'query: (www|foo)\.' >/dev/null; then
  echo "QNAME suffix beyond the .com authority's one-label minimization leaked to .com" >&2
  exit 1
fi
for pair in "$ROOT_CONTAINER|com|A" "$COM_CONTAINER|example.com|A
DS"; do
  container="${pair%%|*}"
  remainder="${pair#*|}"
  owner="${remainder%%|*}"
  expected_types="${remainder#*|}"
  types="$(docker logs "$container" 2>&1 | awk -v owner="$owner" 'index($0, "query: " owner " IN ") { for (i = 1; i <= NF; i++) if ($i == "query:") print $(i + 3) }' | sort -u)"
  if [[ "$types" != "$expected_types" ]]; then
    echo "unexpected QTYPE set at $owner on $container; expected '$expected_types', observed: ${types:-none}" >&2
    exit 1
  fi
done

for check in \
  "$EXAMPLE_CONTAINER|query: foo\\.example\\.com\\.? IN A|1" \
  "$EXAMPLE_CONTAINER|query: www\\.foo\\.example\\.com\\.? IN MX|1"; do
  container="${check%%|*}"
  remainder="${check#*|}"
  query="${remainder%%|*}"
  expected="${remainder##*|}"
  count="$(docker logs "$container" 2>&1 | { grep -E "$query" || true; } | wc -l | tr -d ' ')"
  if [[ "$count" != "$expected" ]]; then
    docker logs "$container" >&2 || true
    echo "expected $expected matching empty-non-terminal query '$query', observed $count" >&2
    exit 1
  fi
  docker logs "$container" 2>&1 | grep -E "$query"
done

final_count="$(docker logs "$EXAMPLE_CONTAINER" 2>&1 | grep -E 'query: www\.example\.com\.? IN MX' | wc -l | tr -d ' ')"
if [[ "$final_count" != 1 ]]; then
  docker logs "$EXAMPLE_CONTAINER" 2>&1 | grep -E 'query: www\.example\.com' >&2 || true
  echo "expected exactly one final MX query at the example.com authority, observed $final_count" >&2
  exit 1
fi
docker logs "$EXAMPLE_CONTAINER" 2>&1 | grep -E 'query: www\.example\.com\.? IN MX'

echo "PASS root and .com saw minimized A queries; .com served parent-side DS absence; example.com received MX; QNAME and QTYPE boundaries held"
