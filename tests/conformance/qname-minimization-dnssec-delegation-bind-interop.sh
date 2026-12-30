#!/usr/bin/env bash
set -Eeuo pipefail

# Validate RFC 9156 through a signed root -> .com delegation and a signed
# intermediate NODATA answer. The whole test runs on an internal Docker net.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-qname-dnssec-delegation-$$"
NETWORK="$RUN_ID-net"
TEST_IMAGE="$RUN_ID-test:local"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-qname-dnssec-delegation.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
ROOT_CONTAINER="$RUN_ID-root"
COM_CONTAINER="$RUN_ID-com"
TEST_CONTAINER="$RUN_ID-test"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$ROOT_CONTAINER" 2>/dev/null || true
    docker logs "$COM_CONTAINER" 2>/dev/null || true
    docker logs "$TEST_CONTAINER" 2>/dev/null || true
  fi
  docker rm -f "$ROOT_CONTAINER" "$COM_CONTAINER" "$TEST_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker image rm "$TEST_IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR/root" "$WORK_DIR/com" "$WORK_DIR/keys"
cat >"$WORK_DIR/root/db.root" <<'ZONE'
$ORIGIN .
$TTL 300
@ IN SOA a.root. hostmaster.root. 2026102801 3600 900 604800 300
@ IN NS a.root.
a.root. IN A 198.18.0.53
com. IN NS ns.com.
ns.com. IN A 198.18.0.54
ZONE
cat >"$WORK_DIR/com/db.com" <<'ZONE'
$ORIGIN com.
$TTL 300
@ IN SOA ns.com. hostmaster.com. 2026102801 3600 900 604800 300
@ IN NS ns.com.
ns IN A 198.18.0.54
example IN TXT "signed intermediate NODATA under a real delegation"
www.example IN A 192.0.2.30
ZONE

docker run --platform linux/amd64 --rm \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    root_ksk="$(cd /work/keys && dnssec-keygen -q -a ED25519 -n ZONE -f KSK .)"
    root_zsk="$(cd /work/keys && dnssec-keygen -q -a ED25519 -n ZONE .)"
    com_ksk="$(cd /work/keys && dnssec-keygen -q -a ED25519 -n ZONE -f KSK com.)"
    com_zsk="$(cd /work/keys && dnssec-keygen -q -a ED25519 -n ZONE com.)"
    cat "/work/keys/${root_ksk}.key" "/work/keys/${root_zsk}.key" > /work/root-keys.txt
    { printf "%s\n" "\$TTL 300"; cat "/work/keys/${com_ksk}.key"; } > /work/com-ksk.zone
    dnssec-dsfromkey -2 -f /work/com-ksk.zone com. >> /work/root/db.root
    dnssec-signzone -3 DEADBEEF -S -K /work/keys -o . -f /work/root/db.root.signed /work/root/db.root
    dnssec-signzone -3 DEADBEEF -S -K /work/keys -o com. -f /work/com/db.com.signed /work/com/db.com
  '

for item in "root|.|db.root.signed" "com|com.|db.com.signed"; do
  name="${item%%|*}"
  rest="${item#*|}"
  origin="${rest%%|*}"
  file="${rest#*|}"
  cat >"$WORK_DIR/$name/named.conf" <<CONF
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
zone "$origin" { type master; file "/work/$file"; };
CONF
done

docker network create --internal --subnet 198.18.0.0/24 "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$ROOT_CONTAINER" --network "$NETWORK" --ip 198.18.0.53 \
  -v "$WORK_DIR/root:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --rm --name "$COM_CONTAINER" --network "$NETWORK" --ip 198.18.0.54 \
  -v "$WORK_DIR/com:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

docker build --platform "$HOST_PLATFORM" -f "$ROOT_DIR/tests/conformance/qname-minimization-dnssec-test.Dockerfile" \
  -t "$TEST_IMAGE" "$ROOT_DIR"

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "test_runner_image=$(docker image inspect --format '{{.Id}}' "$TEST_IMAGE")"
echo "root_authority=198.18.0.53"
echo "com_authority=198.18.0.54"

docker run --rm --name "$TEST_CONTAINER" --network "$NETWORK" --memory=4g --cpus=4 \
  -v "$WORK_DIR/root-keys.txt:/work/root-keys.txt:ro" \
  -e RDNS_QNAME_DNSSEC_SERVER=198.18.0.53:53 \
  -e RDNS_QNAME_DNSSEC_KEYS_FILE=/work/root-keys.txt \
  -e RDNS_QNAME_DNSSEC_DENIAL=NSEC3 \
  -e RDNS_QNAME_DNSSEC_DELEGATION=1 \
  "$TEST_IMAGE"

root_logs="$(docker logs "$ROOT_CONTAINER" 2>&1)"
com_logs="$(docker logs "$COM_CONTAINER" 2>&1)"
for spec in "$ROOT_CONTAINER|$root_logs|query: com IN A|1" "$COM_CONTAINER|$com_logs|query: example.com IN A|1" "$COM_CONTAINER|$com_logs|query: www.example.com IN A|2" "$ROOT_CONTAINER|$root_logs|query: com IN DS|1" "$COM_CONTAINER|$com_logs|query: com IN DNSKEY|1"; do
  container="${spec%%|*}"
  rest="${spec#*|}"
  logs="${rest%%|*}"
  rest="${rest#*|}"
  pattern="${rest%%|*}"
  expected="${rest##*|}"
  count="$(grep -F "$pattern" <<<"$logs" | wc -l | tr -d ' ')"
  if [[ "$count" != "$expected" ]]; then
    echo "unexpected query count for '$pattern' at $container: expected $expected, got $count" >&2
    grep -E 'query: .* IN (A|DS|DNSKEY)' <<<"$logs" >&2 || true
    exit 1
  fi
  echo "PASS $container observed $expected matching query: $pattern"
done

if grep -E 'query: www\.example\.com IN A' <<<"$root_logs" >/dev/null; then
  echo "final QNAME leaked to root authority" >&2
  exit 1
fi
echo "PASS signed NSEC3 root -> .com DS chain and NODATA cache remained local; no external DNS queried"
