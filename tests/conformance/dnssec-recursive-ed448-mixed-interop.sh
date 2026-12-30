#!/usr/bin/env bash
set -Eeuo pipefail

# Verify rDNS recursive DNSSEC validation through a signed root profile with
# mixed RSA/ECDSA/Ed448 signatures and an Ed448 root trust anchor. BIND is the
# only authority and all traffic remains on an internal Docker network.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
ALGORITHMS="${RDNS_DNSSEC_ALGORITHMS:-8 10 13 14 16}"
ANCHOR_ALGORITHM="${RDNS_DNSSEC_ANCHOR_ALGORITHM:-16}"
RUN_ID="rdns-dnssec-recursive-ed448-$$"
NETWORK="$RUN_ID-net"
TEST_IMAGE="$RUN_ID-test:local"
BIND_NAME="$RUN_ID-bind"
TEST_NAME="$RUN_ID-test"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dnssec-recursive-ed448.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$BIND_NAME" 2>/dev/null || true
  fi
  docker rm -f "$TEST_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ "${RDNS_KEEP_TEST_IMAGE:-0}" != "1" ]]; then
    docker image rm "$TEST_IMAGE" >/dev/null 2>&1 || true
  fi
  # Peer containers write files as their own user; remove those as root.
  rm -rf "$WORK_DIR" 2>/dev/null || {
    docker run --rm --user 0 -v "$WORK_DIR:/work" --entrypoint /bin/sh "$BIND_IMAGE" \
      -c 'rm -rf /work/* /work/.[!.]* /work/..?*' >/dev/null 2>&1 || true
    rm -rf "$WORK_DIR" >/dev/null 2>&1 || true
  }
  exit "$exit_code"
}
trap cleanup EXIT

repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$BIND_IMAGE")"
[[ "$repo_digests" == *"${BIND_IMAGE##*@}"* ]] || {
  echo "cached BIND image does not match pinned digest: $repo_digests" >&2
  exit 1
}

cat > "$WORK_DIR/db.root" <<'ZONE'
$ORIGIN .
$TTL 300
@ IN SOA a.root. hostmaster.root. 2026102801 3600 900 604800 300
@ IN NS a.root.
a.root. IN A 198.19.0.53
com. IN A 192.0.2.1
example.com. IN A 192.0.2.2
www.example.com. IN A 192.0.2.3
ZONE

docker run --platform linux/amd64 --rm -e RDNS_DNSSEC_ALGORITHMS="$ALGORITHMS" \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    mkdir -p /work/keys
    ed448_ksk=""
    for number in $RDNS_DNSSEC_ALGORITHMS; do
      case "$number" in
        8) algorithm=RSASHA256 ;;
        10) algorithm=RSASHA512 ;;
        13) algorithm=ECDSAP256SHA256 ;;
        14) algorithm=ECDSAP384SHA384 ;;
        15) algorithm=ED25519 ;;
        16) algorithm=ED448 ;;
        *) echo "unsupported algorithm $number" >&2; exit 1 ;;
      esac
      ksk="$(cd /work/keys && dnssec-keygen -q -a "$algorithm" -n ZONE -f KSK .)"
      if [ "$number" = 16 ]; then ed448_ksk="$ksk"; fi
      (cd /work/keys && dnssec-keygen -q -a "$algorithm" -n ZONE .)
    done
    { printf "%s\n" "\$TTL 300"; cat "/work/keys/${ed448_ksk}.key"; } > /work/ed448-ksk.zone
    dnssec-dsfromkey -2 -f /work/ed448-ksk.zone . > /work/anchor.ds
    dnssec-signzone -S -K /work/keys -o . -f /work/root.signed /work/db.root
    dnssec-verify -o . /work/root.signed
  '

cat > "$WORK_DIR/named.conf" <<'CONF'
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
zone "." { type master; file "/work/root.signed"; };
CONF
cat "$WORK_DIR"/keys/K.+*.key > "$WORK_DIR/keys.txt"
python3 - "$WORK_DIR/anchor.ds" "$WORK_DIR/anchor.conf" <<'PY'
from pathlib import Path
import sys

source = Path(sys.argv[1]).read_text().splitlines()
fields = next(line.split() for line in source if " DS " in f" {line} ")
index = fields.index("DS")
key_tag, algorithm, digest_type, digest = fields[index + 1:index + 5]
Path(sys.argv[2]).write_text(
    f'trust-anchors {{ . static-ds {key_tag} {algorithm} {digest_type} "{digest}"; }};\n'
)
PY

docker network create --internal --subnet 198.19.0.0/24 "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --name "$BIND_NAME" --network "$NETWORK" --ip 198.19.0.53 \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

docker build --platform "$HOST_PLATFORM" -f "$ROOT_DIR/tests/conformance/dnssec-recursive-ed448-test.Dockerfile" \
  -t "$TEST_IMAGE" "$ROOT_DIR"

zone_sha256="$(shasum -a 256 "$WORK_DIR/root.signed" | awk '{print $1}')"
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "signing_algorithms=$ALGORITHMS"
echo "trust_anchor_algorithm=$ANCHOR_ALGORITHM"
echo "signed_root_zone_sha256=$zone_sha256"
echo "bind_image=$BIND_IMAGE"
echo "test_runner_image=$(docker image inspect --format '{{.Id}}' "$TEST_IMAGE")"

bind_validation="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" --entrypoint /usr/bin/delv "$BIND_IMAGE" \
  -a /work/anchor.conf @198.19.0.53 www.example.com A 2>&1 || true)"
grep -F 'fully validated' <<< "$bind_validation" >/dev/null || {
  printf '%s\n' "$bind_validation" >&2
  echo "BIND delv did not validate the generated mixed-signature root profile" >&2
  exit 1
}
grep -F '192.0.2.3' <<< "$bind_validation" >/dev/null || {
  printf '%s\n' "$bind_validation" >&2
  echo "BIND delv did not return the expected fixture A record" >&2
  exit 1
}
echo "PASS BIND delv independently validated the generated mixed-signature root profile"
root_logs_before_rust="$(docker logs "$BIND_NAME" 2>&1)"

docker run --rm --name "$TEST_NAME" --network "$NETWORK" --memory=4g --cpus=4 \
  -v "$WORK_DIR/keys.txt:/work/keys.txt:ro" \
  -e RDNS_QNAME_DNSSEC_SERVER=198.19.0.53:53 \
  -e RDNS_QNAME_DNSSEC_KEYS_FILE=/work/keys.txt \
  -e RDNS_QNAME_DNSSEC_ANCHOR_ALGORITHM="$ANCHOR_ALGORITHM" \
  -e RDNS_QNAME_DNSSEC_DIRECT_ANCHOR=1 \
  "$TEST_IMAGE"

root_logs="$(docker logs "$BIND_NAME" 2>&1)"
assert_query_delta() {
  local pattern="$1" expected="$2" before after delta
  before="$(grep -F "$pattern" <<< "$root_logs_before_rust" | wc -l | tr -d ' ' || true)"
  after="$(grep -F "$pattern" <<< "$root_logs" | wc -l | tr -d ' ' || true)"
  delta=$((after - before))
  if [[ "$delta" != "$expected" ]]; then
    echo "unexpected recursive query count for '$pattern': expected $expected, got $delta" >&2
    grep -E 'query: .* IN (A|DNSKEY)' <<< "$root_logs" >&2 || true
    exit 1
  fi
  echo "PASS rDNS issued $delta wire queries: $pattern"
}
assert_query_delta 'query: com IN A' 2
assert_query_delta 'query: example.com IN A' 2
assert_query_delta 'query: www.example.com IN A' 4
assert_query_delta 'query: . IN DNSKEY' 2
echo "PASS rDNS authenticated the mixed-signature root DNSKEY RRset using anchor algorithm $ANCHOR_ALGORITHM and validated/reused minimized answers"
