#!/usr/bin/env bash
set -Eeuo pipefail

# Revalidate a previously retained DNSSEC failure fixture with Knot Resolver.
# The fixture's only upstream is pinned BIND on an internal Docker network.
if [[ $# -ne 1 || ! -d "$1" ]]; then
  echo "usage: $0 <retained-dnssec-fixture-directory>" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURE_DIR="$(cd "$1" && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
KNOT_IMAGE="cznic/knot-resolver@sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
SUFFIX="$$-$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
NETWORK="rdns-dnssec-knot-replay-${SUFFIX}"
BIND_NAME="rdns-dnssec-knot-replay-${SUFFIX}-bind"
KNOT_NAME="rdns-dnssec-knot-replay-${SUFFIX}-resolver"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dnssec-knot-replay.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$KNOT_NAME" 2>/dev/null || true
    docker logs "$BIND_NAME" 2>/dev/null || true
  fi
  docker rm -f "$KNOT_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

for file in \
  "$FIXTURE_DIR/run-metadata.txt" \
  "$FIXTURE_DIR/named-nsec.conf" \
  "$FIXTURE_DIR/zones/nsec/test.zone" \
  "$FIXTURE_DIR/unbound-anchor-16.conf"; do
  if [[ ! -f "$file" ]]; then
    echo "retained DNSSEC fixture is missing required file: $file" >&2
    exit 2
  fi
done

for image in "$BIND_IMAGE" "$KNOT_IMAGE"; do
  repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$image")"
  if [[ "$repo_digests" != *"${image##*@}"* ]]; then
    echo "Cached image digest does not match requested pin: $image" >&2
    echo "actual=$repo_digests" >&2
    exit 1
  fi
done

python3 - "$FIXTURE_DIR/unbound-anchor-16.conf" "$WORK_DIR/trust-anchor.key" <<'PY'
from pathlib import Path
import sys

source = Path(sys.argv[1]).read_text().splitlines()
line = next((line for line in source if "trust-anchor:" in line), None)
if line is None or '"' not in line:
    raise SystemExit("Ed448 DS trust anchor is missing from retained Unbound config")
record = line.split('"')[1]
if not record.startswith("test. IN DS "):
    raise SystemExit(f"unexpected trust-anchor record: {record}")
fields = record.split()
if len(fields) != 7 or fields[4:6] != ["16", "2"]:
    raise SystemExit(f"expected an Ed448/SHA-256 DS trust anchor, got: {record}")
Path(sys.argv[2]).write_text("test. 300 IN DS " + " ".join(fields[3:]) + "\n")
PY

cat > "$WORK_DIR/config.yaml" <<'YAML'
network:
  listen:
    - interface: 0.0.0.0
      port: 5053
dnssec:
  enable: true
  trust-anchors-files:
    - file: /work/trust-anchor.key
      read-only: true
forward:
  - subtree: test.
    servers:
      - BIND_IP
YAML

docker network create --internal "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --name "$BIND_NAME" --network "$NETWORK" \
  -v "$FIXTURE_DIR:/work:ro" "$BIND_IMAGE" -c /work/named-nsec.conf -g >/dev/null
BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_NAME")"
sed "s/BIND_IP/$BIND_IP/" "$WORK_DIR/config.yaml" > "$WORK_DIR/config.final.yaml"
mv "$WORK_DIR/config.final.yaml" "$WORK_DIR/config.yaml"

docker run -d --name "$KNOT_NAME" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" \
  -v "$WORK_DIR/config.yaml:/etc/knot-resolver/config.yaml:ro" \
  "$KNOT_IMAGE" >/dev/null
KNOT_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$KNOT_NAME")"

fixture_sha256="$(python3 - "$FIXTURE_DIR" <<'PY'
from pathlib import Path
import hashlib, sys
path = Path(sys.argv[1]) / "zones/nsec/test.zone"
print(hashlib.sha256(path.read_bytes()).hexdigest())
PY
)"
anchor_sha256="$(shasum -a 256 "$WORK_DIR/trust-anchor.key" | awk '{print $1}')"
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "fixture_source_commit=$(sed -n 's/^source_commit=//p' "$FIXTURE_DIR/run-metadata.txt" | head -1)"
echo "fixture_zone_sha256=$fixture_sha256"
echo "ed448_anchor_sha256=$anchor_sha256"
echo "bind_image=$BIND_IMAGE"
echo "knot_image=$KNOT_IMAGE"

probe() {
  local name="$1" expected_status="$2" expected_rrtype="$3" output="" ready=0
  for _ in $(seq 1 30); do
    output="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$KNOT_IP" -p 5053 "$name" A \
      +dnssec +time=1 +tries=1 +noall +comments +answer +authority 2>&1 || true)"
    if grep -Eq "status: $expected_status" <<< "$output" \
      && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$output" \
      && grep -Eq "RRSIG[[:space:]]+$expected_rrtype[[:space:]]+16([[:space:]]|$)" <<< "$output"; then
      printf 'PASS Knot validates %s %s with Ed448 anchor and AD\n' "$expected_status" "$name"
      ready=1
      break
    fi
    sleep 0.2
  done
  if (( ready == 0 )); then
    printf '%s\n' "$output" >&2
    echo "Knot Resolver did not validate $name ($expected_status, RRSIG $expected_rrtype/16)" >&2
    return 1
  fi
}

probe www.test NOERROR A
probe missing.test NXDOMAIN NSEC
