#!/usr/bin/env bash
set -Eeuo pipefail

# Validate a mixed-algorithm signed zone independently with Knot Resolver.
# Its only upstream is pinned BIND on an internal Docker network.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
KNOT_IMAGE="cznic/knot-resolver@sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
SUFFIX="$$-$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
NETWORK="rdns-dnssec-knot-${SUFFIX}-net"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dnssec-knot.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
BIND_NAME="rdns-dnssec-knot-${SUFFIX}-bind"
KNOT_NAME="rdns-dnssec-knot-${SUFFIX}-resolver"
SIGNING_ALGORITHMS="${RDNS_DNSSEC_ALGORITHMS:-8 10 13 14 15 16}"
TRUST_ALGORITHM="${RDNS_DNSSEC_TRUST_ALGORITHM:-15}"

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

for image in "$BIND_IMAGE" "$KNOT_IMAGE"; do
  repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$image")"
  if [[ "$repo_digests" != *"${image##*@}"* ]]; then
    echo "Cached image digest does not match requested pin: $image" >&2
    echo "actual=$repo_digests" >&2
    exit 1
  fi
done

mkdir -p "$WORK_DIR/keys"
cat > "$WORK_DIR/db.test" <<'ZONE'
$ORIGIN test.
$TTL 300
@ IN SOA ns.test. hostmaster.test. 2026102801 3600 900 604800 300
@ IN NS ns.test.
ns IN A 192.0.2.53
www IN A 192.0.2.80
mail IN MX 10 mail.test.
mail IN A 192.0.2.25
_alias IN CNAME www.test.
_txt IN TXT "independent Knot DNSSEC fixture"
ZONE

docker run --platform linux/amd64 --rm \
  -e RDNS_DNSSEC_ALGORITHMS="$SIGNING_ALGORITHMS" \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    for number in $RDNS_DNSSEC_ALGORITHMS; do
      case "$number" in
        8) algorithm=RSASHA256 ;;
        10) algorithm=RSASHA512 ;;
        13) algorithm=ECDSAP256SHA256 ;;
        14) algorithm=ECDSAP384SHA384 ;;
        15) algorithm=ED25519 ;;
        16) algorithm=ED448 ;;
        *) echo "unsupported DNSSEC algorithm $number" >&2; exit 1 ;;
      esac
      dnssec-keygen -q -a "$algorithm" -n ZONE -f KSK -K /work/keys test.
      dnssec-keygen -q -a "$algorithm" -n ZONE -K /work/keys test.
    done
    dnssec-signzone -S -K /work/keys -o test. -f /work/test.signed /work/db.test
  '

python3 - "$WORK_DIR" "$TRUST_ALGORITHM" <<'PY'
from pathlib import Path
import base64, hashlib, struct, sys
root = Path(sys.argv[1])
algorithm = int(sys.argv[2])
matches = []
for path in (root / "keys").glob("Ktest.+*.key"):
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) >= 7 and fields[2] == "DNSKEY" and fields[3] == "257" and int(fields[5]) == algorithm:
            matches.append((fields, "".join(fields[6:])))
if len(matches) != 1:
    raise SystemExit(f"expected one KSK for algorithm {algorithm}, got {len(matches)}")
fields, public = matches[0]
rdata = struct.pack("!HBB", int(fields[3]), int(fields[4]), algorithm) + base64.b64decode(public)
value = sum(byte << (8 if index % 2 == 0 else 0) for index, byte in enumerate(rdata))
value += (value >> 16) & 0xffff
key_tag = value & 0xffff
digest = hashlib.sha256(b"\x04test\x00" + rdata).hexdigest().upper()
(root / "trust-anchor.key").write_text(f"test. 300 IN DS {key_tag} {algorithm} 2 {digest}\n")
(root / "named.conf").write_text('''options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "test" { type master; file "/work/test.signed"; };
''')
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
chmod 644 "$WORK_DIR/config.yaml" "$WORK_DIR/trust-anchor.key"

fixture_hash="$(python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import hashlib, sys
root = Path(sys.argv[1])
h = hashlib.sha256()
for name in ("db.test", "test.signed", "trust-anchor.key"):
    h.update(name.encode()); h.update(b"\0"); h.update((root / name).read_bytes())
print(h.hexdigest())
PY
)"

docker network create --internal "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$BIND_NAME" \
  --network "$NETWORK" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" \
  -g -c /work/named.conf >/dev/null
BIND_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_NAME")"
sed "s/BIND_IP/$BIND_IP/" "$WORK_DIR/config.yaml" > "$WORK_DIR/config.final.yaml"
mv "$WORK_DIR/config.final.yaml" "$WORK_DIR/config.yaml"
docker run -d --rm --name "$KNOT_NAME" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" -v "$WORK_DIR/config.yaml:/etc/knot-resolver/config.yaml:ro" \
  "$KNOT_IMAGE" >/dev/null

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "fixture_sha256=$fixture_hash"
echo "signing_algorithms=$SIGNING_ALGORITHMS"
echo "trust_anchor_algorithm=$TRUST_ALGORITHM"
echo "bind_image=$BIND_IMAGE"
echo "knot_image=$KNOT_IMAGE"
echo "knot_arch=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$KNOT_IMAGE")"

probe() {
  local name="$1" status="$2" rrsig_type="$3" output="" ready=0
  for _ in $(seq 1 30); do
    output="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$KNOT_NAME" -p 5053 "$name" A \
      +dnssec +time=1 +tries=1 +noall +comments +answer +authority 2>&1 || true)"
    if grep -Eq "status: $status" <<< "$output" \
      && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$output" \
      && grep -Eq "RRSIG[[:space:]]+$rrsig_type[[:space:]]+$TRUST_ALGORITHM([[:space:]]|$)" <<< "$output"; then
      printf 'PASS Knot Resolver validates %s %s with trust-anchor algorithm %s\n' "$status" "$name" "$TRUST_ALGORITHM"
      ready=1
      break
    fi
    sleep 0.2
  done
  if (( ready == 0 )); then
    printf '%s\n' "$output" >&2
    echo "Knot Resolver did not validate $name ($status, RRSIG $rrsig_type/$TRUST_ALGORITHM)" >&2
    return 1
  fi
}

probe www.test NOERROR A
probe missing.test NXDOMAIN NSEC
echo "PASS Knot Resolver independent mixed-algorithm DNSSEC validation"
