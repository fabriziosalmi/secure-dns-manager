#!/usr/bin/env bash
set -Eeuo pipefail

# Compare Unbound's RRSIG scrub cap against one byte-identical, mixed-algorithm
# DNSSEC fixture. The generated private signing keys are never retained.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE='internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590'
UNBOUND_1261='madnuttah/unbound:1.26.1-0@sha256:112a6cb171515457bd37ad43cd033044401f383d720e9c525d2982c9e16af5f3'
UNBOUND_1262='madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb'
KNOT_IMAGE='cznic/knot-resolver@sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f'
NETWORK="rdns-unbound-cap-matrix-$$-$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
BIND_NAME="${NETWORK}-bind"
UNBOUND_NAME="${NETWORK}-unbound"
KNOT_NAME="${NETWORK}-knot"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-unbound-cap-matrix.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
ARTIFACT_DIR="${RDNS_DNSSEC_ARTIFACT_DIR:-}"

if [[ -n "$ARTIFACT_DIR" && -e "$ARTIFACT_DIR" ]]; then
  echo "Refusing to overwrite DNSSEC artifact directory: $ARTIFACT_DIR" >&2
  exit 2
fi

cleanup() {
  local exit_code=$?
  trap - EXIT INT TERM
  docker rm -f "$UNBOUND_NAME" "$KNOT_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -n "$ARTIFACT_DIR" ]]; then
    if [[ -e "$ARTIFACT_DIR" ]]; then
      echo "Refusing to overwrite DNSSEC artifact directory: $ARTIFACT_DIR" >&2
      exit_code=1
    elif mkdir -p "$(dirname "$ARTIFACT_DIR")" && mkdir "$ARTIFACT_DIR"; then
      rm -rf "$WORK_DIR/keys"
      cp -R "$WORK_DIR"/. "$ARTIFACT_DIR"/
      (cd "$ARTIFACT_DIR" && find . -type f ! -name SHA256SUMS -print \
        | sort | while IFS= read -r artifact; do shasum -a 256 "$artifact"; done > SHA256SUMS)
      chmod -R go-rwx "$ARTIFACT_DIR"
      echo "dnssec_artifacts=$ARTIFACT_DIR"
    else
      echo "Failed to preserve DNSSEC artifacts: $ARTIFACT_DIR" >&2
      exit_code=1
    fi
  fi
  # Peer containers write files as their own user; remove those as root.
  rm -rf "$WORK_DIR" 2>/dev/null || {
    docker run --rm --user 0 -v "$WORK_DIR:/work" --entrypoint /bin/sh "$BIND_IMAGE" \
      -c 'rm -rf /work/* /work/.[!.]* /work/..?*' >/dev/null 2>&1 || true
    rm -rf "$WORK_DIR" >/dev/null 2>&1 || true
  }
  exit "$exit_code"
}
trap cleanup EXIT INT TERM

for image in "$BIND_IMAGE" "$UNBOUND_1261" "$UNBOUND_1262" "$KNOT_IMAGE"; do
  repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$image")"
  [[ "$repo_digests" == *"${image##*@}"* ]] || {
    echo "Cached image digest does not match pin: $image" >&2
    exit 1
  }
done

cat > "$WORK_DIR/db.test" <<'ZONE'
$ORIGIN test.
$TTL 300
@ IN SOA ns.test. hostmaster.test. 2026102901 3600 900 604800 300
@ IN NS ns.test.
ns IN A 192.0.2.53
www IN A 192.0.2.80
ZONE

docker run --platform linux/amd64 --rm \
  -e RDNS_CAP_MATRIX_ALGORITHMS='8 10 13 14 15 16' \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    mkdir -p /work/keys
    ed25519_ksk=""
    for number in $RDNS_CAP_MATRIX_ALGORITHMS; do
      case "$number" in
        8) algorithm=RSASHA256 ;;
        10) algorithm=RSASHA512 ;;
        13) algorithm=ECDSAP256SHA256 ;;
        14) algorithm=ECDSAP384SHA384 ;;
        15) algorithm=ED25519 ;;
        16) algorithm=ED448 ;;
      esac
      ksk="$(cd /work/keys && dnssec-keygen -q -a "$algorithm" -n ZONE -f KSK test.)"
      (cd /work/keys && dnssec-keygen -q -a "$algorithm" -n ZONE test.)
      if [ "$number" = 15 ]; then ed25519_ksk="$ksk"; fi
    done
    dnssec-signzone -S -K /work/keys -o test. -f /work/full.zone /work/db.test >/dev/null
    dnssec-verify -o test. /work/full.zone
    dnssec-dsfromkey -2 "/work/keys/${ed25519_ksk}.key" > /work/anchor.ds
  '

python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import hashlib
import re
import sys

root = Path(sys.argv[1])
zone = root / "full.zone"
text = zone.read_text()
if not re.search(r"(?m)^\s*www\.test\.\s+300\s+IN\s+A\s+192\.0\.2\.80\s*$", text):
    raise SystemExit("signed fixture lost the positive A record")
rrsig_records = re.findall(
    r"(?m)^[ \t]*\d+\s+RRSIG\s+\S+\s+(\d+)\s+\d+\s+\d+\s+\(", text
)
algorithms = {int(value) for value in rrsig_records}
expected = {8, 10, 13, 14, 15, 16}
if not expected.issubset(algorithms):
    raise SystemExit(f"fixture is missing signature algorithms: {sorted(expected - algorithms)}")
dnskey_signatures = len(re.findall(r"(?m)^[ \t]*\d+\s+RRSIG\s+DNSKEY\s+\d+\s+\d+\s+\d+\s+\(", text))
if dnskey_signatures < 10:
    raise SystemExit(f"expected a large DNSKEY signature RRset, got {dnskey_signatures} signatures")
anchor_fields = (root / "anchor.ds").read_text().split()
if len(anchor_fields) != 7 or anchor_fields[1:3] != ["IN", "DS"] or int(anchor_fields[4]) != 15:
    raise SystemExit(f"expected Ed25519 DS anchor, got {(root / 'anchor.ds').read_text()!r}")
(root / "unbound.anchor").write_text(
    f'{anchor_fields[0]} 300 IN DS {anchor_fields[3]} {anchor_fields[4]} {anchor_fields[5]} {anchor_fields[6]}\n'
)
digest_fields = (root / "unbound.anchor").read_text().split()
(root / "delv.anchor").write_text(
    "trust-anchors {\n"
    f'  {digest_fields[0]} static-ds {digest_fields[4]} {digest_fields[5]} '
    f'{digest_fields[6]} "{digest_fields[7]}";\n'
    "};\n"
)
(root / "knot-trust-anchor.key").write_text((root / "unbound.anchor").read_text())
digest = hashlib.sha256(zone.read_bytes()).hexdigest()
(root / "fixture.sha256").write_text(digest + "  full.zone\n")
print(f"fixture_sha256={digest}")
print(f"dnskey_rrsig_count={dnskey_signatures}")
print(f"signature_algorithms={','.join(map(str, sorted(algorithms)))}")
print(f"trust_anchor={ (root / 'unbound.anchor').read_text().strip() }")
PY

cat > "$WORK_DIR/named.conf" <<'CONFIG'
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "test." { type master; file "/work/full.zone"; };
CONFIG

source_commit="$(git -C "$ROOT_DIR" rev-parse HEAD)"
dirty="$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
printf 'source_commit=%s\nworking_tree_dirty=%s\nbind_image=%s\nunbound_1261=%s\nunbound_1262=%s\nknot_image=%s\n' \
  "$source_commit" "$dirty" "$BIND_IMAGE" "$UNBOUND_1261" "$UNBOUND_1262" "$KNOT_IMAGE" \
  > "$WORK_DIR/run-metadata.txt"
echo "source_commit=$source_commit"
echo "working_tree_dirty=$dirty"
[[ "$dirty" == 0 ]] || { echo "source tree must be clean" >&2; exit 1; }

docker network create --internal "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --name "$BIND_NAME" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
bind_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_NAME")"

authority_ready=0
for _ in $(seq 1 40); do
  authority_result="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
    --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$bind_ip" www.test A +norecurse \
    +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
  if grep -Eq 'status: NOERROR' <<< "$authority_result" \
    && grep -Eq 'flags:.*[[:space:]]aa([[:space:];]|$)' <<< "$authority_result"; then
    authority_ready=1
    break
  fi
  sleep 0.2
done
(( authority_ready == 1 )) || {
  printf '%s\n' "$authority_result" >&2
  docker logs "$BIND_NAME" >&2 || true
  echo "BIND did not serve the signed test zone" >&2
  exit 1
}

delv_result="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" --entrypoint /usr/bin/delv "$BIND_IMAGE" \
  -a /work/delv.anchor +root=test. "@$BIND_NAME" www.test A 2>&1 || true)"
printf '%s\n' "$delv_result" > "$WORK_DIR/bind-delv.result"
if ! grep -Fq '; fully validated' <<< "$delv_result"; then
  printf '%s\n' "$delv_result" >&2
  echo "BIND delv failed to validate the fixture" >&2
  exit 1
fi
echo "PASS BIND delv validates the signed fixture" 

cat > "$WORK_DIR/knot.yaml" <<EOF
network:
  listen:
    - interface: 0.0.0.0
      port: 5053
dnssec:
  enable: true
  trust-anchors-files:
    - file: /work/knot-trust-anchor.key
      read-only: true
forward:
  - subtree: test.
    servers:
      - ${bind_ip}
EOF
docker run -d --name "$KNOT_NAME" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" -v "$WORK_DIR/knot.yaml:/etc/knot-resolver/config.yaml:ro" \
  "$KNOT_IMAGE" >/dev/null
knot_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$KNOT_NAME")"
knot_positive=""
knot_negative=""
knot_ready=0
for _ in $(seq 1 40); do
  knot_positive="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
    --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$knot_ip" -p 5053 www.test A +dnssec \
    +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
  if grep -Eq 'status: NOERROR' <<< "$knot_positive" \
    && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$knot_positive"; then
    knot_ready=1
    break
  fi
  sleep 0.2
done
(( knot_ready == 1 )) || {
  printf '%s\n' "$knot_positive" >&2
  docker logs "$KNOT_NAME" >&2 || true
  echo "Knot did not validate the shared positive fixture" >&2
  exit 1
}
knot_negative="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
  --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$knot_ip" -p 5053 missing.test A +dnssec \
  +time=1 +tries=1 +noall +comments +authority 2>&1 || true)"
if ! grep -Eq 'status: NXDOMAIN' <<< "$knot_negative" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$knot_negative" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC[[:space:]]+15([[:space:]]|$)' <<< "$knot_negative" \
  || ! grep -Eq 'RRSIG[[:space:]]+A[[:space:]]+15([[:space:]]|$)' <<< "$knot_positive"; then
  printf '%s\n%s\n' "$knot_positive" "$knot_negative" >&2
  docker logs "$KNOT_NAME" >&2 || true
  echo "Knot did not authenticate the shared positive and NSEC-negative fixture" >&2
  exit 1
fi
printf '%s\n' "$knot_positive" > "$WORK_DIR/knot-positive.result"
printf '%s\n' "$knot_negative" > "$WORK_DIR/knot-negative.result"
docker logs "$KNOT_NAME" > "$WORK_DIR/knot.log" 2>&1 || true
echo "PASS Knot Resolver validates the same-byte positive and NSEC-negative fixture with the Ed25519 DS anchor"
docker rm -f "$KNOT_NAME" >/dev/null

for version in 1.26.1 1.26.2; do
  if [[ "$version" == 1.26.1 ]]; then image="$UNBOUND_1261"; else image="$UNBOUND_1262"; fi
  platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")"
  for cap in default 8 10 16; do
    docker rm -f "$UNBOUND_NAME" >/dev/null 2>&1 || true
    scrub_config=""
    if [[ "$cap" != default ]]; then
      scrub_config="  iter-scrub-rrsig: $cap"
    fi
    cat > "$WORK_DIR/unbound.conf" <<CONFIG
server:
  interface: 0.0.0.0
  port: 53
  do-ip4: yes
  do-ip6: no
  username: ""
  chroot: ""
  use-syslog: no
  verbosity: 2
  val-log-level: 4
  edns-buffer-size: 1232
  access-control: 0.0.0.0/0 allow
$scrub_config
  local-zone: "test." nodefault
  trust-anchor: "$(cat "$WORK_DIR/unbound.anchor")"
forward-zone:
  name: "test."
  forward-addr: ${bind_ip}@53
  forward-first: no
CONFIG
    docker run --platform "$platform" -d --name "$UNBOUND_NAME" --network "$NETWORK" \
      -v "$WORK_DIR/unbound.conf:/conf/unbound.conf:ro" --entrypoint unbound "$image" \
      -d -c /conf/unbound.conf >/dev/null
    unbound_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_NAME")"
    positive=""
    negative=""
    for _ in $(seq 1 40); do
      positive="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
        --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$unbound_ip" www.test A +dnssec \
        +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
      if grep -Eq 'status: (NOERROR|SERVFAIL)' <<< "$positive"; then break; fi
      sleep 0.2
    done
    negative="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$unbound_ip" missing.test A +dnssec \
      +time=1 +tries=1 +noall +comments +authority 2>&1 || true)"
    logs="$(docker logs "$UNBOUND_NAME" 2>&1)"
    printf '%s\n' "$positive" > "$WORK_DIR/unbound-${version}-cap${cap}-positive.result"
    printf '%s\n' "$negative" > "$WORK_DIR/unbound-${version}-cap${cap}-negative.result"
    printf '%s\n' "$logs" > "$WORK_DIR/unbound-${version}-cap${cap}.log"
    printf 'OBSERVED version=%s cap=%s positive=%s negative=%s fixture=%s\n' \
      "$version" "$cap" \
      "$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<< "$positive" | head -1)" \
      "$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<< "$negative" | head -1)" \
      "$(cat "$WORK_DIR/fixture.sha256" | awk '{print $1}')"
    if [[ "$cap" == default || "$cap" == 8 ]]; then
      grep -Eq 'status: SERVFAIL' <<< "$positive" || {
        printf '%s\n%s\n' "$positive" "$logs" >&2
        echo "expected SERVFAIL at cap 8 for Unbound $version on this fixture" >&2
        exit 1
      }
      grep -Fq 'signature for expected key and algorithm missing' <<< "$logs" || {
        printf '%s\n' "$positive" "$logs" >&2
        echo "cap-8 failure did not identify a missing expected DNSKEY signature" >&2
        exit 1
      }
    else
      grep -Eq 'status: NOERROR' <<< "$positive" \
        && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$positive" \
        && grep -Eq 'RRSIG[[:space:]]+A[[:space:]]+15([[:space:]]|$)' <<< "$positive" || {
          printf '%s\n%s\n' "$positive" "$logs" >&2
          echo "expected Secure positive A with Ed25519 RRSIG at cap $cap for Unbound $version" >&2
          exit 1
        }
      grep -Eq 'status: NXDOMAIN' <<< "$negative" \
        && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$negative" \
        && grep -Eq 'RRSIG[[:space:]]+NSEC[[:space:]]+15([[:space:]]|$)' <<< "$negative" || {
          printf '%s\n%s\n' "$negative" "$logs" >&2
          echo "expected Secure NSEC NXDOMAIN with Ed25519 RRSIG at cap $cap for Unbound $version" >&2
          exit 1
        }
    fi
    docker rm -f "$UNBOUND_NAME" >/dev/null
  done
done

echo "PASS same-byte RRSIG-cap matrix across Unbound 1.26.1 and 1.26.2"
