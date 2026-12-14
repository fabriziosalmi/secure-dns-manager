#!/usr/bin/env bash
set -Eeuo pipefail

# Replays byte-identical retained mixed-signature DNSSEC fixtures against
# Unbound with either a DS or DNSKEY trust anchor. This is diagnostic evidence
# for the recorded validator discrepancy, not a conformance pass criterion.
if [[ $# -ne 1 || ! -d "$1" ]]; then
  echo "usage: $0 <retained-dnssec-fixture-directory>" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURE_DIR="$(cd "$1" && pwd)"
BIND_IMAGE='internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590'
UNBOUND_1261='madnuttah/unbound:1.26.1-0@sha256:112a6cb171515457bd37ad43cd033044401f383d720e9c525d2982c9e16af5f3'
UNBOUND_1262='madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb'
FORWARD_TCP_UPSTREAM="${RDNS_DNSSEC_FORWARD_TCP_UPSTREAM:-no}"
ANCHOR_ALGORITHMS="${RDNS_DNSSEC_ANCHOR_ALGORITHMS:-16}"
FIXTURES="${RDNS_DNSSEC_FIXTURES:-full-10 minus-ed448-zsk}"
ITER_SCRUB_RRSIG="${RDNS_UNBOUND_ITER_SCRUB_RRSIG:-default}"
[[ "$FORWARD_TCP_UPSTREAM" == yes || "$FORWARD_TCP_UPSTREAM" == no ]] || {
  echo "RDNS_DNSSEC_FORWARD_TCP_UPSTREAM must be yes or no" >&2
  exit 2
}
for algorithm in $ANCHOR_ALGORITHMS; do
  case "$algorithm" in 8|10|13|14|16) ;; *)
    echo "RDNS_DNSSEC_ANCHOR_ALGORITHMS contains unsupported value: $algorithm" >&2
    exit 2
    ;;
  esac
done
case "$ITER_SCRUB_RRSIG" in
  default|8|10|16) ;;
  *) echo "RDNS_UNBOUND_ITER_SCRUB_RRSIG must be default, 8, 10, or 16" >&2; exit 2 ;;
esac
for fixture in $FIXTURES; do
  case "$fixture" in full-10|minus-ed448-zsk|eight-all-five|five-all-five|full-10-reversed|full-10-ksk-first|full-10-zsk-first|full-10-ed448-first) ;; *)
    echo "RDNS_DNSSEC_FIXTURES contains unsupported value: $fixture" >&2
    exit 2
    ;;
  esac
done
SUFFIX="$$-$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
NETWORK="rdns-unbound-anchor-matrix-${SUFFIX}"
BIND_NAME="rdns-unbound-anchor-matrix-${SUFFIX}-bind"
UNBOUND_NAME="rdns-unbound-anchor-matrix-${SUFFIX}-unbound"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-unbound-anchor-matrix.XXXXXX")"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    if docker inspect "$UNBOUND_NAME" >/dev/null 2>&1; then
      docker logs "$UNBOUND_NAME" 2>&1 || true
    fi
    if docker inspect "$BIND_NAME" >/dev/null 2>&1; then
      docker logs "$BIND_NAME" 2>&1 || true
    fi
  fi
  docker rm -f "$UNBOUND_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

for file in \
  "$FIXTURE_DIR/SHA256SUMS" \
  "$FIXTURE_DIR/full-10.zone" \
  "$FIXTURE_DIR/unbound.anchor"; do
  [[ -f "$file" ]] || { echo "retained fixture is missing: $file" >&2; exit 2; }
done

(
  cd "$FIXTURE_DIR"
  shasum -a 256 -c SHA256SUMS >/dev/null
)
echo "retained_fixture_checksums=PASS"

for image in "$BIND_IMAGE" "$UNBOUND_1261" "$UNBOUND_1262"; do
  repo_digests="$(docker image inspect --format '{{json .RepoDigests}}' "$image")"
  [[ "$repo_digests" == *"${image##*@}"* ]] || {
    echo "cached image digest does not match pin: $image" >&2
    exit 1
  }
done

python3 - "$FIXTURE_DIR/full-10.zone" "$WORK_DIR" <<'PY'
from pathlib import Path
import base64
import hashlib
import re
import sys

zone = Path(sys.argv[1]).read_text()
output = Path(sys.argv[2])
records = re.findall(
    r"(?m)^\s*300\s+DNSKEY\s+257\s+3\s+(\d+)\s*\(\s*([\s\S]*?)\s*\)",
    zone,
)
ksks = {}
for algorithm_text, public_text in records:
    algorithm = int(algorithm_text)
    public_key = "".join(public_text.split())
    rdata = bytes.fromhex("010103") + bytes([algorithm]) + base64.b64decode(public_key)
    accumulator = sum(octet << 8 if index % 2 == 0 else octet
                      for index, octet in enumerate(rdata))
    accumulator += (accumulator >> 16) & 0xffff
    key_tag = accumulator & 0xffff
    if algorithm in ksks:
        raise SystemExit(f"duplicate KSK DNSKEY for algorithm {algorithm}")
    ksks[algorithm] = (key_tag, public_key, rdata)
for algorithm in (8, 10, 13, 14, 16):
    if algorithm not in ksks:
        raise SystemExit(f"KSK DNSKEY missing for algorithm {algorithm}")
    key_tag, public_key, rdata = ksks[algorithm]
    ds_digest = hashlib.sha256(b"\x04test\x00" + rdata).hexdigest().upper()
    (output / f"ds-{algorithm}.anchor").write_text(
        f"test. 300 IN DS {key_tag} {algorithm} 2 {ds_digest}\n"
    )
    (output / f"dnskey-{algorithm}.anchor").write_text(
        f"test. 300 IN DNSKEY 257 3 {algorithm} {public_key}\n"
    )

# Create order-only variants of the full signature RRset. Every variant must
# contain the exact same ten RRSIG(DNSKEY) records as the signed source zone.
lines = zone.splitlines(keepends=True)
blocks = []
index = 0
first_block = last_block = None
while index < len(lines):
    match = re.search(r"\bRRSIG\s+DNSKEY\s+(\d+)\s+", lines[index])
    if not match:
        index += 1
        continue
    start = index
    block = [lines[index]]
    index += 1
    while index < len(lines):
        block.append(lines[index])
        if ")" in lines[index]:
            index += 1
            break
        index += 1
    signer = next((re.search(r"\b(\d+)\s+test\.", line) for line in block
                   if re.search(r"\b\d+\s+test\.", line)), None)
    if signer is None:
        raise SystemExit("could not read DNSKEY RRSIG signer key tag")
    algorithm = int(match.group(1))
    tag = int(signer.group(1))
    if algorithm not in ksks:
        raise SystemExit(f"unexpected DNSKEY RRSIG algorithm {algorithm}")
    blocks.append((algorithm, tag, block))
    first_block = start if first_block is None else first_block
    last_block = index
if len(blocks) != 10 or first_block is None or last_block is None:
    raise SystemExit(f"expected ten contiguous DNSKEY RRSIGs, found {len(blocks)}")
if any(line.strip() for line in lines[first_block:last_block]
       if not re.search(r"RRSIG\s+DNSKEY|\)|^\s+[A-Za-z0-9+/=]+\s*$|^\s+\d{14}\s+\d{14}\s+\d+\s+test\.", line)):
    raise SystemExit("unexpected non-signature data inside DNSKEY RRSIG block")
original_multiset = sorted("".join(block) for _, _, block in blocks)
ed448_ksk_tag = ksks[16][0]
ed448_ksk = next((entry for entry in blocks
                  if entry[0] == 16 and entry[1] == ed448_ksk_tag), None)
if ed448_ksk is None:
    raise SystemExit("Ed448 KSK DNSKEY signature missing from full fixture")
ksk_blocks = [entry for entry in blocks if ksks[entry[0]][0] == entry[1]]
zsk_blocks = [entry for entry in blocks if ksks[entry[0]][0] != entry[1]]
permutations = {
    "full-10-reversed": list(reversed(blocks)),
    "full-10-ksk-first": ksk_blocks + zsk_blocks,
    "full-10-zsk-first": zsk_blocks + ksk_blocks,
    "full-10-ed448-first": [ed448_ksk] + [entry for entry in blocks if entry is not ed448_ksk],
}
for name, ordered in permutations.items():
    if sorted("".join(block) for _, _, block in ordered) != original_multiset:
        raise SystemExit(f"{name} changes the DNSKEY RRSIG multiset")
    variant = lines[:first_block] + [line for _, _, block in ordered for line in block] + lines[last_block:]
    (output / f"{name}.zone").write_text("".join(variant))
    digest = hashlib.sha256((output / f"{name}.zone").read_bytes()).hexdigest()
    print(f"reordered_fixture={name} rrsig_count=10 sha256={digest}")
PY

for fixture in $FIXTURES; do
  if [[ "$fixture" == full-10-reversed || "$fixture" == full-10-ksk-first \
    || "$fixture" == full-10-zsk-first || "$fixture" == full-10-ed448-first ]]; then
    docker run --platform linux/amd64 --rm -v "$WORK_DIR:/work:ro" \
      --entrypoint /usr/bin/dnssec-verify "$BIND_IMAGE" -o test. "/work/${fixture}.zone"
  fi
done

docker network create --internal "$NETWORK" >/dev/null
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "fixture_source_commit=$(sed -n 's/^source_commit=//p' "$FIXTURE_DIR/run-metadata.txt" | head -1)"
echo "forward_tcp_upstream=$FORWARD_TCP_UPSTREAM"
echo "anchor_algorithms=$ANCHOR_ALGORITHMS"
echo "fixtures=$FIXTURES"
echo "iter_scrub_rrsig=$ITER_SCRUB_RRSIG"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"

for fixture in $FIXTURES; do
  fixture_source="$FIXTURE_DIR/${fixture}.zone"
  if [[ "$fixture" == full-10-reversed || "$fixture" == full-10-ksk-first \
    || "$fixture" == full-10-zsk-first || "$fixture" == full-10-ed448-first ]]; then
    fixture_source="$WORK_DIR/${fixture}.zone"
  elif [[ ! -f "$fixture_source" ]]; then
    echo "retained fixture is missing: $fixture_source" >&2
    exit 2
  fi
  cp "$fixture_source" "$WORK_DIR/active.zone"
  cat > "$WORK_DIR/named.conf" <<'CONFIG'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "test." { type master; file "/work/active.zone"; };
CONFIG
  docker rm -f "$BIND_NAME" >/dev/null 2>&1 || true
  docker run --platform linux/amd64 -d --name "$BIND_NAME" --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
  bind_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_NAME")"

  authority_ready=0
  for _ in $(seq 1 30); do
    authority_result="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$bind_ip" www.test A +norecurse \
      +time=1 +tries=1 +noall +comments 2>&1 || true)"
    if grep -Eq 'status: NOERROR' <<< "$authority_result" \
      && grep -Eq 'flags:.*[[:space:]]aa([[:space:];]|$)' <<< "$authority_result"; then
      authority_ready=1
      break
    fi
    sleep 0.2
  done
  (( authority_ready == 1 )) || {
    printf '%s\n' "$authority_result" >&2
    echo "BIND did not serve the exact $fixture fixture" >&2
    exit 1
  }

  for algorithm in $ANCHOR_ALGORITHMS; do
    for anchor in ds dnskey; do
      trust_record="$(cat "$WORK_DIR/${anchor}-${algorithm}.anchor")"
    for version in 1.26.1 1.26.2; do
      if [[ "$version" == 1.26.1 ]]; then image="$UNBOUND_1261"; else image="$UNBOUND_1262"; fi
      platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")"
      scrub_config=""
      if [[ "$ITER_SCRUB_RRSIG" != default ]]; then
        scrub_config="  iter-scrub-rrsig: ${ITER_SCRUB_RRSIG}"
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
${scrub_config}
  local-zone: "test." nodefault
  trust-anchor: "$trust_record"
forward-zone:
  name: "test."
  forward-addr: ${bind_ip}@53
  forward-tcp-upstream: ${FORWARD_TCP_UPSTREAM}
  forward-first: no
CONFIG
      docker run --platform "$platform" -d --name "$UNBOUND_NAME" --network "$NETWORK" \
        -v "$WORK_DIR:/conf:ro" --entrypoint unbound "$image" -d -c /conf/unbound.conf >/dev/null
      unbound_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_NAME")"
      result=""
      for _ in $(seq 1 30); do
        result="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
          --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$unbound_ip" www.test A +dnssec \
          +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
        [[ "$result" == *'status:'* ]] && break
        sleep 0.2
      done
      logs="$(docker logs "$UNBOUND_NAME" 2>&1)"
      if grep -Eq 'status: NOERROR' <<< "$result" \
        && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$result"; then
        outcome="NOERROR+AD"
      elif grep -Eq 'status: SERVFAIL' <<< "$result"; then
        outcome="SERVFAIL"
      else
        printf '%s\n%s\n' "$result" "$logs" >&2
        echo "could not classify validation outcome for $fixture/$anchor/$algorithm/$version" >&2
        exit 1
      fi
      diagnostic="none"
      grep -Fq 'signature for expected key and algorithm missing' <<< "$logs" && diagnostic="expected-key-signature-missing" || true
      printf 'OBSERVED Unbound %s fixture=%s anchor=%s algorithm=%s outcome=%s diagnostic=%s\n' \
        "$version" "$fixture" "$anchor" "$algorithm" "$outcome" "$diagnostic"
      docker rm -f "$UNBOUND_NAME" >/dev/null
    done
  done
  done
  docker rm -f "$BIND_NAME" >/dev/null
done

echo "PASS validation outcomes classified for all requested exact fixtures, anchor algorithms/forms, and Unbound versions; no public DNS used"
